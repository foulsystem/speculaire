// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the suites do to a node (D94): stop, start, restart, reload or kill its agent, slow its network, cut it off from
//! a host, corrupt a blob it serves, and read its metrics, logs and audit events.
//!
//! The suites act on the agent only through these helpers, which alone run `systemctl` and `journalctl` on it, except
//! the suites of the unit itself (D200). When the agents are the chart's pods, the helpers act on the pods instead
//! (D208): a stop labels the node out of the `DaemonSet`s, a restart deletes the pod, a kill or a reload signals the
//! agent, and the logs are the pods'.

use std::net::IpAddr;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use speculaire_load::exposition::{Buckets, PROTOBUF};

use crate::logs::{Entry, Log};
use crate::registry::{docker, fail};
use crate::upstream::Digest;
use crate::{Cluster, Failure, Install, Runtime, try_poll};

/// The agent's config, where the package installs it.
pub const CONFIG: &str = "/etc/speculaire/config.toml";
/// The loopback mirror (D14), and the directory of its CA and its client certificate.
pub const MIRROR: &str = "https://127.0.0.1:7480";
/// See [`MIRROR`].
pub const MIRROR_DIR: &str = "/var/lib/speculaire/mirror";
/// The artifact store of the default config.
pub const STORE: &str = "/var/lib/speculaire/artifacts";
/// The peer API's port when `peer.address` is `"auto"` (D36).
pub const PEER_PORT: u16 = 7481;
/// The verification policy the agent reads by default (D8).
pub const POLICY: &str = "/etc/speculaire/policy.yaml";
/// The trusted root each node pins: the one recorded with the Sigstore fixtures (D141).
pub const TRUSTED_ROOT: &str = "/etc/speculaire/trusted_root.json";
/// The image of the latest release, whose agent [`Cluster::previous`] runs; Renovate moves it once spnngl/images has
/// pushed the release's image (D197, D228, D239, D256).
pub const PREVIOUS: &str = "ghcr.io/spnngl/images/speculaire:0.3.4@sha256:f4c4ee646a0aa7b0ce042c10507323ebdbf12613095e236c2f0df67d9ca22483";
/// The table [`Cluster::previous`] adds to the node's config: no release knows it, so [`PREVIOUS`]'s agent warns about
/// it and runs on the rest, as with a setting newer than itself (D241).
pub const NEWER_TABLE: &str = "e2e_newer";
/// Where [`Cluster::previous`] puts [`PREVIOUS`]'s binary, its config and the drop-in that runs it. The binary keeps its
/// name: its journal entries carry it as their identifier, which [`Cluster::agent_logs`] selects (tracing-journald
/// 0.3.2 `src/lib.rs:110`).
const PREVIOUS_BINARY: &str = "/opt/speculaire";
const PREVIOUS_CONFIG: &str = "/etc/speculaire/previous.toml";
const PREVIOUS_UNIT: &str = "/etc/systemd/system/speculaire.service.d/e2e-previous.conf";

/// A shell function `state` that prints the agent's `/readyz` status and `speculaire_nri_connected` as one line: `200 1`
/// when registered, `000 ` before the listener opens.
pub const STATE: &str = "state() { echo \"$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:7482/readyz) \
                         $(curl -s http://127.0.0.1:7482/metrics | sed -n 's/^speculaire_nri_connected //p')\"; }";

/// See [`TRUSTED_ROOT`].
const RECORDED_ROOT: &str = include_str!("../../fixtures/sigstore/trusted_root.json");

impl Cluster {
    /// Pins the fixtures' recorded trusted root on `node`, at [`TRUSTED_ROOT`].
    ///
    /// # Errors
    ///
    /// When the node's command fails.
    pub fn pin(&self, node: &str) -> Result<(), Failure> {
        self.write(node, TRUSTED_ROOT, RECORDED_ROOT)
    }

    /// Writes `policy`, YAML ending in a newline, to [`POLICY`] on `node`.
    ///
    /// # Errors
    ///
    /// When the node's command fails.
    pub fn policy(&self, node: &str, policy: &str) -> Result<(), Failure> {
        self.write(node, POLICY, policy)
    }

    /// The file a node serves its peers `digest` from (D67): in containerd's content store, or in the agent's blob
    /// cache on CRI-O.
    #[must_use]
    pub fn blob_path(&self, digest: &Digest) -> String {
        let blobs = match self.runtime {
            Runtime::Containerd => {
                "/var/lib/containerd/io.containerd.content.v1.content/blobs/sha256"
            }
            Runtime::Crio => "/var/lib/speculaire/blobs/blobs/sha256",
        };
        format!("{blobs}/{}", digest.hex())
    }

    /// The file that names the plain-HTTP registry `host` in the runtime's own config, and its text.
    #[must_use]
    pub fn plain_http(&self, host: &str) -> (String, String) {
        match self.runtime {
            Runtime::Containerd => (
                format!("/etc/containerd/certs.d/{host}/hosts.toml"),
                format!(
                    "server = \"http://{host}\"\n\n[host.\"http://{host}\"]\n  capabilities = [\"pull\", \"resolve\"]\n"
                ),
            ),
            Runtime::Crio => (
                format!("/etc/containers/registries.conf.d/50-e2e-{host}.conf"),
                format!(
                    "[[registry]]\nprefix = \"{host}\"\nlocation = \"{host}\"\ninsecure = true\n"
                ),
            ),
        }
    }

    /// Runs `script` with `sh -c` on the node, and returns its standard output.
    ///
    /// # Errors
    ///
    /// When the script fails.
    pub fn sh(&self, node: &str, script: &str) -> Result<String, Failure> {
        self.exec(node, &["sh", "-c", script])
    }

    /// Removes `images`, as [`rmi`] does, and `files` from the node with its agent stopped, then starts the agent: it
    /// discovers each image again once the runtime lists it.
    ///
    /// # Errors
    ///
    /// When the agent does not stop or start, or the files cannot be removed.
    pub fn forget(&self, node: &str, images: &[String], files: &[String]) -> Result<(), Failure> {
        self.stop_agent(node)?;
        self.sh(node, &format!("{}; rm -f {}", rmi(images), files.join(" ")))?;
        self.start_agent(node)
    }

    /// Ends a suite guard's `drop`: runs `script` on the node, whatever it returns, restarts the agent and, unless the
    /// test already fails, waits until it is ready, as the next test expects it. A failure goes to [`crate::cleanup`].
    pub fn put_back(&self, node: &str, script: &str) {
        let _ = self.sh(node, script);
        let ready = self.restart_agent(node).and_then(|()| {
            if std::thread::panicking() {
                Ok(())
            } else {
                self.wait_ready(node)
            }
        });
        crate::cleanup(node, [ready]);
    }

    /// Writes `text` to the node's file `path`, and makes its directory.
    pub(crate) fn write(&self, node: &str, path: &str, text: &str) -> Result<(), Failure> {
        let dir = path.rsplit_once('/').map_or("/", |(dir, _)| dir);
        self.sh(
            node,
            &format!(
                "mkdir -p {dir} && cat >{path} <<'SPECULAIRE_E2E_EOF'\n{text}SPECULAIRE_E2E_EOF\n"
            ),
        )
        .map(drop)
    }

    /// Resets every TCP connection the node opens to `host`, a container on kind's network, until the guard drops: a
    /// pull from it fails at once.
    ///
    /// # Errors
    ///
    /// When `docker inspect` or `iptables` fails.
    pub fn reject(&self, node: &str, host: &str) -> Result<Rules<'_>, Failure> {
        Rules::insert(self, node, rejections(&addresses(host)?, None))
    }

    /// Resets every TCP connection the node opens to another node's peer API until the guard drops: no peer serves it.
    ///
    /// # Errors
    ///
    /// When `kubectl`, `docker inspect` or `iptables` fails.
    pub fn reject_peers(&self, node: &str) -> Result<Rules<'_>, Failure> {
        let mut peers = Vec::new();
        for other in self.nodes()? {
            if other.name != node {
                peers.extend(addresses(&other.name)?);
            }
        }
        Rules::insert(self, node, rejections(&peers, Some(PEER_PORT)))
    }

    /// Resets every TCP connection the node opens off loopback to port 80 or 443 until the guard drops: no upstream,
    /// the test ones on kind's network nor the internet's, can be reached, and peers and reflectors still can.
    ///
    /// # Errors
    ///
    /// When `iptables` fails.
    pub fn reject_upstreams(&self, node: &str) -> Result<Rules<'_>, Failure> {
        let rules = ["iptables", "ip6tables"]
            .into_iter()
            .flat_map(|tables| {
                [80, 443].map(|port| {
                    let rule = format!(
                        "OUTPUT ! -o lo -p tcp --dport {port} -j REJECT --reject-with tcp-reset"
                    );
                    (tables, rule)
                })
            })
            .collect();
        Rules::insert(self, node, rules)
    }

    /// Stops the node's agent, as an admin does, and returns the node's clock when the stop began.
    ///
    /// # Errors
    ///
    /// When `systemctl` fails.
    pub fn stop_agent(&self, node: &str) -> Result<SystemTime, Failure> {
        self.scrape(node)?;
        if self.install == Install::DaemonSet {
            return self.pod_stop(node);
        }
        let began = self.sh(node, "date +%s%N; systemctl stop speculaire")?;
        nanos(node, &began)
    }

    /// Stops the node's agent and runs `script` in the same `docker exec`, so that no other request of the kubelet's
    /// reaches the runtime between the two; returns what `script` printed.
    ///
    /// # Errors
    ///
    /// When the stop or `script` fails.
    pub fn stop_agent_then(&self, node: &str, script: &str) -> Result<String, Failure> {
        if self.install == Install::DaemonSet {
            self.stop_agent(node)?;
            return self.sh(node, script);
        }
        self.scrape(node)?;
        self.sh(node, &format!("systemctl stop speculaire\n{script}"))
    }

    /// Begins stopping the node's agent and returns once it stops, while it drains (D39).
    ///
    /// # Errors
    ///
    /// When the agent is not stopping within 2 s.
    pub fn stop_agent_no_wait(&self, node: &str) -> Result<(), Failure> {
        self.unit_only(node)?;
        self.scrape(node)?;
        self.sh(
            node,
            "systemctl stop --no-block speculaire
             for _ in $(seq 100); do [ \"$(systemctl is-active speculaire)\" = deactivating ] && exit 0; sleep 0.02; done
             echo 'the agent is not stopping after 2 s' >&2; exit 1",
        )
        .map(drop)
    }

    /// Waits until the node's agent has stopped, and checks that it exited by itself within the stop timeout.
    ///
    /// # Errors
    ///
    /// When `systemctl` fails, or the agent was killed or failed.
    pub fn wait_stopped(&self, node: &str) -> Result<(), Failure> {
        if self.install == Install::DaemonSet {
            return self.pod_stopped(node);
        }
        let result = self.sh(
            node,
            "while [ \"$(systemctl is-active speculaire)\" = deactivating ]; do sleep 0.1; done
             systemctl show -p Result --value speculaire",
        )?;
        match result.trim() {
            "success" => Ok(()),
            other => Err(fail(
                node,
                &format!("the agent stopped with result {other}"),
            )),
        }
    }

    /// Starts the node's agent and waits until it is ready.
    ///
    /// # Errors
    ///
    /// When `systemctl` fails, or the agent is not ready within 120 s.
    pub fn start_agent(&self, node: &str) -> Result<(), Failure> {
        if self.install == Install::DaemonSet {
            return self.pod_start(node);
        }
        self.sh(
            node,
            "systemctl reset-failed speculaire; systemctl start speculaire",
        )?;
        self.wait_ready(node)
    }

    /// Kills the node's agent with `SIGKILL`; systemd starts it again (`Restart=on-failure`), or the kubelet.
    ///
    /// # Errors
    ///
    /// When `systemctl` fails.
    pub fn kill_agent(&self, node: &str) -> Result<(), Failure> {
        self.scrape(node)?;
        if self.install == Install::DaemonSet {
            return self.pod_kill(node);
        }
        self.sh(node, "systemctl kill --signal=SIGKILL speculaire")
            .map(drop)
    }

    /// Restarts the node's agent, keeping its logs, and returns once it runs: [`Cluster::wait_ready`] waits for it to
    /// register.
    ///
    /// # Errors
    ///
    /// When the agent fails to start.
    pub fn restart_agent(&self, node: &str) -> Result<(), Failure> {
        self.scrape(node)?;
        if self.install == Install::DaemonSet {
            return self.pod_restart(node, true);
        }
        self.sh(
            node,
            "systemctl reset-failed speculaire; systemctl restart speculaire",
        )
        .map(drop)
    }

    /// Sends the node's agent `SIGHUP`, on which it reads its files again (D30, D91, D95, D154).
    ///
    /// # Errors
    ///
    /// When the agent does not run.
    pub fn reload_agent(&self, node: &str) -> Result<(), Failure> {
        if self.install == Install::DaemonSet {
            let pid = self
                .pod_pid(node)?
                .ok_or_else(|| fail(node, &"no agent runs to reload"))?;
            return self.sh(node, &format!("kill -HUP {pid}")).map(drop);
        }
        self.sh(node, "systemctl reload speculaire").map(drop)
    }

    /// The PID of the node's agent, as the node sees it; `None` when no agent runs.
    ///
    /// # Errors
    ///
    /// When `systemctl` fails.
    pub fn agent_pid(&self, node: &str) -> Result<Option<u32>, Failure> {
        if self.install == Install::DaemonSet {
            return self.pod_pid(node);
        }
        let pid = self.sh(node, "systemctl show -p MainPID --value speculaire")?;
        let pid: u32 = pid.trim().parse().map_err(|e| fail(node, &e))?;
        Ok((pid != 0).then_some(pid))
    }

    /// The node's clock now.
    ///
    /// # Errors
    ///
    /// When `date` fails.
    pub fn clock(&self, node: &str) -> Result<SystemTime, Failure> {
        nanos(node, &self.sh(node, "date +%s%N")?)
    }

    /// The entries of the node's agent logs since `since`, a time of the node's clock taken to the second, or since
    /// they were emptied; oldest first, audit events aside.
    ///
    /// # Errors
    ///
    /// When `journalctl` fails, or an entry does not parse.
    pub fn agent_logs(&self, node: &str, since: Option<SystemTime>) -> Result<Vec<Entry>, Failure> {
        if self.install == Install::DaemonSet {
            return self.pod_logs(node, since, Log::Agent);
        }
        let since = since.map_or_else(String::new, |since| {
            let secs = since
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            format!(" --since @{secs}")
        });
        self.journal(
            node,
            &format!("journalctl -q -t speculaire --no-pager -o json{since}"),
        )
    }

    /// The audit events of the node's agent, oldest first (D37, D173).
    ///
    /// # Errors
    ///
    /// When `journalctl` fails, or an event does not parse.
    pub fn audit(&self, node: &str) -> Result<Vec<Entry>, Failure> {
        if self.install == Install::DaemonSet {
            return self.pod_logs(node, None, Log::Audit);
        }
        self.journal(node, "journalctl -q -t speculaire-audit --no-pager -o json")
    }

    fn journal(&self, node: &str, command: &str) -> Result<Vec<Entry>, Failure> {
        self.sh(node, command)?
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| {
                Entry::from_journal(line).map_err(|e| fail(&format!("the journal of {node}"), &e))
            })
            .collect()
    }

    /// Empties the node's agent logs and restarts the agent, which writes its start entries again: `unit.rs` asserts the
    /// logs hold no warning, and a kill leaves some.
    ///
    /// # Errors
    ///
    /// When the agent is not ready within 120 s.
    pub fn reset_agent(&self, node: &str) -> Result<(), Failure> {
        self.restart_with_empty_logs(node)?;
        self.wait_ready(node)
    }

    /// Stops the node's agent, empties its logs and starts the agent, without waiting for it.
    ///
    /// The agent stops first: one still running may write a warning between the vacuum and its stop, such as a
    /// discovery failing on an upstream the test has just removed. The vacuum keeps an archived file whose last entry
    /// is younger than its limit: at `1s`, the file just rotated, with the agent's last events, could stay.
    ///
    /// # Errors
    ///
    /// When `systemctl` fails to start the agent.
    pub fn restart_with_empty_logs(&self, node: &str) -> Result<(), Failure> {
        self.scrape(node)?;
        if self.install == Install::DaemonSet {
            return self.pod_restart(node, false);
        }
        self.sh(
            node,
            "systemctl stop speculaire; journalctl --rotate && journalctl --vacuum-time=1us; systemctl reset-failed speculaire; systemctl start speculaire",
        )
        .map(drop)
    }

    /// Adds `text` to the node's agent unit as the drop-in `name`, until the guard drops: then the drop-in goes and the
    /// agent restarts without it. The caller restarts the agent to apply it.
    ///
    /// # Errors
    ///
    /// When the file cannot be written or `systemctl daemon-reload` fails.
    pub fn drop_in(&self, node: &str, name: &str, text: &str) -> Result<DropIn<'_>, Failure> {
        self.unit_only(node)?;
        let path = format!("/etc/systemd/system/speculaire.service.d/{name}.conf");
        self.write(node, &path, text)?;
        let guard = DropIn {
            cluster: self,
            node: node.to_owned(),
            path,
        };
        self.sh(node, "systemctl daemon-reload")?;
        Ok(guard)
    }

    /// Runs the agent of [`PREVIOUS`] on the node until the guard drops, with empty logs, and waits until it is ready
    /// (D197, D239). Its config is the node's, plus [`NEWER_TABLE`].
    ///
    /// # Errors
    ///
    /// When the binary cannot be copied from the image to the node, or the agent is not ready within 120 s, or is not
    /// that binary.
    pub fn previous(&self, node: &str) -> Result<Previous<'_>, Failure> {
        self.unit_only(node)?;
        let container = docker(&["create", PREVIOUS])?;
        let container = container.trim();
        let host = std::env::temp_dir().join(format!("speculaire-previous-{container}"));
        let host = host.to_string_lossy();
        let copied = docker(&["cp", &format!("{container}:/usr/bin/speculaire"), &host])
            .and_then(|_| docker(&["cp", &host, &format!("{node}:{PREVIOUS_BINARY}")]));
        let _ = std::fs::remove_file(&*host);
        docker(&["rm", container])?;
        copied?;
        self.sh(
            node,
            &format!(
                "{{ cat {CONFIG}; printf '\\n[{NEWER_TABLE}]\\nkey = 1\\n'; }} >{PREVIOUS_CONFIG}"
            ),
        )?;
        let guard = Previous {
            cluster: self,
            node: node.to_owned(),
        };
        self.write(
            node,
            PREVIOUS_UNIT,
            &format!("[Service]\nExecStart=\nExecStart={PREVIOUS_BINARY} agent --config {PREVIOUS_CONFIG}\n"),
        )?;
        self.sh(node, "systemctl daemon-reload")?;
        self.reset_agent(node)?;
        self.sh(
            node,
            &format!(
                "test \"$(readlink /proc/$(systemctl show -p MainPID --value speculaire)/exe)\" = {PREVIOUS_BINARY}"
            ),
        )?;
        Ok(guard)
    }

    /// Refuses, when the agents are the chart's pods, what only the unit does.
    fn unit_only(&self, node: &str) -> Result<(), Failure> {
        match self.install {
            Install::Unit => Ok(()),
            Install::DaemonSet => Err(fail(node, &"only the unit does this (D208)")),
        }
    }

    /// Waits until the node's agent answers `/readyz`.
    ///
    /// # Errors
    ///
    /// When it does not within 120 s.
    pub fn wait_ready(&self, node: &str) -> Result<(), Failure> {
        let readyz = [
            "curl",
            "-sf",
            "-o",
            "/dev/null",
            "http://127.0.0.1:7482/readyz",
        ];
        // A `docker exec` takes about 50 ms; the chart's pods become ready about 100 ms after they run.
        try_poll(Duration::from_secs(120), Duration::from_millis(100), || {
            Ok(self.exec_output(node, &readyz)?.success.then_some(()))
        })?
        .ok_or_else(|| fail(node, &"the agent is not ready after 120 s"))
    }

    /// Waits until the node's agent streams to every reflector, so that its lookups and announcements reach them all.
    ///
    /// An agent whose dials to a stopped reflector failed waits up to 10 s before the next (D275), then 5 s for the dial:
    /// 90 s covers both on a busy runner.
    ///
    /// # Errors
    ///
    /// When the agent does not answer `/metrics`, or some stream is still down after 90 s.
    pub fn wait_connected(&self, node: &str) -> Result<(), Failure> {
        let series = self
            .reflectors()
            .map(|member| format!("speculaire_reflector_connected{{member=\"{member}\"}}"));
        let mut connected = series.each_ref().map(|_| None);
        try_poll(Duration::from_secs(90), Duration::from_millis(100), || {
            let metrics = self.metrics(node)?;
            connected = series.each_ref().map(|series| metrics.get(series));
            Ok(connected.iter().all(|up| *up == Some(1.0)).then_some(()))
        })?
        .ok_or_else(|| {
            fail(
                node,
                &format!("not streaming to every reflector after 90 s: {connected:?}"),
            )
        })
    }

    /// Runs `command` on the node in the background, and returns each change of the agent's [`STATE`] from before
    /// the command until the agent is registered again after being away, or 30 s, as `<ms since the command> <state>`.
    ///
    /// # Errors
    ///
    /// When the node's command fails.
    pub fn watch(&self, node: &str, command: &str) -> Result<Vec<String>, Failure> {
        // Polled on the node: a registration takes milliseconds, less than an exec from the host.
        let changes = self.sh(
            node,
            &format!(
                "{STATE}
                 last=$(state); echo \"0 $last\"; away=0
                 start=$(date +%s%N); end=$((start + 30000000000))
                 {command} &
                 while [ \"$(date +%s%N)\" -lt \"$end\" ]; do
                     s=$(state)
                     if [ \"$s\" != \"$last\" ]; then echo \"$((($(date +%s%N) - start) / 1000000)) $s\"; last=$s; fi
                     if [ \"$s\" = '200 1' ]; then [ $away = 1 ] && break; else away=1; fi
                     sleep 0.02
                 done
                 wait"
            ),
        )?;
        Ok(changes.lines().map(str::to_owned).collect())
    }

    /// Restarts the node's runtime, waits until it answers again, and returns the agent's changes of state, as
    /// [`Cluster::watch`] does.
    ///
    /// # Errors
    ///
    /// When the node's command fails, or the runtime does not answer within 90 s.
    pub fn restart_runtime(&self, node: &str) -> Result<Vec<String>, Failure> {
        let changes = self.watch(node, &format!("systemctl restart {}", self.runtime.unit()))?;
        self.wait_runtime(node)?;
        Ok(changes)
    }

    /// Runs `speculaire configure` on `node`, and returns once the runtime reads what it wrote.
    ///
    /// The chart's CRI-O nodes watch `registries.conf.d`, and read it 200 ms after its last change
    /// (`server/server.go:51` at CRI-O v1.37.2): `configure` returns before then (D201, D208).
    ///
    /// # Errors
    ///
    /// When `configure` fails, or CRI-O does not read the change within 10 s.
    pub fn configure(&self, node: &str) -> Result<(), Failure> {
        self.exec(node, &["speculaire", "configure"])?;
        if self.runtime != Runtime::Crio || self.install == Install::Unit {
            return Ok(());
        }
        // The time of the last change and of CRI-O's last read, in seconds since the epoch.
        let read = r#"d=/etc/containers/registries.conf.d
            changed=$(stat -c %.9Y "$d" "$d"/*.conf | sort -n | tail -1)
            applied=$(journalctl -u crio -o short-unix --no-pager --since "@${changed%.*}" \
                | grep 'Applied new registry configuration' | tail -1 | cut -d' ' -f1)
            awk -v a="${applied:-0}" -v c="$changed" 'BEGIN { exit !(a > c) }'"#;
        try_poll(Duration::from_secs(10), Duration::from_millis(100), || {
            Ok(self
                .exec_output(node, &["sh", "-c", read])?
                .success
                .then_some(()))
        })?
        .ok_or_else(|| fail(node, &"CRI-O did not read registries.conf.d within 10 s"))
    }

    /// Waits until the node's runtime answers, so that kubelet and the next suite find it.
    ///
    /// # Errors
    ///
    /// When it does not within 90 s.
    pub fn wait_runtime(&self, node: &str) -> Result<(), Failure> {
        let check = match self.runtime {
            Runtime::Containerd => "crictl version",
            Runtime::Crio => "crictl version && crio status config | grep -q nri",
        };
        try_poll(Duration::from_secs(90), Duration::from_millis(500), || {
            Ok(self
                .exec_output(node, &["sh", "-c", check])?
                .success
                .then_some(()))
        })?
        .ok_or_else(|| fail(node, &"the runtime is not back after 90 s"))
    }

    /// Reboots the node: kind takes a restart of the node's container for one, `/run` empties, and systemd starts the
    /// runtime and the kubelet again. Returns once the container runs; the chart's agent's logs are kept, as a restart's
    /// are (D208).
    ///
    /// # Errors
    ///
    /// When `docker restart` fails.
    pub fn reboot(&self, node: &str) -> Result<(), Failure> {
        self.scrape(node)?;
        let reboot = || docker(&["restart", node]).map(drop);
        match self.install {
            Install::Unit => reboot(),
            Install::DaemonSet => self.end(node, reboot).map(drop),
        }
    }

    /// [`Cluster::refused`], then deletes the pod.
    ///
    /// # Errors
    ///
    /// As [`Cluster::refused`], or when the deletion fails.
    pub fn rejected(&self, namespace: &str, pod: &str, reason: &str) -> Result<String, Failure> {
        let message = self.refused(namespace, pod, reason)?;
        self.kubectl(&[
            "delete",
            "pod",
            "-n",
            namespace,
            pod,
            "--now",
            "--timeout=60s",
        ])?;
        Ok(message)
    }

    /// Waits until the creation of `pod`'s container fails with a message that holds `reason`, and returns the message.
    ///
    /// # Errors
    ///
    /// When `kubectl` fails, or no such failure shows within 90 s.
    pub fn refused(&self, namespace: &str, pod: &str, reason: &str) -> Result<String, Failure> {
        let mut state = String::new();
        try_poll(Duration::from_secs(90), Duration::from_millis(500), || {
            state = self.kubectl(&[
                "get",
                "pod",
                "-n",
                namespace,
                pod,
                "-o",
                r#"jsonpath={.status.containerStatuses[0].state.waiting.reason}{"\n"}{.status.containerStatuses[0].state.waiting.message}"#,
            ])?;
            Ok(match state.split_once('\n') {
                Some(("CreateContainerError", message)) if message.contains(reason) => {
                    Some(message.to_owned())
                }
                _ => None,
            })
        })?
        .ok_or_else(|| {
            fail(
                pod,
                &format!("no creation error holding {reason:?}, last {state:?}"),
            )
        })
    }

    /// Puts `tc netem <args>`, such as `delay 200ms` or `loss 100%`, on what leaves the node through kind's network.
    ///
    /// # Errors
    ///
    /// When `tc` fails; the host's kernel needs `sch_netem`.
    pub fn netem(&self, node: &str, args: &str) -> Result<Netem<'_>, Failure> {
        // `replace`: a killed run may have left one.
        self.sh(
            node,
            &format!("tc qdisc replace dev eth0 root netem {args}"),
        )?;
        Ok(Netem {
            cluster: self,
            node: node.to_owned(),
        })
    }

    /// Changes the first byte of the blob the node serves its peers as `digest`, keeping its size.
    ///
    /// # Errors
    ///
    /// When the node holds no such blob.
    pub fn corrupt_blob(&self, node: &str, digest: &Digest) -> Result<(), Failure> {
        let path = self.blob_path(digest);
        // `x`, or `y` when the byte is `x`.
        self.sh(
            node,
            &format!(
                "test -f {path} || {{ echo 'no blob {digest}' >&2; exit 1; }}; c=x; [ \"$(head -c 1 {path})\" != x ] || c=y; printf $c | dd of={path} bs=1 count=1 conv=notrunc 2>/dev/null"
            ),
        )
        .map(drop)
    }

    /// The node's metrics, as its agent serves them now.
    ///
    /// # Errors
    ///
    /// When the agent does not answer.
    pub fn metrics(&self, node: &str) -> Result<Metrics, Failure> {
        self.exec(node, &["curl", "-sf", "http://127.0.0.1:7482/metrics"])
            .map(Metrics)
    }

    /// The value of `series` in the node's metrics, 0 when its agent has not written it.
    ///
    /// # Errors
    ///
    /// When the agent does not answer.
    pub fn metric(&self, node: &str, series: &str) -> Result<f64, Failure> {
        Ok(self.metrics(node)?.get(series).unwrap_or(0.0))
    }

    /// The node's metrics as its agent serves them now in the protobuf exposition, the only one with native histograms
    /// (D34); `None` when the agent does not answer.
    ///
    /// # Errors
    ///
    /// When `docker` cannot start.
    pub fn exposition(&self, node: &str) -> Result<Option<Vec<u8>>, Failure> {
        let mut docker = Command::new("docker");
        docker.args([
            "exec",
            node,
            "curl",
            "-sf",
            "-H",
            &format!("Accept: {PROTOBUF}"),
            "http://127.0.0.1:7482/metrics",
        ]);
        let out = docker.output().map_err(|e| Failure {
            command: format!("{docker:?}"),
            detail: e.to_string(),
        })?;
        Ok(out.status.success().then_some(out.stdout))
    }

    /// Adds the node's metrics in the protobuf exposition to the leg's scrapes, one file each, for the catalog check
    /// (D182); nothing when the agent does not answer or `just e2e-test` named no directory. Each helper that stops the
    /// agent calls it first (D200).
    ///
    /// # Errors
    ///
    /// When `docker` cannot start, or the file cannot be written.
    pub fn scrape(&self, node: &str) -> Result<(), Failure> {
        static SCRAPES: AtomicU64 = AtomicU64::new(0);
        let Some(dir) = &self.scrapes else {
            return Ok(());
        };
        let Some(exposition) = self.exposition(node)? else {
            return Ok(());
        };
        let since = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = dir.join(format!(
            "{node}-{since}-{}.pb",
            SCRAPES.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(dir)
            .and_then(|()| std::fs::write(&path, exposition))
            .map_err(|e| fail(&path.display().to_string(), &e))
    }

    /// The series of the native histogram `name` whose labels include `label`, summed, as the node's agent serves them
    /// now; empty when it has none.
    ///
    /// # Errors
    ///
    /// When the agent does not answer, or its answer does not parse.
    pub fn histogram(
        &self,
        node: &str,
        name: &str,
        label: (&str, &str),
    ) -> Result<Buckets, Failure> {
        let metrics = format!("the metrics of {node}");
        let exposition = self
            .exposition(node)?
            .ok_or_else(|| fail(&metrics, &"the agent does not answer"))?;
        Buckets::parse(&exposition, name, Some(label))
            .map_err(|detail| fail(&metrics, &format!("{detail:#}")))
    }
}

/// The script that removes `images`, each a reference, from the node's runtime, those it holds.
#[must_use]
pub fn rmi(images: &[String]) -> String {
    format!(
        "for image in {}; do crictl rmi $image >/dev/null 2>&1; done; true",
        images.join(" ")
    )
}

/// The time `date +%s%N` printed first on `node`.
fn nanos(node: &str, date: &str) -> Result<SystemTime, Failure> {
    let nanos = date
        .lines()
        .next()
        .and_then(|line| line.trim().parse().ok())
        .ok_or_else(|| fail(node, &format!("no time in {date:?}")))?;
    Ok(SystemTime::UNIX_EPOCH + Duration::from_nanos(nanos))
}

/// Every address of `container`, a node or a registry, on kind's network, in both families: on a dual-stack cluster, a
/// node may resolve a name to either.
///
/// # Errors
///
/// When `docker inspect` fails, or prints an address that does not parse.
pub fn addresses(container: &str) -> Result<Vec<IpAddr>, Failure> {
    docker(&[
        "inspect",
        "-f",
        "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{.GlobalIPv6Address}} {{end}}",
        container,
    ])?
    .split_whitespace()
    .map(|address| {
        address.parse().map_err(|e| {
            fail(
                &format!("the addresses of {container}"),
                &format!("{address:?}: {e}"),
            )
        })
    })
    .collect()
}

/// The rules that reset every TCP connection to `addresses`, on `port` alone when there is one.
fn rejections(addresses: &[IpAddr], port: Option<u16>) -> Vec<(&'static str, String)> {
    let port = port
        .map(|port| format!(" --dport {port}"))
        .unwrap_or_default();
    addresses
        .iter()
        .map(|address| {
            let tables = if address.is_ipv6() {
                "ip6tables"
            } else {
                "iptables"
            };
            let rule =
                format!("OUTPUT -d {address} -p tcp{port} -j REJECT --reject-with tcp-reset");
            (tables, rule)
        })
        .collect()
}

/// The `iptables` rules this inserted on a node, each with its command (`iptables` or `ip6tables`), deleted when this
/// drops.
pub struct Rules<'a> {
    cluster: &'a Cluster,
    node: String,
    inserted: Vec<(&'static str, String)>,
}

impl<'a> Rules<'a> {
    /// Inserts each rule the node does not have yet.
    pub(crate) fn insert(
        cluster: &'a Cluster,
        node: &str,
        rules: Vec<(&'static str, String)>,
    ) -> Result<Self, Failure> {
        let mut guard = Self {
            cluster,
            node: node.to_owned(),
            inserted: Vec::new(),
        };
        // A rule the node has belongs to another guard, or to the setup: this one must not delete it.
        for (tables, rule) in rules {
            if guard.run(tables, "-C", &rule).is_err() {
                guard.run(tables, "-I", &rule)?;
                guard.inserted.push((tables, rule));
            }
        }
        Ok(guard)
    }

    /// Checks (`-C`), inserts (`-I`) or deletes (`-D`) `rule`.
    fn run(&self, tables: &str, command: &str, rule: &str) -> Result<String, Failure> {
        self.cluster
            .sh(&self.node, &format!("{tables} -w {command} {rule}"))
    }
}

impl Drop for Rules<'_> {
    fn drop(&mut self) {
        let deleted = self
            .inserted
            .iter()
            .map(|(tables, rule)| self.run(tables, "-D", rule).map(drop));
        crate::cleanup(&self.node, deleted);
    }
}

/// A `tc netem` qdisc on a node, removed when this drops.
pub struct Netem<'a> {
    cluster: &'a Cluster,
    node: String,
}

impl Netem<'_> {
    /// Replaces the qdisc's `args`, such as a rate with `loss 100%`, in one step.
    ///
    /// # Errors
    ///
    /// When `tc` fails.
    pub fn change(&self, args: &str) -> Result<(), Failure> {
        self.cluster
            .sh(
                &self.node,
                &format!("tc qdisc replace dev eth0 root netem {args}"),
            )
            .map(drop)
    }
}

impl Drop for Netem<'_> {
    fn drop(&mut self) {
        let deleted = self.cluster.sh(&self.node, "tc qdisc del dev eth0 root");
        crate::cleanup(&self.node, [deleted.map(drop)]);
    }
}

/// [`PREVIOUS`]'s agent on a node; when this drops, the agent under test runs again with empty logs. Nothing scrapes
/// the previous agent: D182's checks are of the agent under test.
pub struct Previous<'a> {
    cluster: &'a Cluster,
    node: String,
}

impl Drop for Previous<'_> {
    fn drop(&mut self) {
        let removed = self.cluster.sh(
            &self.node,
            &format!("systemctl stop speculaire; rm -f {PREVIOUS_UNIT}; systemctl daemon-reload"),
        );
        let reset = self.cluster.reset_agent(&self.node);
        crate::cleanup(&self.node, [removed.map(drop), reset]);
    }
}

/// A drop-in of a node's agent unit, removed when this drops, and the agent restarted without it.
pub struct DropIn<'a> {
    cluster: &'a Cluster,
    node: String,
    path: String,
}

impl Drop for DropIn<'_> {
    fn drop(&mut self) {
        let removed = self.cluster.sh(
            &self.node,
            &format!("rm -f {}; systemctl daemon-reload", self.path),
        );
        let restarted = self.cluster.restart_agent(&self.node);
        let ready = self.cluster.wait_ready(&self.node);
        crate::cleanup(&self.node, [removed.map(drop), restarted, ready]);
    }
}

/// A node's agent config, saved by [`Cluster::config_edit`] and put back when this drops, also when a test panics. Putting
/// the agent in step with the file, by a reload or a restart, is left to the test, after the drop.
pub struct ConfigEdit {
    cluster: Cluster,
    node: String,
    suffix: &'static str,
}

impl Cluster {
    /// Saves the agent config of `node`, for the returned guard to put back.
    ///
    /// # Errors
    ///
    /// When the config cannot be copied.
    pub fn config_edit(&self, node: &str) -> Result<ConfigEdit, Failure> {
        self.config_edit_as(node, "e2e")
    }

    /// [`Self::config_edit`] with the copy at [`CONFIG`]`.<suffix>`: two guards of one node need a suffix each, and the
    /// later drops first.
    ///
    /// # Errors
    ///
    /// When the config cannot be copied.
    pub fn config_edit_as(&self, node: &str, suffix: &'static str) -> Result<ConfigEdit, Failure> {
        let edit = ConfigEdit {
            cluster: self.clone(),
            node: node.to_owned(),
            suffix,
        };
        // A killed run may have left its copy: that one is the config to put back.
        edit.restore()?;
        self.sh(node, &format!("cp {CONFIG} {CONFIG}.{suffix}"))?;
        Ok(edit)
    }
}

impl ConfigEdit {
    /// Puts the config back now, for a guard that then reloads the agent; the drop finds nothing left to do.
    ///
    /// # Errors
    ///
    /// When the copy cannot be moved.
    pub fn restore(&self) -> Result<(), Failure> {
        let saved = format!("{CONFIG}.{}", self.suffix);
        self.cluster
            .sh(
                &self.node,
                &format!("test ! -f {saved} || mv {saved} {CONFIG}"),
            )
            .map(drop)
    }

    /// Applies each `sed` script to the config.
    ///
    /// # Errors
    ///
    /// When a script changes nothing, as one that no longer matches the reference config.
    pub fn sed(&self, scripts: &[&str]) -> Result<(), Failure> {
        for script in scripts {
            self.cluster.sh(
                &self.node,
                &format!(
                    "new=$(sed '{script}' {CONFIG}) && [ \"$new\" != \"$(cat {CONFIG})\" ] \
                     || {{ echo 'the sed script changes nothing: {script}' >&2; exit 1; }}
                     sed -i '{script}' {CONFIG}"
                ),
            )?;
        }
        Ok(())
    }
}

impl Drop for ConfigEdit {
    fn drop(&mut self) {
        crate::cleanup(&self.node, [self.restore()]);
    }
}

/// What an agent's `/metrics` answered, in the Prometheus text format.
pub struct Metrics(pub(crate) String);

impl Metrics {
    /// The value of `series`, written as the agent writes it, such as
    /// `speculaire_mirror_requests_total{kind="blob",result="served"}`; `None` when the agent has not written it.
    #[must_use]
    pub fn get(&self, series: &str) -> Option<f64> {
        self.0.lines().find_map(|line| {
            let (name, value) = line.rsplit_once(' ')?;
            (name == series).then(|| value.parse().ok()).flatten()
        })
    }

    /// The sum of metric `name`'s series whose labels hold each of `labels`, such as `result="ok"`; 0 when there is
    /// none.
    #[must_use]
    pub fn sum(&self, name: &str, labels: &[&str]) -> f64 {
        self.0
            .lines()
            .filter_map(|line| {
                let (series, value) = line.rsplit_once(' ')?;
                let labelled = series.strip_prefix(name)?;
                let matches = (labelled.is_empty() || labelled.starts_with('{'))
                    && labels.iter().all(|label| labelled.contains(label));
                matches.then(|| value.parse::<f64>().ok()).flatten()
            })
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::Metrics;

    #[test]
    fn a_sum_counts_the_series_of_its_metric_that_hold_every_label() {
        let metrics = Metrics(
            "# TYPE a_total counter\n\
             a_total{result=\"ok\",kind=\"blob\"} 2\n\
             a_total{result=\"ok\",kind=\"manifest\"} 3\n\
             a_total{result=\"failed\"} 5\n\
             a_total_more{result=\"ok\"} 7\n"
                .to_owned(),
        );
        assert_eq!(metrics.sum("a_total", &[r#"result="ok""#]), 5.0);
        assert_eq!(metrics.sum("a_total", &[]), 10.0);
        assert_eq!(metrics.sum("b_total", &[]), 0.0);
    }

    /// Every `.rs` file under `dir`.
    fn sources(dir: &Path, into: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).expect("the e2e crate's directories read") {
            let path = entry.expect("the e2e crate's directories read").path();
            if path.is_dir() {
                sources(&path, into);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                into.push(path);
            }
        }
    }

    /// Outside these helpers and the suites of the unit itself, `systemctl` and `journalctl` act on the runtime only, on
    /// lines that name it (D200): an agent run as a `DaemonSet` has no unit.
    #[test]
    fn the_suites_act_on_the_agent_only_through_the_node_helpers() {
        const SYSTEMD_ONLY: [&str; 6] = [
            "src/node.rs",
            "tests/operations.rs",
            "tests/preflight.rs",
            "tests/unit.rs",
            "tests/unit_reload.rs",
            "tests/unit_restart.rs",
        ];
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        sources(&root.join("src"), &mut files);
        sources(&root.join("tests"), &mut files);
        let mut found = Vec::new();
        for path in files {
            let name = path
                .strip_prefix(root)
                .expect("under the crate")
                .to_string_lossy()
                .replace('\\', "/");
            if SYSTEMD_ONLY.contains(&name.as_str()) {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("the source reads");
            for (number, line) in text.lines().enumerate() {
                let systemd = line.contains("systemctl") || line.contains("journalctl");
                let runtime = ["crio", "{unit}", ".unit()"]
                    .iter()
                    .any(|named| line.contains(named));
                if systemd && !runtime {
                    found.push(format!("{name}:{}: {}", number + 1, line.trim()));
                }
            }
        }
        assert!(
            found.is_empty(),
            "use the node helpers:\n{}",
            found.join("\n")
        );
    }
}
