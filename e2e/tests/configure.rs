// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `speculaire configure`, `unconfigure` and `check-config` on the nodes (D32, D55, D56, D64, D66).
//!
//! `just e2e-up` ran `configure` on every node before it started the agent. These tests change a worker's runtime
//! config and put it back, so they run one at a time.
#![expect(
    clippy::unwrap_used,
    reason = "the helpers of a test fail it by panicking"
)]

use std::time::Duration;

use e2e::node::MIRROR_DIR;
use e2e::upstream::Kind;
use e2e::{Cluster, Runtime, until};

const CONTAINERD_SOCKET: &str = "/run/containerd/containerd.sock";
const CRIO_SOCKET: &str = "/var/run/crio/crio.sock";
/// An image no other suite pulls, so that a pull really pulls.
const IMAGE: &str = "docker.io/library/busybox:1.36.1";

/// The directories `configure` writes in, for the node's runtime.
fn directories(cluster: &Cluster) -> String {
    match cluster.runtime() {
        Runtime::Containerd => format!("/etc/containerd/certs.d {MIRROR_DIR}"),
        Runtime::Crio => {
            format!("/etc/containers/registries.conf.d /etc/containers/certs.d {MIRROR_DIR}")
        }
    }
}

/// Every file `configure` writes, with its mode and SHA-256.
fn state(cluster: &Cluster, node: &str) -> String {
    cluster
        .sh(
            node,
            &format!(
                "find {} -type f | sort | while read -r f; do echo \"$(stat -c '%a %n' \"$f\") $(sha256sum < \"$f\")\"; done",
                directories(cluster)
            ),
        )
        .unwrap()
}

/// How long the runtime takes at most to come back after a change.
const BACK: Duration = Duration::from_secs(90);

/// The three commands against a node, with what each wrote to stderr; each must have failed.
fn refusals(cluster: &Cluster, node: &str) -> Vec<String> {
    ["configure", "unconfigure", "check-config"]
        .into_iter()
        .map(|command| {
            let out = cluster.exec_output(node, &["speculaire", command]).unwrap();
            assert!(!out.success, "{node}: {command} went on: {out:?}");
            out.stderr
        })
        .collect()
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn configure_ran_before_the_agent_and_a_second_run_changes_nothing() {
    let cluster = Cluster::from_env();
    for node in cluster.nodes().unwrap() {
        let node = node.name;
        let before = state(&cluster, &node);
        let wanted: &[&str] = match cluster.runtime() {
            Runtime::Containerd => &["/etc/containerd/certs.d/_default/hosts.toml"],
            Runtime::Crio => &[
                "/etc/containers/registries.conf.d/99-speculaire.conf",
                "/etc/containers/certs.d/127.0.0.1:7480/ca.crt",
                "/etc/containers/certs.d/127.0.0.1:7480/client.cert",
                "/etc/containers/certs.d/127.0.0.1:7480/client.key",
            ],
        };
        for file in wanted.iter().chain(&[
            "/var/lib/speculaire/mirror/ca.crt",
            "/var/lib/speculaire/mirror/server.crt",
        ]) {
            assert!(before.contains(file), "{node}: no {file} in\n{before}");
        }
        // A key ends at 0600, whoever else could read the directory (D55).
        for key in ["server.key", "client.pem"] {
            let mode = cluster
                .sh(&node, &format!("stat -c %a {MIRROR_DIR}/{key}"))
                .unwrap();
            assert_eq!(mode.trim(), "600", "{node}: {key}");
        }
        let out = cluster.exec(&node, &["speculaire", "configure"]).unwrap();
        assert_eq!(out, "", "{node}: a second run reported changes");
        assert_eq!(state(&cluster, &node), before, "{node}");
    }
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn crio_applied_the_new_registry_configuration() {
    let cluster = Cluster::from_env();
    if cluster.runtime() != Runtime::Crio {
        e2e::skip!("not CRI-O");
    }
    for node in cluster.nodes().unwrap() {
        let logged = cluster
            .sh(
                &node.name,
                "journalctl -u crio --no-pager | grep -c 'Applied new registry configuration' || true",
            )
            .unwrap();
        assert!(
            logged.trim() != "0",
            "{}: CRI-O never reloaded its registries",
            node.name
        );
    }
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn check_config_passes_and_names_the_file_that_lacks_the_entry() {
    let cluster = Cluster::from_env();
    let node = cluster.first_worker();
    let check = || {
        cluster
            .exec_output(&node, &["speculaire", "check-config"])
            .unwrap()
    };
    let ok = check();
    assert!(ok.success, "{ok:?}");

    let (file, damage, repair) = match cluster.runtime() {
        Runtime::Containerd => (
            "/etc/containerd/certs.d/_default/hosts.toml",
            "rm /etc/containerd/certs.d/_default/hosts.toml".to_owned(),
            "true".to_owned(),
        ),
        Runtime::Crio => (
            "/etc/containers/registries.conf.d/99-speculaire.conf",
            // A file that loads after the drop-in replaces its entry for docker.io (D66).
            "printf '[[registry]]\\nprefix = \"docker.io\"\\nlocation = \"docker.io\"\\n' > /etc/containers/registries.conf.d/999-admin.conf"
                .to_owned(),
            "rm -f /etc/containers/registries.conf.d/999-admin.conf".to_owned(),
        ),
    };
    cluster.sh(&node, &damage).unwrap();
    let bad = check();
    cluster.sh(&node, &repair).unwrap();
    assert!(!bad.success, "{bad:?}");
    assert!(bad.stderr.contains(file), "{}", bad.stderr);
    if cluster.runtime() == Runtime::Containerd {
        assert!(
            cluster
                .exec(&node, &["speculaire", "configure"])
                .unwrap()
                .contains(file)
        );
    }
    assert!(check().success);

    if cluster.runtime() == Runtime::Crio {
        // Without the drop-in at all.
        cluster.sh(&node, &format!("rm {file}")).unwrap();
        let bad = check();
        cluster.exec(&node, &["speculaire", "configure"]).unwrap();
        assert!(!bad.success && bad.stderr.contains(file), "{bad:?}");
        assert!(check().success);
    }
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn unconfigure_refuses_while_the_plugin_is_required() {
    let cluster = Cluster::from_env();
    let node = cluster.second_worker();
    let before = state(&cluster, &node);

    // The runtime requires the plugin: unconfigure stops, and changes nothing.
    let (require, unrequire, key) = match cluster.runtime() {
        Runtime::Containerd => (
            "cp /etc/containerd/config.toml /tmp/config.toml.orig && printf '\\n[plugins.\"io.containerd.nri.v1.nri\".default_validator]\\n  enable = true\\n  required_plugins = [\"speculaire\"]\\n' >> /etc/containerd/config.toml",
            "cp /tmp/config.toml.orig /etc/containerd/config.toml",
            "required_plugins",
        ),
        Runtime::Crio => (
            "printf '[crio.nri.default_validator]\\nnri_enable_default_validator = true\\nnri_validator_required_plugins = [\"speculaire\"]\\n' > /etc/crio/crio.conf.d/90-required.conf && systemctl restart crio",
            "rm /etc/crio/crio.conf.d/90-required.conf && systemctl restart crio",
            "nri_validator_required_plugins",
        ),
    };
    cluster.sh(&node, require).unwrap();
    cluster.wait_runtime(&node).unwrap();
    let refused = cluster
        .exec_output(&node, &["speculaire", "unconfigure"])
        .unwrap();
    let during = state(&cluster, &node);
    cluster.sh(&node, unrequire).unwrap();
    cluster.wait_runtime(&node).unwrap();
    assert!(
        !refused.success && refused.stderr.contains(key),
        "{refused:?}"
    );
    assert_eq!(during, before, "a refused unconfigure removed something");
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn check_config_refuses_the_default_gate_wait_against_crios_500ms_request_timeout() {
    let cluster = Cluster::from_env();
    if cluster.runtime() != Runtime::Crio {
        e2e::skip!("not CRI-O");
    }
    let node = cluster.second_worker();
    // CRI-O reads its NRI settings at start only.
    cluster
        .sh(
            &node,
            "printf '[crio.nri]\\nnri_plugin_request_timeout = \"500ms\"\\n' > /etc/crio/crio.conf.d/90-timeout.conf && systemctl restart crio",
        )
        .unwrap();
    cluster.wait_runtime(&node).unwrap();
    let check = cluster
        .exec_output(&node, &["speculaire", "check-config"])
        .unwrap();
    cluster
        .sh(
            &node,
            "rm /etc/crio/crio.conf.d/90-timeout.conf && systemctl restart crio",
        )
        .unwrap();
    cluster.wait_runtime(&node).unwrap();
    assert!(
        !check.success
            && check.stderr.contains(&format!(
                "{CRIO_SOCKET}: `gate.wait = 0.3 s` is not below half of `nri_plugin_request_timeout = 500ms` in [crio.nri]"
            )),
        "{check:?}"
    );
}

/// How many times CRI-O applied a new registry config since the node booted.
fn registry_reloads(cluster: &Cluster, node: &str) -> usize {
    cluster
        .sh(
            node,
            "journalctl -u crio --no-pager | grep -c 'Applied new registry configuration' || true",
        )
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// The manifest requests that reached the node's mirror, whatever it answered.
fn manifest_requests(cluster: &Cluster, node: &str) -> f64 {
    let metrics = cluster.metrics(node).unwrap();
    ["served", "fall_through", "refused", "error"]
        .iter()
        .filter_map(|result| {
            metrics.get(&format!(
                r#"speculaire_mirror_requests_total{{kind="manifest",result="{result}"}}"#
            ))
        })
        .sum()
}

/// `speculaire <command>` with an empty `PATH`: as in a pod, it finds no systemd tool.
fn without_path(cluster: &Cluster, node: &str, command: &str) -> e2e::Output {
    cluster
        .exec_output(
            node,
            &["env", "PATH=/nonexistent", "/usr/bin/speculaire", command],
        )
        .unwrap()
}

/// D201: with `auto_reload_registries = true`, CRI-O reads the drop-in that `configure` writes, with no systemd tool.
#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn crio_watching_registries_conf_d_needs_no_systemctl() {
    let cluster = Cluster::from_env();
    // The chart's CRI-O nodes watch `registries.conf.d` throughout, which their init containers' `configure` needs
    // (D208).
    if cluster.runtime() != Runtime::Crio || !cluster.has_unit() {
        e2e::skip!("not CRI-O run as a unit");
    }
    let node = cluster.first_worker();
    let dropin = "/etc/containers/registries.conf.d/99-speculaire.conf";
    // CRI-O reads its own config at start only.
    let restart = |script: &str, auto_reload: bool| {
        cluster
            .sh(&node, &format!("{script} && systemctl restart crio"))
            .unwrap();
        let want = format!("auto_reload_registries = {auto_reload}");
        until(
            BACK,
            || "CRI-O is not back".into(),
            || {
                cluster
                    .exec_output(
                        &node,
                        &[
                            "sh",
                            "-c",
                            &format!("crictl version && crio status config | grep -q '{want}'"),
                        ],
                    )
                    .is_ok_and(|o| o.success)
            },
        );
    };
    let reloaded_after = |before: usize| {
        until(
            BACK,
            || "CRI-O did not apply the registry config".into(),
            || registry_reloads(&cluster, &node) > before,
        );
    };
    restart(
        "printf '[crio.image]\\nauto_reload_registries = true\\n' > /etc/crio/crio.conf.d/90-auto-reload.conf",
        true,
    );
    let check = without_path(&cluster, &node, "check-config");
    // So that `configure` writes the drop-in, and only CRI-O's watcher can make CRI-O read it.
    let before = registry_reloads(&cluster, &node);
    cluster.sh(&node, &format!("rm {dropin}")).unwrap();
    reloaded_after(before);
    let before = registry_reloads(&cluster, &node);
    let configure = without_path(&cluster, &node, "configure");
    if configure.success {
        reloaded_after(before);
    }
    cluster
        .sh(&node, &format!("crictl rmi {IMAGE} >/dev/null 2>&1; true"))
        .unwrap();
    let requests = manifest_requests(&cluster, &node);
    let pull = cluster
        .exec_output(&node, &["crictl", "pull", IMAGE])
        .unwrap();
    let through_mirror = manifest_requests(&cluster, &node) - requests;
    cluster
        .sh(&node, &format!("crictl rmi {IMAGE}; true"))
        .unwrap();
    restart("rm /etc/crio/crio.conf.d/90-auto-reload.conf", false);
    let refused = without_path(&cluster, &node, "configure");
    cluster.exec(&node, &["speculaire", "configure"]).unwrap();

    assert!(
        check.success
            && check
                .stdout
                .contains("reload: CRI-O reads `registries.conf.d` when a file in it changes"),
        "{check:?}"
    );
    assert!(configure.success, "{configure:?}");
    assert!(pull.success, "{pull:?}");
    assert!(
        through_mirror >= 1.0,
        "the pull after configure sent the mirror no manifest request"
    );
    assert!(
        !refused.success
            && refused
                .stderr
                .contains("set `auto_reload_registries = true` under `[crio.image]`"),
        "{refused:?}"
    );
    assert!(
        cluster
            .exec_output(&node, &["speculaire", "check-config"])
            .unwrap()
            .success
    );
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn unconfigure_removes_only_its_own_and_pulls_still_work() {
    let cluster = Cluster::from_env();
    let node = cluster.second_worker();
    let before = state(&cluster, &node);

    // An admin's own file, edited after `configure`, survives; the certificates and our entries go; pulls work. On
    // containerd, the admin's file is the node image's Docker Hub mirrors (D120), which the edit leaves in place.
    let (admin_file, admin_seed, edit, admin_restore) = match cluster.runtime() {
        Runtime::Containerd => (
            "/etc/containerd/certs.d/docker.io/hosts.toml",
            "true",
            "printf '# edited by the admin after configure\\n' >> /etc/containerd/certs.d/docker.io/hosts.toml",
            "sed -i '/^# edited by the admin after configure$/d' /etc/containerd/certs.d/docker.io/hosts.toml",
        ),
        Runtime::Crio => (
            "/etc/containers/registries.conf.d/50-admin.conf",
            "printf '# the admin\\n' > /etc/containers/registries.conf.d/50-admin.conf",
            "printf '# edited by the admin after configure\\n' >> /etc/containers/registries.conf.d/50-admin.conf",
            "rm -f /etc/containers/registries.conf.d/50-admin.conf",
        ),
    };
    cluster.sh(&node, admin_seed).unwrap();
    cluster.exec(&node, &["speculaire", "configure"]).unwrap();
    let configured = cluster.sh(&node, &format!("cat {admin_file}")).unwrap();
    if cluster.runtime() == Runtime::Containerd {
        assert!(configured.contains("speculaire configure"), "{configured}");
    }
    cluster.sh(&node, edit).unwrap();
    let out = cluster.exec(&node, &["speculaire", "unconfigure"]).unwrap();
    let kept = cluster.sh(&node, &format!("cat {admin_file}")).unwrap();
    let left = cluster
        .sh(
            &node,
            &format!("find {} -type f 2>/dev/null | sort", directories(&cluster)),
        )
        .unwrap();
    let mirror_dir = cluster
        .sh(&node, &format!("ls {MIRROR_DIR} 2>&1 || true"))
        .unwrap();
    let pull = cluster
        .exec_output(&node, &["crictl", "pull", IMAGE])
        .unwrap();
    cluster
        .sh(&node, &format!("crictl rmi {IMAGE}; {admin_restore}; true"))
        .unwrap();
    cluster.exec(&node, &["speculaire", "configure"]).unwrap();
    assert!(out.contains("removed"), "{out}");
    assert!(
        kept.contains("edited by the admin after configure") && !kept.contains("speculaire"),
        "{kept}"
    );
    // The harness's entries for its upstreams are named after the cluster, `speculaire-...` (D94, D112).
    let upstreams = Kind::ALL.map(|kind| cluster.upstream(kind));
    let harness = |file: &str| upstreams.iter().any(|u| file.contains(u.address()));
    assert!(
        !left
            .lines()
            .any(|f| f.contains("speculaire") && !harness(f)),
        "unconfigure left {left}"
    );
    assert!(!mirror_dir.contains("ca.crt"), "{mirror_dir}");
    assert!(pull.success, "a pull failed after unconfigure: {pull:?}");

    // `configure` puts it all back.
    assert_eq!(
        state(&cluster, &node).lines().count(),
        before.lines().count()
    );
    assert!(
        cluster
            .exec_output(&node, &["speculaire", "check-config"])
            .unwrap()
            .success
    );
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn with_neither_runtime_socket_or_both_all_three_commands_refuse_naming_both() {
    let cluster = Cluster::from_env();
    let node = cluster.first_worker();
    let (socket, other) = match cluster.runtime() {
        Runtime::Containerd => (CONTAINERD_SOCKET, CRIO_SOCKET),
        Runtime::Crio => (CRIO_SOCKET, CONTAINERD_SOCKET),
    };

    // Neither: the runtime's socket is moved aside for the moment the commands take.
    let aside = format!("{socket}.aside");
    cluster.sh(&node, &format!("mv {socket} {aside}")).unwrap();
    let neither = std::panic::catch_unwind(|| refusals(&cluster, &node));
    cluster.sh(&node, &format!("mv {aside} {socket}")).unwrap();
    // Both: a socket where the other runtime's would be.
    cluster
        .sh(&node, &format!("mkdir -p $(dirname {other})"))
        .unwrap();
    cluster
        .exec_output(
            &node,
            &[
                "sh",
                "-c",
                &format!("systemd-socket-activate -l {other} sleep 30 > /dev/null 2>&1 &"),
            ],
        )
        .unwrap();
    until(
        BACK,
        || "the other socket is not there".into(),
        || {
            cluster
                .exec_output(&node, &["test", "-S", other])
                .is_ok_and(|o| o.success)
        },
    );
    let both = std::panic::catch_unwind(|| refusals(&cluster, &node));
    cluster
        .sh(
            &node,
            // `-f`: a process name is cut to 15 bytes; `[s]` keeps the pattern from matching this shell.
            &format!("pkill -f '[s]ystemd-socket-activate'; rm -f {other}; true"),
        )
        .unwrap();

    for stderr in neither.unwrap().into_iter().chain(both.unwrap()) {
        assert!(
            stderr.contains(CONTAINERD_SOCKET) && stderr.contains(CRIO_SOCKET),
            "{stderr}"
        );
    }
    assert!(
        cluster
            .exec_output(&node, &["speculaire", "check-config"])
            .unwrap()
            .success
    );
}
