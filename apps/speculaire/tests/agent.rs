// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `speculaire agent` as a process: startup, reloads, logs, `/metrics` and shutdown (D30, D34, D37, D42, D45).
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "the helpers of a test fail it by panicking"
)]

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use secrecy::ExposeSecret as _;
use speculaire_fake_runtime::{Answers, Fake};
use speculaire_oci::reference::Reference;
use speculaire_pki::mirror::{Mirror, Part};
use speculaire_pki::node::Credentials;
use speculaire_pki::testing::Cluster;
use speculaire_reflect::push::PrewarmList;
use speculaire_reflect::{Member, PushError, Pushes, Reflector, Settings};
use speculaire_verify::TrustRoot;

const WAIT: Duration = Duration::from_secs(10);
/// Port 0: the kernel picks a port no one holds, and the agent names it once bound.
const ANY_PORT: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
/// The agent's config reload line; a bare `config reloaded` also matches the registry config's.
const RELOADED: &str = r#""message":"config reloaded""#;
const PROTOBUF: &str =
    "application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited";

/// The node under test: a fake containerd and its NRI on sockets, and containerd's config in a directory of its own,
/// so that the agent runs where there is no runtime, as on the CI runner and on macOS (D86, D168).
struct Node {
    dir: tempfile::TempDir,
    fake: Fake,
    _nri: Fake,
}

impl Node {
    /// containerd 2.4.2, with no `config.toml`: it runs on its defaults.
    fn healthy() -> Self {
        Self::new(Answers::containerd("v2.4.2"), None)
    }

    /// A fake that answers `answers`, and `containerd_config` as `config.toml` when there is one, with `@DIR@` for the
    /// directory of the node.
    fn new(answers: Answers, containerd_config: Option<&str>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let fake = Fake::start(&dir.path().join("containerd.sock"), answers.clone()).unwrap();
        let nri = Fake::start_nri(&dir.path().join("nri.sock"), answers).unwrap();
        if let Some(text) = containerd_config {
            let text = text.replace("@DIR@", &dir.path().display().to_string());
            std::fs::write(dir.path().join("config.toml"), text).unwrap();
        }
        Self {
            dir,
            fake,
            _nri: nri,
        }
    }

    /// The `[runtime]` and `[nri]` tables naming this node's files, CRI-O having none, and the `[artifacts]` table
    /// keeping the artifact store in the node's directory.
    fn table(&self) -> String {
        let dir = self.dir.path().display();
        format!(
            "[runtime]\ncontainerd_socket = \"{dir}/containerd.sock\"\ncontainerd_config = \"{dir}/config.toml\"\ncrio_socket = \"{dir}/crio.sock\"\n[nri]\nsocket = \"{dir}/nri.sock\"\n[artifacts]\ndirectory = \"{dir}/artifacts\"\n"
        )
    }
}

/// A running `speculaire agent`, killed on drop.
struct Agent {
    child: Child,
    /// The port its status listener got.
    port: u16,
    config: PathBuf,
    node: Node,
    stderr: Stderr,
}

impl Agent {
    /// Starts the agent with `extra` appended to its config, and waits until it is ready.
    fn start(extra: &str) -> Self {
        Self::start_with_env(extra, &[])
    }

    /// As [`Agent::start`], with `env` added to the agent's environment.
    fn start_with_env(extra: &str, env: &[(&str, &str)]) -> Self {
        let agent = Self::spawn(extra, env);
        wait_until(|| get(agent.port, "/readyz", "").is_some_and(|r| r.status == 200));
        agent
    }

    fn spawn(extra: &str, env: &[(&str, &str)]) -> Self {
        Self::spawn_on(Node::healthy(), extra, env)
    }

    /// Spawns the agent on `node`, every listener on port 0, and returns once its status listener is open: a port the
    /// test picked could be taken by another test before the agent binds it.
    fn spawn_on(node: Node, extra: &str, env: &[(&str, &str)]) -> Self {
        let config = scratch_file();
        write_config(&config, &node, extra);
        let mut child = Command::new(env!("CARGO_BIN_EXE_speculaire"))
            .args(["agent", "--config"])
            .arg(&config)
            .envs(env.iter().copied())
            .env_remove("JOURNAL_STREAM")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (send, stderr) = channel();
        let pipe = child.stderr.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        let mut stderr = Stderr {
            lines: stderr,
            seen: Vec::new(),
            read: 0,
        };
        let port = stderr.address("status listener open").port();
        Self {
            child,
            port,
            config,
            node,
            stderr,
        }
    }

    fn rewrite(&self, extra: &str) {
        write_config(&self.config, &self.node, extra);
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .arg(format!("-{name}"))
            .arg(self.child.id().to_string())
            .status()
            .unwrap();
        assert!(status.success(), "kill -{name}");
    }

    /// Waits for a stderr line, after the last one this returned, containing every needle, and returns it.
    fn line(&mut self, needles: &[&str]) -> String {
        self.stderr.line(needles)
    }

    /// The address a listener got, from the `info` line that says it opened: `mirror open`, `reflector open`.
    fn address(&mut self, message: &str) -> SocketAddr {
        self.stderr.address(message)
    }

    /// Sends SIGTERM and returns the exit status and every stderr line.
    fn stop(mut self) -> (ExitStatus, Vec<String>) {
        self.signal("TERM");
        let status = wait_exit(&mut self.child);
        let mut lines = std::mem::take(&mut self.stderr.seen);
        lines.extend(self.stderr.lines.try_iter());
        (status, lines)
    }

    fn get(&self, path: &str, accept: &str) -> Response {
        get(self.port, path, accept).expect("the status listener answers")
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        // The test already failed or the agent already exited; either way only cleanup is left.
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.config);
    }
}

/// The agent's stderr, line by line.
struct Stderr {
    lines: Receiver<String>,
    /// Every line received so far.
    seen: Vec<String>,
    /// How many lines of `seen` [`Stderr::line`] has passed.
    read: usize,
}

impl Stderr {
    /// The index in `seen` of the first line from `from` on that contains every needle, waiting up to `WAIT` for it.
    fn find(&mut self, from: usize, needles: &[&str]) -> usize {
        let deadline = Instant::now() + WAIT;
        let mut at = from;
        loop {
            while let Some(line) = self.seen.get(at) {
                if needles.iter().all(|n| line.contains(n)) {
                    return at;
                }
                at += 1;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => self.seen.push(line),
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
                    panic!("no stderr line with {needles:?}; saw {:#?}", self.seen)
                }
            }
        }
    }

    fn line(&mut self, needles: &[&str]) -> String {
        let at = self.find(self.read, needles);
        self.read = at + 1;
        self.seen[at].clone()
    }

    /// The `address` field of the line whose message is `message`, wherever it is: it leaves [`Stderr::line`] be.
    fn address(&mut self, message: &str) -> SocketAddr {
        let at = self.find(0, &[&format!(r#""message":"{message}""#)]);
        let line = &self.seen[at];
        let (_, rest) = line
            .split_once(r#""address":""#)
            .unwrap_or_else(|| panic!("no address in {line}"));
        rest.split('"').next().unwrap().parse().unwrap()
    }
}

/// The socket systemd listens on for a `Type=notify` unit, named by `NOTIFY_SOCKET` (D69).
struct Notifications {
    socket: UnixDatagram,
    path: PathBuf,
}

impl Notifications {
    fn bind() -> Self {
        let path = scratch_file().with_extension("sock");
        let socket = UnixDatagram::bind(&path).unwrap();
        socket.set_read_timeout(Some(WAIT)).unwrap();
        Self { socket, path }
    }

    fn path(&self) -> &str {
        self.path.to_str().unwrap()
    }

    /// The next message, waiting up to `WAIT`.
    fn next(&self) -> String {
        let mut message = [0; 64];
        let len = self.socket.recv(&mut message).expect("a notification");
        String::from_utf8(message[..len].to_vec()).unwrap()
    }
}

impl Drop for Notifications {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

struct Response {
    status: u16,
    content_type: String,
    body: Vec<u8>,
}

impl Response {
    fn text(&self) -> String {
        String::from_utf8(self.body.clone()).unwrap()
    }
}

fn scratch_file() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "speculaire-agent-test-{}-{n}.toml",
        std::process::id()
    ))
}

/// The mirror's certificates, made once: `configure` makes them on a node (D82); these tests do not run as root.
fn mirror_certificates() -> &'static Path {
    static DIRECTORY: OnceLock<PathBuf> = OnceLock::new();
    DIRECTORY.get_or_init(|| {
        let directory = std::env::temp_dir().join(format!(
            "speculaire-agent-test-{}-mirror",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let mirror = Mirror::generate(Ipv4Addr::LOCALHOST.into(), SystemTime::now()).unwrap();
        for part in Part::ALL {
            std::fs::write(
                directory.join(part.file_name()),
                mirror.contents(part).expose_secret(),
            )
            .unwrap();
        }
        directory
    })
}

/// Writes a config on `node` with its listeners on port 0 and the recorded trust root pinned; `extra`, first, holds
/// top-level keys and further tables.
fn write_config(path: &Path, node: &Node, extra: &str) {
    // The agent names the port each listener got at `info`; a test's own `[log]` filter shows it too.
    let log = if extra.contains("[log]") {
        ""
    } else {
        "[log]\nfilter = \"info\"\n"
    };
    // A test with a `[verify]` of its own names its trust root: with none, the agent would ask Sigstore's TUF repository.
    // The verdicts are saved in the node's directory.
    let cache = format!(
        "cache = \"{}\"\n",
        node.dir.path().join("cache.bin").display()
    );
    let (extra, verify) = match extra.split_once("[verify]\n") {
        Some((before, after)) => (format!("{before}[verify]\n{cache}{after}"), String::new()),
        None => (
            extra.to_owned(),
            format!("[verify]\ntrusted_root = \"{TRUSTED_ROOT}\"\n{cache}"),
        ),
    };
    put(
        path,
        &format!(
            "{extra}\n{log}{verify}[metrics]\naddress = \"{ANY_PORT}\"\n{}\n[mirror]\naddress = \"{ANY_PORT}\"\ndirectory = \"{}\"\n",
            node.table(),
            mirror_certificates().display()
        ),
    );
}

fn wait_until(mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_exit(child: &mut Child) -> ExitStatus {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "the agent did not exit");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A one-request HTTP/1.1 client; `None` when nothing listens.
fn get(port: u16, path: &str, accept: &str) -> Option<Response> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nAccept: {accept}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).ok()?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("a complete head");
    let head = String::from_utf8(raw[..split].to_vec()).unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    let content_type = head
        .lines()
        .find_map(|l| {
            let (name, value) = l.split_once(": ")?;
            name.eq_ignore_ascii_case("content-type")
                .then(|| value.to_owned())
        })
        .unwrap_or_default();
    Some(Response {
        status,
        content_type,
        body: raw[split + 4..].to_vec(),
    })
}

fn reload_failures(agent: &Agent) -> String {
    metric(agent, "speculaire_config_reload_failures_total").unwrap()
}

/// The line of `/metrics` that holds `name`, with no labels.
fn metric(agent: &Agent, name: &str) -> Option<String> {
    let text = agent.get("/metrics", "").text();
    text.lines()
        .find(|l| {
            l.strip_prefix(name)
                .is_some_and(|rest| rest.starts_with(' '))
        })
        .map(str::to_owned)
}

/// Forwards each connection to `balancer` to `to`, as the reflectors' TCP load balancer does (D2, D94).
fn forward(balancer: TcpListener, to: SocketAddr) {
    std::thread::spawn(move || {
        for client in balancer.incoming().map_while(Result::ok) {
            let Ok(server) = TcpStream::connect(to) else {
                continue;
            };
            for (mut from, mut into) in [
                (client.try_clone().unwrap(), server.try_clone().unwrap()),
                (server, client),
            ] {
                std::thread::spawn(move || {
                    // The end of one direction, or its failure, is passed on; the other direction ends on its own.
                    let _ = std::io::copy(&mut from, &mut into);
                    let _ = into.shutdown(Shutdown::Write);
                });
            }
        }
    });
}

/// Replaces `path` with `text` in one rename, as kubelet does: a poll never reads it half written.
fn put(path: &Path, text: &str) {
    let partial = path.with_extension("partial");
    std::fs::write(&partial, text).unwrap();
    std::fs::rename(&partial, path).unwrap();
}

#[test]
fn a_healthy_start_is_ready_and_logs_nothing_below_warn() {
    let agent = Agent::start("");
    assert_eq!(agent.get("/livez", "").status, 200);
    // The artifact store opens before the agent is ready (D121).
    assert!(agent.node.dir.path().join("artifacts/tmp").is_dir());
    let (status, lines) = agent.stop();
    assert!(status.success(), "{status}");
    let loud: Vec<_> = lines
        .iter()
        .filter(|l| l.contains(r#""level":"WARN""#) || l.contains(r#""level":"ERROR""#))
        .collect();
    assert!(loud.is_empty(), "{loud:#?}");
}

/// `THP_enabled` of `/proc/<process>/status` (Linux 5.0): off once the process set `PR_SET_THP_DISABLE`, or in a
/// kernel without transparent huge pages.
#[cfg(target_os = "linux")]
fn huge_pages(process: &str) -> bool {
    let status = std::fs::read_to_string(format!("/proc/{process}/status")).unwrap();
    let value = status
        .lines()
        .find_map(|line| line.strip_prefix("THP_enabled:"))
        .unwrap();
    value.trim() == "1"
}

/// D203. Skipped where this test runs without transparent huge pages already, or where its environment chooses.
#[cfg(target_os = "linux")]
#[test]
fn the_agent_turns_huge_pages_off_unless_mimalloc_allow_thp_is_set() {
    if std::env::var_os("MIMALLOC_ALLOW_THP").is_some() || !huge_pages("self") {
        eprintln!("skipped: transparent huge pages are off here, or MIMALLOC_ALLOW_THP is set");
        return;
    }
    let agent = Agent::start("");
    assert!(!huge_pages(&agent.child.id().to_string()));
    // In lower case: mimalloc reads the name in any case, and so does the agent.
    let agent = Agent::start_with_env("", &[("mimalloc_allow_thp", "1")]);
    assert!(huge_pages(&agent.child.id().to_string()));
}

/// D273: on musl, where mimalloc is the allocator (D46), each scrape reads the memory it committed: at least a
/// megabyte, where the agent's start alone commits about 20. D397: and the part of it in use, which the threads of an
/// idle agent would keep to themselves at mimalloc's own threshold.
#[cfg(target_env = "musl")]
#[test]
fn each_scrape_reads_the_memory_the_allocator_holds() {
    let agent = Agent::start("");
    let read = |name| -> f64 {
        let line = metric(&agent, name).unwrap();
        line.rsplit_once(' ').unwrap().1.parse().unwrap()
    };
    let committed = read("speculaire_allocator_committed_bytes");
    assert!(committed >= 1024.0 * 1024.0, "{committed}");
    let live = read("speculaire_allocator_live_bytes");
    assert!(live >= 64.0 * 1024.0 && live < committed, "{live}");
}

const LOADED: &str = r#"speculaire_cache_loads_total{result="loaded"}"#;
const DISCARDED: &str = r#"speculaire_cache_loads_total{result="discarded"}"#;

#[test]
fn the_verdicts_saved_at_stop_load_at_the_next_start() {
    let mut agent = Agent::start("");
    assert_eq!(
        metric(&agent, LOADED).as_deref(),
        Some(&*format!("{LOADED} 0"))
    );
    agent.signal("TERM");
    assert!(wait_exit(&mut agent.child).success());
    // A new node, as the old one's fake runtime stops with the agent.
    let node = Node::healthy();
    let saved = agent.node.dir.path().join("cache.bin");
    std::fs::copy(saved, node.dir.path().join("cache.bin")).unwrap();
    drop(agent);
    let mut agent = Agent::spawn_on(node, "", &[]);
    agent.line(&["saved verdicts loaded"]);
    assert_eq!(
        metric(&agent, LOADED).as_deref(),
        Some(&*format!("{LOADED} 1"))
    );
}

#[test]
fn a_damaged_cache_is_discarded_at_start_with_a_warning_naming_the_cause() {
    let node = Node::healthy();
    std::fs::write(node.dir.path().join("cache.bin"), b"not a cache").unwrap();
    let mut agent = Agent::spawn_on(node, "", &[]);
    let warning = agent.line(&["saved verdicts discarded"]);
    assert!(warning.contains(r#""level":"WARN""#), "{warning}");
    assert!(warning.contains("format version"), "{warning}");
    assert_eq!(
        metric(&agent, DISCARDED).as_deref(),
        Some(&*format!("{DISCARDED} 1"))
    );
    assert_eq!(
        metric(&agent, LOADED).as_deref(),
        Some(&*format!("{LOADED} 0"))
    );
}

#[test]
fn a_sighup_as_the_status_listener_opens_is_a_reload_once_started() {
    let mut agent = Agent::spawn("[log]\nfilter = \"debug\"\n", &[]);
    // No pause: the signal comes as early as `/livez` answers.
    let deadline = Instant::now() + WAIT;
    while get(agent.port, "/livez", "").is_none() {
        assert!(Instant::now() < deadline, "timed out");
    }
    agent.signal("HUP");
    agent.line(&[RELOADED]);
}

#[test]
fn an_invalid_config_stops_startup_before_the_listener_opens() {
    // The test holds the status address: an agent that tried to listen first would fail on it instead.
    let held = TcpListener::bind(ANY_PORT).unwrap();
    let (code, stderr) = run_on(
        &Node::healthy(),
        "agent",
        held.local_addr().unwrap(),
        "[gate]\nmode = \"strict\"\n",
    );
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.starts_with("error: invalid config") && stderr.contains("gate.mode"),
        "{stderr}"
    );
    assert!(!stderr.contains("metrics.address"), "{stderr}");
}

#[test]
fn an_invalid_reload_keeps_the_previous_config() {
    let mut agent = Agent::start("");
    agent.rewrite("[gate]\nmode = \"strict\"\n");
    agent.signal("HUP");
    let line = agent.line(&[r#""level":"ERROR""#, "gate.mode"]);
    assert!(line.contains("line 2, column 8"), "{line}");
    assert_eq!(
        reload_failures(&agent),
        "speculaire_config_reload_failures_total 1"
    );
    assert_eq!(agent.get("/readyz", "").status, 200);
    let (status, lines) = agent.stop();
    assert!(status.success(), "{status}");
    let errors = lines
        .iter()
        .filter(|l| l.contains(r#""level":"ERROR""#))
        .count();
    assert_eq!(errors, 1, "{lines:#?}");
}

#[test]
fn a_poll_reloads_a_file_changed_after_startup_read_it() {
    let mut agent = Agent::start("[config]\npoll_interval = 1\n[log]\nfilter = \"info\"\n");
    // A write during preflight: after the config was read, before the listeners open.
    agent.line(&["preflight passed"]);
    backdated(&agent.config, || {
        agent.rewrite("[config]\npoll_interval = 1\n[log]\nfilter = \"debug\"\n");
    });
    agent.line(&[RELOADED]);
}

#[test]
fn unknown_keys_warn_at_start_and_reload_and_the_rest_applies() {
    const UNKNOWN: &str = "config key unknown to this version, ignored";
    let mut agent = Agent::start("[later]\nkey = 1\n");
    agent.line(&[UNKNOWN, r#""key":"later""#]);
    agent.rewrite("[log]\nfilter = \"debug\"\n[gate]\nunmached = \"deny\"\n");
    agent.signal("HUP");
    agent.line(&[UNKNOWN, r#""key":"gate.unmached""#]);
    agent.line(&[RELOADED]);
    assert_eq!(
        reload_failures(&agent),
        "speculaire_config_reload_failures_total 0"
    );
}

#[test]
fn a_restart_key_keeps_its_running_value() {
    let mut agent = Agent::start("");
    std::fs::write(
        &agent.config,
        "[log]\nfilter = \"info\"\n[metrics]\naddress = \"0.0.0.0:0\"\n",
    )
    .unwrap();
    agent.signal("HUP");
    agent.line(&[r#""level":"WARN""#, r#""key":"metrics.address""#]);
    assert_eq!(agent.get("/livez", "").status, 200);
    let (status, lines) = agent.stop();
    assert!(status.success(), "{status}");
    let opened = lines
        .iter()
        .filter(|l| l.contains("status listener open"))
        .count();
    assert_eq!(opened, 1, "{lines:#?}");
}

#[test]
fn metrics_are_protobuf_when_asked_and_text_otherwise() {
    let agent = Agent::start("");
    let text = agent.get("/metrics", "");
    assert!(
        text.content_type.starts_with("text/plain"),
        "{}",
        text.content_type
    );
    let protobuf = agent.get("/metrics", PROTOBUF);
    assert_eq!(protobuf.content_type, PROTOBUF);
    assert!(
        protobuf
            .body
            .windows(21)
            .any(|w| w == b"speculaire_build_info")
    );
}

#[test]
fn every_exported_metric_is_in_the_catalog() {
    let agent = Agent::start("");
    let catalog = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/metrics.md"),
    )
    .unwrap();
    let text = agent.get("/metrics", "").text();
    let names: Vec<_> = text
        .lines()
        .filter_map(|l| l.strip_prefix("# TYPE ")?.split(' ').next())
        .collect();
    assert!(names.contains(&"speculaire_build_info"), "{names:?}");
    let missing: Vec<_> = names
        .iter()
        .filter(|n| !catalog.contains(&format!("| `{n}` |")))
        .collect();
    assert!(
        missing.is_empty(),
        "exported but not in docs/metrics.md: {missing:?}"
    );
}

#[test]
fn the_agent_tells_systemd_when_it_is_ready_and_when_it_stops() {
    let notifications = Notifications::bind();
    let agent = Agent::start_with_env("", &[("NOTIFY_SOCKET", notifications.path())]);
    assert_eq!(notifications.next(), "READY=1\n");
    let (status, _) = agent.stop();
    assert!(status.success(), "{status}");
    // No `WATCHDOG_USEC`: no pings in between.
    assert_eq!(notifications.next(), "STOPPING=1\n");
}

#[test]
fn a_watchdog_timeout_of_zero_or_infinity_is_no_watchdog() {
    for usec in ["0", "18446744073709551615"] {
        let notifications = Notifications::bind();
        let agent = Agent::start_with_env(
            "",
            &[
                ("NOTIFY_SOCKET", notifications.path()),
                ("WATCHDOG_USEC", usec),
            ],
        );
        assert_eq!(notifications.next(), "READY=1\n", "{usec}");
        let (status, lines) = agent.stop();
        assert!(status.success(), "{usec}: {status}");
        assert_eq!(notifications.next(), "STOPPING=1\n", "{usec}");
        assert!(
            !lines.iter().any(|line| line.contains("panicked")),
            "{usec}: {lines:#?}"
        );
    }
}

#[test]
fn the_watchdog_is_pinged_every_half_of_its_timeout() {
    let notifications = Notifications::bind();
    let _agent = Agent::start_with_env(
        "",
        &[
            ("NOTIFY_SOCKET", notifications.path()),
            ("WATCHDOG_USEC", "1000000"),
        ],
    );
    let mut pings = Vec::new();
    while pings.len() < 3 {
        if notifications.next() == "WATCHDOG=1\n" {
            pings.push(Instant::now());
        }
    }
    // The first ping is at once, then one every 0.5 s: the third comes after 1 s, not after the 4 s of a ping
    // every timeout.
    let spread = pings[2] - pings[0];
    assert!(spread < Duration::from_millis(2500), "{spread:?}");
}

#[test]
fn a_new_poll_interval_applies_to_the_next_poll() {
    let mut agent = Agent::start("[config]\npoll_interval = 3600\n");
    let fast = "[config]\npoll_interval = 1\n[log]\nfilter = \"debug\"\n";
    agent.rewrite(fast);
    agent.signal("HUP");
    agent.line(&[r#""level":"DEBUG""#, RELOADED]);
    // Only a poll at the new interval sees this: the old one is an hour. The pause puts the write past the reload's
    // start even when the kernel's coarse file clock dates it a few milliseconds early.
    std::thread::sleep(Duration::from_millis(100));
    agent.rewrite(fast);
    agent.line(&[r#""level":"DEBUG""#, RELOADED]);
}

#[test]
fn the_mirror_listens_while_the_agent_runs_and_stops_with_it() {
    let mut agent = Agent::start("");
    let mirror = agent.address("mirror open");
    assert!(
        TcpStream::connect(mirror).is_ok(),
        "nothing listens on the mirror address"
    );
    let (status, _) = agent.stop();
    assert!(status.success(), "{status}");
    assert!(TcpStream::connect(mirror).is_err());
}

/// A TLS connection to the mirror at `address`, made as the runtime makes it: trusting the mirror's CA and presenting
/// its client certificate (D14).
fn mirror_connection(
    address: SocketAddr,
) -> rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    let read = |part: Part| std::fs::read(mirror_certificates().join(part.file_name())).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(&read(Part::Ca)) {
        roots.add(der.unwrap()).unwrap();
    }
    let client = read(Part::Client);
    let chain = CertificateDer::pem_slice_iter(&client)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(&client).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_client_auth_cert(chain, key)
    .unwrap();
    let name = ServerName::IpAddress(address.ip().into());
    let connection = rustls::ClientConnection::new(std::sync::Arc::new(config), name).unwrap();
    rustls::StreamOwned::new(connection, TcpStream::connect(address).unwrap())
}

#[test]
fn the_mirror_serves_a_blob_below_containerds_root_and_a_stop_lets_it_finish() {
    // containerd's root is the test's: the blob is on the node, as one containerd pulled (D5, D85).
    let node = Node::new(
        Answers::containerd("v2.4.2"),
        Some("version = 3\nroot = \"@DIR@/root\"\n"),
    );
    let size = 64 << 20;
    let bytes: Vec<u8> = (0..size).map(|i| u8::try_from(i % 251).unwrap()).collect();
    // The content store does not check names against contents.
    let hex = "ab".repeat(32);
    let blobs = node
        .dir
        .path()
        .join("root/io.containerd.content.v1.content/blobs/sha256");
    std::fs::create_dir_all(&blobs).unwrap();
    std::fs::write(blobs.join(&hex), &bytes).unwrap();
    let mut agent = Agent::spawn_on(node, "", &[]);
    wait_until(|| get(agent.port, "/readyz", "").is_some_and(|r| r.status == 200));
    let mut mirror = mirror_connection(agent.address("mirror open"));
    write!(
        mirror,
        "GET /v2/library/busybox/blobs/sha256:{hex}?ns=docker.io HTTP/1.1\r\nHost: mirror\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        mirror.read_exact(&mut byte).unwrap();
        head.extend_from_slice(&byte);
    }
    let head = String::from_utf8(head).unwrap();
    if !head.starts_with("HTTP/1.1 200") {
        let (_, lines) = agent.stop();
        panic!("{head}{}", lines.join("\n"));
    }
    assert!(
        head.contains(&format!("content-length: {size}\r\n")),
        "{head}"
    );
    // A transfer in flight at a stop is sent whole before the agent exits (D39 step 4).
    agent.signal("TERM");
    agent.line(&["stopping"]);
    let mut body = Vec::new();
    mirror.read_to_end(&mut body).unwrap();
    assert!(body == bytes, "{} of {size} bytes", body.len());
    let (status, _) = agent.stop();
    assert!(status.success(), "{status}");
}

#[test]
fn the_agent_stops_at_startup_without_the_mirror_certificates_and_says_how_to_make_them() {
    let node = Node::healthy();
    let (status, stderr) = refused(&node, "[mirror]\ndirectory = \"/nonexistent/mirror\"\n");
    assert_eq!(status, Some(1), "{stderr}");
    assert!(
        stderr.contains("/nonexistent/mirror/ca.crt") && stderr.contains("speculaire configure"),
        "{stderr}"
    );
}

/// `speculaire <command> --config <a config on node>` with the status listener on `metrics` and `mirror` as the
/// `[mirror]` table: the exit code and stderr.
fn run_on(node: &Node, command: &str, metrics: SocketAddr, mirror: &str) -> (Option<i32>, String) {
    let config = node.dir.path().join("agent.toml");
    std::fs::write(
        &config,
        format!(
            "[metrics]\naddress = \"{metrics}\"\n{}\n{mirror}\n",
            node.table()
        ),
    )
    .unwrap();
    let mut args = vec![command];
    if command == "agent" || command == "configure" {
        args.push("--config");
    }
    let out = Command::new(env!("CARGO_BIN_EXE_speculaire"))
        .args(args)
        .arg(&config)
        .env_remove("JOURNAL_STREAM")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The agent on `node`, which does not start: its exit code and stderr.
fn refused(node: &Node, mirror: &str) -> (Option<i32>, String) {
    run_on(node, "agent", ANY_PORT, mirror)
}

/// A `[mirror]` table with the certificates every test shares.
fn certificates() -> String {
    format!(
        "[mirror]\ndirectory = \"{}\"\n",
        mirror_certificates().display()
    )
}

/// containerd 2.3 names no image, whatever NRI it links: the gate takes the `annotation` path and warns of its gap at
/// registration; 2.4 takes `nri`, silently (D15, D170, D242).
#[test]
fn the_gate_takes_the_annotation_path_below_containerd_2_4_and_warns_of_its_gap() {
    for (version, nri_version, path) in [
        ("v2.3.7", "v0.12.0", "annotation"),
        ("v2.3.8", "v0.12.5", "annotation"),
        ("v2.4.2", "v0.12.3", "nri"),
    ] {
        let mut answers = Answers::containerd(version);
        answers.nri_version = nri_version.to_owned();
        let agent = Agent::spawn_on(Node::new(answers, Some(CERTS_D)), "", &[]);
        wait_until(|| get(agent.port, "/readyz", "").is_some_and(|r| r.status == 200));
        let text = agent.get("/metrics", "").text();
        let paths: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("speculaire_identity_path{"))
            .collect();
        assert_eq!(
            paths,
            [format!(r#"speculaire_identity_path{{path="{path}"}} 1"#)],
            "{version}"
        );
        let (_, lines) = agent.stop();
        let warned = lines.iter().any(|l| l.contains("identity gap, D15"));
        assert_eq!(warned, path == "annotation", "{version}: {lines:#?}");
    }
}

const IMAGES: &str = "[plugins.'io.containerd.cri.v1.images']";
const NRI: &str = "[plugins.'io.containerd.nri.v1.nri']";
/// A config that sets `config_path` to one directory, which a 2.3 without exports needs (D270).
const CERTS_D: &str = "version = 3\n[plugins.'io.containerd.cri.v1.images'.registry]\nconfig_path = '/etc/containerd/certs.d'\n";

#[test]
fn preflight_refuses_a_containerd_older_than_2_3_and_names_its_version() {
    let node = Node::new(Answers::containerd("v2.2.9"), Some(CERTS_D));
    let (code, stderr) = refused(&node, &certificates());
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("1 problem on this node keeps the agent from starting")
            && stderr.contains("containerd 2.2.9 is older than 2.3.0")
            && stderr.contains("containerd.sock"),
        "{stderr}"
    );
}

#[test]
fn preflight_refuses_what_the_running_image_service_discards_or_leaves_unset() {
    let mut answers = Answers::containerd("v2.4.2");
    answers.image_exports = Some((true, "/etc/containerd/certs.d".to_owned()));
    let (code, stderr) = refused(&Node::new(answers, None), &certificates());
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("config.toml: `discard_unpacked_layers = true`")
            && stderr.contains("set it to false"),
        "{stderr}"
    );
    let mut answers = Answers::containerd("v2.4.2");
    answers.image_exports = Some((false, String::new()));
    let (code, stderr) = refused(&Node::new(answers, None), &certificates());
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("config.toml: `config_path` is not set"),
        "{stderr}"
    );
}

#[test]
fn preflight_refuses_an_nri_that_is_off_or_closed_naming_the_key() {
    for (config, key) in [
        (
            format!("version = 3\n{NRI}\ndisable = true\n"),
            "`disable = true`",
        ),
        (
            format!("version = 3\n{NRI}\ndisable_connections = true\n"),
            "`disable_connections = true`",
        ),
    ] {
        let node = Node::new(Answers::containerd("v2.4.2"), Some(&config));
        let (code, stderr) = refused(&node, &certificates());
        assert_eq!(code, Some(1), "{stderr}");
        assert!(
            stderr.contains(&format!("config.toml: {key} in {NRI}")),
            "{stderr}"
        );
    }
}

#[test]
fn a_containerd_2_3_has_its_settings_read_from_the_config_file() {
    let mut answers = Answers::containerd("v2.3.7");
    answers.image_exports = None;
    let config = format!("version = 3\n{IMAGES}\ndiscard_unpacked_layers = true\n");
    let (code, stderr) = refused(&Node::new(answers.clone(), Some(&config)), &certificates());
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("`discard_unpacked_layers = true`"),
        "{stderr}"
    );
    // Its config sets no `config_path`, so containerd's default list, which the transfer service reads as one
    // directory (D270).
    let (code, stderr) = refused(
        &Node::new(answers.clone(), Some("version = 3\n")),
        &certificates(),
    );
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("is the list"), "{stderr}");
    // Its config says nothing of discarding: the agent starts.
    let agent = Agent::spawn_on(Node::new(answers, Some(CERTS_D)), "", &[]);
    wait_until(|| get(agent.port, "/readyz", "").is_some_and(|r| r.status == 200));
}

#[test]
fn a_mirror_address_that_is_not_loopback_stops_startup() {
    let (code, stderr) = refused(
        &Node::healthy(),
        &format!(
            "[mirror]\naddress = \"10.0.0.1:7480\"\ndirectory = \"{}\"\n",
            mirror_certificates().display()
        ),
    );
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("mirror.address") && stderr.contains("loopback"),
        "{stderr}"
    );
}

#[test]
fn an_agent_that_cannot_open_the_mirror_stops_and_one_that_can_is_ready() {
    // The mirror address is held by someone else.
    let holder = TcpListener::bind(ANY_PORT).unwrap();
    let node = Node::healthy();
    let mirror = format!(
        "[mirror]\naddress = \"127.0.0.1:{}\"\ndirectory = \"{}\"\n",
        holder.local_addr().unwrap().port(),
        mirror_certificates().display()
    );
    let (code, stderr) = refused(&node, &mirror);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("listening on mirror.address"), "{stderr}");
    // `/readyz` is 200 only once the mirror listens, and this agent becomes ready.
    let mut agent = Agent::start("");
    assert!(TcpStream::connect(agent.address("mirror open")).is_ok());
}

#[test]
fn check_config_exits_1_with_the_same_messages_and_0_on_a_node_that_is_right() {
    // A node `configure` has run on: config_path in the node's directory, the certificates in a directory of its own.
    let config = "version = 3\n[plugins.'io.containerd.cri.v1.images'.registry]\nconfig_path = \"@DIR@/certs.d\"\n";
    let node = Node::new(Answers::containerd("v2.4.2"), Some(config));
    let mirror = format!(
        "[mirror]\ndirectory = \"{}/mirror\"\n",
        node.dir.path().display()
    );
    let (code, stderr) = run_on(&node, "check-config", ANY_PORT, &mirror);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("mirror/ca.crt") && stderr.contains("hosts.toml"),
        "{stderr}"
    );
    let (code, stderr) = run_on(&node, "configure", ANY_PORT, &mirror);
    assert_eq!(code, Some(0), "{stderr}");
    let (code, stderr) = run_on(&node, "check-config", ANY_PORT, &mirror);
    assert_eq!((code, stderr.as_str()), (Some(0), ""));
    // A key the agent would ignore: check-config refuses it, `configure` (the chart's init container) goes on.
    let later = format!("{mirror}[later]\nkey = 1\n");
    let (code, stderr) = run_on(&node, "check-config", ANY_PORT, &later);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("unknown keys: later"), "{stderr}");
    assert_eq!(run_on(&node, "configure", ANY_PORT, &later).0, Some(0));
    // The problems the agent refuses to start on, each once.
    let mut answers = Answers::containerd("v2.4.2");
    answers.image_exports = Some((true, String::new()));
    let broken = Node::new(answers, Some(config));
    let mirror = format!(
        "[mirror]\ndirectory = \"{}/mirror\"\n",
        broken.dir.path().display()
    );
    assert_eq!(run_on(&broken, "configure", ANY_PORT, &mirror).0, Some(0));
    let (code, stderr) = run_on(&broken, "check-config", ANY_PORT, &mirror);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("`discard_unpacked_layers = true`"),
        "{stderr}"
    );
    assert!(stderr.contains("`config_path` is not set"), "{stderr}");
    assert!(stderr.contains("2 problems with the runtime"), "{stderr}");
    let (code, agent) = refused(&broken, &mirror);
    assert_eq!(code, Some(1), "{agent}");
    assert!(
        agent.contains("2 problems on this node keep the agent from starting"),
        "{agent}"
    );
}

const EXAMPLE_POLICY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/policy.yaml");

/// The trusted root recorded in step 01's fixtures (D141).
const TRUSTED_ROOT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/sigstore/trusted_root.json"
);

#[test]
fn a_policy_outside_the_subset_stops_check_config_and_the_agent_naming_its_field() {
    let config = "version = 3\n[plugins.'io.containerd.cri.v1.images'.registry]\nconfig_path = \"@DIR@/certs.d\"\n";
    let node = Node::new(Answers::containerd("v2.4.2"), Some(config));
    let policy = node.dir.path().join("policy.yaml");
    let extra = format!(
        "[mirror]\ndirectory = \"{}/mirror\"\n[verify]\npolicy = \"{}\"\n",
        node.dir.path().display(),
        policy.display()
    );
    assert_eq!(run_on(&node, "configure", ANY_PORT, &extra).0, Some(0));
    // No policy file is no policy.
    assert_eq!(
        run_on(&node, "check-config", ANY_PORT, &extra),
        (Some(0), String::new())
    );
    let example = std::fs::read_to_string(EXAMPLE_POLICY).unwrap();
    std::fs::write(&policy, &example).unwrap();
    assert_eq!(
        run_on(&node, "check-config", ANY_PORT, &extra),
        (Some(0), String::new())
    );
    for (from, to, path) in [
        (
            "  name: vendor-key\n",
            "  name: vendor-key\n  namespace: n\n",
            "document 2, metadata.namespace:",
        ),
        (
            "    keyless:\n",
            "    keyless:\n      url: https://fulcio.example\n",
            "spec.authorities[0].keyless.url:",
        ),
        (
            "  - key:\n",
            "  - ctlog:\n      url: https://rekor.example\n    key:\n",
            "spec.authorities[0].ctlog:",
        ),
        (
            "  sbom: required\n",
            "  mode: warn\n",
            "document 1, spec.mode:",
        ),
        (
            "    attestations:\n",
            "    static:\n      action: pass\n    attestations:\n",
            "spec.authorities[0].static:",
        ),
        (
            "subjectRegExp: https",
            "subjectRegExp: a)|(.*https",
            "spec.authorities[0].keyless.identities[0]: subjectRegExp",
        ),
    ] {
        assert!(example.contains(from), "{from}");
        std::fs::write(&policy, example.replacen(from, to, 1)).unwrap();
        for command in ["check-config", "agent"] {
            let (code, stderr) = run_on(&node, command, ANY_PORT, &extra);
            assert_eq!(code, Some(1), "{command}: {stderr}");
            assert!(
                stderr.contains(&format!("the policy file {}: ", policy.display()))
                    && stderr.contains(path),
                "{command} does not name {path}: {stderr}"
            );
        }
    }
    // The agent starts on the example, and says how many policies it read.
    let agent = Agent::start(&format!(
        "[verify]\npolicy = \"{EXAMPLE_POLICY}\"\ntrusted_root = \"{TRUSTED_ROOT}\"\n"
    ));
    let (_, lines) = agent.stop();
    assert!(
        lines.iter().any(
            |line| line.contains(r#""message":"policy read""#) && line.contains(r#""count":2"#)
        ),
        "{lines:?}"
    );
}

#[test]
fn a_pinned_trust_root_that_is_missing_or_corrupt_stops_check_config_and_the_agent() {
    let config = "version = 3\n[plugins.'io.containerd.cri.v1.images'.registry]\nconfig_path = \"@DIR@/certs.d\"\n";
    let node = Node::new(Answers::containerd("v2.4.2"), Some(config));
    let root = node.dir.path().join("trusted_root.json");
    let extra = format!(
        "[mirror]\ndirectory = \"{}/mirror\"\n[verify]\ntrusted_root = \"{}\"\n",
        node.dir.path().display(),
        root.display()
    );
    assert_eq!(run_on(&node, "configure", ANY_PORT, &extra).0, Some(0));
    for (text, error) in [
        (None, "reading the trusted root"),
        (Some("{\"tlogs\": 1}"), "the trusted root"),
    ] {
        if let Some(text) = text {
            std::fs::write(&root, text).unwrap();
        }
        for command in ["check-config", "agent"] {
            let (code, stderr) = run_on(&node, command, ANY_PORT, &extra);
            assert_eq!(code, Some(1), "{command}: {stderr}");
            assert!(
                stderr.contains(&format!("{error} {}", root.display())),
                "{command}: {stderr}"
            );
        }
    }
    std::fs::copy(TRUSTED_ROOT, &root).unwrap();
    assert_eq!(
        run_on(&node, "check-config", ANY_PORT, &extra),
        (Some(0), String::new())
    );
}

#[test]
fn a_pinned_trust_root_is_read_at_start_with_its_hash_and_expiry() {
    let mut agent = Agent::start("");
    let line = agent.line(&[r#""message":"trust root read""#, r#""source":"pinned""#]);
    let root = TrustRoot::load(Path::new(TRUSTED_ROOT)).unwrap();
    assert!(
        line.contains(&format!(r#""hash":"{}""#, root.hash())),
        "{line}"
    );
    let expiry = metric(&agent, "speculaire_trust_root_expiry_timestamp_seconds").unwrap();
    let seconds: f64 = expiry.rsplit(' ').next().unwrap().parse().unwrap();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap();
    assert!(seconds > now.as_secs_f64(), "{expiry}");
}

#[test]
fn an_unreachable_tuf_repository_with_no_cache_leaves_no_trust_root() {
    let cache = tempfile::tempdir().unwrap();
    let mut agent = Agent::start(&format!(
        "[verify]\ntuf_url = \"https://127.0.0.1:1\"\ntuf_cache = \"{}\"\n",
        cache.path().display()
    ));
    let line = agent.line(&[r#""message":"no trust root""#, "the cache: "]);
    assert!(
        line.contains("TUF: ") && line.contains("127.0.0.1:1"),
        "{line}"
    );
    assert_eq!(
        metric(&agent, "speculaire_trust_root_expiry_timestamp_seconds").as_deref(),
        Some("speculaire_trust_root_expiry_timestamp_seconds 0")
    );
    // Not fetched yet, before the first refresh ends, is no failure.
    let (_, lines) = agent.stop();
    let loud: Vec<_> = lines
        .iter()
        .filter(|l| l.contains(r#""level":"WARN""#))
        .collect();
    assert_eq!(loud, [&line], "{loud:#?}");
}

/// A node whose containerd reads its `hosts.toml` trees from `certs.d` in the directory of the node.
fn registry_node() -> Node {
    registry_node_with("")
}

/// As `registry_node`, with `extra` below the registry section of its `config.toml`.
fn registry_node_with(extra: &str) -> Node {
    let config = format!(
        "version = 3\n{IMAGES}\n[plugins.\'io.containerd.cri.v1.images\'.registry]\nconfig_path = \'@DIR@/certs.d\'\n{extra}"
    );
    Node::new(Answers::containerd("v2.4.2"), Some(&config))
}

/// Runs `write` on `path` and gives the file back the modification time it had, from before the agent started: a kernel
/// whose file clock is coarser than the agent's can date a write made just after a poll started before that poll (D93).
fn backdated(path: &Path, write: impl FnOnce()) {
    let modified = std::fs::metadata(path).unwrap().modified().unwrap();
    write();
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(modified)
        .unwrap();
}

fn write_hosts(node: &Node, text: &str) -> PathBuf {
    let path = node.dir.path().join("certs.d/quay.io/hosts.toml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, text).unwrap();
    path
}

#[test]
fn an_invalid_registry_config_keeps_the_previous_is_reported_once_and_a_fix_is_picked_up_by_a_poll()
{
    let node = registry_node();
    let hosts = write_hosts(&node, "[host.\"https://one.corp\"]\n");
    let mut agent = Agent::spawn_on(
        node,
        "[config]\npoll_interval = 1\n[log]\nfilter = \"debug\"\n",
        &[],
    );
    // The first read, at startup.
    agent.line(&[r#""level":"DEBUG""#, "registry config reloaded"]);
    wait_until(|| get(agent.port, "/readyz", "").is_some_and(|r| r.status == 200));
    backdated(&hosts, || {
        std::fs::write(&hosts, "[host.\"https://one.corp\"\n").unwrap();
    });
    let line = agent.line(&[r#""level":"ERROR""#, "registry config reload failed"]);
    assert!(
        line.contains("hosts.toml") && line.contains("line 1, column 25"),
        "{line}"
    );
    // The polls that follow find the file as it was: nothing more to say.
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        reload_failures(&agent),
        "speculaire_config_reload_failures_total 1"
    );
    assert_eq!(agent.get("/readyz", "").status, 200);
    backdated(&hosts, || {
        std::fs::write(&hosts, "[host.\"https://two.corp\"]\n").unwrap();
    });
    agent.line(&[r#""level":"DEBUG""#, "registry config reloaded"]);
    let (status, lines) = agent.stop();
    assert!(status.success(), "{status}");
    let errors = lines
        .iter()
        .filter(|l| l.contains(r#""level":"ERROR""#))
        .count();
    assert_eq!(errors, 1, "{lines:#?}");
}

#[test]
fn a_login_that_cannot_be_used_leaves_one_registry_anonymous_is_reported_once_and_counted() {
    let node = registry_node_with(
        "[plugins.\'io.containerd.cri.v1.images\'.registry.configs.\'quay.io\'.auth]\nauth = \'***\'\n",
    );
    let mut agent = Agent::spawn_on(
        node,
        "[config]\npoll_interval = 1\n[log]\nfilter = \"debug\"\n",
        &[],
    );
    let line = agent.line(&[
        r#""level":"ERROR""#,
        "registry config reloaded with a file left out",
    ]);
    assert!(line.contains("quay.io"), "{line}");
    // The rest of the config is built: the agent is ready, and the polls that follow have nothing to say.
    wait_until(|| get(agent.port, "/readyz", "").is_some_and(|r| r.status == 200));
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        reload_failures(&agent),
        "speculaire_config_reload_failures_total 1"
    );
    let (status, lines) = agent.stop();
    assert!(status.success(), "{status}");
    let errors = lines
        .iter()
        .filter(|l| l.contains(r#""level":"ERROR""#))
        .count();
    assert_eq!(errors, 1, "{lines:#?}");
}

#[test]
fn sighup_reads_the_registry_config_again_whatever_the_modification_times_say() {
    let node = registry_node();
    let hosts = write_hosts(&node, "[host.\"https://one.corp\"]\n");
    let mut agent = Agent::spawn_on(
        node,
        "[config]\npoll_interval = 3600\n[log]\nfilter = \"debug\"\n",
        &[],
    );
    agent.line(&[r#""level":"DEBUG""#, "registry config reloaded"]);
    wait_until(|| get(agent.port, "/readyz", "").is_some_and(|r| r.status == 200));
    // A file that is replaced by an older one, as `mv` of a backup does.
    std::fs::write(&hosts, "[host.\"https://two.corp\"]\n").unwrap();
    let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    std::fs::File::options()
        .write(true)
        .open(&hosts)
        .unwrap()
        .set_modified(old)
        .unwrap();
    agent.signal("HUP");
    agent.line(&[r#""level":"DEBUG""#, "registry config reloaded"]);
}

#[test]
fn a_reflector_opens_once_its_identity_is_loaded_and_readyz_waits_for_it() {
    let files = tempfile::tempdir().unwrap();
    let cluster = Cluster::new("kubernetes");
    let certificate = files.path().join("kubelet-client-current.pem");
    let ca = files.path().join("ca.crt");
    put(&ca, cluster.ca());
    let mut agent = Agent::spawn(
        &format!(
            "role = \"reflector\"\n[identity]\ncertificate = \"{}\"\nca = \"{}\"\n[config]\npoll_interval = 1\n[reflector]\nlisten = \"127.0.0.1:0\"\n[log]\nfilter = \"debug\"\n",
            certificate.display(),
            ca.display()
        ),
        &[],
    );
    agent.line(&["mirror open"]);
    assert_eq!(agent.get("/readyz", "").status, 503);
    assert_eq!(
        metric(&agent, "speculaire_reflector_agents").unwrap(),
        "speculaire_reflector_agents 0"
    );

    put(&certificate, &cluster.kubelet("cp-1"));
    let listen = agent.address("reflector open");
    wait_until(|| agent.get("/readyz", "").status == 200);
    assert!(TcpStream::connect(listen).is_ok());
    // A reload finds it open and leaves it be.
    agent.signal("HUP");
    agent.line(&[RELOADED]);
    let (status, lines) = agent.stop();
    assert!(status.success(), "{status}: {lines:#?}");
    let opened = lines
        .iter()
        .filter(|l| l.contains("reflector open"))
        .count();
    assert_eq!(opened, 1, "{lines:#?}");
}

#[test]
fn a_new_prewarm_image_starts_its_wave_within_two_seconds_and_a_bad_list_is_refused() {
    let files = tempfile::tempdir().unwrap();
    let cluster = Cluster::new("kubernetes");
    let certificate = files.path().join("kubelet-client-current.pem");
    let ca = files.path().join("ca.crt");
    put(&ca, cluster.ca());
    put(&certificate, &cluster.kubelet("cp-1"));
    let config = |images: &str| {
        format!(
            "role = \"reflector\"\n[identity]\ncertificate = \"{}\"\nca = \"{}\"\n[config]\npoll_interval = 1\n[reflector]\nlisten = \"127.0.0.1:0\"\n[prewarm]\nimages = [{images}]\n",
            certificate.display(),
            ca.display()
        )
    };
    let mut agent = Agent::start(&config(""));
    agent.line(&["reflector open"]);
    let waves = |agent: &Agent| {
        let text = agent.get("/metrics", "").text();
        text.lines()
            .find_map(|l| {
                l.strip_prefix("speculaire_reflector_prewarm_waves_total{cause=\"list\"} ")
                    .map(str::to_owned)
            })
            .unwrap()
    };
    assert_eq!(waves(&agent), "0");

    let written = Instant::now();
    agent.rewrite(&config(r#""registry.example/app:1""#));
    wait_until(|| waves(&agent) == "1");
    assert!(
        written.elapsed() < Duration::from_secs(2),
        "{:?}",
        written.elapsed()
    );

    let long = vec![r#""registry.example/app:1""#; 65].join(", ");
    for (bad, failures) in [(long.as_str(), 1), (r#""Registry.example/App""#, 2)] {
        agent.rewrite(&config(bad));
        agent.line(&[r#""level":"ERROR""#, "prewarm.images"]);
        assert_eq!(
            reload_failures(&agent),
            format!("speculaire_config_reload_failures_total {failures}")
        );
    }
    // The list kept is the one before: of the two entries, one is new.
    agent.rewrite(&config(
        r#""registry.example/app:1", "registry.example/db:1""#,
    ));
    wait_until(|| waves(&agent) == "2");
}

#[test]
fn p2p_waits_for_the_kubelet_certificate_and_a_bad_one_is_one_error_naming_it() {
    let files = tempfile::tempdir().unwrap();
    let cluster = Cluster::new("kubernetes");
    let certificate = files.path().join("kubelet-client-current.pem");
    let ca = files.path().join("ca.crt");
    put(&ca, cluster.ca());
    let mut agent = Agent::start(&format!(
        "[identity]\ncertificate = \"{}\"\nca = \"{}\"\n[config]\npoll_interval = 1\n[log]\nfilter = \"debug\"\n",
        certificate.display(),
        ca.display()
    ));
    assert_eq!(
        metric(&agent, "speculaire_p2p_enabled").unwrap(),
        "speculaire_p2p_enabled 0"
    );
    assert_eq!(
        metric(&agent, "speculaire_identity_expiry_timestamp_seconds"),
        None
    );
    // The certificate is read before the CA: the CA's line ends a read of both.
    agent.line(&["the cluster CA loaded"]);
    assert!(
        agent
            .stderr
            .seen
            .iter()
            .any(|l| l.contains("the kubelet certificate does not exist")),
        "said at startup: {:#?}",
        agent.stderr.seen
    );
    agent.signal("HUP");
    agent.line(&["the cluster CA loaded"]);

    let first = cluster.kubelet("a");
    put(&certificate, &first);
    wait_until(|| metric(&agent, "speculaire_p2p_enabled").unwrap() == "speculaire_p2p_enabled 1");
    assert!(metric(&agent, "speculaire_identity_expiry_timestamp_seconds").is_some());

    let other = cluster.kubelet("a");
    let key = |pem: &str| pem.find("-----BEGIN PRIVATE KEY").unwrap();
    put(
        &certificate,
        &format!("{}{}", &other[..key(&other)], &first[key(&first)..]),
    );
    let line = agent.line(&[r#""level":"ERROR""#, "does not match"]);
    assert!(line.contains(&certificate.display().to_string()), "{line}");
    assert_eq!(
        reload_failures(&agent),
        "speculaire_config_reload_failures_total 1"
    );
    assert_eq!(
        metric(&agent, "speculaire_p2p_enabled").unwrap(),
        "speculaire_p2p_enabled 1",
        "the pair loaded before stays"
    );
    assert_eq!(agent.get("/readyz", "").status, 200);

    let (status, lines) = agent.stop();
    assert!(status.success(), "{status}");
    let count = |needle: &str| lines.iter().filter(|l| l.contains(needle)).count();
    assert_eq!(count(r#""level":"ERROR""#), 1, "{lines:#?}");
    assert_eq!(count("reflector open"), 0, "not a reflector: {lines:#?}");
    assert_eq!(
        count("the kubelet certificate does not exist"),
        1,
        "{lines:#?}"
    );
    assert!(
        lines
            .iter()
            .filter(|l| l.contains("does not exist"))
            .all(|l| l.contains(r#""level":"INFO""#)),
        "{lines:#?}"
    );
}

#[test]
fn an_agent_announces_what_containerd_holds_to_the_reflectors_of_its_url() {
    let files = tempfile::tempdir().unwrap();
    let cluster = Cluster::new("kubernetes");
    let certificate = files.path().join("kubelet-client-current.pem");
    let ca = files.path().join("ca.crt");
    put(&ca, cluster.ca());
    put(&certificate, &cluster.kubelet("cp-1"));
    let mut answers = Answers::containerd("v2.4.2");
    answers.content = vec![
        format!("sha256:{}", "a".repeat(64)),
        format!("sha256:{}", "b".repeat(64)),
    ];
    // The agent is the only reflector, and announces to itself through a balancer the test holds from the start: the
    // config names the balancer, and the reflector listens on a port of its own.
    let balancer = TcpListener::bind(ANY_PORT).unwrap();
    let at = balancer.local_addr().unwrap();
    let mut agent = Agent::spawn_on(
        Node::new(answers, None),
        &format!(
            "role = \"reflector\"\n[identity]\ncertificate = \"{}\"\nca = \"{}\"\n[reflector]\nurl = \"https://{at}\"\nmembers = [{{ node = \"cp-1\", address = \"{at}\" }}]\nlisten = \"{ANY_PORT}\"\n[config]\npoll_interval = 1\n[log]\nfilter = \"debug\"\n",
            certificate.display(),
            ca.display()
        ),
        &[],
    );
    forward(balancer, agent.address("reflector open"));
    wait_until(|| {
        metric(&agent, "speculaire_reflector_digests").as_deref()
            == Some("speculaire_reflector_digests 2")
    });
    let text = agent.get("/metrics", "").text();
    assert!(
        text.contains("speculaire_reflector_connected{member=\"cp-1\"} 1"),
        "{text}"
    );
    assert!(
        text.contains("# HELP speculaire_reflector_connected "),
        "{text}"
    );
    // Polls find the client running and leave it be.
    std::thread::sleep(Duration::from_millis(2500));
    let (status, lines) = agent.stop();
    assert!(status.success(), "{status}: {lines:#?}");
    let up = lines
        .iter()
        .filter(|l| l.contains("reflector stream up"))
        .count();
    assert_eq!(up, 1, "{lines:#?}");
}

/// Reflectors `cp-1` and `cp-2`, the members, and `cp-3`, which is not one, on a runtime of their own. The agent
/// reaches them at `cp-2`'s address, as through a load balancer.
struct Members {
    reflectors: Vec<Reflector>,
    url: SocketAddr,
    cluster: Cluster,
    files: tempfile::TempDir,
    _runtime: tokio::runtime::Runtime,
}

impl Members {
    fn start() -> Self {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let cluster = Cluster::new("kubernetes");
        let files = tempfile::tempdir().unwrap();
        let nodes = ["cp-1", "cp-2", "cp-3"];
        let (reflectors, url) = runtime.block_on(async {
            let mut listeners = Vec::new();
            for _ in nodes {
                listeners.push(tokio::net::TcpListener::bind(ANY_PORT).await.unwrap());
            }
            let members: Vec<Member> = nodes[..2]
                .iter()
                .zip(&listeners)
                .map(|(node, listener)| Member {
                    node: (*node).to_owned(),
                    address: listener.local_addr().unwrap(),
                })
                .collect();
            let url = members[1].address;
            let reflectors = listeners
                .into_iter()
                .zip(nodes)
                .map(|(listener, node)| {
                    let credentials = credentials(&cluster, files.path(), node);
                    Reflector::spawn(listener, &credentials, Settings::new(members.clone()))
                        .unwrap()
                })
                .collect();
            (reflectors, url)
        });
        Self {
            reflectors,
            url,
            cluster,
            files,
            _runtime: runtime,
        }
    }

    /// The `[identity]` and `[reflector]` tables of the agent of `node-a`.
    fn table(&self) -> String {
        let certificate = self.files.path().join("node-a.pem");
        put(&certificate, &self.cluster.kubelet("node-a"));
        format!(
            "[identity]\ncertificate = \"{}\"\nca = \"{}\"\n[reflector]\nurl = \"https://{}\"\n",
            certificate.display(),
            self.files.path().join("ca.crt").display(),
            self.url
        )
    }

    /// What `cp-N` pushes to `node-a` once their stream is up, the index of `cp-N` being N - 1.
    fn push(&self, index: usize, push: impl Fn(&Pushes) -> Result<(), PushError>) {
        let pushes = self.reflectors[index].pushes();
        wait_until(|| match push(&pushes) {
            Ok(()) => true,
            Err(PushError::NoStream) => false,
            Err(err) => panic!("{err:?}"),
        });
    }

    fn prewarm(&self, index: usize, image: &str) {
        let image = Reference::parse_docker_ref(image).unwrap();
        self.push(index, |pushes| pushes.prewarm("node-a", &image));
    }

    fn list(&self, index: usize, images: &[&str]) {
        let images = images
            .iter()
            .map(|image| Reference::parse_docker_ref(image).unwrap())
            .collect();
        let list = Arc::new(PrewarmList::new(images).unwrap());
        self.push(index, |pushes| pushes.list("node-a", &list));
    }
}

/// The credentials of `node` in `cluster`, from files in `dir` as kubelet writes them.
fn credentials(cluster: &Cluster, dir: &Path, node: &str) -> Arc<Credentials> {
    let credentials = Arc::new(Credentials::default());
    let certificate = dir.join(format!("{node}.pem"));
    let ca = dir.join("ca.crt");
    put(&certificate, &cluster.kubelet(node));
    put(&ca, cluster.ca());
    credentials.load_identity(&certificate).unwrap();
    credentials.load_authority(&ca).unwrap();
    credentials
}

/// `speculaire_prewarm_pulls_total` for `result`.
fn prewarms(agent: &Agent, result: &str) -> u64 {
    let series = format!("speculaire_prewarm_pulls_total{{result=\"{result}\"}} ");
    let text = agent.get("/metrics", "").text();
    text.lines()
        .find_map(|line| line.strip_prefix(&series))
        .unwrap_or_else(|| panic!("no {series}in {text}"))
        .parse()
        .unwrap()
}

/// D51: a member's `Prewarm` is one `PullImage` through containerd's CRI; the same image pushed again, by another
/// member, is dropped; a reflector that is no member has no stream to push on. CRI-O takes the same call:
/// `crates/runtime` tests both.
#[test]
fn a_members_prewarm_is_one_pull_and_a_repeat_is_dropped() {
    let members = Members::start();
    // The fake names `/` as the image filesystem, as full as the host's disk.
    let table = format!("{}[prewarm]\nmax_disk_percent = 100\n", members.table());
    let agent = Agent::spawn_on(Node::healthy(), &table, &[]);
    members.prewarm(0, "app:1");
    members.prewarm(1, "app:1");
    wait_until(|| prewarms(&agent, "ok") == 1 && prewarms(&agent, "dropped") == 1);
    members.prewarm(1, "app:1");
    wait_until(|| prewarms(&agent, "dropped") == 2);
    let image = Reference::parse_docker_ref("app:2").unwrap();
    assert_eq!(
        members.reflectors[2].pushes().prewarm("node-a", &image),
        Err(PushError::NoStream)
    );
    assert_eq!(agent.node.fake.pulls(), ["docker.io/library/app:1"]);
    let (status, lines) = agent.stop();
    assert!(status.success(), "{status}: {lines:#?}");
}

/// Question 15: over `prewarm.max_disk_percent`, a prewarm counts `no_space` and warns once; under it, set live, the
/// retry a member's list brings pulls.
#[test]
fn over_max_disk_percent_a_prewarm_waits_with_one_warning_and_the_next_list_retries_it() {
    let members = Members::start();
    let table = members.table();
    // The fake names `/` as the image filesystem: some of it is used.
    let mut agent = Agent::spawn_on(
        Node::healthy(),
        &format!("{table}[prewarm]\nmax_disk_percent = 0\n[log]\nfilter = \"debug\"\n"),
        &[],
    );
    members.list(0, &["app:1"]);
    members.prewarm(0, "app:1");
    members.prewarm(0, "app:2");
    wait_until(|| prewarms(&agent, "no_space") == 2);
    agent.rewrite(&format!(
        "{table}[prewarm]\nmax_disk_percent = 100\n[log]\nfilter = \"debug\"\n"
    ));
    agent.signal("HUP");
    agent.line(&[RELOADED]);
    // The limit applies a moment after the line: each list retries at once, until one finds it.
    wait_until(|| {
        members.list(0, &["app:1"]);
        prewarms(&agent, "ok") == 1
    });
    assert_eq!(agent.node.fake.pulls(), ["docker.io/library/app:1"]);
    let (status, lines) = agent.stop();
    assert!(status.success(), "{status}: {lines:#?}");
    let warned = lines
        .iter()
        .filter(|l| l.contains("prewarm pulls are skipped"))
        .count();
    assert_eq!(warned, 1, "{lines:#?}");
}
