// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The gate's NRI plugin (D9, D41, D64): it registers with the runtime's NRI, again at once when the runtime closes the
//! connection, then every second until it succeeds. Each `CreateContainer` gets the [`decision`] of its image.

pub mod decision;

use std::future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use metrics::{Counter, Histogram};
use speculaire_mirror::listed::Listed;
use speculaire_nri::api::{Container, PodSandbox};
use speculaire_nri::{
    Answer, Configuration, End, Handler, OnFailure, REGISTRATION_TIMEOUT, create, serve,
};
use speculaire_runtime::detect::Runtime;
use speculaire_runtime::identity::NodeIdentity;
use tokio::net::UnixStream;
use tokio::sync::{Notify, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};
use tracing::{Instrument as _, Span, debug, debug_span, error, field, info, instrument, warn};

use self::decision::running::Running;
use self::decision::{Decider, Decision, Settings, Verifier};
use crate::config;
use crate::status::Status;
use crate::telemetry::{
    self, GATE_SECONDS, GATE_TOTAL, Handles, IDENTITY_PATH, NRI_CONNECTED, Versions,
};

/// How long the gate waits between two connections, unless the last one lasted longer (D41).
const RETRY: Duration = Duration::from_secs(1);

/// The gate's connection to the runtime's NRI, held while the agent serves.
pub struct Gate {
    settings: watch::Sender<Arc<Settings>>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Gate {
    /// Connects to NRI's `socket` as the plugin of `runtime`, the node's, whose image identity path `identity` reads
    /// `listed` (D169, D170), and decides each container from the verdicts of `verifier` under `gate` (D172). Each
    /// `Configure` checks `gate.wait` against the runtime's request timeout (D41, D168). `status` follows the
    /// registration.
    #[must_use]
    pub fn start(
        socket: PathBuf,
        runtime: Runtime,
        (identity, listed): (NodeIdentity, Listed),
        verifier: Verifier,
        gate: &config::Gate,
        status: Arc<Status>,
    ) -> Self {
        exempted(gate);
        let (settings, read) = watch::channel(Arc::new(Settings::new(gate)));
        let (stop, stopped) = oneshot::channel();
        let reloads = read.clone();
        let decider = Arc::new(Decider::new(Arc::new(identity), verifier, read));
        let (synchronized, running) = watch::channel(Arc::default());
        let plugin = Plugin {
            runtime,
            decider: Arc::clone(&decider),
            status,
            versions: Mutex::new(None),
            path: Mutex::new(None),
            mode: Mutex::new(None),
            refused: Notify::new(),
            synchronized,
            decisions: Handles::default(),
            seconds: Handles::default(),
        };
        let task = tokio::spawn(async move {
            // The list and containerd's image store outlive a connection, so a new one finds them already read. Once
            // the runtime's list ends, the last one read stays.
            let keep = async {
                listed
                    .each(|list| {
                        if let Some(list) = list {
                            decider.keep(list);
                        }
                    })
                    .await;
                future::pending::<()>().await;
            };
            tokio::select! {
                () = connect(socket, plugin, reloads, stopped) => {}
                () = keep => {}
                () = decider.identity().follow() => {}
                () = decider.watch_running(running) => {}
            }
        });
        Self {
            settings,
            stop,
            task,
        }
    }

    /// Takes the `[gate]` settings of a reload, which the next decision reads and the next `Configure` checks. A changed
    /// `gate.mode` registers the plugin again, so that NRI reads its failure policy (D198).
    pub fn set(&self, gate: &config::Gate) {
        self.settings.send_replace(Arc::new(Settings::new(gate)));
    }

    /// Closes the connection (D39 step 6).
    pub async fn stop(self) {
        // An error means the task already ended, which its join says.
        let _ = self.stop.send(());
        if let Err(err) = self.task.await {
            error!(%err, "the gate's NRI connection panicked");
        }
    }
}

/// Logs the exemptions of `gate` (D18).
fn exempted(gate: &config::Gate) {
    let exempt = &gate.exempt;
    let images: Vec<String> = exempt.images.iter().map(ToString::to_string).collect();
    info!(namespaces = ?exempt.namespaces, ?images, "the gate allows these namespaces and images unchecked");
}

/// Connects until `stop`, and plays the plugin on each connection; connects again when `settings` change `gate.mode`.
async fn connect(
    socket: PathBuf,
    plugin: Plugin,
    mut settings: watch::Receiver<Arc<Settings>>,
    mut stop: oneshot::Receiver<()>,
) {
    // `Delay`: a connection that lasted past `RETRY` is followed by one at once, a failed one by one after `RETRY`.
    let mut attempts = tokio::time::interval(RETRY);
    attempts.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Whether the failure to connect is already reported: a runtime that stays down warns once.
    let mut down = false;
    loop {
        tokio::select! {
            biased;
            _ = &mut stop => return,
            _ = attempts.tick() => {}
        }
        let stream = match UnixStream::connect(&socket).await {
            Ok(stream) => stream,
            Err(err) if down => {
                debug!(socket = %socket.display(), %err, "cannot connect to NRI");
                continue;
            }
            Err(err) => {
                warn!(socket = %socket.display(), %err, "cannot connect to NRI: trying again every second");
                down = true;
                continue;
            }
        };
        down = false;
        let (reader, writer) = stream.into_split();
        *plugin
            .mode
            .lock()
            .expect("no thread panics holding the mode") = None;
        // Leaving the select drops the session, which closes the connection.
        let end = tokio::select! {
            biased;
            _ = &mut stop => return,
            () = plugin.refused.notified() => None,
            () = mode_changed(&plugin.mode, &mut settings) => {
                plugin.registered(false);
                info!("gate.mode changed: registering with NRI again, which reads the failure policy only then (D198)");
                continue;
            }
            end = serve(reader, writer, &plugin, REGISTRATION_TIMEOUT)
                .instrument(debug_span!("nri connection", socket = %socket.display())) => Some(end),
        };
        plugin.registered(false);
        match end {
            // D64: a runtime that is not the node's stays refused until the agent restarts.
            None => {
                // An error means the gate was dropped, which also means stop.
                let _ = stop.await;
                return;
            }
            Some(end @ (End::Shutdown | End::Closed)) => info!(%end, "registering with NRI again"),
            Some(end) => warn!(%end, "registering with NRI again"),
        }
    }
}

/// Returns once `gate.mode` in `settings` is not `configured`, the one the connection's `Configure` answered: NRI holds
/// that failure policy until the plugin registers again (v0.12.5 `pkg/adaptation/plugin.go:502`, D198).
async fn mode_changed(
    configured: &Mutex<Option<config::Mode>>,
    settings: &mut watch::Receiver<Arc<Settings>>,
) {
    loop {
        // An error means the gate was dropped, which also means stop.
        if settings.changed().await.is_err() {
            return future::pending().await;
        }
        let mode = settings.borrow_and_update().mode;
        let configured = *configured
            .lock()
            .expect("no thread panics holding the mode");
        if configured.is_some_and(|configured| configured != mode) {
            return;
        }
    }
}

/// The plugin's handler.
struct Plugin {
    /// The node's runtime, which `Configure` must name (D64).
    runtime: Runtime,
    /// Decides each container, through the image identity the node's runtime gives (D169, D172).
    decider: Arc<Decider>,
    status: Arc<Status>,
    /// The versions `speculaire_build_info` names: none until the first `Configure` (D168).
    versions: Mutex<Option<Versions>>,
    /// The path `speculaire_identity_path` names: none until the first `Configure` (D170).
    path: Mutex<Option<&'static str>>,
    /// The `gate.mode` whose failure policy the connection's `Configure` answered: none before it (D198).
    mode: Mutex<Option<config::Mode>>,
    /// Notified when `Configure` names a runtime that is not the node's.
    refused: Notify,
    /// The containers of the latest `Synchronize` (D175).
    synchronized: watch::Sender<Arc<Vec<Running>>>,
    /// `speculaire_gate_total`, by `mode`, `result` and `stale`.
    decisions: Decisions,
    /// `speculaire_gate_seconds`, by `path`.
    seconds: Handles<&'static str, Histogram>,
}

/// `speculaire_gate_total`'s handles, by `mode`, `result` and `stale`.
type Decisions = Handles<(&'static str, &'static str, &'static str), Counter>;

impl Plugin {
    /// Records how long a `CreateContainer` took from `started`, under the path in use.
    fn took(&self, started: Instant) {
        let path = self.decider.identity().path();
        let seconds = self.seconds.get(
            path,
            |path| metrics::histogram!(GATE_SECONDS, "path" => path),
        );
        seconds.record(started.elapsed());
    }

    /// Records whether the plugin is registered, for `/readyz` and `speculaire_nri_connected`.
    fn registered(&self, registered: bool) {
        self.status.nri_registered(registered);
        metrics::gauge!(NRI_CONNECTED).set(u8::from(registered));
    }

    /// Moves `speculaire_build_info` to `versions`, setting the series it named before to 0 (D168).
    fn name(&self, versions: Versions) {
        let mut named = self
            .versions
            .lock()
            .expect("no thread panics holding the versions");
        if named.as_ref() != Some(&versions) {
            if let Some(before) = &*named {
                telemetry::build_info(before).set(0);
            }
            telemetry::build_info(&versions).set(1);
            *named = Some(versions);
        }
    }

    /// Chooses the identity path by the runtime's version, and moves `speculaire_identity_path` to it, setting the series
    /// it named before to 0 (D170, D242). On `annotation`, warns of the gap D15 accepts.
    fn choose_path(&self, runtime_version: &str) {
        let path = self.decider.identity().configure(runtime_version);
        let mut chosen = self.path.lock().expect("no thread panics holding the path");
        if let Some(before) = chosen.replace(path) {
            metrics::gauge!(IDENTITY_PATH, "path" => before).set(0);
        }
        metrics::gauge!(IDENTITY_PATH, "path" => path).set(1);
        if path == "annotation" {
            warn!(
                runtime_version,
                "containerd below 2.4 names no image: the gate identifies a container's image by the name containerd \
                 annotates it with, and rejects the container when its snapshot does not rest on that image's layers. \
                 An image retagged after the pull to one of the same layers and another config passes as the old one \
                 (identity gap, D15)"
            );
        }
    }
}

impl Handler for Plugin {
    fn configure(&self, configuration: &Configuration) -> OnFailure {
        let runtime = self.runtime.name();
        if configuration.runtime_name != runtime {
            error!(
                configured = configuration.runtime_name,
                detected = runtime,
                "NRI's Configure names a runtime that is not the node's: the gate closes its connection and registers \
                 again only when the agent restarts"
            );
            self.refused.notify_one();
            return OnFailure::Allow;
        }
        let versions = Versions {
            runtime,
            runtime_version: configuration.runtime_version.clone(),
            nri_version: configuration.nri_version.clone(),
        };
        info!(
            runtime,
            runtime_version = versions.runtime_version,
            nri_version = versions.nri_version,
            "registered with NRI"
        );
        let settings = self.decider.settings();
        let wait = settings.wait;
        let timeout = configuration.request_timeout;
        if wait.saturating_mul(2) >= timeout {
            error!(
                gate_wait = ?wait,
                request_timeout = ?timeout,
                "gate.wait is not below half of the request timeout NRI's Configure gives: a container whose verdict is \
                 pending may outlast the runtime's wait (D41)"
            );
        }
        self.choose_path(&versions.runtime_version);
        self.name(versions);
        *self.mode.lock().expect("no thread panics holding the mode") = Some(settings.mode);
        self.registered(true);
        // In `audit`, a stalled agent must not reject what its answer would allow (D54, D198).
        match settings.mode {
            config::Mode::Enforce => OnFailure::Reject,
            config::Mode::Audit => OnFailure::Allow,
        }
    }

    // The gate is ready without it (Q4).
    fn synchronize(&self, pods: Vec<PodSandbox>, containers: Vec<Container>) {
        self.synchronized
            .send_replace(Arc::new(Running::listed(pods, containers)));
    }

    // The fast path's requests take microseconds and get no span: the `gate` audit event records each (D232).
    #[instrument(name = "gate request", level = "debug", skip_all, fields(
        namespace = request.pod.map(|pod| pod.namespace),
        pod = request.pod.map(|pod| pod.name),
        container = request.container.map(|container| container.name),
        path = self.decider.identity().path(),
        result = field::Empty,
    ))]
    async fn create_container(&self, request: &create::Request<'_>, deadline: Instant) -> Answer {
        let started = Instant::now();
        let settings = self.decider.settings();
        let decision = self.decider.decide(request, &settings, deadline).await;
        Span::current().record("result", decision.result());
        self.took(started);
        answer(&decision, &settings, &self.decisions)
    }

    // A stored verdict, on a path that reads the identity from memory: no task, and nothing allocated (D189).
    fn answer_now(&self, request: &create::Request<'_>) -> Option<Answer> {
        let started = Instant::now();
        let settings = self.decider.settings();
        let decision = self.decider.decide_now(request, &settings)?;
        self.took(started);
        Some(answer(&decision, &settings, &self.decisions))
    }

    fn overloaded(&self, request: &create::Request<'_>) -> Answer {
        let settings = self.decider.settings();
        let decision = self.decider.overloaded(request, &settings);
        answer(&decision, &settings, &self.decisions)
    }
}

/// The answer `decision` gets under `settings`, counted under `speculaire_gate_total` through `decisions`.
fn answer(decision: &Decision, settings: &Settings, decisions: &Decisions) -> Answer {
    let stale = if decision.stale() { "true" } else { "false" };
    let labels = (settings.mode.name(), decision.result(), stale);
    let total = decisions.get(labels, |(mode, result, stale)| {
        metrics::counter!(GATE_TOTAL, "mode" => mode, "result" => result, "stale" => stale)
    });
    total.increment(1);
    decision.answer(settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_reload_swaps_the_settings_the_next_decision_reads() {
        let gate = config::Gate::default();
        let (settings, read) = watch::channel(Arc::new(Settings::new(&gate)));
        let (stop, _) = oneshot::channel();
        let gate = Gate {
            settings,
            stop,
            task: tokio::spawn(async {}),
        };
        assert_eq!(read.borrow().mode, config::Mode::Audit);
        let reloaded = config::parse("[gate]\nmode = \"enforce\"\nwait = 0.1\n")
            .expect("the settings parse")
            .0;
        gate.set(&reloaded.gate);
        assert_eq!(read.borrow().mode, config::Mode::Enforce);
        assert_eq!(read.borrow().wait, Duration::from_millis(100));
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_reload_that_changes_the_configured_mode_asks_to_register_again() {
        let audit = config::Gate::default();
        let enforce = config::parse("[gate]\nmode = \"enforce\"\n")
            .expect("the settings parse")
            .0
            .gate;
        let (settings, mut read) = watch::channel(Arc::new(Settings::new(&audit)));
        let configured = Mutex::new(None);
        let changed = async |configured: &Mutex<Option<config::Mode>>,
                             read: &mut watch::Receiver<Arc<Settings>>,
                             gate: &config::Gate| {
            settings.send_replace(Arc::new(Settings::new(gate)));
            tokio::time::timeout(Duration::from_secs(1), mode_changed(configured, read))
                .await
                .is_ok()
        };
        assert!(
            !changed(&configured, &mut read, &enforce).await,
            "before Configure"
        );
        *configured.lock().expect("no panic") = Some(config::Mode::Enforce);
        assert!(
            !changed(&configured, &mut read, &enforce).await,
            "same mode"
        );
        assert!(changed(&configured, &mut read, &audit).await, "other mode");
    }
}
