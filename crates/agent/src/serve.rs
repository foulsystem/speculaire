// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The agent process: loads the config, then serves until SIGTERM, reloading on SIGHUP and on file changes (D30).

use std::collections::HashSet;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::Context as _;
use jiff::Timestamp;
use speculaire_artifacts::follow::Fetching;
use speculaire_artifacts::{Discovery, Limits, Store};
use speculaire_mirror::cache::Cache;
use speculaire_mirror::clearance::Clearance;
use speculaire_mirror::fetch::{self, Fetcher, Holder};
use speculaire_mirror::listed::Listed;
use speculaire_mirror::peer::Uploads;
use speculaire_mirror::relay::Relay;
use speculaire_mirror::tls::Tls;
use speculaire_mirror::{Local, Serving};
use speculaire_oci::platform::Matcher;
use speculaire_oci::reference::Digest;
use speculaire_pki::node::Credentials;
use speculaire_reflect::client::{self, Client, Holdings, LookupError, Lookups, Source};
use speculaire_reflect::prewarm::{Plan, Resolve};
use speculaire_reflect::{Member, Reflector, Settings, Zone, Zones};
use speculaire_runtime::content::{self, Blob, Content};
use speculaire_runtime::detect::Runtime;
use speculaire_runtime::inventory::{Change, Inventory, Update};
use speculaire_runtime::registries::{self, Registries, Reloaded};
use speculaire_runtime::watch::Watch;
use speculaire_runtime::{Fallback, Node as RuntimeNode, NodeContent, images};
use speculaire_verify::{Engine, Policies, Running, Signatures};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::watch;
use tokio::time::{Duration, Interval, MissedTickBehavior, interval};
use tracing::{debug, error, info, warn};

use crate::cache::{Caches, Saver};
use crate::config::{self, Config, PeerAddress, PeerZone, Role};
use crate::followed::Followed;
use crate::gate::Gate;
use crate::gate::decision::Verifier;
use crate::gate::decision::running::SYNCHRONIZE_WAIT;
use crate::identity::Identity;
use crate::log::{self, Logs};
use crate::node::Node;
use crate::prewarm::Resolver;
use crate::pulls::Prewarm;
use crate::refetch::Refetch;
use crate::state::State;
use crate::status::{self, Status};
use crate::{listen, open_files, panics, systemd, telemetry, trust, zone};

/// Runs the agent with the config at `path`.
///
/// # Errors
///
/// When the config is invalid, which stops startup before any listener opens (D30), or a listener cannot open.
pub fn run(path: &Path) -> anyhow::Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads())
        .enable_all()
        .build()
        .context("starting the runtime")?;
    let signals = {
        let _entered = runtime.enter();
        Signals::new()?
    };
    // Stamped before the first read, so that a write during it is a change the first poll finds (D93).
    let watch = Watch::new(vec![path.to_owned()]);
    let (config, unknown) = config::load(path)?;
    let logs = {
        let _entered = runtime.enter();
        log::install(&config)?
    };
    panics::install();
    warn_unknown(&unknown);
    open_files::raise();
    let policy = Followed::read("the policy file", config.verify.policy.get(), read_policy)?;
    let trust = trust::Source::read(&config.verify)?;
    let node = Node::new(&config);
    let node = preflight(&node, config.gate.wait.get())?;
    let state = State::new(&config);
    let served = runtime.block_on(serve(
        path, signals, watch, config, logs, node, policy, trust,
    ));
    // The tasks still writing state end with the runtime (D276).
    drop(runtime);
    state.remove_if_unconfigured();
    served
}

/// The runtime's worker threads: one per CPU, at most [`WORKERS_MAX`] (D245).
fn worker_threads() -> usize {
    std::thread::available_parallelism().map_or(1, |cpus| cpus.get().min(WORKERS_MAX))
}

/// Past 4 workers, each holds its own allocator heap and adds anonymous memory, and no pull gets faster (D245).
const WORKERS_MAX: usize = 4;

/// The signals the agent handles, from the start of [`run`]: as a container's PID 1, the agent is sent no signal it has
/// no handler for, and a SIGTERM lost during startup would leave it running until the grace period's SIGKILL. A signal
/// that arrives during startup is handled once it is done.
struct Signals {
    hangup: Signal,
    terminate: Signal,
    interrupt: Signal,
}

impl Signals {
    /// Installs the handlers; needs the runtime's context.
    fn new() -> anyhow::Result<Self> {
        Ok(Self {
            hangup: signal(SignalKind::hangup()).context("handling SIGHUP")?,
            terminate: signal(SignalKind::terminate()).context("handling SIGTERM")?,
            interrupt: signal(SignalKind::interrupt()).context("handling SIGINT")?,
        })
    }
}

/// Reads the policy file, refusing to start on one that does not parse (D30); a missing file is no policy (D142).
fn read_policy(path: &Path) -> anyhow::Result<Arc<Policies>> {
    let policies = Policies::load(path)?;
    info!(path = %path.display(), count = policies.iter().count(), "policy read");
    Ok(Arc::new(policies))
}

/// Refuses to start on a node where the agent would mirror or gate wrongly (D86), naming each file and key; returns the
/// node as the runtime it has runs on it. `wait` is `gate.wait`, checked against the runtime's NRI request timeout
/// (D41, D64).
fn preflight(node: &Node, wait: Duration) -> anyhow::Result<RuntimeNode> {
    let runtime = node.runtime()?;
    let on = node.on(runtime);
    let problems = on.preflight(&node.target, wait, SystemTime::now());
    if problems.is_empty() {
        info!(%runtime, "preflight passed");
        return Ok(on);
    }
    let lines: Vec<String> = problems
        .iter()
        .map(|problem| format!("  {problem}"))
        .collect();
    anyhow::bail!(
        "{} problem{} on this node keep{} the agent from starting ({runtime}):\n{}",
        problems.len(),
        if problems.len() == 1 { "" } else { "s" },
        if problems.len() == 1 { "s" } else { "" },
        lines.join("\n")
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "the startup, step by step in order, then the loop"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "what the startup before the runtime made, in order"
)]
async fn serve(
    path: &Path,
    signals: Signals,
    mut watch: Watch,
    mut config: Config,
    logs: Logs,
    node: RuntimeNode,
    mut policy: Followed<Arc<Policies>>,
    trust: trust::Source,
) -> anyhow::Result<()> {
    let Signals {
        mut hangup,
        mut terminate,
        mut interrupt,
    } = signals;
    let metrics = telemetry::install()?;
    let role = *config.role.get();
    if role == Role::Reflector {
        speculaire_reflect::metrics::describe();
    }
    let status = Arc::new(Status::new(metrics.clone(), role == Role::Reflector));
    status.apply(&config.debug);
    let configured = *config.metrics.address.get();
    let listener = listen::listen(configured)
        .await
        .with_context(|| format!("listening on metrics.address {configured}"))?;
    // The bound address: port 0 in the config is the one the kernel picked.
    let address = listener
        .local_addr()
        .context("reading the status listener's address")?;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(status::serve(
        listener,
        status::router(Arc::clone(&status)),
        async {
            // An error means the sender is gone, which also means stop.
            let _ = stopped.await;
        },
    ));
    tokio::spawn(async move {
        let mut upkeep = tokio::time::interval(telemetry::UPKEEP_PERIOD);
        loop {
            upkeep.tick().await;
            metrics.run_upkeep();
        }
    });
    info!(%address, "status listener open");
    // Held while the agent serves; TUF refreshes it (D143), and a pinned file is read again as it changes (D30).
    let mut trust = trust.hold(Timestamp::now()).await;
    // P2P waits for the identity; readiness does not (D16, D45).
    let mut identity = Identity::load(&config.identity);
    // `/readyz` answers 503 until the mirror listens and the artifact store is open (D45, D121); an agent that cannot
    // open either stops (D55).
    let registries = node.registries();
    report_registries(registries.reload());
    // One client for all that asks the images' registries: they share its connections and tokens (D88).
    let upstream = Arc::new(speculaire_registry::Client::new());
    let (mirror, fetching) =
        start_mirror(&config, &node, Arc::clone(&registries), &upstream).await?;
    // Discovery waits for a reflector stream, so that it asks peers before upstream, and asks a root again soon when it
    // failed just after one came up (D126, D134). Without `reflector.url` the sender drops: discovery waits for none.
    let (up, last_up) = watch::channel(None);
    // The zone task alone sets the zone; the agent tells it where the zone comes from (D223).
    let (zone, known) = watch::channel(config.peer.zone.zone());
    let (source, sources) = watch::channel(zone_source(&config, &identity));
    let api = zone::Api::new(
        |name| std::env::var(name).ok(),
        PathBuf::from(zone::KUBELET_CONF),
        &config.identity,
    );
    tokio::spawn(zone::follow(sources, zone, api));
    let links = Links {
        up: config.reflector.url.get().get().is_some().then_some(up),
        zone: known,
        status: Arc::clone(&status),
    };
    let (store, verifier, saver) = start_discovery(
        &config,
        &node,
        (&mirror, fetching),
        (Arc::clone(&registries), Arc::clone(&upstream)),
        last_up,
        (policy.subscribe(), trust.subscribe()),
    )?;
    status.mirror_listening();
    // The gate registers once the verdicts are loaded; `/readyz` waits for it (D41, D45).
    let gate = Gate::start(
        config.nri.socket.get().get().to_owned(),
        node.runtime(),
        (node.identity(), mirror.listed.clone()),
        verifier.clone(),
        &config.gate,
        Arc::clone(&status),
    );
    // The reflector resolves `prewarm.images` as the node pulls, its own mirror left out (D17, D185).
    let resolver: Arc<dyn Resolve> = Arc::new(Resolver::new(
        Arc::clone(&registries),
        upstream,
        config.mirror.address.get().get().to_string(),
    ));
    let (plan, plans) = tokio::sync::watch::channel(config.prewarm.plan());
    let (zones, zoning) = tokio::sync::watch::channel(config.peer.zones.into());
    let mut reflector = None;
    open_reflector(
        &config,
        &identity,
        (&resolver, &plans, &zoning),
        &mut reflector,
        &status,
    )
    .await;
    let mut sharing = None;
    open_sharing(
        &config,
        &identity,
        &mirror,
        &node,
        &store,
        &links,
        &mut sharing,
    );
    systemd::watchdog();
    systemd::ready();

    let mut period = config.config.poll_interval.get();
    let mut poll = polls(period);
    // D93: a poll reads a file again when it differs from its stamp, taken before the last read; SIGHUP always does.
    loop {
        let forced = tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            _ = hangup.recv() => true,
            _ = poll.tick() => false,
        };
        let stamped = if forced {
            Some(watch.again())
        } else {
            watch.changed()
        };
        if let Some(now) = stamped {
            watch = now;
            reload(path, &mut config, &logs);
            mirror.apply(&config);
            status.apply(&config.debug);
            verifier
                .verdicts
                .set_stale_max(config.verify.stale_max.get());
            gate.set(&config.gate);
            plan.send_replace(config.prewarm.plan());
            // The zone task reads the node again only on a new source.
            zones.send_replace(config.peer.zones.into());
        }
        if forced {
            report_registries(registries.reload());
            identity.reload();
            policy.reload(config.verify.policy.get());
            trust.reload();
        } else {
            if let Some(reloaded) = registries.poll() {
                report_registries(reloaded);
            }
            identity.poll();
            policy.poll(config.verify.policy.get());
            trust.poll();
        }
        open_reflector(
            &config,
            &identity,
            (&resolver, &plans, &zoning),
            &mut reflector,
            &status,
        )
        .await;
        open_sharing(
            &config,
            &identity,
            &mirror,
            &node,
            &store,
            &links,
            &mut sharing,
        );
        zone::replace(&source, zone_source(&config, &identity));
        if let Some(sharing) = &sharing {
            sharing.prewarm.set_limit(config.prewarm.max_disk_percent);
        }
        if config.config.poll_interval.get() != period {
            period = config.config.poll_interval.get();
            poll = polls(period);
        }
    }

    // D39, step 1.
    systemd::stopping();
    status.stop();
    info!("stopping");
    // The runtime's followers end as the teardown cuts them, without a warning.
    node.stop();
    shut_down(&config, mirror, sharing, reflector).await;
    // D39, step 5.
    saver.stop().await;
    // D39, step 6: NRI goes last, so that a container created while the agent stops still gets its verdict.
    gate.stop().await;
    // An error means the server already ended; its result says why.
    let _ = stop.send(());
    server.await.context("the status listener panicked")
}

/// D39, steps 2 to 4: the peer API answers 503 and the mirror 404 from now on, and both drain; a stopping reflector
/// closes the streams of its agents.
async fn shut_down(
    config: &Config,
    mirror: Mirror,
    sharing: Option<Sharing>,
    reflector: Option<Reflector>,
) {
    mirror.uploads.stop();
    let mirror = mirror.stop();
    let peers = match sharing {
        Some(Sharing {
            client,
            peers,
            prewarm,
        }) => {
            prewarm.stop().await;
            client.stop().await;
            Some(peers)
        }
        None => None,
    };
    if let Some(reflector) = reflector {
        reflector.stop().await;
    }
    // The connections open on both send what is in flight, then close (D39 step 4, D103); a listener closes once its
    // connections have, or with the process when they are cut (D177).
    let peers = async {
        if let Some(peers) = peers {
            peers.stop().await;
        }
    };
    let drain = config.shutdown.drain_timeout.get();
    let transfers = async { tokio::join!(peers, mirror) };
    if tokio::time::timeout(drain, transfers).await.is_err() {
        warn!(
            ?drain,
            "transfers still in flight at shutdown.drain_timeout are cut"
        );
    }
}

/// Warns once for each key of the config this version does not know, and goes on without it (D241).
fn warn_unknown(keys: &[String]) {
    for key in keys {
        warn!(key, "config key unknown to this version, ignored");
    }
}

/// Swaps in the config at `path`, or keeps `running` and counts the failure (D30).
fn reload(path: &Path, running: &mut Config, logs: &Logs) {
    match config::load(path) {
        Err(err) => {
            metrics::counter!(telemetry::CONFIG_RELOAD_FAILURES).increment(1);
            let err = anyhow::Error::from(err);
            error!(
                error = format_args!("{err:#}"),
                "config reload failed; the previous config stays in use"
            );
        }
        Ok((mut new, unknown)) => {
            warn_unknown(&unknown);
            for key in new.keep_restart_keys(running) {
                warn!(
                    key,
                    "config reload: this key changes only on restart; the running value stays"
                );
            }
            logs.apply(&new.log, &new.audit);
            *running = new;
            debug!(path = %path.display(), "config reloaded");
        }
    }
}

/// Reports a read of the registry config (D91). A config that is not valid stays unread: the one held serves, and the
/// failure is logged and counted. A credential, certificate or key file that cannot be used does not fail the read: each
/// is logged, and the reload counts as one failure however many there are (D92).
fn report_registries(reloaded: Result<Reloaded, registries::Error>) {
    match reloaded {
        Ok(reloaded) => {
            debug!("registry config reloaded");
            if !reloaded.problems.is_empty() {
                metrics::counter!(telemetry::CONFIG_RELOAD_FAILURES).increment(1);
            }
            for problem in &reloaded.problems {
                error!(
                    error = %problem,
                    "registry config reloaded with a file left out"
                );
            }
        }
        Err(err) => {
            metrics::counter!(telemetry::CONFIG_RELOAD_FAILURES).increment(1);
            error!(
                error = %err,
                "registry config reload failed; the previous registry config stays in use"
            );
        }
    }
}

/// The mirror, listening, and what stops it.
struct Mirror {
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    /// The relay, where the node has one.
    relay: Option<Arc<Relay>>,
    /// The cap on the peer API's bodies, which it holds from startup so that a reload reaches it before it opens.
    uploads: Arc<Uploads>,
    /// What fetches from peers, linked to the reflectors once the agent shares.
    fetcher: Fetcher,
    /// What checks that upstream gives the node a manifest the mirror serves (D298).
    clearance: Arc<Clearance>,
    /// The images the runtime lists, whose tags the agent announces and the peer API resolves (D123).
    listed: Listed,
    /// What fetches the layers a prewarm pull left without a blob, where the node announces from (D195).
    refetch: Arc<Refetch>,
}

impl Mirror {
    /// Gives the mirror the live keys of `config`: a lowered `blob_cache.max_size` evicts at the next blob kept (D91),
    /// `peer.max_uploads` caps the next upload (D24), `peer.stall_timeout` and `peer.deny_ttl` reach the next fetch, and
    /// `mirror.check_access` the next manifest (D310).
    fn apply(&self, config: &Config) {
        if let Some(relay) = &self.relay {
            relay.cache().set_max(config.blob_cache.max_size.get());
        }
        self.uploads.set_limit(config.peer.max_uploads.get());
        self.fetcher.set(fetch_settings(config));
        self.clearance.set(config.mirror.check_access);
    }

    /// Opens the peer API on the address `fixed` gives, serving what [`Self::inventory`] and `store` announce; `status`
    /// waits for it (D297).
    fn open_peers(
        &self,
        node: &RuntimeNode,
        store: Arc<Store>,
        fixed: impl Future<Output = Option<SocketAddr>> + Send + 'static,
        credentials: Arc<Credentials>,
        status: Arc<Status>,
    ) -> Peers {
        let content = match &self.relay {
            Some(relay) => Served::Cache(Arc::clone(relay.cache())),
            None => Served::Runtime(node.content()),
        };
        Peers::open(
            content,
            self.listed.clone(),
            store,
            fixed,
            credentials,
            Arc::clone(&self.uploads),
            status,
        )
    }

    /// What the node serves to peers: the blob cache where the node relays (D67), else the runtime's content.
    fn inventory(&self, node: &RuntimeNode) -> Arc<dyn Inventory> {
        match &self.relay {
            Some(relay) => Arc::<Cache>::clone(relay.cache()),
            None => node.inventory(),
        }
    }

    /// The manifests the node holds, for discovery: the blob cache where the node relays, else the runtime's content.
    fn manifests(&self, node: &RuntimeNode) -> Arc<dyn speculaire_artifacts::Local> {
        match &self.relay {
            Some(relay) => Arc::<Cache>::clone(relay.cache()),
            None => Arc::new(node.content()),
        }
    }

    /// Answers every request 404 from now on (D39 step 2); the future returned ends once the connections open have
    /// closed (step 4).
    fn stop(self) -> impl Future<Output = ()> {
        // An error means the mirror already ended.
        let _ = self.stop.send(());
        let task = self.task;
        async move {
            if let Err(err) = task.await {
                error!(error = %err, "the mirror panicked");
            }
        }
    }
}

/// What checks that upstream gives the node each manifest the mirror serves (D298), unless `mirror.check_access` is off
/// (D310).
fn clearance(
    config: &Config,
    registries: &Arc<dyn Registries>,
    upstream: &Arc<speculaire_registry::Client>,
) -> Arc<Clearance> {
    let mirror = config.mirror.address.get().get().to_string();
    let clearance = Arc::new(Clearance::new(
        Arc::clone(registries),
        Arc::clone(upstream),
        mirror,
    ));
    clearance.set(config.mirror.check_access);
    clearance
}

/// Opens the mirror on `mirror.address` with the certificates of `configure` (D14, D55). On containerd it serves what
/// the node holds; on CRI-O it relays pulls through the blob cache (D66, D67). Discovery hears of each manifest it is
/// asked for, and of the pulls it serves, through the [`Fetching`] returned (D152, D240).
async fn start_mirror(
    config: &Config,
    node: &RuntimeNode,
    registries: Arc<dyn Registries>,
    upstream: &Arc<speculaire_registry::Client>,
) -> anyhow::Result<(Mirror, Fetching)> {
    let directory = config.mirror.directory.get().get();
    let tls = Arc::new(Tls::load(directory).with_context(|| {
        format!(
            "loading the mirror's certificates from {}: run `speculaire configure`",
            directory.display()
        )
    })?);
    let configured = config.mirror.address.get().get();
    let listener = tokio::net::TcpListener::bind(configured)
        .await
        .with_context(|| format!("listening on mirror.address {configured}"))?;
    let address = listener
        .local_addr()
        .context("reading the mirror's address")?;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    // An error means the sender is gone, which also means stop.
    let stopped = async { stopped.await.unwrap_or(()) };
    let uploads = Arc::new(Uploads::new(config.peer.max_uploads.get()));
    let blobs = config.blob_cache.directory.get().get();
    let fetcher = Fetcher::new(fetch_settings(config));
    speculaire_mirror::metrics::describe_fetch();
    let (tell, asked) = tokio::sync::mpsc::unbounded_channel();
    let (serve, serving) = watch::channel(Serving::default());
    let clearance = clearance(config, &registries, upstream);
    let (task, relay, listed, refetch) = match node.fallback() {
        Fallback::PerBlob => {
            let NodeContent::Containerd(containerd) = node.content() else {
                anyhow::bail!("a runtime fetched per blob keeps no content store");
            };
            let refetch = Refetch::store(
                containerd,
                fetcher.clone(),
                Arc::clone(&registries),
                Arc::clone(upstream),
                configured.to_string(),
            );
            let local = Local::new(node.content(), fetcher.clone(), Arc::clone(&clearance));
            (
                tokio::spawn(speculaire_mirror::serve(
                    listener,
                    tls,
                    Arc::new(local),
                    tell,
                    serve,
                    stopped,
                )),
                None,
                Listed::follow(node.images()),
                refetch,
            )
        }
        Fallback::Relay => {
            let cache = Cache::open(blobs, config.blob_cache.max_size.get())
                .with_context(|| format!("opening the blob cache {}", blobs.display()))?;
            let relay = Arc::new(Relay::new(
                cache,
                fetcher.clone(),
                registries,
                Arc::clone(upstream),
                node.images(),
                Arc::clone(&clearance),
            ));
            speculaire_mirror::metrics::describe_relay();
            tokio::spawn({
                let relay = Arc::clone(&relay);
                async move { relay.evict_when_over().await }
            });
            let task = tokio::spawn(speculaire_mirror::serve(
                listener,
                tls,
                Arc::clone(&relay),
                tell,
                serve,
                stopped,
            ));
            let listed = relay.listed().clone();
            let refetch = Refetch::relay(node.socket().to_owned(), Arc::clone(&relay));
            (task, Some(relay), listed, refetch)
        }
    };
    info!(%address, "mirror open");
    Ok((
        Mirror {
            stop,
            task,
            relay,
            uploads,
            fetcher,
            clearance,
            listed,
            refetch: Arc::new(refetch),
        },
        Fetching {
            fetched: asked,
            serving,
            grace: config.artifacts.grace.get().get(),
        },
    ))
}

/// How long discovery waits at startup for `last_up` to say a reflector stream is up, before it starts without peers.
const LINK_WAIT: Duration = Duration::from_secs(10);

/// Opens the artifact store and discovers the artifacts of each image the runtime lists, from the store, then peers
/// through the mirror's fetcher, then upstream (D121, D126); the store is what the node serves of them (D124).
///
/// Discovery starts once `last_up` holds the time a reflector stream came up, or its sender drops, or after
/// [`LINK_WAIT`]: a root it found unreachable waits [`speculaire_artifacts::discover::RETRY`], so its first pass asks
/// peers when the node has any. A manifest the mirror tells of in `fetching` starts a discovery too, and the store keeps
/// what it names for `artifacts.grace` unless it is listed (D152, D153); the roots a listing queues wait for the pulls
/// it serves (D240). The store is collected from the first listing on (D131).
///
/// The verdict engine verifies each root against the policies and the trust root `held` holds as its discovery ends,
/// and paces the discoveries of the roots it waits on (D151); it verifies again as they change (D21). The gate reads its
/// verdicts, and asks for the roots no list named yet, through the [`Verifier`] returned (D22).
fn start_discovery(
    config: &Config,
    node: &RuntimeNode,
    (mirror, fetching): (&Mirror, Fetching),
    upstream: (Arc<dyn Registries>, Arc<speculaire_registry::Client>),
    last_up: tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
    (policies, trust): (
        tokio::sync::watch::Receiver<Arc<Policies>>,
        tokio::sync::watch::Receiver<trust::Held>,
    ),
) -> anyhow::Result<(Arc<Store>, Verifier, Saver)> {
    let directory = config.artifacts.directory.get().get();
    let store = Store::open(directory)
        .with_context(|| format!("opening the artifact store {}", directory.display()))?;
    speculaire_artifacts::metrics::describe();
    let store = Arc::new(store);
    let (discovery, signatures) = discovery(
        config,
        Arc::clone(&store),
        mirror.manifests(node),
        mirror.fetcher.clone(),
        upstream,
    );
    let discovery = Arc::new(discovery);
    speculaire_verify::metrics::describe();
    let engine = Engine::new(
        Arc::clone(&discovery),
        policies.clone(),
        signatures,
        trust.clone(),
        running(node.socket().to_owned()),
    );
    let engine = match node.runtime() {
        Runtime::Containerd => engine.without_configs(),
        Runtime::CriO => engine,
    };
    let verifier = Verifier {
        verdicts: Arc::clone(engine.verdicts()),
        policies,
        trust,
        asker: engine.asker(),
        synchronized: Arc::default(),
    };
    verifier
        .verdicts
        .set_stale_max(config.verify.stale_max.get());
    // Before the engine runs, as a load replaces the verdicts it keeps, and before the gate registers (D31).
    let caches = Caches {
        path: config.verify.cache.get().get().to_owned(),
        verdicts: Arc::clone(engine.verdicts()),
        signatures: Arc::clone(engine.signatures()),
        policies: verifier.policies.clone(),
        trust: verifier.trust.clone(),
    };
    caches.load();
    let saver = caches.save();
    let (found, told) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(engine.run(told));
    let follow = speculaire_artifacts::follow(
        discovery,
        node.images(),
        fetching,
        linked_or_after(last_up.clone(), LINK_WAIT),
        last_up,
        found,
    );
    // The running containers' roots are verified first, under `synchronize`: the list waits for the gate to ask for
    // them (D175).
    let synchronized = Arc::clone(&verifier.synchronized);
    tokio::spawn(async move {
        drop(tokio::time::timeout(SYNCHRONIZE_WAIT, synchronized.notified()).await);
        follow.await;
    });
    Ok((store, verifier, saver))
}

/// The roots the runtime's running containers run, asked over the CRI at `socket` (D21): none when it does not answer.
fn running(socket: PathBuf) -> Running {
    Box::new(move || {
        let socket = socket.clone();
        Box::pin(async move {
            images::running_roots(&socket).await.unwrap_or_else(|e| {
                warn!(error = %e, "the running containers are unknown: verifying again in no set order");
                HashSet::new()
            })
        })
    })
}

/// Resolves once `last_up` holds a time, or its sender drops, or after `wait`.
async fn linked_or_after(
    mut last_up: tokio::sync::watch::Receiver<Option<tokio::time::Instant>>,
    wait: Duration,
) {
    if tokio::time::timeout(wait, last_up.wait_for(Option::is_some))
        .await
        .is_err()
    {
        info!("no reflector stream after {wait:?}: discovery starts without peers");
    }
}

/// Discovery into `store`, and the reader of what it finds, both bounded by `sbom.max_size` (D12, D150): the agent's
/// and `speculaire verify`'s alike.
pub(crate) fn discovery(
    config: &Config,
    store: Arc<Store>,
    local: Arc<dyn speculaire_artifacts::Local>,
    fetcher: Fetcher,
    upstream: (Arc<dyn Registries>, Arc<speculaire_registry::Client>),
) -> (Discovery, Signatures) {
    let max_size = config.sbom.max_size.get().get();
    let discovery = Discovery::new(
        store,
        local,
        fetcher,
        upstream,
        config.mirror.address.get().get().to_string(),
        Matcher::current(),
        Limits::new(max_size),
    );
    (discovery, Signatures::new(max_size))
}

/// The fetcher's live keys in `config`.
pub(crate) fn fetch_settings(config: &Config) -> fetch::Settings {
    fetch::Settings {
        stall_timeout: config.peer.stall_timeout.get(),
        deny_ttl: config.peer.deny_ttl.get(),
        resolve_tags: config.mirror.resolve_tags,
    }
}

/// The holders of a digest, from the reflectors (D98).
struct Holders(Lookups);

impl fetch::Lookup for Holders {
    fn holders<'a>(
        &'a self,
        digest: &'a Digest,
    ) -> std::pin::Pin<Box<dyn Future<Output = Vec<Holder>> + Send + 'a>> {
        Box::pin(async move {
            match self.0.lookup(digest).await {
                Ok(peers) => peers
                    .into_iter()
                    .map(|peer| Holder {
                        node: peer.node,
                        address: peer.address,
                        zone: peer.zone,
                    })
                    .collect(),
                // No reflector yet, or one that fails: the pull falls through (D66).
                Err(LookupError::NoMember) => Vec::new(),
                Err(LookupError::Call(status)) => {
                    debug!(%digest, error = %status, "a lookup failed: the pull falls through");
                    Vec::new()
                }
            }
        })
    }
}

/// What the peer API serves: the blob cache where the node relays (D67), else the runtime's content. One type for both
/// builds the peer API once.
enum Served {
    Cache(Arc<Cache>),
    Runtime(NodeContent),
}

impl Content for Served {
    async fn open(&self, digest: &Digest) -> Result<Option<Blob>, content::Error> {
        match self {
            Self::Cache(cache) => cache.open(digest).await,
            Self::Runtime(runtime) => runtime.open(digest).await,
        }
    }
}

/// The peer API, and what stops it.
struct Peers {
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Peers {
    /// Serves `content`, the tags `listed` and the artifacts of `store` to other nodes on the peer address once `fixed`
    /// gives it, with the node identity of `credentials` (D14, D16, D36, D124); `fixed` gives `None` when the client
    /// stops first. `status` waits for the listener from then on (D297).
    fn open(
        content: Served,
        listed: Listed,
        store: Arc<Store>,
        fixed: impl Future<Output = Option<SocketAddr>> + Send + 'static,
        credentials: Arc<Credentials>,
        uploads: Arc<Uploads>,
        status: Arc<Status>,
    ) -> Self {
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let mut stopped = std::pin::pin!(async {
                // An error means the sender is gone, which also means stop.
                let _ = stopped.await;
            });
            let address = tokio::select! {
                address = fixed => address,
                () = &mut stopped => None,
            };
            let Some(address) = address else {
                return;
            };
            let Some(listener) = listen_peers(address, &status, stopped.as_mut()).await else {
                return;
            };
            // The bound address: port 0 takes a port the kernel picks, as the tests do.
            let address = listener.local_addr().unwrap_or(address);
            info!(%address, "peer API open");
            speculaire_mirror::peer::serve(
                listener,
                credentials,
                Arc::new(content),
                listed,
                store,
                uploads,
                stopped,
            )
            .await;
        });
        Self { stop, task }
    }

    async fn stop(self) {
        // An error means the peer API already ended.
        let _ = self.stop.send(());
        if let Err(err) = self.task.await {
            error!(error = %err, "the peer API panicked");
        }
    }
}

/// How long the agent waits before it tries again a peer address it could not listen on (D297).
const PEER_RETRY: Duration = Duration::from_secs(10);

/// Listens on the peer `address`, trying again every [`PEER_RETRY`] until it can or `stopped` ends; `/readyz` answers
/// 503 meanwhile, since the reflectors already tell peers to fetch from the address (D297).
async fn listen_peers(
    address: SocketAddr,
    status: &Status,
    stopped: impl Future<Output = ()>,
) -> Option<tokio::net::TcpListener> {
    let mut stopped = std::pin::pin!(stopped);
    loop {
        match tokio::net::TcpListener::bind(address).await {
            Ok(listener) => {
                status.peers_listening(true);
                return Some(listener);
            }
            // Only a failure turns `/readyz` to 503: a ready agent that listens at once never blinks.
            Err(err) => {
                status.peers_listening(false);
                error!(
                    %address,
                    error = %err,
                    retry = ?PEER_RETRY,
                    "cannot listen on the peer address; trying again"
                );
            }
        }
        tokio::select! {
            () = tokio::time::sleep(PEER_RETRY) => {}
            () = &mut stopped => return None,
        }
    }
}

/// Opens the reflector on `reflector.listen`, on a node whose role is reflector, once its identity allows peer links
/// (D2, D16); `/readyz` waits for it. A listener that cannot open is logged, and tried again at the next poll.
async fn open_reflector(
    config: &Config,
    identity: &Identity,
    (resolver, plans, zones): (
        &Arc<dyn Resolve>,
        &tokio::sync::watch::Receiver<Plan>,
        &tokio::sync::watch::Receiver<Zones>,
    ),
    reflector: &mut Option<Reflector>,
    status: &Status,
) {
    if *config.role.get() != Role::Reflector
        || reflector.is_some()
        || !identity.enabled(SystemTime::now())
    {
        return;
    }
    let address = *config.reflector.listen.get();
    let members = config
        .reflector
        .members
        .get()
        .iter()
        .map(|member| Member {
            node: member.node.as_str().to_owned(),
            address: member.address,
        })
        .collect();
    let mut settings = Settings::new(members);
    settings.zones = zones.clone();
    settings.prewarm = Some((Arc::clone(resolver), plans.clone()));
    let opened = match listen::listen(address).await {
        Ok(listener) => Reflector::spawn(listener, identity.credentials(), settings),
        Err(err) => Err(err),
    };
    match opened {
        Ok(opened) => {
            *reflector = Some(opened);
            status.reflector_listening();
        }
        Err(err) => error!(
            %address,
            error = %err,
            "cannot listen on reflector.listen; trying again at the next poll"
        ),
    }
}

/// Follows `inventory`, the artifact `store` and the tags `listed` into the holdings the agent announces (D99, D123,
/// D124).
fn follow(inventory: Arc<dyn Inventory>, store: Arc<Store>, listed: Listed) -> Arc<Holdings> {
    let holdings = Arc::new(Holdings::default());
    follow_inventory(&holdings, Source::Content, inventory);
    follow_inventory(&holdings, Source::Artifacts, store);
    tokio::spawn({
        let holdings = Arc::clone(&holdings);
        listed.tag_keys(move |keys| holdings.replace(Source::Tags, &keys))
    });
    holdings
}

/// Follows `inventory` into the keys of `source` in `holdings`.
fn follow_inventory(holdings: &Arc<Holdings>, source: Source, inventory: Arc<dyn Inventory>) {
    let (updates, mut received) = tokio::sync::mpsc::channel(64);
    tokio::spawn(inventory.follow(updates));
    tokio::spawn({
        let holdings = Arc::clone(holdings);
        async move {
            while let Some(update) = received.recv().await {
                match update {
                    Update::Listing(digests) => holdings.replace(source, &digests),
                    Update::Change(Change::Added(digest)) => holdings.add(source, &digest),
                    Update::Change(Change::Removed(digest)) => holdings.remove(source, &digest),
                }
            }
        }
    });
}

/// The agent's part in P2P: announcing what the node holds, serving it, and pulling what members push.
struct Sharing {
    client: Client,
    peers: Peers,
    prewarm: Prewarm,
}

/// What the agent shares with the reflector client it opens.
struct Links {
    /// When a stream last came up, for discovery; `None` without `reflector.url` (D126).
    up: Option<watch::Sender<Option<tokio::time::Instant>>>,
    /// The node's zone, as the zone task keeps it (D219, D223).
    zone: watch::Receiver<Option<Zone>>,
    /// What `/readyz` answers, which waits for the peer API once its address is fixed (D297).
    status: Arc<Status>,
}

/// Where the zone comes from: `peer.zone`, or with `"auto"` the label of the node the identity names (D223).
fn zone_source(config: &Config, identity: &Identity) -> zone::Source {
    match &config.peer.zone {
        PeerZone::Auto => zone::Source::Node(
            identity
                .credentials()
                .identity()
                .map(|identity| identity.node().to_owned()),
        ),
        fixed => zone::Source::Fixed(fixed.zone()),
    }
}

/// The pushes the client hands the prewarm worker before it waits for the worker to take one.
const PUSHES: usize = 16;

/// Starts following what the node holds and announcing it to the reflectors of `reflector.url`, when one is set, once
/// the identity allows peer links, then serves it on the peer address the client fixes (D2, D16, D36, D99, D124).
fn open_sharing(
    config: &Config,
    identity: &Identity,
    mirror: &Mirror,
    node: &RuntimeNode,
    store: &Arc<Store>,
    links: &Links,
    sharing: &mut Option<Sharing>,
) {
    if sharing.is_some() || !identity.enabled(SystemTime::now()) {
        return;
    }
    if let Some(settings) = client_config(config, links.zone.clone()) {
        let credentials = Arc::clone(identity.credentials());
        let (pushes, taken) = tokio::sync::mpsc::channel(PUSHES);
        let listed = mirror.listed.clone();
        let refetch = Arc::clone(&mirror.refetch);
        let prewarm = Prewarm::spawn(
            taken,
            node.pull(),
            Arc::new(move |image| {
                let refetch = Arc::clone(&refetch);
                Box::pin(async move { refetch.run(&image).await })
            }),
            move |image| listed.holds(image),
            config.prewarm.max_disk_percent,
        );
        let client = Client::spawn(
            settings,
            Arc::clone(&credentials),
            follow(
                mirror.inventory(node),
                Arc::clone(store),
                mirror.listed.clone(),
            ),
            pushes,
        );
        mirror.fetcher.link(
            Arc::new(Holders(client.lookups())),
            Arc::clone(&credentials),
            links.zone.clone(),
        );
        if let Some(up) = &links.up {
            let mut last_up = client.last_up();
            // A stream may already be up.
            last_up.mark_changed();
            let up = up.clone();
            tokio::spawn(async move {
                // An error means the client is gone: no stream comes up again.
                while last_up.changed().await.is_ok() {
                    up.send_replace(*last_up.borrow_and_update());
                }
            });
        }
        let peers = mirror.open_peers(
            node,
            Arc::clone(store),
            client.fixed_peer_address(),
            credentials,
            Arc::clone(&links.status),
        );
        *sharing = Some(Sharing {
            client,
            peers,
            prewarm,
        });
    }
}

/// The client's settings: the host and port of `reflector.url`, `peer.address`, and `zone` (D2, D56, D219).
fn client_config(config: &Config, zone: watch::Receiver<Option<Zone>>) -> Option<client::Config> {
    let url = config.reflector.url.get().get()?;
    // `ReflectorUrl` holds an `https://` URL with a host; an IPv6 host comes in brackets.
    let host = url.host()?.trim_start_matches('[').trim_end_matches(']');
    Some(client::Config {
        host: host.to_owned(),
        port: url.port_u16().unwrap_or(443),
        peer: match config.peer.address.get() {
            PeerAddress::Auto => None,
            PeerAddress::Fixed(address) => Some(*address),
        },
        zone,
    })
}

/// The config polls (D30): the first one period from now.
fn polls(period: Duration) -> Interval {
    // `interval` caps a period past the clock's range, and `reset` moves its immediate first tick a period away.
    let mut poll = interval(period);
    poll.reset();
    poll.set_missed_tick_behavior(MissedTickBehavior::Delay);
    poll
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use speculaire_runtime::registries::ContainerdRegistries;

    use super::*;

    #[tokio::test]
    async fn discovery_starts_once_a_stream_is_up_or_after_the_wait() {
        let (up, receiver) = tokio::sync::watch::channel(None);
        let start = std::time::Instant::now();
        linked_or_after(receiver.clone(), Duration::from_millis(50)).await;
        assert!(start.elapsed() >= Duration::from_millis(50));
        up.send_replace(Some(tokio::time::Instant::now()));
        let start = std::time::Instant::now();
        linked_or_after(receiver, Duration::from_secs(60)).await;
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn readyz_waits_for_a_peer_address_taken_until_it_is_freed() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let status = Status::new(recorder.handle(), false);
        status.mirror_listening();
        status.nri_registered(true);
        assert!(status.ready());
        let taken = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = taken.local_addr().unwrap();
        let mut listening = std::pin::pin!(listen_peers(address, &status, std::future::pending()));
        let waited = tokio::time::timeout(PEER_RETRY * 3, listening.as_mut()).await;
        assert!(waited.is_err(), "listened on a taken address");
        assert!(!status.ready());
        drop(taken);
        let listener = listening.await.unwrap();
        assert_eq!(listener.local_addr().unwrap(), address);
        assert!(status.ready());
    }

    #[tokio::test(start_paused = true)]
    async fn a_peer_address_taken_is_tried_until_the_stop() {
        let status = Status::new(
            metrics_exporter_prometheus::PrometheusBuilder::new()
                .build_recorder()
                .handle(),
            false,
        );
        let taken = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let stopped = tokio::time::sleep(PEER_RETRY * 3);
        let listened = listen_peers(taken.local_addr().unwrap(), &status, stopped).await;
        assert!(listened.is_none());
    }

    #[test]
    fn a_poll_interval_past_the_clocks_range_starts_the_polls() {
        // A duration reads up to `i64::MAX` seconds (D138); `Instant` holds fewer.
        let config = config::parse("[config]\npoll_interval = 9223372036854775807\n")
            .unwrap()
            .0;
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            polls(config.config.poll_interval.get());
        });
    }

    #[test]
    fn the_client_reads_the_host_and_port_of_the_url_and_the_peer_address() {
        let client =
            |text: &str| client_config(&config::parse(text).unwrap().0, watch::channel(None).1);
        assert!(client("").is_none());
        let found = client("[reflector]\nurl = \"https://reflector.example\"\n").unwrap();
        assert_eq!(
            (found.host.as_str(), found.port, found.peer),
            ("reflector.example", 443, None)
        );
        let found = client(
            "[reflector]\nurl = \"https://[fd00::1]:7483\"\n[peer]\naddress = \"10.0.0.1:9000\"\n",
        )
        .unwrap();
        assert_eq!(
            (found.host.as_str(), found.port, found.peer),
            ("fd00::1", 7483, Some("10.0.0.1:9000".parse().unwrap()))
        );
    }

    #[test]
    fn the_live_keys_of_a_config_reach_the_relays_cache_the_fetcher_and_the_clearance() {
        let dir = tempfile::tempdir().unwrap();
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let fetcher = Fetcher::new(fetch::Settings {
                stall_timeout: Duration::from_secs(1),
                deny_ttl: Duration::from_secs(1),
                resolve_tags: false,
            });
            let clearance = Arc::new(Clearance::new(
                Arc::new(ContainerdRegistries::new(
                    &speculaire_runtime::paths::Paths::under(dir.path()),
                    dir.path().join("config.toml"),
                )),
                Arc::default(),
                String::new(),
            ));
            let relay = Arc::new(Relay::new(
                Cache::open(dir.path(), 1 << 30).unwrap(),
                fetcher.clone(),
                Arc::new(ContainerdRegistries::new(
                    &speculaire_runtime::paths::Paths::under(dir.path()),
                    dir.path().join("config.toml"),
                )),
                Arc::default(),
                Arc::new(speculaire_runtime::crio::CriO::new(
                    speculaire_runtime::paths::Paths::under(dir.path()),
                    dir.path().join("crio.sock"),
                    "systemctl",
                )),
                Arc::clone(&clearance),
            ));
            let (stop, _stopped) = tokio::sync::oneshot::channel();
            let mirror = Mirror {
                stop,
                task: tokio::spawn(async {}),
                relay: Some(Arc::clone(&relay)),
                uploads: Arc::new(Uploads::new(NonZeroUsize::MIN)),
                fetcher,
                clearance: Arc::clone(&clearance),
                listed: relay.listed().clone(),
                refetch: Arc::new(Refetch::relay(
                    dir.path().join("crio.sock"),
                    Arc::clone(&relay),
                )),
            };
            let config = Config::default();
            assert_ne!(config.blob_cache.max_size.get(), 1 << 30);
            mirror.apply(&config);
            assert_eq!(relay.cache().max(), config.blob_cache.max_size.get());
            assert_eq!(mirror.uploads.limit(), config.peer.max_uploads.get().get());
            assert_eq!(mirror.fetcher.settings(), fetch_settings(&config));
            // No registry config names a source: a check closes every manifest.
            let asked = registries::Reference::Tag("1");
            assert!(!clearance.open("docker.io/library/busybox", asked).await);
            mirror.apply(&Config {
                mirror: config::Mirror {
                    check_access: false,
                    ..config.mirror.clone()
                },
                ..config
            });
            assert!(clearance.open("docker.io/library/busybox", asked).await);
        });
    }
}
