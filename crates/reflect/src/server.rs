// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The reflector API over mutual TLS with node identities (D2, D16, D105): accept, handshake, then serve each
//! connection's frames in order.

use std::io;
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::time::{Duration, Instant};

use speculaire_pki::node::{Credentials, node_subject};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;
use tracing::{Instrument as _, Span, debug, debug_span, field, info, warn};

use crate::frame::{self, FrameError, Reader, Writer};
use crate::index::Index;
use crate::message::{Lookup, Request};
use crate::metrics::{self, Reason, ServerSeries};
use crate::outbox::{Outbox, Pending, Streams};
use crate::prewarm::{Plan, Resolve};
use crate::proto::{self, reflector_message};
use crate::session::{Rejection, Reply, Session};
use crate::wave::{self, Waves};
use crate::zone::Zones;

/// The protocol version this reflector speaks (D97, D184).
pub const PROTOCOL_VERSION: u32 = 2;

/// The oldest protocol version a reflector accepts, v0.1.0's; raising it is breaking (D263).
pub const MIN_PROTOCOL_VERSION: u32 = 2;

/// How many holders a `Lookup` returns at most (D97).
pub const LOOKUP_PEERS: usize = 8;

/// How many digests an agent puts in one `Snapshot` chunk at most (D97, D104): about 1.8 KB of sha256 text, 3.4 KB of
/// sha512. The reflector holds the frame it reads, so a small chunk keeps its memory per agent small.
pub const SNAPSHOT_CHUNK: usize = 25;

/// How long a stopping reflector gives a connection to take its `Refused` and the TLS close.
const FAREWELL: Duration = Duration::from_secs(1);

/// A reflector, as `reflector.members` lists it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Member {
    /// The node name its kubelet certificate holds.
    pub node: String,
    /// Where its reflector API listens.
    pub address: SocketAddr,
}

/// What a reflector serves, and what it refuses.
#[derive(Clone, Debug)]
pub struct Settings {
    /// What `Members` answers.
    pub members: Vec<Member>,
    /// The protocol versions an agent may speak: from [`MIN_PROTOCOL_VERSION`] to this reflector's (D263).
    pub versions: RangeInclusive<u32>,
    /// What one agent may make the reflector hold.
    pub limits: Limits,
    /// Which holders a lookup answers, read at each lookup: `peer.zones` (D221).
    pub zones: watch::Receiver<Zones>,
    /// The waves to run, if any (D51, D185, D186): of the plan the receiver holds, then of each it changes to, with
    /// the images the resolver resolves.
    pub prewarm: Option<(Arc<dyn Resolve>, watch::Receiver<Plan>)>,
}

impl Settings {
    /// The settings of a reflector of `members`, at this protocol version, the default limits and default zones that never change.
    #[must_use]
    pub fn new(members: Vec<Member>) -> Self {
        Self {
            members,
            versions: accepted(PROTOCOL_VERSION),
            limits: Limits::default(),
            // A receiver keeps the last value its dropped sender sent.
            zones: watch::channel(Zones::default()).1,
            prewarm: None,
        }
    }
}

/// The protocol versions a reflector speaking `version` accepts: every one from the floor up, so agents may skip
/// minors (D263).
pub(crate) const fn accepted(version: u32) -> RangeInclusive<u32> {
    MIN_PROTOCOL_VERSION..=version
}

/// What one agent may make the reflector hold (D97).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The time a TLS handshake may take.
    pub handshake: Duration,
    /// The TLS handshakes run at once: the next connection waits in the kernel's backlog until one ends (D307).
    pub handshakes: usize,
    /// The digests one node may announce.
    pub digests: usize,
}

impl Default for Limits {
    /// 5 s, 1024 handshakes and 100,000 digests (D97, D307).
    fn default() -> Self {
        Self {
            handshake: Duration::from_secs(5),
            handshakes: 1024,
            digests: 100_000,
        }
    }
}

/// A running reflector.
#[derive(Debug)]
pub struct Reflector {
    address: SocketAddr,
    index: Arc<Index>,
    #[cfg(feature = "testing")]
    streams: Arc<Streams>,
    stop: CancellationToken,
    accept: JoinHandle<()>,
    /// Ends once every connection has dropped its [`Api`], whose sender it holds.
    ended: mpsc::Receiver<()>,
    /// The task of [`Settings::prewarm`].
    waves: Option<JoinHandle<()>>,
}

impl Reflector {
    /// Serves the reflector API on `listener`, as this node per `credentials`.
    ///
    /// # Errors
    ///
    /// When the listener has no local address.
    pub fn spawn(
        listener: TcpListener,
        credentials: &Arc<Credentials>,
        mut settings: Settings,
    ) -> io::Result<Self> {
        let address = listener.local_addr()?;
        let mut tls = credentials.server();
        tls.alpn_protocols = vec![frame::ALPN.to_vec()];
        let stop = CancellationToken::new();
        let index = Arc::default();
        let streams = Arc::<Streams>::default();
        let (held, ended) = mpsc::channel(1);
        let waves = settings.prewarm.take().map(|(resolver, plans)| {
            let waves = Waves::new(
                plans.borrow().clone(),
                tokio::time::Instant::now(),
                Arc::clone(&index),
                Arc::clone(&streams),
            );
            tokio::spawn(wave::run(waves, resolver, plans, stop.clone()))
        });
        let api = Api {
            index: Arc::clone(&index),
            streams: Arc::clone(&streams),
            members: proto::MembersResponse {
                members: settings
                    .members
                    .iter()
                    .map(|member| proto::Member {
                        node: member.node.clone(),
                        address: member.address.to_string(),
                    })
                    .collect(),
            },
            settings: Arc::new(settings),
            series: ServerSeries::new(),
            stop: stop.clone(),
            held,
        };
        let accept = tokio::spawn(accept(
            listener,
            TlsAcceptor::from(Arc::new(tls)),
            Arc::new(api),
        ));
        info!(%address, "reflector open");
        Ok(Self {
            address,
            index,
            #[cfg(feature = "testing")]
            streams,
            stop,
            accept,
            ended,
            waves,
        })
    }

    /// Where the reflector listens.
    #[must_use]
    pub const fn address(&self) -> SocketAddr {
        self.address
    }

    /// Queues what the reflector sends its agents unasked (D183).
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn pushes(&self) -> crate::Pushes {
        crate::Pushes(Arc::clone(&self.streams))
    }

    /// Refuses every connection as stopping and waits for each to end (D39, D103): agents then announce to the
    /// other members.
    pub async fn stop(mut self) {
        self.stop.cancel();
        self.index.close();
        if let Err(err) = self.accept.await {
            warn!(error = %err, "reflector task ended abnormally");
        }
        if let Some(waves) = self.waves
            && let Err(err) = waves.await
        {
            warn!(error = %err, "prewarm task ended abnormally");
        }
        // Nothing is ever sent: `recv` returns `None` once the last sender drops.
        while self.ended.recv().await.is_some() {}
    }
}

/// What every connection serves from.
#[derive(Debug)]
struct Api {
    index: Arc<Index>,
    /// The outbox of each stream that takes pushes.
    streams: Arc<Streams>,
    settings: Arc<Settings>,
    /// What `Members` answers, built once from the settings.
    members: proto::MembersResponse,
    series: ServerSeries,
    stop: CancellationToken,
    #[expect(
        dead_code,
        reason = "never sends: dropping the last `Api` ends `Reflector::stop`'s wait"
    )]
    held: mpsc::Sender<()>,
}

/// Accepts connections, each handshaking and served in its own task, so that a slow one delays no other, while fewer
/// than `limits.handshakes` handshake.
async fn accept(listener: TcpListener, acceptor: TlsAcceptor, api: Arc<Api>) {
    let handshakes = Arc::new(Semaphore::new(api.settings.limits.handshakes));
    loop {
        let ((tcp, address), handshake) = tokio::select! {
            () = api.stop.cancelled() => return,
            // `None` only once closed, which it never is.
            (handshake, accepted) = async {
                (Arc::clone(&handshakes).acquire_owned().await.ok(), listener.accept().await)
            } => match accepted {
                Ok(accepted) => (accepted, handshake),
                Err(err) => {
                    // Out of file descriptors, most likely: let some close.
                    warn!(error = %err, "reflector accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let accepted = Instant::now();
        // The node is known once the handshake is done.
        let span = debug_span!("reflector connection", peer = %address, node = field::Empty);
        tokio::spawn(
            serve(
                acceptor.clone(),
                tcp,
                address,
                accepted,
                handshake,
                Arc::clone(&api),
            )
            .instrument(span),
        );
    }
}

/// Handshakes, then answers the agent's frames until the connection ends.
///
/// Two steps, so that no state of the handshake, as large as the TLS stream, outlives it: each connection's task
/// stays about half as large.
async fn serve(
    acceptor: TlsAcceptor,
    tcp: TcpStream,
    address: SocketAddr,
    accepted: Instant,
    handshake: Option<OwnedSemaphorePermit>,
    api: Arc<Api>,
) {
    let opened = open(&acceptor, tcp, address, &api).await;
    drop(handshake);
    let Some((mut tls, node)) = opened else {
        return;
    };
    Span::current().record("node", &*node);
    exchange(&mut tls, node, accepted, &api).await;
}

/// The handshake's stream and node, unless it fails, times out or the reflector stops first.
async fn open(
    acceptor: &TlsAcceptor,
    tcp: TcpStream,
    address: SocketAddr,
    api: &Api,
) -> Option<(TlsStream<TcpStream>, Arc<str>)> {
    let handshake = tokio::select! {
        () = api.stop.cancelled() => return None,
        handshake = tokio::time::timeout(api.settings.limits.handshake, handshake(acceptor, tcp)) => handshake,
    };
    match handshake {
        Ok(Ok(handshake)) => Some(handshake),
        Ok(Err(err)) => {
            debug!(%address, error = %err, "reflector handshake refused");
            None
        }
        Err(_) => {
            debug!(%address, "reflector handshake timed out");
            None
        }
    }
}

/// Answers the agent's frames until the connection ends, and sends what its outbox holds after each (D183).
async fn exchange(tls: &mut TlsStream<TcpStream>, node: Arc<str>, accepted: Instant, api: &Api) {
    let mut reader = Reader::new(frame::AGENT_LIMIT);
    let mut writer = Writer::new(frame::LIMIT);
    let mut session = Session::new(
        Arc::clone(&api.index),
        Arc::clone(&api.settings),
        Arc::clone(&api.streams),
        Arc::clone(&node),
    );
    // Pushes do not show the agent alive: only its frames move the deadline.
    let mut silent = tokio::time::Instant::now() + frame::SILENCE;
    let refusal = loop {
        let woken = tokio::select! {
            () = api.stop.cancelled() => break stopping(),
            woken = tokio::time::timeout_at(silent, next(&mut reader, tls, session.outbox())) => woken,
        };
        let reply = match woken {
            Ok(Woken::Queued) => None,
            Ok(Woken::Read(read)) => {
                silent = tokio::time::Instant::now() + frame::SILENCE;
                let message = match read {
                    Ok(Some(message)) => message,
                    Ok(None) => return debug!(%node, "the agent closed its reflector connection"),
                    Err(err @ FrameError::Size { .. }) => break reject(&node, Reason::Size, &err),
                    Err(err @ FrameError::Decode(_)) => {
                        break reject(&node, Reason::Malformed, &err);
                    }
                    Err(FrameError::Io(err)) => {
                        return debug!(%node, error = %err, "reflector connection failed");
                    }
                };
                match answer(api, &mut session, message, accepted) {
                    Ok(reply) => reply,
                    Err(refusal) => break refusal,
                }
            }
            Err(_) => return debug!(%node, "reflector connection silent; closing it"),
        };
        // Stopping inside a frame leaves the agent no frame to read the refusal from: the connection just closes.
        let written = tokio::select! {
            () = api.stop.cancelled() => return,
            written = tokio::time::timeout(frame::SILENCE, send(tls, &mut writer, reply, session.outbox())) => written,
        };
        match written {
            Ok(Ok(())) => {}
            Ok(Err(err)) => return debug!(%node, error = %err, "reflector connection failed"),
            Err(_) => return debug!(%node, "reflector connection stalled; closing it"),
        }
    };
    // The session withdraws the announcement before the agent learns why.
    drop(session);
    let refused = proto::ReflectorMessage {
        message: Some(reflector_message::Message::Refused(refusal)),
    };
    let farewell = async {
        writer.write(tls, &refused).await?;
        tls.shutdown().await.map_err(FrameError::from)
    };
    if let Ok(Err(err)) = tokio::time::timeout(FAREWELL, farewell).await {
        debug!(%node, error = %err, "cannot tell the agent why the reflector ends its connection");
    }
}

/// What woke a connection's loop.
#[derive(Debug)]
enum Woken {
    /// The agent's next frame, or why there is none.
    Read(Result<Option<proto::AgentMessage>, FrameError>),
    /// A push was queued.
    Queued,
}

/// The agent's next frame, or the first push queued in `outbox` before it; a frame that is readable goes first.
async fn next<R: AsyncRead + Unpin>(
    reader: &mut Reader<proto::AgentMessage>,
    io: &mut R,
    outbox: Option<&Outbox>,
) -> Woken {
    let queued = async {
        match outbox {
            Some(outbox) => outbox.queued().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        biased;
        read = reader.next(io) => Woken::Read(read),
        () = queued => Woken::Queued,
    }
}

/// Writes `reply`, then what `outbox` holds: the list, then the images in the order queued (D183). What was queued
/// after the request arrived goes after its reply, and nothing queued waits behind more than one request.
async fn send<W: AsyncWrite + Unpin>(
    io: &mut W,
    writer: &mut Writer,
    reply: Option<reflector_message::Message>,
    outbox: Option<&Outbox>,
) -> Result<(), FrameError> {
    if let Some(reply) = reply {
        write(io, writer, reply).await?;
    }
    let Some(outbox) = outbox else {
        return Ok(());
    };
    let Pending { list, images } = outbox.take();
    if let Some(list) = list {
        write(
            io,
            writer,
            reflector_message::Message::PrewarmList((&*list).into()),
        )
        .await?;
    }
    for image in &images {
        write(
            io,
            writer,
            reflector_message::Message::Prewarm(image.into()),
        )
        .await?;
    }
    Ok(())
}

async fn write<W: AsyncWrite + Unpin>(
    io: &mut W,
    writer: &mut Writer,
    message: reflector_message::Message,
) -> Result<(), FrameError> {
    let message = proto::ReflectorMessage {
        message: Some(message),
    };
    writer.write(io, &message).await
}

async fn handshake(
    acceptor: &TlsAcceptor,
    tcp: TcpStream,
) -> io::Result<(TlsStream<TcpStream>, Arc<str>)> {
    // A lookup's answer is small: Nagle's algorithm would hold it for the client's delayed ACK.
    tcp.set_nodelay(true)?;
    let tls = acceptor.accept(tcp).await?;
    // The verifier checked the certificate's subject: reading it again only gets the name.
    let node = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(<[_]>::first)
        .ok_or_else(|| io::Error::other("no peer certificate"))
        .and_then(|cert| node_subject(cert).map_err(io::Error::other))?;
    Ok((tls, Arc::from(node)))
}

/// The reply to one message, if it needs one; a refusal ends the connection.
fn answer(
    api: &Api,
    session: &mut Session,
    message: proto::AgentMessage,
    accepted: Instant,
) -> Result<Option<reflector_message::Message>, proto::Refused> {
    let request =
        Request::try_from(message).map_err(|err| reject(session.node(), err.reason(), &err))?;
    Ok(match request {
        Request::Announcement(announcement) => match session.handle(announcement) {
            Ok(None) => None,
            Ok(Some(Reply::Synced)) => {
                api.series.resync.record(accepted.elapsed());
                None
            }
            Ok(Some(Reply::Resync)) => Some(reflector_message::Message::Resync(proto::Resync {})),
            // `Reflector::stop` emptied the index: no later connection took over.
            Err(Rejection::Superseded) if api.stop.is_cancelled() => return Err(stopping()),
            Err(Rejection::Superseded) => {
                return Err(refused(
                    proto::Reason::Superseded,
                    "a later connection of this node took its announcement over",
                ));
            }
            Err(Rejection::Refused(reason, why)) => {
                return Err(reject(session.node(), reason, &why));
            }
        },
        Request::Lookup(lookup) => Some(reflector_message::Message::Lookup(self::lookup(
            api,
            session.node(),
            &lookup,
        ))),
        Request::Members => Some(reflector_message::Message::Members(api.members.clone())),
        Request::Ping => Some(reflector_message::Message::Pong(proto::Pong {})),
    })
}

/// Up to [`LOOKUP_PEERS`] holders of the digest other than `node`, as `zones` says now.
fn lookup(api: &Api, node: &str, lookup: &Lookup) -> proto::LookupResponse {
    let start = Instant::now();
    let zones = *api.settings.zones.borrow();
    let holders = api.index.lookup(&lookup.digest, node, LOOKUP_PEERS, zones);
    let response = proto::LookupResponse::of(lookup.id, &holders);
    api.series.lookup.record(start.elapsed());
    response
}

fn stopping() -> proto::Refused {
    refused(proto::Reason::Stopping, "the reflector is stopping")
}

fn refused(reason: proto::Reason, message: &str) -> proto::Refused {
    proto::Refused {
        reason: reason.into(),
        message: message.to_owned(),
    }
}

/// Counts and logs a refused agent; an agent refused again reconnects at most once a minute (D33).
fn reject(node: &str, reason: Reason, why: &dyn std::fmt::Display) -> proto::Refused {
    metrics::rejected(reason);
    warn!(
        node,
        reason = reason.label(),
        why = %why,
        "announce stream refused"
    );
    let code = match reason {
        Reason::Identity => proto::Reason::Identity,
        Reason::Version => proto::Reason::Version,
        Reason::Size => proto::Reason::Size,
        Reason::Digests => proto::Reason::Digests,
        Reason::Address => proto::Reason::Address,
        Reason::Malformed => proto::Reason::Malformed,
    };
    refused(code, &format!("connection of node {node:?} refused: {why}"))
}

#[cfg(test)]
mod tests {
    use prost::Message as _;

    use super::*;
    use crate::message::{Announcement, Hello, Snapshot};

    /// Room for a later release's larger chunk, which today's reflectors must read (D372).
    #[test]
    fn a_chunk_of_the_longest_digests_is_far_under_the_limit() {
        let chunk = proto::Snapshot {
            digests: vec![format!("sha512:{}", "f".repeat(128)); SNAPSHOT_CHUNK],
            last: true,
            seq: u64::MAX,
        };
        assert!(chunk.encoded_len() < frame::AGENT_LIMIT / 8);
    }

    /// `stop` empties the index: an announcement read after that finds its entry gone, as if superseded (D132).
    #[test]
    fn an_announcement_a_stopping_reflector_reads_is_refused_as_stopping() {
        let api = Api {
            index: Arc::default(),
            streams: Arc::default(),
            settings: Arc::new(Settings::new(Vec::new())),
            members: proto::MembersResponse::default(),
            series: ServerSeries::new(),
            stop: CancellationToken::new(),
            held: mpsc::channel(1).0,
        };
        let mut session = Session::new(
            Arc::clone(&api.index),
            Arc::clone(&api.settings),
            Arc::clone(&api.streams),
            Arc::from("a"),
        );
        let mut announce = |announcement| {
            let message = Request::Announcement(announcement).into();
            answer(&api, &mut session, message, Instant::now())
        };
        let hello = Announcement::Hello(Hello {
            version: PROTOCOL_VERSION,
            node: "a".to_owned(),
            peer: SocketAddr::from(([10, 0, 0, 1], 7481)),
            zone: None,
        });
        assert_eq!(announce(hello), Ok(None));

        api.stop.cancel();
        api.index.close();
        let snapshot = Announcement::Snapshot(Snapshot {
            digests: Vec::new(),
            last: true,
            seq: 0,
        });
        assert_eq!(announce(snapshot), Err(stopping()));
    }
}

/// The loop of a connection and its outbox under Shuttle's schedules (D183): `just shuttle`.
#[cfg(all(test, shuttle))]
mod schedules {
    use speculaire_oci::reference::Reference;

    use super::*;
    use crate::proto::agent_message;

    const PINGS: usize = 3;
    const IMAGES: usize = 4;

    #[test]
    fn schedules_answer_every_request_and_lose_no_push() {
        shuttle::check_random(
            || {
                shuttle::future::block_on(async {
                    // A closure, not a function: cargo-mutants would mutate a function it never builds with `shuttle`.
                    let image = |n: usize| {
                        Reference::parse_docker_ref(&format!("registry.example/image-{n}"))
                            .expect("a valid reference")
                    };
                    let (mut ours, mut theirs) = tokio::io::duplex(1 << 16);
                    let streams = Streams::default();
                    let node: Arc<str> = Arc::from("a");
                    let outbox = streams.open(&node, None);
                    // The loop of `exchange`, which answers each `Ping`, until the agent closes.
                    let exchange = shuttle::future::spawn(async move {
                        let (mut reader, mut writer) =
                            (Reader::new(frame::LIMIT), Writer::new(frame::LIMIT));
                        loop {
                            let reply = match next(&mut reader, &mut ours, Some(&outbox)).await {
                                Woken::Read(Ok(Some(_))) => {
                                    Some(reflector_message::Message::Pong(proto::Pong {}))
                                }
                                Woken::Read(Ok(None)) => break,
                                Woken::Read(Err(err)) => panic!("{err}"),
                                Woken::Queued => None,
                            };
                            send(&mut ours, &mut writer, reply, Some(&outbox))
                                .await
                                .expect("the agent reads");
                        }
                    });
                    let queue = shuttle::future::spawn(async move {
                        for n in 0..IMAGES {
                            streams
                                .prewarm("a", &image(n))
                                .expect("room for each image");
                        }
                    });
                    let ping = proto::AgentMessage {
                        message: Some(agent_message::Message::Ping(proto::Ping {})),
                    };
                    let mut writer = Writer::new(frame::LIMIT);
                    for _ in 0..PINGS {
                        writer
                            .write(&mut theirs, &ping)
                            .await
                            .expect("the loop reads");
                    }
                    let mut reader = Reader::<proto::ReflectorMessage>::new(frame::LIMIT);
                    let (mut pongs, mut images) = (0, Vec::new());
                    while pongs < PINGS || images.len() < IMAGES {
                        let message = reader
                            .next(&mut theirs)
                            .await
                            .expect("a frame")
                            .expect("an open stream");
                        match message.message {
                            Some(reflector_message::Message::Pong(_)) => pongs += 1,
                            Some(reflector_message::Message::Prewarm(prewarm)) => {
                                images.push(prewarm.image);
                            }
                            other => panic!("{other:?}"),
                        }
                    }
                    let queued: Vec<String> = (0..IMAGES).map(|n| image(n).to_string()).collect();
                    assert_eq!(images, queued);
                    theirs.shutdown().await.expect("a close");
                    exchange.await.expect("the loop ends");
                    queue.await.expect("the queueing ends");
                });
            },
            2000,
        );
    }
}
