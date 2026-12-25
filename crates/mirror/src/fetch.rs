//! Fetching a digest the node lacks from the peers that announced it (D7, D24, D52, D73, D102, D244).
//!
//! A lookup names the holders, those of the agent's zone first (D196). The fetcher asks them in that order: the first,
//! and one more at each hedge delay, up to [`WIDTH`] at once; a peer that fails, answers 503 or 404 gives its turn to
//! the next at once. The first good head wins and the others are dropped, to be asked again after the holders of their
//! zone not asked yet (D222). A body that breaks off, is silent for `peer.stall_timeout`, or brings less than [`FLOOR`]
//! in a `peer.stall_timeout` of waiting, resumes from the next peer with `Range` (D306). A peer whose size is not the
//! one a manifest describes is denied, as for a wrong digest (D306). Each link requires the certificate of the node the lookup named (D16), and serves that node's
//! next requests while idle a few seconds (D238). Content whose digest does not match denies, for `peer.deny_ttl`,
//! every peer that sent part of it (D52). A blob streams as it arrives, its last chunk held back until it matches
//! (D244); a manifest, at most 4 MiB, is read whole and checked before it is served.
//!
//! The hedge after a lookup's answer follows Spegel v0.8.0 (`pkg/registry/registry.go:132`): delays at the 80th, 85th
//! and 90th percentiles of the time peers took to answer, with 50 ms as the floor.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use futures_util::stream::FuturesUnordered;
use futures_util::{Stream, StreamExt as _};
use http::header::{CONTENT_LENGTH, CONTENT_RANGE, RANGE};
use http::{HeaderMap, Request, StatusCode};
use http_body_util::{BodyExt as _, Empty, Limited};
use hyper::body::Incoming;
use jiff::Timestamp;
use opentelemetry::trace::TraceContextExt as _;
use speculaire_oci::hash::Hash;
use speculaire_oci::manifest;
use speculaire_oci::reference::Digest;
use speculaire_pki::node::Credentials;
use speculaire_reflect::Zone;
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, timeout};
use tracing::{Instrument as _, Span, debug, debug_span, field, info, warn};
use tracing_opentelemetry::OpenTelemetrySpanExt as _;

use crate::metrics::{FetchSeries, Fetched, Proximity};
use crate::request::{Kind, TRACEPARENT, traceparent_of};

mod links;
mod referrers;
mod tag;

pub use tag::Resolved;

/// The target of audit events, which the agent's logs send to the audit log alone (D37).
pub const AUDIT_TARGET: &str = "speculaire::audit";

/// The most peers asked at once for one head.
pub const WIDTH: usize = 4;
/// The shortest hedge delay.
pub const HEDGE_FLOOR: Duration = Duration::from_millis(50);
/// The percentiles of the peers' answer times that the hedges wait for, one hedge each.
const HEDGE_PERCENTILES: [usize; WIDTH - 1] = [80, 85, 90];
/// How many answer times the hedge delays are drawn from.
const SAMPLES: usize = 256;
/// How many times a fetch starts over after a digest mismatch, each time without the peers it denied.
const ROUNDS: usize = 3;
/// The longest denial, 100 years: a longer `peer.deny_ttl` is cut to it, so its end stays within the clocks' range and
/// prints as a date. It outlasts any agent.
const DENY_MAX: Duration = Duration::from_hours(876_000);
/// The most a connection to a peer reads at once. hyper's own bound, about 400 KiB, is held per body being fetched
/// (D107).
const READ_MAX: usize = 64 * 1024;
/// The fewest bytes a peer's body brings in each `peer.stall_timeout` the fetcher waits on it, or the fetch moves on
/// (D306).
pub const FLOOR: u64 = 64 * 1024;

/// An agent that announced a digest: its node name, which its certificate must carry, and its peer address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Holder {
    /// The node name.
    pub node: String,
    /// The peer API's address.
    pub address: SocketAddr,
    /// Its zone, as the lookup said: `None` for none, or from a reflector that sends no zones (D219).
    pub zone: Option<Zone>,
}

/// Who holds a digest.
pub trait Lookup: Send + Sync + 'static {
    /// The holders of `digest`, best first, which the fetcher asks in that order; none when the reflectors do not
    /// answer.
    fn holders<'a>(
        &'a self,
        digest: &'a Digest,
    ) -> Pin<Box<dyn Future<Output = Vec<Holder>> + Send + 'a>>;
}

/// The live keys the fetcher follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// `peer.stall_timeout`: the longest silence of a peer, head or body, and the window of [`FLOOR`] (D73, D306).
    pub stall_timeout: Duration,
    /// `peer.deny_ttl`: how long a peer that sent a wrong digest is skipped (D52).
    pub deny_ttl: Duration,
    /// `mirror.resolve_tags`: whether a tag is asked of peers (D123).
    pub resolve_tags: bool,
}

/// Fetches from peers; a handle, cheap to clone.
#[derive(Clone)]
pub struct Fetcher(Arc<Shared>);

struct Shared {
    settings: Mutex<Settings>,
    /// The lookup and the node identity, once P2P starts; until then nothing is fetched.
    link: OnceLock<Link>,
    /// Each denied node, until when.
    denied: Mutex<HashMap<String, Instant>>,
    /// The last answer times.
    times: Mutex<VecDeque<Duration>>,
    series: FetchSeries,
}

struct Link {
    lookup: Arc<dyn Lookup>,
    links: links::Links,
    /// The agent's zone, live: each download reads it once.
    zone: watch::Receiver<Option<Zone>>,
}

impl Fetcher {
    /// A fetcher that fetches nothing until [`Fetcher::link`].
    #[must_use]
    pub fn new(settings: Settings) -> Self {
        Self(Arc::new(Shared {
            settings: Mutex::new(settings),
            link: OnceLock::new(),
            denied: Mutex::default(),
            times: Mutex::default(),
            series: FetchSeries::new(),
        }))
    }

    /// Takes up the live keys of a reloaded config for the next fetch.
    pub fn set(&self, settings: Settings) {
        *lock(&self.0.settings) = settings;
    }

    /// The live keys the next fetch follows.
    #[must_use]
    pub fn settings(&self) -> Settings {
        *lock(&self.0.settings)
    }

    /// Starts fetching: holders come from `lookup`, connections present the identity of `credentials`, and `zone` holds
    /// the agent's zone, which the peer metrics compare with each holder's. A second link is ignored.
    pub fn link(
        &self,
        lookup: Arc<dyn Lookup>,
        credentials: Arc<Credentials>,
        zone: watch::Receiver<Option<Zone>>,
    ) {
        // Only the first link counts: P2P starts once.
        let _ = self.0.link.set(Link {
            lookup,
            links: links::Links::new(credentials),
            zone,
        });
    }

    /// `digest` whole, from peers, in memory and checked against its digest: at most [`manifest::MAX_SIZE`], the most a
    /// manifest may be (D85). `None` when no peer has it, or none sent it right.
    pub async fn whole(&self, kind: Kind, digest: &Digest) -> Option<Bytes> {
        self.whole_up_to(kind, digest, manifest::MAX_SIZE).await
    }

    /// `digest`, a manifest, as [`Self::whole`] brings it; `found` is told once peers to ask are found (D310).
    pub async fn manifest(&self, digest: &Digest, found: &Notify) -> Option<Bytes> {
        self.collect(Kind::Manifest, digest, manifest::MAX_SIZE, Some(found))
            .await
    }

    /// `digest` whole, from peers, in memory and checked against its digest; `None` when a peer says it is larger than
    /// `max` bytes, or than [`manifest::MAX_SIZE`] for a manifest. A mismatch denies every peer that sent part of it
    /// and starts over without them, three times at most; a peer of a later round may say another size, which `max`
    /// bounds too.
    pub async fn whole_up_to(&self, kind: Kind, digest: &Digest, max: u64) -> Option<Bytes> {
        self.collect(kind, digest, max, None).await
    }

    /// [`Self::whole_up_to`], telling `found` once peers to ask are found.
    async fn collect(
        &self,
        kind: Kind,
        digest: &Digest,
        max: u64,
        found: Option<&Notify>,
    ) -> Option<Bytes> {
        let max = match kind {
            Kind::Manifest => max.min(manifest::MAX_SIZE),
            Kind::Blob | Kind::Referrers => max,
        };
        for _ in 0..ROUNDS {
            let mut download = self.start(kind, digest, None, found).await?;
            let size = download.size;
            if size > max {
                debug!(%digest, size, max, "content from peers is larger than wanted: it is not fetched");
                return None;
            }
            let mut hash = Hash::new(digest);
            let mut bytes = BytesMut::with_capacity(usize::try_from(size).ok()?);
            while let Some(chunk) = download.next().await? {
                hash.update(&chunk);
                bytes.extend_from_slice(&chunk);
            }
            let matched = hash.matches();
            download.finish(matched);
            if matched {
                return Some(bytes.freeze());
            }
        }
        None
    }

    /// The body of a blob from peers, as it arrives, or `None` when no peer answers. `described` is the size a manifest
    /// gives it, when known: a peer that says another, or sends more, is denied (D52, D306). The caller hashes the body
    /// and ends it with [`Download::finish`], or reads it through [`Download::checked`].
    pub async fn download(
        &self,
        kind: Kind,
        digest: &Digest,
        described: Option<u64>,
    ) -> Option<Download> {
        self.start(kind, digest, described, None).await
    }

    /// [`Self::download`], telling `found` once peers to ask are found.
    async fn start(
        &self,
        kind: Kind,
        digest: &Digest,
        described: Option<u64>,
        found: Option<&Notify>,
    ) -> Option<Download> {
        let link = self.0.link.get()?;
        let holders = link.lookup.holders(digest).await;
        let here = link.zone.borrow().clone();
        let mut waiting: VecDeque<Ranked> = holders
            .into_iter()
            .enumerate()
            .filter(|(_, holder)| self.0.allowed(&holder.node))
            .map(|(rank, holder)| Ranked {
                rank,
                zone: Proximity::between(here.as_ref(), holder.zone.as_ref()),
                holder,
            })
            .collect();
        if waiting.is_empty() {
            return None;
        }
        if let Some(found) = found {
            found.notify_one();
        }
        let expected = described.map_or(Size::Any, Size::Described);
        let (attempt, body, size) = race(&self.0, &mut waiting, kind, digest, 0, expected).await?;
        Some(Download {
            shared: Arc::clone(&self.0),
            kind,
            digest: digest.clone(),
            waiting,
            current: Some(Current::new(attempt, body)),
            size,
            described: described.is_some(),
            received: 0,
            contributors: Vec::new(),
        })
    }
}

impl Shared {
    fn stall(&self) -> Duration {
        lock(&self.settings).stall_timeout
    }

    /// Whether `node` is not denied now.
    fn allowed(&self, node: &str) -> bool {
        lock(&self.denied)
            .get(node)
            .is_none_or(|until| *until <= Instant::now())
    }

    /// Denies each of `holders` for `peer.deny_ttl`, for what `why` says they sent, logging each, and auditing each
    /// when the audit is on (D37, D52).
    fn deny(&self, holders: &[Holder], digest: &Digest, why: Denial) {
        let ttl = lock(&self.settings).deny_ttl.min(DENY_MAX);
        let until = end_of_denial(ttl);
        let now = Instant::now();
        let end = now + ttl;
        let mut denied = lock(&self.denied);
        // Pruned where it grows, not on every read.
        denied.retain(|_, until| *until > now);
        for holder in holders {
            denied.insert(holder.node.clone(), end);
            match why {
                Denial::Digest => {
                    warn!(node = %holder.node, peer = %holder.address, %digest, %until, "a peer sent content that is not its digest: it is skipped until then (D52)");
                }
                Denial::Size => {
                    warn!(node = %holder.node, peer = %holder.address, %digest, %until, "a peer gave a size other than its manifest's: it is skipped until then (D306)");
                }
            }
            info!(target: AUDIT_TARGET, event = "peer", node = %holder.node, peer = %holder.address, %digest, %until);
        }
    }

    /// Notes how long a peer took to answer.
    fn answered(&self, took: Duration) {
        let mut times = lock(&self.times);
        if times.len() == SAMPLES {
            times.pop_front();
        }
        times.push_back(took);
    }

    /// When to start each hedge, from the first request.
    fn hedge_delays(&self) -> [Duration; WIDTH - 1] {
        let mut buffer = [Duration::ZERO; SAMPLES];
        let mut n = 0;
        for (slot, time) in buffer.iter_mut().zip(lock(&self.times).iter()) {
            *slot = *time;
            n += 1;
        }
        let times = &mut buffer[..n];
        times.sort_unstable();
        HEDGE_PERCENTILES.map(|percentile| {
            let at = times.len().saturating_sub(1) * percentile / 100;
            times.get(at).copied().unwrap_or_default().max(HEDGE_FLOOR)
        })
    }
}

/// What a denied peer sent.
#[derive(Clone, Copy)]
enum Denial {
    /// Content that is not its digest.
    Digest,
    /// A size other than its manifest's.
    Size,
}

/// The size a peer's head must say.
#[derive(Clone, Copy)]
enum Size {
    /// Any: none is known yet.
    Any,
    /// The first peer's: another is an error, as either may be wrong.
    Said(u64),
    /// A manifest's: another is a lie, which denies the peer (D306).
    Described(u64),
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A body coming from peers, resumed from the next peer when one fails.
pub struct Download {
    shared: Arc<Shared>,
    kind: Kind,
    digest: Digest,
    /// Holders not asked yet.
    waiting: VecDeque<Ranked>,
    /// The peer the body is coming from, until it fails.
    current: Option<Current>,
    size: u64,
    /// Whether `size` is a manifest's rather than the first peer's.
    described: bool,
    received: u64,
    /// Every peer that sent part of the body.
    contributors: Vec<Holder>,
}

struct Current {
    attempt: Attempt,
    body: Incoming,
    contributed: bool,
    pace: Pace,
}

impl Current {
    const fn new(attempt: Attempt, body: Incoming) -> Self {
        Self {
            attempt,
            body,
            contributed: false,
            pace: Pace {
                waited: Duration::ZERO,
                brought: 0,
            },
        }
    }
}

/// The time waited on a body and the bytes it brought, since the start of the current window (D306).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Pace {
    waited: Duration,
    brought: u64,
}

impl Pace {
    /// How long the next read may wait: `stall` once the window brought [`FLOOR`], else what is left of the window.
    fn allowance(&self, stall: Duration) -> Duration {
        if self.brought >= FLOOR {
            stall
        } else {
            stall.saturating_sub(self.waited)
        }
    }

    /// Counts a read that waited `took` and brought `bytes`; a window that has brought [`FLOOR`] ends at `stall`, and
    /// the next starts.
    fn count(&mut self, took: Duration, bytes: u64, stall: Duration) {
        self.waited += took;
        self.brought += bytes;
        if self.waited >= stall && self.brought >= FLOOR {
            self.waited = Duration::ZERO;
            self.brought = 0;
        }
    }
}

/// A holder, its place in the lookup's answer, and where it is from the agent.
#[derive(Clone)]
struct Ranked {
    rank: usize,
    zone: Proximity,
    holder: Holder,
}

/// A request to one holder, from its start to its end: each counts once in `speculaire_peer_fetches_total` and
/// `speculaire_peer_fetch_seconds`, unless another holder's answer won the race first.
struct Attempt {
    ranked: Ranked,
    started: Instant,
    /// Covers the request and the reads of its body.
    span: Span,
}

impl Attempt {
    fn start(ranked: Ranked) -> Self {
        let span = debug_span!("peer fetch", peer = %ranked.holder.address, rank = ranked.rank, result = field::Empty);
        Self {
            ranked,
            started: Instant::now(),
            span,
        }
    }

    const fn holder(&self) -> &Holder {
        &self.ranked.holder
    }

    fn end(self, series: &FetchSeries, result: Fetched) {
        self.span.record("result", result.label());
        series.fetched(result, self.ranked.zone, self.started.elapsed());
    }
}

impl Download {
    /// The size the first peer gave.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// The next part of the body, or `None` at its end. `None` inside the `Option`'s place is never returned early:
    /// a body that ends short resumes from the next peer.
    ///
    /// # Errors
    ///
    /// When no peer is left to resume from, which the `None` of the outer `Option` says.
    pub async fn next(&mut self) -> Option<Option<Bytes>> {
        loop {
            if self.received == self.size {
                return Some(None);
            }
            let Some(current) = &mut self.current else {
                let expected = if self.described {
                    Size::Described(self.size)
                } else {
                    Size::Said(self.size)
                };
                let (attempt, body, _) = race(
                    &self.shared,
                    &mut self.waiting,
                    self.kind,
                    &self.digest,
                    self.received,
                    expected,
                )
                .await?;
                self.current = Some(Current::new(attempt, body));
                continue;
            };
            // A body silent for `stall`, or slower than `FLOOR` per `stall` waited, has stalled (D73, D306).
            let stall = self.shared.stall();
            let started = Instant::now();
            let frame = timeout(current.pace.allowance(stall), current.body.frame())
                .instrument(current.attempt.span.clone())
                .await;
            let took = started.elapsed();
            let failed = match frame {
                Err(_) => Fetched::Timeout,
                Ok(Some(Ok(frame))) => {
                    let data = frame.into_data().unwrap_or_default();
                    current.pace.count(took, data.len() as u64, stall);
                    if data.is_empty() {
                        continue;
                    }
                    let length = data.len() as u64;
                    if self
                        .received
                        .checked_add(length)
                        .is_some_and(|end| end <= self.size)
                    {
                        if !current.contributed {
                            current.contributed = true;
                            self.contributors.push(current.attempt.holder().clone());
                        }
                        self.received += length;
                        if self.kind == Kind::Blob {
                            self.shared
                                .series
                                .received(current.attempt.ranked.zone, length);
                        }
                        return Some(Some(data));
                    }
                    // Longer than its head said: the peer is broken, and lies when a manifest gave the size.
                    if self.described {
                        let holder = current.attempt.holder().clone();
                        self.shared.deny(&[holder], &self.digest, Denial::Size);
                    }
                    Fetched::Error
                }
                Ok(Some(Err(_)) | None) => Fetched::Error,
            };
            debug!(node = %current.attempt.holder().node, received = self.received, result = failed.label(), "a peer's body failed: resuming from the next");
            if let Some(current) = self.current.take() {
                current.attempt.end(&self.shared.series, failed);
            }
        }
    }

    /// The body as it arrives, hashed, its last chunk held back until the whole matches the digest (D244). On a
    /// mismatch, or when no peer is left, the stream fails instead of sending its last chunk, so whoever reads it never
    /// gets a wrong blob whole; the download ends as [`Self::finish`] ends it. It fails in the error type `E` of
    /// whatever reads it.
    pub fn checked<E: From<io::Error>>(
        self,
    ) -> impl Stream<Item = Result<Bytes, E>> + Send + 'static {
        let hash = Hash::new(&self.digest);
        futures_util::stream::try_unfold(Some((self, hash, None)), |state| async move {
            let Some((mut download, mut hash, mut held)) = state else {
                return Ok(None);
            };
            loop {
                match download.next().await {
                    Some(Some(chunk)) => {
                        hash.update(&chunk);
                        if let Some(previous) = held.replace(chunk) {
                            return Ok(Some((previous, Some((download, hash, held)))));
                        }
                    }
                    Some(None) => {
                        let matched = hash.matches();
                        download.finish(matched);
                        if !matched {
                            return Err(
                                io::Error::other("the blob does not match its digest").into()
                            );
                        }
                        return Ok(held.map(|last: Bytes| (last, None)));
                    }
                    None => {
                        return Err(io::Error::other("no peer is left to finish the blob").into());
                    }
                }
            }
        })
    }

    /// Ends the download once its whole body was hashed: a body that `matched` its digest counts `ok`; one that did not
    /// counts `digest_mismatch` and denies every peer that sent part of it (D52).
    pub fn finish(mut self, matched: bool) {
        let result = if matched {
            Fetched::Ok
        } else {
            self.shared
                .deny(&self.contributors, &self.digest, Denial::Digest);
            Fetched::DigestMismatch
        };
        // The whole body came: the peer that sent its end is still the current one.
        if let Some(current) = self.current.take() {
            current.attempt.end(&self.shared.series, result);
        }
    }
}

impl Drop for Download {
    /// A download dropped before [`Download::finish`], by a client that hung up or content larger than wanted, ends
    /// its current request as an `error`.
    fn drop(&mut self) {
        if let Some(current) = self.current.take() {
            current.attempt.end(&self.shared.series, Fetched::Error);
        }
    }
}

/// A request in flight, and its answer.
type Asking<'a> =
    Pin<Box<dyn Future<Output = (Attempt, Result<(Incoming, u64), Fetched>)> + Send + 'a>>;

/// The first good head of `digest` from `offset` among `waiting`, hedged, whose size is `size`. Holders that failed
/// leave `waiting`; those still asked when another won go back, as [`requeue`] places them.
async fn race(
    shared: &Shared,
    waiting: &mut VecDeque<Ranked>,
    kind: Kind,
    digest: &Digest,
    offset: u64,
    size: Size,
) -> Option<(Attempt, Incoming, u64)> {
    let links = &shared.link.get()?.links;
    let stall = shared.stall();
    let start = Instant::now();
    let mut hedges = shared.hedge_delays().into_iter().map(|delay| start + delay);
    let mut next_hedge = hedges.next();
    // The same for every holder asked.
    let path = &path(kind, digest);
    let mut asking = FuturesUnordered::<Asking<'_>>::new();
    let mut asked: Vec<Ranked> = Vec::new();
    let mut ask_next = |asking: &mut FuturesUnordered<_>, asked: &mut Vec<Ranked>| {
        let Some(ranked) = waiting.pop_front() else {
            return false;
        };
        asked.push(ranked.clone());
        let client = links.client();
        let attempt = Attempt::start(ranked);
        let future: Asking<'_> = Box::pin(async move {
            let answer = timeout(stall, ask(&client, attempt.holder(), path, offset))
                .instrument(attempt.span.clone())
                .await
                .unwrap_or(Err(Fetched::Timeout));
            (attempt, answer)
        });
        asking.push(future);
        true
    };
    ask_next(&mut asking, &mut asked);
    let won = loop {
        // Holders that fail are replaced one for one, so the start and the hedges keep at most `WIDTH` asked.
        tokio::select! {
            answered = asking.next() => {
                let Some((attempt, answer)) = answered else {
                    break None;
                };
                asked.retain(|other| other.rank != attempt.ranked.rank);
                match (answer, size) {
                    (Ok((body, said)), Size::Any) => break Some((attempt, body, said)),
                    (Ok((body, said)), Size::Said(size) | Size::Described(size)) if said == size => {
                        break Some((attempt, body, said));
                    }
                    (Ok(_), Size::Said(_)) => {
                        debug!(node = %attempt.holder().node, "a peer gave another size than the first");
                        attempt.end(&shared.series, Fetched::Error);
                    }
                    (Ok(_), Size::Described(_)) => {
                        shared.deny(std::slice::from_ref(attempt.holder()), digest, Denial::Size);
                        attempt.end(&shared.series, Fetched::Error);
                    }
                    (Err(failed), _) => {
                        debug!(node = %attempt.holder().node, result = failed.label(), "a peer did not give the content");
                        attempt.end(&shared.series, failed);
                    }
                }
                if !ask_next(&mut asking, &mut asked) && asking.is_empty() {
                    break None;
                }
            }
            () = sleep_until(next_hedge) => {
                next_hedge = hedges.next();
                if ask_next(&mut asking, &mut asked) {
                    shared.series.hedged();
                }
            }
        }
    };
    if let Some((attempt, ..)) = &won {
        // The peer's own time: a hedge started later than the race.
        shared.answered(attempt.started.elapsed());
    }
    requeue(waiting, asked);
    won
}

/// Puts back in `waiting` the holders `asked` that lost a race: the agent's zone first, then the others, each group in
/// the lookup's order but for the losers, which go behind the holders not asked yet (D222).
fn requeue(waiting: &mut VecDeque<Ranked>, asked: Vec<Ranked>) {
    waiting.extend(asked);
    // A stable sort: the lookup's order stands within each group.
    waiting
        .make_contiguous()
        .sort_by_key(|ranked| ranked.zone != Proximity::Same);
}

/// When a denial for `ttl` from now ends, as the warning and the audit event print it: in whole seconds, so without a
/// fraction, and at most [`Timestamp::MAX`].
fn end_of_denial(ttl: Duration) -> Timestamp {
    let end = Timestamp::now()
        .as_second()
        .saturating_add_unsigned(ttl.as_secs());
    Timestamp::from_second(end).unwrap_or(Timestamp::MAX)
}

/// Waits until `deadline`, or forever without one.
async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// The path of `digest` on the peer API, which does not read the name (D100).
fn path(kind: Kind, digest: &Digest) -> String {
    let route = match kind {
        Kind::Manifest => "manifests",
        _ => "blobs",
    };
    format!("/v2/speculaire/{route}/{digest}")
}

/// The body of `path` from `offset`, from `holder` alone over `client`'s link to it, and the content's size.
async fn ask(
    client: &links::Client,
    holder: &Holder,
    path: &str,
    offset: u64,
) -> Result<(Incoming, u64), Fetched> {
    let mut request = Request::get(links::uri(holder, path));
    if offset > 0 {
        request = request.header(RANGE, format!("bytes={offset}-"));
    }
    // The attempt's span, when exported, which the holder's own span links to (D234).
    if let Some(fetch) = traceparent_of(Span::current().context().span().span_context()) {
        request = request.header(TRACEPARENT, fetch);
    }
    let request = request
        .body(Empty::<Bytes>::new())
        .map_err(|err| failed(holder, &err))?;
    // A refused certificate arrives as an alert on the first read, here (TLS 1.3).
    let response = client
        .request(request)
        .await
        .map_err(|err| failed(holder, &err))?;
    let size = read_head(response.status(), response.headers(), offset)?;
    Ok((response.into_body(), size))
}

/// What `holder` serves at `path`, whole; `None` when it gives nothing, more than a manifest may be, or another length
/// than it says.
async fn small(client: &links::Client, holder: &Holder, path: &str) -> Option<Bytes> {
    let (body, size) = ask(client, holder, path, 0).await.ok()?;
    let Some(limit) = usize::try_from(size)
        .ok()
        .filter(|_| size <= manifest::MAX_SIZE)
    else {
        debug!(node = %holder.node, path, size, "a peer's answer is larger than a manifest");
        return None;
    };
    match Limited::new(body, limit).collect().await {
        Ok(collected) => Some(collected.to_bytes()).filter(|bytes| bytes.len() == limit),
        Err(err) => {
            debug!(node = %holder.node, path, error = %err, "a peer's answer broke off or is too large");
            None
        }
    }
}

fn failed(holder: &Holder, err: &(dyn std::error::Error + 'static)) -> Fetched {
    debug!(node = %holder.node, peer = %holder.address, error = err, "a peer cannot be asked");
    Fetched::Error
}

/// The size of the content a peer's head announces for a body from `offset`: a `200` with its `Content-Length` from
/// the start, else a `206` whose `Content-Range` runs from `offset` to the end. A `503` is `busy` (D24); anything else,
/// a `404` included, is an `error`.
///
/// # Errors
///
/// When the head is not one that gives the content asked for.
pub fn read_head(status: StatusCode, headers: &HeaderMap, offset: u64) -> Result<u64, Fetched> {
    let number = |text: &str| {
        // `u64::from_str` takes a leading `+`, which HTTP does not.
        (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
            .then(|| text.parse::<u64>().ok())
            .flatten()
    };
    let header = |name| headers.get(name).and_then(|value| value.to_str().ok());
    let length = header(CONTENT_LENGTH)
        .and_then(number)
        .ok_or(Fetched::Error);
    match status {
        StatusCode::SERVICE_UNAVAILABLE => Err(Fetched::Busy),
        StatusCode::OK if offset == 0 => length,
        StatusCode::PARTIAL_CONTENT if offset > 0 => {
            let (span, size) = header(CONTENT_RANGE)
                .and_then(|range| range.strip_prefix("bytes "))
                .and_then(|range| range.split_once('/'))
                .ok_or(Fetched::Error)?;
            let (first, last) = span.split_once('-').ok_or(Fetched::Error)?;
            let (first, last, size) = (number(first), number(last), number(size));
            match (first, last, size, length?) {
                (Some(first), Some(last), Some(size), length)
                    if first == offset
                        && first <= last
                        && last.checked_add(1) == Some(size)
                        && size.checked_sub(first) == Some(length) =>
                {
                    Ok(size)
                }
                _ => Err(Fetched::Error),
            }
        }
        _ => Err(Fetched::Error),
    }
}

#[cfg(test)]
pub(crate) mod tests;
