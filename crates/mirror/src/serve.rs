// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The listener and the answers.

use std::borrow::Cow;
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::TryStreamExt as _;
use http_body_util::{BodyExt as _, Full, StreamBody};
use hyper::body::{Frame, Incoming, SizeHint};
use hyper::header::{
    ACCEPT, ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, HeaderValue, RANGE,
};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{HeaderMap, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ServerConfig;
use serde::Deserialize;
use serde::de::IgnoredAny;
use speculaire_oci::manifest;
use speculaire_oci::reference::Digest;
use speculaire_runtime::content::{Blob, Error};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tracing::{Instrument as _, debug, debug_span, field, warn};

use crate::metrics::{Outcome, PullSeries};
use crate::pulls::{Answer, Body, Pull, Pulls};
use crate::request::{Kind, Ranged, Reference, Route, Span, namespace, range, route};
use crate::tls::Tls;

/// How long a client may take to finish the TLS handshake, and to send a request's headers.
const CLIENT_TIME: Duration = Duration::from_secs(10);

/// The TLS handshakes a listener runs at once: the next connection waits in the kernel's backlog until one ends, so
/// that clients without a key hold at most this many tasks and file descriptors (D307).
const HANDSHAKES: usize = 1024;

/// A manifest the runtime fetched through the mirror, which starts its verification (D152).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fetched {
    /// The manifest's digest.
    pub digest: Digest,
    /// The image name it was fetched under, registry first (`docker.io/library/busybox`).
    pub name: String,
}

/// The requests of the pull API open now, and when the latest one ended: the runtime's pulls, which the discovery of
/// the roots already on the node yields to (D240).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Serving {
    /// The requests open, each from its arrival to its body's end.
    pub open: usize,
    /// When the latest request ended; `None` before any.
    pub ended: Option<tokio::time::Instant>,
}

/// A request of the pull API, open in `serving` until it drops, with the body of its response. Receivers are told only
/// as the first opens and the last ends.
struct Open(watch::Sender<Serving>);

impl Open {
    fn new(serving: &watch::Sender<Serving>) -> Self {
        serving.send_if_modified(|serving| {
            serving.open += 1;
            serving.open == 1
        });
        Self(serving.clone())
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.send_if_modified(|serving| {
            serving.open = serving.open.saturating_sub(1);
            serving.ended = Some(tokio::time::Instant::now());
            serving.open == 0
        });
    }
}

/// A body that keeps `guard` until hyper drops it: at its end, or as the client goes.
pub(crate) struct Guarded<B, G> {
    pub(crate) body: B,
    #[expect(dead_code, reason = "held for its drop")]
    pub(crate) guard: G,
}

impl<B: hyper::body::Body + Unpin, G: Unpin> hyper::body::Body for Guarded<B, G> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<B::Data>, B::Error>>> {
        Pin::new(&mut self.get_mut().body).poll_frame(cx)
    }

    // Delegated, so that hyper frames the body as it would unwrapped: an empty body's exact 0 frames as its end would
    // (hyper 1.13.0 `src/proto/h1/role.rs:947`).
    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// Serves the pull API on `listener` until `stop` completes, then answers every request 404, so that the runtime pulls
/// upstream, until every connection open at the stop has closed: an idle one at once, a busy one once it has sent its
/// response (D39, D103, D177). Each manifest fetched goes to `fetched`, and the requests open to `serving`.
pub async fn serve<P: Pulls>(
    listener: TcpListener,
    tls: Arc<Tls>,
    pulls: Arc<P>,
    fetched: mpsc::UnboundedSender<Fetched>,
    serving: watch::Sender<Serving>,
    stop: impl Future<Output = ()>,
) {
    let mirror = Arc::new(Mirror {
        pulls,
        series: PullSeries::new(),
        fetched,
        serving,
        stopping: AtomicBool::new(false),
    });
    let stopping = Arc::clone(&mirror);
    let stop = async move {
        stop.await;
        stopping.stopping.store(true, Ordering::Relaxed);
    };
    // Clients on loopback are the runtime alone, checked against the mirror's own CA: no reload closes their links.
    let never = watch::channel(0).1;
    listen(listener, move || tls.config(), mirror, never, stop).await;
}

/// What answers the requests of a listener: the pull API, or the peer API.
pub(crate) trait Api: Send + Sync + 'static {
    /// The response to `request`.
    fn answer(&self, request: &Request<Incoming>) -> impl Future<Output = Response<Body>> + Send;
}

/// The pull API: what `pulls` answers, measured into `series`, each manifest fetched told to `fetched` and each request
/// open to `serving`; 404 once `stopping`.
struct Mirror<P> {
    pulls: Arc<P>,
    series: PullSeries,
    fetched: mpsc::UnboundedSender<Fetched>,
    serving: watch::Sender<Serving>,
    stopping: AtomicBool,
}

impl<P: Pulls> Api for Mirror<P> {
    fn answer(&self, request: &Request<Incoming>) -> impl Future<Output = Response<Body>> + Send {
        let open = Open::new(&self.serving);
        async move {
            handle(self, request)
                .await
                .map(|body| Body::new(Guarded { body, guard: open }))
        }
    }
}

/// Serves `api` over HTTP/1.1 on `listener`, each connection with the TLS config `tls` gives then, until `stop`
/// completes; then tells the connections open to close, and returns once they have. Until then the listener stays open
/// (D177): a new connection gets what `api` answers once stopped, a 404 or a 503 rather than a refusal, and is not
/// waited for.
///
/// A connection serves one request after another until it idles for [`CLIENT_TIME`], as hyper times the wait for each
/// request's head, or until `reloads` changes: then those open close, so that none outlives the certificates it was
/// checked with (D238).
///
/// Waiting for the connections, not only for their bodies, is what lets a body's last bytes leave: hyper drops a body
/// once it has buffered its end, and the process may exit before hyper sends it.
pub(crate) async fn listen<A: Api>(
    listener: TcpListener,
    tls: impl Fn() -> Arc<ServerConfig>,
    api: Arc<A>,
    mut reloads: watch::Receiver<u64>,
    stop: impl Future<Output = ()>,
) {
    // Each connection holds a receiver: a send tells them all to close, and `closed` waits until they have. Those
    // accepted once stopped hold one of `late`, which is never sent.
    let (closing, _) = watch::channel(());
    let (late, _) = watch::channel(());
    let handshakes = Arc::new(Semaphore::new(HANDSHAKES));
    let mut stopped = false;
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop, if !stopped => {
                stopped = true;
                closing.send_replace(());
            }
            () = closing.closed(), if stopped => break,
            Ok(()) = reloads.changed(), if !stopped => {
                closing.send_replace(());
            }
            (handshake, accepted) = next_connection(&listener, &handshakes) => match accepted {
                Ok((stream, _)) => {
                    let acceptor = TlsAcceptor::from(tls());
                    let api = Arc::clone(&api);
                    let closing = if stopped { &late } else { &closing }.subscribe();
                    tokio::spawn(connection(stream, handshake, acceptor, api, closing));
                }
                // A connection that was reset before it was accepted, or no file descriptor left: log and go on.
                Err(err) => {
                    warn!(
                        address = ?listener.local_addr().ok(),
                        error = %err,
                        "could not accept a connection"
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
}

/// The next connection, once a handshake of `handshakes` is free; the permit is released with the handshake.
async fn next_connection(
    listener: &TcpListener,
    handshakes: &Arc<Semaphore>,
) -> (
    Option<OwnedSemaphorePermit>,
    io::Result<(TcpStream, SocketAddr)>,
) {
    // `None` only once closed, which it never is.
    let handshake = Arc::clone(handshakes).acquire_owned().await.ok();
    (handshake, listener.accept().await)
}

/// Serves one connection until it ends, or until `closing` changes or goes: then a request in flight is answered,
/// and the connection closes.
async fn connection<A: Api>(
    stream: TcpStream,
    permit: Option<OwnedSemaphorePermit>,
    acceptor: TlsAcceptor,
    api: Arc<A>,
    mut closing: watch::Receiver<()>,
) {
    // A response's head is small: Nagle's algorithm would hold it for the client's delayed ACK.
    if let Err(err) = stream.set_nodelay(true) {
        debug!(error = %err, "a client's connection is gone");
        return;
    }
    let handshake = tokio::time::timeout(CLIENT_TIME, acceptor.accept(stream));
    let accepted = tokio::select! {
        accepted = handshake => accepted,
        // A client that has sent no request yet loses nothing.
        _ = closing.changed() => return,
    };
    drop(permit);
    let Ok(accepted) = accepted else {
        debug!("a client did not finish the TLS handshake in time");
        return;
    };
    let tls = match accepted {
        Ok(tls) => tls,
        // Most often a client without the expected certificate: the handshake fails, which is the point.
        Err(err) => {
            debug!(error = %err, "a client was refused");
            return;
        }
    };
    let service = service_fn(move |request: Request<Incoming>| {
        let api = Arc::clone(&api);
        async move { Ok::<_, Infallible>(api.answer(&request).await) }
    });
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(CLIENT_TIME)
        .serve_connection(TokioIo::new(tls), service);
    tokio::pin!(connection);
    let served = tokio::select! {
        served = connection.as_mut() => served,
        _ = closing.changed() => {
            // hyper ends the response in flight, flushes it, and closes TLS and the socket's sending side.
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    };
    if let Err(err) = served {
        debug!(error = %err, "a connection ended with an error");
    }
}

/// Why a pull is answered with a 404.
pub(crate) enum Miss {
    /// This node does not hold it, or the request names no digest.
    NotHeld,
    /// Looking failed.
    Failed(Error),
}

async fn handle<P: Pulls>(mirror: &Mirror<P>, request: &Request<Incoming>) -> Response<Body> {
    let Mirror {
        pulls,
        series,
        fetched,
        serving: _,
        stopping,
    } = mirror;
    // The runtime falls through to upstream rather than start what the drain may cut (D39 step 2).
    if stopping.load(Ordering::Relaxed) {
        return status(StatusCode::NOT_FOUND);
    }
    let started = Instant::now();
    let Some(route) = route(request.method(), request.uri().path()) else {
        return status(StatusCode::NOT_FOUND);
    };
    let (kind, name, reference, head) = match route {
        Route::Ping => return ping(),
        Route::Pull {
            kind,
            name,
            reference,
            head,
        } => (kind, name, reference, head),
    };
    let header = |name| {
        request
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
    };
    let accept = accept(request.headers());
    let namespace = namespace(request.uri().query());
    // Debug only (D37): the digest names what a node pulls; a tag is left out.
    let span = debug_span!(
        "mirror request",
        kind = kind.label(),
        digest = field::Empty,
        source = field::Empty,
        result = field::Empty,
    );
    if let Some(digest) = reference.as_ref().and_then(|reference| reference.digest()) {
        span.record("digest", field::display(digest));
    }
    // A name with its registry, as an image list names it: containerd sends the registry as `ns` (D22).
    let image = || match &namespace {
        Some(namespace) => format!("{namespace}/{name}"),
        None => name.to_owned(),
    };
    let fetching = kind == Kind::Manifest && !head;
    // A manifest asked by digest is fetched whoever answers: on a 404, containerd fetches it upstream (D152).
    if fetching && let Some(Reference::Digest(digest)) = &reference {
        // Nobody verifies when the receiver is gone.
        let _ = fetched.send(Fetched {
            digest: digest.clone(),
            name: image(),
        });
    }
    let answered = pulls
        .pull(Pull {
            kind,
            name,
            namespace: namespace.as_deref(),
            reference: reference.as_ref(),
            head,
            range: header(RANGE),
            accept: accept.as_deref(),
        })
        .instrument(span.clone())
        .await;
    let outcome = match &answered {
        Answer::Served(source, _) => Outcome::Served(*source),
        Answer::Missing => Outcome::FallThrough,
        Answer::Failed(err) => {
            span.in_scope(|| warn!(error = %err, kind = kind.label(), "the mirror could not read content it may hold"));
            Outcome::Error
        }
        Answer::Refused(_) => Outcome::Refused,
    };
    span.record("source", outcome.source());
    span.record("result", outcome.result());
    series.answered(kind, outcome, started);
    // One asked by tag is fetched once served: CRI-O asks an image manifest by its tag alone (D66, D152).
    if fetching
        && let (Some(Reference::Tag(_)), Answer::Served(_, response)) = (&reference, &answered)
        && let Some(digest) = response
            .headers()
            .get("Docker-Content-Digest")
            .and_then(|value| value.to_str().ok())
            .and_then(|text| Digest::parse(text).ok())
    {
        let _ = fetched.send(Fetched {
            digest,
            name: image(),
        });
    }
    match answered {
        Answer::Served(source, response) => series.measure(kind, source, started, span, response),
        Answer::Missing | Answer::Failed(_) => status(StatusCode::NOT_FOUND),
        Answer::Refused(refusal) => refusal.response(),
    }
}

/// The `Accept` headers as one list, or `None` when there is none.
///
/// Go clients, CRI-O's among them, send one header per media type; containerd sends one list, borrowed as it is.
fn accept(headers: &HeaderMap) -> Option<Cow<'_, str>> {
    let mut values = headers
        .get_all(ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok());
    let first = values.next()?;
    Some(values.fold(Cow::Borrowed(first), |mut list, value| {
        let joined = list.to_mut();
        joined.push_str(", ");
        joined.push_str(value);
        list
    }))
}

/// The manifest as it is, with the content type it names.
pub(crate) async fn manifest(
    blob: Blob,
    digest: &Digest,
    head: bool,
) -> Result<Response<Body>, Miss> {
    let bytes = blob
        .read_all(manifest::MAX_SIZE)
        .await
        .map_err(Miss::Failed)?;
    let media_type = media_type(&bytes).ok_or(Miss::NotHeld)?;
    Ok(manifest_response(&bytes, digest, media_type, head))
}

/// The response that serves manifest `bytes` of `digest`.
pub(crate) fn manifest_response(
    bytes: &Bytes,
    digest: &Digest,
    media_type: HeaderValue,
    head: bool,
) -> Response<Body> {
    let mut response = Response::new(if head {
        empty()
    } else {
        Full::new(bytes.clone()).map_err(never).boxed_unsync()
    });
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, media_type);
    headers.insert(CONTENT_LENGTH, HeaderValue::from(bytes.len()));
    insert_digest(headers, digest);
    response
}

/// The response that serves `blob`, or the span of it `range_header` asks for.
pub(crate) async fn blob_response(
    blob: Blob,
    digest: &Digest,
    head: bool,
    range_header: Option<&str>,
) -> Result<Response<Body>, Miss> {
    let size = blob.size();
    let ranged = if head {
        Ranged::Whole
    } else {
        range(range_header, size)
    };
    let mut response = Response::new(empty());
    insert_blob(response.headers_mut(), digest);
    let span = match ranged {
        Ranged::Whole => Span::whole(size),
        Ranged::Part(span) => {
            *response.status_mut() = StatusCode::PARTIAL_CONTENT;
            response.headers_mut().insert(
                CONTENT_RANGE,
                header(format!("bytes {}-{}/{size}", span.first, span.last)),
            );
            Some(span)
        }
        Ranged::Unsatisfiable => {
            *response.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
            let headers = response.headers_mut();
            headers.insert(CONTENT_RANGE, header(format!("bytes */{size}")));
            headers.insert(CONTENT_LENGTH, HeaderValue::from(0));
            return Ok(response);
        }
    };
    let length = span.map_or(0, Span::bytes);
    response
        .headers_mut()
        .insert(CONTENT_LENGTH, HeaderValue::from(length));
    if head {
        return Ok(response);
    }
    if let Some(span) = span {
        let chunks = blob
            .stream(span.first, span.bytes())
            .await
            .map_err(Miss::Failed)?;
        let frames = chunks.map_ok(Frame::data).map_err(io::Error::other);
        *response.body_mut() = StreamBody::new(frames).boxed_unsync();
    }
    Ok(response)
}

/// The whole of a blob of `size` bytes, whose head goes out at once and whose `body` streams as it comes (D244).
pub(crate) fn streamed_response(
    digest: &Digest,
    size: u64,
    body: impl futures_util::Stream<Item = io::Result<Bytes>> + Send + 'static,
) -> Response<Body> {
    let mut response = Response::new(StreamBody::new(body.map_ok(Frame::data)).boxed_unsync());
    let headers = response.headers_mut();
    insert_blob(headers, digest);
    headers.insert(CONTENT_LENGTH, HeaderValue::from(size));
    response
}

/// The headers every answer with a blob has.
pub(crate) fn insert_blob(headers: &mut HeaderMap, digest: &Digest) {
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    insert_digest(headers, digest);
}

fn insert_digest(headers: &mut HeaderMap, digest: &Digest) {
    headers.insert(
        "Docker-Content-Digest",
        header([digest.algorithm(), ":", digest.encoded()].concat()),
    );
}

/// A header value from text that is known to be one: digests, numbers, media types the mirror checked.
pub(crate) fn header(text: String) -> HeaderValue {
    // The value takes the string's buffer, with no copy, and with no allocation when the string is no longer than it
    // has to be (bytes 1.12.1 `src/bytes.rs:947-952`).
    HeaderValue::try_from(text).unwrap_or_else(|_| HeaderValue::from_static(""))
}

fn ping() -> Response<Body> {
    let mut response = Response::new(
        Full::new(Bytes::from_static(b"{}"))
            .map_err(never)
            .boxed_unsync(),
    );
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(
        "Docker-Distribution-Api-Version",
        HeaderValue::from_static("registry/2.0"),
    );
    response
}

pub(crate) fn status(code: StatusCode) -> Response<Body> {
    let mut response = Response::new(empty());
    *response.status_mut() = code;
    response
        .headers_mut()
        .insert(CONTENT_LENGTH, HeaderValue::from(0));
    response
}

pub(crate) fn empty() -> Body {
    http_body_util::Empty::new().map_err(never).boxed_unsync()
}

pub(crate) fn never(never: Infallible) -> io::Error {
    match never {}
}

/// The media type a manifest names, or the one its shape implies; `None` when the bytes are no manifest at all.
#[must_use]
pub fn media_type(bytes: &[u8]) -> Option<HeaderValue> {
    #[derive(Deserialize)]
    struct Document {
        #[serde(rename = "mediaType")]
        media_type: Option<String>,
        manifests: Option<IgnoredAny>,
        layers: Option<IgnoredAny>,
        config: Option<IgnoredAny>,
    }
    let document: Document = serde_json::from_slice(bytes).ok()?;
    if let Some(media_type) = document.media_type.filter(|m| !m.is_empty()) {
        return HeaderValue::try_from(media_type).ok();
    }
    let inferred = if document.manifests.is_some() {
        "application/vnd.oci.image.index.v1+json"
    } else if document.layers.is_some() || document.config.is_some() {
        "application/vnd.oci.image.manifest.v1+json"
    } else {
        return None;
    };
    Some(HeaderValue::from_static(inferred))
}

#[cfg(test)]
mod tests;
