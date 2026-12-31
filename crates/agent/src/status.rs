// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The plain-HTTP listener on `metrics.address`: `/livez`, `/readyz` and `/metrics` (D42, D45), and
//! `/debug/pprof/profile` with `debug.pprof` (D237).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use metrics_exporter_prometheus::PrometheusHandle;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tower::ServiceExt as _;
use tracing::{debug, info, warn};

use crate::config::Debugging;
use crate::profile;
use crate::telemetry::Sampled;

/// How long a client may take to send a request's head, from its connection or the end of its previous request (D307).
const HEAD_TIME: Duration = Duration::from_secs(10);

/// The connections served at once, as probes and scrapers are few: the next waits in the kernel's backlog until one
/// closes (D307).
const CONNECTIONS: usize = 64;

/// How long the stop waits for the answers in flight (D39).
const STOP_TIME: Duration = Duration::from_secs(1);

/// The content type of the protobuf exposition, as the exporter's own listener sends it
/// (`metrics-exporter-prometheus` 0.18.3 `src/protobuf.rs:18-19`).
const PROTOBUF: &str =
    "application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited";

/// What the listener reports.
pub struct Status {
    stopping: AtomicBool,
    mirror: AtomicBool,
    reflector: AtomicBool,
    peers: AtomicBool,
    nri: AtomicBool,
    pprof: AtomicBool,
    metrics: PrometheusHandle,
    sampled: Sampled,
}

impl Status {
    /// A status that is not ready: the agent opens the listener once its config is loaded, and each component it
    /// starts makes the status ready when it is (D45). Whether it waits for a reflector is `reflector`'s.
    #[must_use]
    pub fn new(metrics: PrometheusHandle, reflector: bool) -> Self {
        Self {
            stopping: AtomicBool::new(false),
            mirror: AtomicBool::new(false),
            reflector: AtomicBool::new(!reflector),
            peers: AtomicBool::new(true),
            nri: AtomicBool::new(false),
            pprof: AtomicBool::new(false),
            metrics,
            sampled: Sampled::new(),
        }
    }

    /// The mirror listens: `/readyz` no longer waits for it (D45, D86).
    pub fn mirror_listening(&self) {
        self.mirror.store(true, Ordering::Relaxed);
    }

    /// The reflector listens: `/readyz` no longer waits for it.
    pub fn reflector_listening(&self) {
        self.reflector.store(true, Ordering::Relaxed);
    }

    /// The peer API listens (`true`), or tries to listen on the peer address the client fixed (`false`): `/readyz` waits
    /// for it from then on, not before, since the address may wait for a reflector stream (D297).
    pub fn peers_listening(&self, listening: bool) {
        self.peers.store(listening, Ordering::Relaxed);
    }

    /// The gate is registered with the runtime's NRI, its `Configure` answered, or no longer is: `/readyz` waits for
    /// it (D41, D45, D168).
    pub fn nri_registered(&self, registered: bool) {
        self.nri.store(registered, Ordering::Relaxed);
    }

    /// Whether `/readyz` answers 200.
    #[must_use]
    pub fn ready(&self) -> bool {
        !self.stopping.load(Ordering::Relaxed)
            && self.mirror.load(Ordering::Relaxed)
            && self.reflector.load(Ordering::Relaxed)
            && self.peers.load(Ordering::Relaxed)
            && self.nri.load(Ordering::Relaxed)
    }

    /// Serves `/debug/pprof/profile` or answers it 404, from now on: `debug.pprof` is a live key (D237).
    pub fn apply(&self, debug: &Debugging) {
        self.pprof.store(debug.pprof, Ordering::Relaxed);
    }

    /// Makes `/readyz` answer 503 from now on (D39).
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::Relaxed);
    }
}

/// Serves `router` on `listener` until `stop` completes, then until each connection open then has answered its request
/// in flight, for `STOP_TIME` at most: the rest end with the runtime (D39). A client that sends no request's head within
/// `HEAD_TIME` is closed, and `CONNECTIONS` are served at once (D307): `axum::serve` sets neither (axum 0.8.9
/// `src/serve/mod.rs:391`).
pub async fn serve(listener: TcpListener, router: Router, stop: impl Future<Output = ()>) {
    let connections = Arc::new(Semaphore::new(CONNECTIONS));
    // Each connection holds a receiver: the send tells them all to close, and `closed` waits until they have.
    let (closing, _) = watch::channel(());
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => break,
            // `None` only once closed, which it never is.
            (permit, accepted) = async {
                (Arc::clone(&connections).acquire_owned().await.ok(), listener.accept().await)
            } => match accepted {
                Ok((stream, _)) => {
                    tokio::spawn(connection(stream, router.clone(), permit, closing.subscribe()));
                }
                // A connection reset before it was accepted, or no file descriptor left: log and go on.
                Err(err) => {
                    warn!(error = %err, "could not accept a status connection");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            },
        }
    }
    closing.send_replace(());
    if tokio::time::timeout(STOP_TIME, closing.closed())
        .await
        .is_err()
    {
        info!("status connections still open at the stop are cut");
    }
}

/// Serves one connection until it ends, or until `closing` changes: then a request in flight is answered, and the
/// connection closes.
async fn connection(
    stream: TcpStream,
    router: Router,
    _permit: Option<OwnedSemaphorePermit>,
    mut closing: watch::Receiver<()>,
) {
    let service =
        service_fn(move |request: hyper::Request<Incoming>| router.clone().oneshot(request));
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEAD_TIME)
        .serve_connection(TokioIo::new(stream), service);
    tokio::pin!(connection);
    let served = tokio::select! {
        served = connection.as_mut() => served,
        _ = closing.changed() => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    };
    if let Err(err) = served {
        debug!(error = %err, "a status connection ended with an error");
    }
}

/// The routes, served by [`serve`].
pub fn router(status: Arc<Status>) -> Router {
    Router::new()
        .route("/livez", get(|| async { StatusCode::OK }))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/debug/pprof/profile", get(pprof))
        .with_state(status)
}

/// A CPU profile of `seconds`, as Go's `net/http/pprof` serves it; 404 without `debug.pprof`, 409 while another runs.
async fn pprof(State(status): State<Arc<Status>>, uri: Uri) -> Response {
    if !status.pprof.load(Ordering::Relaxed) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(duration) = profile::duration(uri.query()) else {
        let message = format!(
            "seconds is a whole number from 1 to {}",
            profile::MAX_SECONDS
        );
        return (StatusCode::BAD_REQUEST, message).into_response();
    };
    match profile::cpu(duration).await {
        Ok(body) => ([(header::CONTENT_TYPE, "application/octet-stream")], body).into_response(),
        Err(err @ profile::Error::Busy) => (StatusCode::CONFLICT, err.to_string()).into_response(),
        Err(err) => {
            tracing::warn!(error = %err, "no CPU profile");
            (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response()
        }
    }
}

async fn readyz(State(status): State<Arc<Status>>) -> StatusCode {
    if status.ready() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

/// Protobuf when `Accept` names it, text otherwise; native histograms exist only in protobuf (D34).
async fn metrics(State(status): State<Arc<Status>>, headers: HeaderMap) -> Response {
    status
        .sampled
        .sample(&tokio::runtime::Handle::current().metrics());
    let handle = status.metrics.clone();
    let rendered = if wants_protobuf(&headers) {
        tokio::task::spawn_blocking(move || (PROTOBUF, handle.render_protobuf())).await
    } else {
        tokio::task::spawn_blocking(move || ("text/plain", handle.render().into_bytes())).await
    };
    match rendered {
        Ok((content_type, body)) => ([(header::CONTENT_TYPE, content_type)], body).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// The exporter's negotiation (`metrics-exporter-prometheus` 0.18.3 `src/exporter/http_listener.rs:167-188`).
fn wants_protobuf(headers: &HeaderMap) -> bool {
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    mime::MimeIter::new(accept).flatten().any(|m| {
        m.type_() == "application"
            && (m.subtype() == "vnd.google.protobuf" || m.subtype() == "x-protobuf")
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
    use metrics_exporter_prometheus::PrometheusBuilder;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};
    use tower::ServiceExt as _;

    use super::{CONNECTIONS, HEAD_TIME, STOP_TIME, Status, router, serve, wants_protobuf};

    async fn get(status: &Arc<Status>, path: &str) -> StatusCode {
        let request = Request::get(path).body(Body::empty()).unwrap();
        router(Arc::clone(status))
            .oneshot(request)
            .await
            .unwrap()
            .status()
    }

    #[test]
    fn only_an_accept_naming_protobuf_wants_protobuf() {
        let accepting = |accept: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::ACCEPT, HeaderValue::from_static(accept));
            wants_protobuf(&headers)
        };
        assert!(accepting("application/vnd.google.protobuf"));
        assert!(accepting("application/x-protobuf"));
        assert!(accepting("text/plain, application/x-protobuf;q=0.5"));
        assert!(!accepting("application/json"));
        assert!(!accepting("text/x-protobuf"));
        assert!(!accepting("text/plain"));
        assert!(!wants_protobuf(&HeaderMap::new()));
    }

    fn status(reflector: bool) -> Arc<Status> {
        Arc::new(Status::new(
            PrometheusBuilder::new().build_recorder().handle(),
            reflector,
        ))
    }

    #[tokio::test]
    async fn each_scrape_reads_the_runtime() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let _local = metrics::set_default_local_recorder(&recorder);
        let status = Arc::new(Status::new(recorder.handle(), false));
        let _task = tokio::spawn(std::future::pending::<()>());
        let request = Request::get("/metrics").body(Body::empty()).unwrap();
        let response = router(status).oneshot(request).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        for line in [
            "speculaire_runtime_alive_tasks 1",
            "speculaire_runtime_global_queue_depth 0",
        ] {
            assert!(text.lines().any(|l| l == line), "no `{line}` in\n{text}");
        }
    }

    #[tokio::test]
    async fn readyz_of_a_reflector_waits_for_the_mirror_and_the_reflector() {
        let status = status(true);
        status.mirror_listening();
        status.nri_registered(true);
        assert_eq!(
            get(&status, "/readyz").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        status.reflector_listening();
        assert_eq!(get(&status, "/readyz").await, StatusCode::OK);
    }

    #[tokio::test]
    async fn readyz_is_503_until_the_mirror_listens_and_from_the_stop_while_livez_stays_200() {
        let status = status(false);
        assert_eq!(
            get(&status, "/readyz").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(get(&status, "/livez").await, StatusCode::OK);
        status.nri_registered(true);
        status.mirror_listening();
        assert_eq!(get(&status, "/readyz").await, StatusCode::OK);
        status.stop();
        assert_eq!(
            get(&status, "/readyz").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(get(&status, "/livez").await, StatusCode::OK);
    }

    #[tokio::test]
    async fn readyz_is_503_until_the_gate_registers_and_while_it_registers_again() {
        let status = status(false);
        status.mirror_listening();
        assert_eq!(
            get(&status, "/readyz").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
        status.nri_registered(true);
        assert_eq!(get(&status, "/readyz").await, StatusCode::OK);
        status.nri_registered(false);
        assert_eq!(
            get(&status, "/readyz").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    /// A new connection to `address` that has sent `request`.
    async fn send(address: std::net::SocketAddr, request: &[u8]) -> TcpStream {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(request).await.unwrap();
        stream
    }

    /// What the listener answered on `stream`, to its end.
    async fn answer(mut stream: TcpStream) -> String {
        let mut answer = Vec::new();
        // A connection the listener closes may end in a reset rather than an EOF.
        let _ = stream.read_to_end(&mut answer).await;
        String::from_utf8_lossy(&answer).into_owned()
    }

    /// Clients that hold every connection with half a request are closed after `HEAD_TIME`, and the next client waits
    /// for them to close, then gets its answer (D307).
    #[tokio::test(start_paused = true)]
    async fn half_requests_are_closed_and_hold_the_next_client_until_then() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(listener, router(status(false)), async {
            let _ = stopped.await;
        }));
        let start = tokio::time::Instant::now();
        let mut halves = Vec::new();
        for _ in 0..CONNECTIONS {
            halves.push(send(address, b"GET /livez HTTP/1.1\r\n").await);
        }
        let full = send(
            address,
            b"GET /livez HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        let full = answer(full).await;
        assert!(full.starts_with("HTTP/1.1 200"), "{full:?}");
        assert!(start.elapsed() >= HEAD_TIME, "{:?}", start.elapsed());
        for half in halves {
            assert!(!answer(half).await.contains("200"));
        }
        stop.send(()).unwrap();
        server.await.unwrap();
    }

    /// A client in the middle of a request's head holds the stop for `STOP_TIME`, not until its `HEAD_TIME` (D39).
    #[tokio::test(start_paused = true)]
    async fn a_half_request_holds_the_stop_for_stop_time_only() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve(listener, router(status(false)), async {
            let _ = stopped.await;
        }));
        let _half = send(address, b"GET /livez HTTP/1.1\r\n").await;
        // The paused clock moves once every task is idle: the listener has read the half.
        tokio::time::sleep(Duration::from_millis(1)).await;
        let start = tokio::time::Instant::now();
        stop.send(()).unwrap();
        server.await.unwrap();
        let held = start.elapsed();
        assert!(held >= STOP_TIME && held < STOP_TIME * 2, "{held:?}");
    }
}
