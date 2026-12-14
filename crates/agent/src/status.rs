//! The plain-HTTP listener on `metrics.address`: `/livez`, `/readyz` and `/metrics` (D42, D45), and
//! `/debug/pprof/profile` with `debug.pprof` (D237).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use metrics_exporter_prometheus::PrometheusHandle;

use crate::config::Debugging;
use crate::profile;
use crate::telemetry::Sampled;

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

/// The routes, served by `axum::serve`.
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

    use axum::body::Body;
    use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
    use metrics_exporter_prometheus::PrometheusBuilder;
    use tower::ServiceExt as _;

    use super::{Status, router, wants_protobuf};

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
}
