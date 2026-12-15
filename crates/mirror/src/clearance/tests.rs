//! A fake upstream that answers each manifest path with a status, and the clearances other tests serve through.

use std::convert::Infallible;
use std::net::SocketAddr;

use http_body_util::Empty;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use speculaire_runtime::registries::{self, Credentials, Endpoint, Error, Source};
use tokio::net::TcpListener;

use super::*;

/// Upstream's status for each path, else `otherwise`; and the requests it saw, `METHOD path`.
#[derive(Clone)]
struct Upstream {
    statuses: Arc<Mutex<HashMap<String, u16>>>,
    otherwise: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Upstream {
    fn new(otherwise: u16) -> Self {
        Self {
            statuses: Arc::default(),
            otherwise,
            seen: Arc::default(),
        }
    }

    async fn start(&self) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let upstream = self.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let upstream = upstream.clone();
                tokio::spawn(async move {
                    let service =
                        service_fn(move |request: http::Request<hyper::body::Incoming>| {
                            let path = request.uri().path().to_owned();
                            upstream
                                .seen
                                .lock()
                                .unwrap()
                                .push(format!("{} {path}", request.method()));
                            let status = upstream
                                .statuses
                                .lock()
                                .unwrap()
                                .get(&path)
                                .copied()
                                .unwrap_or(upstream.otherwise);
                            async move {
                                Ok::<_, Infallible>(
                                    http::Response::builder()
                                        .status(status)
                                        .body(Empty::<bytes::Bytes>::new())
                                        .unwrap(),
                                )
                            }
                        });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        address
    }

    fn answer(&self, path: &str, status: u16) {
        self.statuses
            .lock()
            .unwrap()
            .insert(path.to_owned(), status);
    }

    /// The requests since the last call.
    fn seen(&self) -> Vec<String> {
        std::mem::take(&mut *self.seen.lock().unwrap())
    }
}

/// Registry config with one source of every name, `app/web` at `authorities` in order; an error without one.
struct At(Vec<String>);

impl Registries for At {
    fn sources(&self, name: &str, _reference: Reference<'_>) -> Result<Vec<Source>, Error> {
        if self.0.is_empty() {
            return Err(Error::Name(name.to_owned()));
        }
        Ok(vec![Source {
            candidates: self
                .0
                .iter()
                .map(|authority| Endpoint::new(false, authority.clone()))
                .collect(),
            repository: "app/web".to_owned(),
            credentials: Credentials::Anonymous,
        }])
    }

    fn configured(&self, _host: &str) -> bool {
        true
    }

    fn poll(&self) -> Option<Result<registries::Reloaded, Error>> {
        None
    }

    fn reload(&self) -> Result<registries::Reloaded, Error> {
        Ok(registries::Reloaded::default())
    }
}

/// A clearance that finds every manifest open: its upstream answers 200 to any path, until the test's runtime ends.
pub(crate) async fn open() -> Arc<Clearance> {
    let address = Upstream::new(200).start().await;
    Arc::new(Clearance::new(
        Arc::new(At(vec![address.to_string()])),
        String::new(),
    ))
}

/// A clearance whose upstream serves the manifest at `path` (`/v2/app/web/manifests/1`) only, and denies the rest.
pub(crate) async fn open_only(path: &str) -> Arc<Clearance> {
    let upstream = Upstream::new(401);
    upstream.answer(path, 200);
    Arc::new(checking(&upstream).await)
}

/// A clearance that finds every manifest closed: no registry config names a source.
pub(crate) fn closed() -> Arc<Clearance> {
    Arc::new(Clearance::new(Arc::new(At(Vec::new())), String::new()))
}

const NAME: &str = "reg.test/app/web";
const TAG: &str = "/v2/app/web/manifests/1";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

async fn checking(upstream: &Upstream) -> Clearance {
    let address = upstream.start().await;
    Clearance::new(Arc::new(At(vec![address.to_string()])), String::new())
}

#[tokio::test]
async fn a_manifest_upstream_serves_is_open_and_checked_again_only_after_the_ttl() {
    let upstream = Upstream::new(404);
    upstream.answer(TAG, 200);
    let clearance = checking(&upstream).await;
    let now = Instant::now();
    assert!(clearance.open_at(NAME, Reference::Tag("1"), now).await);
    assert_eq!(upstream.seen(), [format!("HEAD {TAG}")]);
    let later = now + CHECKED_FOR.saturating_sub(Duration::from_secs(1));
    assert!(clearance.open_at(NAME, Reference::Tag("1"), later).await);
    assert_eq!(
        upstream.seen(),
        Vec::<String>::new(),
        "checked again within the TTL"
    );
    upstream.answer(TAG, 401);
    assert!(
        !clearance
            .open_at(NAME, Reference::Tag("1"), now + CHECKED_FOR)
            .await
    );
    assert_eq!(upstream.seen().len(), 1);
}

#[tokio::test]
async fn a_manifest_upstream_denies_is_closed_for_the_ttl_and_one_it_lacks_is_checked_each_time() {
    for status in [401, 403] {
        let upstream = Upstream::new(status);
        let clearance = checking(&upstream).await;
        let now = Instant::now();
        assert!(
            !clearance.open_at(NAME, Reference::Tag("1"), now).await,
            "{status}"
        );
        upstream.answer(TAG, 200);
        assert!(
            !clearance.open_at(NAME, Reference::Tag("1"), now).await,
            "{status}"
        );
        assert_eq!(upstream.seen().len(), 1, "{status}");
    }
    let upstream = Upstream::new(404);
    let clearance = checking(&upstream).await;
    let now = Instant::now();
    assert!(!clearance.open_at(NAME, Reference::Tag("1"), now).await);
    upstream.answer(TAG, 200);
    assert!(clearance.open_at(NAME, Reference::Tag("1"), now).await);
    assert_eq!(upstream.seen().len(), 2);
}

#[tokio::test]
async fn a_digest_is_checked_under_its_name_whatever_the_tags_of_that_name() {
    let upstream = Upstream::new(404);
    upstream.answer(TAG, 200);
    let clearance = checking(&upstream).await;
    let now = Instant::now();
    assert!(clearance.open_at(NAME, Reference::Tag("1"), now).await);
    // Another repository's digest, asked under a name that is open.
    assert!(
        !clearance
            .open_at(NAME, Reference::Digest(DIGEST), now)
            .await
    );
    assert_eq!(
        upstream.seen().last().unwrap(),
        &format!("HEAD /v2/app/web/manifests/{DIGEST}")
    );
}

#[tokio::test]
async fn while_upstream_fails_a_manifest_last_seen_open_stays_open_and_another_is_closed() {
    let upstream = Upstream::new(404);
    upstream.answer(TAG, 200);
    let clearance = checking(&upstream).await;
    let now = Instant::now();
    assert!(clearance.open_at(NAME, Reference::Tag("1"), now).await);
    upstream.answer(TAG, 500);
    upstream.answer("/v2/app/web/manifests/2", 500);
    let later = now + CHECKED_FOR;
    assert!(clearance.open_at(NAME, Reference::Tag("1"), later).await);
    assert!(!clearance.open_at(NAME, Reference::Tag("2"), later).await);
    // The failure renewed the verdict: no check until the TTL is over again.
    upstream.seen();
    assert!(
        clearance
            .open_at(NAME, Reference::Tag("1"), later + CHECKED_FOR / 2)
            .await
    );
    assert_eq!(upstream.seen(), Vec::<String>::new());
    // Upstream gone, or no registry config: closed.
    assert!(!closed().open(NAME, Reference::Tag("1")).await);
    let gone = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = gone.local_addr().unwrap();
    drop(gone);
    let clearance = Clearance::new(Arc::new(At(vec![address.to_string()])), String::new());
    assert!(!clearance.open(NAME, Reference::Tag("1")).await);
}

#[tokio::test]
async fn one_endpoint_that_serves_is_enough_and_the_nodes_own_mirror_is_never_asked() {
    let (denies, serves, mirror) = (Upstream::new(401), Upstream::new(200), Upstream::new(200));
    let (denies_at, serves_at, mirror_at) = (
        denies.start().await,
        serves.start().await,
        mirror.start().await,
    );
    let clearance = Clearance::new(
        Arc::new(At(vec![
            mirror_at.to_string(),
            denies_at.to_string(),
            serves_at.to_string(),
        ])),
        mirror_at.to_string(),
    );
    assert!(clearance.open(NAME, Reference::Tag("1")).await);
    assert_eq!(mirror.seen(), Vec::<String>::new());
    assert_eq!((denies.seen().len(), serves.seen().len()), (1, 1));
    // Only the mirror would serve it.
    let clearance = Clearance::new(
        Arc::new(At(vec![mirror_at.to_string(), denies_at.to_string()])),
        mirror_at.to_string(),
    );
    assert!(!clearance.open(NAME, Reference::Tag("1")).await);
    assert_eq!(mirror.seen(), Vec::<String>::new());
}

#[tokio::test]
async fn the_checks_kept_are_bounded_the_stale_going_first() {
    let upstream = Upstream::new(401);
    let clearance = checking(&upstream).await;
    let now = Instant::now();
    for tag in 0..MAX_SEEN {
        clearance
            .open_at(NAME, Reference::Tag(&tag.to_string()), now)
            .await;
    }
    assert_eq!(clearance.seen().len(), MAX_SEEN);
    // All fresh: all go.
    clearance.open_at(NAME, Reference::Tag("new"), now).await;
    assert_eq!(clearance.seen().len(), 1);
    // The stale go, the fresh stay.
    clearance
        .open_at(NAME, Reference::Tag("fresh"), now + CHECKED_FOR)
        .await;
    for tag in 0..MAX_SEEN - 2 {
        clearance
            .open_at(NAME, Reference::Tag(&tag.to_string()), now + CHECKED_FOR)
            .await;
    }
    assert_eq!(clearance.seen().len(), MAX_SEEN);
    clearance
        .open_at(
            NAME,
            Reference::Tag("last"),
            now + (CHECKED_FOR * 2).saturating_sub(Duration::from_secs(1)),
        )
        .await;
    let seen = clearance.seen();
    assert_eq!(seen.len(), MAX_SEEN);
    assert!(
        !seen.contains_key(&format!("{NAME} new")) && seen.contains_key(&format!("{NAME} last"))
    );
}

#[tokio::test]
async fn each_check_counts_under_its_result_and_the_counter_is_described() {
    let upstream = Upstream::new(500);
    for (tag, status) in [("open", 200), ("closed", 401), ("absent", 404)] {
        upstream.answer(&format!("/v2/app/web/manifests/{tag}"), status);
    }
    let address = upstream.start().await;
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let clearance = metrics::with_local_recorder(&recorder, || {
        crate::metrics::describe();
        Clearance::new(Arc::new(At(vec![address.to_string()])), String::new())
    });
    for tag in ["open", "closed", "absent", "failed"] {
        clearance.open(NAME, Reference::Tag(tag)).await;
    }
    let rendered = handle.render();
    assert!(
        rendered.contains(&format!("# HELP {CLEARANCES} ")),
        "{rendered}"
    );
    for result in ["open", "closed", "absent", "failed"] {
        let wanted = format!("{CLEARANCES}{{result=\"{result}\"}} 1");
        assert!(rendered.contains(&wanted), "{wanted} in {rendered}");
    }
}

#[tokio::test]
async fn an_endpoint_that_fails_leaves_the_answer_to_one_that_answers() {
    let denies = Upstream::new(401);
    let denies_at = denies.start().await;
    // Nothing listens on a port just let go of, as nothing answers an insecure registry on HTTPS.
    let silent = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let clearance = Clearance::new(
        Arc::new(At(vec![silent.to_string(), denies_at.to_string()])),
        String::new(),
    );
    assert!(!clearance.open(NAME, Reference::Tag("1")).await);
    let seen = clearance
        .seen()
        .get(&format!("{NAME} 1"))
        .map(|seen| seen.open);
    assert_eq!(seen, Some(false), "a refusal, kept for the TTL");
}

#[tokio::test]
async fn an_open_tag_vouches_for_its_manifest_and_what_its_index_lists() {
    let upstream = Upstream::new(401);
    upstream.answer(TAG, 200);
    let clearance = checking(&upstream).await;
    let child = format!("sha256:{}", "b".repeat(64));
    let index = format!(
        r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{child}","size":1}}]}}"#
    );
    assert!(clearance.open(NAME, Reference::Tag("1")).await);
    clearance.vouch(NAME, &Digest::parse(DIGEST).unwrap(), index.as_bytes());
    assert!(clearance.open(NAME, Reference::Digest(DIGEST)).await);
    assert!(clearance.open(NAME, Reference::Digest(&child)).await);
    assert_eq!(upstream.seen().len(), 1, "only the tag is checked");
    // Not under another name: upstream checks it.
    assert!(
        !clearance
            .open("reg.test/app/api", Reference::Digest(&child))
            .await
    );
    assert_eq!(upstream.seen().len(), 1);
    // A manifest that is no index vouches for itself only.
    let other = format!("sha256:{}", "c".repeat(64));
    clearance.vouch(NAME, &Digest::parse(&other).unwrap(), b"{}");
    assert!(clearance.open(NAME, Reference::Digest(&other)).await);
    assert_eq!(upstream.seen(), Vec::<String>::new());
}

#[tokio::test]
async fn the_check_runs_beside_the_peers_answer_and_a_no_from_either_ends_both() {
    let upstream = Upstream::new(401);
    upstream.answer(TAG, 200);
    let clearance = checking(&upstream).await;
    // The peers answer only once upstream saw the check: run one after the other, they would wait for each other.
    let found = Notify::new();
    let fetch = async {
        found.notify_one();
        while upstream.seen.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        Some("manifest")
    };
    let fetched = tokio::time::timeout(
        Duration::from_secs(10),
        clearance.beside(NAME, Reference::Tag("1"), &found, fetch),
    )
    .await
    .expect("the check is sent while the peers answer");
    assert_eq!(fetched, Some("manifest"));
    assert_eq!(upstream.seen(), [format!("HEAD {TAG}")]);
    // Kept: the next fetch sends none, though it never said it found peers.
    let fetched = clearance
        .beside(NAME, Reference::Tag("1"), &Notify::new(), async {
            Some("again")
        })
        .await;
    assert_eq!(fetched, Some("again"));
    // A closed check drops peers that would never answer.
    let found = Notify::new();
    let fetch = async {
        found.notify_one();
        std::future::pending::<Option<()>>().await
    };
    let fetched = clearance
        .beside(NAME, Reference::Tag("2"), &found, fetch)
        .await;
    assert_eq!(fetched, None);
    // A fetch that finds no peer sends no check.
    let fetch = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        None::<()>
    };
    let fetched = clearance
        .beside(NAME, Reference::Tag("3"), &Notify::new(), fetch)
        .await;
    assert_eq!(fetched, None);
    assert_eq!(upstream.seen(), ["HEAD /v2/app/web/manifests/2"]);
}

#[tokio::test]
async fn with_check_access_off_every_manifest_is_open_unchecked_and_vouched_for_by_none() {
    let upstream = Upstream::new(401);
    let clearance = checking(&upstream).await;
    // Each change is logged once, a value set again not at all.
    let capture = crate::fetch::tests::Capture::default();
    let guards = capture.install();
    for checking in [true, false, false] {
        clearance.set(checking);
    }
    drop(guards);
    let printed = capture.printed();
    assert_eq!(
        printed.matches("mirror.check_access is").count(),
        1,
        "{printed}"
    );
    assert!(
        printed.contains(" INFO ") && printed.contains("is off"),
        "{printed}"
    );
    assert!(clearance.open(NAME, Reference::Tag("1")).await);
    clearance.vouch(NAME, &Digest::parse(DIGEST).unwrap(), b"{}");
    assert!(clearance.open(NAME, Reference::Digest(DIGEST)).await);
    assert_eq!(upstream.seen(), Vec::<String>::new(), "no check sent");
    clearance.set(true);
    assert!(!clearance.open(NAME, Reference::Digest(DIGEST)).await);
    assert_eq!(upstream.seen().len(), 1);
}
