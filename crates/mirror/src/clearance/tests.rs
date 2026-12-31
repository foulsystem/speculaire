// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A fake upstream that answers each manifest path with a status, naming a digest or none, and the clearances other tests
//! serve through.

use std::convert::Infallible;
use std::net::SocketAddr;

use http_body_util::Empty;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use speculaire_registry::testing::ClosedPort;
use speculaire_runtime::registries::{self, Credentials, Endpoint, Error, Source};
use tokio::net::TcpListener;

use super::*;

/// Upstream's status for each path, else `otherwise`, with the `Docker-Content-Digest` it names, if any; and the
/// requests it saw, `METHOD path`.
#[derive(Clone)]
struct Upstream {
    statuses: Arc<Mutex<HashMap<String, u16>>>,
    otherwise: u16,
    named: Arc<Mutex<Option<String>>>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Upstream {
    fn new(otherwise: u16) -> Self {
        Self {
            statuses: Arc::default(),
            otherwise,
            named: Arc::default(),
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
                            let mut response = http::Response::builder().status(status);
                            if let Some(named) = upstream.named.lock().unwrap().as_deref() {
                                response = response.header(CONTENT_DIGEST, named);
                            }
                            async move {
                                Ok::<_, Infallible>(
                                    response.body(Empty::<bytes::Bytes>::new()).unwrap(),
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

    /// Names `digest` in the `Docker-Content-Digest` of every answer from now on.
    fn name(&self, digest: &str) {
        *self.named.lock().unwrap() = Some(digest.to_owned());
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

/// A clearance that finds every manifest open: its upstream answers 200 to any path, naming no digest, until the
/// test's runtime ends. No tag from peers is served through it.
pub(crate) async fn open() -> Arc<Clearance> {
    Arc::new(checking(&Upstream::new(200)).await)
}

/// A clearance whose upstream serves the manifest at `path` (`/v2/app/web/manifests/1`) only, naming `named`, and
/// denies the rest.
pub(crate) async fn open_only(path: &str, named: &Digest) -> Arc<Clearance> {
    let upstream = Upstream::new(401);
    upstream.answer(path, 200);
    upstream.name(&named.to_string());
    Arc::new(checking(&upstream).await)
}

/// A clearance that finds every manifest closed: no registry config names a source.
pub(crate) fn closed() -> Arc<Clearance> {
    Arc::new(Clearance::new(
        Arc::new(At(Vec::new())),
        Arc::default(),
        String::new(),
    ))
}

const NAME: &str = "reg.test/app/web";
const TAG: &str = "/v2/app/web/manifests/1";
const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

async fn checking(upstream: &Upstream) -> Clearance {
    let address = upstream.start().await;
    Clearance::new(
        Arc::new(At(vec![address.to_string()])),
        Arc::default(),
        String::new(),
    )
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
    let gone = ClosedPort::hold();
    let clearance = Clearance::new(
        Arc::new(At(vec![gone.address().to_string()])),
        Arc::default(),
        String::new(),
    );
    assert!(!clearance.open(NAME, Reference::Tag("1")).await);
}

#[tokio::test]
async fn a_404_ends_an_open_verdict_so_that_a_failure_after_it_is_closed() {
    let upstream = Upstream::new(404);
    upstream.answer(TAG, 200);
    let clearance = checking(&upstream).await;
    let now = Instant::now();
    assert!(clearance.open_at(NAME, Reference::Tag("1"), now).await);
    upstream.answer(TAG, 404);
    let later = now + CHECKED_FOR;
    assert!(!clearance.open_at(NAME, Reference::Tag("1"), later).await);
    upstream.answer(TAG, 500);
    assert!(!clearance.open_at(NAME, Reference::Tag("1"), later).await);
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
        Arc::default(),
        mirror_at.to_string(),
    );
    assert!(clearance.open(NAME, Reference::Tag("1")).await);
    assert_eq!(mirror.seen(), Vec::<String>::new());
    assert_eq!((denies.seen().len(), serves.seen().len()), (1, 1));
    // Only the mirror would serve it.
    let clearance = Clearance::new(
        Arc::new(At(vec![mirror_at.to_string(), denies_at.to_string()])),
        Arc::default(),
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
        Clearance::new(
            Arc::new(At(vec![address.to_string()])),
            Arc::default(),
            String::new(),
        )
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
    // Nothing answers on a closed port, as nothing answers an insecure registry on HTTPS.
    let silent = ClosedPort::hold();
    let clearance = Clearance::new(
        Arc::new(At(vec![
            silent.address().to_string(),
            denies_at.to_string(),
        ])),
        Arc::default(),
        String::new(),
    );
    assert!(!clearance.open(NAME, Reference::Tag("1")).await);
    let seen = clearance
        .seen()
        .get(&format!("{NAME} 1"))
        .map(|seen| seen.access.clone());
    assert_eq!(seen, Some(Access::Closed), "a refusal, kept for the TTL");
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
    upstream.name(DIGEST);
    let clearance = checking(&upstream).await;
    let digest = Digest::parse(DIGEST).unwrap();
    // The peers answer only once upstream saw the check: run one after the other, they would wait for each other.
    let found = Notify::new();
    let fetch = async {
        found.notify_one();
        while upstream.seen.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        Some(digest.clone())
    };
    let fetched = tokio::time::timeout(
        Duration::from_secs(10),
        clearance.beside(NAME, Reference::Tag("1"), &found, fetch, |digest| {
            Some(digest)
        }),
    )
    .await
    .expect("the check is sent while the peers answer");
    assert_eq!(fetched.as_ref(), Some(&digest));
    assert_eq!(upstream.seen(), [format!("HEAD {TAG}")]);
    // Kept: the next fetch sends none, though it never said it found peers.
    let fetched = clearance
        .beside(
            NAME,
            Reference::Tag("1"),
            &Notify::new(),
            async { Some(digest.clone()) },
            |digest| Some(digest),
        )
        .await;
    assert_eq!(fetched.as_ref(), Some(&digest));
    // A closed check drops peers that would never answer.
    let found = Notify::new();
    let fetch = async {
        found.notify_one();
        std::future::pending::<Option<Digest>>().await
    };
    let fetched = clearance
        .beside(NAME, Reference::Tag("2"), &found, fetch, |digest| {
            Some(digest)
        })
        .await;
    assert_eq!(fetched, None);
    // A fetch that finds no peer sends no check.
    let fetch = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        None::<Digest>
    };
    let fetched = clearance
        .beside(NAME, Reference::Tag("3"), &Notify::new(), fetch, |digest| {
            Some(digest)
        })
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
    let guard = capture.install();
    for checking in [true, false, false] {
        clearance.set(checking);
    }
    drop(guard);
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

/// What `clearance` serves of peers that resolve `reference` of [`NAME`] to `resolved`.
async fn from_peers(
    clearance: &Clearance,
    reference: Reference<'_>,
    resolved: &str,
) -> Option<Digest> {
    let fetch = async { Some(Digest::parse(resolved).unwrap()) };
    clearance
        .beside(NAME, reference, &Notify::new(), fetch, |digest| {
            Some(digest)
        })
        .await
}

#[tokio::test]
async fn a_tag_from_peers_is_served_only_when_upstream_names_its_digest() {
    let other = format!("sha256:{}", "b".repeat(64));
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let (named, unnamed, invalid) = (Upstream::new(200), Upstream::new(200), Upstream::new(200));
    named.name(DIGEST);
    invalid.name("sha256:not-a-digest");
    let addresses = [
        named.start().await,
        unnamed.start().await,
        invalid.start().await,
    ];
    let [named, unnamed, invalid] = addresses.map(|address| {
        metrics::with_local_recorder(&recorder, || {
            crate::metrics::describe();
            Clearance::new(
                Arc::new(At(vec![address.to_string()])),
                Arc::default(),
                String::new(),
            )
        })
    });
    let capture = crate::fetch::tests::Capture::default();
    let guard = capture.install();
    // The digest upstream names: served.
    assert_eq!(
        from_peers(&named, Reference::Tag("1"), DIGEST).await,
        Some(Digest::parse(DIGEST).unwrap())
    );
    // Another: a tag moved upstream, or peers that lie, fall through.
    assert_eq!(from_peers(&named, Reference::Tag("1"), &other).await, None);
    // None, or one that is no digest: the peers' cannot be checked.
    assert_eq!(
        from_peers(&unnamed, Reference::Tag("1"), DIGEST).await,
        None
    );
    assert_eq!(
        from_peers(&invalid, Reference::Tag("1"), DIGEST).await,
        None
    );
    // A digest is its content's, whatever upstream names.
    assert_eq!(
        from_peers(&unnamed, Reference::Digest(DIGEST), DIGEST).await,
        Some(Digest::parse(DIGEST).unwrap())
    );
    drop(guard);
    let printed = capture.printed();
    assert!(
        printed.contains(" INFO ")
            && printed.contains("other_digest")
            && printed.contains("no_digest"),
        "{printed}"
    );
    let rendered = handle.render();
    assert!(
        rendered.contains(&format!("# HELP {TAG_UNCONFIRMED} ")),
        "{rendered}"
    );
    for (reason, count) in [("other_digest", 1), ("no_digest", 2)] {
        let wanted = format!("{TAG_UNCONFIRMED}{{reason=\"{reason}\"}} {count}");
        assert!(rendered.contains(&wanted), "{wanted} in {rendered}");
    }
}

#[tokio::test]
async fn the_digest_a_check_named_holds_for_the_ttl_and_through_an_outage() {
    let other = format!("sha256:{}", "b".repeat(64));
    let upstream = Upstream::new(404);
    upstream.answer(TAG, 200);
    upstream.name(DIGEST);
    let clearance = checking(&upstream).await;
    let at = |digest: &str| Access::Open(Some(Digest::parse(digest).unwrap()));
    let now = Instant::now();
    assert_eq!(
        clearance.access_at(NAME, Reference::Tag("1"), now).await,
        at(DIGEST)
    );
    // The tag moves upstream: the digest checked holds until the TTL is over.
    upstream.name(&other);
    let later = now + CHECKED_FOR.saturating_sub(Duration::from_secs(1));
    assert_eq!(
        clearance.access_at(NAME, Reference::Tag("1"), later).await,
        at(DIGEST)
    );
    assert_eq!(upstream.seen().len(), 1, "checked again within the TTL");
    // Upstream fails: the digest last seen holds on.
    upstream.answer(TAG, 500);
    let later = now + CHECKED_FOR;
    assert_eq!(
        clearance.access_at(NAME, Reference::Tag("1"), later).await,
        at(DIGEST)
    );
    // Upstream is back: what it names now.
    upstream.answer(TAG, 200);
    let later = later + CHECKED_FOR;
    assert_eq!(
        clearance.access_at(NAME, Reference::Tag("1"), later).await,
        at(&other)
    );
    assert_eq!(upstream.seen().len(), 2);
    // What a tag vouches for needs no digest: its content proves it.
    clearance.vouch(NAME, &Digest::parse(DIGEST).unwrap(), b"{}");
    assert_eq!(
        clearance
            .access_at(NAME, Reference::Digest(DIGEST), Instant::now())
            .await,
        Access::Open(None)
    );
}

/// A manifest the node holds and upstream lacks is checked once and asked of no peer: peers have no other.
#[tokio::test]
async fn a_manifest_the_node_holds_and_does_not_clear_is_checked_once() {
    use crate::fetch::tests::{Nodes, SETTINGS, held, sha};
    use crate::pulls::{Answer, Local, Pull, Pulls as _};
    let upstream = Upstream::new(404);
    let clearance = Arc::new(checking(&upstream).await);
    let manifest = bytes::Bytes::from_static(br#"{"schemaVersion":2,"manifests":[]}"#);
    let digest = sha(&manifest);
    let mut nodes = Nodes::new();
    let (peer, _) = nodes.peer("node-a", &[(&digest, &manifest)], 4).await;
    let local = Local::new(
        held(&[(&digest, &manifest)]),
        nodes.fetcher(vec![peer], SETTINGS),
        clearance,
    );
    let reference = crate::request::Reference::Digest(digest.clone());
    let pull = Pull {
        kind: crate::request::Kind::Manifest,
        name: "app/web",
        namespace: Some("reg.test"),
        reference: Some(&reference),
        head: false,
        range: None,
        accept: None,
    };
    assert!(matches!(local.pull(pull).await, Answer::Missing));
    assert_eq!(upstream.seen().len(), 1, "one check upstream");
}

/// An index however long opens [`MAX_VOUCHED`] of the manifests it lists, so that one pull does not fill the checks kept
/// and empty them of every other image's verdict (D387).
#[tokio::test]
async fn a_long_index_leaves_the_checks_of_other_images_kept() {
    let upstream = Upstream::new(401);
    upstream.answer(TAG, 200);
    let clearance = checking(&upstream).await;
    assert!(clearance.open(NAME, Reference::Tag("1")).await);
    upstream.seen();
    let child = |at: usize| format!("sha256:{at:064x}");
    let listed: Vec<String> = (0..=MAX_SEEN)
        .map(|at| format!(r#"{{"digest":"{}","size":1}}"#, child(at)))
        .collect();
    let index = format!(
        r#"{{"schemaVersion":2,"manifests":[{}]}}"#,
        listed.join(",")
    );
    let long = "reg.test/app/long";
    clearance.vouch(long, &Digest::parse(DIGEST).unwrap(), index.as_bytes());
    // The other image's verdict is still kept: no check.
    assert!(clearance.open(NAME, Reference::Tag("1")).await);
    assert_eq!(upstream.seen(), Vec::<String>::new());
    // The first manifests listed are open, the next ones checked when asked.
    let last = child(MAX_VOUCHED - 1);
    assert!(clearance.open(long, Reference::Digest(&last)).await);
    assert_eq!(upstream.seen(), Vec::<String>::new());
    let next = child(MAX_VOUCHED);
    assert!(!clearance.open(long, Reference::Digest(&next)).await);
    assert_eq!(upstream.seen().len(), 1);
}
