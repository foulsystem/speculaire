// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Discovery against fake registries on local ports.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Mutex;

use bytes::Bytes;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use metrics_exporter_prometheus::PrometheusBuilder;
use serde_json::{Value, json};
use speculaire_mirror::fetch::Settings;
use speculaire_oci::referrers::{
    BUNDLE, COSIGN_ATTESTATION, EMPTY, INDEX, MANIFEST, SIMPLE_SIGNING,
};
use speculaire_registry::testing::ClosedPort;
use speculaire_runtime::content::{self, Blob, Content};
use speculaire_runtime::registries::{
    Credentials, Endpoint, Error as ConfigError, Reloaded, Source,
};
use tokio::io::AsyncWriteExt as _;
use tokio::net::TcpListener;

use super::*;
use crate::testing::node;

mod recorded;

pub(super) const NAME: &str = "reg.test/app";
const MIRROR: &str = "127.0.0.1:7480";

/// A status, headers and a body.
type Reply = (u16, Vec<(&'static str, String)>, Bytes);

/// A fake registry: each path with its query answers its status and body, and every request is logged.
pub(super) struct Registry {
    address: SocketAddr,
    replies: Arc<Mutex<HashMap<String, Reply>>>,
    log: Arc<Mutex<Vec<String>>>,
}

impl Registry {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let replies: Arc<Mutex<HashMap<_, _>>> = Arc::default();
        let log: Arc<Mutex<Vec<String>>> = Arc::default();
        let (served, journal) = (Arc::clone(&replies), Arc::clone(&log));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (replies, log) = (Arc::clone(&served), Arc::clone(&journal));
                let service = service_fn(move |request: http::Request<hyper::body::Incoming>| {
                    let target = request
                        .uri()
                        .path_and_query()
                        .map_or(String::new(), ToString::to_string)
                        .trim_start_matches("/v2")
                        .to_owned();
                    log.lock()
                        .unwrap()
                        .push(format!("{} {target}", request.method()));
                    let (status, headers, body) = replies
                        .lock()
                        .unwrap()
                        .get(&target)
                        .cloned()
                        .unwrap_or((404, Vec::new(), Bytes::new()));
                    let mut response = http::Response::builder().status(status);
                    for (name, value) in headers {
                        response = response.header(name, value);
                    }
                    let response = response.body(Full::new(body)).unwrap();
                    async move { Ok::<_, Infallible>(response) }
                });
                tokio::spawn(
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service),
                );
            }
        });
        Self {
            address,
            replies,
            log,
        }
    }

    pub(super) fn put(&self, path: &str, status: u16, body: impl Into<Bytes>) {
        self.put_with(path, status, Vec::new(), body);
    }

    fn put_with(
        &self,
        path: &str,
        status: u16,
        headers: Vec<(&'static str, String)>,
        body: impl Into<Bytes>,
    ) {
        self.replies
            .lock()
            .unwrap()
            .insert(path.to_owned(), (status, headers, body.into()));
    }

    /// Serves `bytes` as the manifest `digest`, with its media type, and returns the digest.
    pub(super) fn manifest(&self, bytes: &[u8]) -> Digest {
        let digest = digest_of(bytes);
        let manifest: Value = serde_json::from_slice(bytes).unwrap();
        let media_type = manifest["mediaType"].as_str().unwrap().to_owned();
        self.put_with(
            &format!("/app/manifests/{digest}"),
            200,
            vec![("content-type", media_type)],
            bytes.to_vec(),
        );
        digest
    }

    /// Serves `bytes` as a blob and returns its digest.
    fn blob(&self, bytes: &'static [u8]) -> Digest {
        let digest = digest_of(bytes);
        self.put(&format!("/app/blobs/{digest}"), 200, bytes);
        digest
    }

    pub(super) fn requests(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    pub(super) fn endpoint(&self) -> Endpoint {
        Endpoint::new(false, self.address.to_string())
    }
}

/// Registry config with one source for every name: `candidates`, anonymous. `configured.test` has an entry.
struct Fixed(Vec<Endpoint>);

impl Registries for Fixed {
    fn sources(&self, name: &str, _: Reference<'_>) -> Result<Vec<Source>, ConfigError> {
        let (_, repository) = name.split_once('/').unwrap();
        Ok(vec![Source {
            candidates: self.0.clone(),
            repository: repository.to_owned(),
            credentials: Credentials::Anonymous,
        }])
    }

    fn configured(&self, host: &str) -> bool {
        host == "configured.test"
    }

    fn poll(&self) -> Option<Result<Reloaded, ConfigError>> {
        None
    }

    fn reload(&self) -> Result<Reloaded, ConfigError> {
        Ok(Reloaded::default())
    }
}

/// The fetcher's settings in tests.
pub(super) const SETTINGS: Settings = Settings {
    stall_timeout: std::time::Duration::from_secs(5),
    deny_ttl: std::time::Duration::from_secs(600),
    resolve_tags: false,
};

/// A node that holds nothing.
pub(super) struct Nothing;

impl Content for Nothing {
    fn open(
        &self,
        _: &Digest,
    ) -> impl Future<Output = Result<Option<Blob>, content::Error>> + Send {
        std::future::ready(Ok(None))
    }
}

pub(super) fn digest_of(bytes: &[u8]) -> Digest {
    speculaire_oci::hash::of("sha256", bytes).unwrap()
}

pub(super) fn descriptor(media_type: &str, digest: &Digest, size: usize) -> Value {
    json!({"mediaType": media_type, "digest": digest.to_string(), "size": size})
}

/// A test: one registry, a store, and discovery through `Fixed` with the limits of D121.
pub(super) struct Test {
    pub(super) registry: Registry,
    pub(super) discovery: Discovery,
    _dir: tempfile::TempDir,
}

impl Test {
    async fn start() -> Self {
        Self::with(Limits::new(1024), |registry| vec![registry.endpoint()]).await
    }

    async fn with(limits: Limits, candidates: impl FnOnce(&Registry) -> Vec<Endpoint>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let unlinked = Fetcher::new(SETTINGS);
        Self::near(limits, candidates, Arc::new(Nothing), unlinked, dir).await
    }

    /// A test whose node holds what `local` does and asks `peers`, its store below `dir`.
    pub(super) async fn near(
        limits: Limits,
        candidates: impl FnOnce(&Registry) -> Vec<Endpoint>,
        local: Arc<dyn Local>,
        peers: Fetcher,
        dir: tempfile::TempDir,
    ) -> Self {
        let registry = Registry::start().await;
        let store = Arc::new(Store::open(dir.path().join("store")).unwrap());
        let discovery = Discovery::new(
            store,
            local,
            peers,
            (Arc::new(Fixed(candidates(&registry))), Arc::default()),
            MIRROR.to_owned(),
            node("amd64"),
            limits,
        );
        Self {
            registry,
            discovery,
            _dir: dir,
        }
    }

    /// An image manifest served as the root.
    pub(super) fn root(&self) -> Digest {
        let config = self.registry.blob(b"config");
        self.registry.manifest(
            json!({
                "schemaVersion": 2,
                "mediaType": MANIFEST,
                "config": descriptor("application/vnd.oci.image.config.v1+json", &config, 6),
                "layers": [],
            })
            .to_string()
            .as_bytes(),
        )
    }

    /// A Sigstore bundle referrer of `subject`, `artifact_type` as its artifact type, served with its blobs.
    fn bundle(
        &self,
        subject: &Digest,
        artifact_type: &str,
        content: &'static [u8],
    ) -> (Digest, Value) {
        self.bundle_listed(subject, artifact_type, content, content.len())
    }

    /// As [`Test::bundle`], its layer descriptor listing `size` as the bundle's size.
    fn bundle_listed(
        &self,
        subject: &Digest,
        artifact_type: &str,
        content: &'static [u8],
        size: usize,
    ) -> (Digest, Value) {
        let empty = self.registry.blob(b"{}");
        let layer = self.registry.blob(content);
        let bytes = json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST,
            "artifactType": artifact_type,
            "config": descriptor(EMPTY, &empty, 2),
            "layers": [descriptor(BUNDLE, &layer, size)],
            "subject": descriptor(MANIFEST, subject, 100),
        })
        .to_string();
        let digest = self.registry.manifest(bytes.as_bytes());
        let mut listed = descriptor(MANIFEST, &digest, bytes.len());
        listed["artifactType"] = json!(artifact_type);
        (digest, listed)
    }

    /// A legacy `.sig` manifest of `target`, served with its blobs.
    pub(super) fn signature(&self, target: &Digest) -> Digest {
        let config = self.registry.blob(b"sigconfig");
        let payload = self.registry.blob(b"payload");
        let bytes = json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST,
            "config": descriptor("application/vnd.oci.image.config.v1+json", &config, 9),
            "layers": [descriptor(SIMPLE_SIGNING, &payload, 7)],
        })
        .to_string();
        self.registry.put(
            &format!("/app/manifests/{}", referrers::signature_tag(target)),
            200,
            bytes.clone(),
        );
        digest_of(bytes.as_bytes())
    }

    fn referrers(&self, path: &str, listed: &[Value], next: Option<&str>) {
        let index =
            json!({"schemaVersion": 2, "mediaType": INDEX, "manifests": listed}).to_string();
        let headers = next
            .map(|next| vec![("link", format!("<{next}>; rel=\"next\""))])
            .unwrap_or_default();
        self.registry.put_with(path, 200, headers, index);
    }

    pub(super) async fn discover(&self, root: &Digest) -> Result<Vec<Artifact>, Error> {
        self.discovery.discover(root, &[NAME.to_owned()]).await
    }
}

fn kinds(artifacts: &[Artifact]) -> Vec<(Kind, Digest)> {
    artifacts
        .iter()
        .map(|artifact| (artifact.kind, artifact.manifest.clone()))
        .collect()
}

#[tokio::test]
async fn the_api_then_the_fallback_tag_then_the_sig_tag_and_each_tag_is_asked_by_head_first() {
    let test = Test::start().await;
    let root = test.root();
    let (bundle, listed) = test.bundle(&root, BUNDLE, b"bundle");
    let fallback = format!("/app/manifests/{}", referrers::fallback_tag(&root));
    test.referrers(&fallback, &[listed], None);
    let signature = test.signature(&root);

    let artifacts = test.discover(&root).await.unwrap();

    assert_eq!(
        kinds(&artifacts),
        [
            (Kind::Bundle, bundle.clone()),
            (Kind::Signature, signature.clone())
        ]
    );
    let sig = format!("/app/manifests/{}", referrers::signature_tag(&root));
    let wanted = [
        format!("HEAD /app/manifests/{root}"),
        format!("GET /app/referrers/{root}"),
        format!("HEAD {fallback}"),
        format!("GET {fallback}"),
        format!("GET /app/manifests/{bundle}"),
        format!("HEAD {sig}"),
        format!("GET {sig}"),
    ];
    let requests = test.registry.requests();
    let order: Vec<usize> = wanted
        .iter()
        .map(|wanted| {
            requests
                .iter()
                .position(|request| request == wanted)
                .unwrap_or_else(|| panic!("{wanted} in {requests:?}"))
        })
        .collect();
    assert!(order.is_sorted(), "{requests:?}");
    // An image manifest is no index: it is never fetched.
    assert!(!requests.contains(&format!("GET /app/manifests/{root}")));
    let store = test.discovery.store();
    for artifact in &artifacts {
        assert!(store.contains(&artifact.manifest));
        assert!(artifact.blobs.iter().all(|blob| store.contains(blob)));
    }
    assert_eq!(store.recorded(&root), Some(artifacts));
}

#[tokio::test]
async fn asked_again_upstream_adds_what_it_serves_now_to_the_record() {
    let test = Test::start().await;
    let root = test.root();
    let signature = test.signature(&root);
    let first = test.discover(&root).await.unwrap();
    let (bundle, listed) = test.bundle(&root, BUNDLE, b"bundle");
    test.referrers(&format!("/app/referrers/{root}"), &[listed], None);

    assert!(test.discovery.again(&root, NAME).await.unwrap());
    let again = test.discovery.store().recorded(&root).unwrap();

    assert_eq!(kinds(&first), [(Kind::Signature, signature.clone())]);
    assert_eq!(
        kinds(&again),
        [(Kind::Bundle, bundle), (Kind::Signature, signature)]
    );
}

#[tokio::test]
async fn asked_again_a_manifest_the_store_holds_is_not_fetched_again() {
    let test = Test::start().await;
    let root = test.root();
    let (bundle, listed) = test.bundle(&root, BUNDLE, b"bundle");
    test.referrers(&format!("/app/referrers/{root}"), &[listed], None);
    let first = test.discover(&root).await.unwrap();

    assert!(test.discovery.again(&root, NAME).await.unwrap());
    let again = test.discovery.store().recorded(&root).unwrap();

    assert_eq!(kinds(&first), [(Kind::Bundle, bundle.clone())]);
    assert_eq!(again, first);
    let fetch = format!("GET /app/manifests/{bundle}");
    let requests = test.registry.requests();
    assert_eq!(
        requests.iter().filter(|r| **r == fetch).count(),
        1,
        "{requests:?}"
    );
}

#[tokio::test]
async fn a_tag_that_is_not_there_is_never_fetched() {
    let test = Test::start().await;
    let root = test.root();
    assert_eq!(test.discover(&root).await.unwrap(), Vec::new());
    let requests = test.registry.requests();
    assert!(
        requests
            .iter()
            .all(|r| !r.starts_with("GET /app/manifests/sha256-")),
        "{requests:?}"
    );
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.starts_with("HEAD /app/manifests/sha256-"))
            .count(),
        2
    );
}

#[tokio::test]
async fn the_api_pages_are_followed_and_no_fallback_tag_is_asked() {
    let test = Test::start().await;
    let root = test.root();
    let (first, one) = test.bundle(&root, BUNDLE, b"one");
    let (second, two) = test.bundle(&root, EMPTY, b"two");
    let page = format!("/app/referrers/{root}?n=1&last=x");
    test.referrers(
        &format!("/app/referrers/{root}"),
        &[one],
        Some(&format!("/v2{page}")),
    );
    test.referrers(&page, &[two], None);

    let artifacts = test.discover(&root).await.unwrap();

    assert_eq!(
        kinds(&artifacts),
        [(Kind::Bundle, first), (Kind::Bundle, second)]
    );
    let fallback = referrers::fallback_tag(&root);
    let requests = test.registry.requests();
    assert!(
        requests.iter().all(|r| !r.ends_with(&fallback)),
        "{requests:?}"
    );
}

/// The next page's link is below the root of the candidate that answered, not of the first.
#[tokio::test]
async fn the_api_pages_of_a_later_candidate_are_followed_below_its_root() {
    let closed = ClosedPort::hold();
    let first = Endpoint {
        root: "/v2/prefixed".to_owned(),
        ..Endpoint::new(false, closed.address().to_string())
    };
    let test = Test::with(Limits::new(1024), |registry| {
        vec![first, registry.endpoint()]
    })
    .await;
    let root = test.root();
    let (_, one) = test.bundle(&root, BUNDLE, b"one");
    let (second, two) = test.bundle(&root, EMPTY, b"two");
    let page = format!("/app/referrers/{root}?n=1&last=x");
    test.referrers(
        &format!("/app/referrers/{root}"),
        &[one],
        Some(&format!("/v2{page}")),
    );
    test.referrers(&page, &[two], None);

    let artifacts = test.discover(&root).await.unwrap();

    assert!(
        artifacts.iter().any(|artifact| artifact.manifest == second),
        "{artifacts:?}"
    );
}

#[tokio::test]
async fn a_referrer_of_another_subject_and_a_cosign_attestation_are_dropped_the_latter_unfetched() {
    let test = Test::start().await;
    let root = test.root();
    let other = digest_of(b"other");
    let (elsewhere, wrong) = test.bundle(&other, BUNDLE, b"elsewhere");
    let (att, attestation) = test.bundle(&root, COSIGN_ATTESTATION, b"att");
    test.referrers(
        &format!("/app/referrers/{root}"),
        &[wrong, attestation],
        None,
    );

    assert_eq!(test.discover(&root).await.unwrap(), Vec::new());

    let requests = test.registry.requests();
    assert!(requests.contains(&format!("GET /app/manifests/{elsewhere}")));
    assert!(
        !requests.contains(&format!("GET /app/manifests/{att}")),
        "{requests:?}"
    );
}

#[tokio::test]
async fn referrers_beyond_the_cap_and_pages_beyond_the_cap_are_not_fetched() {
    let limits = Limits {
        referrers: 2,
        pages: 1,
        ..Limits::new(1024)
    };
    let test = Test::with(limits, |registry| vec![registry.endpoint()]).await;
    let root = test.root();
    let (a, one) = test.bundle(&root, BUNDLE, b"a");
    let (b, two) = test.bundle(&root, BUNDLE, b"b");
    let (c, three) = test.bundle(&root, BUNDLE, b"c");
    let (_, four) = test.bundle(&root, BUNDLE, b"d");
    let page = format!("/app/referrers/{root}?last=c");
    test.referrers(
        &format!("/app/referrers/{root}"),
        &[one, two, three],
        Some(&format!("/v2{page}")),
    );
    test.referrers(&page, &[four], None);

    let artifacts = test.discover(&root).await.unwrap();

    assert_eq!(kinds(&artifacts), [(Kind::Bundle, a), (Kind::Bundle, b)]);
    let requests = test.registry.requests();
    assert!(!requests.contains(&format!("GET /app/manifests/{c}")));
    assert!(!requests.contains(&format!("GET {page}")), "{requests:?}");
}

#[tokio::test]
async fn a_referrer_at_the_manifest_cap_is_fetched_and_one_listed_above_it_is_not() {
    // The same root and bundle give the same bytes in any test: a first one measures the bundle.
    let probe = Test::start().await;
    let (_, listed) = probe.bundle(&probe.root(), BUNDLE, b"at the cap");
    let cap = listed["size"].as_u64().unwrap();
    let limits = Limits {
        manifest: cap,
        ..Limits::new(1024)
    };
    let test = Test::with(limits, |registry| vec![registry.endpoint()]).await;
    let root = test.root();
    let (at, at_cap) = test.bundle(&root, BUNDLE, b"at the cap");
    assert_eq!(at_cap["size"].as_u64(), Some(cap));
    let (above, mut above_cap) = test.bundle(&root, BUNDLE, b"above it");
    above_cap["size"] = json!(cap + 1);
    test.referrers(
        &format!("/app/referrers/{root}"),
        &[at_cap, above_cap],
        None,
    );

    let artifacts = test.discover(&root).await.unwrap();

    assert_eq!(kinds(&artifacts), [(Kind::Bundle, at)]);
    let requests = test.registry.requests();
    assert!(
        !requests.contains(&format!("GET /app/manifests/{above}")),
        "{requests:?}"
    );
}

#[tokio::test]
async fn a_blob_listed_above_the_cap_is_left_out_unfetched_and_one_growing_above_it_drops_its_artifact()
 {
    let test = Test::with(Limits::new(4), |registry| vec![registry.endpoint()]).await;
    let root = test.root();
    let (above, listed_above) = test.bundle(&root, BUNDLE, b"a bundle of more than four bytes");
    let (at, at_cap) = test.bundle(&root, BUNDLE, b"four");
    let (_, growing) = test.bundle_listed(&root, BUNDLE, b"listed as four bytes", 4);
    test.referrers(
        &format!("/app/referrers/{root}"),
        &[listed_above, at_cap, growing],
        None,
    );

    let artifacts = test.discover(&root).await.unwrap();

    assert_eq!(
        kinds(&artifacts),
        [(Kind::Bundle, above), (Kind::Bundle, at)]
    );
    let store = test.discovery.store();
    let left_out = &artifacts[0].blobs[1];
    assert!(!store.contains(left_out));
    assert!(store.contains(&artifacts[0].manifest));
    assert!(store.contains(&artifacts[1].blobs[1]));
    let requests = test.registry.requests();
    assert!(
        !requests.contains(&format!("GET /app/blobs/{left_out}")),
        "{requests:?}"
    );
}

#[tokio::test]
async fn an_index_yields_its_platform_manifest_and_its_attestation_manifests_as_targets() {
    let test = Test::start().await;
    let image = test.root();
    let statement = test.registry.blob(b"statement");
    let config = test.registry.blob(b"{}");
    let attestation = test.registry.manifest(
        json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST,
            "config": descriptor("application/vnd.oci.image.config.v1+json", &config, 2),
            "layers": [descriptor("application/vnd.in-toto+json", &statement, 9)],
        })
        .to_string()
        .as_bytes(),
    );
    let index = test.registry.manifest(
        json!({
            "schemaVersion": 2,
            "mediaType": INDEX,
            "manifests": [
                {"mediaType": MANIFEST, "digest": image.to_string(), "size": 100,
                 "platform": {"os": "linux", "architecture": "amd64"}},
                {"mediaType": MANIFEST, "digest": attestation.to_string(), "size": 100,
                 "platform": {"os": "unknown", "architecture": "unknown"},
                 "annotations": {"vnd.docker.reference.type": "attestation-manifest",
                                 "vnd.docker.reference.digest": image.to_string()}},
            ],
        })
        .to_string()
        .as_bytes(),
    );
    let signature = test.signature(&image);

    let artifacts = test.discover(&index).await.unwrap();

    assert_eq!(
        kinds(&artifacts),
        [
            (Kind::Signature, signature),
            (Kind::Attestation, attestation.clone())
        ]
    );
    assert_eq!(artifacts[1].target, image);
    assert_eq!(artifacts[1].blobs, [config, statement]);
    let requests = test.registry.requests();
    for target in [&index, &image, &attestation] {
        assert!(
            requests.contains(&format!("GET /app/referrers/{target}")),
            "{target}"
        );
    }
}

/// What one image's publisher makes a node fetch and keep (D379): an index of `manifests` attestation manifests for
/// the node's platform, each naming `layers` blobs of its own, 17 bytes each.
async fn amplified(limits: Limits, manifests: usize, layers: usize) -> (Test, Digest) {
    let test = Test::with(limits, |registry| vec![registry.endpoint()]).await;
    let image = test.root();
    let config = test.registry.blob(b"{}");
    let mut entries = vec![json!({
        "mediaType": MANIFEST, "digest": image.to_string(), "size": 100,
        "platform": {"os": "linux", "architecture": "amd64"},
    })];
    for manifest in 0..manifests {
        let blobs: Vec<Value> = (0..layers)
            .map(|layer| {
                let bytes = format!("statement {manifest:03} {layer:03}");
                let digest = digest_of(bytes.as_bytes());
                let listed = descriptor("application/vnd.in-toto+json", &digest, bytes.len());
                test.registry
                    .put(&format!("/app/blobs/{digest}"), 200, bytes);
                listed
            })
            .collect();
        let attestation = test.registry.manifest(
            json!({
                "schemaVersion": 2,
                "mediaType": MANIFEST,
                "config": descriptor("application/vnd.oci.image.config.v1+json", &config, 2),
                "layers": blobs,
            })
            .to_string()
            .as_bytes(),
        );
        entries.push(json!({
            "mediaType": MANIFEST, "digest": attestation.to_string(), "size": 100,
            "platform": {"os": "unknown", "architecture": "unknown"},
            "annotations": {"vnd.docker.reference.type": "attestation-manifest",
                            "vnd.docker.reference.digest": image.to_string()},
        }));
    }
    let index = test.registry.manifest(
        json!({"schemaVersion": 2, "mediaType": INDEX, "manifests": entries})
            .to_string()
            .as_bytes(),
    );
    (test, index)
}

/// One pass keeps at most 64 artifacts of a root and fetches blobs up to 4 × `sbom.max_size` bytes, the blob that
/// passes them being the last, and drops unfetched an artifact of more than 64 layers.
#[tokio::test]
async fn an_index_of_many_attestation_manifests_of_many_blobs_is_fetched_within_the_caps() {
    let statements = |test: &Test| {
        test.registry
            .requests()
            .iter()
            .filter(|request| request.starts_with("GET /app/blobs/"))
            .count()
    };

    let (test, index) = amplified(Limits::new(1 << 20), 80, 2).await;
    assert_eq!(test.discover(&index).await.unwrap().len(), 64);
    assert_eq!(statements(&test), 1 + 64 * 2);

    let (test, index) = amplified(Limits::new(1 << 20), 2, 64).await;
    assert_eq!(test.discover(&index).await.unwrap().len(), 2);
    // Dropped ones are not kept, so they are counted as tried: 64 of the 80, beside the index.
    let (test, index) = amplified(Limits::new(1 << 20), 80, 65).await;
    assert_eq!(test.discover(&index).await.unwrap(), []);
    assert_eq!(statements(&test), 0);
    let manifests = test
        .registry
        .requests()
        .iter()
        .filter(|request| request.starts_with("GET /app/manifests/sha256:"))
        .count();
    assert_eq!(manifests, 1 + 64);

    // A `.sig` gains a layer per signature: its first 64 are kept, which are all the verifier reads (D373).
    let test = Test::start().await;
    let root = test.root();
    let config = test.registry.blob(b"sigconfig");
    let layers: Vec<Value> = (0..65)
        .map(|layer| {
            let bytes = format!("payload {layer:02}");
            let payload = digest_of(bytes.as_bytes());
            test.registry
                .put(&format!("/app/blobs/{payload}"), 200, bytes);
            descriptor(SIMPLE_SIGNING, &payload, 10)
        })
        .collect();
    test.registry.put(
        &format!("/app/manifests/{}", referrers::signature_tag(&root)),
        200,
        json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST,
            "config": descriptor("application/vnd.oci.image.config.v1+json", &config, 9),
            "layers": layers,
        })
        .to_string(),
    );
    let artifacts = test.discover(&root).await.unwrap();
    assert_eq!(artifacts[0].blobs.len(), 1 + 64);
    assert_eq!(artifacts[0].blobs[64], digest_of(b"payload 63"));

    // 128 bytes of blobs: the config's 2, then 8 statements of 17.
    let (test, index) = amplified(Limits::new(32), 80, 2).await;
    assert_eq!(test.discover(&index).await.unwrap().len(), 4);
    assert_eq!(statements(&test), 1 + 8);
}

/// The signatures of the root and of its platform manifest are kept before its attestation manifests spend the budget.
#[tokio::test]
async fn an_index_of_more_attestation_manifests_than_the_cap_keeps_its_signatures() {
    let (test, index) = amplified(Limits::new(1 << 20), 80, 1).await;
    let signature = test.signature(&index);

    let artifacts = test.discover(&index).await.unwrap();

    assert_eq!(artifacts.len(), 64);
    assert_eq!(kinds(&artifacts)[0], (Kind::Signature, signature));
    assert_eq!(artifacts[0].target, index);
}

/// A blob that grows above its cap is not kept, and what was read of it still counts.
#[tokio::test]
async fn the_bytes_of_blobs_dropped_in_flight_spend_the_budget() {
    let test = Test::with(Limits::new(4), |registry| vec![registry.endpoint()]).await;
    let root = test.root();
    let (_, growing) = test.bundle_listed(&root, BUNDLE, b"listed as four bytes", 4);
    let (after, at_cap) = test.bundle(&root, BUNDLE, b"four");
    test.referrers(&format!("/app/referrers/{root}"), &[growing, at_cap], None);

    assert_eq!(test.discover(&root).await.unwrap(), []);
    let requests = test.registry.requests();
    assert!(
        !requests.contains(&format!("GET /app/manifests/{after}")),
        "{requests:?}"
    );
}

/// `sbom.max_size = 0` leaves every blob out, and keeps the manifests that list them (D150).
#[tokio::test]
async fn a_blob_cap_of_zero_keeps_the_manifests() {
    let test = Test::with(Limits::new(0), |registry| vec![registry.endpoint()]).await;
    let root = test.root();
    let (bundle, listed) = test.bundle(&root, BUNDLE, b"bundle");
    test.referrers(&format!("/app/referrers/{root}"), &[listed], None);

    let artifacts = test.discover(&root).await.unwrap();

    assert_eq!(kinds(&artifacts), [(Kind::Bundle, bundle)]);
}

/// An upstream that signs anew before each pass adds to the record up to two passes' worth, its latest first.
#[tokio::test]
async fn asked_again_the_record_holds_at_most_two_passes() {
    let limits = Limits {
        artifacts: 1,
        ..Limits::new(1024)
    };
    let test = Test::with(limits, |registry| vec![registry.endpoint()]).await;
    let root = test.root();
    let mut served = Vec::new();
    for content in [&b"first"[..], b"second", b"third"] {
        let (bundle, listed) = test.bundle(&root, BUNDLE, content);
        test.referrers(&format!("/app/referrers/{root}"), &[listed], None);
        test.discovery.again(&root, NAME).await.unwrap();
        served.push((Kind::Bundle, bundle));
    }

    let recorded = test.discovery.store().recorded(&root).unwrap();

    assert_eq!(kinds(&recorded), [served[2].clone(), served[1].clone()]);
}

/// A copy of a signed image in a repository without its signature, listed first, does not hide the signature (D126).
#[tokio::test]
async fn asked_again_every_repository_that_serves_the_root_gives_its_artifacts() {
    let test = Test::start().await;
    let root = test.root();
    let signature = test.signature(&root);
    test.registry
        .put(&format!("/copy/manifests/{root}"), 200, "");
    let names = ["reg.test/copy".to_owned(), NAME.to_owned()];
    let first = test.discovery.discover(&root, &names).await.unwrap();
    assert_eq!(first, Vec::new());

    for name in &names {
        assert!(test.discovery.again(&root, name).await.unwrap());
    }
    let again = test.discovery.store().recorded(&root).unwrap();

    assert_eq!(kinds(&again), [(Kind::Signature, signature)]);
    let unserved = test.discovery.again(&root, "reg.test/none").await;
    assert!(!unserved.unwrap());
    assert_eq!(test.discovery.store().recorded(&root), Some(again));
}

/// A repository that fails ends unreachable, and leaves the record as it was: a rejection would be final.
#[tokio::test]
async fn asked_again_a_repository_that_fails_ends_it_unreachable_and_records_nothing() {
    let test = Test::start().await;
    let root = test.root();
    let signature = test.signature(&root);
    test.registry
        .put(&format!("/down/manifests/{root}"), 503, "");
    assert!(test.discovery.again(&root, NAME).await.unwrap());

    let again = test.discovery.again(&root, "reg.test/down").await;

    assert!(
        matches!(
            again,
            Err(Error::Unverifiable {
                reason: Reason::Unreachable,
                ..
            })
        ),
        "{again:?}"
    );
    let recorded = test.discovery.store().recorded(&root).unwrap();
    assert_eq!(kinds(&recorded), [(Kind::Signature, signature)]);
}

/// A repository that has the root and fails its referrers does not hide the next one, which holds the signature.
#[tokio::test]
async fn a_repository_that_fails_on_the_way_leaves_the_next_one_to_give_the_artifacts() {
    let test = Test::start().await;
    let root = test.root();
    let signature = test.signature(&root);
    test.registry
        .put(&format!("/broken/manifests/{root}"), 200, "");
    test.registry
        .put(&format!("/broken/referrers/{root}"), 503, "");
    let names = ["reg.test/broken".to_owned(), NAME.to_owned()];

    let artifacts = test.discovery.discover(&root, &names).await.unwrap();

    assert_eq!(kinds(&artifacts), [(Kind::Signature, signature)]);
    assert_eq!(test.discovery.store().recorded(&root), Some(artifacts));
}

/// A registry that sends a byte at a time never meets the client's stall timeout.
#[tokio::test]
async fn a_registry_that_answers_a_byte_at_a_time_ends_the_discovery_at_its_time_limit() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow = Endpoint::new(false, listener.local_addr().unwrap().to_string());
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let head = b"HTTP/1.1 200 OK\r\nx-slow: ";
                let _ = stream.write_all(head).await;
                while stream.write_all(b"x").await.is_ok() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            });
        }
    });
    let limits = Limits {
        time: std::time::Duration::from_millis(200),
        ..Limits::new(1024)
    };
    let test = Test::with(limits, |_| vec![slow]).await;
    let (root, names) = (digest_of(b"root"), [NAME.to_owned()]);
    let ended = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        [
            test.discovery.discover(&root, &names).await.map(drop),
            test.discovery.again(&root, NAME).await.map(drop),
        ]
    });
    for ended in ended.await.expect("the discoveries end") {
        let unreachable = matches!(
            ended,
            Err(Error::Unverifiable {
                reason: Reason::Unreachable,
                ..
            })
        );
        assert!(unreachable, "{ended:?}");
    }
    assert_eq!(test.discovery.store().recorded(&root), None);
}

#[tokio::test]
async fn a_401_from_every_source_leaves_the_artifacts_unreachable() {
    let test = Test::start().await;
    let root = digest_of(b"root");
    test.registry
        .put(&format!("/app/manifests/{root}"), 401, "");
    test.registry
        .put(&format!("/other/manifests/{root}"), 401, "");
    let names = [NAME.to_owned(), "reg.test/other".to_owned()];
    let before = Instant::now();
    let refused = test.discovery.discover(&root, &names).await;
    let Err(Error::Unverifiable { reason, retry_at }) = &refused else {
        panic!("{refused:?}");
    };
    assert_eq!(*reason, Reason::Unreachable);
    assert!(*retry_at >= before + RETRY && *retry_at <= Instant::now() + RETRY);
    assert_eq!(
        refused.unwrap_err().to_string(),
        "unverifiable: artifacts unreachable"
    );
    assert_eq!(test.registry.requests().len(), 2);
    assert_eq!(test.discovery.store().recorded(&root), None);
}

/// A request on the way that fails ends discovery as when no source serves the root, and records nothing (D322).
#[tokio::test]
async fn a_request_that_fails_on_the_way_records_nothing_and_leaves_the_artifacts_unreachable() {
    for (failing, status) in [
        ("page", 500),
        ("manifest", 503),
        ("blob", 502),
        ("sig", 500),
    ] {
        let test = Test::start().await;
        let root = test.root();
        let (bundle, listed) = test.bundle(&root, BUNDLE, b"bundle");
        let next = format!("/app/referrers/{root}?n=1&last=x");
        test.referrers(
            &format!("/app/referrers/{root}"),
            &[listed],
            Some(&format!("/v2{next}")),
        );
        test.referrers(&next, &[], None);
        test.signature(&root);
        let path = match failing {
            "page" => next,
            "manifest" => format!("/app/manifests/{bundle}"),
            "blob" => format!("/app/blobs/{}", digest_of(b"bundle")),
            _ => format!("/app/manifests/{}", referrers::signature_tag(&root)),
        };
        test.registry.put(&path, status, "");

        let discovered = test.discover(&root).await;

        assert!(
            matches!(
                discovered,
                Err(Error::Unverifiable {
                    reason: Reason::Unreachable,
                    ..
                })
            ),
            "{failing}: {discovered:?}"
        );
        assert_eq!(test.discovery.store().recorded(&root), None, "{failing}");
    }
}

/// A 4xx other than 404 is an answer, not an outage: the artifact it serves no part of is left out (D322).
#[tokio::test]
async fn an_artifact_a_4xx_refuses_is_left_out_and_the_rest_recorded() {
    let test = Test::start().await;
    let root = test.root();
    let (bundle, listed) = test.bundle(&root, BUNDLE, b"bundle");
    test.referrers(&format!("/app/referrers/{root}"), &[listed], None);
    test.signature(&root);
    test.registry
        .put(&format!("/app/blobs/{}", digest_of(b"payload")), 403, "");

    let artifacts = test.discover(&root).await.unwrap();

    assert_eq!(kinds(&artifacts), [(Kind::Bundle, bundle)]);
    assert_eq!(test.discovery.store().recorded(&root), Some(artifacts));
}

/// What a test's subscriber writes.
#[derive(Default)]
struct Capture(speculaire_log_capture::Capture);

impl Capture {
    /// Records this thread's events until the guard drops.
    fn install(&self) -> tracing::subscriber::DefaultGuard {
        speculaire_log_capture::install(
            tracing_subscriber::fmt()
                .with_max_level(tracing::Level::DEBUG)
                .with_ansi(false)
                .with_writer(self.0.clone())
                .finish(),
        )
    }

    /// The lines that say a host does not answer.
    fn unanswered(&self) -> Vec<String> {
        self.0
            .text()
            .lines()
            .filter(|line| line.contains("upstream does not answer for artifacts"))
            .map(str::to_owned)
            .collect()
    }
}

#[tokio::test]
async fn an_upstream_that_does_not_answer_warns_once_then_is_an_info_line() {
    let capture = Capture::default();
    let _installed = capture.install();
    let closed = ClosedPort::hold();
    let address = closed.address().to_string();
    let test = Test::with(Limits::new(1024), |_| {
        vec![Endpoint::new(false, address.clone())]
    })
    .await;

    for root in [b"root".as_slice(), b"another root"] {
        let refused = test.discover(&digest_of(root)).await;
        assert!(
            matches!(
                refused,
                Err(Error::Unverifiable {
                    reason: Reason::Unreachable,
                    ..
                })
            ),
            "{refused:?}"
        );
    }

    let lines = capture.unanswered();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].contains(" WARN ") && lines[0].contains(&address),
        "{lines:?}"
    );
    assert!(lines[1].contains(" INFO "), "{lines:?}");
}

#[tokio::test]
async fn a_candidate_that_does_not_answer_warns_though_the_next_answers() {
    let capture = Capture::default();
    let _installed = capture.install();
    let closed = ClosedPort::hold();
    let address = closed.address().to_string();
    let first = Endpoint::new(false, address.clone());
    let test = Test::with(Limits::new(1024), |registry| {
        vec![first, registry.endpoint()]
    })
    .await;
    let root = test.root();

    test.discover(&root).await.unwrap();

    let lines = capture.unanswered();
    assert!(
        lines
            .first()
            .is_some_and(|line| line.contains(" WARN ") && line.contains(&address)),
        "{lines:?}"
    );
}

#[tokio::test]
async fn the_nodes_own_mirror_is_never_asked() {
    let mirror = Registry::start().await;
    let own = Endpoint::new(false, MIRROR.to_owned());
    let test = Test::with(Limits::new(1024), |registry| vec![own, registry.endpoint()]).await;
    let root = test.root();
    test.discover(&root).await.unwrap();
    assert_eq!(mirror.requests(), Vec::<String>::new());
    assert_eq!(
        test.registry.requests()[0],
        format!("HEAD /app/manifests/{root}")
    );
}

#[tokio::test]
async fn a_manifest_that_does_not_match_its_digest_is_dropped_and_counted() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _local = ::metrics::set_default_local_recorder(&recorder);
    let test = Test::start().await;
    let root = test.root();
    let (bundle, listed) = test.bundle(&root, BUNDLE, b"bundle");
    test.registry.put(
        &format!("/app/manifests/{bundle}"),
        200,
        "{\"tampered\":true}",
    );
    test.referrers(&format!("/app/referrers/{root}"), &[listed], None);

    assert_eq!(test.discover(&root).await.unwrap(), Vec::new());

    let rendered = handle.render();
    let count = |result: &str| {
        rendered
            .lines()
            .find(|line| {
                line.starts_with("speculaire_artifact_fetches_total{")
                    && line.contains("upstream=\"other\"")
                    && line.contains(&format!("result=\"{result}\""))
            })
            .and_then(|line| line.rsplit(' ').next())
            .map(str::to_owned)
    };
    assert_eq!(count("digest_mismatch").as_deref(), Some("1"), "{rendered}");
    // The root and the referrers index; then the `.sig` tag: HEAD answers 404.
    assert_eq!(count("ok").as_deref(), Some("2"), "{rendered}");
    assert_eq!(count("not_found").as_deref(), Some("1"), "{rendered}");
}

/// The host `discovered` came to rate limited, and when it may be asked again.
fn limited(discovered: &Result<Vec<Artifact>, Error>) -> (&str, Instant) {
    match discovered {
        Err(Error::Unverifiable {
            reason: Reason::RateLimited { host },
            retry_at,
        }) => (host, *retry_at),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn a_429_is_counted_as_rate_limited() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _local = ::metrics::set_default_local_recorder(&recorder);
    let test = Test::start().await;
    let root = digest_of(b"limited");
    test.registry
        .put(&format!("/app/manifests/{root}"), 429, "");

    let discovered = test.discover(&root).await;

    let host = test.registry.endpoint().authority;
    assert_eq!(limited(&discovered).0, host);
    assert_eq!(
        discovered.unwrap_err().to_string(),
        format!("unverifiable: upstream rate limited: {host}")
    );
    let rendered = handle.render();
    assert!(
        rendered.contains(r#"upstream="other",result="rate_limited"} 1"#),
        "{rendered}"
    );
}

#[tokio::test]
async fn a_refusal_mid_discovery_pauses_its_host_for_every_root_and_records_nothing() {
    let test = Test::start().await;
    let root = test.root();
    test.registry.put_with(
        &format!("/app/referrers/{root}"),
        429,
        vec![("retry-after", "120".to_owned())],
        "",
    );
    let before = Instant::now();

    let discovered = test.discover(&root).await;

    let (host, retry_at) = limited(&discovered);
    assert_eq!(host, test.registry.endpoint().authority);
    let window = Duration::from_secs(120);
    assert!(retry_at >= before + window && retry_at <= Instant::now() + window);
    assert_eq!(test.discovery.store().recorded(&root), None);
    let asked = test.registry.requests();
    assert_eq!(
        asked,
        [
            format!("HEAD /app/manifests/{root}"),
            format!("GET /app/referrers/{root}"),
        ]
    );
    // Another root, and the same one again, ask nothing until the pause ends.
    let other = digest_of(b"other");
    assert_eq!(limited(&test.discover(&other).await), (host, retry_at));
    assert_eq!(limited(&test.discover(&root).await), (host, retry_at));
    assert_eq!(test.registry.requests(), asked);
}

#[tokio::test]
async fn a_503_limits_only_with_retry_after() {
    let test = Test::start().await;
    let root = test.root();
    let referrers = format!("/app/referrers/{root}");
    test.registry.put(&referrers, 503, "");

    // An outage of the referrers API: the artifacts are unreachable for now, the host not paused (D322).
    assert!(matches!(
        test.discover(&root).await,
        Err(Error::Unverifiable {
            reason: Reason::Unreachable,
            ..
        })
    ));

    test.registry.put_with(
        &referrers,
        503,
        vec![("retry-after", "Fri, 31 Dec 9999 23:59:59 GMT".to_owned())],
        "",
    );
    let before = Instant::now();
    let (_, retry_at) = limited(&test.discover(&root).await);
    // A day's date asked, an hour's pause given (D38).
    let longest = Duration::from_secs(3600);
    assert!(retry_at >= before + longest && retry_at <= Instant::now() + longest);
}

#[tokio::test]
async fn a_paused_host_does_not_stop_another_candidate() {
    let limiting = Registry::start().await;
    let test = Test::with(Limits::new(1024), |registry| {
        vec![limiting.endpoint(), registry.endpoint()]
    })
    .await;
    let root = test.root();
    let (bundle, listed) = test.bundle(&root, BUNDLE, b"bundle");
    test.referrers(&format!("/app/referrers/{root}"), &[listed], None);
    limiting.put(&format!("/app/manifests/{root}"), 429, "");

    let artifacts = test.discover(&root).await.unwrap();

    assert_eq!(kinds(&artifacts), [(Kind::Bundle, bundle)]);
    // Paused after its refusal, the first candidate is passed for every later request.
    assert_eq!(limiting.requests(), [format!("HEAD /app/manifests/{root}")]);
}

#[tokio::test]
async fn when_every_candidate_refuses_the_pause_that_ends_first_is_the_outcome() {
    for first_ends_first in [true, false] {
        let first = Registry::start().await;
        let second = Registry::start().await;
        let test = Test::with(Limits::new(1024), |_| {
            vec![first.endpoint(), second.endpoint()]
        })
        .await;
        let root = test.root();
        let (sooner, later) = if first_ends_first {
            (&first, &second)
        } else {
            (&second, &first)
        };
        let path = format!("/app/manifests/{root}");
        sooner.put_with(&path, 429, vec![("retry-after", "120".to_owned())], "");
        later.put_with(&path, 429, vec![("retry-after", "600".to_owned())], "");
        let before = Instant::now();

        let discovered = test.discover(&root).await;

        let (host, retry_at) = limited(&discovered);
        assert_eq!(host, sooner.endpoint().authority);
        let window = Duration::from_secs(120);
        assert!(retry_at >= before + window && retry_at <= Instant::now() + window);
    }
}

#[tokio::test]
async fn a_registry_the_config_names_counts_under_its_host() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _local = ::metrics::set_default_local_recorder(&recorder);
    let test = Test::start().await;
    let root = test.root();
    let names = ["configured.test/app".to_owned()];
    test.discovery.discover(&root, &names).await.unwrap();
    let rendered = handle.render();
    assert!(
        rendered.contains("upstream=\"configured.test\""),
        "{rendered}"
    );
    assert!(!rendered.contains("upstream=\"other\""), "{rendered}");
}

/// A node holding these manifests.
struct Holding(HashMap<Digest, Bytes>);

impl Local for Holding {
    fn manifest<'a>(
        &'a self,
        digest: &'a Digest,
        _: u64,
    ) -> std::pin::Pin<Box<dyn Future<Output = Option<Bytes>> + Send + 'a>> {
        Box::pin(std::future::ready(self.0.get(digest).cloned()))
    }
}

/// An image manifest whose config is `config`, as bytes.
fn image_manifest(config: &Digest) -> Bytes {
    let manifest = json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST,
        "config": descriptor("application/vnd.oci.image.config.v1+json", config, 6),
        "layers": [],
    });
    Bytes::from(manifest.to_string())
}

#[tokio::test]
async fn the_config_digest_is_read_from_the_platform_manifest_the_node_holds() {
    let (amd64_config, arm64_config) = (digest_of(b"amd64"), digest_of(b"arm64"));
    let (amd64, arm64) = (image_manifest(&amd64_config), image_manifest(&arm64_config));
    let entry = |bytes: &Bytes, arch: &str| {
        let mut entry = descriptor(MANIFEST, &digest_of(bytes), bytes.len());
        entry["platform"] = json!({"os": "linux", "architecture": arch});
        entry
    };
    let index = Bytes::from(
        json!({"schemaVersion": 2, "mediaType": INDEX, "manifests": [entry(&arm64, "arm64"), entry(&amd64, "amd64")]})
            .to_string(),
    );
    let lone_config = digest_of(b"lone");
    let lone = image_manifest(&lone_config);
    let unheld = Bytes::from(
        json!({"schemaVersion": 2, "mediaType": INDEX, "manifests": [entry(&arm64, "amd64")]})
            .to_string(),
    );
    let held = [&index, &amd64, &lone, &unheld].map(|bytes| (digest_of(bytes), bytes.clone()));
    let dir = tempfile::tempdir().unwrap();
    let peers = Fetcher::new(SETTINGS);
    let local = Arc::new(Holding(held.into_iter().collect()));
    let test = Test::near(Limits::new(1024), |_| Vec::new(), local, peers, dir).await;

    let cases = [
        (&index, Some(amd64_config), "an index: its amd64 manifest's"),
        (&lone, Some(lone_config), "an image manifest: its own"),
        (&arm64, None, "a manifest the node lacks"),
        (
            &unheld,
            None,
            "an index whose platform manifest the node lacks",
        ),
    ];
    for (root, config, case) in cases {
        assert_eq!(
            test.discovery.config(&digest_of(root)).await,
            config,
            "{case}"
        );
    }
}

#[test]
fn of_two_failures_the_one_to_ask_again_first_is_kept() {
    let now = Instant::now();
    let paused = |host: &str, after| Error::Unverifiable {
        reason: Reason::RateLimited {
            host: host.to_owned(),
        },
        retry_at: now + Duration::from_secs(after),
    };
    let soon = || paused("soon", 60);
    let late = || paused("late", 600);
    for (error, other, kept) in [
        (soon(), Some(late()), soon()),
        (late(), Some(soon()), soon()),
        (unreachable(), Some(late()), unreachable()),
        (late(), Some(unreachable()), unreachable()),
        (paused("tie", 60), Some(soon()), soon()),
        (late(), None, late()),
        (unreachable(), None, unreachable()),
    ] {
        let case = format!("{error}, {other:?}");
        assert_eq!(error.sooner(other).to_string(), kept.to_string(), "{case}");
    }
}

#[test]
fn a_failure_kept_over_a_pause_is_asked_again_as_the_pause_ends() {
    let end = Instant::now() + Duration::from_secs(30);
    let paused = || Error::Unverifiable {
        reason: Reason::RateLimited {
            host: "reg.test".to_owned(),
        },
        retry_at: end,
    };
    for kept in [
        unreachable().sooner(Some(paused())),
        paused().sooner(Some(unreachable())),
    ] {
        let Error::Unverifiable { reason, retry_at } = kept else {
            panic!("{kept:?}");
        };
        assert_eq!((reason, retry_at), (Reason::Unreachable, end));
    }
}
