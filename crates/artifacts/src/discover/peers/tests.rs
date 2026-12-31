// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Discovery from real peer APIs over mutual TLS, each serving a real artifact store.

use std::collections::{HashMap, VecDeque};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use serde_json::json;
use speculaire_mirror::fetch::{Fetcher, Holder, Lookup};
use speculaire_mirror::listed::Listed;
use speculaire_mirror::peer::{Uploads, serve};
use speculaire_oci::referrers::{
    BUNDLE, COSIGN_ATTESTATION, EMPTY, INDEX, MANIFEST, SIMPLE_SIGNING,
};
use speculaire_pki::node::Credentials;
use speculaire_pki::testing::Cluster;
use speculaire_runtime::content::{self, Blob};
use speculaire_runtime::images::{Images, Update};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};

use super::super::tests::{NAME, SETTINGS, Test, descriptor, digest_of};
use super::*;
use crate::discover::{Error, Limits, Reason};
use crate::store::{Artifact, Kind, Store};

/// The node that discovers.
const NODE: &str = "node-b";

/// Blobs held in memory: a node's runtime content.
#[derive(Default)]
struct Held(HashMap<Digest, Bytes>);

impl Held {
    fn put(&mut self, bytes: impl Into<Bytes>) -> Digest {
        let bytes = bytes.into();
        let digest = digest_of(&bytes);
        self.0.insert(digest.clone(), bytes);
        digest
    }
}

impl Content for Held {
    fn open(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<Option<Blob>, content::Error>> + Send {
        std::future::ready(Ok(self.0.get(digest).cloned().map(Blob::from_bytes)))
    }
}

/// An image list that never lists anything.
struct NoImages;

impl Images for NoImages {
    fn follow(self: Arc<Self>, updates: mpsc::Sender<Update>) -> BoxFuture<'static, ()> {
        Box::pin(async move { updates.closed().await })
    }
}

/// Holders per digest: a scripted digest answers each list in turn, then its last again; any other answers `all`.
struct Script {
    all: Vec<Holder>,
    turns: Mutex<HashMap<Digest, VecDeque<Vec<Holder>>>>,
}

impl Lookup for Script {
    fn holders<'a>(
        &'a self,
        digest: &'a Digest,
    ) -> std::pin::Pin<Box<dyn Future<Output = Vec<Holder>> + Send + 'a>> {
        let mut turns = self.turns.lock().unwrap();
        let holders = match turns.get_mut(digest) {
            Some(queue) if queue.len() > 1 => queue.pop_front().unwrap(),
            Some(queue) => queue[0].clone(),
            None => self.all.clone(),
        };
        Box::pin(std::future::ready(holders))
    }
}

/// A cluster whose nodes serve peer APIs until the test ends.
struct Nodes {
    cluster: Cluster,
    dir: TempDir,
}

impl Nodes {
    fn new() -> Self {
        Self {
            cluster: Cluster::new("kubernetes"),
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn credentials(&self, node: &str) -> Arc<Credentials> {
        let credentials = Arc::new(Credentials::default());
        let certificate = self.dir.path().join(format!("{node}.pem"));
        let ca = self.dir.path().join("ca.crt");
        std::fs::write(&certificate, self.cluster.kubelet(node)).unwrap();
        std::fs::write(&ca, self.cluster.ca()).unwrap();
        credentials.load_identity(&certificate).unwrap();
        credentials.load_authority(&ca).unwrap();
        credentials
    }

    /// The artifact store of `node`.
    fn store(&self, node: &str) -> Arc<Store> {
        Arc::new(Store::open(self.dir.path().join(node)).unwrap())
    }

    /// The peer API of `node`, serving `content` and the artifacts of `store`.
    async fn peer(&self, node: &str, content: impl Content + 'static, store: Arc<Store>) -> Holder {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(serve(
            listener,
            self.credentials(node),
            Arc::new(content),
            Listed::follow(Arc::new(NoImages)),
            store,
            Arc::new(Uploads::new(NonZeroUsize::new(4).unwrap())),
            std::future::pending(),
        ));
        Holder {
            node: node.to_owned(),
            address,
            zone: None,
        }
    }

    /// Discovery on [`NODE`], holding `local`, asking peers as `lookup` says and the test's registry upstream.
    async fn test(&self, local: Held, lookup: Script) -> Test {
        self.limited(Limits::new(1024), local, lookup).await
    }

    /// [`Self::test`] under `limits`.
    async fn limited(&self, limits: Limits, local: Held, lookup: Script) -> Test {
        let dir = tempfile::tempdir().unwrap();
        let peers = Fetcher::new(SETTINGS);
        peers.link(
            Arc::new(lookup),
            self.credentials(NODE),
            watch::channel(None).1,
        );
        Test::near(
            limits,
            |registry| vec![registry.endpoint()],
            Arc::new(local),
            peers,
            dir,
        )
        .await
    }
}

fn everyone(holders: &[&Holder]) -> Script {
    Script {
        all: holders.iter().map(|&holder| holder.clone()).collect(),
        turns: Mutex::default(),
    }
}

/// Keeps `bytes` in `store`: their digest.
async fn put(store: &Store, bytes: &[u8]) -> Digest {
    let digest = digest_of(bytes);
    store.keep(&digest, bytes).await.unwrap();
    digest
}

/// An image manifest, told apart by `seed`.
fn image(seed: &str) -> Bytes {
    json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST,
        "config": descriptor("application/vnd.oci.image.config.v1+json", &digest_of(seed.as_bytes()), 6),
        "layers": [],
    })
    .to_string()
    .into()
}

/// A manifest of `artifact_type` about `subject`, kept in `store` with its blobs, as an artifact of `target`.
async fn referrer(
    store: &Store,
    artifact_type: &str,
    subject: &Digest,
    content: &[u8],
    target: &Digest,
) -> Artifact {
    let empty = put(store, b"{}").await;
    let layer = put(store, content).await;
    let bytes = json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST,
        "artifactType": artifact_type,
        "config": descriptor(EMPTY, &empty, 2),
        "layers": [descriptor(BUNDLE, &layer, content.len())],
        "subject": descriptor(MANIFEST, subject, 100),
    })
    .to_string();
    Artifact {
        target: target.clone(),
        manifest: put(store, bytes.as_bytes()).await,
        kind: Kind::Bundle,
        blobs: vec![empty, layer],
    }
}

/// A Sigstore bundle about `target`, kept in `store` with its blobs.
async fn bundle(store: &Store, target: &Digest, content: &[u8]) -> Artifact {
    referrer(store, BUNDLE, target, content, target).await
}

/// A legacy `.sig` manifest of `target`, kept in `store` with its blobs.
async fn signature(store: &Store, target: &Digest) -> Artifact {
    let config = put(store, b"sigconfig").await;
    let payload = put(store, b"payload").await;
    let bytes = json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST,
        "config": descriptor("application/vnd.oci.image.config.v1+json", &config, 9),
        "layers": [descriptor(SIMPLE_SIGNING, &payload, 7)],
    })
    .to_string();
    Artifact {
        target: target.clone(),
        manifest: put(store, bytes.as_bytes()).await,
        kind: Kind::Signature,
        blobs: vec![config, payload],
    }
}

fn recorder() -> (PrometheusHandle, ::metrics::LocalRecorderGuard<'static>) {
    let recorder = Box::leak(Box::new(PrometheusBuilder::new().build_recorder()));
    let handle = recorder.handle();
    (handle, ::metrics::set_default_local_recorder(recorder))
}

/// The count of `speculaire_artifact_fetches_total` from peers with `result`.
fn from_peers(handle: &PrometheusHandle, result: &str) -> Option<String> {
    let rendered = handle.render();
    rendered
        .lines()
        .find(|line| {
            line.starts_with("speculaire_artifact_fetches_total{")
                && line.contains(r#"source="peer""#)
                && line.contains(r#"upstream="""#)
                && line.contains(&format!(r#"result="{result}""#))
        })
        .and_then(|line| line.rsplit(' ').next())
        .map(str::to_owned)
}

fn sorted(mut artifacts: Vec<Artifact>) -> Vec<(Digest, Kind, Digest, Vec<Digest>)> {
    let mut rows: Vec<_> = artifacts
        .drain(..)
        .map(|a| (a.target, a.kind, a.manifest, a.blobs))
        .collect();
    rows.sort_by_key(|row| row.2.to_string());
    rows
}

#[tokio::test]
async fn peers_give_every_artifact_and_a_rate_limited_upstream_is_not_asked() {
    let (handle, _guard) = recorder();
    let nodes = Nodes::new();
    let mut local = Held::default();
    let root = local.put(image("app"));
    let a = nodes.store("node-a");
    let held = vec![
        bundle(&a, &root, b"bundle").await,
        signature(&a, &root).await,
    ];
    a.record(&root, &held).await.unwrap();
    let holder = nodes.peer("node-a", Held::default(), a).await;
    let test = nodes.test(local, everyone(&[&holder])).await;
    // Upstream limits this node (D38), which pauses its host: peers are still asked, and upstream is not.
    let limited = digest_of(b"limited");
    test.registry
        .put(&format!("/app/manifests/{limited}"), 429, "");
    let paused = test.discover(&limited).await;
    assert!(
        matches!(
            &paused,
            Err(Error::Unverifiable {
                reason: Reason::RateLimited { .. },
                ..
            })
        ),
        "{paused:?}"
    );

    let artifacts = test.discover(&root).await.unwrap();

    assert_eq!(sorted(artifacts.clone()), sorted(held));
    assert_eq!(
        test.registry.requests(),
        [format!("HEAD /app/manifests/{limited}")]
    );
    let store = test.discovery.store();
    for artifact in &artifacts {
        assert!(store.contains(&artifact.manifest));
        assert!(artifact.blobs.iter().all(|blob| store.contains(blob)));
    }
    assert_eq!(store.recorded(&root), Some(artifacts));
    // Two manifests and four blobs, each from a peer once; an image manifest is not kept as an index.
    assert_eq!(from_peers(&handle, "ok").as_deref(), Some("6"));
    assert!(!store.contains(&root));
}

#[tokio::test]
async fn the_store_comes_before_peers_and_peers_before_upstream() {
    let (handle, _guard) = recorder();
    let nodes = Nodes::new();
    let mut local = Held::default();
    let root = local.put(image("app"));
    let a = nodes.store("node-a");
    let held = bundle(&a, &root, b"bundle").await;
    a.record(&root, std::slice::from_ref(&held)).await.unwrap();
    let holder = nodes.peer("node-a", Held::default(), a).await;
    let test = nodes.test(local, everyone(&[&holder])).await;
    let store = test.discovery.store();
    put(store, b"{}").await;
    put(store, b"bundle").await;

    assert_eq!(test.discover(&root).await.unwrap(), vec![held]);
    // The blobs were held: only the manifest came from the peer.
    assert_eq!(from_peers(&handle, "ok").as_deref(), Some("1"));
    assert_eq!(test.registry.requests(), Vec::<String>::new());

    // A root peers list nothing about goes upstream, as before peers.
    let unknown = test.root();
    assert_eq!(test.discover(&unknown).await.unwrap(), Vec::new());
    assert!(
        test.registry
            .requests()
            .contains(&format!("HEAD /app/manifests/{unknown}")),
        "{:?}",
        test.registry.requests()
    );
    // Neither the node nor its peer holds the root itself.
    assert_eq!(from_peers(&handle, "not_found").as_deref(), Some("1"));
}

#[tokio::test]
async fn a_referrer_about_another_digest_or_of_another_type_is_dropped() {
    let nodes = Nodes::new();
    let mut local = Held::default();
    let root = local.put(image("app"));
    let other = digest_of(b"other");
    let a = nodes.store("node-a");
    let good = bundle(&a, &root, b"good").await;
    let elsewhere = referrer(&a, BUNDLE, &other, b"elsewhere", &root).await;
    let att = referrer(&a, COSIGN_ATTESTATION, &root, b"att", &root).await;
    // A signature with a subject is about that subject alone, here another digest.
    let signed = referrer(&a, SIMPLE_SIGNING, &other, b"signed", &root).await;
    a.record(
        &root,
        &[good.clone(), elsewhere.clone(), att.clone(), signed.clone()],
    )
    .await
    .unwrap();
    let holder = nodes.peer("node-a", Held::default(), a).await;
    let test = nodes.test(local, everyone(&[&holder])).await;

    assert_eq!(test.discover(&root).await.unwrap(), vec![good]);
    let store = test.discovery.store();
    assert!(!store.contains(&elsewhere.manifest));
    assert!(!store.contains(&signed.blobs[1]));
    // A type that is no bundle's is not even fetched.
    assert!(!store.contains(&att.manifest));
    assert!(!store.contains(&att.blobs[1]));
}

#[tokio::test]
async fn a_peer_that_sends_wrong_bytes_is_denied_and_the_next_holder_gives_the_artifact() {
    let (handle, _guard) = recorder();
    let nodes = Nodes::new();
    let mut local = Held::default();
    let root = local.put(image("app"));
    let a = nodes.store("node-a");
    let held = bundle(&a, &root, b"bundle").await;
    a.record(&root, std::slice::from_ref(&held)).await.unwrap();
    let honest = nodes.peer("node-a", Held::default(), a).await;
    let mut wrong = Held::default();
    wrong
        .0
        .insert(held.manifest.clone(), image("not the manifest"));
    let liar = nodes.peer("node-c", wrong, nodes.store("node-c")).await;
    // The liar alone holds the manifest at first; once it is denied, the honest node does.
    let lookup = everyone(&[&honest]);
    lookup.turns.lock().unwrap().insert(
        held.manifest.clone(),
        VecDeque::from([vec![liar.clone()], vec![liar, honest]]),
    );
    let test = nodes.test(local, lookup).await;

    assert_eq!(test.discover(&root).await.unwrap(), vec![held]);
    let rendered = handle.render();
    assert!(
        rendered
            .contains(r#"speculaire_peer_fetches_total{result="digest_mismatch",zone="none"} 1"#),
        "{rendered}"
    );
    assert_eq!(test.registry.requests(), Vec::<String>::new());
}

#[tokio::test]
async fn an_index_and_its_attestations_come_from_peers_and_the_index_is_kept() {
    let nodes = Nodes::new();
    let a = nodes.store("node-a");
    let mut content = Held::default();
    let platform = content.put(image("amd64"));
    let config = put(&a, b"{}").await;
    let statement = put(&a, b"statement").await;
    let attestation = put(
        &a,
        json!({
            "schemaVersion": 2,
            "mediaType": MANIFEST,
            "config": descriptor("application/vnd.oci.image.config.v1+json", &config, 2),
            "layers": [descriptor("application/vnd.in-toto+json", &statement, 9)],
        })
        .to_string()
        .as_bytes(),
    )
    .await;
    let root = content.put(
        json!({
            "schemaVersion": 2,
            "mediaType": INDEX,
            "manifests": [
                {"mediaType": MANIFEST, "digest": platform.to_string(), "size": 100,
                 "platform": {"os": "linux", "architecture": "amd64"}},
                {"mediaType": MANIFEST, "digest": attestation.to_string(), "size": 100,
                 "platform": {"os": "unknown", "architecture": "unknown"},
                 "annotations": {"vnd.docker.reference.type": "attestation-manifest",
                                 "vnd.docker.reference.digest": platform.to_string()}},
            ],
        })
        .to_string(),
    );
    let attested = Artifact {
        target: platform.clone(),
        manifest: attestation.clone(),
        kind: Kind::Attestation,
        blobs: vec![config, statement],
    };
    let signed = bundle(&a, &attestation, b"about the attestation").await;
    a.record(&root, &[attested.clone(), signed.clone()])
        .await
        .unwrap();
    let holder = nodes.peer("node-a", content, a).await;
    let test = nodes.test(Held::default(), everyone(&[&holder])).await;

    let artifacts = test
        .discovery
        .discover(&root, &[NAME.to_owned()])
        .await
        .unwrap();

    assert_eq!(artifacts, vec![attested, signed]);
    assert_eq!(test.registry.requests(), Vec::<String>::new());
    // The index is kept, so that this node serves it to the next.
    assert!(test.discovery.store().contains(&root));
}

#[tokio::test]
async fn the_lists_of_two_peers_are_unioned() {
    let nodes = Nodes::new();
    let mut local = Held::default();
    let root = local.put(image("app"));
    let a = nodes.store("node-a");
    let signed = bundle(&a, &root, b"bundle").await;
    a.record(&root, std::slice::from_ref(&signed))
        .await
        .unwrap();
    let c = nodes.store("node-c");
    let legacy = signature(&c, &root).await;
    c.record(&root, std::slice::from_ref(&legacy))
        .await
        .unwrap();
    let first = nodes.peer("node-a", Held::default(), a).await;
    let second = nodes.peer("node-c", Held::default(), c).await;
    let test = nodes.test(local, everyone(&[&first, &second])).await;

    let artifacts = test.discover(&root).await.unwrap();

    assert_eq!(sorted(artifacts), sorted(vec![signed, legacy]));
    assert_eq!(test.registry.requests(), Vec::<String>::new());
}

#[tokio::test]
async fn a_held_index_peers_list_nothing_about_is_asked_upstream_by_head_alone() {
    let nodes = Nodes::new();
    let index = json!({"schemaVersion": 2, "mediaType": INDEX, "manifests": []}).to_string();
    let mut local = Held::default();
    let root = local.put(index.clone());
    let test = nodes.test(local, everyone(&[])).await;
    test.registry.manifest(index.as_bytes());

    assert_eq!(test.discover(&root).await.unwrap(), Vec::new());

    let requests = test.registry.requests();
    assert!(
        requests.contains(&format!("HEAD /app/manifests/{root}")),
        "{requests:?}"
    );
    assert!(
        !requests.contains(&format!("GET /app/manifests/{root}")),
        "{requests:?}"
    );
    assert!(test.discovery.store().contains(&root));
}

#[tokio::test]
async fn a_held_index_is_used_when_upstream_names_no_media_type() {
    let nodes = Nodes::new();
    let platform = digest_of(&image("amd64"));
    let index = json!({
        "schemaVersion": 2,
        "mediaType": INDEX,
        "manifests": [{"mediaType": MANIFEST, "digest": platform.to_string(), "size": 100,
                       "platform": {"os": "linux", "architecture": "amd64"}}],
    })
    .to_string();
    let mut local = Held::default();
    let root = local.put(index.clone());
    let test = nodes.test(local, everyone(&[])).await;
    test.registry
        .put(&format!("/app/manifests/{root}"), 200, index);

    assert_eq!(test.discover(&root).await.unwrap(), Vec::new());

    let requests = test.registry.requests();
    assert!(
        requests.contains(&format!("GET /app/referrers/{platform}")),
        "{requests:?}"
    );
    assert!(test.discovery.store().contains(&root));
}

/// How peers fail an artifact they list.
#[derive(Clone, Copy, Debug)]
enum Fault {
    /// No holder of its manifest is found.
    NoManifest,
    /// No holder of its layer is found.
    NoBlob,
    /// The layer's one holder does not answer.
    Refused,
    /// The layer's one holder cuts its body short.
    Cut,
    /// The layer's one holder sends other bytes.
    Wrong,
}

/// Content holding the blob `.0` as the file `.1`, which ends before the blob's `.2` bytes.
struct Cut(Digest, std::path::PathBuf, u64);

impl Content for Cut {
    fn open(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<Option<Blob>, content::Error>> + Send {
        let blob = (digest == &self.0)
            .then(|| Blob::from_open(std::fs::File::open(&self.1).unwrap(), self.2));
        std::future::ready(Ok(blob))
    }
}

#[tokio::test]
async fn a_root_with_an_artifact_peers_list_but_fail_goes_upstream_and_records_nothing_of_theirs() {
    for fault in [
        Fault::NoManifest,
        Fault::NoBlob,
        Fault::Refused,
        Fault::Cut,
        Fault::Wrong,
    ] {
        let nodes = Nodes::new();
        let mut local = Held::default();
        let root = local.put(image("app"));
        let a = nodes.store("node-a");
        let good = bundle(&a, &root, b"good").await;
        let failed = bundle(&a, &root, b"failed").await;
        a.record(&root, &[good, failed.clone()]).await.unwrap();
        let honest = nodes.peer("node-a", Held::default(), a).await;
        let layer = &failed.blobs[1];
        let (faulty, holders) = match fault {
            Fault::NoManifest => (&failed.manifest, Vec::new()),
            Fault::NoBlob => (layer, Vec::new()),
            Fault::Refused => {
                let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let holder = Holder {
                    node: "node-c".to_owned(),
                    address: closed.local_addr().unwrap(),
                    zone: None,
                };
                (layer, vec![holder])
            }
            Fault::Cut => {
                let file = nodes.dir.path().join("cut");
                std::fs::write(&file, b"fail").unwrap();
                let cut = Cut(layer.clone(), file, 6);
                (
                    layer,
                    vec![nodes.peer("node-c", cut, nodes.store("node-c")).await],
                )
            }
            Fault::Wrong => {
                let mut wrong = Held::default();
                wrong.0.insert(layer.clone(), Bytes::from_static(b"wrongs"));
                let liar = nodes.peer("node-c", wrong, nodes.store("node-c")).await;
                (layer, vec![liar])
            }
        };
        let lookup = everyone(&[&honest]);
        lookup
            .turns
            .lock()
            .unwrap()
            .insert(faulty.clone(), VecDeque::from([holders]));
        let test = nodes.test(local, lookup).await;

        // Upstream does not serve the root either: nothing is recorded, for the engine's retry to discover it again.
        let unverifiable = test.discover(&root).await;
        assert!(
            matches!(
                &unverifiable,
                Err(Error::Unverifiable {
                    reason: Reason::Unreachable,
                    ..
                })
            ),
            "{fault:?}: {unverifiable:?}"
        );
        assert_eq!(test.discovery.store().recorded(&root), None, "{fault:?}");
        assert!(
            test.registry
                .requests()
                .contains(&format!("HEAD /app/manifests/{root}")),
            "{fault:?}"
        );

        // Upstream serves the root, and lists nothing: its answer is recorded, not the peers' part.
        test.registry.manifest(&image("app"));
        assert_eq!(test.discover(&root).await.unwrap(), Vec::new(), "{fault:?}");
    }
}

/// A holder that keeps the discovery waiting past its time limit does not keep it from upstream.
#[tokio::test]
async fn peers_that_take_too_long_leave_upstream_its_own_time() {
    let nodes = Nodes::new();
    let mut local = Held::default();
    let root = local.put(image("app"));
    let a = nodes.store("node-a");
    let slow = bundle(&a, &root, b"slow").await;
    a.record(&root, std::slice::from_ref(&slow)).await.unwrap();
    let honest = nodes.peer("node-a", Held::default(), a).await;
    // It accepts connections and says nothing.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let holder = Holder {
        node: "node-c".to_owned(),
        address: silent.local_addr().unwrap(),
        zone: None,
    };
    let lookup = everyone(&[&honest]);
    lookup
        .turns
        .lock()
        .unwrap()
        .insert(slow.blobs[1].clone(), VecDeque::from([vec![holder]]));
    let limits = Limits {
        // Below the 5 s a silent peer is given, and enough for upstream on a busy machine.
        time: std::time::Duration::from_secs(2),
        ..Limits::new(1024)
    };
    let test = nodes.limited(limits, local, lookup).await;
    test.registry.manifest(&image("app"));
    let signature = test.signature(&root);

    let artifacts = test.discover(&root).await.unwrap();

    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].manifest, signature);
}

#[tokio::test]
async fn a_peer_that_holds_back_the_root_s_manifest_leaves_upstream_its_own_time() {
    let nodes = Nodes::new();
    let root = Held::default().put(image("app"));
    // It accepts connections and says nothing.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let holder = Holder {
        node: "node-c".to_owned(),
        address: silent.local_addr().unwrap(),
        zone: None,
    };
    let lookup = everyone(&[]);
    lookup
        .turns
        .lock()
        .unwrap()
        .insert(root.clone(), VecDeque::from([vec![holder]]));
    let limits = Limits {
        // Below the 5 s a silent peer is given, and enough for upstream on a busy machine.
        time: std::time::Duration::from_secs(2),
        ..Limits::new(1024)
    };
    let test = nodes.limited(limits, Held::default(), lookup).await;
    test.registry.manifest(&image("app"));
    let signature = test.signature(&root);
    let start = std::time::Instant::now();

    let artifacts = test.discover(&root).await.unwrap();

    assert_eq!(artifacts.len(), 1);
    assert_eq!(artifacts[0].manifest, signature);
    let took = start.elapsed();
    assert!(took < std::time::Duration::from_secs(5), "{took:?}");
}

/// Asked once more, each repository gives the root's manifest itself: peers would cost their time for each.
#[tokio::test]
async fn asked_again_a_repository_waits_for_no_peer() {
    let nodes = Nodes::new();
    let root = Held::default().put(image("app"));
    // It accepts connections and says nothing.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let holder = Holder {
        node: "node-c".to_owned(),
        address: silent.local_addr().unwrap(),
        zone: None,
    };
    let lookup = everyone(&[]);
    lookup
        .turns
        .lock()
        .unwrap()
        .insert(root.clone(), VecDeque::from([vec![holder]]));
    let test = nodes
        .limited(Limits::new(1024), Held::default(), lookup)
        .await;
    test.registry.manifest(&image("app"));
    let signature = test.signature(&root);
    let start = std::time::Instant::now();

    assert!(test.discovery.again(&root, NAME).await.unwrap());

    let took = start.elapsed();
    assert!(took < std::time::Duration::from_secs(3), "{took:?}");
    let recorded = test.discovery.store().recorded(&root).unwrap();
    assert_eq!(recorded[0].manifest, signature);
}

#[tokio::test]
async fn peers_list_at_most_the_referrers_cap_per_target() {
    let nodes = Nodes::new();
    let mut local = Held::default();
    let root = local.put(image("app"));
    let a = nodes.store("node-a");
    let held = vec![
        bundle(&a, &root, b"first").await,
        bundle(&a, &root, b"second").await,
    ];
    a.record(&root, &held).await.unwrap();
    let holder = nodes.peer("node-a", Held::default(), a).await;
    let limits = Limits {
        referrers: 1,
        ..Limits::new(1024)
    };
    let test = nodes.limited(limits, local, everyone(&[&holder])).await;

    let artifacts = test.discover(&root).await.unwrap();

    assert_eq!(artifacts.len(), 1);
    assert!(held.contains(&artifacts[0]));
}

#[tokio::test]
async fn a_referrer_of_another_type_does_not_count_against_the_referrers_cap() {
    let nodes = Nodes::new();
    let mut local = Held::default();
    let root = local.put(image("app"));
    let a = nodes.store("node-a");
    let att = referrer(&a, COSIGN_ATTESTATION, &root, b"att", &root).await;
    let good = bundle(&a, &root, b"good").await;
    a.record(&root, &[att, good.clone()]).await.unwrap();
    let holder = nodes.peer("node-a", Held::default(), a).await;
    let limits = Limits {
        referrers: 1,
        ..Limits::new(1024)
    };
    let test = nodes.limited(limits, local, everyone(&[&holder])).await;

    assert_eq!(test.discover(&root).await.unwrap(), vec![good]);
}

#[tokio::test]
async fn an_attestation_that_is_no_image_manifest_is_dropped_and_one_no_peer_gives_goes_upstream() {
    let nodes = Nodes::new();
    let a = nodes.store("node-a");
    let mut content = Held::default();
    let platform = content.put(image("amd64"));
    let missing = digest_of(b"missing");
    let nested = put(
        &a,
        json!({"schemaVersion": 2, "mediaType": INDEX, "manifests": []})
            .to_string()
            .as_bytes(),
    )
    .await;
    let attestation = |digest: &Digest| {
        json!({"mediaType": MANIFEST, "digest": digest.to_string(), "size": 100,
               "platform": {"os": "unknown", "architecture": "unknown"},
               "annotations": {"vnd.docker.reference.type": "attestation-manifest",
                               "vnd.docker.reference.digest": platform.to_string()}})
    };
    let mut index = |attested: &Digest| {
        content.put(
            json!({
                "schemaVersion": 2,
                "mediaType": INDEX,
                "manifests": [
                    {"mediaType": MANIFEST, "digest": platform.to_string(), "size": 100,
                     "platform": {"os": "linux", "architecture": "amd64"}},
                    attestation(attested),
                ],
            })
            .to_string(),
        )
    };
    let root = index(&nested);
    let unheld = index(&missing);
    let signed = bundle(&a, &root, b"bundle").await;
    a.record(&root, std::slice::from_ref(&signed))
        .await
        .unwrap();
    let given = bundle(&a, &unheld, b"given").await;
    a.record(&unheld, &[given]).await.unwrap();
    let holder = nodes.peer("node-a", content, a).await;
    let test = nodes.test(Held::default(), everyone(&[&holder])).await;

    assert_eq!(test.discover(&root).await.unwrap(), vec![signed]);
    assert!(!test.discovery.store().contains(&nested));

    // Upstream does not serve the root either: its bundle from peers is not recorded alone.
    let unverifiable = test.discover(&unheld).await;
    assert!(
        matches!(
            &unverifiable,
            Err(Error::Unverifiable {
                reason: Reason::Unreachable,
                ..
            })
        ),
        "{unverifiable:?}"
    );
    assert_eq!(test.discovery.store().recorded(&unheld), None);
}

#[tokio::test]
async fn a_referrer_listed_above_the_manifest_cap_is_not_fetched() {
    let (handle, _guard) = recorder();
    let nodes = Nodes::new();
    let mut local = Held::default();
    let root = local.put(image("app"));
    let a = nodes.store("node-a");
    let small = bundle(&a, &root, b"small").await;
    let layer = put(&a, b"large").await;
    let empty = put(&a, b"{}").await;
    let large = Artifact {
        target: root.clone(),
        manifest: put(
            &a,
            json!({
                "schemaVersion": 2,
                "mediaType": MANIFEST,
                "artifactType": BUNDLE,
                "config": descriptor(EMPTY, &empty, 2),
                "layers": [descriptor(BUNDLE, &layer, 5)],
                "subject": descriptor(MANIFEST, &root, 100),
                "annotations": {"padding": "x".repeat(2048)},
            })
            .to_string()
            .as_bytes(),
        )
        .await,
        kind: Kind::Bundle,
        blobs: vec![empty, layer],
    };
    a.record(&root, &[small.clone(), large]).await.unwrap();
    let holder = nodes.peer("node-a", Held::default(), a).await;
    let limits = Limits {
        manifest: 1024,
        ..Limits::new(1024)
    };
    let test = nodes.limited(limits, local, everyone(&[&holder])).await;

    assert_eq!(test.discover(&root).await.unwrap(), vec![small]);
    // The large one was not even asked for.
    assert_eq!(from_peers(&handle, "not_found"), None);
}
