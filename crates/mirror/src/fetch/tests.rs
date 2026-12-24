//! The fetcher against real peer APIs over mutual TLS, some behind a relay that breaks the network as `tc netem` would.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};

use futures_util::FutureExt as _;
use http::HeaderValue;
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use proptest::prelude::*;
use speculaire_pki::testing::Cluster;
use speculaire_runtime::content::{Blob, Content, Error};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use super::*;
use crate::listed::Listed;
use crate::peer::{Uploads, serve};

const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// The node that fetches.
const CLIENT: &str = "node-z";
/// More than one chunk of the peer API, so that a fault can fall in the middle of a body.
const SIZE: usize = 1 << 20;

/// Blobs held in memory, under whatever digest the test says.
pub(crate) struct Held(pub(crate) HashMap<Digest, Bytes>);

impl Content for Held {
    fn open(&self, digest: &Digest) -> impl Future<Output = Result<Option<Blob>, Error>> + Send {
        std::future::ready(Ok(self.0.get(digest).cloned().map(Blob::from_bytes)))
    }
}

/// Blobs that are about no manifest.
impl crate::referrers::Referrers for Held {
    fn referrers(&self, _: &Digest) -> Vec<Digest> {
        Vec::new()
    }
}

/// The same holders for every digest.
struct Fixed(Vec<Holder>);

impl Lookup for Fixed {
    fn holders<'a>(
        &'a self,
        _: &'a Digest,
    ) -> Pin<Box<dyn Future<Output = Vec<Holder>> + Send + 'a>> {
        Box::pin(std::future::ready(self.0.clone()))
    }
}

/// `blobs`, held.
pub(crate) fn held(blobs: &[(&Digest, &Bytes)]) -> Held {
    Held(
        blobs
            .iter()
            .map(|(digest, bytes)| ((*digest).clone(), (*bytes).clone()))
            .collect(),
    )
}

pub(crate) fn pattern(len: usize, seed: u8) -> Bytes {
    (0..len)
        .map(|i| u8::try_from(i % 251).unwrap() ^ seed)
        .collect::<Vec<_>>()
        .into()
}

pub(crate) fn sha(bytes: &[u8]) -> Digest {
    speculaire_oci::hash::of("sha256", bytes).unwrap()
}

/// A cluster whose nodes serve peer APIs until the test ends.
pub(crate) struct Nodes {
    cluster: Cluster,
    dir: TempDir,
    stops: Vec<oneshot::Sender<()>>,
    /// The zone of [`CLIENT`], for the fetchers made after it is set.
    zone: Option<Zone>,
}

impl Nodes {
    pub(crate) fn new() -> Self {
        Self {
            cluster: Cluster::new("kubernetes"),
            dir: tempfile::tempdir().unwrap(),
            stops: Vec::new(),
            zone: None,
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

    /// The peer API of `node`, holding `blobs`, at most `max_uploads` at once.
    pub(crate) async fn peer(
        &mut self,
        node: &str,
        blobs: &[(&Digest, &Bytes)],
        max_uploads: usize,
    ) -> (Holder, Arc<Uploads>) {
        self.listing(node, blobs, Listed::of(Vec::new()), max_uploads)
            .await
    }

    /// The peer API of `node`, holding `blobs` and the tags of `listed`, at most `max_uploads` at once.
    pub(crate) async fn listing(
        &mut self,
        node: &str,
        blobs: &[(&Digest, &Bytes)],
        listed: Listed,
        max_uploads: usize,
    ) -> (Holder, Arc<Uploads>) {
        self.serving(
            node,
            Arc::new(held(blobs)),
            listed,
            Held(HashMap::new()),
            max_uploads,
        )
        .await
    }

    /// The peer API of `node`, serving `content`, the tags of `listed` and `artifacts`, at most `max_uploads` at once.
    pub(crate) async fn serving<
        C: Content,
        A: crate::referrers::Referrers + Send + Sync + 'static,
    >(
        &mut self,
        node: &str,
        content: Arc<C>,
        listed: Listed,
        artifacts: A,
        max_uploads: usize,
    ) -> (Holder, Arc<Uploads>) {
        let listener = TcpListener::bind((IP, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let uploads = Arc::new(Uploads::new(NonZeroUsize::new(max_uploads).unwrap()));
        let (stop, stopped) = oneshot::channel::<()>();
        tokio::spawn(serve(
            listener,
            self.credentials(node),
            content,
            listed,
            Arc::new(artifacts),
            Arc::clone(&uploads),
            async {
                // An error means the sender went with the test: stop too.
                let _ = stopped.await;
            },
        ));
        self.stops.push(stop);
        let holder = Holder {
            node: node.to_owned(),
            address,
            zone: None,
        };
        (holder, uploads)
    }

    /// A fetcher of [`CLIENT`] that asks `holders` one after the other, the next only when one fails: it has seen
    /// [`SAMPLES`] answers of an hour, so no hedge fires during a test. A fetcher that has seen none hedges at
    /// [`HEDGE_FLOOR`], which a loaded host's first handshake outlasts, and the next holder would then win the race.
    pub(crate) fn fetcher(&self, holders: Vec<Holder>, settings: Settings) -> Fetcher {
        let fetcher = self.hedging_fetcher(holders, settings);
        for _ in 0..SAMPLES {
            fetcher.0.answered(Duration::from_secs(3600));
        }
        fetcher
    }

    /// A fetcher of [`CLIENT`] that asks `holders` in that order, and hedges as a fresh one does.
    fn hedging_fetcher(&self, holders: Vec<Holder>, settings: Settings) -> Fetcher {
        let fetcher = Fetcher::new(settings);
        // The sender goes at once: the zone never changes.
        let zone = watch::channel(self.zone.clone()).1;
        fetcher.link(Arc::new(Fixed(holders)), self.credentials(CLIENT), zone);
        fetcher
    }
}

pub(crate) const SETTINGS: Settings = Settings {
    stall_timeout: Duration::from_secs(5),
    deny_ttl: Duration::from_secs(600),
    resolve_tags: true,
};

/// What a network does wrong to the answers it carries.
#[derive(Clone, Copy)]
pub(crate) enum Fault {
    /// Closes the connection after this many bytes.
    Cut(usize),
    /// Holds the connection open but carries nothing after this many bytes.
    Stall(usize),
    /// Carries nothing for this long.
    Late(Duration),
}

/// `holder` behind a TCP relay that carries the requests as they are and the answers with `fault`.
pub(crate) async fn behind(holder: &Holder, fault: Fault) -> Holder {
    relay(holder, fault).await.0
}

/// [`behind`], and how many connections the relay has accepted.
async fn relay(holder: &Holder, fault: Fault) -> (Holder, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((IP, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let to = holder.address;
    let accepted = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let server = TcpStream::connect(to).await.unwrap();
                let (mut client_read, mut client_write) = client.into_split();
                let (mut server_read, mut server_write) = server.into_split();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut client_read, &mut server_write).await;
                });
                if let Fault::Late(delay) = fault {
                    tokio::time::sleep(delay).await;
                }
                let mut carried = 0;
                let mut buffer = vec![0; 16 * 1024];
                loop {
                    let Ok(read @ 1..) = server_read.read(&mut buffer).await else {
                        return;
                    };
                    let room = match fault {
                        Fault::Cut(limit) | Fault::Stall(limit) => limit - carried,
                        Fault::Late(_) => read,
                    };
                    let chunk = buffer.get(..read.min(room)).unwrap();
                    if client_write.write_all(chunk).await.is_err() {
                        return;
                    }
                    carried += chunk.len();
                    if chunk.len() < read {
                        if let Fault::Stall(_) = fault {
                            // Keeps both halves open, carrying nothing.
                            std::future::pending::<()>().await;
                        }
                        return;
                    }
                }
            });
        }
    });
    let holder = Holder {
        address,
        ..holder.clone()
    };
    (holder, accepted)
}

/// `holder`, announced in `zone`.
fn in_zone(holder: &Holder, zone: &str) -> Holder {
    Holder {
        zone: Some(zone.parse().unwrap()),
        ..holder.clone()
    }
}

/// A recorder for this test thread alone, with the fetcher's series described.
pub(crate) fn recorder() -> (PrometheusHandle, ::metrics::LocalRecorderGuard<'static>) {
    let recorder = Box::leak(Box::new(PrometheusBuilder::new().build_recorder()));
    let handle = recorder.handle();
    let guard = ::metrics::set_default_local_recorder(recorder);
    crate::metrics::describe_fetch();
    (handle, guard)
}

pub(crate) fn assert_counted(handle: &PrometheusHandle, lines: &[&str]) {
    let rendered = handle.render();
    for line in lines {
        assert!(
            rendered.lines().any(|l| l == *line),
            "no `{line}` in\n{rendered}"
        );
    }
}

/// A download dropped before its end, by a client that hung up or content larger than wanted, counts as an `error`.
#[tokio::test]
async fn a_download_dropped_before_its_end_counts_as_an_error() {
    let (handle, _guard) = recorder();
    let mut nodes = Nodes::new();
    let blob = pattern(SIZE, 0);
    let digest = sha(&blob);
    let (a, _) = nodes.peer("node-a", &[(&digest, &blob)], 4).await;
    let fetcher = nodes.fetcher(vec![a], SETTINGS);
    let mut download = fetcher.download(Kind::Blob, &digest, None).await.unwrap();
    assert!(download.next().await.unwrap().is_some());
    drop(download);
    assert!(fetcher.whole_up_to(Kind::Blob, &digest, 1).await.is_none());
    assert_counted(
        &handle,
        &[
            r#"speculaire_peer_fetches_total{result="error",zone="none"} 2"#,
            r#"speculaire_peer_fetch_seconds_count{result="error",zone="none"} 2"#,
        ],
    );
}

#[tokio::test]
async fn a_blob_and_a_manifest_come_whole_from_a_peer_that_holds_them() {
    let (handle, _guard) = recorder();
    let mut nodes = Nodes::new();
    let (blob, manifest) = (
        pattern(SIZE, 0),
        Bytes::from_static(br#"{"schemaVersion":2,"manifests":[]}"#),
    );
    let (blob_digest, manifest_digest) = (sha(&blob), sha(&manifest));
    let (a, _) = nodes
        .peer(
            "node-a",
            &[(&blob_digest, &blob), (&manifest_digest, &manifest)],
            4,
        )
        .await;
    let fetcher = nodes.fetcher(vec![a], SETTINGS);
    let got = fetcher.whole(Kind::Blob, &blob_digest).await.unwrap();
    assert_eq!(got.len(), blob.len());
    assert_eq!(got, blob);
    // Told once a holder is asked (D310).
    let found = Notify::new();
    let got = fetcher.manifest(&manifest_digest, &found).await.unwrap();
    assert_eq!(got, manifest);
    assert!(found.notified().now_or_never().is_some());
    assert!(fetcher.whole(Kind::Blob, &sha(b"none")).await.is_none());
    assert_counted(
        &handle,
        &[
            r#"speculaire_peer_fetches_total{result="ok",zone="none"} 2"#,
            r#"speculaire_peer_fetches_total{result="error",zone="none"} 1"#,
            "speculaire_peer_hedges_total 0",
            // One time per request counted.
            r#"speculaire_peer_fetch_seconds_count{result="ok",zone="none"} 2"#,
            r#"speculaire_peer_fetch_seconds_count{result="error",zone="none"} 1"#,
            r#"speculaire_peer_fetch_seconds_count{result="timeout",zone="none"} 0"#,
        ],
    );
}

#[tokio::test]
async fn a_link_serves_its_holders_next_requests_until_the_identity_or_the_ca_is_loaded_again() {
    let mut nodes = Nodes::new();
    let blob = pattern(SIZE, 0);
    let digest = sha(&blob);
    let (a, _) = nodes.peer("node-a", &[(&digest, &blob)], 4).await;
    let (a, accepted) = relay(&a, Fault::Late(Duration::ZERO)).await;
    let fetcher = Fetcher::new(SETTINGS);
    let credentials = nodes.credentials(CLIENT);
    let zone = watch::channel(None).1;
    fetcher.link(Arc::new(Fixed(vec![a])), Arc::clone(&credentials), zone);
    let whole = async |opened| {
        let got = fetcher.whole(Kind::Blob, &digest).await;
        assert_eq!(accepted.load(Ordering::Relaxed), opened);
        got.is_some()
    };
    assert!(whole(1).await);
    assert!(whole(1).await, "the link was reused");
    credentials
        .load_identity(&nodes.dir.path().join(format!("{CLIENT}.pem")))
        .unwrap();
    assert!(whole(2).await, "an identity loaded again opens a link");
    let ca = nodes.dir.path().join("other.crt");
    std::fs::write(&ca, Cluster::new("other").ca()).unwrap();
    credentials.load_authority(&ca).unwrap();
    assert!(!whole(3).await, "another CA refuses the peer");
    credentials
        .load_authority(&nodes.dir.path().join("ca.crt"))
        .unwrap();
    assert!(whole(4).await);
}

#[tokio::test]
async fn a_link_cut_off_is_not_reused() {
    let mut nodes = Nodes::new();
    let (large, small) = (pattern(SIZE, 0), pattern(100, 1));
    let (large_digest, small_digest) = (sha(&large), sha(&small));
    let (a, _) = nodes
        .peer(
            "node-a",
            &[(&large_digest, &large), (&small_digest, &small)],
            4,
        )
        .await;
    let (a, accepted) = relay(&a, Fault::Cut(SIZE / 2)).await;
    let fetcher = nodes.fetcher(vec![a], SETTINGS);
    assert!(fetcher.whole(Kind::Blob, &large_digest).await.is_none());
    assert_eq!(accepted.load(Ordering::Relaxed), 1);
    assert!(fetcher.whole(Kind::Blob, &small_digest).await.is_some());
    assert_eq!(accepted.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn content_larger_than_wanted_is_not_fetched() {
    let mut nodes = Nodes::new();
    let blob = pattern(100, 7);
    let digest = sha(&blob);
    let (a, _) = nodes.peer("node-a", &[(&digest, &blob)], 4).await;
    let fetcher = nodes.fetcher(vec![a], SETTINGS);
    assert!(fetcher.whole_up_to(Kind::Blob, &digest, 99).await.is_none());
    let got = fetcher.whole_up_to(Kind::Blob, &digest, 100).await.unwrap();
    assert_eq!(got, blob);
}

/// A peer API that answers every request with `bytes`, as the manifest `digest`, whatever it holds.
struct Liar(Digest, Bytes);

impl crate::serve::Api for Liar {
    fn answer(
        &self,
        _: &Request<Incoming>,
    ) -> impl Future<Output = http::Response<crate::pulls::Body>> + Send {
        let media_type = HeaderValue::from_static("application/vnd.oci.image.index.v1+json");
        std::future::ready(crate::serve::manifest_response(
            &self.1, &self.0, media_type, false,
        ))
    }
}

#[tokio::test]
async fn a_manifest_larger_than_any_manifest_is_not_fetched() {
    let nodes = Nodes::new();
    let large = pattern(usize::try_from(manifest::MAX_SIZE).unwrap() + 1, 3);
    let digest = sha(&large);
    let listener = TcpListener::bind((IP, 0)).await.unwrap();
    let holder = Holder {
        node: "node-a".to_owned(),
        address: listener.local_addr().unwrap(),
        zone: None,
    };
    let credentials = nodes.credentials(&holder.node);
    let tls = Arc::new(credentials.server());
    tokio::spawn(crate::serve::listen(
        listener,
        move || Arc::clone(&tls),
        Arc::new(Liar(digest.clone(), large)),
        credentials.reloads(),
        std::future::pending(),
    ));
    let fetcher = nodes.fetcher(vec![holder], SETTINGS);
    assert!(
        fetcher
            .whole_up_to(Kind::Blob, &digest, u64::MAX)
            .await
            .is_some()
    );
    assert!(fetcher.whole(Kind::Manifest, &digest).await.is_none());
}

#[tokio::test]
async fn on_containerd_a_whole_get_of_a_digest_the_node_lacks_is_served_from_a_peer() {
    use crate::pulls::{Answer, Local, Pull, Pulls as _};
    use crate::request::Reference;
    let (handle, _guard) = recorder();
    let mut nodes = Nodes::new();
    let blob = pattern(1000, 0);
    let digest = sha(&blob);
    let (a, _) = nodes.peer("node-a", &[(&digest, &blob)], 4).await;
    let local = Local::new(
        Held(HashMap::new()),
        nodes.fetcher(vec![a], SETTINGS),
        crate::clearance::tests::closed(),
    );
    let reference = Reference::Digest(digest.clone());
    let pull = |head, range| Pull {
        kind: Kind::Blob,
        name: "library/busybox",
        namespace: None,
        reference: Some(&reference),
        head,
        range,
        accept: None,
    };
    let Answer::Served(source, response) = local.pull(pull(false, None)).await else {
        panic!("a blob a peer holds is served");
    };
    assert_eq!(source, crate::metrics::Source::Peer);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        blob
    );
    assert_counted(
        &handle,
        &[r#"speculaire_peer_fetches_total{result="ok",zone="none"} 1"#],
    );
    // Neither waits for a whole blob: both fall through.
    assert!(matches!(
        local.pull(pull(true, None)).await,
        Answer::Missing
    ));
    assert!(matches!(
        local.pull(pull(false, Some("bytes=0-9"))).await,
        Answer::Missing
    ));
}

#[tokio::test]
async fn on_containerd_a_manifest_a_peer_holds_is_served_only_when_the_node_could_pull_it_itself() {
    use crate::pulls::{Answer, Local, Pull, Pulls as _};
    use crate::request::Reference;
    let mut nodes = Nodes::new();
    let manifest = Bytes::from_static(br#"{"schemaVersion":2,"manifests":[]}"#);
    let digest = sha(&manifest);
    let (a, _) = nodes.peer("node-a", &[(&digest, &manifest)], 4).await;
    let reference = Reference::Digest(digest.clone());
    let pull = Pull {
        kind: Kind::Manifest,
        name: "library/busybox",
        namespace: Some("docker.io"),
        reference: Some(&reference),
        head: false,
        range: None,
        accept: None,
    };
    let open = Local::new(
        Held(HashMap::new()),
        nodes.fetcher(vec![a.clone()], SETTINGS),
        crate::clearance::tests::open().await,
    );
    let Answer::Served(source, response) = open.pull(pull.clone()).await else {
        panic!("a manifest a peer holds is served");
    };
    assert_eq!(source, crate::metrics::Source::Peer);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        manifest
    );
    let closed = Local::new(
        Held(HashMap::new()),
        nodes.fetcher(vec![a], SETTINGS),
        crate::clearance::tests::closed(),
    );
    assert!(matches!(closed.pull(pull).await, Answer::Missing));
}

/// A whole `GET` of `reference`'s blob, as containerd sends it.
fn get_blob<'a>(reference: &'a crate::request::Reference<'a>) -> crate::pulls::Pull<'a> {
    crate::pulls::Pull {
        kind: Kind::Blob,
        name: "library/busybox",
        namespace: None,
        reference: Some(reference),
        head: false,
        range: None,
        accept: None,
    }
}

/// The body fails before its last byte, never ending as a whole blob would: containerd commits none of it, and its next
/// try goes elsewhere.
async fn assert_fails_before_its_end(response: hyper::Response<crate::pulls::Body>, size: usize) {
    let mut body = response.into_body();
    let mut received = 0;
    loop {
        match body.frame().await {
            Some(Ok(frame)) => received += frame.into_data().map_or(0, |data| data.len()),
            Some(Err(_)) => break,
            None => panic!("the body ended after {received} bytes"),
        }
    }
    assert!(received < size, "{received} bytes of {size} were sent");
}

#[tokio::test]
async fn on_containerd_a_blob_streams_from_a_peer_and_a_peer_that_stalls_fails_its_body() {
    use crate::pulls::{Answer, Local, Pulls as _};
    let mut nodes = Nodes::new();
    let blob = pattern(SIZE, 0);
    let digest = sha(&blob);
    let (a, _) = nodes.peer("node-a", &[(&digest, &blob)], 4).await;
    // The only peer stalls a quarter in: the head and the first bytes are out already.
    let stalled = behind(&a, Fault::Stall(SIZE / 4)).await;
    let settings = Settings {
        stall_timeout: Duration::from_millis(300),
        ..SETTINGS
    };
    let local = Local::new(
        Held(HashMap::new()),
        nodes.fetcher(vec![stalled], settings),
        crate::clearance::tests::closed(),
    );
    let reference = crate::request::Reference::Digest(digest.clone());
    let Answer::Served(_, response) = local.pull(get_blob(&reference)).await else {
        panic!("a blob a peer answers for has its head served");
    };
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[CONTENT_LENGTH],
        HeaderValue::from(SIZE as u64)
    );
    let mut body = response.into_body();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(
        first,
        blob.slice(..first.len()),
        "the body streams before it is whole"
    );
    let response = hyper::Response::new(body);
    assert_fails_before_its_end(response, SIZE - first.len()).await;
    // containerd's next try of it goes upstream.
    assert!(matches!(
        local.pull(get_blob(&reference)).await,
        Answer::Missing
    ));
}

#[tokio::test]
async fn on_containerd_a_wrong_blob_never_ends_and_its_peer_is_denied() {
    use crate::pulls::{Answer, Local, Pulls as _};
    let (handle, _guard) = recorder();
    let mut nodes = Nodes::new();
    let digest = sha(&pattern(SIZE, 0));
    let (a, _) = nodes
        .peer("node-a", &[(&digest, &pattern(SIZE, 1))], 4)
        .await;
    let local = Local::new(
        Held(HashMap::new()),
        nodes.fetcher(vec![a], SETTINGS),
        crate::clearance::tests::closed(),
    );
    let reference = crate::request::Reference::Digest(digest.clone());
    let Answer::Served(_, response) = local.pull(get_blob(&reference)).await else {
        panic!("a blob a peer answers for has its head served");
    };
    assert_fails_before_its_end(response, SIZE).await;
    assert_counted(
        &handle,
        &[r#"speculaire_peer_fetches_total{result="digest_mismatch",zone="none"} 1"#],
    );
    // Denied, the peer is not asked again: the pull falls through.
    assert!(matches!(
        local.pull(get_blob(&reference)).await,
        Answer::Missing
    ));
}

#[tokio::test]
async fn a_whole_blob_comes_from_a_later_round_whatever_size_the_first_said() {
    use crate::pulls::{Answer, Local, Pulls as _};
    let mut nodes = Nodes::new();
    let blob = pattern(SIZE, 0);
    let digest = sha(&blob);
    // A lies on the size and the bytes; asked first, it wins the first round, and the second goes to B.
    let (a, _) = nodes
        .peer("node-a", &[(&digest, &pattern(SIZE / 2, 1))], 4)
        .await;
    let (b, _) = nodes.peer("node-b", &[(&digest, &blob)], 4).await;
    let fetcher = nodes.fetcher(vec![a.clone(), b.clone()], SETTINGS);
    let got = fetcher.whole_up_to(Kind::Blob, &digest, u64::MAX).await;
    assert_eq!(got, Some(blob));
    // A stream has no later round: its head went out with A's size.
    let local = Local::new(
        Held(HashMap::new()),
        nodes.fetcher(vec![a, b], SETTINGS),
        crate::clearance::tests::closed(),
    );
    let reference = crate::request::Reference::Digest(digest.clone());
    let Answer::Served(_, response) = local.pull(get_blob(&reference)).await else {
        panic!("a blob a peer answers for has its head served");
    };
    assert_eq!(response.headers()[CONTENT_LENGTH], (SIZE / 2).to_string());
    assert_fails_before_its_end(response, SIZE / 2).await;
}

#[tokio::test]
async fn nothing_is_fetched_before_the_fetcher_is_linked_or_from_no_holder() {
    let nodes = Nodes::new();
    let unlinked = Fetcher::new(SETTINGS);
    assert!(unlinked.whole(Kind::Blob, &sha(b"x")).await.is_none());
    let alone = nodes.fetcher(Vec::new(), SETTINGS);
    assert!(alone.download(Kind::Blob, &sha(b"x"), None).await.is_none());
    // No holder is asked: none is told.
    let found = Notify::new();
    assert!(alone.manifest(&sha(b"x"), &found).await.is_none());
    assert!(found.notified().now_or_never().is_none());
}

/// What a test's subscriber writes.
#[derive(Clone, Default)]
pub(crate) struct Capture(Arc<Mutex<Vec<u8>>>);

/// A dispatcher registered for the rest of the process, so that tracing-core never again counts one alone. With one
/// alone, a thread registering a callsite takes its interest from its own default; another test's thread, with none,
/// caches `never` there, even over what an install rebuilt meanwhile, and the capturing thread records nothing there
/// (tracing-core 0.1.36 `src/callsite.rs:319`, `:546`, `:556`, `:565`).
static OTHER: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
    tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
});

impl Capture {
    /// Makes a subscriber that writes every event and span close at DEBUG and above here this thread's default, until
    /// the guard drops.
    pub(crate) fn install(&self) -> tracing::subscriber::DefaultGuard {
        std::sync::LazyLock::force(&OTHER);
        let sink = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE)
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish();
        tracing::subscriber::set_default(subscriber)
    }

    /// What was written.
    pub(crate) fn printed(&self) -> String {
        String::from_utf8(lock(&self.0).clone()).expect("the formatter writes UTF-8")
    }
}

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        lock(&self.0).extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn each_request_to_a_peer_is_a_span_naming_its_address_rank_and_result() {
    let capture = Capture::default();
    let _installed = capture.install();
    let mut nodes = Nodes::new();
    let blob = pattern(1000, 0);
    let digest = sha(&blob);
    let (a, _) = nodes.peer("node-a", &[(&digest, &blob)], 4).await;
    let (b, _) = nodes.peer("node-b", &[(&digest, &blob)], 4).await;
    let impostor = Holder {
        node: "node-x".to_owned(),
        address: a.address,
        zone: None,
    };
    let fetcher = nodes.fetcher(vec![impostor, b.clone()], SETTINGS);
    assert!(fetcher.whole(Kind::Blob, &digest).await.is_some());
    let printed = capture.printed();
    for span in [
        format!(r#"peer fetch{{peer={} rank=0 result="error"}}"#, a.address),
        format!(r#"peer fetch{{peer={} rank=1 result="ok"}}"#, b.address),
    ] {
        assert!(printed.contains(&span), "no `{span}` in\n{printed}");
    }
}

#[tokio::test]
async fn a_peer_whose_certificate_names_another_node_than_the_lookup_is_refused() {
    let (handle, _guard) = recorder();
    let mut nodes = Nodes::new();
    let blob = pattern(1000, 0);
    let digest = sha(&blob);
    let (a, _) = nodes.peer("node-a", &[(&digest, &blob)], 4).await;
    let (b, _) = nodes.peer("node-b", &[(&digest, &blob)], 4).await;
    // The lookup says node-x is at node-a's address.
    let impostor = Holder {
        node: "node-x".to_owned(),
        address: a.address,
        zone: None,
    };
    let refused = nodes.fetcher(vec![impostor.clone()], SETTINGS);
    assert!(refused.whole(Kind::Blob, &digest).await.is_none());
    let fetcher = nodes.fetcher(vec![impostor, b], SETTINGS);
    assert_eq!(fetcher.whole(Kind::Blob, &digest).await.unwrap(), blob);
    assert_counted(
        &handle,
        &[
            r#"speculaire_peer_fetches_total{result="error",zone="none"} 2"#,
            r#"speculaire_peer_fetches_total{result="ok",zone="none"} 1"#,
        ],
    );
}

#[tokio::test]
async fn a_busy_peer_gives_its_turn_to_the_next_at_once() {
    let (handle, _guard) = recorder();
    let mut nodes = Nodes::new();
    let blob = pattern(64 << 20, 0);
    let digest = sha(&blob);
    let manifest = Bytes::from_static(br#"{"schemaVersion":2,"manifests":[]}"#);
    let manifest_digest = sha(&manifest);
    let (a, _) = nodes
        .peer(
            "node-a",
            &[(&digest, &blob), (&manifest_digest, &manifest)],
            1,
        )
        .await;
    let (b, _) = nodes.peer("node-b", &[(&digest, &blob)], 4).await;
    // A body larger than loopback's buffers holds node-a's one upload while it is not read.
    let busy = nodes.fetcher(vec![a.clone()], SETTINGS);
    let held = busy.download(Kind::Blob, &digest, None).await.unwrap();
    let fetcher = nodes.fetcher(vec![a, b], SETTINGS);
    let download = fetcher.download(Kind::Blob, &digest, None).await.unwrap();
    assert_eq!(
        download.current.as_ref().unwrap().attempt.holder().node,
        "node-b"
    );
    // A manifest takes no upload (D100): it is asked for as one.
    let got = busy.whole(Kind::Manifest, &manifest_digest).await.unwrap();
    assert_eq!(got, manifest);
    drop((held, download));
    // node-b was asked when node-a answered 503: the fetcher does not hedge.
    assert_counted(
        &handle,
        &[r#"speculaire_peer_fetches_total{result="busy",zone="none"} 1"#],
    );
}

#[tokio::test(start_paused = true)]
async fn a_denied_peer_is_allowed_again_once_deny_ttl_has_passed() {
    let deny_ttl = Duration::from_secs(600);
    let fetcher = Fetcher::new(Settings {
        deny_ttl,
        ..SETTINGS
    });
    let deny = |node: &str| {
        let holder = Holder {
            node: node.to_owned(),
            address: SocketAddr::new(IP, 1),
            zone: None,
        };
        fetcher
            .0
            .deny(&[holder], &sha(b"wrong"), super::Denial::Digest);
    };
    deny("node-a");
    tokio::time::advance(Duration::from_secs(1)).await;
    deny("node-b");
    tokio::time::advance(Duration::from_secs(598)).await;
    assert!(!fetcher.0.allowed("node-a"));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(fetcher.0.allowed("node-a"));
    // Forgotten at the next denial once over, not only ignored; one not over is kept.
    deny("node-c");
    let denied = fetcher.0.denied.lock().unwrap();
    assert!(!denied.contains_key("node-a"));
    assert!(denied.contains_key("node-b"));
}

#[test]
fn a_deny_ttl_past_the_clocks_range_denies() {
    // A duration reads up to `i64::MAX` seconds (D138); `Instant` and `SystemTime` hold fewer.
    let fetcher = Fetcher::new(Settings {
        deny_ttl: Duration::MAX,
        ..SETTINGS
    });
    let holder = Holder {
        node: "node-a".to_owned(),
        address: SocketAddr::new(IP, 1),
        zone: None,
    };
    fetcher
        .0
        .deny(&[holder], &sha(b"wrong"), super::Denial::Digest);
    assert!(!fetcher.0.allowed("node-a"));
    // The longest denial ends 100 years from now, a date RFC 3339 prints as itself.
    let year = |text: String| text.get(..4).and_then(|y| y.parse::<u64>().ok()).unwrap();
    let now = year(speculaire_time::rfc3339(SystemTime::now()).to_string());
    let end = year(end_of_denial(DENY_MAX).to_string());
    assert!((now + 99..=now + 100).contains(&end), "{end}");
}

#[test]
fn a_denial_prints_its_end() {
    let ttl = Duration::from_secs(600);
    let first = speculaire_time::rfc3339(SystemTime::now() + ttl).to_string();
    let end = end_of_denial(ttl).to_string();
    let last = speculaire_time::rfc3339(SystemTime::now() + ttl).to_string();
    // RFC 3339 times of the same width sort as they follow.
    assert!(first <= end && end <= last, "{first} {end} {last}");
}

#[tokio::test]
async fn a_body_cut_short_resumes_from_the_next_peer_where_it_stopped() {
    let (handle, _guard) = recorder();
    let mut nodes = Nodes::new();
    let blob = pattern(SIZE, 0);
    let digest = sha(&blob);
    let (a, _) = nodes.peer("node-a", &[(&digest, &blob)], 4).await;
    let (b, _) = nodes.peer("node-b", &[(&digest, &blob)], 4).await;
    let cut = behind(&a, Fault::Cut(SIZE / 4)).await;
    let fetcher = nodes.fetcher(vec![cut, b], SETTINGS);
    assert_eq!(fetcher.whole(Kind::Blob, &digest).await.unwrap(), blob);
    assert_counted(
        &handle,
        &[
            r#"speculaire_peer_fetches_total{result="error",zone="none"} 1"#,
            r#"speculaire_peer_fetches_total{result="ok",zone="none"} 1"#,
        ],
    );
}

#[tokio::test]
async fn a_body_that_stalls_resumes_from_the_next_peer_after_the_stall_timeout() {
    let (handle, _guard) = recorder();
    let mut nodes = Nodes::new();
    let blob = pattern(SIZE, 0);
    let digest = sha(&blob);
    let (a, _) = nodes.peer("node-a", &[(&digest, &blob)], 4).await;
    let (b, _) = nodes.peer("node-b", &[(&digest, &blob)], 4).await;
    let stalled = behind(&a, Fault::Stall(SIZE / 4)).await;
    let stall_timeout = Duration::from_millis(300);
    let fetcher = nodes.fetcher(
        vec![stalled, b],
        Settings {
            stall_timeout,
            ..SETTINGS
        },
    );
    let start = Instant::now();
    assert_eq!(fetcher.whole(Kind::Blob, &digest).await.unwrap(), blob);
    assert!(start.elapsed() >= stall_timeout);
    assert_counted(
        &handle,
        &[
            r#"speculaire_peer_fetches_total{result="timeout",zone="none"} 1"#,
            r#"speculaire_peer_fetches_total{result="ok",zone="none"} 1"#,
        ],
    );
}

/// A peer API that sends the first 64 KiB of the blob at once, then a byte every 200 ms: never silent for long.
struct Dripper(Bytes);

impl crate::serve::Api for Dripper {
    fn answer(
        &self,
        _: &Request<Incoming>,
    ) -> impl Future<Output = http::Response<crate::pulls::Body>> + Send {
        let first = self.0.slice(..64 * 1024);
        let rest = self.0.slice(64 * 1024..);
        let drip = futures_util::stream::unfold(rest, |rest| async move {
            if rest.is_empty() {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            Some((
                Ok(hyper::body::Frame::data(rest.slice(..1))),
                rest.slice(1..),
            ))
        });
        let frames = futures_util::stream::once(std::future::ready(Ok::<_, io::Error>(
            hyper::body::Frame::data(first),
        )))
        .chain(drip);
        let response = http::Response::builder()
            .header(CONTENT_LENGTH, self.0.len())
            .body(http_body_util::StreamBody::new(frames).boxed_unsync())
            .unwrap();
        std::future::ready(response)
    }
}

/// A peer that keeps a body alive below [`FLOOR`] per `peer.stall_timeout` stalls, and the next peer resumes it (D306).
#[tokio::test]
async fn a_body_slower_than_the_floor_resumes_from_the_next_peer() {
    let (handle, _guard) = recorder();
    let mut nodes = Nodes::new();
    let blob = pattern(SIZE, 0);
    let digest = sha(&blob);
    let listener = TcpListener::bind((IP, 0)).await.unwrap();
    let drip = Holder {
        node: "node-a".to_owned(),
        address: listener.local_addr().unwrap(),
        zone: None,
    };
    let credentials = nodes.credentials(&drip.node);
    let tls = Arc::new(credentials.server());
    tokio::spawn(crate::serve::listen(
        listener,
        move || Arc::clone(&tls),
        Arc::new(Dripper(blob.clone())),
        credentials.reloads(),
        std::future::pending(),
    ));
    let (b, _) = nodes.peer("node-b", &[(&digest, &blob)], 4).await;
    let fetcher = nodes.fetcher(
        vec![drip, b],
        Settings {
            stall_timeout: Duration::from_millis(300),
            ..SETTINGS
        },
    );
    let start = Instant::now();
    assert_eq!(fetcher.whole(Kind::Blob, &digest).await.unwrap(), blob);
    // Two windows at most: the first brought 64 KiB at once, the second a few bytes.
    assert!(start.elapsed() < Duration::from_secs(5));
    // A slow peer is not denied: it sent no wrong byte.
    assert!(fetcher.0.allowed("node-a"));
    assert_counted(
        &handle,
        &[
            r#"speculaire_peer_fetches_total{result="timeout",zone="none"} 1"#,
            r#"speculaire_peer_fetches_total{result="ok",zone="none"} 1"#,
        ],
    );
}

/// A window that has brought [`FLOOR`] times silence alone and ends at `peer.stall_timeout`; one that has not leaves
/// the next read what is left of it.
#[test]
fn a_window_ends_once_it_has_brought_the_floor() {
    let stall = Duration::from_millis(300);
    let ms = Duration::from_millis;
    let mut pace = Pace::default();
    assert_eq!(pace.allowance(stall), stall);
    pace.count(ms(100), 1, stall);
    assert_eq!(pace.allowance(stall), ms(200));
    pace.count(ms(100), FLOOR, stall);
    assert_eq!(pace.allowance(stall), stall);
    // The window has brought the floor: its end starts the next.
    pace.count(ms(100), 0, stall);
    assert_eq!(pace, Pace::default());
    pace.count(ms(350), FLOOR - 1, stall);
    assert_eq!(pace.allowance(stall), Duration::ZERO);
    // The floor is 64 KiB: half of it is too slow.
    let mut pace = Pace::default();
    pace.count(ms(350), 32 * 1024, stall);
    assert_eq!(pace.allowance(stall), Duration::ZERO);
}

/// A peer whose size is not the one a manifest gives is denied, and the next peer serves (D306).
#[tokio::test]
async fn a_peer_that_says_another_size_than_the_manifest_is_denied() {
    use futures_util::TryStreamExt as _;
    let mut nodes = Nodes::new();
    let blob = pattern(SIZE, 0);
    let digest = sha(&blob);
    let (a, _) = nodes
        .peer("node-a", &[(&digest, &pattern(SIZE * 2, 1))], 4)
        .await;
    let (b, _) = nodes.peer("node-b", &[(&digest, &blob)], 4).await;
    let fetcher = nodes.fetcher(vec![a, b], SETTINGS);
    let described = Some(blob.len() as u64);
    let download = fetcher
        .download(Kind::Blob, &digest, described)
        .await
        .unwrap();
    assert_eq!(download.size(), blob.len() as u64);
    assert!(!fetcher.0.allowed("node-a"));
    let chunks: Vec<Bytes> = download.checked::<io::Error>().try_collect().await.unwrap();
    assert_eq!(chunks.concat(), blob);
}

#[tokio::test]
async fn a_peer_slow_to_answer_is_hedged_and_the_first_good_answer_wins() {
    let (handle, _guard) = recorder();
    let mut nodes = Nodes::new();
    let blob = pattern(1000, 0);
    let digest = sha(&blob);
    let (a, _) = nodes.peer("node-a", &[(&digest, &blob)], 4).await;
    let (b, _) = nodes.peer("node-b", &[(&digest, &blob)], 4).await;
    let late = behind(&a, Fault::Late(Duration::from_secs(2))).await;
    let fetcher = nodes.hedging_fetcher(vec![late, b], SETTINGS);
    let download = fetcher.download(Kind::Blob, &digest, None).await.unwrap();
    assert_eq!(
        download.current.as_ref().unwrap().attempt.holder().node,
        "node-b"
    );
    // The loser waits to resume the body, should the winner fail.
    assert_eq!(download.waiting.len(), 1);
    assert_counted(&handle, &["speculaire_peer_hedges_total 1"]);
}

#[tokio::test]
async fn a_hedge_that_wins_is_timed_from_its_own_request() {
    let mut nodes = Nodes::new();
    let blob = pattern(1000, 0);
    let digest = sha(&blob);
    let (a, _) = nodes.peer("node-a", &[(&digest, &blob)], 4).await;
    let (b, _) = nodes.peer("node-b", &[(&digest, &blob)], 4).await;
    let late = behind(&a, Fault::Late(Duration::from_secs(4))).await;
    let fetcher = nodes.hedging_fetcher(vec![late, b], SETTINGS);
    // The hedge starts after 1 s, which leaves its handshake that long.
    let delay = Duration::from_secs(1);
    fetcher.0.answered(delay);
    let download = fetcher.download(Kind::Blob, &digest, None).await.unwrap();
    assert_eq!(
        download.current.as_ref().unwrap().attempt.holder().node,
        "node-b"
    );
    let took = *lock(&fetcher.0.times).back().unwrap();
    assert!(took < delay, "{took:?}");
}

/// Peers `node-a1` and `node-a2` in zone `a` and `node-b1` in `b`, holding `blob`, in that order; `node-a1` uploads one
/// blob at a time and is `late` to answer.
async fn zoned_holders(nodes: &mut Nodes, blob: &Bytes, late: Option<Duration>) -> Vec<Holder> {
    let digest = sha(blob);
    let mut holders = Vec::new();
    for (node, zone, uploads) in [
        ("node-a1", "a", 1),
        ("node-a2", "a", 4),
        ("node-b1", "b", 4),
    ] {
        let (holder, _) = nodes.peer(node, &[(&digest, blob)], uploads).await;
        holders.push(in_zone(&holder, zone));
    }
    if let Some(late) = late {
        holders[0] = behind(&holders[0], Fault::Late(late)).await;
    }
    holders
}

/// The node `download` reads from, and the nodes waiting to resume it, in the order they would be asked.
fn turns(download: &Download) -> (&str, Vec<&str>) {
    let current = download.current.as_ref().unwrap().attempt.holder();
    let waiting = download
        .waiting
        .iter()
        .map(|ranked| ranked.holder.node.as_str());
    (current.node.as_str(), waiting.collect())
}

#[tokio::test]
async fn holders_are_asked_in_the_lookups_order_the_agents_zone_first() {
    let mut nodes = Nodes::new();
    nodes.zone = Some("a".parse().unwrap());
    let blob = pattern(1000, 0);
    let holders = zoned_holders(&mut nodes, &blob, None).await;
    let fetcher = nodes.fetcher(holders, SETTINGS);
    let download = fetcher
        .download(Kind::Blob, &sha(&blob), None)
        .await
        .unwrap();
    assert_eq!(turns(&download), ("node-a1", vec!["node-a2", "node-b1"]));
}

#[tokio::test]
async fn a_busy_holder_gives_its_turn_to_the_next_of_its_zone() {
    let mut nodes = Nodes::new();
    nodes.zone = Some("a".parse().unwrap());
    let blob = pattern(64 << 20, 0);
    let digest = sha(&blob);
    let holders = zoned_holders(&mut nodes, &blob, None).await;
    // A body larger than loopback's buffers holds node-a1's one upload while it is not read: it answers 503.
    let busy = nodes.fetcher(holders[..1].to_vec(), SETTINGS);
    let held = busy.download(Kind::Blob, &digest, None).await.unwrap();
    let fetcher = nodes.fetcher(holders, SETTINGS);
    let download = fetcher.download(Kind::Blob, &digest, None).await.unwrap();
    assert_eq!(turns(&download), ("node-a2", vec!["node-b1"]));
    drop(held);
}

#[tokio::test]
async fn a_hedge_asks_the_next_of_the_zone_and_its_loser_resumes_before_other_zones() {
    let (handle, _guard) = recorder();
    let mut nodes = Nodes::new();
    nodes.zone = Some("a".parse().unwrap());
    let blob = pattern(1000, 0);
    let holders = zoned_holders(&mut nodes, &blob, Some(Duration::from_secs(2))).await;
    let fetcher = nodes.hedging_fetcher(holders, SETTINGS);
    // Answer times that make one hedge at the 50 ms floor, and the others after the test.
    for took in [Duration::from_millis(1); 210]
        .into_iter()
        .chain([Duration::from_secs(3600); SAMPLES - 210])
    {
        fetcher.0.answered(took);
    }
    let download = fetcher
        .download(Kind::Blob, &sha(&blob), None)
        .await
        .unwrap();
    assert_eq!(turns(&download), ("node-a2", vec!["node-a1", "node-b1"]));
    assert_counted(&handle, &["speculaire_peer_hedges_total 1"]);
}

#[tokio::test]
async fn fetches_and_their_blob_bytes_count_by_the_holders_zone() {
    let (handle, _guard) = recorder();
    let mut nodes = Nodes::new();
    nodes.zone = Some("a".parse().unwrap());
    let (near, far) = (pattern(1000, 0), pattern(3000, 1));
    let manifest = Bytes::from_static(br#"{"schemaVersion":2,"manifests":[]}"#);
    let (near_digest, far_digest, manifest_digest) = (sha(&near), sha(&far), sha(&manifest));
    let (a, _) = nodes
        .peer(
            "node-a",
            &[(&near_digest, &near), (&manifest_digest, &manifest)],
            4,
        )
        .await;
    let (b, _) = nodes.peer("node-b", &[(&far_digest, &far)], 4).await;
    let fetcher = nodes.fetcher(vec![in_zone(&a, "a"), in_zone(&b, "b")], SETTINGS);
    for digest in [&near_digest, &far_digest] {
        assert!(fetcher.whole(Kind::Blob, digest).await.is_some());
    }
    assert!(
        fetcher
            .whole(Kind::Manifest, &manifest_digest)
            .await
            .is_some()
    );
    assert_counted(
        &handle,
        &[
            r#"speculaire_peer_fetches_total{result="ok",zone="same"} 2"#,
            // node-a lacks the far blob: it answered 404.
            r#"speculaire_peer_fetches_total{result="error",zone="same"} 1"#,
            r#"speculaire_peer_fetches_total{result="ok",zone="other"} 1"#,
            r#"speculaire_peer_fetch_seconds_count{result="ok",zone="other"} 1"#,
            // The manifest's bytes are not a blob's.
            r#"speculaire_peer_fetch_bytes_total{zone="same"} 1000"#,
            r#"speculaire_peer_fetch_bytes_total{zone="other"} 3000"#,
            r#"speculaire_peer_fetch_bytes_total{zone="none"} 0"#,
        ],
    );
}

#[tokio::test]
async fn an_agent_without_a_zone_counts_its_fetches_in_none() {
    let (handle, _guard) = recorder();
    let mut nodes = Nodes::new();
    let blob = pattern(1000, 0);
    let digest = sha(&blob);
    let (a, _) = nodes.peer("node-a", &[(&digest, &blob)], 4).await;
    let fetcher = nodes.fetcher(vec![in_zone(&a, "a")], SETTINGS);
    assert!(fetcher.whole(Kind::Blob, &digest).await.is_some());
    assert_counted(
        &handle,
        &[
            r#"speculaire_peer_fetches_total{result="ok",zone="none"} 1"#,
            r#"speculaire_peer_fetches_total{result="ok",zone="same"} 0"#,
            r#"speculaire_peer_fetch_bytes_total{zone="none"} 1000"#,
        ],
    );
}

#[tokio::test]
async fn a_peer_that_sends_another_blob_is_denied_and_the_next_round_skips_it() {
    let (handle, _guard) = recorder();
    let mut nodes = Nodes::new();
    let blob = pattern(SIZE, 0);
    let digest = sha(&blob);
    let (a, _) = nodes
        .peer("node-a", &[(&digest, &pattern(SIZE, 1))], 4)
        .await;
    let (b, _) = nodes.peer("node-b", &[(&digest, &blob)], 4).await;
    let fetcher = nodes.fetcher(vec![a, b], SETTINGS);
    assert_eq!(fetcher.whole(Kind::Blob, &digest).await.unwrap(), blob);
    assert!(!fetcher.0.allowed("node-a"));
    assert!(fetcher.0.allowed("node-b"));
    assert_counted(
        &handle,
        &[
            r#"speculaire_peer_fetches_total{result="digest_mismatch",zone="none"} 1"#,
            r#"speculaire_peer_fetches_total{result="ok",zone="none"} 1"#,
        ],
    );
    // The fetch is over: the clock jumps the denial, which a loaded host's fetch of the next round could outlast.
    tokio::time::pause();
    tokio::time::advance(SETTINGS.deny_ttl).await;
    assert!(fetcher.0.allowed("node-a"));
}

#[tokio::test]
async fn every_peer_that_sent_part_of_a_wrong_blob_is_denied() {
    let mut nodes = Nodes::new();
    let blob = pattern(SIZE, 0);
    let digest = sha(&blob);
    let (a, _) = nodes.peer("node-a", &[(&digest, &blob)], 4).await;
    let (b, _) = nodes
        .peer("node-b", &[(&digest, &pattern(SIZE, 1))], 4)
        .await;
    let cut = behind(&a, Fault::Cut(SIZE / 4)).await;
    let fetcher = nodes.fetcher(vec![cut, b], SETTINGS);
    // Every holder is denied after the first round: none is left for the next.
    assert!(fetcher.whole(Kind::Blob, &digest).await.is_none());
    assert!(!fetcher.0.allowed("node-a"));
    assert!(!fetcher.0.allowed("node-b"));
}

#[tokio::test]
async fn a_live_stall_timeout_applies_to_the_next_fetch() {
    let mut nodes = Nodes::new();
    let blob = pattern(SIZE, 0);
    let digest = sha(&blob);
    let (a, _) = nodes.peer("node-a", &[(&digest, &blob)], 4).await;
    let stalled = behind(&a, Fault::Stall(SIZE / 4)).await;
    let fetcher = nodes.fetcher(vec![stalled], SETTINGS);
    fetcher.set(Settings {
        stall_timeout: Duration::from_millis(100),
        ..SETTINGS
    });
    let got = tokio::time::timeout(Duration::from_secs(2), fetcher.whole(Kind::Blob, &digest))
        .await
        .expect("the reloaded stall timeout");
    assert!(got.is_none());
}

#[test]
fn hedges_wait_for_the_80th_85th_and_90th_percentiles_of_answer_times_at_least_50_ms() {
    let fetcher = Fetcher::new(SETTINGS);
    assert_eq!(fetcher.0.hedge_delays(), [HEDGE_FLOOR; 3]);
    for millis in (1..=100).rev() {
        fetcher.0.answered(Duration::from_millis(millis));
    }
    assert_eq!(
        fetcher.0.hedge_delays(),
        [80, 85, 90].map(Duration::from_millis)
    );
    for _ in 0..SAMPLES {
        fetcher.0.answered(Duration::from_millis(1));
    }
    assert_eq!(fetcher.0.hedge_delays(), [HEDGE_FLOOR; 3]);
}

fn head(status: StatusCode, headers: &[(&str, &str)]) -> (StatusCode, HeaderMap) {
    let headers = headers
        .iter()
        .map(|(name, value)| {
            (
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            )
        })
        .collect();
    (status, headers)
}

/// Numbers of a head: small ones, which meet, and the largest, which overflow.
fn number() -> impl Strategy<Value = u64> {
    prop_oneof![0..4_u64, u64::MAX - 1..=u64::MAX]
}

proptest! {
    /// A head gives the size only for the content from `offset` to the end: a `200` of it all, or a `206` of
    /// `first-last/size` where `offset == first <= last < size == last + 1`, its body that long. Each field is the one
    /// that fits or any number.
    #[test]
    fn a_head_gives_the_size_only_for_the_content_from_the_offset(
        status in prop::sample::select(&[
            StatusCode::OK,
            StatusCode::PARTIAL_CONTENT,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::NOT_FOUND,
        ][..]),
        offset in number(),
        size in number(),
        fits in any::<[bool; 3]>(),
        numbers in [number(), number(), number()],
    ) {
        let [first, last, length] = numbers;
        let first = if fits[0] { offset } else { first };
        let last = if fits[1] { size.wrapping_sub(1) } else { last };
        let length = if fits[2] { last.wrapping_sub(first).wrapping_add(1) } else { length };
        let (length_text, range) = (length.to_string(), format!("bytes {first}-{last}/{size}"));
        let (status, headers) = head(status, &[("content-length", &length_text), ("content-range", &range)]);
        let (first, last, size_wide, length_wide) = (u128::from(first), u128::from(last), u128::from(size), u128::from(length));
        let expected = match status {
            StatusCode::SERVICE_UNAVAILABLE => Err(Fetched::Busy),
            StatusCode::OK if offset == 0 => Ok(length),
            StatusCode::PARTIAL_CONTENT
                if offset > 0
                    && first == u128::from(offset)
                    && first <= last
                    && last + 1 == size_wide
                    && length_wide == last - first + 1 =>
            {
                Ok(size)
            }
            _ => Err(Fetched::Error),
        };
        prop_assert_eq!(read_head(status, &headers, offset), expected, "{} {:?} from {}", status, headers, offset);
    }
}

/// What a head's numbers alone do not show: how they are written.
#[test]
fn a_head_written_otherwise_gives_no_size() {
    let partial = StatusCode::PARTIAL_CONTENT;
    for (status, headers, offset) in [
        (StatusCode::OK, vec![], 0),
        (StatusCode::OK, vec![("content-length", "+10")], 0),
        (StatusCode::OK, vec![("content-length", "-1")], 0),
        // #495: a range past its own end.
        (
            partial,
            vec![("content-length", "1"), ("content-range", "bytes 10-5/6")],
            10,
        ),
        // A range that ends before it starts, which RFC 9110 makes invalid, even empty at the end.
        (
            partial,
            vec![("content-length", "0"), ("content-range", "bytes 5-4/5")],
            5,
        ),
        (
            partial,
            vec![("content-length", "5"), ("content-range", "bytes 5-9/*")],
            5,
        ),
        (
            partial,
            vec![("content-length", "5"), ("content-range", "5-9/10")],
            5,
        ),
        (partial, vec![("content-length", "5")], 5),
    ] {
        let (status, headers) = head(status, &headers);
        assert_eq!(
            read_head(status, &headers, offset),
            Err(Fetched::Error),
            "{status} {headers:?} from {offset}"
        );
    }
}
