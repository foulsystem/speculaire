// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The mirror over real TLS, against content held in memory.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use http_body_util::Empty;
use hyper::client::conn::http1::SendRequest;
use hyper::{HeaderMap, Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use secrecy::ExposeSecret as _;
use speculaire_pki::mirror::{Mirror, Part};
use speculaire_runtime::content::Content;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

use super::*;
use crate::pulls::{Answer as Answer_, Local, Pull, Pulls, Refusal};
use crate::request::Kind;

const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

struct Fake(HashMap<Digest, Bytes>);

impl Content for Fake {
    fn open(&self, digest: &Digest) -> impl Future<Output = Result<Option<Blob>, Error>> + Send {
        std::future::ready(Ok(self.0.get(digest).cloned().map(Blob::from_bytes)))
    }
}

struct Failing;

impl Content for Failing {
    fn open(&self, _: &Digest) -> impl Future<Output = Result<Option<Blob>, Error>> + Send {
        std::future::ready(Err(Error::Io(io::Error::other("disk on fire"))))
    }
}

fn digest_of(seed: u8) -> Digest {
    Digest::parse(&format!("sha256:{}", format!("{seed:02x}").repeat(32))).unwrap()
}

fn pattern(len: usize) -> Bytes {
    Bytes::from(
        (0..len)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect::<Vec<_>>(),
    )
}

struct Server {
    address: SocketAddr,
    directory: tempfile::TempDir,
    mirror: Mirror,
    fetched: mpsc::UnboundedReceiver<Fetched>,
    serving: watch::Receiver<Serving>,
    stop: oneshot::Sender<()>,
    served: tokio::task::JoinHandle<()>,
}

fn write_files(dir: &Path, mirror: &Mirror) {
    for part in Part::ALL {
        std::fs::write(
            dir.join(part.file_name()),
            mirror.contents(part).expose_secret(),
        )
        .unwrap();
    }
}

/// Unlinked, the fetcher fetches nothing: these tests are of what the node holds.
fn unlinked() -> crate::fetch::Fetcher {
    crate::fetch::Fetcher::new(crate::fetch::Settings {
        stall_timeout: std::time::Duration::from_secs(5),
        deny_ttl: std::time::Duration::from_secs(600),
        resolve_tags: true,
    })
}

async fn start<C: Content>(content: C) -> Server {
    start_pulls(Local::new(
        content,
        unlinked(),
        crate::clearance::tests::open().await,
    ))
    .await
}

async fn start_pulls<P: Pulls>(pulls: P) -> Server {
    let directory = tempfile::tempdir().unwrap();
    let mirror = Mirror::generate(IP, SystemTime::now()).unwrap();
    write_files(directory.path(), &mirror);
    let tls = Arc::new(Tls::load(directory.path()).unwrap());
    let listener = TcpListener::bind((IP, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let (fetching, fetched) = mpsc::unbounded_channel();
    let (open, serving) = watch::channel(Serving::default());
    let served = tokio::spawn(serve(
        listener,
        tls,
        Arc::new(pulls),
        fetching,
        open,
        async {
            // An error means the sender went with the test: stop too.
            let _ = stopped.await;
        },
    ));
    Server {
        address,
        directory,
        mirror,
        fetched,
        serving,
        stop,
        served,
    }
}

/// A client that trusts the CA of `trusting`, and presents the client certificate of `presenting` when there is one.
fn client_config(trusting: &Mirror, presenting: Option<&Mirror>) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(trusting.ca().as_bytes()) {
        roots.add(der.unwrap()).unwrap();
    }
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let config = match presenting {
        Some(mirror) => {
            let pem = mirror.contents(Part::Client);
            let chain = CertificateDer::pem_slice_iter(pem.expose_secret().as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
            let key = PrivateKeyDer::from_pem_slice(pem.expose_secret().as_bytes()).unwrap();
            builder.with_client_auth_cert(chain, key).unwrap()
        }
        None => builder.with_no_client_auth(),
    };
    Arc::new(config)
}

async fn connect(
    address: SocketAddr,
    config: Arc<ClientConfig>,
) -> io::Result<SendRequest<Empty<Bytes>>> {
    let tcp = TcpStream::connect(address).await?;
    let tls = TlsConnector::from(config)
        .connect(ServerName::IpAddress(IP.into()), tcp)
        .await?;
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(io::Error::other)?;
    tokio::spawn(connection);
    Ok(sender)
}

async fn client(server: &Server) -> SendRequest<Empty<Bytes>> {
    connect(
        server.address,
        client_config(&server.mirror, Some(&server.mirror)),
    )
    .await
    .unwrap()
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

async fn ask(
    sender: &mut SendRequest<Empty<Bytes>>,
    method: Method,
    path: &str,
    range: Option<&str>,
) -> Answer {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "mirror");
    if let Some(range) = range {
        request = request.header("range", range);
    }
    let response = sender
        .send_request(request.body(Empty::new()).unwrap())
        .await
        .unwrap();
    let (parts, body) = response.into_parts();
    Answer {
        status: parts.status,
        headers: parts.headers,
        body: body.collect().await.unwrap().to_bytes(),
    }
}

async fn get(sender: &mut SendRequest<Empty<Bytes>>, path: &str) -> Answer {
    ask(sender, Method::GET, path, None).await
}

fn header<'a>(answer: &'a Answer, name: &str) -> &'a str {
    answer
        .headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

fn blob_path(digest: &Digest) -> String {
    format!("/v2/library/busybox/blobs/{digest}?ns=docker.io")
}

fn manifest_path(digest: &Digest) -> String {
    format!("/v2/library/busybox/manifests/{digest}?ns=docker.io")
}

#[tokio::test]
async fn the_ping_answers_200_to_a_client_with_the_certificate() {
    let server = start(Fake(HashMap::new())).await;
    let mut sender = client(&server).await;
    let answer = get(&mut sender, "/v2/").await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        header(&answer, "docker-distribution-api-version"),
        "registry/2.0"
    );
    assert_eq!(answer.body, "{}");
    assert_eq!(
        ask(&mut sender, Method::HEAD, "/v2/", None).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_blob_is_served_whole_by_get_and_described_by_head_at_any_size() {
    // Around the read size, and large enough for the socket to fill: the response must arrive whole each time
    // (tokio-rustls can return from a write with the tail buffered; D67, Measured).
    let sizes = [
        0,
        1,
        100,
        256 * 1024 - 1,
        256 * 1024,
        256 * 1024 + 1,
        5 * 1024 * 1024,
    ];
    let held: HashMap<Digest, Bytes> = sizes
        .iter()
        .enumerate()
        .map(|(i, size)| (digest_of(u8::try_from(i).unwrap()), pattern(*size)))
        .collect();
    let server = start(Fake(held.clone())).await;
    let mut sender = client(&server).await;
    for (digest, bytes) in &held {
        let answer = get(&mut sender, &blob_path(digest)).await;
        assert_eq!(answer.status, StatusCode::OK, "{} bytes", bytes.len());
        assert_eq!(answer.body, *bytes, "{} bytes", bytes.len());
        assert_eq!(header(&answer, "content-length"), bytes.len().to_string());
        assert_eq!(header(&answer, "content-type"), "application/octet-stream");
        assert_eq!(header(&answer, "docker-content-digest"), digest.to_string());
        assert_eq!(header(&answer, "accept-ranges"), "bytes");
        let headed = ask(&mut sender, Method::HEAD, &blob_path(digest), None).await;
        assert_eq!(headed.status, StatusCode::OK);
        assert_eq!(header(&headed, "content-length"), bytes.len().to_string());
        assert_eq!(headed.body, "");
    }
}

#[tokio::test]
async fn ranges_give_partial_content_and_ranges_past_the_end_give_416() {
    let digest = digest_of(1);
    let bytes = pattern(2048);
    let server = start(Fake(HashMap::from([(digest.clone(), bytes.clone())]))).await;
    let mut sender = client(&server).await;
    let path = blob_path(&digest);
    for (range, first, last) in [
        ("bytes=500-1499", 500, 1499),
        ("bytes=500-", 500, 2047),
        ("bytes=-500", 1548, 2047),
        ("bytes=2000-5000", 2000, 2047),
        ("bytes=0-0", 0, 0),
    ] {
        let answer = ask(&mut sender, Method::GET, &path, Some(range)).await;
        assert_eq!(answer.status, StatusCode::PARTIAL_CONTENT, "{range}");
        assert_eq!(
            header(&answer, "content-range"),
            format!("bytes {first}-{last}/2048"),
            "{range}"
        );
        assert_eq!(answer.body, bytes.slice(first..=last), "{range}");
        assert_eq!(
            header(&answer, "content-length"),
            (last - first + 1).to_string()
        );
    }
    for range in ["bytes=500-0", "bytes=5000-10000", "bytes=2048-"] {
        let answer = ask(&mut sender, Method::GET, &path, Some(range)).await;
        assert_eq!(answer.status, StatusCode::RANGE_NOT_SATISFIABLE, "{range}");
        assert_eq!(header(&answer, "content-range"), "bytes */2048", "{range}");
        assert_eq!(answer.body, "");
    }
    // Ignored: the whole blob. A HEAD takes no range.
    for range in ["bytes=0-1,5-6", "items=1-2", "garbage"] {
        let answer = ask(&mut sender, Method::GET, &path, Some(range)).await;
        assert_eq!(
            (answer.status, answer.body.len()),
            (StatusCode::OK, 2048),
            "{range}"
        );
    }
    let head = ask(&mut sender, Method::HEAD, &path, Some("bytes=0-9")).await;
    assert_eq!(
        (head.status, header(&head, "content-length")),
        (StatusCode::OK, "2048")
    );
}

#[tokio::test]
async fn a_manifest_is_served_with_the_media_type_it_names_or_its_shape_implies() {
    let index = Bytes::from_static(br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}"#);
    let docker = Bytes::from_static(br#"{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json","layers":[]}"#);
    let unnamed_index = Bytes::from_static(br#"{"schemaVersion":2,"manifests":[]}"#);
    let unnamed_image = Bytes::from_static(br#"{"schemaVersion":2,"config":{},"layers":[]}"#);
    let layer = pattern(1000);
    // A manifest padded with spaces to a size: one of 2 MiB and one of exactly the limit are served, one byte more is not.
    let padded = |len: usize| {
        let mut bytes = br#"{"layers":[]}"#.to_vec();
        bytes.resize(len, b' ');
        Bytes::from(bytes)
    };
    let limit = usize::try_from(speculaire_oci::manifest::MAX_SIZE).unwrap();
    let all = [
        (index, "application/vnd.oci.image.index.v1+json"),
        (
            docker,
            "application/vnd.docker.distribution.manifest.v2+json",
        ),
        (unnamed_index, "application/vnd.oci.image.index.v1+json"),
        (unnamed_image, "application/vnd.oci.image.manifest.v1+json"),
        (
            Bytes::from_static(br#"{"config":{}}"#),
            "application/vnd.oci.image.manifest.v1+json",
        ),
        (
            Bytes::from_static(br#"{"layers":[]}"#),
            "application/vnd.oci.image.manifest.v1+json",
        ),
        (
            padded(2 * 1024 * 1024),
            "application/vnd.oci.image.manifest.v1+json",
        ),
        (padded(limit), "application/vnd.oci.image.manifest.v1+json"),
    ];
    let mut held = HashMap::new();
    for (i, (bytes, _)) in all.iter().enumerate() {
        held.insert(digest_of(u8::try_from(i).unwrap()), bytes.clone());
    }
    held.insert(digest_of(10), layer);
    held.insert(digest_of(11), padded(limit + 1));
    let server = start(Fake(held)).await;
    let mut sender = client(&server).await;
    for (i, (bytes, media_type)) in all.iter().enumerate() {
        let digest = digest_of(u8::try_from(i).unwrap());
        let answer = get(&mut sender, &manifest_path(&digest)).await;
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(header(&answer, "content-type"), *media_type);
        assert_eq!(header(&answer, "docker-content-digest"), digest.to_string());
        assert_eq!(answer.body, *bytes);
        let headed = ask(&mut sender, Method::HEAD, &manifest_path(&digest), None).await;
        assert_eq!(header(&headed, "content-length"), bytes.len().to_string());
        assert_eq!(headed.body, "");
    }
    // Not a manifest, and too large to be one: a miss.
    for seed in [10, 11] {
        let answer = get(&mut sender, &manifest_path(&digest_of(seed))).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{seed}");
    }
}

#[tokio::test]
async fn a_manifest_the_node_holds_is_a_404_when_the_node_could_not_pull_it_itself_and_its_blobs_are_served()
 {
    let (manifest, blob) = (digest_of(1), digest_of(2));
    let held = HashMap::from([
        (manifest.clone(), Bytes::from_static(br#"{"layers":[]}"#)),
        (blob.clone(), pattern(10)),
    ]);
    let server = start_pulls(Local::new(
        Fake(held),
        unlinked(),
        crate::clearance::tests::closed(),
    ))
    .await;
    let mut sender = client(&server).await;
    for method in [Method::GET, Method::HEAD] {
        let answer = ask(&mut sender, method.clone(), &manifest_path(&manifest), None).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{method}");
    }
    assert_eq!(
        get(&mut sender, &blob_path(&blob)).await.status,
        StatusCode::OK
    );
    // Without `ns`, no runtime asks: served.
    let answer = get(
        &mut sender,
        &format!("/v2/library/busybox/manifests/{manifest}"),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn everything_the_mirror_does_not_serve_is_a_fast_404_and_never_a_401_408_or_429() {
    let held = digest_of(1);
    let server = start(Fake(HashMap::from([(held.clone(), pattern(10))]))).await;
    let mut sender = client(&server).await;
    let unheld = digest_of(2);
    for (method, path) in [
        (Method::GET, blob_path(&unheld)),
        (Method::GET, manifest_path(&unheld)),
        (Method::HEAD, blob_path(&unheld)),
        (
            Method::GET,
            "/v2/library/busybox/manifests/latest".to_owned(),
        ),
        (
            Method::GET,
            "/v2/library/busybox/blobs/sha256:short".to_owned(),
        ),
        (Method::GET, format!("/v2/library/busybox/referrers/{held}")),
        (Method::GET, "/v2/library/busybox/tags/list".to_owned()),
        (
            Method::POST,
            "/v2/library/busybox/blobs/uploads/".to_owned(),
        ),
        (Method::PUT, manifest_path(&held)),
        (Method::DELETE, blob_path(&held)),
        (Method::GET, "/".to_owned()),
        (Method::GET, "/metrics".to_owned()),
    ] {
        let answer = ask(&mut sender, method.clone(), &path, None).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(answer.body, "", "{method} {path}");
    }
    // The same connection still serves what is held.
    assert_eq!(
        get(&mut sender, &blob_path(&held)).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn content_that_cannot_be_read_is_a_404_too() {
    let server = start(Failing).await;
    let mut sender = client(&server).await;
    let answer = get(&mut sender, &blob_path(&digest_of(1))).await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    assert_eq!(get(&mut sender, "/v2/").await.status, StatusCode::OK);
}

/// Whether a client is refused: its handshake fails, or its first request does (TLS 1.3 reports a refused client
/// certificate after the handshake).
async fn refused(server: &Server, config: Arc<ClientConfig>) -> bool {
    match connect(server.address, config).await {
        Err(_) => true,
        Ok(mut sender) => sender
            .send_request(
                Request::get("/v2/")
                    .header("host", "mirror")
                    .body(Empty::new())
                    .unwrap(),
            )
            .await
            .is_err(),
    }
}

#[tokio::test]
async fn a_client_that_speaks_only_tls_1_2_is_refused() {
    let server = start(Fake(HashMap::new())).await;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(server.mirror.ca().as_bytes()) {
        roots.add(der.unwrap()).unwrap();
    }
    let pem = server.mirror.contents(Part::Client);
    let chain = CertificateDer::pem_slice_iter(pem.expose_secret().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(pem.expose_secret().as_bytes()).unwrap();
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .unwrap();
    assert!(refused(&server, Arc::new(config)).await);
    // The same certificates over TLS 1.3 work.
    let mut sender = client(&server).await;
    assert_eq!(get(&mut sender, "/v2/").await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_client_without_the_local_certificate_is_refused() {
    let server = start(Fake(HashMap::new())).await;
    assert!(refused(&server, client_config(&server.mirror, None)).await);
    // A certificate that another CA signed.
    let other = Mirror::generate(IP, SystemTime::now()).unwrap();
    assert!(refused(&server, client_config(&server.mirror, Some(&other))).await);
    // The server is still serving.
    let mut sender = client(&server).await;
    assert_eq!(get(&mut sender, "/v2/").await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_client_that_trusts_another_ca_does_not_trust_the_server() {
    let server = start(Fake(HashMap::new())).await;
    let other = Mirror::generate(IP, SystemTime::now()).unwrap();
    assert!(
        connect(server.address, client_config(&other, Some(&other)))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn connections_are_kept_alive_and_served_concurrently() {
    let digest = digest_of(1);
    let bytes = pattern(300_000);
    let server = start(Fake(HashMap::from([(digest.clone(), bytes.clone())]))).await;
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let mut sender = client(&server).await;
        let (path, bytes) = (blob_path(&digest), bytes.clone());
        tasks.push(tokio::spawn(async move {
            for _ in 0..3 {
                let answer = get(&mut sender, &path).await;
                assert_eq!(answer.body, bytes);
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn replaced_certificates_serve_the_next_connection() {
    let server = start(Fake(HashMap::new())).await;
    let mut old = client(&server).await;
    assert_eq!(get(&mut old, "/v2/").await.status, StatusCode::OK);
    let replacement = Mirror::generate(IP, SystemTime::now()).unwrap();
    write_files(server.directory.path(), &replacement);
    // The files are looked at once a second, when a connection comes.
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    // A connection with the new files in hand takes the new certificates, and the old client is refused.
    let mut fresh = connect(
        server.address,
        client_config(&replacement, Some(&replacement)),
    )
    .await
    .unwrap();
    assert_eq!(get(&mut fresh, "/v2/").await.status, StatusCode::OK);
    assert!(refused(&server, client_config(&server.mirror, Some(&server.mirror))).await);
    // The connection that was open keeps working.
    assert_eq!(get(&mut old, "/v2/").await.status, StatusCode::OK);
}

#[tokio::test]
async fn the_metrics_count_requests_bytes_and_times() {
    use metrics_exporter_prometheus::PrometheusBuilder;
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    // This test thread only: the other tests of the process count into the global recorder, if there is one.
    let _local = ::metrics::set_default_local_recorder(&recorder);
    crate::metrics::describe();
    let held = digest_of(1);
    let server = start(Fake(HashMap::from([(held.clone(), pattern(1000))]))).await;
    let mut sender = client(&server).await;
    assert_eq!(
        get(&mut sender, &blob_path(&held)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        get(&mut sender, &blob_path(&digest_of(2))).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get(&mut sender, "/v2/x/manifests/latest").await.status,
        StatusCode::NOT_FOUND
    );
    let text = handle.render();
    for line in [
        // Every request that found its content, or not, has a first byte; a 404 is a fall through.
        r#"speculaire_mirror_first_byte_seconds_count{kind="blob",source="local"} 1"#,
        r#"speculaire_mirror_first_byte_seconds_count{kind="blob",source="fall_through"} 1"#,
        r#"speculaire_mirror_first_byte_seconds_count{kind="manifest",source="fall_through"} 1"#,
        // A body sent to its end has a last byte.
        r#"speculaire_mirror_body_seconds_count{kind="blob",source="local"} 1"#,
        r#"speculaire_mirror_body_seconds_count{kind="blob",source="peer"} 0"#,
        r#"speculaire_mirror_requests_total{kind="blob",result="served"} 1"#,
        r#"speculaire_mirror_requests_total{kind="blob",result="fall_through"} 1"#,
        r#"speculaire_mirror_requests_total{kind="manifest",result="fall_through"} 1"#,
        r#"speculaire_mirror_requests_total{kind="referrers",result="served"} 0"#,
        r#"speculaire_mirror_bytes_total{source="local"} 1000"#,
    ] {
        assert!(text.lines().any(|l| l == line), "no `{line}` in\n{text}");
    }
}

#[tokio::test]
async fn each_pull_is_a_span_naming_its_kind_digest_source_and_result_that_closes_with_the_body() {
    let capture = crate::fetch::tests::Capture::default();
    let _installed = capture.install();
    let held = digest_of(1);
    let server = start(Fake(HashMap::from([(held.clone(), pattern(1000))]))).await;
    let mut sender = client(&server).await;
    get(&mut sender, &blob_path(&held)).await;
    get(&mut sender, &blob_path(&digest_of(2))).await;
    get(&mut sender, "/v2/x/manifests/latest").await;
    let printed = capture.printed();
    for span in [
        format!(r#"mirror request{{kind="blob" digest={held} source="local" result="served"}}: "#),
        format!(
            r#"mirror request{{kind="blob" digest={} source="fall_through" result="fall_through"}}: "#,
            digest_of(2)
        ),
        r#"mirror request{kind="manifest" source="fall_through" result="fall_through"}: "#
            .to_owned(),
    ] {
        let closed = printed
            .lines()
            .any(|line| line.contains(&span) && line.contains("close time.busy="));
        assert!(closed, "no close of `{span}` in\n{printed}");
    }
}

/// Writes down every pull it is asked, and answers a manifest with a fixed body and everything else with a miss.
struct Recording(std::sync::Mutex<Vec<String>>);

impl Pulls for Recording {
    fn pull(&self, pull: Pull<'_>) -> impl std::future::Future<Output = Answer_> + Send {
        self.0.lock().unwrap().push(format!(
            "{} {} {:?} head={} range={:?} accept={:?}",
            pull.kind.label(),
            pull.name,
            pull.reference,
            pull.head,
            pull.range,
            pull.accept
        ));
        std::future::ready(if pull.kind == Kind::Manifest {
            let mut response = Response::new(
                Full::new(Bytes::from_static(b"manifest"))
                    .map_err(never)
                    .boxed_unsync(),
            );
            *response.status_mut() = StatusCode::OK;
            Answer_::Served(crate::metrics::Source::Local, response)
        } else {
            Answer_::Missing
        })
    }
}

/// A `Recording` that the test keeps hold of.
struct Shared(Arc<Recording>);

impl Pulls for Shared {
    async fn pull(&self, pull: Pull<'_>) -> Answer_ {
        self.0.pull(pull).await
    }
}

#[tokio::test]
async fn what_answers_is_told_the_name_the_reference_the_range_and_the_accept() {
    let recording = Arc::new(Recording(std::sync::Mutex::new(Vec::new())));
    let server = start_pulls(Shared(Arc::clone(&recording))).await;
    let mut sender = client(&server).await;
    let digest = digest_of(1);
    let request = |method: Method, path: String, range: Option<&str>, accept: Option<&str>| {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "mirror");
        if let Some(range) = range {
            request = request.header("range", range);
        }
        if let Some(accept) = accept {
            request = request.header("accept", accept);
        }
        request.body(Empty::<Bytes>::new()).unwrap()
    };
    let answer = sender
        .send_request(request(
            Method::GET,
            "/v2/docker.io/library/busybox/manifests/1.37".to_owned(),
            None,
            Some("application/vnd.oci.image.index.v1+json"),
        ))
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::OK);
    let answer = sender
        .send_request(request(
            Method::HEAD,
            format!("/v2/localhost:5000/team/app/blobs/{digest}"),
            Some("bytes=5-"),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(answer.status(), StatusCode::NOT_FOUND);
    // CRI-O's Go client sends one `Accept` header per media type (go.podman.io/image docker_client.go:632-634).
    let mut two = request(
        Method::GET,
        "/v2/docker.io/library/busybox/manifests/1.37".to_owned(),
        None,
        Some("application/vnd.oci.image.manifest.v1+json"),
    );
    two.headers_mut().append(
        "accept",
        HeaderValue::from_static("application/vnd.oci.image.index.v1+json"),
    );
    assert_eq!(
        sender.send_request(two).await.unwrap().status(),
        StatusCode::OK
    );
    let seen = recording.0.lock().unwrap().clone();
    assert_eq!(
        seen,
        [
            r#"manifest docker.io/library/busybox Some(Tag("1.37")) head=false range=None accept=Some("application/vnd.oci.image.index.v1+json")"#.to_owned(),
            format!(
                r#"blob localhost:5000/team/app Some(Digest(Digest {{ algorithm: "sha256", encoded: "{}" }})) head=true range=Some("bytes=5-") accept=None"#,
                digest.encoded()
            ),
            r#"manifest docker.io/library/busybox Some(Tag("1.37")) head=false range=None accept=Some("application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json")"#.to_owned(),
        ]
    );
}

/// Serves the manifest `digest_of(7)` for every manifest asked but the tag `missing`, and misses every blob.
struct Tagged;

impl Pulls for Tagged {
    fn pull(&self, pull: Pull<'_>) -> impl std::future::Future<Output = Answer_> + Send {
        let served =
            pull.kind == Kind::Manifest && pull.reference != Some(&Reference::Tag("missing"));
        std::future::ready(if served {
            let bytes = Bytes::from_static(br#"{"layers":[]}"#);
            let media_type = HeaderValue::from_static("application/vnd.oci.image.manifest.v1+json");
            // Another digest for a `HEAD`, which must never be told.
            let digest = digest_of(if pull.head { 8 } else { 7 });
            let response = manifest_response(&bytes, &digest, media_type, pull.head);
            Answer_::Served(crate::metrics::Source::Upstream, response)
        } else {
            Answer_::Missing
        })
    }
}

#[tokio::test]
async fn each_manifest_fetched_by_digest_or_served_by_tag_is_told_with_its_name() {
    let mut server = start_pulls(Tagged).await;
    let mut sender = client(&server).await;
    let asked = digest_of(1);
    let tag = |tag: &str| format!("/v2/registry.example/team/app/manifests/{tag}");
    for (method, path) in [
        // Told, as containerd names it, whatever answers; a `HEAD` or a blob is not.
        (Method::GET, manifest_path(&asked)),
        (Method::HEAD, manifest_path(&digest_of(2))),
        (Method::GET, blob_path(&asked)),
        // Told, on the digest served, as CRI-O names it; a `HEAD` or a tag not served is not.
        (Method::GET, tag("v1")),
        (Method::HEAD, tag("v1")),
        (Method::GET, tag("missing")),
    ] {
        ask(&mut sender, method, &path, None).await;
    }
    for (digest, name) in [
        (asked, "docker.io/library/busybox"),
        (digest_of(7), "registry.example/team/app"),
    ] {
        let name = name.to_owned();
        assert_eq!(server.fetched.recv().await, Some(Fetched { digest, name }));
    }
    assert!(server.fetched.try_recv().is_err());
}

/// Answers every pull with upstream's refusal: a limit on manifests, a failure on blobs.
struct Refusing;

impl Pulls for Refusing {
    fn pull(&self, pull: Pull<'_>) -> impl std::future::Future<Output = Answer_> + Send {
        std::future::ready(Answer_::Refused(if pull.kind == Kind::Manifest {
            Refusal::Limited(Some(HeaderValue::from_static("120")))
        } else {
            Refusal::Failed
        }))
    }
}

#[tokio::test]
async fn upstreams_refusal_is_a_429_with_its_retry_after_or_a_502_and_counted_as_refused() {
    use metrics_exporter_prometheus::PrometheusBuilder;
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _local = ::metrics::set_default_local_recorder(&recorder);
    crate::metrics::describe();
    let server = start_pulls(Refusing).await;
    let mut sender = client(&server).await;
    let limited = get(&mut sender, "/v2/x/manifests/latest").await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(header(&limited, "retry-after"), "120");
    assert_eq!(
        get(&mut sender, &blob_path(&digest_of(1))).await.status,
        StatusCode::BAD_GATEWAY
    );
    let text = handle.render();
    for line in [
        r#"speculaire_mirror_requests_total{kind="manifest",result="refused"} 1"#,
        r#"speculaire_mirror_requests_total{kind="blob",result="refused"} 1"#,
        r#"speculaire_mirror_first_byte_seconds_count{kind="blob",source="fall_through"} 1"#,
    ] {
        assert!(text.lines().any(|l| l == line), "no `{line}` in\n{text}");
    }
}

/// What `serving` tells next, within 5 s.
async fn told(serving: &mut watch::Receiver<Serving>) -> Serving {
    tokio::time::timeout(Duration::from_secs(5), serving.changed())
        .await
        .unwrap()
        .unwrap();
    *serving.borrow_and_update()
}

#[tokio::test]
async fn a_pull_is_open_until_its_body_ends_or_its_client_goes_told_as_the_first_opens_and_the_last_ends()
 {
    let held = digest_of(1);
    let mut server = start(Fake(HashMap::from([(held.clone(), pattern(64 << 20))]))).await;
    let mut sender = client(&server).await;
    let request = || {
        Request::get(blob_path(&held))
            .header("host", "mirror")
            .body(Empty::new())
            .unwrap()
    };

    let response = sender.send_request(request()).await.unwrap();
    assert_eq!(
        told(&mut server.serving).await.open,
        1,
        "its body is in flight"
    );
    get(&mut client(&server).await, "/v2/").await;
    assert!(
        !server.serving.has_changed().unwrap(),
        "another opened and ended"
    );
    response.into_body().collect().await.unwrap();
    let ended = told(&mut server.serving).await;
    assert_eq!(ended.open, 0);
    assert!(ended.ended.is_some());

    let response = sender.send_request(request()).await.unwrap();
    assert_eq!(told(&mut server.serving).await.open, 1);
    drop((response, sender));
    assert_eq!(told(&mut server.serving).await.open, 0, "its client went");
}

#[tokio::test]
async fn once_stopped_every_request_is_a_404_and_the_mirror_ends_after_the_body_in_flight() {
    let held = digest_of(1);
    let large = pattern(64 << 20);
    let mut server = start(Fake(HashMap::from([(held.clone(), large.clone())]))).await;
    let config = client_config(&server.mirror, Some(&server.mirror));
    let mut busy = client(&server).await;
    let request = Request::get(blob_path(&held))
        .header("host", "mirror")
        .body(Empty::new())
        .unwrap();
    let first = busy.send_request(request).await.unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let mut idle = client(&server).await;
    assert_eq!(get(&mut idle, "/v2/").await.status, StatusCode::OK);
    server.stop.send(()).unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut server.served)
            .await
            .is_err(),
        "a body is in flight"
    );
    // The idle connection closed at once; a new one is answered 404, the runtime's cue to pull upstream.
    assert!(idle.ready().await.is_err(), "an idle connection stays");
    let mut late = connect(server.address, config).await.unwrap();
    for path in ["/v2/".to_owned(), blob_path(&held)] {
        assert_eq!(
            get(&mut late, &path).await.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    let body = first.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, large);
    // The connection opened once stopped, still open, is not waited for; the listener closes with the mirror.
    tokio::time::timeout(Duration::from_secs(5), server.served)
        .await
        .expect("the mirror ends once its body is sent")
        .unwrap();
    assert!(TcpStream::connect(server.address).await.is_err());
}

/// A connection waits to be accepted while every handshake is taken, and is accepted as soon as one ends (D307).
#[tokio::test]
async fn a_connection_waits_for_a_free_handshake() {
    let listener = TcpListener::bind((IP, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let handshakes = Arc::new(Semaphore::new(1));
    let _first = TcpStream::connect(address).await.unwrap();
    let _second = TcpStream::connect(address).await.unwrap();
    let (held, accepted) = next_connection(&listener, &handshakes).await;
    accepted.unwrap();
    let waiting = next_connection(&listener, &handshakes);
    tokio::pin!(waiting);
    let pending = tokio::time::timeout(std::time::Duration::from_millis(100), waiting.as_mut());
    assert!(pending.await.is_err(), "accepted past the cap");
    drop(held);
    let (_, accepted) = waiting.await;
    accepted.unwrap();
}
