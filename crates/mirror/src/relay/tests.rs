// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The relay against a fake registry on a local port, behind a registry config written to a temporary root.

use std::convert::Infallible;
use std::net::SocketAddr;

use futures_util::future::BoxFuture;
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use secrecy::SecretString;
use speculaire_registry::testing::ClosedPort;
use speculaire_runtime::images::{Image as RuntimeImage, RepoDigest, Update};
use speculaire_runtime::registries::{Credentials, Endpoint, Error as ConfigError};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use super::*;
use crate::fetch::Settings;
use crate::fetch::tests::{Nodes, SETTINGS, pattern};

/// Peers asked for blobs only: a peer that holds every key would be asked for the tag too, and the tag's check sent
/// beside it (D310).
const UNTAGGED: Settings = Settings {
    resolve_tags: false,
    ..SETTINGS
};

/// What the fake registry answers for a path.
#[derive(Clone)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Bytes,
    /// The body is sent in pieces of this many bytes, so that the relay holds one back; 0 for one piece.
    pieces: usize,
    /// The body is shorter than the length the headers promise.
    cut: bool,
    /// The body stops half way, and the connection stays open.
    stalls: bool,
    /// The answer names no `Content-Length`: the body is chunked.
    no_length: bool,
    /// The `Authorization` the request must carry; without it the answer is a 401 with a Basic challenge.
    requires: Option<&'static str>,
}

impl Reply {
    fn ok(body: impl Into<Bytes>) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: body.into(),
            pieces: 0,
            cut: false,
            stalls: false,
            no_length: false,
            requires: None,
        }
    }
}

type Replies = Arc<Mutex<HashMap<String, Reply>>>;

/// What the fake registry saw: the path, the `Authorization` and the `Range` of each request.
type Journal = Arc<Mutex<Vec<(String, Option<String>, Option<String>)>>>;

struct Registry {
    address: SocketAddr,
    replies: Replies,
    log: Journal,
}

impl Registry {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let replies: Replies = Arc::default();
        let log = Arc::new(Mutex::new(Vec::new()));
        let (served, journal) = (Arc::clone(&replies), Arc::clone(&log));
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let (replies, log) = (Arc::clone(&served), Arc::clone(&journal));
                tokio::spawn(async move {
                    let service =
                        service_fn(move |request: http::Request<hyper::body::Incoming>| {
                            let (replies, log) = (Arc::clone(&replies), Arc::clone(&log));
                            async move { Ok::<_, Infallible>(answer(&replies, &log, &request)) }
                        });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Self {
            address,
            replies,
            log,
        }
    }

    fn put(&self, path: &str, reply: Reply) {
        self.replies.lock().unwrap().insert(path.to_owned(), reply);
    }

    /// Every request so far: `METHOD path`.
    fn requests(&self) -> Vec<String> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .map(|(r, ..)| r.clone())
            .collect()
    }

    fn headers_of(&self, needle: &str) -> Vec<(Option<String>, Option<String>)> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|(r, ..)| r.contains(needle))
            .map(|(_, range, auth)| (range.clone(), auth.clone()))
            .collect()
    }
}

fn answer(
    replies: &Replies,
    log: &Journal,
    request: &http::Request<hyper::body::Incoming>,
) -> http::Response<Body> {
    let path = request.uri().path().to_owned();
    let header = |name: &str| {
        request
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
    };
    log.lock().unwrap().push((
        format!("{} {path}", request.method()),
        header("range"),
        header("authorization"),
    ));
    let Some(reply) = replies.lock().unwrap().get(&path).cloned() else {
        return plain(404, Bytes::new());
    };
    if let Some(required) = reply.requires
        && header("authorization").as_deref() != Some(required)
    {
        let mut unauthorized = plain(401, Bytes::new());
        let challenge = if required.starts_with("Bearer ") {
            format!(r#"Bearer realm="http://{}/token""#, header("host").unwrap())
        } else {
            r#"Basic realm="registry""#.to_owned()
        };
        unauthorized
            .headers_mut()
            .insert("www-authenticate", challenge.parse().unwrap());
        return unauthorized;
    }
    let mut body = reply.body.clone();
    let mut status = reply.status;
    let mut headers = reply.headers.clone();
    // A manifest's 200 names its digest, unless the reply names one.
    if status == 200
        && path.contains("/manifests/")
        && !headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("docker-content-digest"))
    {
        headers.push(("docker-content-digest".to_owned(), sha(&body).to_string()));
    }
    // A range on a 200 gets what it asks, as a registry that supports ranges answers.
    if status == 200
        && let Some(spec) =
            header("range").and_then(|r| r.strip_prefix("bytes=").map(str::to_owned))
        && let Some((first, last)) = spec.split_once('-')
        && let (Ok(first), Ok(last)) = (first.parse::<usize>(), last.parse::<usize>())
    {
        let total = body.len();
        let last = last.min(total - 1);
        body = body.slice(first..=last);
        status = 206;
        headers.push((
            "content-range".to_owned(),
            format!("bytes {first}-{last}/{total}"),
        ));
    }
    let length = body.len();
    let shown = if *request.method() == Method::HEAD {
        0
    } else {
        length
    };
    let mut builder = http::Response::builder().status(status);
    for (name, value) in &headers {
        builder = builder.header(name, value);
    }
    if !reply.no_length {
        builder = builder.header(CONTENT_LENGTH, length);
    }
    let body = if *request.method() == Method::HEAD {
        crate::serve::empty()
    } else if reply.cut || reply.stalls {
        // Promise `length`, send half of it, then go silent, or pause so that the half goes out and break the connection.
        let size = reply.pieces.max(1);
        let frames: Vec<Result<Frame<Bytes>, io::Error>> = body
            .slice(..shown / 2)
            .chunks(size)
            .map(|chunk| Ok(Frame::data(Bytes::copy_from_slice(chunk))))
            .collect();
        let stalls = reply.stalls;
        let broken = futures_util::stream::once(async move {
            if stalls {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            Err(io::Error::other("the registry went away"))
        });
        StreamBody::new(futures_util::StreamExt::chain(
            futures_util::stream::iter(frames),
            broken,
        ))
        .boxed_unsync()
    } else {
        pieces(&body, reply.pieces)
    };
    builder.body(body).unwrap()
}

fn plain(status: u16, body: Bytes) -> http::Response<Body> {
    http::Response::builder()
        .status(status)
        .header(CONTENT_LENGTH, body.len())
        .body(http_body_util::BodyExt::boxed_unsync(
            http_body_util::BodyExt::map_err(Full::new(body), |never: Infallible| match never {}),
        ))
        .unwrap()
}

/// A body of pieces of `size` bytes.
fn pieces(body: &Bytes, size: usize) -> Body {
    if size == 0 {
        return StreamBody::new(futures_util::stream::iter([Ok::<_, io::Error>(
            Frame::data(body.clone()),
        )]))
        .boxed_unsync();
    }
    let frames: Vec<Result<Frame<Bytes>, io::Error>> = body
        .chunks(size)
        .map(|chunk| Ok(Frame::data(Bytes::copy_from_slice(chunk))))
        .collect();
    StreamBody::new(futures_util::stream::iter(frames)).boxed_unsync()
}

/// Registry config that is what a test says: the sources of every name under `reg.test`, and an error for the rest.
struct Fixed(Mutex<Vec<Source>>);

impl Registries for Fixed {
    fn sources(
        &self,
        name: &str,
        _reference: registries::Reference<'_>,
    ) -> Result<Vec<Source>, ConfigError> {
        if !name.starts_with("reg.test/") {
            return Err(ConfigError::Name(name.to_owned()));
        }
        Ok(self.0.lock().unwrap().clone())
    }

    fn configured(&self, host: &str) -> bool {
        host == "reg.test"
    }

    fn poll(&self) -> Option<Result<registries::Reloaded, ConfigError>> {
        None
    }

    fn reload(&self) -> Result<registries::Reloaded, ConfigError> {
        Ok(registries::Reloaded::default())
    }
}

fn source(address: SocketAddr, credentials: Credentials) -> Source {
    Source {
        candidates: vec![Endpoint::new(false, address.to_string())],
        repository: "app/web".to_owned(),
        credentials,
    }
}

struct Node {
    dir: tempfile::TempDir,
    registry: Registry,
    config: Arc<Fixed>,
}

impl Node {
    /// A node whose registry config sends `reg.test` to the fake registry, anonymously.
    async fn new() -> Self {
        let registry = Registry::start().await;
        let config = Arc::new(Fixed(Mutex::new(vec![source(
            registry.address,
            Credentials::Anonymous,
        )])));
        Self {
            dir: tempfile::tempdir().unwrap(),
            registry,
            config,
        }
    }

    /// The registry config says these sources from now on.
    fn sources(&self, sources: Vec<Source>) {
        *self.config.0.lock().unwrap() = sources;
    }

    fn relay(&self, max_size: u64) -> Relay {
        self.relay_with(max_size, Listed(Vec::new()))
    }

    fn relay_with(&self, max_size: u64, images: Listed) -> Relay {
        // Unlinked, the fetcher asks no peer.
        let fetcher = Fetcher::new(crate::fetch::tests::SETTINGS);
        self.relay_from(max_size, images, fetcher)
    }

    fn relay_from(&self, max_size: u64, images: Listed, fetcher: Fetcher) -> Relay {
        let cache = Cache::open(self.dir.path().join("blobs"), max_size).unwrap();
        // One client for both, as in the agent.
        let client = Arc::new(Client::new());
        Relay::new(
            cache,
            fetcher,
            Arc::clone(&self.config) as Arc<dyn Registries>,
            Arc::clone(&client),
            Arc::new(images),
            Arc::new(Clearance::new(
                Arc::clone(&self.config) as Arc<dyn Registries>,
                client,
                String::new(),
            )),
        )
    }
}

/// The digest of `bytes`.
fn sha(bytes: &[u8]) -> Digest {
    hash::of("sha256", bytes).unwrap()
}

/// An image of two layers on the fake registry under `reg.test/app/web`: the config, the layers, the manifest.
struct Image {
    manifest: Bytes,
    manifest_digest: Digest,
    config: Bytes,
    layers: Vec<Bytes>,
}

impl Image {
    fn new(registry: &Registry, layer_sizes: &[usize]) -> Self {
        let config = Bytes::from_static(
            br#"{"architecture":"arm64","os":"linux","rootfs":{"type":"layers"}}"#,
        );
        let layers: Vec<Bytes> = layer_sizes
            .iter()
            .enumerate()
            .map(|(i, size)| {
                Bytes::from(
                    (0..*size)
                        .map(|n| u8::try_from((n + i * 7) % 251).unwrap())
                        .collect::<Vec<_>>(),
                )
            })
            .collect();
        let descriptors = |blobs: &[&Bytes]| {
            blobs
                .iter()
                .map(|b| format!(r#"{{"digest":"{}","size":{}}}"#, sha(b), b.len()))
                .collect::<Vec<_>>()
                .join(",")
        };
        let manifest = Bytes::from(format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"digest":"{}","size":{}}},"layers":[{}]}}"#,
            sha(&config),
            config.len(),
            descriptors(&layers.iter().collect::<Vec<_>>())
        ));
        let manifest_digest = sha(&manifest);
        let mut reply = Reply::ok(manifest.clone());
        reply.headers.push((
            "content-type".to_owned(),
            "application/vnd.oci.image.manifest.v1+json".to_owned(),
        ));
        registry.put("/v2/app/web/manifests/1.0", reply.clone());
        registry.put(&format!("/v2/app/web/manifests/{manifest_digest}"), reply);
        registry.put(
            &format!("/v2/app/web/blobs/{}", sha(&config)),
            Reply::ok(config.clone()),
        );
        for layer in &layers {
            let mut reply = Reply::ok(layer.clone());
            reply.pieces = 64 * 1024;
            registry.put(&format!("/v2/app/web/blobs/{}", sha(layer)), reply);
        }
        Self {
            manifest,
            manifest_digest,
            config,
            layers,
        }
    }
}

fn pull<'a>(
    kind: Kind,
    reference: &'a Reference<'a>,
    head: bool,
    range: Option<&'a str>,
) -> Pull<'a> {
    Pull {
        kind,
        name: "reg.test/app/web",
        namespace: None,
        reference: Some(reference),
        head,
        range,
        accept: Some("application/vnd.oci.image.manifest.v1+json"),
    }
}

const fn tag(text: &str) -> Reference<'_> {
    Reference::Tag(text)
}

fn by(digest: &Digest) -> Reference<'static> {
    Reference::Digest(digest.clone())
}

/// What a client of the mirror got: where it came from, the status, the headers, and the body as far as it came, with
/// the error that cut it.
struct Got {
    source: metrics::Source,
    status: StatusCode,
    headers: http::HeaderMap,
    body: Vec<u8>,
    error: Option<String>,
}

async fn read(answer: Answer) -> Option<Got> {
    let Answer::Served(source, response) = answer else {
        return None;
    };
    let (parts, mut body) = response.into_parts();
    let mut got = Got {
        source,
        status: parts.status,
        headers: parts.headers,
        body: Vec::new(),
        error: None,
    };
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(frame) => {
                if let Ok(data) = frame.into_data() {
                    got.body.extend_from_slice(&data);
                }
            }
            Err(err) => {
                got.error = Some(err.to_string());
                break;
            }
        }
    }
    Some(got)
}

/// Whether the cache keeps `digest` within 5 s: the relay keeps what it serves on a task of its own (D337, D367).
async fn keeps(relay: &Relay, digest: &Digest) -> bool {
    for _ in 0..5000 {
        if relay.cache().contains(digest) {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    false
}

fn is_missing(answer: &Answer) -> bool {
    matches!(answer, Answer::Missing)
}

fn refusal(answer: Answer) -> Option<Refusal> {
    match answer {
        Answer::Refused(refusal) => Some(refusal),
        Answer::Served(..) | Answer::Missing | Answer::Failed(_) => None,
    }
}

/// A reply of `status` with no body, and `Retry-After: retry_after` when given.
fn refused(status: u16, retry_after: Option<&str>) -> Reply {
    let mut reply = Reply::ok("");
    reply.status = status;
    if let Some(retry_after) = retry_after {
        reply
            .headers
            .push(("retry-after".to_owned(), retry_after.to_owned()));
    }
    reply
}

#[tokio::test]
async fn crio_gets_upstreams_limit_as_a_429_its_failure_as_a_502_and_a_404_only_from_a_404() {
    let node = Node::new().await;
    let relay = node.relay(1 << 30);
    let limited = |retry_after: &'static str| {
        Some(Refusal::Limited(Some(HeaderValue::from_static(
            retry_after,
        ))))
    };
    for (reference, reply, expected) in [
        ("limited", refused(429, Some("120")), limited("120")),
        ("bare", refused(429, None), Some(Refusal::Limited(None))),
        (
            "date",
            refused(429, Some("Fri, 31 Dec 9999 23:59:59 GMT")),
            limited("Fri, 31 Dec 9999 23:59:59 GMT"),
        ),
        ("busy", refused(503, Some("30")), limited("30")),
        ("down", refused(503, None), Some(Refusal::Failed)),
        ("broken", refused(500, None), Some(Refusal::Failed)),
        ("odd", refused(418, None), Some(Refusal::Failed)),
        ("denied", refused(403, None), None),
    ] {
        node.registry
            .put(&format!("/v2/app/web/manifests/{reference}"), reply);
        let answer = relay
            .pull(pull(Kind::Manifest, &tag(reference), false, None))
            .await;
        let missing = is_missing(&answer);
        assert_eq!(refusal(answer), expected, "{reference}");
        assert_eq!(missing, expected.is_none(), "{reference}");
    }
    // Blobs alike, a head too, and a 404 is a fall through.
    let image = Image::new(&node.registry, &[100, 200]);
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    // Kept before the cache is opened again below (D367).
    assert!(keeps(&relay, &image.manifest_digest).await);
    let layer = sha(&image.layers[0]);
    node.registry.put(
        &format!("/v2/app/web/blobs/{layer}"),
        refused(429, Some("5")),
    );
    for head in [false, true] {
        assert_eq!(
            refusal(relay.pull(pull(Kind::Blob, &by(&layer), head, None)).await),
            limited("5"),
            "head={head}"
        );
    }
    let gone = sha(&image.layers[1]);
    node.registry
        .put(&format!("/v2/app/web/blobs/{gone}"), refused(404, None));
    assert!(is_missing(
        &relay.pull(pull(Kind::Blob, &by(&gone), false, None)).await
    ));
    // A registry that does not answer is a failure.
    let dead = ClosedPort::hold();
    node.sources(vec![source(dead.address(), Credentials::Anonymous)]);
    let relay = node.relay(1 << 30);
    assert_eq!(
        refusal(
            relay
                .pull(pull(Kind::Manifest, &tag("limited"), false, None))
                .await
        ),
        Some(Refusal::Failed)
    );
}

#[tokio::test]
async fn of_every_sources_miss_crio_gets_the_limit_before_the_failure_before_the_404() {
    let node = Node::new().await;
    let mirror = Registry::start().await;
    let dead = ClosedPort::hold();
    node.sources(vec![
        source(mirror.address, Credentials::Anonymous),
        source(dead.address(), Credentials::Anonymous),
        source(node.registry.address, Credentials::Anonymous),
    ]);
    let relay = node.relay(1 << 30);
    // The mirror has no such manifest, the dead one fails, and the registry limits.
    node.registry
        .put("/v2/app/web/manifests/1.0", refused(429, Some("60")));
    assert_eq!(
        refusal(
            relay
                .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
                .await
        ),
        Some(Refusal::Limited(Some(HeaderValue::from_static("60"))))
    );
    // The mirror limits, the registry has none: still the limit.
    mirror.put("/v2/app/web/manifests/2.0", refused(429, None));
    assert_eq!(
        refusal(
            relay
                .pull(pull(Kind::Manifest, &tag("2.0"), false, None))
                .await
        ),
        Some(Refusal::Limited(None))
    );
    // Both limit: the first's.
    mirror.put("/v2/app/web/manifests/4.0", refused(429, Some("30")));
    node.registry
        .put("/v2/app/web/manifests/4.0", refused(429, Some("90")));
    assert_eq!(
        refusal(
            relay
                .pull(pull(Kind::Manifest, &tag("4.0"), false, None))
                .await
        ),
        Some(Refusal::Limited(Some(HeaderValue::from_static("30"))))
    );
    // Nobody has it, and the dead one failed.
    assert_eq!(
        refusal(
            relay
                .pull(pull(Kind::Manifest, &tag("3.0"), false, None))
                .await
        ),
        Some(Refusal::Failed)
    );
    // A limit, then a source that serves: served.
    let image = Image::new(&node.registry, &[100]);
    mirror.put("/v2/app/web/manifests/1.0", refused(429, Some("60")));
    node.registry.put(
        "/v2/app/web/manifests/1.0",
        Reply::ok(image.manifest.clone()),
    );
    let got = read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    assert_eq!(got.body, image.manifest);
}

#[tokio::test]
async fn a_manifest_by_tag_is_resolved_upstream_served_with_its_digest_and_kept() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[1000, 2000]);
    let relay = node.relay(1 << 30);
    let answer = relay
        .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
        .await;
    // On the test's one thread, the task that keeps the manifest runs only once the test yields (D367).
    assert!(
        !relay.cache().contains(&image.manifest_digest),
        "the answer waited for the manifest to be kept"
    );
    let got = read(answer).await.unwrap();
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(got.body, image.manifest);
    assert_eq!(
        got.headers["docker-content-digest"],
        image.manifest_digest.to_string()
    );
    assert_eq!(
        got.headers["content-type"],
        "application/vnd.oci.image.manifest.v1+json"
    );
    assert_eq!(
        got.headers["content-length"],
        image.manifest.len().to_string()
    );
    assert!(got.error.is_none());
    assert!(keeps(&relay, &image.manifest_digest).await);
    // Upstream was asked with the Accept CRI-O sent.
    assert_eq!(node.registry.requests(), ["GET /v2/app/web/manifests/1.0"]);
    // By digest, the relay serves its own copy: nothing more goes upstream.
    let again = read(
        relay
            .pull(pull(
                Kind::Manifest,
                &by(&image.manifest_digest),
                false,
                None,
            ))
            .await,
    )
    .await
    .unwrap();
    assert_eq!(again.body, image.manifest);
    assert_eq!(node.registry.requests().len(), 1);
    // The head of the manifest by digest, from the copy too.
    let head = read(
        relay
            .pull(pull(
                Kind::Manifest,
                &by(&image.manifest_digest),
                true,
                None,
            ))
            .await,
    )
    .await
    .unwrap();
    assert_eq!(head.body, b"");
    assert_eq!(
        head.headers["content-length"],
        image.manifest.len().to_string()
    );
    assert_eq!(node.registry.requests().len(), 1);
}

#[tokio::test]
async fn a_kept_manifest_of_another_size_is_written_again_when_served() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[1000]);
    // Torn by a crash: the cache holds the manifest's digest at another size.
    let kept = node
        .dir
        .path()
        .join("blobs/blobs")
        .join(image.manifest_digest.algorithm())
        .join(image.manifest_digest.encoded());
    std::fs::create_dir_all(kept.parent().unwrap()).unwrap();
    std::fs::write(&kept, &image.manifest[..10]).unwrap();
    let relay = node.relay(1 << 30);
    let got = read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    assert_eq!(got.body, image.manifest);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::fs::read(&kept).unwrap() != image.manifest {
        assert!(
            std::time::Instant::now() < deadline,
            "the torn manifest stayed"
        );
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
}

#[tokio::test]
async fn the_head_of_a_tag_is_asked_as_a_head_and_keeps_nothing() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[10]);
    let mut reply = Reply::ok(image.manifest.clone());
    reply.headers.push((
        "docker-content-digest".to_owned(),
        image.manifest_digest.to_string(),
    ));
    reply.headers.push((
        "content-type".to_owned(),
        "application/vnd.oci.image.manifest.v1+json".to_owned(),
    ));
    node.registry.put("/v2/app/web/manifests/1.0", reply);
    let relay = node.relay(1 << 30);
    let got = read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), true, None))
            .await,
    )
    .await
    .unwrap();
    assert_eq!(got.status, StatusCode::OK);
    assert_eq!(got.body, b"");
    assert_eq!(
        got.headers["docker-content-digest"],
        image.manifest_digest.to_string()
    );
    assert_eq!(
        got.headers["content-length"],
        image.manifest.len().to_string()
    );
    assert_eq!(node.registry.requests(), ["HEAD /v2/app/web/manifests/1.0"]);
    assert!(!relay.cache().contains(&image.manifest_digest));
}

#[tokio::test]
async fn a_blob_is_served_only_below_a_manifest_the_relay_served_and_is_fetched_once() {
    let (handle, _guard) = crate::fetch::tests::recorder();
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[300_000, 2000]);
    let relay = node.relay(1 << 30);
    let layer = sha(&image.layers[0]);
    // Before any manifest: no.
    assert!(is_missing(
        &relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await
    ));
    assert_eq!(node.registry.requests().len(), 0);
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    assert!(keeps(&relay, &image.manifest_digest).await);
    // The manifest, its config and its 2 layers (D273).
    crate::fetch::tests::assert_counted(&handle, &["speculaire_relay_known_digests 4"]);
    // A blob that no manifest points to is not served, though it exists upstream.
    node.registry
        .put("/v2/app/web/blobs/sha256:other", Reply::ok("x"));
    let stranger = sha(b"stranger");
    node.registry.put(
        &format!("/v2/app/web/blobs/{stranger}"),
        Reply::ok("stranger"),
    );
    assert!(is_missing(
        &relay
            .pull(pull(Kind::Blob, &by(&stranger), false, None))
            .await
    ));
    // Every blob of the image, the config first, whole and in order.
    for (blob, bytes) in [
        (sha(&image.config), &image.config),
        (layer.clone(), &image.layers[0]),
        (sha(&image.layers[1]), &image.layers[1]),
    ] {
        let got = read(relay.pull(pull(Kind::Blob, &by(&blob), false, None)).await)
            .await
            .unwrap();
        assert_eq!(got.source, metrics::Source::Upstream);
        assert_eq!(got.status, StatusCode::OK);
        assert!(got.error.is_none(), "{:?}", got.error);
        assert_eq!(got.body.len(), bytes.len());
        assert!(got.body == bytes.as_ref(), "the bytes differ");
        assert_eq!(got.headers["docker-content-digest"], blob.to_string());
        assert_eq!(got.headers["content-length"], bytes.len().to_string());
        assert_eq!(got.headers["content-type"], "application/octet-stream");
        assert!(keeps(&relay, &blob).await, "{blob}");
    }
    // Served again, from the cache: upstream sees no second request, and a range is cut from the file.
    let before = node.registry.requests().len();
    let again = read(relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await)
        .await
        .unwrap();
    assert_eq!(again.source, metrics::Source::Local);
    assert_eq!(again.body, image.layers[0].as_ref());
    let part = read(
        relay
            .pull(pull(Kind::Blob, &by(&layer), false, Some("bytes=100-199")))
            .await,
    )
    .await
    .unwrap();
    assert_eq!(part.source, metrics::Source::Local);
    assert_eq!(part.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(part.body, image.layers[0].slice(100..200));
    assert_eq!(node.registry.requests().len(), before);
    assert_eq!(
        std::fs::read_dir(node.dir.path().join("blobs/tmp"))
            .unwrap()
            .count(),
        0
    );
}

/// CRI-O has no other source for a blob below a manifest the relay served (D66).
#[tokio::test]
async fn a_blob_the_cache_lost_or_cannot_read_is_fetched_again() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[300_000]);
    let relay = node.relay(1 << 30);
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    // Kept before its directory is removed below (D367).
    assert!(keeps(&relay, &image.manifest_digest).await);
    let layer = sha(&image.layers[0]);
    let blobs = node.dir.path().join("blobs/blobs/sha256");
    let lose = || std::fs::remove_file(blobs.join(layer.encoded())).unwrap();
    // A file where its directory was: opening the blob fails, and not as absent.
    let block = || {
        std::fs::remove_dir_all(&blobs).unwrap();
        std::fs::write(&blobs, b"").unwrap();
    };
    read(relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await)
        .await
        .unwrap();
    for spoil in [&lose as &dyn Fn(), &block] {
        // The one write in flight has ended: nothing else writes while the cache is spoilt.
        assert!(keeps(&relay, &layer).await);
        spoil();
        let got = read(relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await)
            .await
            .expect("the blob from upstream");
        assert_eq!(got.source, metrics::Source::Upstream);
        assert!(got.error.is_none() && got.body == image.layers[0].as_ref());
    }
}

/// The e2e verify suite on CRI-O: an index pulled again after a restart, its manifest from the cache, then its config.
#[tokio::test]
async fn the_blobs_below_a_manifest_served_from_the_cache_are_served_too() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[1000]);
    let index = Bytes::from(format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"digest":"{}","size":{}}}]}}"#,
        image.manifest_digest,
        image.manifest.len()
    ));
    let mut reply = Reply::ok(index);
    reply.headers.push((
        "content-type".to_owned(),
        "application/vnd.oci.image.index.v1+json".to_owned(),
    ));
    node.registry.put("/v2/app/web/manifests/multi", reply);
    let config = sha(&image.config);
    let below = by(&image.manifest_digest);
    for restart in [false, true] {
        let relay = node.relay(1 << 30);
        read(
            relay
                .pull(pull(Kind::Manifest, &tag("multi"), false, None))
                .await,
        )
        .await
        .unwrap();
        let got = read(relay.pull(pull(Kind::Manifest, &below, false, None)).await)
            .await
            .unwrap();
        let from = if restart {
            metrics::Source::Local
        } else {
            metrics::Source::Upstream
        };
        assert_eq!(got.source, from);
        assert!(keeps(&relay, &image.manifest_digest).await);
        let got = read(
            relay
                .pull(pull(Kind::Blob, &by(&config), false, None))
                .await,
        )
        .await
        .expect("the config below the manifest");
        assert!(got.body == image.config.as_ref(), "the config differs");
    }
}

#[tokio::test]
async fn a_blob_whose_bytes_are_not_its_digest_is_never_sent_whole_and_never_kept() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[300_000]);
    let relay = node.relay(1 << 30);
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    assert!(keeps(&relay, &image.manifest_digest).await);
    let layer = sha(&image.layers[0]);
    // A proxy flips a byte in the middle.
    let mut flipped = image.layers[0].to_vec();
    flipped[150_000] ^= 0xff;
    let mut reply = Reply::ok(Bytes::from(flipped));
    reply.pieces = 64 * 1024;
    node.registry
        .put(&format!("/v2/app/web/blobs/{layer}"), reply);
    let got = read(relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await)
        .await
        .unwrap();
    // The status and headers went out, the body stopped short with an error.
    assert_eq!(got.status, StatusCode::OK);
    assert!(got.error.is_some(), "the body ended as if it were whole");
    assert!(
        got.body.len() < image.layers[0].len(),
        "the client received the whole wrong blob: {} of {}",
        got.body.len(),
        image.layers[0].len()
    );
    assert!(!relay.cache().contains(&layer));
    assert_eq!(relay.cache().size(), image.manifest.len() as u64);
    assert_eq!(
        std::fs::read_dir(node.dir.path().join("blobs/tmp"))
            .unwrap()
            .count(),
        0
    );
    // A retry with the right bytes works.
    let mut reply = Reply::ok(image.layers[0].clone());
    reply.pieces = 64 * 1024;
    node.registry
        .put(&format!("/v2/app/web/blobs/{layer}"), reply);
    let got = read(relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await)
        .await
        .unwrap();
    assert!(got.error.is_none() && got.body == image.layers[0].as_ref());
    assert!(keeps(&relay, &layer).await);
}

/// CRI-O never waits on the cache's disk (D337). The test's runtime has one thread: the task that keeps the blob runs
/// only once the test yields, after the whole body came.
#[tokio::test]
async fn a_blobs_body_ends_before_the_cache_keeps_it() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[300_000]);
    let relay = node.relay(1 << 30);
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    let layer = sha(&image.layers[0]);
    let got = read(relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await)
        .await
        .unwrap();
    assert!(got.error.is_none() && got.body == image.layers[0].as_ref());
    assert!(
        !relay.cache().contains(&layer),
        "the body waited for the blob to be kept"
    );
    assert!(keeps(&relay, &layer).await);
}

#[tokio::test]
async fn a_blob_cut_short_by_upstream_is_not_kept() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[100_000]);
    let relay = node.relay(1 << 30);
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    assert!(keeps(&relay, &image.manifest_digest).await);
    let layer = sha(&image.layers[0]);
    let mut reply = Reply::ok(image.layers[0].clone());
    reply.cut = true;
    reply.pieces = 16 * 1024;
    node.registry
        .put(&format!("/v2/app/web/blobs/{layer}"), reply);
    let got = read(relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await)
        .await
        .unwrap();
    assert!(got.error.is_some());
    assert!(got.body.len() < image.layers[0].len());
    assert!(!relay.cache().contains(&layer));
    assert_eq!(
        std::fs::read_dir(node.dir.path().join("blobs/tmp"))
            .unwrap()
            .count(),
        0
    );
}

#[tokio::test]
async fn a_blob_upstream_stops_sending_fails_and_is_not_kept() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[100_000]);
    let relay = node.relay(1 << 30);
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    let layer = sha(&image.layers[0]);
    let mut reply = Reply::ok(image.layers[0].clone());
    reply.stalls = true;
    reply.pieces = 16 * 1024;
    node.registry
        .put(&format!("/v2/app/web/blobs/{layer}"), reply);
    let answer = relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await;
    // The headers came on the real clock; from here time jumps whenever the runtime is idle.
    tokio::time::pause();
    let got = tokio::time::timeout(std::time::Duration::from_secs(600), read(answer))
        .await
        .expect("the body ends")
        .unwrap();
    assert_eq!(
        got.error.as_deref(),
        Some("the registry sent nothing for 30 s")
    );
    assert!(got.body.len() < image.layers[0].len());
    assert!(!relay.cache().contains(&layer));
}

#[tokio::test]
async fn a_blob_a_peer_holds_is_relayed_from_it_before_upstream_and_kept() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[300_000]);
    let layer = sha(&image.layers[0]);
    let mut nodes = Nodes::new();
    let (a, _) = nodes.peer("node-a", &[(&layer, &image.layers[0])], 4).await;
    let relay = node.relay_from(
        1 << 30,
        Listed(Vec::new()),
        nodes.fetcher(vec![a], UNTAGGED),
    );
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    let got = read(relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await)
        .await
        .unwrap();
    assert_eq!(got.status, StatusCode::OK);
    assert!(got.error.is_none(), "{:?}", got.error);
    assert!(got.body == image.layers[0].as_ref(), "the bytes differ");
    assert_eq!(
        got.headers["content-length"],
        image.layers[0].len().to_string()
    );
    assert!(keeps(&relay, &layer).await);
    assert_eq!(node.registry.requests(), ["GET /v2/app/web/manifests/1.0"]);
}

#[tokio::test]
async fn a_tag_and_the_manifests_below_it_come_from_peers_before_upstream() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[1000]);
    let index = Bytes::from(format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"digest":"{}","size":{}}}]}}"#,
        image.manifest_digest,
        image.manifest.len()
    ));
    let index_digest = sha(&index);
    let layer = sha(&image.layers[0]);
    let mut nodes = Nodes::new();
    let listed = crate::listed::Listed::of(vec![RuntimeImage {
        id: sha(&image.config),
        repo_digests: vec![RepoDigest {
            repository: "reg.test/app/web".to_owned(),
            digest: index_digest.clone(),
        }],
        tags: vec![speculaire_oci::tagged::Tagged::parse("reg.test/app/web:1.0").unwrap()],
    }]);
    let held = [
        (&index_digest, &index),
        (&image.manifest_digest, &image.manifest),
        (&layer, &image.layers[0]),
    ];
    let (a, _) = nodes.listing("node-a", &held, listed, 4).await;
    // A node that could not pull the tag itself asks upstream for it (D298), whose 401 is a 404.
    let tag_path = "/v2/app/web/manifests/1.0";
    node.registry.put(
        tag_path,
        Reply {
            requires: Some("Basic none"),
            ..Reply::ok(index.clone())
        },
    );
    let denied = node.relay_from(
        1 << 30,
        Listed(Vec::new()),
        nodes.fetcher(vec![a.clone()], SETTINGS),
    );
    assert!(is_missing(
        &denied
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await
    ));
    assert_eq!(
        node.registry.requests(),
        [format!("HEAD {tag_path}"), format!("GET {tag_path}")]
    );
    // A node that could: one head upstream, the rest from the peer.
    node.registry.put(tag_path, Reply::ok(index.clone()));
    node.registry.log.lock().unwrap().clear();
    let relay = node.relay_from(
        1 << 30,
        Listed(Vec::new()),
        nodes.fetcher(vec![a], SETTINGS),
    );
    let got = read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    assert_eq!(got.source, metrics::Source::Peer);
    assert!(got.body == index.as_ref(), "the index differs");
    assert_eq!(
        got.headers["docker-content-digest"],
        index_digest.to_string().as_str()
    );
    let below = by(&image.manifest_digest);
    let got = read(relay.pull(pull(Kind::Manifest, &below, false, None)).await)
        .await
        .unwrap();
    assert_eq!(got.source, metrics::Source::Peer);
    assert!(got.body == image.manifest.as_ref(), "the manifest differs");
    assert!(keeps(&relay, &index_digest).await);
    assert!(keeps(&relay, &image.manifest_digest).await);
    let got = read(relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await)
        .await
        .unwrap();
    assert_eq!(got.source, metrics::Source::Peer);
    assert_eq!(node.registry.requests(), [format!("HEAD {tag_path}")]);
}

/// A seccomp profile from a registry (KEP-6061) is a manifest by digest whose config is the profile's media type and
/// whose one layer is the profile, as CRI-O's tests build one (`internal/securityprofile/store_test.go`,
/// `seccompArtifact`). The relay serves and keeps it as an image's, and a peer serves its blobs from that cache.
#[tokio::test]
async fn a_seccomp_profile_is_relayed_kept_and_served_to_a_peer_as_an_image_is() {
    const SECCOMP: &str = "application/vnd.cncf.seccomp-profile.config.v1+json";
    let (first, second) = (Node::new().await, Node::new().await);
    let config = Bytes::from_static(b"{}");
    let profile = Bytes::from_static(
        br#"{"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{"names":["read","write","exit_group"],"action":"SCMP_ACT_ALLOW"}]}"#,
    );
    let manifest = Bytes::from(format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","artifactType":"{SECCOMP}","config":{{"mediaType":"{SECCOMP}","digest":"{}","size":{}}},"layers":[{{"mediaType":"application/json","digest":"{}","size":{}}}]}}"#,
        sha(&config),
        config.len(),
        sha(&profile),
        profile.len()
    ));
    let digest = sha(&manifest);
    let mut reply = Reply::ok(manifest.clone());
    reply.headers.push((
        "content-type".to_owned(),
        "application/vnd.oci.image.manifest.v1+json".to_owned(),
    ));
    let parts = [
        (&manifest, Kind::Manifest),
        (&config, Kind::Blob),
        (&profile, Kind::Blob),
    ];
    for node in [&first, &second] {
        node.registry
            .put(&format!("/v2/app/web/manifests/{digest}"), reply.clone());
        for (bytes, _) in &parts[1..] {
            node.registry.put(
                &format!("/v2/app/web/blobs/{}", sha(bytes)),
                Reply::ok((*bytes).clone()),
            );
        }
    }
    let relay = first.relay(1 << 30);
    for (bytes, kind) in parts {
        let got = read(relay.pull(pull(kind, &by(&sha(bytes)), false, None)).await)
            .await
            .expect("the relay serves each piece of the profile");
        assert_eq!(got.source, metrics::Source::Upstream);
        assert!(got.error.is_none(), "{:?}", got.error);
        assert!(got.body == bytes.as_ref(), "the bytes differ");
        assert!(keeps(&relay, &sha(bytes)).await);
    }
    // A second node asks its registry for the manifest by digest, which a peer never answers for a root (D123), and
    // the first node's peer API for the blobs below it, from the first's cache.
    let mut nodes = Nodes::new();
    let (holder, _) = nodes
        .serving(
            "node-a",
            Arc::clone(relay.cache()),
            crate::listed::Listed::of(Vec::new()),
            crate::fetch::tests::Held(HashMap::new()),
            4,
        )
        .await;
    let relay = second.relay_from(
        1 << 30,
        Listed(Vec::new()),
        nodes.fetcher(vec![holder], SETTINGS),
    );
    for (bytes, kind) in parts {
        let got = read(relay.pull(pull(kind, &by(&sha(bytes)), false, None)).await)
            .await
            .expect("the second relay serves each piece of the profile");
        let from = if matches!(kind, Kind::Manifest) {
            metrics::Source::Upstream
        } else {
            metrics::Source::Peer
        };
        assert_eq!(got.source, from);
        assert!(got.body == bytes.as_ref(), "the bytes differ");
    }
    assert_eq!(
        second.registry.requests(),
        [format!("GET /v2/app/web/manifests/{digest}")]
    );
}

#[tokio::test]
async fn a_wrong_blob_from_a_peer_fails_the_pull_and_the_retry_goes_upstream() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[300_000]);
    let layer = sha(&image.layers[0]);
    let mut nodes = Nodes::new();
    let wrong = pattern(image.layers[0].len(), 1);
    let (a, _) = nodes.peer("node-a", &[(&layer, &wrong)], 4).await;
    let relay = node.relay_from(
        1 << 30,
        Listed(Vec::new()),
        nodes.fetcher(vec![a], UNTAGGED),
    );
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    let got = read(relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await)
        .await
        .unwrap();
    assert!(got.error.is_some(), "the body ended as if it were whole");
    assert!(got.body.len() < image.layers[0].len());
    assert!(!relay.cache().contains(&layer));
    // The kubelet's retry: node-a is denied, so upstream sends it.
    let got = read(relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await)
        .await
        .unwrap();
    assert!(got.error.is_none() && got.body == image.layers[0].as_ref());
    assert!(keeps(&relay, &layer).await);
    assert_eq!(node.registry.requests().len(), 2);
}

#[tokio::test]
async fn a_range_of_a_blob_the_cache_lacks_is_relayed_as_upstream_answers_and_not_kept() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[5000]);
    let relay = node.relay(1 << 30);
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    let layer = sha(&image.layers[0]);
    let got = read(
        relay
            .pull(pull(Kind::Blob, &by(&layer), false, Some("bytes=10-19")))
            .await,
    )
    .await
    .unwrap();
    assert_eq!(got.status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(got.body, image.layers[0].slice(10..20));
    assert_eq!(got.headers["content-range"], "bytes 10-19/5000");
    assert_eq!(got.headers["content-length"], "10");
    assert_eq!(
        node.registry.headers_of(&format!("blobs/{layer}"))[0]
            .0
            .as_deref(),
        Some("bytes=10-19")
    );
    assert!(!relay.cache().contains(&layer));
    // The head of an uncached blob is upstream's head.
    let head = read(relay.pull(pull(Kind::Blob, &by(&layer), true, None)).await)
        .await
        .unwrap();
    assert_eq!(head.status, StatusCode::OK);
    assert_eq!(head.body, b"");
    assert_eq!(head.headers["content-length"], "5000");
}

#[tokio::test]
async fn a_registry_that_has_no_manifest_or_wants_a_login_the_node_lacks_is_a_fall_through() {
    let node = Node::new().await;
    let relay = node.relay(1 << 30);
    // 404.
    assert!(is_missing(
        &relay
            .pull(pull(Kind::Manifest, &tag("nope"), false, None))
            .await
    ));
    // 401, and the node has no credentials: the image needs a pull secret, which only the pod has.
    let mut reply = Reply::ok("");
    reply.status = 401;
    reply.headers.push((
        "www-authenticate".to_owned(),
        r#"Basic realm="registry""#.to_owned(),
    ));
    node.registry.put("/v2/app/web/manifests/1.0", reply);
    assert!(is_missing(
        &relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await
    ));
    // A kind the relay does not serve.
    assert!(is_missing(
        &relay
            .pull(pull(Kind::Referrers, &tag("x"), false, None))
            .await
    ));
    assert!(is_missing(
        &relay.pull(pull(Kind::Blob, &tag("x"), false, None)).await
    ));
    let x = tag("x");
    let nothing = Pull {
        reference: None,
        ..pull(Kind::Manifest, &x, false, None)
    };
    assert!(is_missing(&relay.pull(nothing).await));
}

#[tokio::test]
async fn the_nodes_login_answers_a_basic_challenge() {
    let node = Node::new().await;
    node.sources(vec![source(
        node.registry.address,
        Credentials::Login {
            username: "alice".to_owned(),
            password: SecretString::from("s3cret".to_owned()),
            identity_token: None,
        },
    )]);
    let image = Image::new(&node.registry, &[100]);
    let mut reply = Reply::ok(image.manifest.clone());
    reply.requires = Some("Basic YWxpY2U6czNjcmV0");
    node.registry.put("/v2/app/web/manifests/1.0", reply);
    let relay = node.relay(1 << 30);
    let got = read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    assert_eq!(got.body, image.manifest);
    // The first request carried no login, the second the node's.
    let sent = node.registry.headers_of("manifests/1.0");
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].1, None);
    assert_eq!(sent[1].1.as_deref(), Some("Basic YWxpY2U6czNjcmV0"));
}

#[tokio::test]
async fn a_manifest_by_digest_that_is_not_that_digest_is_a_502_and_one_the_relay_does_not_read_a_fall_through()
 {
    let node = Node::new().await;
    let relay = node.relay(1 << 30);
    let wrong = sha(b"what the client asked for");
    node.registry.put(
        &format!("/v2/app/web/manifests/{wrong}"),
        Reply::ok(r#"{"schemaVersion":2,"config":{"digest":"sha256:00"},"layers":[]}"#),
    );
    assert_eq!(
        refusal(
            relay
                .pull(pull(Kind::Manifest, &by(&wrong), false, None))
                .await
        ),
        Some(Refusal::Failed)
    );
    assert!(!relay.cache().contains(&wrong));
    // A schema 1 manifest, by tag: no children to know.
    node.registry.put(
        "/v2/app/web/manifests/old",
        Reply::ok(r#"{"schemaVersion":1,"fsLayers":[{"blobSum":"sha256:00"}]}"#),
    );
    assert!(is_missing(
        &relay
            .pull(pull(Kind::Manifest, &tag("old"), false, None))
            .await
    ));
    // Not JSON at all.
    node.registry
        .put("/v2/app/web/manifests/junk", Reply::ok("<html>"));
    assert!(is_missing(
        &relay
            .pull(pull(Kind::Manifest, &tag("junk"), false, None))
            .await
    ));
    assert_eq!(relay.cache().size(), 0);
}

#[tokio::test]
async fn an_admin_mirror_is_tried_before_the_registry_and_a_dead_one_is_skipped() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[100]);
    let mirror = Registry::start().await;
    // The mirror answers 404 to everything but a blob; a dead one is a port nobody listens on.
    let dead = ClosedPort::hold();
    node.sources(vec![
        source(dead.address(), Credentials::Anonymous),
        source(mirror.address, Credentials::Anonymous),
        source(node.registry.address, Credentials::Anonymous),
    ]);
    let relay = node.relay(1 << 30);
    let got = read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    assert_eq!(got.body, image.manifest);
    // The live mirror was asked, said no, and the registry answered.
    assert_eq!(mirror.requests(), ["GET /v2/app/web/manifests/1.0"]);
    assert_eq!(node.registry.requests(), ["GET /v2/app/web/manifests/1.0"]);
}

#[tokio::test]
async fn a_name_with_no_registry_is_an_error_and_a_blocked_registry_a_fall_through() {
    let node = Node::new().await;
    let relay = node.relay(1 << 30);
    let reference = tag("1");
    let bare = Pull {
        name: "busybox",
        ..pull(Kind::Manifest, &reference, false, None)
    };
    assert!(matches!(
        relay.pull(bare).await,
        Answer::Failed(Error::Relay(_))
    ));
    node.sources(Vec::new());
    let relay = node.relay(1 << 30);
    assert!(is_missing(
        &relay
            .pull(pull(Kind::Manifest, &reference, false, None))
            .await
    ));
}

/// A list of images that the runtime has, each by its id, its config's digest, and the digest of the manifest it was
/// pulled by, as on a node.
struct Listed(Vec<(Digest, Digest)>);

impl Listed {
    fn of(image: &Image) -> Self {
        Self(vec![(sha(&image.config), image.manifest_digest.clone())])
    }
}

impl Images for Listed {
    fn follow(self: Arc<Self>, updates: mpsc::Sender<Update>) -> BoxFuture<'static, ()> {
        let images = self
            .0
            .iter()
            .map(|(id, digest)| RuntimeImage {
                id: id.clone(),
                repo_digests: vec![RepoDigest {
                    repository: "app/web".to_owned(),
                    digest: digest.clone(),
                }],
                tags: Vec::new(),
            })
            .collect();
        Box::pin(async move {
            if updates.send(Update::Listing(images)).await.is_ok() {
                updates.closed().await;
            }
        })
    }
}

#[test]
fn the_known_digests_are_forgotten_at_once_when_a_new_one_would_pass_the_cap() {
    let known = Known::new();
    let digest = |i: usize| Digest::parse(&format!("sha256:{i:064x}")).unwrap();
    for i in 0..KNOWN_LIMIT {
        known.learn("app/web", &digest(i), &[]);
    }
    let len = || known.names.lock().unwrap().of.len();
    assert_eq!(len(), KNOWN_LIMIT);
    // A digest known already under that name takes no room.
    known.learn("app/web", &digest(0), &[]);
    assert_eq!(len(), KNOWN_LIMIT);
    known.learn("app/web", &digest(KNOWN_LIMIT), &[]);
    assert_eq!(len(), 1);
    assert!(!known.has(&digest(0), "app/web"));
    assert!(known.has(&digest(KNOWN_LIMIT), "app/web"));
}

/// The cap counts a digest once per name: one manifest learnt under many names takes room for each (D384).
#[test]
fn a_manifest_learnt_under_many_names_stays_under_the_cap() {
    let known = Known::new();
    let digest = |i: usize| Digest::parse(&format!("sha256:{i:064x}")).unwrap();
    let children = (1..=2000)
        .map(|i| Descriptor {
            digest: digest(i),
            size: Some(1),
        })
        .collect::<Vec<_>>();
    for name in 0..300 {
        known.learn(&format!("app/{name}"), &digest(0), &children);
    }
    let pairs = known
        .names
        .lock()
        .unwrap()
        .of
        .values()
        .map(|entry| entry.names.len())
        .sum::<usize>();
    assert!(pairs <= KNOWN_LIMIT, "{pairs} names held");
    assert!(known.has(&digest(2000), "app/299"));
}

#[tokio::test]
async fn a_listed_image_protects_its_config_and_every_layer_below_its_manifest() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[3000, 3000]);
    let relay = node.relay_with(1 << 30, Listed::of(&image));
    read(
        relay
            .pull(pull(
                Kind::Manifest,
                &by(&image.manifest_digest),
                false,
                None,
            ))
            .await,
    )
    .await
    .unwrap();
    assert!(keeps(&relay, &image.manifest_digest).await);
    relay.listed().read().await;
    let want: HashSet<Digest> = std::iter::once(&image.config)
        .chain(&image.layers)
        .map(|blob| sha(blob))
        .chain([image.manifest_digest.clone()])
        .collect();
    assert_eq!(relay.protected().await, want);
}

#[tokio::test]
async fn above_the_bound_the_blobs_of_unlisted_images_go_before_those_of_listed_ones() {
    let node = Node::new().await;
    let kept = Image::new(&node.registry, &[3000]);
    let relay = node.relay_with(1 << 30, Listed::of(&kept));
    for image in [&kept] {
        read(
            relay
                .pull(pull(
                    Kind::Manifest,
                    &by(&image.manifest_digest),
                    false,
                    None,
                ))
                .await,
        )
        .await
        .unwrap();
        assert!(keeps(&relay, &image.manifest_digest).await);
        for blob in std::iter::once(&image.config).chain(&image.layers) {
            read(
                relay
                    .pull(pull(Kind::Blob, &by(&sha(blob)), false, None))
                    .await,
            )
            .await
            .unwrap();
            assert!(keeps(&relay, &sha(blob)).await);
        }
    }
    // A second image, newer, which the runtime does not list.
    let other_config = Bytes::from_static(b"{\"other\":true}");
    let other_layer = Bytes::from(vec![9_u8; 4000]);
    let other_manifest = Bytes::from(format!(
        r#"{{"schemaVersion":2,"config":{{"digest":"{}"}},"layers":[{{"digest":"{}"}}]}}"#,
        sha(&other_config),
        sha(&other_layer)
    ));
    node.registry.put(
        &format!("/v2/app/web/manifests/{}", sha(&other_manifest)),
        Reply::ok(other_manifest.clone()),
    );
    node.registry.put(
        &format!("/v2/app/web/blobs/{}", sha(&other_config)),
        Reply::ok(other_config.clone()),
    );
    node.registry.put(
        &format!("/v2/app/web/blobs/{}", sha(&other_layer)),
        Reply::ok(other_layer.clone()),
    );
    read(
        relay
            .pull(pull(
                Kind::Manifest,
                &by(&sha(&other_manifest)),
                false,
                None,
            ))
            .await,
    )
    .await
    .unwrap();
    assert!(keeps(&relay, &sha(&other_manifest)).await);
    for blob in [&other_config, &other_layer] {
        read(
            relay
                .pull(pull(Kind::Blob, &by(&sha(blob)), false, None))
                .await,
        )
        .await
        .unwrap();
        assert!(keeps(&relay, &sha(blob)).await);
    }
    let total = relay.cache().size();
    // A bound under the total by a little: the other image's biggest blob is the least recently served among the
    // unlisted ones that no listed image protects only if it is the oldest, so make the listed image the more recent.
    relay.cache().set_max(total - 1);
    read(
        relay
            .pull(pull(Kind::Blob, &by(&sha(&kept.layers[0])), false, None))
            .await,
    )
    .await
    .unwrap();
    relay.listed().read().await;
    relay.evict().await;
    // The unlisted image's oldest blob went; every blob of the listed image is still there.
    assert!(!relay.cache().contains(&sha(&other_manifest)));
    for digest in std::iter::once(sha(&kept.config))
        .chain(kept.layers.iter().map(|l| sha(l)))
        .chain([kept.manifest_digest.clone()])
    {
        assert!(relay.cache().contains(&digest), "{digest}");
    }
    assert!(!relay.cache().over());
    // A bound that leaves only room for the listed image's smallest blob evicts what it protects as a last resort.
    relay.cache().set_max(10);
    relay.listed().read().await;
    relay.evict().await;
    assert!(relay.cache().size() <= 10);
}

#[tokio::test]
async fn the_blobs_of_listed_images_go_least_recently_served_first() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[3000, 3000]);
    let relay = node.relay_with(1 << 30, Listed::of(&image));
    read(
        relay
            .pull(pull(
                Kind::Manifest,
                &by(&image.manifest_digest),
                false,
                None,
            ))
            .await,
    )
    .await
    .unwrap();
    assert!(keeps(&relay, &image.manifest_digest).await);
    // Served in the order of the manifest, the last layer last.
    for blob in std::iter::once(&image.config).chain(&image.layers) {
        read(
            relay
                .pull(pull(Kind::Blob, &by(&sha(blob)), false, None))
                .await,
        )
        .await
        .unwrap();
        assert!(keeps(&relay, &sha(blob)).await);
    }
    // One byte short of the two layers: the manifest, the config and the layer served first go.
    relay.cache().set_max(5999);
    relay.listed().read().await;
    relay.evict().await;
    assert!(!relay.cache().contains(&sha(&image.layers[0])));
    assert!(relay.cache().contains(&sha(&image.layers[1])));
}

#[tokio::test]
async fn a_cache_over_its_bound_is_evicted_by_the_task_that_waits_for_it() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[3000, 3000]);
    let relay = Arc::new(node.relay(1 << 30));
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    let task = tokio::spawn({
        let relay = Arc::clone(&relay);
        async move { relay.evict_when_over().await }
    });
    relay.cache().set_max(4000);
    for blob in std::iter::once(&image.config).chain(&image.layers) {
        read(
            relay
                .pull(pull(Kind::Blob, &by(&sha(blob)), false, None))
                .await,
        )
        .await
        .unwrap();
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while relay.cache().over() {
        assert!(
            std::time::Instant::now() < deadline,
            "the cache stayed over its bound"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(relay.cache().size() <= 4000);
    task.abort();
}

/// A peer that says a size other than the manifest's for a layer is skipped before it sends a byte, and upstream
/// serves the layer: nothing past the layer's size reaches CRI-O or the cache (D306, D383).
#[tokio::test]
async fn a_peer_that_says_another_size_than_the_manifest_is_not_relayed() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[300_000]);
    let layer = sha(&image.layers[0]);
    let mut nodes = Nodes::new();
    let huge = pattern(4 << 20, 1);
    let (a, _) = nodes.peer("node-a", &[(&layer, &huge)], 4).await;
    let relay = node.relay_from(
        1 << 20,
        Listed(Vec::new()),
        nodes.fetcher(vec![a], SETTINGS),
    );
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    let got = read(relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await)
        .await
        .unwrap();
    assert_eq!(got.source, metrics::Source::Upstream);
    assert!(got.error.is_none() && got.body == image.layers[0].as_ref());
    assert!(keeps(&relay, &layer).await);
}

/// A blob of a manifest the relay served is no longer than the manifest says, even from upstream: the relay stops it at
/// that size, and keeps nothing (D306).
#[tokio::test]
async fn a_blob_that_runs_past_its_manifests_size_is_cut_and_not_kept() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[300_000]);
    let layer = sha(&image.layers[0]);
    let longer = [image.layers[0].as_ref(), pattern(1 << 20, 2).as_ref()].concat();
    node.registry.put(
        &format!("/v2/app/web/blobs/{layer}"),
        Reply::ok(Bytes::from(longer)),
    );
    let relay = node.relay(1 << 30);
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    assert!(keeps(&relay, &image.manifest_digest).await);
    let got = read(relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await)
        .await
        .unwrap();
    assert!(got.error.is_some(), "the body ended as if it were whole");
    assert!(got.body.len() <= image.layers[0].len());
    assert!(!relay.cache().contains(&layer));
    let tmp = node.dir.path().join("blobs/tmp");
    assert_eq!(std::fs::read_dir(tmp).unwrap().count(), 0);
}

/// The size a manifest gives a blob bounds the pulls under that manifest's name alone: a manifest served under another
/// name, which gives the blob a smaller size, cuts no pull of the first (D383).
#[tokio::test]
async fn a_size_a_manifest_of_another_name_gives_a_blob_does_not_bound_it() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[300_000]);
    let layer = sha(&image.layers[0]);
    let shorter = Bytes::from(format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"digest":"{}","size":{}}},"layers":[{{"digest":"{layer}","size":{}}}]}}"#,
        sha(&image.config),
        image.config.len(),
        image.layers[0].len() - 1
    ));
    node.registry
        .put("/v2/app/web/manifests/other", Reply::ok(shorter));
    let relay = node.relay(1 << 30);
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    let other = tag("other");
    let another = Pull {
        name: "reg.test/app/other",
        ..pull(Kind::Manifest, &other, false, None)
    };
    read(relay.pull(another).await).await.unwrap();

    let got = read(relay.pull(pull(Kind::Blob, &by(&layer), false, None)).await)
        .await
        .unwrap();
    assert_eq!(got.error, None);
    assert!(got.body == image.layers[0].as_ref());
}

/// A blob whose size neither its manifest nor upstream says is relayed, and the cache writes no byte of it: nothing
/// would bound the file (D386).
#[tokio::test]
async fn a_blob_of_no_known_size_is_relayed_and_the_cache_writes_none_of_it() {
    let node = Node::new().await;
    let layer = pattern(300_000, 1);
    let digest = sha(&layer);
    let manifest = Bytes::from(format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"digest":"{}","size":6}},"layers":[{{"digest":"{digest}"}}]}}"#,
        sha(b"config")
    ));
    let mut reply = Reply::ok(manifest.clone());
    reply.headers.push((
        "content-type".to_owned(),
        "application/vnd.oci.image.manifest.v1+json".to_owned(),
    ));
    node.registry.put("/v2/app/web/manifests/1.0", reply);
    node.registry.put(
        &format!("/v2/app/web/blobs/{digest}"),
        Reply {
            pieces: 64 * 1024,
            no_length: true,
            ..Reply::ok(layer.clone())
        },
    );
    let relay = node.relay(64 * 1024);
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    // The manifest has left `tmp/`.
    assert!(keeps(&relay, &sha(&manifest)).await);
    let answer = relay
        .pull(pull(Kind::Blob, &by(&digest), false, None))
        .await;
    let tmp = node.dir.path().join("blobs/tmp");
    let files = std::fs::read_dir(tmp).unwrap().count();
    assert_eq!(files, 0, "the cache writes a blob of no known size");
    let got = read(answer).await.unwrap();
    assert!(!got.headers.contains_key(CONTENT_LENGTH));
    assert!(got.error.is_none() && got.body == layer.as_ref());
}

/// A blob the cache has no room for even when empty is relayed, and the cache writes no byte of it: its bytes in flight
/// would evict every blob kept.
#[tokio::test]
async fn a_blob_larger_than_the_cache_is_relayed_and_evicts_nothing() {
    let node = Node::new().await;
    let image = Image::new(&node.registry, &[20_000, 300_000]);
    let (small, large) = (sha(&image.layers[0]), sha(&image.layers[1]));
    let relay = node.relay(64 * 1024);
    // The relay serves the blobs of the manifests it served.
    read(
        relay
            .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
            .await,
    )
    .await
    .unwrap();
    assert!(keeps(&relay, &image.manifest_digest).await);
    let kept = read(relay.pull(pull(Kind::Blob, &by(&small), false, None)).await)
        .await
        .unwrap();
    assert!(kept.error.is_none());
    assert!(keeps(&relay, &small).await);

    let answer = relay.pull(pull(Kind::Blob, &by(&large), false, None)).await;
    let tmp = node.dir.path().join("blobs/tmp");
    let files = std::fs::read_dir(tmp).unwrap().count();
    assert_eq!(files, 0, "the cache writes a blob larger than its bound");
    let got = read(answer).await.unwrap();
    assert!(got.error.is_none() && got.body == image.layers[1]);
    assert!(relay.cache().contains(&small));
    assert!(!relay.cache().contains(&large));
}

#[tokio::test]
async fn a_tag_from_peers_that_upstream_does_not_name_comes_from_upstream() {
    let node = Node::new().await;
    let index = |seed: u8| {
        Bytes::from(format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[],"annotations":{{"seed":"{seed}"}}}}"#
        ))
    };
    let (held, moved) = (index(1), index(2));
    let mut nodes = Nodes::new();
    let listed = crate::listed::Listed::of(vec![RuntimeImage {
        id: sha(b"config"),
        repo_digests: vec![RepoDigest {
            repository: "reg.test/app/web".to_owned(),
            digest: sha(&held),
        }],
        tags: vec![speculaire_oci::tagged::Tagged::parse("reg.test/app/web:1.0").unwrap()],
    }]);
    let (a, _) = nodes
        .listing("node-a", &[(&sha(&held), &held)], listed, 4)
        .await;
    let tag_path = "/v2/app/web/manifests/1.0";
    // The tag moved upstream, or the peer lies; then upstream names no digest (D331).
    let unnamed = Reply {
        headers: vec![("docker-content-digest".to_owned(), String::new())],
        ..Reply::ok(moved.clone())
    };
    // The token of the check serves the pull.
    let guarded = Reply {
        requires: Some("Bearer t"),
        ..Reply::ok(moved.clone())
    };
    node.registry.put("/token", Reply::ok(r#"{"token":"t"}"#));
    let (check, fetch) = (format!("HEAD {tag_path}"), format!("GET {tag_path}"));
    let bare = vec![check.clone(), fetch.clone()];
    let with_token = vec![check.clone(), "GET /token".to_owned(), check, fetch];
    for (reply, asked) in [
        (Reply::ok(moved.clone()), bare.clone()),
        (unnamed, bare),
        (guarded, with_token),
    ] {
        node.registry.put(tag_path, reply);
        node.registry.log.lock().unwrap().clear();
        let relay = node.relay_from(
            1 << 30,
            Listed(Vec::new()),
            nodes.fetcher(vec![a.clone()], SETTINGS),
        );
        let got = read(
            relay
                .pull(pull(Kind::Manifest, &tag("1.0"), false, None))
                .await,
        )
        .await
        .unwrap();
        assert_eq!(got.source, metrics::Source::Upstream);
        assert!(got.body == moved.as_ref(), "upstream's index");
        assert_eq!(node.registry.requests(), asked);
        assert!(keeps(&relay, &sha(&moved)).await);
        assert!(
            !relay.cache().contains(&sha(&held)),
            "the peer's is not kept"
        );
    }
}
