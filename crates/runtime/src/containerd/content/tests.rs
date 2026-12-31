// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The content directory, and containerd's content service as a fake one.

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use containerd_client::services::v1::{
    AbortRequest, Info, InfoRequest, InfoResponse, ReadContentRequest, ReadContentResponse,
    WriteAction, WriteContentRequest, WriteContentResponse,
};
use containerd_client::tonic::server::Grpc;
use containerd_client::tonic::{Code, Request, Response, Status, Streaming};
use futures_util::TryStreamExt as _;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use speculaire_oci::reference::Digest;
use tonic_prost::ProstCodec;

use super::Containerd;
use crate::containerd::NAMESPACE;
use crate::content::{Blob, Chunks, Content as _, Error};
use crate::paths::Paths;

fn digest_of(bytes: &[u8]) -> Digest {
    // Any hash will do: the content store does not check names against contents.
    let seed = bytes.iter().fold(0_u8, |acc, b| acc.wrapping_add(*b));
    Digest::parse(&format!("sha256:{}", format!("{seed:02x}").repeat(32))).unwrap()
}

fn pattern(len: usize) -> Bytes {
    Bytes::from(
        (0..len)
            .map(|i| u8::try_from(i % 251).unwrap())
            .collect::<Vec<_>>(),
    )
}

/// A node of containerd whose files are under `root`.
fn containerd(root: &Path, socket: impl Into<std::path::PathBuf>) -> Containerd {
    Containerd::new(Paths::under(root), socket, None)
}

/// Where the blob `digest` is on the node under `node`, whose containerd has the default root.
fn path_of(node: &Path, digest: &Digest) -> PathBuf {
    node.join("var/lib/containerd/io.containerd.content.v1.content/blobs")
        .join(digest.algorithm())
        .join(digest.encoded())
}

fn put_at(path: &Path, bytes: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

fn put(root: &Path, digest: &Digest, bytes: &[u8]) {
    put_at(&path_of(root, digest), bytes);
}

async fn collect(chunks: Chunks) -> Vec<u8> {
    let parts: Vec<Bytes> = chunks.try_collect().await.unwrap();
    parts.concat()
}

#[tokio::test]
async fn a_blob_in_the_content_directory_is_read_by_its_digest_at_any_span() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = pattern(1_000_000);
    let digest = digest_of(&bytes);
    put(dir.path(), &digest, &bytes);
    let content = containerd(dir.path(), dir.path().join("no.sock"));
    let blob = content.open(&digest).await.unwrap().unwrap();
    assert_eq!(blob.size(), 1_000_000);
    assert_eq!(
        collect(blob.stream(0, 1_000_000).await.unwrap()).await,
        bytes
    );
    for (first, last) in [
        (0, 0),
        (5, 9),
        (262_143, 262_144),
        (999_999, 999_999),
        (500_000, 999_999),
    ] {
        let blob = content.open(&digest).await.unwrap().unwrap();
        let got = collect(blob.stream(first, last - first + 1).await.unwrap()).await;
        assert_eq!(
            got,
            bytes[usize::try_from(first).unwrap()..=usize::try_from(last).unwrap()]
        );
    }
    let blob = content.open(&digest).await.unwrap().unwrap();
    assert_eq!(blob.read_all(1_000_000).await.unwrap(), bytes);
}

#[tokio::test]
async fn a_blob_that_is_not_there_is_none_and_a_directory_is_not_a_blob() {
    let dir = tempfile::tempdir().unwrap();
    let content = containerd(dir.path(), dir.path().join("no.sock"));
    assert!(content.open(&digest_of(b"x")).await.unwrap().is_none());
    let held = digest_of(b"y");
    std::fs::create_dir_all(path_of(dir.path(), &held)).unwrap();
    assert!(content.open(&held).await.unwrap().is_none());
    let other = tempfile::tempdir().unwrap();
    let blocked = containerd(other.path(), other.path().join("no.sock"));
    std::fs::write(other.path().join("var"), "").unwrap();
    assert!(matches!(blocked.open(&held).await, Err(Error::Io(_))));
}

#[tokio::test]
async fn the_content_directory_is_below_the_root_of_containerds_config() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "version = 3\nroot = \"/data/containerd\"\n").unwrap();
    let bytes = pattern(10);
    let digest = digest_of(&bytes);
    put_at(
        &dir.path()
            .join("data/containerd/io.containerd.content.v1.content/blobs/sha256")
            .join(digest.encoded()),
        &bytes,
    );
    let content = Containerd::new(
        Paths::under(dir.path()),
        dir.path().join("no.sock"),
        Some(config),
    );
    let blob = content.open(&digest).await.unwrap().unwrap();
    assert_eq!(blob.read_all(10).await.unwrap(), bytes);
}

#[tokio::test]
async fn a_blob_over_the_limit_is_not_read_whole_and_an_empty_one_is_empty() {
    let blob = Blob::from_bytes(pattern(100));
    let err = blob.read_all(99).await.unwrap_err();
    assert!(
        matches!(
            err,
            Error::TooLarge {
                size: 100,
                limit: 99
            }
        ),
        "{err}"
    );
    assert!(err.to_string().contains("100"), "{err}");
    assert_eq!(
        Blob::from_bytes(Bytes::new()).read_all(10).await.unwrap(),
        Bytes::new()
    );
    let part = Blob::from_bytes(pattern(100)).stream(10, 10).await.unwrap();
    assert_eq!(collect(part).await, pattern(100).slice(10..20));
    let beyond = Blob::from_bytes(pattern(10)).stream(50, 11).await.unwrap();
    assert_eq!(collect(beyond).await, Vec::<u8>::new());
    // An open file with no name serves its first `size` bytes, from any offset, whole or in part.
    let mut file = tempfile::tempfile().unwrap();
    std::io::Write::write_all(&mut file, &pattern(100)).unwrap();
    let file_again = file.try_clone().unwrap();
    let open = Blob::from_open(file, 90);
    assert_eq!(open.size(), 90);
    assert_eq!(
        collect(open.stream(80, 10).await.unwrap()).await,
        pattern(100).slice(80..90)
    );
    let whole = Blob::from_open(file_again.try_clone().unwrap(), 90)
        .read_all(90)
        .await
        .unwrap();
    assert_eq!(whole, pattern(100).slice(..90));
    // A file shorter than its span ends the stream where it ends.
    let short = Blob::from_open(file_again, 200)
        .stream(90, 50)
        .await
        .unwrap();
    assert_eq!(collect(short).await, pattern(100).slice(90..));
}

// ---- a fake of containerd's content service ----

type Blobs = Arc<HashMap<String, Bytes>>;

/// What the fake does besides serving its blobs.
#[derive(Default)]
struct Behaviour {
    /// The gRPC code `Info` answers with instead of the blob's, when not 0.
    fail: AtomicI32,
    /// How many connections it accepted.
    connections: AtomicUsize,
    /// The messages of each `Write`.
    written: Mutex<Vec<Vec<WriteContentRequest>>>,
    /// The ref of each `Abort`.
    aborted: Mutex<Vec<String>>,
}

impl Behaviour {
    /// The error it was told to answer with, if any.
    fn told(&self) -> Result<(), Status> {
        match self.fail.load(Ordering::SeqCst) {
            0 => Ok(()),
            code => Err(Status::new(Code::from(code), "told to fail")),
        }
    }
}

fn fake_containerd(socket: &Path, blobs: Blobs) -> Arc<Behaviour> {
    let behaviour = Arc::new(Behaviour::default());
    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    let seen = Arc::clone(&behaviour);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            seen.connections.fetch_add(1, Ordering::SeqCst);
            let blobs = Arc::clone(&blobs);
            let behaviour = Arc::clone(&seen);
            tokio::spawn(async move {
                let service = service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                    let blobs = Arc::clone(&blobs);
                    let behaviour = Arc::clone(&behaviour);
                    async move {
                        Ok::<_, Infallible>(content_service(&blobs, &behaviour, request).await)
                    }
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    behaviour
}

fn namespaced<T>(request: &Request<T>) -> Result<(), Status> {
    match request.metadata().get("containerd-namespace") {
        Some(namespace) if namespace == NAMESPACE => Ok(()),
        _ => Err(Status::invalid_argument("no namespace")),
    }
}

/// The content service's `Abort`, which records the ref.
async fn abort(
    behaviour: &Arc<Behaviour>,
    request: hyper::Request<hyper::body::Incoming>,
) -> hyper::Response<containerd_client::tonic::body::Body> {
    let behaviour = Arc::clone(behaviour);
    let svc = tower::service_fn(move |request: Request<AbortRequest>| {
        let behaviour = Arc::clone(&behaviour);
        async move {
            namespaced(&request)?;
            behaviour
                .aborted
                .lock()
                .unwrap()
                .push(request.into_inner().r#ref);
            Ok(Response::new(()))
        }
    });
    Grpc::new(ProstCodec::<(), AbortRequest>::default())
        .unary(svc, request)
        .await
}

async fn content_service(
    blobs: &Blobs,
    behaviour: &Arc<Behaviour>,
    request: hyper::Request<hyper::body::Incoming>,
) -> hyper::Response<containerd_client::tonic::body::Body> {
    if request.uri().path() == "/containerd.services.content.v1.Content/Abort" {
        return abort(behaviour, request).await;
    }
    let blobs = Arc::clone(blobs);
    let behaviour = Arc::clone(behaviour);
    let mut grpc_info = Grpc::new(ProstCodec::<InfoResponse, InfoRequest>::default());
    let mut grpc_read = Grpc::new(ProstCodec::<ReadContentResponse, ReadContentRequest>::default());
    let mut grpc_write =
        Grpc::new(ProstCodec::<WriteContentResponse, WriteContentRequest>::default());
    if request.uri().path() == "/containerd.services.content.v1.Content/Write" {
        let svc = tower::service_fn(move |request: Request<Streaming<WriteContentRequest>>| {
            let blobs = Arc::clone(&blobs);
            let behaviour = Arc::clone(&behaviour);
            async move {
                namespaced(&request)?;
                behaviour.told()?;
                let mut messages = request.into_inner();
                let mut written = Vec::new();
                // Read to the commit or the end of the stream, as containerd does.
                while let Some(message) = messages.message().await? {
                    let held = blobs.contains_key(&message.expected);
                    let commit = message.action == i32::from(WriteAction::Commit);
                    written.push(message);
                    if held {
                        behaviour.written.lock().unwrap().push(written);
                        return Err(Status::already_exists("blob exists"));
                    }
                    if commit {
                        break;
                    }
                }
                let answers: Vec<Result<WriteContentResponse, Status>> = written
                    .iter()
                    .map(|message| {
                        Ok(WriteContentResponse {
                            action: message.action,
                            ..WriteContentResponse::default()
                        })
                    })
                    .collect();
                behaviour.written.lock().unwrap().push(written);
                Ok(Response::new(futures_util::stream::iter(answers)))
            }
        });
        grpc_write.streaming(svc, request).await
    } else if request.uri().path() == "/containerd.services.content.v1.Content/Info" {
        let svc = tower::service_fn(move |request: Request<InfoRequest>| {
            let blobs = Arc::clone(&blobs);
            let behaviour = Arc::clone(&behaviour);
            async move {
                namespaced(&request)?;
                behaviour.told()?;
                let digest = request.into_inner().digest;
                match blobs.get(&digest) {
                    Some(bytes) => Ok(Response::new(InfoResponse {
                        info: Some(Info {
                            digest,
                            size: i64::try_from(bytes.len()).unwrap(),
                            ..Info::default()
                        }),
                    })),
                    None => Err(Status::not_found("no such blob")),
                }
            }
        });
        grpc_info.unary(svc, request).await
    } else {
        let svc = tower::service_fn(move |request: Request<ReadContentRequest>| {
            let blobs = Arc::clone(&blobs);
            async move {
                namespaced(&request)?;
                let read = request.into_inner();
                let bytes = blobs
                    .get(&read.digest)
                    .ok_or_else(|| Status::not_found("no such blob"))?;
                let start = usize::try_from(read.offset).unwrap();
                let end = if read.size == 0 {
                    bytes.len()
                } else {
                    start + usize::try_from(read.size).unwrap()
                };
                // Seven bytes at a time, as a service that sends many messages does.
                let messages: Vec<Result<ReadContentResponse, Status>> = bytes[start..end]
                    .chunks(7)
                    .scan(start, |offset, chunk| {
                        let message = ReadContentResponse {
                            offset: i64::try_from(*offset).unwrap(),
                            data: chunk.to_vec(),
                        };
                        *offset += chunk.len();
                        Some(Ok(message))
                    })
                    .collect();
                Ok(Response::new(futures_util::stream::iter(messages)))
            }
        });
        grpc_read.server_streaming(svc, request).await
    }
}

#[tokio::test]
async fn a_blob_the_directory_lacks_is_read_from_the_content_service() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = pattern(1000);
    let digest = digest_of(&bytes);
    let held = HashMap::from([(digest.to_string(), bytes.clone())]);
    let socket = dir.path().join("containerd.sock");
    fake_containerd(&socket, Arc::new(held));
    let content = containerd(&dir.path().join("empty"), &socket);
    let blob = content.open(&digest).await.unwrap().unwrap();
    assert_eq!(blob.size(), 1000);
    assert_eq!(collect(blob.stream(0, 1000).await.unwrap()).await, bytes);
    let blob = content.open(&digest).await.unwrap().unwrap();
    assert_eq!(
        collect(blob.stream(100, 100).await.unwrap()).await,
        bytes[100..200]
    );
    // What the service does not have is a miss, and the directory comes first.
    assert!(
        content
            .open(&digest_of(b"unknown"))
            .await
            .unwrap()
            .is_none()
    );
    put(&dir.path().join("empty"), &digest, b"from the directory");
    let blob = content.open(&digest).await.unwrap().unwrap();
    assert_eq!(blob.size(), 18);
}

#[tokio::test]
async fn a_service_that_went_away_is_a_miss_and_the_next_request_connects_again() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = pattern(10);
    let digest = digest_of(&bytes);
    let socket = dir.path().join("containerd.sock");
    let content = containerd(&dir.path().join("empty"), &socket);
    // No service yet.
    assert!(content.open(&digest).await.unwrap().is_none());
    fake_containerd(
        &socket,
        Arc::new(HashMap::from([(digest.to_string(), bytes)])),
    );
    assert!(content.open(&digest).await.unwrap().is_some());
}

#[tokio::test]
async fn a_service_that_is_unavailable_is_a_miss_and_keeps_its_channel() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = pattern(10);
    let digest = digest_of(&bytes);
    let socket = dir.path().join("containerd.sock");
    let service = fake_containerd(
        &socket,
        Arc::new(HashMap::from([(digest.to_string(), bytes)])),
    );
    let content = containerd(&dir.path().join("empty"), &socket);
    assert!(content.open(&digest).await.unwrap().is_some());
    assert!(content.open(&digest).await.unwrap().is_some());
    // The channel is kept: one connection served both.
    assert_eq!(service.connections.load(Ordering::SeqCst), 1);
    service
        .fail
        .store(Code::Unavailable as i32, Ordering::SeqCst);
    assert!(content.open(&digest).await.unwrap().is_none());
    service.fail.store(0, Ordering::SeqCst);
    assert!(content.open(&digest).await.unwrap().is_some());
    assert_eq!(service.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_service_that_fails_otherwise_is_an_error_and_keeps_its_channel() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = pattern(10);
    let digest = digest_of(&bytes);
    let socket = dir.path().join("containerd.sock");
    let service = fake_containerd(
        &socket,
        Arc::new(HashMap::from([(digest.to_string(), bytes)])),
    );
    let content = containerd(&dir.path().join("empty"), &socket);
    assert!(content.open(&digest).await.unwrap().is_some());
    service.fail.store(Code::Internal as i32, Ordering::SeqCst);
    assert!(matches!(
        content.open(&digest).await,
        Err(Error::Grpc(status)) if status.code() == Code::Internal
    ));
    service.fail.store(0, Ordering::SeqCst);
    assert!(content.open(&digest).await.unwrap().is_some());
    assert_eq!(service.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_file_is_streamed_in_chunks_of_a_quarter_mebibyte() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = pattern(1_000_000);
    let digest = digest_of(&bytes);
    put(dir.path(), &digest, &bytes);
    let content = containerd(dir.path(), dir.path().join("no.sock"));
    let blob = content.open(&digest).await.unwrap().unwrap();
    let chunks: Vec<Bytes> = blob
        .stream(0, 1_000_000)
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    let sizes: Vec<usize> = chunks.iter().map(Bytes::len).collect();
    assert_eq!(sizes, [262_144, 262_144, 262_144, 213_568]);
}

#[tokio::test]
async fn a_blob_deleted_once_opened_still_streams() {
    // As when containerd's garbage collector deletes it while the mirror serves it.
    let dir = tempfile::tempdir().unwrap();
    let digest = digest_of(b"gone");
    put(dir.path(), &digest, b"gone");
    let content = containerd(dir.path(), dir.path().join("no.sock"));
    let blob = content.open(&digest).await.unwrap().unwrap();
    std::fs::remove_file(path_of(dir.path(), &digest)).unwrap();
    assert_eq!(collect(blob.stream(0, 4).await.unwrap()).await, b"gone");
}

#[tokio::test]
async fn a_blob_prints_where_it_comes_from_and_not_what_it_holds() {
    let memory = format!("{:?}", Blob::from_bytes(pattern(10)));
    assert!(memory.contains("Memory(10 bytes)"), "{memory}");
    let dir = tempfile::tempdir().unwrap();
    let digest = digest_of(b"x");
    put(dir.path(), &digest, b"x");
    let content = containerd(dir.path(), dir.path().join("no.sock"));
    let blob = content.open(&digest).await.unwrap().unwrap();
    let file = format!("{blob:?}");
    assert!(
        file.contains("File(") && file.contains(digest.encoded()),
        "{file}"
    );
}

/// What each message of a `Write` was: its action, offset and length.
fn shapes(written: &[WriteContentRequest]) -> Vec<(WriteAction, i64, usize)> {
    written
        .iter()
        .map(|message| {
            (
                WriteAction::try_from(message.action).unwrap(),
                message.offset,
                message.data.len(),
            )
        })
        .collect()
}

#[tokio::test]
async fn a_blob_is_written_in_messages_of_a_mebibyte_and_committed_under_its_digest() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("containerd.sock");
    let service = fake_containerd(&socket, Arc::default());
    let content = containerd(dir.path(), &socket);
    let bytes = pattern(2_500_000);
    let digest = digest_of(&bytes);
    // The second chunk fills the message that the first began, then the next one.
    let chunks: Chunks = Box::pin(futures_util::stream::iter([
        Ok(bytes.slice(..700_000)),
        Ok(bytes.slice(700_000..)),
    ]));
    content.write(&digest, chunks).await.unwrap();
    let written = service.written.lock().unwrap().pop().unwrap();
    assert_eq!(
        shapes(&written),
        [
            (WriteAction::Write, 0, 1 << 20),
            (WriteAction::Write, 1 << 20, 1 << 20),
            (WriteAction::Commit, 2 << 20, 2_500_000 - (2 << 20)),
        ]
    );
    for message in &written {
        assert_eq!(message.r#ref, format!("speculaire-{digest}"));
    }
    // containerd looks the blob up at each message that names it.
    let expected: Vec<&str> = written
        .iter()
        .map(|message| message.expected.as_str())
        .collect();
    let digest = digest.to_string();
    assert_eq!(expected, [digest.as_str(), "", digest.as_str()]);
    let data: Vec<u8> = written
        .into_iter()
        .flat_map(|message| message.data)
        .collect();
    assert_eq!(data, bytes);
}

#[tokio::test]
async fn a_blob_containerd_holds_is_left_and_a_failed_read_or_a_refused_write_is_aborted() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("containerd.sock");
    let held = pattern(10);
    let digest = digest_of(&held);
    let service = fake_containerd(
        &socket,
        Arc::new(HashMap::from([(digest.to_string(), held.clone())])),
    );
    let content = containerd(dir.path(), &socket);
    let chunks = Blob::from_bytes(held).stream(0, 10).await.unwrap();
    content.write(&digest, chunks).await.unwrap();

    let other = digest_of(b"other");
    let failing: Chunks = Box::pin(futures_util::stream::iter([
        Ok(pattern(5)),
        Err(Error::Relay("cut".to_owned())),
    ]));
    let err = content.write(&other, failing).await.unwrap_err();
    assert!(matches!(&err, Error::Relay(why) if why == "cut"), "{err}");
    let written = service.written.lock().unwrap().pop().unwrap();
    assert!(
        written
            .iter()
            .all(|message| message.action != i32::from(WriteAction::Commit)),
        "{:?}",
        shapes(&written)
    );
    // containerd would keep the uncommitted write for a day.
    assert_eq!(
        *service.aborted.lock().unwrap(),
        [format!("speculaire-{other}")]
    );

    // A write containerd refuses other than as held is an error.
    service
        .fail
        .store(i32::from(Code::ResourceExhausted), Ordering::SeqCst);
    let chunks = Blob::from_bytes(pattern(5)).stream(0, 5).await.unwrap();
    let err = content.write(&other, chunks).await.unwrap_err();
    assert!(
        matches!(&err, Error::Grpc(status) if status.code() == Code::ResourceExhausted),
        "{err}"
    );
    let aborted = format!("speculaire-{other}");
    assert_eq!(*service.aborted.lock().unwrap(), [aborted.clone(), aborted]);

    // Another writer holds the reference: its write stays.
    service
        .fail
        .store(i32::from(Code::Unavailable), Ordering::SeqCst);
    let chunks = Blob::from_bytes(pattern(5)).stream(0, 5).await.unwrap();
    content.write(&other, chunks).await.unwrap_err();
    assert_eq!(service.aborted.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_write_with_no_containerd_fails() {
    let dir = tempfile::tempdir().unwrap();
    let content = containerd(dir.path(), dir.path().join("no.sock"));
    let chunks = Blob::from_bytes(pattern(1)).stream(0, 1).await.unwrap();
    let err = content.write(&digest_of(b"x"), chunks).await.unwrap_err();
    assert!(
        matches!(&err, Error::Grpc(status) if status.code() == Code::Unavailable),
        "{err}"
    );
}
