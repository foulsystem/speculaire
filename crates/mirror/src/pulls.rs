// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What answers a pull: this node's own content on containerd, the relay on CRI-O (D66).

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{Stream, StreamExt as _};
use http::header::RETRY_AFTER;
use http::{HeaderValue, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use hyper::Response;
use speculaire_oci::reference::Digest;
use speculaire_oci::tagged::Tagged;
use speculaire_runtime::content::{Content, Error};
use speculaire_runtime::registries;
use tokio::sync::Notify;
use tokio::time::Instant;
use tracing::warn;

use crate::clearance::Clearance;
use crate::fetch::Fetcher;
use crate::metrics::Source;
use crate::request::{Kind, Reference};
use crate::serve::status;

/// The body of an answer.
pub type Body = UnsyncBoxBody<Bytes, io::Error>;

/// A pull the runtime asks for.
#[derive(Clone, Debug)]
pub struct Pull<'a> {
    /// A manifest, a blob or referrers.
    pub kind: Kind,
    /// The repository name as the runtime wrote it, the registry first on CRI-O.
    pub name: &'a str,
    /// The registry of the name, which containerd sends apart (`ns`); `None` on CRI-O.
    pub namespace: Option<&'a str>,
    /// Its digest or tag; `None` when the text is neither.
    pub reference: Option<&'a Reference<'a>>,
    /// Only the head of the answer is wanted.
    pub head: bool,
    /// The `Range` header.
    pub range: Option<&'a str>,
    /// The `Accept` headers, joined.
    pub accept: Option<&'a str>,
}

impl Pull<'_> {
    /// The tag pulled, named in full: `None` for a digest, or a name that is no image reference.
    #[must_use]
    pub fn tagged(&self) -> Option<Tagged> {
        let Some(Reference::Tag(tag)) = self.reference else {
            return None;
        };
        Tagged::parse(&match self.namespace {
            Some(namespace) => format!("{namespace}/{}:{tag}", self.name),
            None => format!("{}:{tag}", self.name),
        })
    }
}

/// What became of a pull.
pub enum Answer {
    /// The response to send, and where its bytes come from.
    Served(Source, Response<Body>),
    /// This node does not have it and will not fetch it: the runtime goes on (a 404).
    Missing,
    /// Looking or fetching failed: a 404 too, and the error is logged and counted.
    Failed(Error),
    /// Upstream refused the relay, or failed it: the runtime gets the refusal rather than a 404 (D129).
    Refused(Refusal),
}

/// Upstream's refusal of a relayed pull, which the runtime gets (D129).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Upstream limits the node: a `429`, with upstream's `Retry-After` when it gave one.
    Limited(Option<HeaderValue>),
    /// Upstream failed, or answered a status that serves nothing and denies nothing: a `502`.
    Failed,
}

impl Refusal {
    /// The response the runtime gets.
    pub(crate) fn response(self) -> Response<Body> {
        match self {
            Self::Limited(retry_after) => {
                let mut response = status(StatusCode::TOO_MANY_REQUESTS);
                if let Some(retry_after) = retry_after {
                    response.headers_mut().insert(RETRY_AFTER, retry_after);
                }
                response
            }
            Self::Failed => status(StatusCode::BAD_GATEWAY),
        }
    }
}

/// Something that answers pulls.
pub trait Pulls: Send + Sync + 'static {
    /// The answer to `pull`.
    fn pull(&self, pull: Pull<'_>) -> impl Future<Output = Answer> + Send;
}

/// containerd: what the node holds, by digest, whatever the name, else what peers hold; a tag, what its holders
/// resolve it to (D123). A manifest only when `clearance` finds it open (D298).
pub struct Local<C> {
    content: C,
    fetcher: Fetcher,
    clearance: Arc<Clearance>,
    broken: Broken,
}

/// A manifest's answer, with its digest and bytes when they are at hand.
type Fetched = (Answer, Option<(Digest, Bytes)>);

impl<C: Content> Local<C> {
    /// Answers from `content`, fetches a digest it lacks with `fetcher`, and serves a manifest `clearance` finds open.
    pub fn new(content: C, fetcher: Fetcher, clearance: Arc<Clearance>) -> Self {
        Self {
            content,
            fetcher,
            clearance,
            broken: Broken::default(),
        }
    }

    /// What `fetch` brings for `pull`, a manifest, when a pod with no pull secret could pull it itself, checked beside
    /// the peers' answer once `fetch` tells `found` it asks them; else a 404 (D298, D310). The manifest, when its digest
    /// and bytes are at hand, and what it lists are then open too. A request without `ns` is no runtime's (containerd
    /// sends it to every mirror, v2.4.3 `core/remotes/docker/resolver.go:645-652`): only root holds the mirror's client
    /// certificate.
    async fn cleared(
        &self,
        pull: &Pull<'_>,
        found: &Notify,
        fetch: impl Future<Output = Option<Fetched>>,
    ) -> Answer {
        let (Some(namespace), Some(reference)) = (pull.namespace, pull.reference) else {
            return fetch.await.map_or(Answer::Missing, |(answer, _)| answer);
        };
        let text;
        let asked = match reference {
            Reference::Digest(held) => {
                text = held.to_string();
                registries::Reference::Digest(&text)
            }
            Reference::Tag(tag) => registries::Reference::Tag(tag),
        };
        let name = format!("{namespace}/{}", pull.name);
        let Some((answer, served)) = self
            .clearance
            .beside(&name, asked, found, fetch, |(_, served)| {
                served.as_ref().map(|(digest, _)| digest)
            })
            .await
        else {
            return Answer::Missing;
        };
        if let Some((digest, bytes)) = served {
            self.clearance.vouch(&name, &digest, &bytes);
        }
        answer
    }
}

/// How long a blob whose body failed falls through, so that containerd's next try of it goes upstream.
const BROKEN_FOR: Duration = Duration::from_secs(60);

/// The blobs whose body failed after their head went out, until when each falls through (D205, D244).
#[derive(Clone, Default)]
struct Broken(Arc<Mutex<HashMap<Digest, Instant>>>);

impl Broken {
    fn holds(&self, digest: &Digest) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(digest)
            .is_some_and(|until| *until > Instant::now())
    }

    fn mark(&self, digest: Digest) {
        let now = Instant::now();
        let mut broken = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // Pruned where it grows, not on every read.
        broken.retain(|_, until| *until > now);
        broken.insert(digest, now + BROKEN_FOR);
    }
}

/// A blob whose head is out and whose body has not ended: dropped so, it marks its digest broken.
struct Unsent {
    digest: Digest,
    broken: Broken,
    sent: bool,
}

impl Unsent {
    const fn sent(&mut self) {
        self.sent = true;
    }
}

impl Drop for Unsent {
    fn drop(&mut self) {
        if !self.sent {
            self.broken.mark(self.digest.clone());
        }
    }
}

/// The body of a blob from peers of `size` bytes, as it arrives and is checked (D244). When no peer sends it right, the
/// body fails before its last chunk, so containerd commits none of it. That, or containerd giving up first, marks the
/// digest broken. The body is sent once its last byte is: hyper may drop it then, without asking for its end.
fn streamed(
    body: impl Stream<Item = io::Result<Bytes>> + Send + 'static,
    size: u64,
    unsent: Unsent,
) -> impl Stream<Item = io::Result<Bytes>> + Send {
    futures_util::stream::unfold(Some((Box::pin(body), size, unsent)), |state| async move {
        let (mut body, left, mut unsent) = state?;
        match body.next().await {
            Some(Ok(chunk)) => {
                let left = left.saturating_sub(chunk.len() as u64);
                if left == 0 {
                    unsent.sent();
                }
                Some((Ok(chunk), Some((body, left, unsent))))
            }
            Some(Err(err)) => {
                warn!(digest = %unsent.digest, error = %err, "no peer sent the blob right after its head was sent: the pull goes upstream");
                Some((Err(err), None))
            }
            None => {
                unsent.sent();
                None
            }
        }
    })
}

impl<C: Content> Pulls for Local<C> {
    async fn pull(&self, pull: Pull<'_>) -> Answer {
        let digest = match (pull.kind, pull.reference) {
            (Kind::Manifest | Kind::Blob, Some(Reference::Digest(digest))) => digest,
            (Kind::Manifest, Some(Reference::Tag(_))) => {
                let Some(tagged) = pull.tagged() else {
                    return Answer::Missing;
                };
                let found = Notify::new();
                let fetch = async {
                    let resolved = self.fetcher.tag(&tagged, &found).await?;
                    let answer = Answer::Served(Source::Peer, resolved.response(pull.head));
                    Some((answer, Some((resolved.digest, resolved.bytes))))
                };
                return self.cleared(&pull, &found, fetch).await;
            }
            _ => return Answer::Missing,
        };
        let answer = from_content(&self.content, pull.kind, digest, pull.head, pull.range).await;
        // A manifest the node holds has nothing to wait for beside its check, and one it does not clear comes from no
        // peer either: they would be asked, and upstream checked, a second time for the same answer.
        if pull.kind == Kind::Manifest && matches!(answer, Answer::Served(..)) {
            let held = std::future::ready(Some((answer, None)));
            return self.cleared(&pull, &Notify::new(), held).await;
        }
        // A head or a range of what the node lacks falls through (D102).
        if !matches!(answer, Answer::Missing) || pull.head || pull.range.is_some() {
            return answer;
        }
        // A blob streams as a peer sends it, checked as it goes; containerd checks it again as it commits (D244).
        if pull.kind == Kind::Blob {
            if self.broken.holds(digest) {
                return Answer::Missing;
            }
            let Some(download) = self.fetcher.download(pull.kind, digest, None).await else {
                return Answer::Missing;
            };
            let size = download.size();
            let unsent = Unsent {
                digest: digest.clone(),
                broken: self.broken.clone(),
                sent: false,
            };
            let body = streamed(download.checked(), size, unsent);
            return Answer::Served(
                Source::Peer,
                crate::serve::streamed_response(digest, size, body),
            );
        }
        let found = Notify::new();
        let fetch = async {
            let bytes = self.fetcher.manifest(digest, &found).await?;
            let media_type = crate::serve::media_type(&bytes)?;
            let response = crate::serve::manifest_response(&bytes, digest, media_type, false);
            Some((
                Answer::Served(Source::Peer, response),
                Some((digest.clone(), bytes)),
            ))
        };
        self.cleared(&pull, &found, fetch).await
    }
}

/// The answer of a pull of `digest` from `content`, this node's own.
pub(crate) async fn from_content<C: Content>(
    content: &C,
    kind: Kind,
    digest: &Digest,
    head: bool,
    range: Option<&str>,
) -> Answer {
    let blob = match content.open(digest).await {
        Ok(Some(blob)) => blob,
        Ok(None) => return Answer::Missing,
        Err(err) => return Answer::Failed(err),
    };
    let served = match kind {
        Kind::Manifest => crate::serve::manifest(blob, digest, head).await,
        _ => crate::serve::blob_response(blob, digest, head, range).await,
    };
    match served {
        Ok(response) => Answer::Served(Source::Local, response),
        Err(crate::serve::Miss::NotHeld) => Answer::Missing,
        Err(crate::serve::Miss::Failed(err)) => Answer::Failed(err),
    }
}

#[cfg(test)]
mod tests;
