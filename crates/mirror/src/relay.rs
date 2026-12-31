// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! On CRI-O the mirror sits in every pull's path and relays it (D66, D67, D88).
//!
//! A manifest by tag is resolved by the peers that hold the tag, else at upstream (D123); a manifest by digest and the
//! blobs below a manifest the relay served come from the *blob cache*, else from peers, else, once, from upstream,
//! streamed to CRI-O and to a temporary file while they are hashed, with the last chunk held back until the digest
//! matches (D7, D67, D102). A blob is no longer than the size the manifest gives it, and peers are asked only for a
//! blob whose size a manifest gave (D306).
//!
//! When no source serves, CRI-O gets upstream's refusal: a 429 with its `Retry-After`, or a 502 when upstream failed. A
//! 404 means upstream has no such content, or denies it to the node, and CRI-O pulls it itself (D129).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::{io, iter};

use bytes::Bytes;
use futures_util::TryStreamExt as _;
use http::header::{ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, RANGE, RETRY_AFTER};
use http::{HeaderName, HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt as _, Limited, StreamBody};
use hyper::Response;
use hyper::body::Frame;
use speculaire_oci::hash::{self, Hash};
use speculaire_oci::manifest::{self, Children, Descriptor};
use speculaire_oci::reference::Digest;
use speculaire_registry::{Client, Request, Response as Upstreamed};
use speculaire_runtime::content::{Content as _, Error};
use speculaire_runtime::images::Images;
use speculaire_runtime::registries::{self, Registries, Source};
use tokio::sync::Notify;
use tracing::{debug, warn};

use crate::cache::{Cache, Writer};
use crate::clearance::Clearance;
use crate::fetch::{Download, Fetcher};
use crate::listed::Listed;
use crate::metrics;
use crate::pulls::{Answer, Body, Pull, Pulls, Refusal, from_content};
use crate::request::{Kind, Reference};
use crate::serve::{insert_blob, manifest_response, media_type};

/// How many names the relay remembers having served a digest for, over every digest (D384).
const KNOWN_LIMIT: usize = 200_000;

/// The names under which each digest was served, and its size under each: a blob or a manifest is served only for a
/// name that a manifest served earlier pointed it out for (D66), and is no longer than the size a manifest of that
/// name gave (D306, D383).
/// `speculaire_relay_known_digests` counts the digests (D273).
pub(crate) struct Known {
    names: Mutex<Names>,
    digests: ::metrics::Gauge,
}

#[derive(Default)]
struct Names {
    of: HashMap<Digest, Entry>,
    /// The names of every entry together, which `KNOWN_LIMIT` bounds (D384).
    count: usize,
}

#[derive(Default)]
struct Entry {
    /// Few, and one string for all the digests of a manifest; with each, the size the last manifest served for that
    /// name gave, when one did.
    names: Vec<(Arc<str>, Option<u64>)>,
}

impl Known {
    pub(crate) fn new() -> Self {
        Self {
            names: Mutex::default(),
            digests: ::metrics::gauge!(metrics::RELAY_KNOWN),
        }
    }

    /// Remembers that the manifest `digest` and its `children` may be served for `name`, and the children's sizes.
    pub(crate) fn learn(&self, name: &str, digest: &Digest, children: &[Descriptor]) {
        let name: Arc<str> = name.into();
        let below = children.iter().map(|child| (&child.digest, child.size));
        let mut names = self
            .names
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (digest, size) in iter::once((digest, None)).chain(below) {
            let entry = names.of.get_mut(digest);
            let held =
                entry.and_then(|entry| entry.names.iter_mut().find(|(known, _)| *known == name));
            if let Some((_, held)) = held {
                *held = size.or(*held);
                continue;
            }
            if names.count >= KNOWN_LIMIT {
                // Pulls in flight fail and are retried, which re-teaches the names: bounded memory over exactness.
                *names = Names::default();
            }
            let held = &mut names.of.entry(digest.clone()).or_default().names;
            held.push((Arc::clone(&name), size));
            names.count += 1;
        }
        self.digests
            .set(u32::try_from(names.of.len()).unwrap_or(u32::MAX));
    }

    pub(crate) fn has(&self, digest: &Digest, name: &str) -> bool {
        self.names
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .of
            .get(digest)
            .is_some_and(|held| held.names.iter().any(|(known, _)| **known == *name))
    }

    /// The size a manifest served for `name` gave `digest`, when one did.
    fn size(&self, digest: &Digest, name: &str) -> Option<u64> {
        self.names
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .of
            .get(digest)?
            .names
            .iter()
            .find(|(known, _)| **known == *name)?
            .1
    }
}

/// The relay.
pub struct Relay {
    cache: Arc<Cache>,
    fetcher: Fetcher,
    client: Arc<Client>,
    registries: Arc<dyn Registries>,
    clearance: Arc<Clearance>,
    known: Known,
    /// The runtime's image list, whose blobs the cache evicts last (D67); `None` until it is first read.
    listed: Listed,
}

impl Relay {
    /// A relay that keeps what it serves in `cache`, and fetches a blob from peers with `fetcher`, else with
    /// `client` where `registries` say. It follows `images` on a task of its own, which ends with the relay. It serves
    /// a tag peers resolve only when `clearance` finds it open (D298).
    #[must_use]
    pub fn new(
        cache: Cache,
        fetcher: Fetcher,
        registries: Arc<dyn Registries>,
        client: Arc<Client>,
        images: Arc<dyn Images>,
        clearance: Arc<Clearance>,
    ) -> Self {
        Self {
            cache: Arc::new(cache),
            fetcher,
            client,
            registries,
            clearance,
            known: Known::new(),
            listed: Listed::follow(images),
        }
    }

    /// The blob cache.
    #[must_use]
    pub const fn cache(&self) -> &Arc<Cache> {
        &self.cache
    }

    /// Evicts what is over the cache's bound now, protecting the images the runtime lists.
    pub async fn evict(&self) {
        if !self.cache.over() {
            return;
        }
        let protected = self.protected().await;
        let cache = Arc::clone(&self.cache);
        // Deleting files blocks.
        if let Err(err) = tokio::task::spawn_blocking(move || cache.evict(&protected)).await {
            warn!(error = %err, "the blob cache could not evict");
        }
    }

    /// The runtime's image list it follows.
    #[must_use]
    pub const fn listed(&self) -> &Listed {
        &self.listed
    }

    /// Evicts whenever a blob kept makes the cache exceed its bound; never returns.
    pub async fn evict_when_over(&self) {
        loop {
            self.cache.crossed().await;
            self.evict().await;
        }
    }

    /// The digests of the listed images and of everything below them, as far as the cache holds the manifests. Only
    /// manifests are read: an image's ID is its config, and an image manifest's config and layers have nothing below.
    async fn protected(&self) -> HashSet<Digest> {
        let mut protected = HashSet::new();
        let mut pending = Vec::new();
        if let Some(list) = self.listed.borrow().as_ref() {
            for image in list.images() {
                protected.insert(image.id.clone());
                pending.extend(image.repo_digests.iter().map(|repo| repo.digest.clone()));
            }
        } else {
            warn!("the runtime's image list is not read yet: the blob cache evicts without it");
        }
        while let Some(digest) = pending.pop() {
            if !protected.insert(digest.clone()) {
                continue;
            }
            // Looking is no serving: the blobs it protects keep their place in the eviction order (D67).
            let Some(blob) = self.cache.peek(&digest).await else {
                continue;
            };
            // A blob that is no manifest, or too large to be one, has nothing below it.
            let Ok(bytes) = blob.read_all(manifest::MAX_SIZE).await else {
                continue;
            };
            match manifest::children(&bytes) {
                Ok(Children::Index { manifests }) => {
                    pending.extend(manifests.into_iter().map(|child| child.digest));
                }
                Ok(Children::Image { config, layers }) => {
                    let blobs = iter::once(config).chain(layers);
                    protected.extend(blobs.map(|child| child.digest));
                }
                Err(_) => {}
            }
        }
        protected
    }

    async fn manifest(&self, pull: &Pull<'_>, reference: &Reference<'_>) -> Answer {
        let text: Cow<'_, str> = match reference {
            Reference::Digest(digest) => digest.to_string().into(),
            Reference::Tag(tag) => (*tag).into(),
        };
        let asked = match reference {
            Reference::Digest(_) => registries::Reference::Digest(&text),
            Reference::Tag(_) => registries::Reference::Tag(&text),
        };
        let sources = match self.registries.sources(pull.name, asked) {
            Ok(sources) => sources,
            Err(err) => return Answer::Failed(Error::Relay(err.to_string())),
        };
        if sources.is_empty() {
            return Answer::Missing;
        }
        // A manifest by digest that this relay served for this name, or that one it served points to, is its own to
        // serve again, else the peers' (D123). What is below it is learnt again: the cache outlives a restart.
        if let Reference::Digest(digest) = reference
            && self.known.has(digest, pull.name)
        {
            if let Ok(Some(blob)) = self.cache.open(digest).await
                && let Ok(bytes) = blob.read_all(manifest::MAX_SIZE).await
                && let Some(media_type) = media_type(&bytes)
                && let Ok(children) = manifest::descriptors(&bytes)
            {
                self.known.learn(pull.name, digest, &children);
                return Answer::Served(
                    metrics::Source::Local,
                    manifest_response(&bytes, digest, media_type, pull.head),
                );
            }
            if let Some(bytes) = self.fetcher.whole(Kind::Manifest, digest).await
                && let Some(media_type) = media_type(&bytes)
                && let Some(answer) = self.peer_manifest(pull, digest, &bytes, media_type)
            {
                return answer;
            }
        }
        // A tag peers resolve is served when the node could pull it itself, else upstream checks the pod's credentials
        // (D298), checked beside the peers' answer (D310). A manifest by digest is known only from upstream, or below a
        // tag so served.
        let found = Notify::new();
        if let Some(tagged) = pull.tagged()
            && let Some(resolved) = self
                .clearance
                .beside(
                    pull.name,
                    asked,
                    &found,
                    self.fetcher.tag(&tagged, &found),
                    |resolved| Some(&resolved.digest),
                )
                .await
            && let Some(answer) =
                self.peer_manifest(pull, &resolved.digest, &resolved.bytes, resolved.media_type)
        {
            return answer;
        }
        let mut miss = Miss::Absent;
        for source in &sources {
            match self.relay_manifest(source, pull, reference, &text).await {
                Ok(answer) => return answer,
                Err(met) => miss = miss.or(met),
            }
        }
        miss.answer()
    }

    /// The manifest from one source, or why it gives none: the next source is tried. `text` is `reference` as the path
    /// names it.
    async fn relay_manifest(
        &self,
        source: &Source,
        pull: &Pull<'_>,
        reference: &Reference<'_>,
        text: &str,
    ) -> Result<Answer, Miss> {
        // The head of a tag is asked as a head: it costs no pull, and the body is not read.
        let head = pull.head && matches!(reference, Reference::Tag(_));
        let accept = header_value(pull.accept.unwrap_or(manifest::ACCEPT)).ok_or(Miss::Absent)?;
        let request = Request {
            method: if head { Method::HEAD } else { Method::GET },
            path: format!("/{}/manifests/{text}", source.repository),
            repository: source.repository.clone(),
            headers: vec![(ACCEPT, accept)],
        };
        let (response, host) = self.send(source, &request).await?;
        if response.status != StatusCode::OK {
            return Err(missed(&response, host, pull.name, text));
        }
        let failed = |why: &str| failed(host, pull.name, text, why);
        if head {
            let head = head_response(&response).ok_or_else(|| failed("a head without a length"))?;
            return Ok(Answer::Served(metrics::Source::Upstream, head));
        }
        let content_type = response
            .headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let bytes = Limited::new(
            response.body,
            usize::try_from(manifest::MAX_SIZE).unwrap_or(usize::MAX),
        )
        .collect()
        .await
        .map_err(|err| failed(&format!("the manifest cannot be read: {err}")))?
        .to_bytes();
        // A manifest by tag is named by its sha256; one by digest has to hash to it.
        let digest = match reference {
            Reference::Tag(_) => {
                hash::of("sha256", &bytes).expect("sha256 is an algorithm the relay hashes")
            }
            Reference::Digest(digest) => {
                if hash::of(digest.algorithm(), &bytes).as_ref() != Some(digest) {
                    return Err(failed("a manifest that is not the digest asked for"));
                }
                (*digest).clone()
            }
        };
        // A kind the relay does not read is CRI-O's to pull itself.
        let children = manifest::descriptors(&bytes)
            .map_err(|err| debug!(error = %err, name = pull.name, "the manifest is of a kind the relay does not read"))
            .map_err(|()| Miss::Absent)?;
        let media_type = content_type
            .as_deref()
            .and_then(|text| text.split(';').next())
            .map(str::trim)
            .and_then(header_value)
            .or_else(|| media_type(&bytes))
            .ok_or(Miss::Absent)?;
        self.hold(pull.name, &digest, &bytes, &children);
        Ok(Answer::Served(
            metrics::Source::Upstream,
            manifest_response(&bytes, &digest, media_type, pull.head),
        ))
    }

    /// Serves manifest `bytes`, which peers sent, as the relay serves one from upstream; `None` when it is of a kind
    /// the relay does not read.
    fn peer_manifest(
        &self,
        pull: &Pull<'_>,
        digest: &Digest,
        bytes: &Bytes,
        media_type: HeaderValue,
    ) -> Option<Answer> {
        let children = manifest::descriptors(bytes)
            .map_err(|err| debug!(error = %err, name = pull.name, "a peer's manifest is of a kind the relay does not read"))
            .ok()?;
        self.hold(pull.name, digest, bytes, &children);
        Some(Answer::Served(
            metrics::Source::Peer,
            manifest_response(bytes, digest, media_type, pull.head),
        ))
    }

    /// Learns what is below a manifest served for `name`, and keeps it in the cache on a task of its own: CRI-O gets it
    /// without waiting for the sync (D367).
    fn hold(&self, name: &str, digest: &Digest, bytes: &Bytes, children: &[Descriptor]) {
        self.known.learn(name, digest, children);
        let (cache, digest, bytes) = (Arc::clone(&self.cache), digest.clone(), bytes.clone());
        tokio::spawn(async move {
            if let Err(err) = keep(&cache, &digest, &bytes).await {
                warn!(error = %err, digest = %digest, "the blob cache could not keep a manifest");
            }
        });
    }

    async fn blob(&self, pull: &Pull<'_>, digest: &Digest) -> Answer {
        if !self.known.has(digest, pull.name) {
            return Answer::Missing;
        }
        // A blob the cache lost or cannot read is fetched again: CRI-O has no other source for it (D66).
        match from_content(&*self.cache, Kind::Blob, digest, pull.head, pull.range).await {
            Answer::Missing => {}
            Answer::Failed(err) => {
                warn!(error = %err, %digest, "the blob cache cannot read a blob: it is fetched again");
            }
            answer => return answer,
        }
        // A whole blob comes from a peer that holds it before upstream (D67), when a manifest gave its size, which the
        // peer must say (D306); a head or a range does not.
        let size = self.known.size(digest, pull.name);
        if !pull.head
            && pull.range.is_none()
            && size.is_some()
            && let Some(download) = self.fetcher.download(Kind::Blob, digest, size).await
        {
            let length = download.size();
            return self
                .relay_blob(
                    Feed::Peers(Box::new(download)),
                    Some(length.into()),
                    size,
                    digest,
                    pull.name,
                )
                .await;
        }
        let digest_text = digest.to_string();
        let sources = match self
            .registries
            .sources(pull.name, registries::Reference::Digest(&digest_text))
        {
            Ok(sources) => sources,
            Err(err) => return Answer::Failed(Error::Relay(err.to_string())),
        };
        let mut miss = Miss::Absent;
        for source in &sources {
            match self
                .relay_upstream_blob(source, pull, digest, &digest_text)
                .await
            {
                Ok(answer) => return answer,
                Err(met) => miss = miss.or(met),
            }
        }
        miss.answer()
    }

    /// The blob from one source, or why it gives none: the next source is tried. `text` is `digest` as text.
    async fn relay_upstream_blob(
        &self,
        source: &Source,
        pull: &Pull<'_>,
        digest: &Digest,
        text: &str,
    ) -> Result<Answer, Miss> {
        let mut headers = Vec::new();
        if let Some(range) = pull.range.and_then(header_value) {
            headers.push((RANGE, range));
        }
        let request = Request {
            method: if pull.head { Method::HEAD } else { Method::GET },
            path: format!("/{}/blobs/{text}", source.repository),
            repository: source.repository.clone(),
            headers,
        };
        let (response, host) = self.send(source, &request).await?;
        match (response.status, pull.head, pull.range) {
            (StatusCode::OK, true, _) => head_response(&response)
                .map(|head| Answer::Served(metrics::Source::Upstream, head))
                .ok_or_else(|| failed(host, pull.name, text, "a head without a length")),
            (StatusCode::OK, false, None) => {
                let length = response.headers.get(CONTENT_LENGTH).cloned();
                // The manifest's size bounds the blob, else upstream's length (D306).
                let size = self.known.size(digest, pull.name).or_else(|| {
                    length
                        .as_ref()
                        .and_then(|value| value.to_str().ok()?.parse().ok())
                });
                let feed = Feed::Upstream(response.body);
                Ok(self.relay_blob(feed, length, size, digest, pull.name).await)
            }
            // A range, answered as upstream answers it: unhashed, not kept (D7's limit).
            (
                StatusCode::OK | StatusCode::PARTIAL_CONTENT | StatusCode::RANGE_NOT_SATISFIABLE,
                false,
                Some(_),
            ) => Ok(Answer::Served(
                metrics::Source::Upstream,
                passthrough(response, digest),
            )),
            _ => Err(missed(&response, host, pull.name, text)),
        }
    }

    /// A blob whole, of `length`: hashed as it streams, kept when the digest matches and its `size` is known (D386) and
    /// fits the cache, and never sent to its end when the digest does not match, or when it runs past `size` (D306).
    async fn relay_blob(
        &self,
        feed: Feed,
        length: Option<HeaderValue>,
        size: Option<u64>,
        digest: &Digest,
        name: &str,
    ) -> Answer {
        let writer = if let Some(size) = size.filter(|&size| self.cache.fits(size)) {
            self.cache
                .writer(size)
                .await
                .map_err(|err| warn!(error = %err, "the blob cache cannot write: this blob is relayed without being kept"))
                .ok()
        } else {
            debug!(%digest, name, size, "a blob of no known size, or larger than the cache, is relayed without being kept");
            None
        };
        let source = match feed {
            Feed::Upstream(_) => metrics::Source::Upstream,
            Feed::Peers(_) => metrics::Source::Peer,
        };
        let relaying = Relaying {
            feed: Some(feed),
            hash: Hash::new(digest),
            size,
            received: 0,
            writer,
            cache: Arc::clone(&self.cache),
            held: None,
            name: name.to_owned(),
        };
        let mut out = Response::new(
            StreamBody::new(relaying.into_stream().map_ok(Frame::data)).boxed_unsync(),
        );
        insert_blob(out.headers_mut(), digest);
        if let Some(length) = length {
            out.headers_mut().insert(CONTENT_LENGTH, length);
        }
        Answer::Served(source, out)
    }

    /// Sends to the first candidate of `source` that answers: its answer and its host, else a failure.
    async fn send<'s>(
        &self,
        source: &'s Source,
        request: &Request,
    ) -> Result<(Upstreamed, &'s str), Miss> {
        let mut last = None;
        for endpoint in &source.candidates {
            match self
                .client
                .send(endpoint, &source.credentials, request)
                .await
            {
                Ok(response) => return Ok((response, &endpoint.authority)),
                Err(err) => last = Some(err),
            }
        }
        if let Some(err) = last {
            warn!(error = %err, "a registry does not answer the relay");
        }
        Err(Miss::Refused(Refusal::Failed))
    }
}

/// Keeps a manifest in `cache`. One kept already is only served again, which moves it in the eviction order as a write
/// would; one of another size, torn by a crash, is written again.
async fn keep(cache: &Cache, digest: &Digest, bytes: &[u8]) -> io::Result<()> {
    let size = bytes.len() as u64;
    if let Ok(Some(blob)) = cache.open(digest).await
        && blob.size() == size
    {
        return Ok(());
    }
    let mut writer = cache.writer(size).await?;
    writer.write(bytes).await?;
    writer.commit(cache, digest).await
}

/// Why a source served nothing. Of all sources', the runtime gets the worst.
enum Miss {
    /// Upstream has no such content, or denies it to the node (D66): a 404, and CRI-O pulls it itself.
    Absent,
    /// Upstream refused, or failed.
    Refused(Refusal),
}

impl Miss {
    /// Of `self` and `other`, met later, the one the runtime gets: a limit over a failure over a 404, the first of
    /// equals.
    fn or(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }

    const fn rank(&self) -> u8 {
        match self {
            Self::Absent => 0,
            Self::Refused(Refusal::Failed) => 1,
            Self::Refused(Refusal::Limited(_)) => 2,
        }
    }

    fn answer(self) -> Answer {
        match self {
            Self::Absent => Answer::Missing,
            Self::Refused(refusal) => Answer::Refused(refusal),
        }
    }
}

/// What `response`, which serves nothing, tells the runtime of `name`'s `reference`, from `host` (D129).
fn missed(response: &Upstreamed, host: &str, name: &str, reference: &str) -> Miss {
    let status = response.status;
    if matches!(
        status,
        StatusCode::NOT_FOUND | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ) {
        debug!(%status, host, name, reference, "upstream does not serve the relay");
        return Miss::Absent;
    }
    if response.refusal().is_none() {
        return failed(
            host,
            name,
            reference,
            &format!("upstream answered {status}"),
        );
    }
    warn!(%status, host, name, reference, "upstream limits the relay: CRI-O gets a 429");
    Miss::Refused(Refusal::Limited(response.headers.get(RETRY_AFTER).cloned()))
}

/// Upstream at `host` failed `name`'s `reference`, for `why`: CRI-O gets a 502 (D129).
fn failed(host: &str, name: &str, reference: &str, why: &str) -> Miss {
    warn!(
        host,
        name, reference, why, "upstream failed the relay: CRI-O gets a 502"
    );
    Miss::Refused(Refusal::Failed)
}

impl Pulls for Relay {
    async fn pull(&self, pull: Pull<'_>) -> Answer {
        let Some(reference) = pull.reference else {
            return Answer::Missing;
        };
        match (pull.kind, reference) {
            (Kind::Manifest, _) => self.manifest(&pull, reference).await,
            (Kind::Blob, Reference::Digest(digest)) => self.blob(&pull, digest).await,
            _ => Answer::Missing,
        }
    }
}

fn header_value(text: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(text).ok()
}

/// A response with the headers of upstream's answer to a HEAD, and no body.
fn head_response(response: &Upstreamed) -> Option<Response<Body>> {
    let mut out = Response::new(crate::serve::empty());
    for name in [
        CONTENT_TYPE,
        CONTENT_LENGTH,
        HeaderName::from_static("docker-content-digest"),
        HeaderName::from_static("accept-ranges"),
    ] {
        if let Some(value) = response.headers.get(&name) {
            out.headers_mut().insert(name, value.clone());
        }
    }
    // A head without a length is no use to the runtime: the mirror does not guess.
    out.headers().contains_key(CONTENT_LENGTH).then_some(out)
}

/// A range answer as upstream gave it: status, `Content-Range`, `Content-Length`, and the body unhashed.
fn passthrough(response: Upstreamed, digest: &Digest) -> Response<Body> {
    let mut out = Response::new(response.body.boxed_unsync());
    *out.status_mut() = response.status;
    let headers = out.headers_mut();
    for name in [CONTENT_LENGTH, HeaderName::from_static("content-range")] {
        if let Some(value) = response.headers.get(&name) {
            headers.insert(name, value.clone());
        }
    }
    insert_blob(headers, digest);
    out
}

/// Where a relayed blob comes from.
enum Feed {
    Upstream(speculaire_registry::Body),
    Peers(Box<Download>),
}

impl Feed {
    /// The next chunk, or `None` at the end.
    async fn next(&mut self, name: &str) -> Result<Option<Bytes>, io::Error> {
        match self {
            Self::Upstream(body) => loop {
                match body.frame().await {
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data()
                            && !data.is_empty()
                        {
                            return Ok(Some(data));
                        }
                    }
                    Some(Err(err)) => {
                        debug!(error = %err, name, "upstream broke off a blob");
                        return Err(err);
                    }
                    None => return Ok(None),
                }
            },
            Self::Peers(download) => download.next().await.ok_or_else(|| {
                debug!(name, "no peer is left to finish a blob");
                io::Error::other("no peer is left to finish the blob")
            }),
        }
    }
}

/// A blob being relayed: what has been hashed, and the last chunk, held back.
struct Relaying {
    /// Where the blob comes from, until it ends.
    feed: Option<Feed>,
    hash: Hash,
    /// The most it may run to, when known.
    size: Option<u64>,
    received: u64,
    writer: Option<Writer>,
    cache: Arc<Cache>,
    held: Option<Bytes>,
    name: String,
}

impl Relaying {
    fn into_stream(self) -> impl futures_util::Stream<Item = Result<Bytes, io::Error>> {
        futures_util::stream::try_unfold(self, Self::step)
    }

    /// The next chunk to send. A chunk is sent when the next one has arrived, so the last waits for the digest: on a
    /// match it is sent and the file is kept, on a mismatch the stream fails, the connection closes without it and the
    /// file is deleted (D67).
    async fn step(mut self) -> Result<Option<(Bytes, Self)>, io::Error> {
        loop {
            let Some(feed) = &mut self.feed else {
                return Ok(None);
            };
            let Some(data) = feed.next(&self.name).await? else {
                return self.finish();
            };
            self.received = self.received.saturating_add(data.len() as u64);
            if let Some(size) = self.size
                && self.received > size
            {
                warn!(expected = %self.hash.expected(), name = %self.name, size, "a blob runs past its size: nothing is kept, and the rest is not sent");
                return Err(io::Error::other("the blob runs past its size"));
            }
            self.hash.update(&data);
            if let Some(writer) = &mut self.writer
                && let Err(err) = writer.write(&data).await
            {
                warn!(error = %err, "the blob cache cannot write: this blob is relayed without being kept");
                self.writer = None;
            }
            if let Some(previous) = self.held.replace(data) {
                return Ok(Some((previous, self)));
            }
        }
    }

    fn finish(mut self) -> Result<Option<(Bytes, Self)>, io::Error> {
        let matched = self.hash.matches();
        let feed = self.feed.take();
        if !matched {
            // A peer's part in a wrong blob denies it (D52); upstream is only warned about.
            match feed {
                Some(Feed::Peers(download)) => download.finish(false),
                _ => {
                    warn!(expected = %self.hash.expected(), name = %self.name, "upstream sent a blob that is not its digest: nothing is kept, and the last chunk is not sent");
                }
            }
            return Err(io::Error::other("the blob does not match its digest"));
        }
        if let Some(Feed::Peers(download)) = feed {
            download.finish(true);
        }
        // Kept on a task of its own: CRI-O gets the last chunk without waiting for the sync, and hyper, which ends a body
        // of known length without polling it again, cannot drop the commit with the stream (D337).
        if let Some(writer) = self.writer.take() {
            let cache = Arc::clone(&self.cache);
            let digest = self.hash.expected().clone();
            tokio::spawn(async move {
                if let Err(err) = writer.commit(&cache, &digest).await {
                    warn!(error = %err, digest = %digest, "the blob cache could not keep a blob");
                }
            });
        }
        Ok(self.held.take().map(|last| (last, self)))
    }
}

#[cfg(test)]
mod tests;
