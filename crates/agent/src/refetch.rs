// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The layers of a prewarmed image the node held without a blob, fetched once its pull went through (D195).
//!
//! A runtime pulls no blob of a layer it holds unpacked: containerd keeps the snapshots of an image removed while its
//! containers run, and CRI-O's storage reuses a layer it holds for another image. The node would then never announce
//! such a layer, and the seed's round would wait for `prewarm.seed_timeout` (D185). Each layer of the pulled platform
//! manifest the node holds no blob of is fetched, peers first (D102), where the node announces from: on containerd,
//! into its content store, from peers else upstream with the node's own mirror left out; on CRI-O, through the relay,
//! which keeps it in the blob cache.

use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{StreamExt as _, stream};
use http_body_util::BodyExt as _;
use metrics::counter;
use speculaire_mirror::fetch::Fetcher;
use speculaire_mirror::relay::Relay;
use speculaire_mirror::request::{self, Kind};
use speculaire_mirror::{Answer, Pull, Pulls as _};
use speculaire_oci::index::Index;
use speculaire_oci::manifest::{self, Children, Descriptor};
use speculaire_oci::platform::Matcher;
use speculaire_oci::reference::{Digest, Reference};
use speculaire_registry::Client;
use speculaire_runtime::containerd::Containerd;
use speculaire_runtime::content::{self, Chunks, Content};
use speculaire_runtime::cri;
use speculaire_runtime::images::Image;
use speculaire_runtime::registries::{self, Registries};
use tokio::time::{Instant, timeout_at};
use tracing::{debug, instrument, warn};

use crate::prewarm::Resolver;
use crate::telemetry::PREWARM_REFETCHED;

/// How long the layers of one image are fetched for, as long as its pull may take: the next image waits meanwhile, and a
/// source that keeps sending a little never stalls.
const LIMIT: Duration = Duration::from_mins(30);

/// Fetches the layers a prewarmed image left the node holding without a blob.
pub(crate) struct Refetch {
    /// The runtime's CRI socket, whose image list names what a tag was pulled by.
    socket: PathBuf,
    matcher: Matcher,
    destination: Destination,
}

/// Where a layer is fetched into.
enum Destination {
    /// containerd's content store: from peers, else upstream.
    Store(Box<Store>),
    /// The relay's blob cache: the relay asks peers before upstream.
    Relay(Arc<Relay>),
}

/// containerd's content store, and where it fetches from.
struct Store {
    containerd: Containerd,
    fetcher: Fetcher,
    /// Upstream, the node's own mirror left out, as the reflector resolves (D185).
    upstream: Resolver,
}

/// Why a layer was not fetched.
#[derive(Debug, thiserror::Error)]
enum Unfetched {
    #[error(transparent)]
    Content(#[from] content::Error),
    #[error(transparent)]
    Registries(#[from] registries::Error),
    #[error("no peer and no source besides the mirror served it")]
    Nowhere,
    #[error("the relay answered no blob")]
    Unanswered,
    #[error("the layers of the image took over {} minutes", LIMIT.as_secs() / 60)]
    Late,
}

/// Why the layers of an image were not read.
#[derive(Debug, thiserror::Error)]
enum Unread {
    #[error(transparent)]
    Content(#[from] content::Error),
    #[error("the manifest {0} is not held")]
    Absent(String),
    #[error(transparent)]
    Manifest(#[from] manifest::Error),
    #[error(transparent)]
    Index(#[from] speculaire_oci::referrers::Error),
    #[error("the index {0} has no manifest for this node's platform")]
    NoPlatform(String),
    #[error("the image manifest {0} is an index")]
    Nested(String),
}

impl Refetch {
    /// On containerd: into its content store, from peers with `fetcher`, else with `client` where `registries` say but
    /// the mirror at `mirror`.
    pub(crate) fn store(
        containerd: Containerd,
        fetcher: Fetcher,
        registries: Arc<dyn Registries>,
        client: Arc<Client>,
        mirror: String,
    ) -> Self {
        Self {
            socket: containerd.socket().to_owned(),
            matcher: Matcher::current(),
            destination: Destination::Store(Box::new(Store {
                containerd,
                fetcher,
                upstream: Resolver::new(registries, client, mirror),
            })),
        }
    }

    /// On CRI-O, whose CRI socket is `socket`: through `relay`.
    pub(crate) fn relay(socket: PathBuf, relay: Arc<Relay>) -> Self {
        Self {
            socket,
            matcher: Matcher::current(),
            destination: Destination::Relay(relay),
        }
    }

    /// Fetches each layer of the platform manifest of `image`, just pulled, that the node holds no blob of, and counts
    /// each fetched.
    #[instrument(name = "refetch", level = "debug", skip_all, fields(%image))]
    pub(crate) async fn run(&self, image: &Reference) {
        let root = match image.digest() {
            Some(digest) => Some(digest.clone()),
            None => match cri::list_images(&self.socket).await {
                Ok(listed) => {
                    let listed: Vec<Image> = listed.iter().filter_map(Image::from_listed).collect();
                    root(&listed, image)
                }
                Err(err) => {
                    warn!(%image, error = %err, "the layers of a prewarmed image are not checked for blobs");
                    return;
                }
            },
        };
        let Some(root) = root else {
            debug!(%image, "the runtime lists no digest of a prewarmed image: its layers are not checked for blobs");
            return;
        };
        let missing = match &self.destination {
            Destination::Store(store) => missing(&store.containerd, &root, &self.matcher).await,
            Destination::Relay(relay) => missing(&**relay.cache(), &root, &self.matcher).await,
        };
        let missing = match missing {
            Ok(missing) => missing,
            Err(err) => {
                warn!(%image, error = %err, "the layers of a prewarmed image are not checked for blobs");
                return;
            }
        };
        let deadline = Instant::now() + LIMIT;
        let fetched = fetch_each(image, missing, |layer| async move {
            self.fetch(image.name(), &layer, deadline).await
        })
        .await;
        counter!(PREWARM_REFETCHED).increment(fetched);
    }

    /// Fetches the blob `layer` of the repository `name` by `deadline`, and no more of it than its manifest says it has.
    async fn fetch(
        &self,
        name: &str,
        layer: &Descriptor,
        deadline: Instant,
    ) -> Result<(), Unfetched> {
        let late = |_| Unfetched::Late;
        let size = layer.size;
        let layer = &layer.digest;
        match &self.destination {
            Destination::Store(store) => {
                // containerd commits the blob only once its digest matches; a peer's wrong bytes fail the write (D244).
                let download = store.fetcher.download(Kind::Blob, layer, size);
                if let Some(download) = timeout_at(deadline, download).await.map_err(late)? {
                    let chunks = Box::pin(download.checked::<content::Error>());
                    let chunks = bounded(chunks, size, deadline);
                    match store.containerd.write(layer, chunks).await {
                        Err(content::Error::Io(err)) => {
                            debug!(%layer, error = %err, "peers did not bring a layer whole: asking upstream");
                        }
                        written => return Ok(written?),
                    }
                }
                let response = store.upstream.blob(name, layer);
                let response = timeout_at(deadline, response).await.map_err(late)??;
                let body = response.ok_or(Unfetched::Nowhere)?.body;
                let chunks = body.map_err(content::Error::Io).into_data_stream();
                let chunks = bounded(Box::pin(chunks), size, deadline);
                Ok(store.containerd.write(layer, chunks).await?)
            }
            Destination::Relay(relay) => {
                let reference = request::Reference::Digest(layer.clone());
                let pull = Pull {
                    kind: Kind::Blob,
                    name,
                    namespace: None,
                    reference: Some(&reference),
                    head: false,
                    range: None,
                    accept: None,
                };
                // The relay serves a blob for the name of an image whose manifest it served: the prewarm pull's.
                let answer = timeout_at(deadline, relay.pull(pull)).await;
                let Answer::Served(_, response) = answer.map_err(late)? else {
                    return Err(Unfetched::Unanswered);
                };
                // The relay keeps the blob once its body was read to the end and matched the digest.
                let mut body = response.into_body();
                while let Some(frame) = timeout_at(deadline, body.frame()).await.map_err(late)? {
                    frame.map_err(content::Error::Io)?;
                }
                Ok(())
            }
        }
    }
}

/// `chunks`, failing once they hold more than `size` bytes or at `deadline`. The limits are on the chunks and not around
/// [`Containerd::write`], which gives up what it wrote only when they fail.
fn bounded(chunks: Chunks, size: Option<u64>, deadline: Instant) -> Chunks {
    let failed = |kind, text| content::Error::Io(io::Error::new(kind, text));
    Box::pin(stream::try_unfold(
        (chunks, size),
        move |(mut chunks, left)| async move {
            let next = timeout_at(deadline, chunks.next()).await.map_err(|_| {
                failed(
                    io::ErrorKind::TimedOut,
                    "the layers of the image took too long",
                )
            })?;
            let Some(chunk) = next.transpose()? else {
                return Ok(None);
            };
            let length = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
            let left = match left {
                Some(left) => Some(left.checked_sub(length).ok_or_else(|| {
                    failed(
                        io::ErrorKind::InvalidData,
                        "the layer is larger than its manifest says",
                    )
                })?),
                None => None,
            };
            Ok(Some((chunk, (chunks, left))))
        },
    ))
}

/// Fetches each of `layers` of `image` with `fetch`, and returns how many it fetched; a layer it could not fetch is
/// logged, as the node does not announce it. Past the deadline, the layers left are not asked for.
async fn fetch_each<F>(
    image: &Reference,
    layers: Vec<Descriptor>,
    fetch: impl Fn(Descriptor) -> F,
) -> u64
where
    F: Future<Output = Result<(), Unfetched>>,
{
    let mut fetched = 0;
    for descriptor in layers {
        let layer = descriptor.digest.clone();
        match fetch(descriptor).await {
            Ok(()) => {
                fetched += 1;
                debug!(%image, %layer, "fetched a layer held without its blob");
            }
            Err(err @ Unfetched::Late) => {
                warn!(%image, %layer, error = %err, "the layers left without their blobs are not fetched: the node does not announce them");
                break;
            }
            Err(err) => warn!(
                %image,
                %layer,
                error = %err,
                "a layer held without its blob was not fetched: the node does not announce it"
            ),
        }
    }
    fetched
}

/// The manifest `image` was pulled by, as `listed` names it: the repository digest, in its repository, of the image
/// listed under its tag.
fn root(listed: &[Image], image: &Reference) -> Option<Digest> {
    let tag = image.tag()?;
    listed
        .iter()
        .filter(|held| {
            held.tags
                .iter()
                .any(|tagged| tagged.name() == image.name() && tagged.tag() == tag)
        })
        .flat_map(|held| &held.repo_digests)
        .find(|repo| repo.repository == image.name())
        .map(|repo| repo.digest.clone())
}

/// The layers of the image manifest `root` leads to on the node of `matcher`, that `content` holds no blob of, in order
/// and once each.
async fn missing(
    content: &impl Content,
    root: &Digest,
    matcher: &Matcher,
) -> Result<Vec<Descriptor>, Unread> {
    let mut digest = root.clone();
    let mut bytes = read(content, &digest).await?;
    if let Children::Index { .. } = manifest::children(&bytes)? {
        digest = Index::parse(&bytes)?
            .platform_manifest(matcher)
            .ok_or_else(|| Unread::NoPlatform(root.to_string()))?
            .clone();
        bytes = read(content, &digest).await?;
    }
    let Children::Image { layers, .. } = manifest::children(&bytes)? else {
        return Err(Unread::Nested(digest.to_string()));
    };
    let mut missing: Vec<Descriptor> = Vec::new();
    for layer in layers {
        if missing.iter().all(|seen| seen.digest != layer.digest)
            && content.open(&layer.digest).await?.is_none()
        {
            missing.push(layer);
        }
    }
    Ok(missing)
}

/// The manifest `digest`, which `content` holds.
async fn read(content: &impl Content, digest: &Digest) -> Result<axum::body::Bytes, Unread> {
    let blob = content
        .open(digest)
        .await?
        .ok_or_else(|| Unread::Absent(digest.to_string()))?;
    Ok(blob.read_all(manifest::MAX_SIZE).await?)
}

#[cfg(test)]
mod tests;
