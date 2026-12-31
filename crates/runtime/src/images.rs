// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The runtime's image list, and how it changes (D121).
//!
//! Both runtimes answer CRI `ListImages`, and neither streams image changes over the CRI. Each follows a hint of its
//! own that the list may have changed: containerd's image events, CRI-O's `images.json` directory. At each hint the
//! list is read again and compared; the whole list is sent at the start, every [`RELIST`], and whenever the hints
//! stopped, so a hint missed costs one interval at most.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::BoxFuture;
use speculaire_oci::reference::Digest;
use speculaire_oci::tagged::Tagged;
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;
use tracing::{debug, warn};

use crate::cri::{self, ListedImage};
use crate::node::Stopping;

/// How often the image list is read again, whatever the hints said (D121).
pub const RELIST: Duration = Duration::from_secs(60);

/// How long to wait before following again, after the runtime went away. The wait doubles while the hints are lost soon
/// after the list was read.
const RETRY: Duration = Duration::from_secs(1);

/// A repository digest the runtime lists for an image: the repository, and the digest it was pulled by.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RepoDigest {
    /// The repository, with its registry: `docker.io/library/busybox`.
    pub repository: String,
    /// The manifest or index digest.
    pub digest: Digest,
}

impl RepoDigest {
    /// Reads `<repository>@<digest>`, as the CRI lists it.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (repository, digest) = text.rsplit_once('@')?;
        Some(Self {
            repository: repository.to_owned(),
            digest: Digest::parse(digest).ok()?,
        })
    }
}

/// An image the runtime lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    /// The image ID: the config digest of the manifest it was pulled by, on both runtimes.
    pub id: Digest,
    /// Its repository digests, in the runtime's order. On CRI-O they pair each repository with each digest the image
    /// was pulled by, so a registry may never have served some of them (D65).
    pub repo_digests: Vec<RepoDigest>,
    /// The tags it is known by, which peers resolve from (D123).
    pub tags: Vec<Tagged>,
}

impl Image {
    /// The image of a CRI answer; `None` when its ID is no digest. containerd lists the ID with its algorithm, CRI-O
    /// with the hex alone; a repository digest or tag that does not parse is left out.
    #[must_use]
    pub fn from_listed(listed: &ListedImage) -> Option<Self> {
        Some(Self {
            id: image_id(&listed.id)?,
            repo_digests: listed
                .repo_digests
                .iter()
                .filter_map(|text| RepoDigest::parse(text))
                .collect(),
            tags: listed
                .repo_tags
                .iter()
                .filter_map(|text| Tagged::parse(text))
                .collect(),
        })
    }
}

/// The digest of an image ID as the CRI lists it: containerd with its algorithm, CRI-O with the SHA-256 hex alone.
/// Allocates nothing: the gate reads CRI-O's image ID with it (D107).
pub(crate) fn image_id(text: &str) -> Option<Digest> {
    if text.contains(':') {
        return Digest::parse(text).ok();
    }
    let mut prefixed = *b"sha256:0000000000000000000000000000000000000000000000000000000000000000";
    let hex = prefixed.get_mut("sha256:".len()..)?;
    if hex.len() != text.len() {
        return None;
    }
    hex.copy_from_slice(text.as_bytes());
    Digest::parse(std::str::from_utf8(&prefixed).ok()?).ok()
}

/// The roots of the images the runtime's running containers run: each repository digest of their images (D21).
///
/// # Errors
///
/// When the runtime does not answer `ListContainers` or `ListImages`.
pub async fn running_roots(socket: &Path) -> Result<HashSet<Digest>, cri::Error> {
    let running: HashSet<Digest> = cri::running_images(socket)
        .await?
        .iter()
        .filter_map(|id| image_id(id))
        .collect();
    Ok(cri::list_images(socket)
        .await?
        .iter()
        .filter_map(Image::from_listed)
        .filter(|image| running.contains(&image.id))
        .flat_map(|image| image.repo_digests)
        .map(|repo_digest| repo_digest.digest)
        .collect())
}

/// What a follower of the image list learns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Update {
    /// The whole list: an image it lacks is gone.
    Listing(Vec<Image>),
    /// An image appeared, or its repository digests changed.
    Listed(Image),
    /// The image with this ID is gone.
    Removed(Digest),
}

/// The image list as the updates of a follower left it.
#[derive(Clone, Debug, Default)]
pub struct List {
    /// By image ID, shared with the gate's copies: an update copies the map while one is held, never an image (D107).
    pub(crate) images: Arc<HashMap<Digest, Arc<Image>>>,
}

impl List {
    /// Applies `update`.
    pub fn apply(&mut self, update: Update) {
        match update {
            Update::Listing(images) => {
                let images = images.into_iter();
                self.images = Arc::new(
                    images
                        .map(|image| (image.id.clone(), Arc::new(image)))
                        .collect(),
                );
            }
            Update::Listed(image) => {
                Arc::make_mut(&mut self.images).insert(image.id.clone(), Arc::new(image));
            }
            Update::Removed(id) => {
                Arc::make_mut(&mut self.images).remove(&id);
            }
        }
    }

    /// The images listed, in no order.
    pub fn images(&self) -> impl Iterator<Item = &Image> {
        self.images.values().map(Arc::as_ref)
    }
}

/// The runtime's image list, followed (D121).
pub trait Images: Send + Sync {
    /// Sends the image list, then each change, until `updates` closes or the runtime is lost after
    /// [`Node::stop`](crate::Node::stop). The list comes again every [`RELIST`] and when the runtime's hints stopped;
    /// while the runtime cannot be reached, nothing is sent.
    fn follow(self: Arc<Self>, updates: mpsc::Sender<Update>) -> BoxFuture<'static, ()>;
}

/// Why a watch stopped.
#[derive(Debug)]
pub(crate) enum Lost {
    /// The runtime cannot be asked, or its hints cannot be followed; the reason is logged.
    Unreachable(String),
    /// The hints stopped.
    Ended,
    /// Nobody reads the updates any more.
    Closed,
}

/// Follows the list on `socket` until `updates` closes, or until it is lost once the agent is `stopping`: `watch` runs a
/// source of hints into the sender it is given, and returns why it stopped; it is run again after [`RETRY`].
pub(crate) async fn follow<W, F>(
    socket: &Path,
    updates: &mpsc::Sender<Update>,
    every: Duration,
    runtime: &str,
    stopping: &Stopping,
    mut watch: W,
) where
    W: FnMut(mpsc::Sender<()>) -> F,
    F: Future<Output = Lost>,
{
    // A runtime out of reach warns at the first loss after a list was read, and the retries log at debug.
    let mut listed = true;
    let mut wait = RETRY;
    loop {
        let started = tokio::time::Instant::now();
        let (hint, hints) = mpsc::channel(1);
        let lost = tokio::select! {
            () = updates.closed() => return,
            lost = relist(socket, updates, every, hints, watch(hint), &mut listed) => lost,
        };
        // The agent's own teardown cut the connection: that is no failure to report.
        if stopping.is_set() {
            return;
        }
        // The list can be read and its hints cannot be followed, as with no inotify instance left: each try costs a
        // whole listing.
        let hintless = listed && started.elapsed() < SETTLE * 2;
        if !hintless {
            wait = RETRY;
        }
        let first = wait == RETRY;
        match lost {
            Lost::Closed => return,
            Lost::Unreachable(error) if listed && first => {
                warn!(%error, "{runtime}'s image list cannot be followed: reading it again");
            }
            Lost::Unreachable(error) => {
                debug!(%error, "{runtime}'s image list cannot be followed: reading it again");
            }
            Lost::Ended if first => {
                warn!("{runtime}'s image hints stopped: reading its image list again");
            }
            Lost::Ended => {
                debug!("{runtime}'s image hints stopped: reading its image list again");
            }
        }
        listed = false;
        tokio::select! {
            () = updates.closed() => return,
            () = tokio::time::sleep(wait) => {}
        }
        if hintless {
            wait = (wait * 2).min(every);
        }
    }
}

/// How long after a watch starts, and after each hint, the list is read once more (D127). No answer tells when the
/// runtime holds the subscription: containerd sends no header before its first event, and an image made between the
/// first read and then has no hint. containerd's CRI plugin publishes each reference's event before it lists the
/// reference (v2.3.7 `internal/cri/server/images/image_pull.go:203-217`), so the read at the last hint of a pull may
/// miss its repository digest.
const SETTLE: Duration = Duration::from_secs(1);

/// Reads the list at the start, [`SETTLE`] after the start and after the last hint, every `every` and at each hint,
/// and sends it or what changed, until `watching` ends. Each read sets `listed`.
async fn relist(
    socket: &Path,
    updates: &mpsc::Sender<Update>,
    every: Duration,
    mut hints: mpsc::Receiver<()>,
    watching: impl Future<Output = Lost>,
    listed: &mut bool,
) -> Lost {
    let mut watching = std::pin::pin!(watching);
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut settle = std::pin::pin!(tokio::time::sleep(SETTLE));
    let mut settling = true;
    let mut known: HashMap<Digest, Image> = HashMap::new();
    loop {
        let whole = tokio::select! {
            lost = &mut watching => return lost,
            _ = tick.tick() => true,
            Some(()) = hints.recv() => {
                settle.as_mut().reset(tokio::time::Instant::now() + SETTLE);
                settling = true;
                false
            }
            () = &mut settle, if settling => {
                settling = false;
                false
            }
        };
        let images: Vec<Image> = match cri::list_images(socket).await {
            Ok(images) => images.iter().filter_map(Image::from_listed).collect(),
            Err(e) => return Lost::Unreachable(e.to_string()),
        };
        *listed = true;
        let sent = if whole {
            known = images
                .iter()
                .map(|image| (image.id.clone(), image.clone()))
                .collect();
            vec![Update::Listing(images)]
        } else {
            changes(&mut known, images)
        };
        for update in sent {
            if updates.send(update).await.is_err() {
                return Lost::Closed;
            }
        }
    }
}

/// What changed from `known` to `images`; `known` becomes `images`.
fn changes(known: &mut HashMap<Digest, Image>, images: Vec<Image>) -> Vec<Update> {
    let mut now: HashMap<Digest, Image> = images
        .into_iter()
        .map(|image| (image.id.clone(), image))
        .collect();
    let mut updates: Vec<Update> = known
        .keys()
        .filter(|id| !now.contains_key(*id))
        .map(|id| Update::Removed(id.clone()))
        .collect();
    updates.extend(
        now.values()
            .filter(|image| known.get(&image.id) != Some(*image))
            .map(|image| Update::Listed(image.clone())),
    );
    std::mem::swap(known, &mut now);
    updates
}

#[cfg(test)]
mod tests;
