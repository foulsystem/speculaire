// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! An in-memory copy of containerd's image store in `k8s.io`: each image name and the digest it targets (D15).
//!
//! The gate looks an image up while it holds the runtime's NRI call, so a lookup reads a snapshot that the follower
//! swaps and takes no lock. The store is filled by one images `List`, then kept by the `/images/*` events, and listed
//! again whenever the event stream ends and every [`RECONCILE`] in between. The events name the image and carry no
//! digest (v2.3.7 `core/metadata/images.go:169,270,337`), so each create or update is followed by a `Get`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use containerd_client::services::v1::images_client::ImagesClient;
use containerd_client::services::v1::{
    GetImageRequest, Image, ImageCreate, ImageDelete, ImageUpdate, ListImagesRequest,
};
use containerd_client::tonic::transport::Channel;
use containerd_client::tonic::{Code, Request, Status};
use containerd_client::types::Envelope;
use prost::Message as _;
use speculaire_oci::reference::Digest;
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;
use tracing::debug;

use super::events::{BACKLOG, Lost, forward};
use super::{Containerd, NAMESPACE, with_namespace};
use crate::cri::MAX_LIST;

/// How often the images are listed again, for a change whose event was lost.
pub const RECONCILE: Duration = Duration::from_secs(60);

/// How long after subscribing the images are listed once more: containerd answers a subscription only with its first
/// event, so an image created while the first listing ran may have no event.
const SETTLE: Duration = Duration::from_secs(1);

const CREATE: &str = "/images/create";
const UPDATE: &str = "/images/update";
const DELETE: &str = "/images/delete";

/// What an event of containerd says about an image of `k8s.io`.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// The image was created, or its target or labels changed: its name.
    Changed(String),
    /// The image was deleted: its name.
    Deleted(String),
}

/// The image event `envelope` stands for, if it is one of `k8s.io`.
#[must_use]
pub fn event(envelope: &Envelope) -> Option<Event> {
    if envelope.namespace != NAMESPACE {
        return None;
    }
    let event = envelope.event.as_ref()?.value.as_slice();
    match envelope.topic.as_str() {
        CREATE => Some(Event::Changed(ImageCreate::decode(event).ok()?.name)),
        UPDATE => Some(Event::Changed(ImageUpdate::decode(event).ok()?.name)),
        DELETE => Some(Event::Deleted(ImageDelete::decode(event).ok()?.name)),
        _ => None,
    }
}

/// Each change is a new map, which shares the names (D107).
type Images = HashMap<Arc<str>, Digest>;

/// The images of `k8s.io` by name, each with the digest of its target: an index or a manifest.
#[derive(Debug, Default)]
pub struct Store {
    images: ArcSwap<Images>,
}

impl Store {
    /// The target of the image named `name`, a reference the CRI normalised, such as
    /// `docker.io/library/busybox:1.37`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Digest> {
        self.images.load().get(name).cloned()
    }

    /// Every image name, for a comparison with what containerd lists.
    #[must_use]
    pub fn names(&self) -> Vec<String> {
        let images = self.images.load();
        images.keys().map(ToString::to_string).collect()
    }
}

/// A store holding the images given, as a test or a benchmark fills it.
impl FromIterator<(String, Digest)> for Store {
    fn from_iter<I: IntoIterator<Item = (String, Digest)>>(images: I) -> Self {
        let images = images.into_iter();
        let images = images.map(|(name, digest)| (name.into(), digest)).collect();
        Self {
            images: ArcSwap::from_pointee(images),
        }
    }
}

impl Containerd {
    /// Keeps `store` equal to containerd's image store in `k8s.io` until the agent stops; dropping the future stops it
    /// sooner.
    pub async fn keep(&self, store: &Store) {
        self.keep_every(store, RECONCILE).await;
    }

    /// The target of the image named `name`, asked of containerd itself: for a name a [`Store`] lacks, whose image may be
    /// newer than its copy. `None` too when containerd does not answer.
    pub(crate) async fn image(&self, name: &str) -> Option<Digest> {
        get(self.channel().await?, name.to_owned())
            .await
            .unwrap_or_else(|status| {
                debug!(name, %status, "containerd's image store does not answer");
                None
            })
    }

    /// [`Containerd::keep`], listing every `every`.
    async fn keep_every(&self, store: &Store, every: Duration) {
        self.follow("images", std::future::pending(), || {
            self.watch_images(store, every)
        })
        .await;
    }

    /// Subscribes to the image events, then lists every `every`, and once [`SETTLE`] after subscribing, and applies
    /// each event in between.
    async fn watch_images(&self, store: &Store, every: Duration) -> Lost {
        let Some(channel) = self.channel().await else {
            return Lost::Unreachable;
        };
        let (sender, mut events) = mpsc::channel(BACKLOG);
        let mut subscription =
            std::pin::pin!(forward(channel.clone(), &[CREATE, UPDATE, DELETE], sender));
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut settle = std::pin::pin!(tokio::time::sleep(SETTLE));
        let mut settled = false;
        // Each listing, or each event applied to a copy of the last snapshot, is published as a new snapshot.
        loop {
            let images = tokio::select! {
                ended = &mut subscription => {
                    return match ended {
                        Ok(()) => Lost::Ended,
                        Err(status) => Lost::Call(status),
                    };
                }
                _ = tick.tick() => list(channel.clone()).await,
                () = &mut settle, if !settled => {
                    settled = true;
                    list(channel.clone()).await
                }
                // The subscription holds the sender: `events` stays open while it runs.
                Some(envelope) = events.recv() => match event(&envelope) {
                    Some(event) => {
                        let mut images = Images::clone(&store.images.load());
                        apply(channel.clone(), &mut images, event).await.map(|()| images)
                    }
                    None => continue,
                },
            };
            match images {
                Ok(images) => store.images.store(Arc::new(images)),
                Err(status) => return Lost::Call(status),
            }
        }
    }
}

/// Every image of [`NAMESPACE`] with a target digest that parses.
async fn list(channel: Channel) -> Result<Images, Status> {
    let mut request = Request::new(ListImagesRequest {
        filters: Vec::new(),
    });
    with_namespace(&mut request);
    let images = ImagesClient::new(channel)
        .max_decoding_message_size(MAX_LIST)
        .list(request)
        .await?
        .into_inner()
        .images;
    Ok(images.into_iter().filter_map(target).collect())
}

/// Changes `images` as `event` says, reading a changed image again.
async fn apply(channel: Channel, images: &mut Images, event: Event) -> Result<(), Status> {
    let name = match event {
        Event::Deleted(name) => {
            images.remove(name.as_str());
            return Ok(());
        }
        Event::Changed(name) => name,
    };
    match get(channel, name.clone()).await? {
        Some(digest) => images.insert(name.into(), digest),
        // Deleted since: its delete event follows.
        None => images.remove(name.as_str()),
    };
    Ok(())
}

/// The target of the image of [`NAMESPACE`] named `name`: `None` when there is no such image, or its digest does not
/// parse.
async fn get(channel: Channel, name: String) -> Result<Option<Digest>, Status> {
    let mut request = Request::new(GetImageRequest { name });
    with_namespace(&mut request);
    match ImagesClient::new(channel).get(request).await {
        Ok(response) => Ok(response
            .into_inner()
            .image
            .and_then(target)
            .map(|(_, digest)| digest)),
        Err(status) if status.code() == Code::NotFound => Ok(None),
        Err(status) => Err(status),
    }
}

/// The name and target digest of `image`, if the digest parses.
fn target(image: Image) -> Option<(Arc<str>, Digest)> {
    let digest = Digest::parse(&image.target?.digest).ok()?;
    Some((image.name.into(), digest))
}

#[cfg(test)]
mod tests;
