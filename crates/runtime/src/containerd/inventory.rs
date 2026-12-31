// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! containerd's content in `k8s.io`, the CRI's namespace, as an [`Inventory`]: `List`, then the content events (D99).
//!
//! containerd publishes `/content/create` when a writer commits (v2.4.2 and v2.3.7 `core/metadata/content.go:632`)
//! and `/content/delete` on an explicit delete (`:236`). Its garbage collector deletes content and publishes neither:
//! it names only image deletes and snapshot removals (v2.4.2 `core/metadata/db.go:348-365`). So the content is listed
//! again every [`RECONCILE`], and whenever the event stream ends.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use containerd_client::events::{ContentCreate, ContentDelete};
use containerd_client::services::v1::ListContentRequest;
use containerd_client::services::v1::content_client::ContentClient;
use containerd_client::tonic::transport::Channel;
use containerd_client::tonic::{Request, Status};
use containerd_client::types::Envelope;
use futures_util::future::BoxFuture;
use prost::Message as _;
use speculaire_oci::reference::Digest;
use tokio::sync::mpsc;
use tokio::time::MissedTickBehavior;

use super::events::{BACKLOG, Lost, forward};
use super::{Containerd, NAMESPACE, with_namespace};
use crate::inventory::{Change, Inventory, Update};

/// How often the content is listed again, for what the garbage collector deleted (D99).
pub const RECONCILE: Duration = Duration::from_secs(60);

const CREATE: &str = "/content/create";
const DELETE: &str = "/content/delete";

/// The change an event of containerd stands for: content created or deleted in `k8s.io`, with a digest that
/// parses. Every other event is none.
#[must_use]
pub fn change(envelope: &Envelope) -> Option<Change> {
    if envelope.namespace != NAMESPACE {
        return None;
    }
    let event = envelope.event.as_ref()?.value.as_slice();
    let (digest, change): (String, fn(Digest) -> Change) = match envelope.topic.as_str() {
        CREATE => (ContentCreate::decode(event).ok()?.digest, Change::Added),
        DELETE => (ContentDelete::decode(event).ok()?.digest, Change::Removed),
        _ => return None,
    };
    Digest::parse(&digest).ok().map(change)
}

impl Inventory for Containerd {
    fn follow(self: Arc<Self>, updates: mpsc::Sender<Update>) -> BoxFuture<'static, ()> {
        Box::pin(async move { self.follow_every(&updates, RECONCILE).await })
    }
}

impl Containerd {
    /// Follows the content, listing it every `every`, until `updates` closes or it is lost once the agent stops.
    async fn follow_every(&self, updates: &mpsc::Sender<Update>, every: Duration) {
        self.follow("content", updates.closed(), || self.watch(updates, every))
            .await;
    }

    /// Subscribes to the content events, then lists every `every` and forwards each event in between.
    ///
    /// containerd answers a subscription only with its first event, so the subscription is polled beside the listings.
    /// A change between the subscription and the first listing can wait for the next listing.
    async fn watch(&self, updates: &mpsc::Sender<Update>, every: Duration) -> Lost {
        let Some(channel) = self.channel().await else {
            return Lost::Unreachable;
        };
        let (sender, mut events) = mpsc::channel(BACKLOG);
        let mut subscription = std::pin::pin!(forward(channel.clone(), &[CREATE, DELETE], sender));
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let update = tokio::select! {
                ended = &mut subscription => {
                    return match ended {
                        Ok(()) => Lost::Ended,
                        Err(status) => Lost::Call(status),
                    };
                }
                _ = tick.tick() => match list(channel.clone()).await {
                    Ok(listing) => Update::Listing(listing),
                    Err(status) => return Lost::Call(status),
                },
                // The subscription holds the sender: `events` stays open while it runs.
                Some(envelope) = events.recv() => match change(&envelope) {
                    Some(change) => Update::Change(change),
                    None => continue,
                },
            };
            if updates.send(update).await.is_err() {
                return Lost::Closed;
            }
        }
    }
}

/// Every digest in [`NAMESPACE`] that parses.
async fn list(channel: Channel) -> Result<HashSet<Digest>, Status> {
    let mut request = Request::new(ListContentRequest {
        filters: Vec::new(),
    });
    with_namespace(&mut request);
    let mut stream = ContentClient::new(channel)
        .list(request)
        .await?
        .into_inner();
    let mut listing = HashSet::new();
    while let Some(response) = stream.message().await? {
        listing.extend(
            response
                .info
                .into_iter()
                .filter_map(|info| Digest::parse(&info.digest).ok()),
        );
    }
    Ok(listing)
}

#[cfg(test)]
mod tests;
