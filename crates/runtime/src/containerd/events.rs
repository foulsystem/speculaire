// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Following containerd's events in [`NAMESPACE`]: one subscription, and the loop that follows again after a loss.

use std::time::Duration;

use containerd_client::services::v1::SubscribeRequest;
use containerd_client::services::v1::events_client::EventsClient;
use containerd_client::tonic::Status;
use containerd_client::tonic::codec::Streaming;
use containerd_client::tonic::transport::Channel;
use containerd_client::types::Envelope;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use super::{Containerd, NAMESPACE};

/// How long to wait before following again, after containerd went away.
pub(super) const RETRY: Duration = Duration::from_secs(1);

/// Events a subscription may hold while a listing runs.
pub(super) const BACKLOG: usize = 1024;

/// Why following stopped.
pub(super) enum Lost {
    /// No containerd to connect to.
    Unreachable,
    /// A call failed.
    Call(Status),
    /// The event stream ended.
    Ended,
    /// Nobody reads what is followed any more.
    Closed,
}

/// The events of `topics` in [`NAMESPACE`], from one subscription.
pub(super) async fn subscribe(
    channel: Channel,
    topics: &[&str],
) -> Result<Streaming<Envelope>, Status> {
    let filters = topics
        .iter()
        .map(|topic| format!("namespace=={NAMESPACE:?},topic=={topic:?}"))
        .collect();
    Ok(EventsClient::new(channel)
        .subscribe(SubscribeRequest { filters })
        .await?
        .into_inner())
}

/// Sends the events of `topics` in [`NAMESPACE`] to `events` until the stream ends, or `events` closes.
pub(super) async fn forward(
    channel: Channel,
    topics: &[&str],
    events: mpsc::Sender<Envelope>,
) -> Result<(), Status> {
    let mut stream = subscribe(channel, topics).await?;
    while let Some(envelope) = stream.message().await? {
        if events.send(envelope).await.is_err() {
            break;
        }
    }
    Ok(())
}

impl Containerd {
    /// Runs `watch` again [`RETRY`] after each loss, logged as one of containerd's `what`, until `closed` ends, `watch`
    /// is [`Lost::Closed`], or the agent stops.
    pub(super) async fn follow<F>(
        &self,
        what: &str,
        closed: impl Future<Output = ()>,
        mut watch: impl FnMut() -> F,
    ) where
        F: Future<Output = Lost>,
    {
        let mut closed = std::pin::pin!(closed);
        loop {
            let lost = tokio::select! {
                () = &mut closed => return,
                lost = watch() => lost,
            };
            // The agent's own teardown cut the connection: that is no failure to report.
            if self.stopping().is_set() {
                return;
            }
            match lost {
                Lost::Closed => return,
                Lost::Unreachable => debug!("no containerd to list {what} from"),
                Lost::Call(status) => {
                    warn!(error = %status, "containerd's {what} cannot be followed: listing again");
                }
                Lost::Ended => warn!("the events of containerd's {what} stopped: listing again"),
            }
            tokio::select! {
                () = &mut closed => return,
                () = tokio::time::sleep(RETRY) => {}
            }
        }
    }
}
