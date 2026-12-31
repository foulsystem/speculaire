// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Discovery from peers (D126): what the node holds of a root, then what peers list about each target, before upstream.
//! The walk is upstream's, from `Origin::Peers`; a peer's list is a hint, which `Discovery::referred` checks.
//!
//! Each manifest and blob comes from the store when held, else from peers by digest with the fetcher, which checks it
//! in flight and denies a peer that sends wrong bytes (D52, D102). One that peers list, or the index names, and do not
//! give sends the root upstream, as when they give none (D336).

use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;
use speculaire_mirror::request::Kind as Wanted;
use speculaire_oci::reference::Digest;
use speculaire_runtime::content::Content;

use super::{Discovery, Error};
use crate::metrics::{self, Outcome};

/// What the node holds of a manifest: the runtime's content, or the blob cache where the node relays (D67).
pub trait Local: Send + Sync {
    /// The manifest `digest`, when the node holds it and it is at most `max` bytes.
    fn manifest<'a>(
        &'a self,
        digest: &'a Digest,
        max: u64,
    ) -> Pin<Box<dyn Future<Output = Option<Bytes>> + Send + 'a>>;
}

impl<C: Content> Local for C {
    fn manifest<'a>(
        &'a self,
        digest: &'a Digest,
        max: u64,
    ) -> Pin<Box<dyn Future<Output = Option<Bytes>> + Send + 'a>> {
        Box::pin(async move {
            let blob = self.open(digest).await.ok().flatten()?;
            blob.read_all(max).await.ok()
        })
    }
}

impl Discovery {
    /// The manifest of `root` from the node's content, else the store or peers.
    pub(super) async fn held(&self, root: &Digest) -> Result<Option<Bytes>, Error> {
        if let Some(bytes) = self.local.manifest(root, self.limits.manifest).await {
            return Ok(Some(bytes));
        }
        self.nearby_bytes(Wanted::Manifest, root, self.limits.manifest)
            .await
    }

    /// `digest` from the store, else from peers, up to `max` bytes.
    pub(super) async fn nearby_bytes(
        &self,
        wanted: Wanted,
        digest: &Digest,
        max: u64,
    ) -> Result<Option<Bytes>, Error> {
        if let Some(bytes) = self.store.read(digest).await? {
            return Ok(Some(bytes.into()));
        }
        let Some(bytes) = self.peers.whole_up_to(wanted, digest, max).await else {
            metrics::fetched_from_peers(Outcome::NotFound);
            return Ok(None);
        };
        metrics::fetched_from_peers(Outcome::Ok);
        Ok(Some(bytes))
    }
}

#[cfg(test)]
mod tests;
