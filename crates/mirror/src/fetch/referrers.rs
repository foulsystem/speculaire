// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The referrers peers list for a manifest (D124, D126): the first holders of the manifest are asked for the index of
//! its referrers, and their lists are unioned.
//!
//! A list is a hint: the caller fetches each manifest it names by digest, which checks it (D7), and keeps it only when
//! the manifest itself says what it is about.

use std::collections::HashSet;

use futures_util::future::join_all;
use speculaire_oci::reference::Digest;
use speculaire_oci::referrers::{self, Descriptor};
use tokio::time::timeout;
use tracing::debug;

use super::links::Client;
use super::{Fetcher, Holder, WIDTH, small};

impl Fetcher {
    /// The referrers that the first [`WIDTH`] holders of `target`, in lookup order, list, each once; empty when the
    /// fetcher is not linked or no holder lists any.
    pub async fn referrers(&self, target: &Digest) -> Vec<Descriptor> {
        let Some(link) = self.0.link.get() else {
            return Vec::new();
        };
        let stall = self.settings().stall_timeout;
        let path = format!("/v2/speculaire/referrers/{target}");
        let client = link.links.client();
        let asked = link
            .lookup
            .holders(target)
            .await
            .into_iter()
            .filter(|holder| self.0.allowed(&holder.node))
            .take(WIDTH)
            .map(|holder| {
                let (client, path) = (&client, &path);
                async move {
                    timeout(stall, list(client, &holder, path))
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or_default()
                }
            });
        let mut seen = HashSet::new();
        join_all(asked)
            .await
            .into_iter()
            .flatten()
            .filter(|descriptor| seen.insert(descriptor.digest.clone()))
            .collect()
    }
}

/// The referrers index `holder` serves at `path`; `None` when it gives none.
async fn list(client: &Client, holder: &Holder, path: &str) -> Option<Vec<Descriptor>> {
    let bytes = small(client, holder, path).await?;
    referrers::index(&bytes)
        .map_err(|err| debug!(node = %holder.node, error = %err, "a peer's referrers answer is no index"))
        .ok()
}

#[cfg(test)]
mod tests;
