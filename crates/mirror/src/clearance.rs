// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Whether a pod with no pull secret could pull a manifest itself (D298). The runtime asks the mirror without the pod's
//! credentials, so the mirror serves a manifest from the node or from peers only when the node's own credentials pull it
//! from upstream; else the runtime goes upstream, which checks the pod's. A tag from peers is served only when it names
//! the digest upstream's check names (D331). `mirror.check_access = false` turns the checks off (D310).

use std::collections::HashMap;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures_util::future::{Either, select};
use http::header::ACCEPT;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use metrics::{Counter, counter};
use speculaire_oci::manifest::{self, Children};
use speculaire_oci::reference::Digest;
use speculaire_registry::{Client, Request};
use speculaire_runtime::registries::{Reference, Registries};
use tokio::sync::Notify;
use tracing::{debug, info};

use crate::metrics::{CLEARANCES, TAG_UNCONFIRMED};

/// How long a check holds.
pub const CHECKED_FOR: Duration = Duration::from_secs(300);

/// How many checks are kept: references come from pod specs.
const MAX_SEEN: usize = 4096;

/// How many of the manifests an index lists a tag opens: an image has a manifest and an attestation per platform, and
/// an index may list 20 000 (D387).
const MAX_VOUCHED: usize = 128;

/// The header in which upstream names the digest of the manifest it answers (OCI distribution-spec v1.1.1
/// `spec.md:213`).
const CONTENT_DIGEST: &str = "docker-content-digest";

/// What upstream answered a check, over all of a name's endpoints, in rising order: one that serves is enough, else
/// a refusal, else a `404`; a failure counts only when no endpoint answers, as an insecure registry's HTTPS endpoint
/// fails before its HTTP one answers.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Checked {
    /// No answer, or another status.
    Failed,
    /// A `404`: no source has it.
    Absent,
    /// A `401` or a `403`: the node's credentials do not pull it.
    Closed,
    /// A `200`, with the digest it names, if a valid one.
    Open(Option<Digest>),
}

impl Checked {
    /// The `result` labels, in declaration order.
    const LABELS: [&'static str; 4] = ["failed", "absent", "closed", "open"];

    /// The place of the `result` label in [`Self::LABELS`].
    const fn rank(&self) -> usize {
        match self {
            Self::Failed => 0,
            Self::Absent => 1,
            Self::Closed => 2,
            Self::Open(_) => 3,
        }
    }
}

/// Whether the node may serve a reference, as the last check found.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Access {
    /// Upstream does not serve it to the node, or has not said so.
    Closed,
    /// Upstream serves it to the node, naming this digest, if it named a valid one; a digest a tag resolved to opens
    /// with none, as its content proves it.
    Open(Option<Digest>),
}

/// The last access to a reference, and when upstream gave it.
#[derive(Clone, Debug)]
struct Seen {
    access: Access,
    at: Instant,
}

impl Seen {
    /// Whether the access still holds at `now`.
    fn holds(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.at) < CHECKED_FOR
    }
}

/// Why a tag peers resolved is not served: the `reason` label of [`TAG_UNCONFIRMED`].
#[derive(Clone, Copy, Debug)]
enum Unconfirmed {
    /// Upstream named another digest: the tag moved, or the peers lie.
    OtherDigest,
    /// Upstream named no valid digest, so the peers' cannot be checked.
    NoDigest,
}

impl Unconfirmed {
    const ALL: [Self; 2] = [Self::OtherDigest, Self::NoDigest];

    const fn label(self) -> &'static str {
        match self {
            Self::OtherDigest => "other_digest",
            Self::NoDigest => "no_digest",
        }
    }
}

/// The checks of the references the mirror served, kept [`CHECKED_FOR`], by name and reference.
pub struct Clearance {
    registries: Arc<dyn Registries>,
    /// The authority of the node's own mirror, which the registry config may list first.
    mirror: String,
    client: Arc<Client>,
    seen: Mutex<HashMap<String, Seen>>,
    counts: [Counter; 4],
    /// By [`Unconfirmed`], in [`Unconfirmed::ALL`]'s order.
    unconfirmed: [Counter; 2],
    /// `mirror.check_access`, live.
    checking: AtomicBool,
}

impl Clearance {
    /// Checks with `client` through `registries`, leaving out the endpoint `mirror`.
    #[must_use]
    pub fn new(registries: Arc<dyn Registries>, client: Arc<Client>, mirror: String) -> Self {
        let counts = Checked::LABELS.map(|label| counter!(CLEARANCES, "result" => label));
        let unconfirmed =
            Unconfirmed::ALL.map(|reason| counter!(TAG_UNCONFIRMED, "reason" => reason.label()));
        Self {
            registries,
            mirror,
            client,
            seen: Mutex::new(HashMap::new()),
            counts,
            unconfirmed,
            checking: AtomicBool::new(true),
        }
    }

    /// Takes up `mirror.check_access`, logging a change: off, every manifest is open, unchecked (D310).
    pub fn set(&self, checking: bool) {
        if self.checking.swap(checking, Ordering::Relaxed) == checking {
            return;
        }
        if checking {
            info!(
                "mirror.check_access is on: the mirror serves a manifest only when upstream gives it to the node (D298)"
            );
        } else {
            info!(
                "mirror.check_access is off: the mirror serves any pod every manifest the node or its peers hold (D310)"
            );
        }
    }

    /// Whether upstream serves `reference` of `name` (`docker.io/library/busybox`) to the node's own credentials: a
    /// `HEAD` of the manifest, whose verdict holds [`CHECKED_FOR`]. A digest is checked under its own name: the node
    /// serves content by digest whatever the name. When upstream does not answer, a reference last seen open stays
    /// open: one made private during an outage is served until it ends. Always open while `mirror.check_access` is off.
    pub async fn open(&self, name: &str, reference: Reference<'_>) -> bool {
        self.open_at(name, reference, Instant::now()).await
    }

    /// What `fetch`, a manifest of `name` from peers, brings, when [`Self::open`] finds `reference` open and, for a
    /// tag, when `digest` of it, the digest the mirror computed of the peers' bytes, is the one upstream's check named
    /// (D331). The check starts once `fetch` tells `found` it found peers to ask, and runs beside their answer, which
    /// then waits for the longer of the two rather than both (D310). A fetch that finds no peer sends no check. `None`
    /// once either says no, the other then dropped. While `mirror.check_access` is off, what `fetch` brings, unchecked.
    pub async fn beside<T>(
        &self,
        name: &str,
        reference: Reference<'_>,
        found: &Notify,
        fetch: impl Future<Output = Option<T>>,
        digest: fn(&T) -> Option<&Digest>,
    ) -> Option<T> {
        if !self.checking() {
            return fetch.await;
        }
        let check = async {
            found.notified().await;
            self.access_at(name, reference, Instant::now()).await
        };
        let (fetched, access) = match select(pin!(fetch), pin!(check)).await {
            Either::Left((fetched, check)) => {
                let fetched = fetched?;
                // A fetch that never said it asked peers still waits for the check.
                found.notify_one();
                (fetched, check.await)
            }
            Either::Right((Access::Closed, _)) => return None,
            Either::Right((access, fetch)) => (fetch.await?, access),
        };
        let Access::Open(named) = access else {
            return None;
        };
        // A digest is its content's: the fetcher checked the bytes against it.
        let Reference::Tag(tag) = reference else {
            return Some(fetched);
        };
        let resolved = digest(&fetched);
        let unconfirmed = match (&named, resolved) {
            (Some(named), Some(resolved)) if named == resolved => return Some(fetched),
            (Some(_), _) => Unconfirmed::OtherDigest,
            (None, _) => Unconfirmed::NoDigest,
        };
        self.unconfirmed[unconfirmed as usize].increment(1);
        info!(
            name,
            tag,
            upstream = ?named,
            peers = ?resolved,
            reason = unconfirmed.label(),
            "peers resolved a tag to a digest upstream does not name; the runtime resolves it upstream"
        );
        None
    }

    fn checking(&self) -> bool {
        self.checking.load(Ordering::Relaxed)
    }

    async fn open_at(&self, name: &str, reference: Reference<'_>, now: Instant) -> bool {
        !self.checking() || self.access_at(name, reference, now).await != Access::Closed
    }

    /// What upstream says of `reference` at `now`, kept [`CHECKED_FOR`]: the digest a `200` named is kept with it, and
    /// compared with until the access is checked again.
    async fn access_at(&self, name: &str, reference: Reference<'_>, now: Instant) -> Access {
        let (Reference::Tag(text) | Reference::Digest(text)) = reference;
        // No name holds a space.
        let key = format!("{name} {text}");
        let last = self.seen().get(&key).cloned();
        if let Some(seen) = &last
            && seen.holds(now)
        {
            return seen.access.clone();
        }
        let checked = self.check(name, reference).await;
        self.counts[checked.rank()].increment(1);
        let access = match checked {
            Checked::Open(named) => Some(Access::Open(named)),
            Checked::Closed => Some(Access::Closed),
            Checked::Absent => {
                // An open verdict before the 404 is no longer the last one: a failure after it opens nothing (D298).
                self.seen().remove(&key);
                None
            }
            Checked::Failed => last
                .map(|seen| seen.access)
                .filter(|access| *access != Access::Closed),
        };
        let Some(access) = access else {
            return Access::Closed;
        };
        self.keep(
            key,
            Seen {
                access: access.clone(),
                at: now,
            },
        );
        access
    }

    /// Opens `digest`, which a tag of `name` that [`Self::open`] found open resolves to, and the first `MAX_VOUCHED`
    /// manifests it lists when `bytes`, its manifest, is an index, for [`CHECKED_FOR`]: the credentials that pull a tag
    /// pull what is below it, so the runtime's next requests need no check. Nothing while `mirror.check_access` is off,
    /// when nothing opened the tag.
    pub fn vouch(&self, name: &str, digest: &Digest, bytes: &[u8]) {
        if !self.checking() {
            return;
        }
        let at = Instant::now();
        let below = match manifest::children(bytes) {
            Ok(Children::Index { manifests }) => manifests,
            _ => Vec::new(),
        };
        let below = below.iter().take(MAX_VOUCHED).map(|child| &child.digest);
        for digest in std::iter::once(digest).chain(below) {
            self.keep(
                format!("{name} {digest}"),
                Seen {
                    access: Access::Open(None),
                    at,
                },
            );
        }
    }

    /// Keeps `seen` for `key`, making room first when [`MAX_SEEN`] are kept: the stale go, else all.
    fn keep(&self, key: String, seen: Seen) {
        let mut kept = self.seen();
        if kept.len() >= MAX_SEEN {
            kept.retain(|_, kept| kept.holds(seen.at));
            if kept.len() >= MAX_SEEN {
                kept.clear();
            }
        }
        kept.insert(key, seen);
    }

    async fn check(&self, name: &str, reference: Reference<'_>) -> Checked {
        let (Reference::Tag(text) | Reference::Digest(text)) = reference;
        let sources = match self.registries.sources(name, reference) {
            Ok(sources) => sources,
            Err(err) => {
                debug!(name, error = %err, "no source to check");
                return Checked::Failed;
            }
        };
        let mut telling = Checked::Failed;
        for source in sources {
            // Both runtimes accept the OCI and the Docker v2 indexes, so upstream answers the form it holds, which
            // they would get: an index, not one platform's manifest (D331).
            let request = Request {
                method: Method::HEAD,
                path: format!("/{}/manifests/{text}", source.repository),
                repository: source.repository.clone(),
                headers: vec![(ACCEPT, HeaderValue::from_static(manifest::ACCEPT))],
            };
            for endpoint in source
                .candidates
                .iter()
                .filter(|endpoint| endpoint.authority != self.mirror)
            {
                let checked = match self
                    .client
                    .send(endpoint, &source.credentials, &request)
                    .await
                {
                    Ok(response) => match response.status {
                        StatusCode::OK => return Checked::Open(named(&response.headers)),
                        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Checked::Closed,
                        StatusCode::NOT_FOUND => Checked::Absent,
                        _ => Checked::Failed,
                    },
                    Err(err) => {
                        debug!(name, error = %err, "upstream does not answer a check");
                        Checked::Failed
                    }
                };
                telling = telling.max(checked);
            }
        }
        debug!(
            name,
            reference = text,
            checked = ?telling,
            "upstream does not serve the node"
        );
        telling
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, HashMap<String, Seen>> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The digest the first `Docker-Content-Digest` of `headers` names, when a valid one; registries before OCI distribution-spec v1.1.1 may send
/// none (`spec.md:211` on main).
fn named(headers: &HeaderMap) -> Option<Digest> {
    let value = headers.get(CONTENT_DIGEST)?.to_str().ok()?;
    Digest::parse(value.trim()).ok()
}

#[cfg(test)]
pub(crate) mod tests;
