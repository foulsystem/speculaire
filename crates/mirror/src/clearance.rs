//! Whether a pod with no pull secret could pull a manifest itself (D298). The runtime asks the mirror without the pod's
//! credentials, so the mirror serves a manifest from the node or from peers only when the node's own credentials pull it
//! from upstream; else the runtime goes upstream, which checks the pod's. `mirror.check_access = false` turns the
//! checks off (D310).

use std::collections::HashMap;
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures_util::future::{Either, select};
use http::header::ACCEPT;
use http::{HeaderValue, Method, StatusCode};
use metrics::{Counter, counter};
use speculaire_oci::manifest::{self, Children};
use speculaire_oci::reference::Digest;
use speculaire_registry::{Client, Request};
use speculaire_runtime::registries::{Reference, Registries};
use tokio::sync::Notify;
use tracing::{debug, info};

use crate::metrics::CLEARANCES;

/// How long a check holds.
pub const CHECKED_FOR: Duration = Duration::from_secs(300);

/// How many checks are kept: references come from pod specs.
const MAX_SEEN: usize = 4096;

/// What upstream answered a check, over all of a name's endpoints, in rising order: one that serves is enough, else
/// a refusal, else a `404`; a failure counts only when no endpoint answers, as an insecure registry's HTTPS endpoint
/// fails before its HTTP one answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Checked {
    /// No answer, or another status.
    Failed,
    /// A `404`: no source has it.
    Absent,
    /// A `401` or a `403`: the node's credentials do not pull it.
    Closed,
    /// A `200`.
    Open,
}

impl Checked {
    const ALL: [Self; 4] = [Self::Failed, Self::Absent, Self::Closed, Self::Open];

    /// The `result` label.
    const fn label(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Closed => "closed",
            Self::Failed => "failed",
            Self::Open => "open",
        }
    }
}

/// The last verdict on a reference, and when upstream gave it.
#[derive(Clone, Copy, Debug)]
struct Seen {
    open: bool,
    at: Instant,
}

impl Seen {
    /// Whether the verdict still holds at `now`.
    fn holds(self, now: Instant) -> bool {
        now.saturating_duration_since(self.at) < CHECKED_FOR
    }
}

/// The checks of the references the mirror served, kept [`CHECKED_FOR`], by name and reference.
pub struct Clearance {
    registries: Arc<dyn Registries>,
    /// The authority of the node's own mirror, which the registry config may list first.
    mirror: String,
    client: Client,
    seen: Mutex<HashMap<String, Seen>>,
    counts: [Counter; 4],
    /// `mirror.check_access`, live.
    checking: AtomicBool,
}

impl Clearance {
    /// Checks through `registries`, leaving out the endpoint `mirror`.
    #[must_use]
    pub fn new(registries: Arc<dyn Registries>, mirror: String) -> Self {
        let counts = Checked::ALL.map(|checked| counter!(CLEARANCES, "result" => checked.label()));
        Self {
            registries,
            mirror,
            client: Client::new(),
            seen: Mutex::new(HashMap::new()),
            counts,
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

    /// What `fetch`, a manifest of `name` from peers, brings, when [`Self::open`] finds `reference` open. The check
    /// starts once `fetch` tells `found` it found peers to ask, and runs beside their answer, which then waits for the
    /// longer of the two rather than both (D310). A fetch that finds no peer sends no check. `None` once either says no,
    /// the other then dropped.
    pub async fn beside<T>(
        &self,
        name: &str,
        reference: Reference<'_>,
        found: &Notify,
        fetch: impl Future<Output = Option<T>>,
    ) -> Option<T> {
        let check = async {
            found.notified().await;
            self.open(name, reference).await
        };
        match select(pin!(fetch), pin!(check)).await {
            Either::Left((fetched, check)) => {
                let fetched = fetched?;
                // A fetch that never said it asked peers still waits for the check.
                found.notify_one();
                check.await.then_some(fetched)
            }
            Either::Right((open, fetch)) => {
                if open {
                    fetch.await
                } else {
                    None
                }
            }
        }
    }

    async fn open_at(&self, name: &str, reference: Reference<'_>, now: Instant) -> bool {
        if !self.checking.load(Ordering::Relaxed) {
            return true;
        }
        let (Reference::Tag(text) | Reference::Digest(text)) = reference;
        // No name holds a space.
        let key = format!("{name} {text}");
        let last = self.seen().get(&key).copied();
        if let Some(seen) = last
            && seen.holds(now)
        {
            return seen.open;
        }
        let checked = self.check(name, reference).await;
        // `ALL` is in declaration order.
        self.counts[checked as usize].increment(1);
        let open = match checked {
            Checked::Open => Some(true),
            Checked::Closed => Some(false),
            Checked::Absent => None,
            Checked::Failed => last.filter(|seen| seen.open).map(|_| true),
        };
        if let Some(open) = open {
            self.keep(key, Seen { open, at: now });
        }
        open.unwrap_or(false)
    }

    /// Opens `digest`, which a tag of `name` that [`Self::open`] found open resolves to, and the manifests it lists
    /// when `bytes`, its manifest, is an index, for [`CHECKED_FOR`]: the credentials that pull a tag pull what is below
    /// it, so the runtime's next requests need no check. Nothing while `mirror.check_access` is off, when nothing opened
    /// the tag.
    pub fn vouch(&self, name: &str, digest: &Digest, bytes: &[u8]) {
        if !self.checking.load(Ordering::Relaxed) {
            return;
        }
        let at = Instant::now();
        let below = match manifest::children(bytes) {
            Ok(Children::Index { manifests }) => manifests,
            _ => Vec::new(),
        };
        for digest in std::iter::once(digest).chain(&below) {
            self.keep(format!("{name} {digest}"), Seen { open: true, at });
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
                        StatusCode::OK => return Checked::Open,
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
            checked = telling.label(),
            "upstream does not serve the node"
        );
        telling
    }

    fn seen(&self) -> std::sync::MutexGuard<'_, HashMap<String, Seen>> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
pub(crate) mod tests;
