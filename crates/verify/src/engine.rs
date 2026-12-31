// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The verdict engine: one verdict per key for each root listed, from the artifacts discovery keeps (D20, D151).

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use speculaire_artifacts::discover::{Error, Reason};
use speculaire_artifacts::follow::{Found, Roots};
use speculaire_artifacts::{Artifact, Discovery, Store};
use speculaire_oci::reference::{Digest, Reference, Repository};
use tokio::sync::futures::Notified;
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};
use tracing::{info, instrument, warn};

use crate::report::{Checked, Outcome, undiscovered};
use crate::signature::Signatures;
use crate::trust::{Absent, Held, RootHash, TrustRoot};
use crate::{MatchHash, Policies, Policy, metrics};

/// The target of the audit events (D37).
const AUDIT_TARGET: &str = "speculaire::audit";
/// The first wait before an unverifiable key is verified again; each next wait doubles it (D151).
pub const RETRY_FIRST: Duration = Duration::from_secs(10);
/// The longest wait before an unverifiable key is verified again (D20).
pub const RETRY_MAX: Duration = Duration::from_mins(5);

/// What verification concluded for a key (D20).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every policy matched passes.
    Allow,
    /// A policy fails on the artifacts found, with upstream asked once more (D126): final for the key.
    Rejected {
        /// Why the first policy failing fails, as its first authority or its SBOM check says.
        reason: Arc<str>,
    },
    /// Verification could not conclude, and runs again at `retry_at`.
    Unverifiable {
        /// Why.
        reason: Arc<str>,
        /// When verification runs again.
        retry_at: Instant,
    },
    /// Not verified yet.
    Pending,
}

impl Verdict {
    /// The verdict's state, as the metrics label it.
    #[must_use]
    pub fn state(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Rejected { .. } => "rejected",
            Self::Unverifiable { .. } => "unverifiable",
            Self::Pending => "pending",
        }
    }

    /// Whether `self` and `other` tell the same result, whenever they retry.
    fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Rejected { reason: a }, Self::Rejected { reason: b })
            | (Self::Unverifiable { reason: a, .. }, Self::Unverifiable { reason: b, .. }) => {
                a == b
            }
            _ => self.state() == other.state(),
        }
    }

    fn reason(&self) -> &str {
        match self {
            Self::Rejected { reason } | Self::Unverifiable { reason, .. } => reason,
            Self::Allow | Self::Pending => "",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow | Self::Pending => f.write_str(self.state()),
            Self::Rejected { reason } | Self::Unverifiable { reason, .. } => {
                write!(f, "{}: {reason}", self.state())
            }
        }
    }
}

/// What a verdict is kept under (D20), borrowed so that the gate looks one up without allocating (D107).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Key<'a> {
    /// The image identity: the manifest digest the image was listed with.
    pub image: &'a Digest,
    /// The hash of the policies the image's names match.
    pub policies: MatchHash,
    /// The trust root's hash, none when no trust root is held (D143).
    pub root: Option<RootHash>,
}

/// A verdict looked up: the one kept for the key, or, while the key is re-verified after a policy or trust-root change,
/// the one kept before it, marked stale (D21), as is a rejection in doubt after a change of the image's names or a
/// restart (D393). A pending verdict is never stale.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    /// The verdict.
    pub verdict: Verdict,
    /// Whether it is the verdict of the key before the change.
    pub stale: bool,
}

impl Lookup {
    /// The lookup of a key with no verdict yet.
    pub const PENDING: Self = Self {
        verdict: Verdict::Pending,
        stale: false,
    };
}

/// A verdict kept, under the rest of its key.
#[derive(Clone, Debug)]
pub(crate) struct Kept {
    pub(crate) policies: MatchHash,
    pub(crate) root: Option<RootHash>,
    pub(crate) verdict: Verdict,
    /// When the change came that left `verdict` stale (D21).
    pub(crate) stale_since: Option<Instant>,
}

/// The verdicts kept, in memory (D151), by image identity.
#[derive(Debug, Default)]
pub struct Verdicts {
    pub(crate) kept: RwLock<HashMap<Digest, Vec<Kept>>>,
    /// `verify.stale_max`, in nanoseconds: none until [`Self::set_stale_max`].
    stale_max: AtomicU64,
    /// Wakes the gate's waits at each verdict kept (D41).
    changed: Notify,
    /// The config digest of each root's manifest for the node's platform, as the verifier read it; none when it could
    /// not (D65, D172).
    configs: RwLock<HashMap<Digest, Option<Digest>>>,
}

impl Verdicts {
    /// Sets how long a stale verdict answers after the change that left it stale, `verify.stale_max` (D21).
    pub fn set_stale_max(&self, stale_max: Duration) {
        let nanos = u64::try_from(stale_max.as_nanos()).unwrap_or(u64::MAX);
        self.stale_max.store(nanos, Ordering::Relaxed);
    }

    /// The verdict kept for `key`, stale while it is re-verified; [`Verdict::Pending`] when none is, or when it has
    /// been stale longer than `verify.stale_max` (D21).
    #[must_use]
    pub fn get(&self, key: Key<'_>) -> Lookup {
        let kept = self.kept.read().unwrap_or_else(PoisonError::into_inner);
        let Some(kept) = kept.get(key.image).and_then(|kept| {
            kept.iter()
                .find(|kept| kept.policies == key.policies && kept.root == key.root)
        }) else {
            return Lookup::PENDING;
        };
        match kept.stale_since {
            None => Lookup {
                verdict: kept.verdict.clone(),
                stale: false,
            },
            Some(since) => {
                let stale_max = Duration::from_nanos(self.stale_max.load(Ordering::Relaxed));
                if since.elapsed() < stale_max {
                    Lookup {
                        verdict: kept.verdict.clone(),
                        stale: true,
                    }
                } else {
                    Lookup::PENDING
                }
            }
        }
    }

    /// Completes at the next verdict kept. Enabled before a lookup, it misses none kept after the lookup.
    pub fn changed(&self) -> Notified<'_> {
        self.changed.notified()
    }

    /// Keeps `verdict` for `key`, in place of one kept under an earlier trust root or a stale one, and returns the
    /// verdict kept before, unless a rejection is kept already: it is final (D20).
    pub fn keep(&self, key: Key<'_>, verdict: Verdict) -> Option<Verdict> {
        let before = self.replace(key, verdict);
        self.changed.notify_waiters();
        before
    }

    fn replace(&self, key: Key<'_>, verdict: Verdict) -> Option<Verdict> {
        let mut kept = self.kept.write().unwrap_or_else(PoisonError::into_inner);
        let image = kept.entry(key.image.clone()).or_default();
        match image.iter_mut().find(|kept| kept.policies == key.policies) {
            Some(Kept {
                verdict: Verdict::Rejected { .. },
                root,
                stale_since: None,
                ..
            }) if *root == key.root => None,
            Some(kept) => {
                kept.root = key.root;
                kept.stale_since = None;
                Some(std::mem::replace(&mut kept.verdict, verdict))
            }
            None => {
                image.push(Kept {
                    policies: key.policies,
                    root: key.root,
                    verdict,
                    stale_since: None,
                });
                Some(Verdict::Pending)
            }
        }
    }

    /// Keeps for `image` a verdict under `root` and each hash of `keys`, and drops the others: one kept under both
    /// stays; any other is the one kept under the hash paired with it, stale since `since` unless it was already, or
    /// pending (D21).
    pub(crate) fn rekey(
        &self,
        image: &Digest,
        root: Option<RootHash>,
        keys: &[(MatchHash, Option<MatchHash>)],
        since: Instant,
    ) {
        let mut kept = self.kept.write().unwrap_or_else(PoisonError::into_inner);
        let before = kept.remove(image).unwrap_or_default();
        let after: Vec<Kept> = keys
            .iter()
            .map(|&(policies, previous)| {
                if let Some(same) = before
                    .iter()
                    .find(|kept| kept.policies == policies && kept.root == root)
                {
                    return same.clone();
                }
                let previous = previous
                    .and_then(|previous| before.iter().find(|kept| kept.policies == previous))
                    .filter(|kept| kept.verdict != Verdict::Pending);
                Kept {
                    policies,
                    root,
                    verdict: previous.map_or(Verdict::Pending, |kept| kept.verdict.clone()),
                    stale_since: previous.map(|kept| kept.stale_since.unwrap_or(since)),
                }
            })
            .collect();
        if !after.is_empty() {
            kept.insert(image.clone(), after);
        }
        drop(kept);
        self.changed.notify_waiters();
    }

    /// Moves the verdicts of each image not `known` under `root`, stale since `since` unless they were already (D371).
    fn move_unknown(
        &self,
        known: impl Fn(&Digest) -> bool,
        root: Option<RootHash>,
        since: Instant,
    ) {
        let mut kept = self.kept.write().unwrap_or_else(PoisonError::into_inner);
        let unknown = kept.iter_mut().filter(|(image, _)| !known(image));
        for kept in unknown.flat_map(|(_, kept)| kept) {
            // A pending verdict is never stale.
            if kept.verdict != Verdict::Pending {
                kept.root = root;
                kept.stale_since.get_or_insert(since);
            }
        }
        drop(kept);
        self.changed.notify_waiters();
    }

    /// Leaves the rejections of `image` stale since `since`: they still answer, and the next verdict replaces them.
    fn doubt(&self, image: &Digest, since: Instant) {
        let mut kept = self.kept.write().unwrap_or_else(PoisonError::into_inner);
        for kept in kept.get_mut(image).into_iter().flatten() {
            if matches!(kept.verdict, Verdict::Rejected { .. }) {
                kept.stale_since.get_or_insert(since);
            }
        }
    }

    /// Drops the verdicts of `image` but those under `policies`, and its config digest with the last.
    fn retain(&self, image: &Digest, policies: &[MatchHash]) {
        let mut kept = self.kept.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(verdicts) = kept.get_mut(image) {
            verdicts.retain(|kept| policies.contains(&kept.policies));
            if verdicts.is_empty() {
                kept.remove(image);
            }
        }
        if policies.is_empty() {
            let mut configs = self.configs.write().unwrap_or_else(PoisonError::into_inner);
            configs.remove(image);
        }
    }

    /// Drops the verdicts and the config digest of each image that is `gone`.
    fn forget(&self, gone: impl Fn(&Digest) -> bool) {
        let mut kept = self.kept.write().unwrap_or_else(PoisonError::into_inner);
        kept.retain(|image, _| !gone(image));
        drop(kept);
        let mut configs = self.configs.write().unwrap_or_else(PoisonError::into_inner);
        configs.retain(|image, _| !gone(image));
    }

    /// Whether the config digest of `root`'s manifest is read: one unread is read again at the next verification.
    fn configured(&self, root: &Digest) -> bool {
        let configs = self.configs.read().unwrap_or_else(PoisonError::into_inner);
        configs.get(root).is_some_and(Option::is_some)
    }

    /// Records `config` as the config digest of `root`'s manifest for the node's platform, none when unread.
    pub(crate) fn configure(&self, root: &Digest, config: Option<Digest>) {
        let mut configs = self.configs.write().unwrap_or_else(PoisonError::into_inner);
        configs.insert(root.clone(), config);
    }

    /// Whether `root` may stand for the image of ID `id`: its manifest's config digest is `id`, or it is not recorded
    /// yet, as for a verdict `cache.bin` kept that was not verified again since (D31, D172).
    pub(crate) fn builds(&self, root: &Digest, id: &Digest) -> bool {
        let configs = self.configs.read().unwrap_or_else(PoisonError::into_inner);
        configs
            .get(root)
            .is_none_or(|config| config.as_ref() == Some(id))
    }

    /// How many verdicts are kept in each state.
    fn counts(&self) -> HashMap<&'static str, usize> {
        let kept = self.kept.read().unwrap_or_else(PoisonError::into_inner);
        let mut counts =
            HashMap::from(["allow", "rejected", "unverifiable", "pending"].map(|state| (state, 0)));
        for kept in kept.values().flatten() {
            *counts.entry(kept.verdict.state()).or_default() += 1;
        }
        counts
    }
}

/// What the engine asks of discovery (D126): the artifacts of a root, and upstream's once more before a rejection.
pub trait Discover: Send + Sync + 'static {
    /// The store discovery records into.
    fn store(&self) -> &Store;

    /// Discovers the artifacts of `root`, pulled as `names`.
    fn discover(
        &self,
        root: &Digest,
        names: &[String],
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// Asks the repository `name` upstream for the artifacts of `root` once more, recorded beside those found before:
    /// whether it serves the root.
    fn again(&self, root: &Digest, name: &str) -> impl Future<Output = Result<bool, Error>> + Send;

    /// The config digest of `root`'s manifest for the node's platform; none when it cannot be read (D65, D172).
    fn config(&self, root: &Digest) -> impl Future<Output = Option<Digest>> + Send;
}

impl Discover for Discovery {
    fn store(&self) -> &Store {
        Discovery::store(self)
    }

    async fn discover(&self, root: &Digest, names: &[String]) -> Result<(), Error> {
        Discovery::discover(self, root, names).await.map(drop)
    }

    async fn again(&self, root: &Digest, name: &str) -> Result<bool, Error> {
        Discovery::again(self, root, name).await
    }

    async fn config(&self, root: &Digest) -> Option<Digest> {
        Discovery::config(self, root).await
    }
}

/// What the engine knows of a root listed or fetched.
#[derive(Debug)]
struct Root {
    /// The names it is listed under, else fetched under.
    names: Vec<String>,
    /// What its next verification counts under.
    trigger: Trigger,
    /// The hashes of the policies its names match: a verdict each.
    keys: Vec<MatchHash>,
    /// Whether its artifacts are recorded.
    discovered: bool,
    /// The unverifiable verifications in a row.
    failures: u32,
    /// When it is verified again.
    retry_at: Option<Instant>,
    /// Whether discovery runs for the engine.
    asking: bool,
    /// Upstream asked once more (D126).
    again: Again,
}

/// Upstream asked once more, one name at a time, each verified before the next: no repository's artifacts push another's
/// out of the record before they are verified (D393).
#[derive(Debug, Default)]
struct Again {
    /// The names not asked yet.
    left: Vec<String>,
    /// The names whose repository failed, asked again at the next try, and why.
    failed: Vec<(String, Error)>,
    /// The names whose repository served the root.
    served: Vec<String>,
    /// The keys that passed: artifacts recorded since may have pushed out what they passed on.
    passed: Vec<MatchHash>,
}

impl Again {
    fn of(names: &[String]) -> Self {
        Self {
            left: names.to_vec(),
            ..Self::default()
        }
    }

    /// Follows the names from `before` to `after`: only a new one is still to ask. Whether a rejection made before is in
    /// doubt: there is a new one, or none of those left served the root.
    fn rename(&mut self, before: &[String], after: &[String]) -> bool {
        self.left.retain(|name| after.contains(name));
        self.failed.retain(|(name, _)| after.contains(name));
        self.served.retain(|name| after.contains(name));
        let mut new = after
            .iter()
            .filter(|name| !before.contains(name))
            .peekable();
        let renamed = new.peek().is_some();
        self.left.extend(new.cloned());
        renamed || self.served.is_empty()
    }

    /// Asks again at this try the names that failed, or every one of `names` when none served the root.
    fn retry(&mut self, names: &[String]) {
        let failed = self.failed.drain(..).map(|(name, _)| name);
        if self.served.is_empty() {
            self.left = names.to_vec();
        } else {
            self.left.extend(failed);
        }
    }

    /// Takes in the `outcomes` of `groups`. When a key fails that never passed, gives the name to ask next; with none
    /// left and upstream failing, each such key is unverifiable (D382), and it gives when a pause allows the next try.
    fn settle(
        &mut self,
        policies: &Policies,
        groups: &[Group<'_>],
        outcomes: &mut [Outcome],
    ) -> (Option<String>, Option<Instant>) {
        let mut failing = Vec::new();
        for (group, outcome) in groups.iter().zip(outcomes.iter()) {
            // What a key passed on may have left the record since: its verdict stays.
            if self.passed.contains(&group.hash) {
                continue;
            }
            match outcome {
                Outcome::Pass(_) => self.passed.push(group.hash),
                Outcome::Fail(_) => failing.push(group.hash),
                Outcome::Unverifiable(_) => {}
            }
        }
        if failing.is_empty() {
            return (None, None);
        }
        if !self.left.is_empty() {
            // One whose policies fail first: it is the likeliest to hold their signature.
            let next = next(policies, &self.left, &failing);
            return (Some(self.left.remove(next)), None);
        }
        let Some((reason, paused)) = self.outage() else {
            return (None, None);
        };
        for (group, outcome) in groups.iter().zip(outcomes) {
            if failing.contains(&group.hash) {
                *outcome = Outcome::Unverifiable(reason.clone());
            }
        }
        (None, paused)
    }

    /// Why a policy that fails is not rejected yet, once no name is left to ask, and the end of the pause that ends
    /// first when every repository that failed is paused.
    fn outage(&self) -> Option<(String, Option<Instant>)> {
        // A failure without a pause sorts first.
        let failed = self
            .failed
            .iter()
            .map(|(_, error)| error)
            .min_by_key(|error| floor(error));
        match failed {
            Some(error) => Some((undiscovered(error), floor(error))),
            None if self.served.is_empty() => Some((Reason::Unreachable.to_string(), None)),
            None => None,
        }
    }
}

/// What a verification counts under: what started it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trigger {
    /// The first of a root a manifest fetch made, even when listed since (D152).
    Manifest,
    /// The first after a policy or trust-root change changed a key of the root (D21).
    Reverify,
    /// The first of a root NRI's `Synchronize` named, before any list did (D22).
    Synchronize,
    /// The first of a root a `CreateContainer` named, before any list did (D22).
    GateMiss,
    /// Any other: a listing, a discovery or a retry (D151).
    Event,
}

impl Trigger {
    /// The `trigger` label.
    fn label(self) -> &'static str {
        match self {
            Self::Manifest => "manifest",
            Self::Reverify => "reverify",
            Self::Synchronize => "synchronize",
            Self::GateMiss => "gate_miss",
            Self::Event => "event",
        }
    }
}

/// A root the gate names before any list does, which the engine discovers and verifies at once (D22).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    /// The image identity.
    pub root: Digest,
    /// The names of the image, as the pod spec or the runtime gives them.
    pub names: Vec<String>,
    /// Who asks.
    pub by: Asking,
}

/// Who asks for a root: the `trigger` of its first verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asking {
    /// NRI's `Synchronize`, for a running container.
    Synchronize,
    /// A `CreateContainer` whose verdict is missing.
    GateMiss,
}

impl Root {
    /// The `trigger` label of the verification under way; the next ones are events.
    fn trigger(&mut self) -> &'static str {
        std::mem::replace(&mut self.trigger, Trigger::Event).label()
    }
}

/// What the engine asked of discovery.
#[derive(Debug)]
enum Ask {
    Discover,
    /// Upstream once more, under this name.
    Again(String),
}

/// The policies an image's names match, one group per hash.
struct Group<'a> {
    hash: MatchHash,
    policies: Vec<&'a Policy>,
}

/// The roots of the images the runtime's containers run now, which a change verifies again first (D21). It logs its
/// own errors: an empty set keeps the engine's order.
pub type Running =
    Box<dyn Fn() -> Pin<Box<dyn Future<Output = HashSet<Digest>> + Send>> + Send + Sync>;

/// Keeps a verdict for each key of each root discovery is told of.
pub struct Engine<D> {
    discovery: Arc<D>,
    /// The policies verified against, swapped as a whole when `policy_feed` changes (D21).
    policies: Arc<Policies>,
    policy_feed: watch::Receiver<Arc<Policies>>,
    signatures: Arc<Signatures>,
    /// The trust root verified against, swapped as a whole when `trust` changes (D21).
    held: Held,
    trust: watch::Receiver<Held>,
    verdicts: Arc<Verdicts>,
    roots: HashMap<Digest, Root>,
    asks: JoinSet<(Digest, Ask, Result<bool, Error>)>,
    /// The roots to verify again after a change, in order.
    reverify: VecDeque<Digest>,
    running: Running,
    /// Whether it reads the config digest of each root's manifest.
    configs: bool,
    /// The sender [`Engine::asker`] clones, and its receiver.
    asks_in: (mpsc::UnboundedSender<Asked>, mpsc::UnboundedReceiver<Asked>),
}

impl<D: Discover> Engine<D> {
    /// An engine verifying against the policies `policies` holds and the trust root `trust` holds, and again against
    /// each change of them, the roots `running` gives first (D21).
    #[must_use]
    pub fn new(
        discovery: Arc<D>,
        mut policies: watch::Receiver<Arc<Policies>>,
        signatures: Signatures,
        mut trust: watch::Receiver<Held>,
        running: Running,
    ) -> Self {
        let held = trust.borrow_and_update().clone();
        let current = Arc::clone(&policies.borrow_and_update());
        Self {
            discovery,
            policies: current,
            policy_feed: policies,
            signatures: Arc::new(signatures),
            held,
            trust,
            verdicts: Arc::default(),
            roots: HashMap::new(),
            asks: JoinSet::new(),
            reverify: VecDeque::new(),
            running,
            configs: true,
            asks_in: mpsc::unbounded_channel(),
        }
    }

    /// The engine of a containerd node, which reads no config digest: only CRI-O's image ID is checked against one
    /// (D172, D369).
    #[must_use]
    pub fn without_configs(self) -> Self {
        Self {
            configs: false,
            ..self
        }
    }

    /// The verdicts the engine keeps.
    #[must_use]
    pub fn verdicts(&self) -> &Arc<Verdicts> {
        &self.verdicts
    }

    /// The signature results the engine keeps.
    #[must_use]
    pub fn signatures(&self) -> &Arc<Signatures> {
        &self.signatures
    }

    /// Where the gate asks for the roots no list named yet (D22).
    #[must_use]
    pub fn asker(&self) -> mpsc::UnboundedSender<Asked> {
        self.asks_in.0.clone()
    }

    /// Verifies each root `found` tells of until it closes (D151).
    ///
    /// A root whose names match a policy has a verdict per hash of the policies its names match, pending until its
    /// discovery ends. An unverifiable key is verified again [`RETRY_FIRST`] later, then after twice the wait each
    /// time up to [`RETRY_MAX`], and discovery runs again first while the root's artifacts are not recorded. Before
    /// a rejection, upstream is asked once more (D126).
    ///
    /// A change of the policies or of the trust root's hash swaps them in, and verifies again, one root per turn of
    /// the loop, each root a key of which it changed; until then the key answers the verdict kept under the key it
    /// had, stale (D21).
    pub async fn run(mut self, mut found: mpsc::UnboundedReceiver<Found>) {
        loop {
            let next = self.roots.values().filter_map(|root| root.retry_at).min();
            tokio::select! {
                event = found.recv() => match event {
                    Some(Found::Roots { listed, fetched }) => self.roots(listed, fetched).await,
                    Some(Found::Ended { root, discovered }) => self.ended(&root, discovered).await,
                    None => break,
                },
                Some(asked) = self.asks_in.1.recv() => self.asked(asked),
                Some(answer) = self.asks.join_next() => match answer {
                    Ok((root, ask, answer)) => self.answered(&root, ask, answer).await,
                    Err(e) => warn!(error = %e, "a discovery for verification failed"),
                },
                () = sleep_until(next.unwrap_or_else(Instant::now)), if next.is_some() => self.due().await,
                // An error means the sender is gone: what it held stays.
                Ok(()) = self.policy_feed.changed() => self.changed().await,
                Ok(()) = self.trust.changed() => self.changed().await,
                () = std::future::ready(()), if !self.reverify.is_empty() => self.reverify_next().await,
            }
            self.count();
        }
        self.asks.abort_all();
    }

    /// Swaps in the policies and the trust root held now, and queues each root a key of which changed, its verdicts
    /// stale under their new keys, those the runtime's containers run first (D21).
    async fn changed(&mut self) {
        let policies = Arc::clone(&self.policy_feed.borrow_and_update());
        let previous = std::mem::replace(&mut self.policies, policies);
        let previous_root = self.trust_hash();
        self.held.clone_from(&self.trust.borrow_and_update());
        let trust = self.trust_hash();
        let since = Instant::now();
        if trust != previous_root {
            // What `cache.bin` kept of images no listing named yet.
            self.verdicts
                .move_unknown(|image| self.roots.contains_key(image), trust, since);
        }
        let queued = self.reverify.len();
        for (digest, root) in &mut self.roots {
            let mut keys: Vec<(MatchHash, Option<MatchHash>)> = Vec::new();
            for name in &root.names {
                let Some(hash) = match_hash(&self.policies, name) else {
                    continue;
                };
                if keys.iter().all(|(kept, _)| *kept != hash) {
                    keys.push((hash, match_hash(&previous, name)));
                }
            }
            if trust == previous_root && keys.iter().map(|(hash, _)| hash).eq(&root.keys) {
                continue;
            }
            self.verdicts.rekey(digest, trust, &keys, since);
            // What the repositories gave was verified under the keys before.
            root.again = Again::of(&root.names);
            root.keys = keys.into_iter().map(|(hash, _)| hash).collect();
            // A root asking verifies as discovery answers, and one not discovered as its discovery ends.
            if root.discovered
                && !root.asking
                && !root.keys.is_empty()
                && root.trigger != Trigger::Reverify
            {
                root.trigger = Trigger::Reverify;
                self.reverify.push_back(digest.clone());
            }
        }
        if self.reverify.len() > queued {
            let running = (self.running)().await;
            // The sort is stable: the other roots keep their order.
            self.reverify
                .make_contiguous()
                .sort_by_key(|digest| !running.contains(digest));
            info!(
                roots = self.reverify.len() - queued,
                running = running.len(),
                "the policies or the trust root changed: verifying again"
            );
        }
    }

    /// Verifies again the next root queued, unless it was verified since.
    async fn reverify_next(&mut self) {
        let Some(digest) = self.reverify.pop_front() else {
            return;
        };
        if self
            .roots
            .get(&digest)
            .is_some_and(|root| root.trigger == Trigger::Reverify)
        {
            self.verify(&digest).await;
        }
    }

    /// Follows the roots listed and fetched: forgets the others, with what `cache.bin` kept of them, and keeps a pending
    /// verdict for each key of those (D358).
    async fn roots(&mut self, listed: Roots, fetched: Roots) {
        let held = |image: &Digest| listed.contains_key(image) || fetched.contains_key(image);
        // A fetch may come before the first listing: what was loaded of an image not known yet stays until then.
        let gone =
            |image: &Digest| !held(image) && (!listed.is_empty() || self.roots.contains_key(image));
        self.verdicts.forget(gone);
        self.signatures.forget(gone);
        self.roots.retain(|root, _| held(root));
        let trust = self.trust_hash();
        let mut changed = Vec::new();
        let listed = listed
            .into_iter()
            .map(|(digest, names)| (digest, names, Trigger::Event));
        let fetched = fetched
            .into_iter()
            .map(|(digest, names)| (digest, names, Trigger::Manifest));
        for (digest, names, trigger) in listed.chain(fetched) {
            let keys = keys(&self.policies, &names);
            for policies in &keys {
                let key = Key {
                    image: &digest,
                    policies: *policies,
                    root: trust,
                };
                // Not `keep`: no lookup changes, so nobody is woken.
                if self.verdicts.get(key).verdict == Verdict::Pending {
                    self.verdicts.replace(key, Verdict::Pending);
                }
            }
            // A pull stores the manifests after the fetch that verified the root first, so its listing reads them (D172).
            if !keys.is_empty() {
                self.configure(&digest).await;
            }
            match self.roots.get_mut(&digest) {
                Some(root) if root.names == names => {}
                Some(root) => {
                    self.verdicts.retain(&digest, &keys);
                    root.again.passed.retain(|hash| keys.contains(hash));
                    // A new name may be of the repository that holds the signature: a rejection waits for it.
                    if root.again.rename(&root.names, &names) {
                        self.verdicts.doubt(&digest, Instant::now());
                    }
                    root.names = names;
                    root.keys = keys;
                    if root.discovered {
                        changed.push(digest);
                    }
                }
                None => {
                    // One `cache.bin` kept may have been made under fewer names.
                    self.verdicts.doubt(&digest, Instant::now());
                    self.roots.insert(
                        digest,
                        Root {
                            again: Again::of(&names),
                            names,
                            trigger,
                            keys,
                            discovered: false,
                            failures: 0,
                            retry_at: None,
                            asking: false,
                        },
                    );
                }
            }
        }
        for digest in changed {
            self.verify(&digest).await;
        }
    }

    /// Discovers a root no list named yet, as its first verification's `trigger` asks; a known root goes on as it was,
    /// but for a listed one whose discovery has not ended: one the gate waits on is discovered at once (D174), and one a
    /// running container has takes the trigger `synchronize` (D378). The next change of the roots that does not name it
    /// forgets it, as any root.
    fn asked(&mut self, asked: Asked) {
        let entry = match self.roots.entry(asked.root) {
            Entry::Vacant(entry) => entry,
            Entry::Occupied(mut known) => {
                let root = known.get_mut();
                // Queued behind the listing's other roots, as on a node that just booted; the engine's own retries
                // pace a root whose discovery failed.
                if asked.by == Asking::GateMiss
                    && !root.discovered
                    && !root.asking
                    && root.retry_at.is_none()
                    && !root.keys.is_empty()
                {
                    root.asking = true;
                    if root.failures == 0 {
                        root.trigger = Trigger::GateMiss;
                    }
                    let names = root.names.clone();
                    self.asks.spawn(ask(
                        Arc::clone(&self.discovery),
                        known.key().clone(),
                        names,
                        Ask::Discover,
                    ));
                } else if asked.by == Asking::Synchronize
                    && !root.discovered
                    && root.trigger == Trigger::Event
                {
                    // The list came first: its discovery goes on, and counts as the running container's (D378).
                    root.trigger = Trigger::Synchronize;
                }
                return;
            }
        };
        let keys = keys(&self.policies, &asked.names);
        if keys.is_empty() {
            return;
        }
        self.asks.spawn(ask(
            Arc::clone(&self.discovery),
            entry.key().clone(),
            asked.names.clone(),
            Ask::Discover,
        ));
        // One `cache.bin` kept may have been made under fewer names.
        self.verdicts.doubt(entry.key(), Instant::now());
        entry.insert(Root {
            again: Again::of(&asked.names),
            names: asked.names,
            trigger: match asked.by {
                Asking::Synchronize => Trigger::Synchronize,
                Asking::GateMiss => Trigger::GateMiss,
            },
            keys,
            discovered: false,
            failures: 0,
            retry_at: None,
            asking: true,
        });
    }

    /// Takes in the end of the discovery that follows the image list.
    async fn ended(&mut self, digest: &Digest, discovered: Result<(), Error>) {
        let Some(root) = self.roots.get_mut(digest) else {
            return;
        };
        match discovered {
            Ok(()) => {
                root.discovered = true;
                self.verify(digest).await;
            }
            // The engine's own retries pace those of a root it waits on.
            Err(e) if !root.discovered && !root.asking && root.retry_at.is_none() => {
                self.unverified(digest, &e);
            }
            Err(_) => {}
        }
    }

    /// Takes in the answer to a discovery the engine asked for.
    async fn answered(&mut self, digest: &Digest, ask: Ask, answer: Result<bool, Error>) {
        let Some(root) = self.roots.get_mut(digest) else {
            return;
        };
        root.asking = false;
        match (ask, answer) {
            // The listing's discovery may have recorded the root meanwhile.
            (Ask::Discover, Err(e)) if !self.discovery.store().is_recorded(digest) => {
                self.unverified(digest, &e);
            }
            (Ask::Discover, _) => {
                root.discovered = true;
                self.verify(digest).await;
            }
            // Upstream adding nothing leaves the rejection as the store's artifacts give it.
            (Ask::Again(name), Ok(served)) => {
                if served && root.names.contains(&name) {
                    root.again.served.push(name);
                }
                self.verify(digest).await;
            }
            // Upstream failing has not answered: it is asked at the next try (D382).
            (Ask::Again(name), Err(e)) => {
                info!("discovery of {digest} upstream once more, as {name}: {e}");
                if root.names.contains(&name) && !root.again.left.contains(&name) {
                    root.again.failed.push((name, e));
                }
                self.verify(digest).await;
            }
        }
    }

    /// Verifies again each root whose retry time came: discovers it first while its artifacts are not recorded.
    async fn due(&mut self) {
        let now = Instant::now();
        let mut due = Vec::new();
        for (digest, root) in &mut self.roots {
            if root.retry_at.is_some_and(|at| at <= now) {
                root.retry_at = None;
                // A record dropped since, for a torn blob, is discovered again (D323).
                if root.discovered && self.discovery.store().is_recorded(digest) {
                    root.again.retry(&root.names);
                    due.push(digest.clone());
                } else {
                    root.again = Again::of(&root.names);
                    root.asking = true;
                    self.asks.spawn(ask(
                        Arc::clone(&self.discovery),
                        digest.clone(),
                        root.names.clone(),
                        Ask::Discover,
                    ));
                }
            }
        }
        for digest in due {
            self.verify(&digest).await;
        }
    }

    /// Keeps each key of `digest` unverifiable as its discovery failed, and schedules the next try.
    fn unverified(&mut self, digest: &Digest, error: &Error) {
        let at = floor(error);
        let started = Instant::now();
        let Some(root) = self.roots.get_mut(digest) else {
            return;
        };
        let Some(retry_at) = retry(root, at) else {
            return;
        };
        let trigger = root.trigger();
        let groups = groups(&self.policies, &root.names);
        let trust = self.trust_hash();
        let verdict = Verdict::Unverifiable {
            reason: Arc::from(undiscovered(error)),
            retry_at,
        };
        for group in &groups {
            decide(
                &self.verdicts,
                Key {
                    image: digest,
                    policies: group.hash,
                    root: trust,
                },
                &group.policies,
                &verdict,
                &[],
                (trigger, started),
            );
        }
    }

    /// Records the config digest of `digest`'s manifest for the node's platform, unless read already (D65, D172).
    async fn configure(&self, digest: &Digest) {
        if self.configs && !self.verdicts.configured(digest) {
            let config = self.discovery.config(digest).await;
            self.verdicts.configure(digest, config);
        }
    }

    /// The artifacts recorded for `digest`, after the config digest of its manifest for the node's platform, unless
    /// read already (D65, D172).
    async fn recorded(&self, digest: &Digest) -> Result<Vec<Artifact>, String> {
        self.configure(digest).await;
        self.discovery
            .store()
            .recorded(digest)
            .ok_or_else(|| "artifacts not recorded".to_owned())
    }

    /// What the policies of each of `groups` come to over the artifacts recorded for `digest`.
    async fn outcomes(&self, digest: &Digest, groups: &[Group<'_>]) -> Vec<Outcome> {
        let artifacts = self.recorded(digest).await;
        let mut outcomes = Vec::with_capacity(groups.len());
        for group in groups {
            let outcome = match &artifacts {
                Ok(artifacts) => {
                    let store = self.discovery.store();
                    combine(
                        &self.signatures,
                        store,
                        digest,
                        artifacts,
                        &group.policies,
                        self.held.as_deref(),
                    )
                    .await
                }
                Err(reason) => Outcome::Unverifiable(reason.clone()),
            };
            outcomes.push(outcome);
        }
        outcomes
    }

    /// Verifies each key of `digest` over its recorded artifacts, and keeps what it came to. While discovery runs for
    /// the engine it does nothing: the answer verifies. A policy that fails has upstream asked once more under the next
    /// name left, and is unverifiable when none is left and one failed (D382).
    #[instrument(name = "verification", level = "debug", skip_all, fields(image = %digest))]
    async fn verify(&mut self, digest: &Digest) {
        // Left as it is, the trigger says the root is queued, and the next change that gives it a key would not queue it.
        if let Some(root) = self.roots.get_mut(digest)
            && root.keys.is_empty()
            && root.trigger == Trigger::Reverify
        {
            root.trigger = Trigger::Event;
        }
        let Some(root) = self
            .roots
            .get(digest)
            .filter(|root| !root.keys.is_empty() && !root.asking)
        else {
            return;
        };
        let started = Instant::now();
        let trust = self.trust_hash();
        let groups = groups(&self.policies, &root.names);
        let mut outcomes = self.outcomes(digest, &groups).await;
        let Some(root) = self.roots.get_mut(digest) else {
            return;
        };
        let (next, paused) = root.again.settle(&self.policies, &groups, &mut outcomes);
        let asking_again = next.is_some();
        let unverifiable = outcomes
            .iter()
            .any(|outcome| matches!(outcome, Outcome::Unverifiable(_)));
        // The verification after upstream answers counts under the same trigger.
        let trigger = if asking_again {
            root.trigger.label()
        } else {
            root.trigger()
        };
        if let Some(name) = next {
            root.asking = true;
            self.asks.spawn(ask(
                Arc::clone(&self.discovery),
                digest.clone(),
                Vec::new(),
                Ask::Again(name),
            ));
        }
        let retry_at = if unverifiable && !asking_again {
            retry(root, paused)
        } else {
            // An outage's tries back off until upstream answers.
            if !asking_again {
                root.failures = 0;
            }
            root.retry_at = None;
            None
        };
        for (group, outcome) in groups.iter().zip(outcomes) {
            let key = Key {
                image: digest,
                policies: group.hash,
                root: trust,
            };
            let (verdict, signers) = match outcome {
                Outcome::Pass(signers) => (Verdict::Allow, signers),
                Outcome::Fail(_) | Outcome::Unverifiable(_) if asking_again => continue,
                Outcome::Fail(_) | Outcome::Unverifiable(_)
                    if root.again.passed.contains(&group.hash) =>
                {
                    continue;
                }
                Outcome::Fail(reason) => (
                    Verdict::Rejected {
                        reason: reason.into(),
                    },
                    Vec::new(),
                ),
                Outcome::Unverifiable(reason) => match retry_at {
                    Some(retry_at) => (
                        Verdict::Unverifiable {
                            reason: reason.into(),
                            retry_at,
                        },
                        Vec::new(),
                    ),
                    None => continue,
                },
            };
            decide(
                &self.verdicts,
                key,
                &group.policies,
                &verdict,
                &signers,
                (trigger, started),
            );
        }
    }

    /// The hash of the trust root verified against, if one is held.
    fn trust_hash(&self) -> Option<RootHash> {
        self.held.as_ref().ok().map(|root| root.hash())
    }

    /// Sets the verdicts gauge.
    fn count(&self) {
        for (state, count) in self.verdicts.counts() {
            metrics::verdicts(state, count);
        }
    }
}

/// The time upstream's rate limit sets for the next try (D38), when `error` is one.
fn floor(error: &Error) -> Option<Instant> {
    match error {
        Error::Unverifiable {
            reason: Reason::RateLimited { .. },
            retry_at,
        } => Some(*retry_at),
        _ => None,
    }
}

/// Schedules the next try of `root`, no sooner than `at`, and returns its time; none for a root without key.
fn retry(root: &mut Root, at: Option<Instant>) -> Option<Instant> {
    if root.keys.is_empty() {
        return None;
    }
    let wait = RETRY_FIRST
        .saturating_mul(1 << root.failures.min(16))
        .min(RETRY_MAX);
    root.failures = root.failures.saturating_add(1);
    let retry_at = at.map_or(Instant::now() + wait, |at| at.max(Instant::now() + wait));
    root.retry_at = Some(retry_at);
    Some(retry_at)
}

/// The place in `names`, not empty, of the first one with a policy among `failing`, else 0.
fn next(policies: &Policies, names: &[String], failing: &[MatchHash]) -> usize {
    names
        .iter()
        .position(|name| match_hash(policies, name).is_some_and(|hash| failing.contains(&hash)))
        .unwrap_or(0)
}

/// Asks `discovery` for `root`'s artifacts as `ask` says.
async fn ask<D: Discover>(
    discovery: Arc<D>,
    root: Digest,
    names: Vec<String>,
    ask: Ask,
) -> (Digest, Ask, Result<bool, Error>) {
    let answer = match &ask {
        Ask::Discover => discovery.discover(&root, &names).await.map(|()| true),
        Ask::Again(name) => discovery.again(&root, name).await,
    };
    (root, ask, answer)
}

/// The policies `name` matches; none for a name that does not parse.
fn matching<'a>(policies: &'a Policies, name: &str) -> Vec<&'a Policy> {
    let Ok(reference) = Reference::parse_normalized_named(name) else {
        warn!(%name, "an image name the runtime lists does not parse: no policy matches it");
        return Vec::new();
    };
    policies.matching(&reference).collect()
}

/// The hash of the policies `name` matches; none when it matches none or does not parse. It allocates nothing (D189).
pub(crate) fn match_hash(policies: &Policies, name: &str) -> Option<MatchHash> {
    let Ok(repository) = Repository::parse(name) else {
        warn!(%name, "an image name the runtime lists does not parse: no policy matches it");
        return None;
    };
    policies.match_hash(repository.as_str())
}

/// The hashes of the policies `names` match, once each; a name no policy matches has none.
fn keys(policies: &Policies, names: &[String]) -> Vec<MatchHash> {
    let mut keys = Vec::new();
    for hash in names.iter().filter_map(|name| match_hash(policies, name)) {
        if !keys.contains(&hash) {
            keys.push(hash);
        }
    }
    keys
}

/// The groups of the policies `names` match, once per hash; a name no policy matches has none.
fn groups<'a>(policies: &'a Policies, names: &[String]) -> Vec<Group<'a>> {
    let mut groups: Vec<Group<'a>> = Vec::new();
    for name in names {
        let matched = matching(policies, name);
        if matched.is_empty() {
            continue;
        }
        let hash = MatchHash::of(matched.iter().copied());
        if groups.iter().all(|group| group.hash != hash) {
            groups.push(Group {
                hash,
                policies: matched,
            });
        }
    }
    groups
}

/// What `policies` come to over `artifacts`: each must pass (D11).
#[instrument(name = "key verification", level = "debug", skip_all, ret, fields(
    policies = ?policies.iter().map(|policy| policy.name()).collect::<Vec<_>>(),
))]
async fn combine(
    signatures: &Signatures,
    store: &Store,
    target: &Digest,
    artifacts: &[Artifact],
    policies: &[&Policy],
    root: Result<&TrustRoot, &Absent>,
) -> Outcome {
    let mut outcomes = Vec::with_capacity(policies.len());
    for policy in policies {
        let checked = Checked::new(signatures, store, target, artifacts, policy, root).await;
        outcomes.push(checked.outcome());
    }
    Outcome::all(outcomes)
}

/// Keeps `verdict` for `key`, counts the verification under the trigger that started it at the time given, and logs and
/// audits it when it differs from the one kept; the audit event's fields are `docs/operations.md` § Audit events' (D37,
/// D173).
fn decide(
    verdicts: &Verdicts,
    key: Key<'_>,
    policies: &[&Policy],
    verdict: &Verdict,
    signers: &[String],
    (trigger, started): (&'static str, Instant),
) {
    metrics::verified(verdict.state(), trigger, started.elapsed());
    let Some(before) = verdicts.keep(key, verdict.clone()) else {
        return;
    };
    if before.same(verdict) {
        return;
    }
    let names = policies
        .iter()
        .map(|policy| policy.name())
        .collect::<Vec<_>>()
        .join(", ");
    info!("verdict of {} under {names}: {verdict}", key.image);
    let trust_root = key
        .root
        .map_or_else(|| "none".to_owned(), |root| root.to_string());
    info!(
        target: AUDIT_TARGET,
        event = "verdict",
        image_identity = %key.image,
        matched_policies = %names,
        trust_root_hash = trust_root,
        result = verdict.state(),
        reason = verdict.reason(),
        signer_identities = %signers.join("; "),
    );
}

#[cfg(test)]
mod tests {
    use speculaire_log_capture::Capture;

    use super::*;

    #[test]
    fn a_changed_verdict_is_one_audit_event_with_every_field_operations_md_names() {
        let doc = include_str!("../../../docs/operations.md");
        let (_, section) = doc
            .split_once("## Audit events\n")
            .expect("operations.md has the section");
        let section = section.split("\n## ").next().unwrap_or(section);
        let mut want: Vec<&str> = section
            .lines()
            .filter_map(|line| line.strip_prefix("| `verdict` | `")?.split_once('`'))
            .map(|(field, _)| field)
            .collect();
        assert!(want.len() >= 6, "{want:?}");
        want.push("event");
        want.sort_unstable();

        let policies = crate::Policies::parse(
            "apiVersion: policy.sigstore.dev/v1beta1\nkind: ClusterImagePolicy\nmetadata:\n  name: a\nspec:\n  \
             images:\n  - glob: \"**\"\n  authorities:\n  - keyless:\n      identities:\n      - issuer: \
             https://issuer.test\n        subject: https://subject.test\n",
        )
        .expect("the test policy parses");
        let matched: Vec<&Policy> = policies.iter().collect();
        let image = speculaire_oci::hash::of("sha256", b"image").expect("sha256 is an algorithm");
        let key = Key {
            image: &image,
            policies: MatchHash::of(policies.iter()),
            root: None,
        };
        let signers = ["a: someone (issuer https://issuer.test)".to_owned()];
        let verdicts = Verdicts::default();
        let capture = Capture::default();
        let _installed = speculaire_log_capture::install(
            tracing_subscriber::fmt()
                .json()
                .with_writer(capture.clone())
                .finish(),
        );
        for _ in 0..2 {
            decide(
                &verdicts,
                key,
                &matched,
                &Verdict::Allow,
                &signers,
                ("test", Instant::now()),
            );
        }
        let events: Vec<serde_json::Value> = capture
            .text()
            .lines()
            .map(|line| serde_json::from_str(line).expect("a JSON event"))
            .filter(|event: &serde_json::Value| event["target"] == AUDIT_TARGET)
            .collect();
        let [event] = events.as_slice() else {
            panic!("one event for one change: {events:?}");
        };
        let fields = event["fields"]
            .as_object()
            .expect("the fields are an object");
        let mut keys: Vec<&str> = fields.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, want);
        assert_eq!(fields["event"], "verdict");
        assert_eq!(fields["image_identity"], image.to_string());
        assert_eq!(fields["matched_policies"], "a");
        assert_eq!(fields["trust_root_hash"], "none");
        assert_eq!(fields["result"], "allow");
        assert_eq!(fields["reason"], "");
        assert_eq!(fields["signer_identities"], signers[0]);
    }

    #[test]
    fn a_verdict_changes_with_its_state_or_reason_and_not_with_its_retry_time() {
        let now = Instant::now();
        let unverifiable = |reason: &str, retry_at| Verdict::Unverifiable {
            reason: reason.into(),
            retry_at,
        };
        let rejected = |reason: &str| Verdict::Rejected {
            reason: reason.into(),
        };
        assert!(unverifiable("a", now).same(&unverifiable("a", now + RETRY_FIRST)));
        assert!(!unverifiable("a", now).same(&unverifiable("b", now)));
        assert!(rejected("a").same(&rejected("a")));
        assert!(!rejected("a").same(&rejected("b")));
        assert!(!rejected("a").same(&unverifiable("a", now)));
        assert!(Verdict::Allow.same(&Verdict::Allow));
        assert!(!Verdict::Allow.same(&Verdict::Pending));
        assert_eq!((rejected("a").reason(), Verdict::Allow.reason()), ("a", ""));
    }

    #[test]
    fn verdicts_are_counted_by_state_and_dropped_unless_under_a_hash_kept() {
        let policy = "apiVersion: policy.sigstore.dev/v1beta1\nkind: ClusterImagePolicy\nmetadata:\n  name: a\nspec:\n  \
                      images:\n  - glob: \"**\"\n  authorities:\n  - keyless:\n      identities:\n      - issuer: \
                      https://issuer.test\n        subject: https://subject.test\n";
        let policies = crate::Policies::parse(policy).expect("the test policy parses");
        let (none, one) = (MatchHash::of([]), MatchHash::of(policies.iter()));
        let image = speculaire_oci::hash::of("sha256", b"image").expect("sha256 is an algorithm");
        let key = |policies| Key {
            image: &image,
            policies,
            root: None,
        };
        let verdicts = Verdicts::default();
        verdicts.keep(key(none), Verdict::Allow);
        verdicts.keep(key(one), Verdict::Rejected { reason: "r".into() });
        let counts = verdicts.counts();
        assert_eq!(
            (
                counts.len(),
                counts["allow"],
                counts["rejected"],
                counts["pending"]
            ),
            (4, 1, 1, 0)
        );

        verdicts.retain(&image, &[one]);
        assert!(matches!(verdicts.get(key(none)).verdict, Verdict::Pending));
        assert!(matches!(
            verdicts.get(key(one)).verdict,
            Verdict::Rejected { .. }
        ));
        assert_eq!(verdicts.counts()["allow"], 0);

        verdicts.retain(&image, &[]);
        assert!(verdicts.kept.read().expect("not poisoned").is_empty());
    }

    #[test]
    fn a_rekey_marks_a_verdict_stale_under_its_new_key_and_keeps_one_whose_key_stays() {
        let path =
            std::path::Path::new(speculaire_artifacts::testing::FIXTURES).join("trusted_root.json");
        let root = Some(TrustRoot::load(&path).expect("the recorded root").hash());
        let image = speculaire_oci::hash::of("sha256", b"image").expect("sha256 is an algorithm");
        let policy = "apiVersion: policy.sigstore.dev/v1beta1\nkind: ClusterImagePolicy\nmetadata:\n  name: a\nspec:\n  \
                      images:\n  - glob: \"**\"\n  authorities:\n  - keyless:\n      identities:\n      - issuer: \
                      https://issuer.test\n        subject: https://subject.test\n";
        let policies = crate::Policies::parse(policy).expect("the test policy parses");
        let (p, q) = (MatchHash::of([]), MatchHash::of(policies.iter()));
        let key = |policies, root| Key {
            image: &image,
            policies,
            root,
        };
        let verdicts = Verdicts::default();
        verdicts.set_stale_max(Duration::from_secs(3600));
        verdicts.keep(key(p, None), Verdict::Allow);
        let stale = Lookup {
            verdict: Verdict::Allow,
            stale: true,
        };

        verdicts.rekey(&image, root, &[(p, Some(p))], Instant::now());
        assert_eq!(verdicts.get(key(p, root)), stale);
        assert_eq!(verdicts.get(key(p, None)), Lookup::PENDING);

        verdicts.keep(key(q, root), Verdict::Allow);
        verdicts.rekey(&image, root, &[(p, Some(p)), (q, Some(q))], Instant::now());
        assert_eq!(verdicts.get(key(p, root)), stale);
        assert_eq!(verdicts.get(key(q, root)).verdict, Verdict::Allow);
        assert!(!verdicts.get(key(q, root)).stale, "an unchanged key stays");
    }
}
