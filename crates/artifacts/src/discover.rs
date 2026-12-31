// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Discovery: the artifacts of a root, found in the store and at peers, else upstream through the node's registry config
//! (D17, D43, D49, D126).
//!
//! The root's manifest comes from the node's content, else the store or peers, and an index is kept in the store. The
//! artifacts come from peers first; upstream is asked only when they give none. There, the repositories the image list
//! names the root in are asked in order, until one gives its answer (D393). In each, the root's manifest is asked of
//! each source in order, the node's own mirror skipped; the first that serves it is the upstream of the root's
//! artifacts. The targets are the root and, when it is an index, its manifest of the node's platform and that manifest's
//! attestation manifests. Per target, in order: the referrers API, the referrers fallback tag when the API answers 404,
//! then the legacy `.sig` tag. A tag is asked by `HEAD` first and fetched only when it exists (D38).
//!
//! A host that refuses to serve more for now is paused, for every root, and the repository it refused ends
//! [`Reason::RateLimited`] (D38, D128). A request on the way that gets no answer, a 5xx or a body cut short ends it
//! [`Reason::Unreachable`]; a 404 or another 4xx leaves out what it names (D322). Nothing of a repository that ended so is
//! recorded, as a recorded root is not discovered again (D121), and the next one is asked (D393).

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_TYPE, LINK};
use http::{HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt as _, Limited};
use speculaire_mirror::fetch::Fetcher;
use speculaire_mirror::request::Kind as Wanted;
use speculaire_oci::index::Index;
use speculaire_oci::manifest::{self, Children};
use speculaire_oci::platform::Matcher;
use speculaire_oci::reference::Digest;
use speculaire_oci::referrers::{self, Descriptor, Referrer, SIMPLE_SIGNING};
use speculaire_registry::{Body, Client, Request, Response, link};
use speculaire_runtime::registries::{Endpoint, Reference, Registries, Source};
use tokio::time::Instant;
use tracing::{debug, info, instrument, warn};

use crate::metrics::{self, OTHER, Outcome};
use crate::store::{self, Artifact, Discovering, Kind, Store};

mod pauses;
mod peers;
mod unanswered;

use pauses::Pauses;
pub use peers::Local;
use unanswered::Unanswered;

/// How long a root whose artifacts are unreachable, or not kept, waits before it is discovered again (D121).
pub const RETRY: Duration = Duration::from_secs(600);

/// The media types of an index: OCI's and Docker's.
const INDEXES: [&str; 2] = [
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
];

/// How much discovery fetches (D121).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Referrers fetched per target; the rest are dropped.
    pub referrers: usize,
    /// Pages of the referrers API read per target.
    pub pages: usize,
    /// Bytes of a manifest or referrers index (D85).
    pub manifest: u64,
    /// Bytes of any other blob: `sbom.max_size` (D12).
    pub blob: u64,
    /// Artifacts kept per root in one pass, over all its targets; the rest are dropped.
    pub artifacts: usize,
    /// Layers of one artifact's manifest: one that lists more is dropped, and a `.sig` keeps its first ones (D373).
    pub layers: usize,
    /// Bytes of blobs fetched per root in one pass, kept or not; the blob that passes them is the last fetched.
    pub root: u64,
    /// How long peers may take, and each repository asked upstream: a source that sends a little at a time never
    /// meets the client's stall timeout.
    pub time: Duration,
}

impl Limits {
    /// The limits of D121 and D379, with blobs up to `blob` bytes.
    #[must_use]
    pub const fn new(blob: u64) -> Self {
        Self {
            referrers: 64,
            pages: 10,
            manifest: manifest::MAX_SIZE,
            blob,
            artifacts: 64,
            layers: 64,
            // Not 0 for a `blob` of 0, which leaves every blob out and keeps the manifests (D150).
            root: if blob == 0 { 1 } else { blob.saturating_mul(4) },
            time: Duration::from_mins(5),
        }
    }
}

/// Why a root's artifacts were not discovered.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Discovery could not end, and is tried again at `retry_at`: D20's `Unverifiable`, which M5's verdict takes as is.
    #[error("unverifiable: {reason}")]
    Unverifiable {
        /// Why.
        reason: Reason,
        /// When to discover the root again.
        retry_at: Instant,
    },
    /// The artifact store failed.
    #[error(transparent)]
    Store(#[from] store::Error),
}

impl Error {
    /// The one of `self` and `other` to ask again first, a failure, else the pause that ends first, at the earlier of
    /// their times.
    fn sooner(self, other: Option<Self>) -> Self {
        let paused = |reason: &Reason| matches!(reason, Reason::RateLimited { .. });
        match (self, other) {
            (
                Self::Unverifiable { reason, retry_at },
                Some(Self::Unverifiable {
                    reason: before,
                    retry_at: at,
                }),
            ) => {
                let keeps = !paused(&reason) || (paused(&before) && retry_at < at);
                Self::Unverifiable {
                    reason: if keeps { reason } else { before },
                    retry_at: retry_at.min(at),
                }
            }
            (error, _) => error,
        }
    }
}

/// Why discovery could not end.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Reason {
    /// No source of any of the root's repositories served its manifest (D17).
    #[error("artifacts unreachable")]
    Unreachable,
    /// The registry host refused to serve more for now (D38).
    #[error("upstream rate limited: {host}")]
    RateLimited {
        /// The endpoint's authority.
        host: String,
    },
}

/// Discovers artifacts at peers, else upstream, and keeps them in the artifact store.
pub struct Discovery {
    store: Arc<Store>,
    local: Arc<dyn Local>,
    peers: Fetcher,
    client: Arc<Client>,
    registries: Arc<dyn Registries>,
    mirror: String,
    matcher: Matcher,
    limits: Limits,
    pauses: Pauses,
    unanswered: Unanswered,
}

/// The source a root's manifest came from, and the `upstream` label of its requests.
struct Upstream {
    source: Source,
    label: String,
}

/// Where the blobs of an artifact come from.
#[derive(Clone, Copy)]
enum Origin<'a> {
    Upstream(&'a Upstream),
    Peers,
}

/// What one request came to.
enum Fetched<T> {
    Got(T),
    /// Not there: a 404, another 4xx, or not what was asked.
    Missing,
    /// No answer, a 5xx or a body cut short: asking again may serve it.
    Failed,
}

impl<T> Fetched<T> {
    /// What discovery takes it as: `None` when missing, and an end [`Reason::Unreachable`] when it failed (D322).
    fn found(self) -> Result<Option<T>, Error> {
        match self {
            Self::Got(value) => Ok(Some(value)),
            Self::Missing => Ok(None),
            Self::Failed => Err(unreachable()),
        }
    }
}

impl Discovery {
    /// Discovery into `store`, reading root manifests from `local`, from `peers`, and upstream with `client`
    /// through `registries`, which never asks the node's own mirror at `mirror`, the authority of `mirror.address`.
    #[must_use]
    pub fn new(
        store: Arc<Store>,
        local: Arc<dyn Local>,
        peers: Fetcher,
        (registries, client): (Arc<dyn Registries>, Arc<Client>),
        mirror: String,
        matcher: Matcher,
        limits: Limits,
    ) -> Self {
        Self {
            store,
            local,
            peers,
            client,
            registries,
            mirror,
            matcher,
            limits,
            pauses: Pauses::default(),
            unanswered: Unanswered::default(),
        }
    }

    /// The store artifacts are kept in.
    #[must_use]
    pub fn store(&self) -> &Arc<Store> {
        &self.store
    }

    /// The manifests the index `root` names, from the store else the node; none when `root` is no index, `None` when
    /// neither holds it.
    pub async fn children(&self, root: &Digest) -> Option<Vec<Digest>> {
        let bytes = self.manifest_here(root).await?;
        let index = Index::parse(&bytes).ok();
        Some(index.map_or_else(Vec::new, |index| index.manifests().cloned().collect()))
    }

    /// The config digest of `root`'s manifest for the node's platform, from the store else the node; `None` when
    /// neither holds a manifest on the way, or it names no config (D65, D172).
    pub async fn config(&self, root: &Digest) -> Option<Digest> {
        let mut bytes = self.manifest_here(root).await?;
        if let Ok(index) = Index::parse(&bytes) {
            bytes = self
                .manifest_here(index.platform_manifest(&self.matcher)?)
                .await?;
        }
        match manifest::children(&bytes) {
            Ok(Children::Image { config, .. }) => Some(config.digest),
            Ok(Children::Index { .. }) | Err(_) => None,
        }
    }

    /// The manifest `digest`, from the store else the node.
    async fn manifest_here(&self, digest: &Digest) -> Option<Bytes> {
        match self.store.read(digest).await {
            Ok(Some(bytes)) => Some(bytes.into()),
            Ok(None) | Err(_) => self.local.manifest(digest, self.limits.manifest).await,
        }
    }

    /// Discovers the artifacts of `root`, which the image list names in each of `names`
    /// (`docker.io/library/busybox`), keeps them, and records them as the root's.
    ///
    /// # Errors
    ///
    /// When peers give no artifact and no source serves the root's manifest, each repository that serves it
    /// fails, refuses to serve more for now or takes longer than [`Limits::time`], or the store fails.
    #[instrument(name = "discovery", level = "debug", skip_all, fields(%root, again = false))]
    pub async fn discover(&self, root: &Digest, names: &[String]) -> Result<Vec<Artifact>, Error> {
        let mut discovering = self.store.discovering(root);
        let index = self.held_in_time(root).await?;
        let peers = self.artifacts(&discovering, Origin::Peers, root, index.as_deref());
        let artifacts = match self.within(peers).await {
            // Peers failed an artifact, or took too long: upstream decides, as when peers give none (D336).
            Err(Error::Unverifiable { .. }) => {
                debug!(%root, "peers did not give an artifact they named: upstream is asked");
                Vec::new()
            }
            found => found?,
        };
        if !artifacts.is_empty() {
            self.keep_index(&discovering, root, index.as_ref()).await?;
            self.store.record(root, &artifacts).await?;
            return Ok(artifacts);
        }
        let mut failed = None;
        for name in names {
            let asked = self.within(self.repository(&discovering, root, name, index.as_ref()));
            match asked.await {
                Ok(Some((index, artifacts))) => {
                    self.keep_index(&discovering, root, index.as_ref()).await?;
                    self.store.record(root, &artifacts).await?;
                    return Ok(artifacts);
                }
                Ok(None) => {}
                Err(e @ Error::Unverifiable { .. }) => failed = Some(e.sooner(failed)),
                Err(e) => return Err(e),
            }
            // What a repository gave before it failed is not held while the next is asked.
            discovering = self.store.discovering(root);
        }
        Err(failed.unwrap_or_else(unreachable))
    }

    /// Asks the repository `name` upstream for the artifacts of `root` once more, whatever peers give, and records them
    /// before those recorded: what a verdict about to be `Rejected` asks first, of each name (D126, D393). False when
    /// the repository does not serve the root, and nothing is recorded.
    ///
    /// # Errors
    ///
    /// When a request upstream fails, a host refuses to serve more for now, it takes longer than [`Limits::time`], or
    /// the store fails.
    #[instrument(name = "discovery", level = "debug", skip_all, fields(%root, again = true))]
    pub async fn again(&self, root: &Digest, name: &str) -> Result<bool, Error> {
        let discovering = self.store.discovering(root);
        // No peer is asked for the manifest: a slow one would cost its time for each name.
        let held = self.manifest_here(root).await;
        let asked = self.within(self.repository(&discovering, root, name, held.as_ref()));
        let Some((index, mut artifacts)) = asked.await? else {
            return Ok(false);
        };
        self.keep_index(&discovering, root, index.as_ref()).await?;
        for artifact in self.store.recorded(root).unwrap_or_default() {
            if !artifacts.contains(&artifact) {
                artifacts.push(artifact);
            }
        }
        // Two passes' worth, those upstream serves now first: an upstream that changes its answers grows no record.
        artifacts.truncate(self.limits.artifacts.saturating_mul(2));
        self.store.record(root, &artifacts).await?;
        Ok(true)
    }

    /// The root's manifest, when an index, and its artifacts, as the repository `name` serves them; none when it does not
    /// serve the root.
    async fn repository(
        &self,
        discovering: &Discovering<'_>,
        root: &Digest,
        name: &str,
        held: Option<&Bytes>,
    ) -> Result<Option<(Option<Bytes>, Vec<Artifact>)>, Error> {
        let served = self.root(root, name, held).await?;
        let Some((upstream, index)) = served else {
            return Ok(None);
        };
        let origin = Origin::Upstream(&upstream);
        let artifacts = self
            .artifacts(discovering, origin, root, index.as_deref())
            .await?;
        Ok(Some((index, artifacts)))
    }

    /// [`Self::held`], none when peers take longer than [`Limits::time`] to give it: upstream has it.
    async fn held_in_time(&self, root: &Digest) -> Result<Option<Bytes>, Error> {
        match self.within(self.held(root)).await {
            Err(Error::Unverifiable { .. }) => Ok(None),
            held => held,
        }
    }

    /// What `asked` comes to, or [`Reason::Unreachable`] past [`Limits::time`].
    async fn within<T>(&self, asked: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
        tokio::time::timeout(self.limits.time, asked)
            .await
            .unwrap_or_else(|_| {
                info!(limit = ?self.limits.time, "artifacts take too long to come");
                Err(unreachable())
            })
    }

    /// Keeps the root's manifest when it is an index.
    async fn keep_index(
        &self,
        discovering: &Discovering<'_>,
        root: &Digest,
        manifest: Option<&Bytes>,
    ) -> Result<(), Error> {
        if let Some(bytes) = manifest
            && Index::parse(bytes).is_ok()
        {
            discovering.keep(root, bytes).await?;
        }
        Ok(())
    }

    /// The artifacts of `root` from `origin`, `index` being its manifest when held: the signatures of the root and of
    /// the node's platform manifest, then that manifest's attestations, each with its own signatures.
    ///
    /// The image's signatures come first, so that no number of attestation manifests spends the budget before them.
    async fn artifacts(
        &self,
        discovering: &Discovering<'_>,
        origin: Origin<'_>,
        root: &Digest,
        index: Option<&[u8]>,
    ) -> Result<Vec<Artifact>, Error> {
        let mut artifacts = Vec::new();
        let mut budget = Budget {
            artifacts: self.limits.artifacts,
            bytes: self.limits.root,
        };
        self.signatures(discovering, origin, root, &mut artifacts, &mut budget)
            .await?;
        if let Some((platform, attestations)) = self.platform(index) {
            self.signatures(discovering, origin, &platform, &mut artifacts, &mut budget)
                .await?;
            // Each is fetched before it is known to be one: no more are tried than may be kept.
            if attestations.len() > self.limits.artifacts {
                warn!(%root, attestations = attestations.len(), tried = self.limits.artifacts, "an index has too many attestation manifests");
            }
            for attestation in attestations.iter().take(self.limits.artifacts) {
                if budget.spent() {
                    break;
                }
                if let Some(artifact) = self
                    .attestation(discovering, origin, &platform, attestation, &mut budget)
                    .await?
                {
                    artifacts.push(artifact);
                    self.signatures(
                        discovering,
                        origin,
                        attestation,
                        &mut artifacts,
                        &mut budget,
                    )
                    .await?;
                }
            }
        }
        if budget.spent() {
            warn!(%root, kept = artifacts.len(), "the discovery of a root stopped at its caps");
        }
        Ok(artifacts)
    }

    /// Adds to `artifacts` the bundles of `target`, and upstream the legacy `.sig` tag's manifest, until `budget` is
    /// spent.
    async fn signatures(
        &self,
        discovering: &Discovering<'_>,
        origin: Origin<'_>,
        target: &Digest,
        artifacts: &mut Vec<Artifact>,
        budget: &mut Budget,
    ) -> Result<(), Error> {
        if budget.spent() {
            return Ok(());
        }
        self.referred(discovering, origin, target, artifacts, budget)
            .await?;
        if let Origin::Upstream(upstream) = origin
            && !budget.spent()
            && let Some(artifact) = self
                .signature(discovering, upstream, target, budget)
                .await?
        {
            artifacts.push(artifact);
        }
        Ok(())
    }

    /// The manifest of the node's platform that `index` names, and that manifest's attestation manifests (D49).
    fn platform(&self, index: Option<&[u8]>) -> Option<(Digest, Vec<Digest>)> {
        let index = Index::parse(index?).ok()?;
        let platform = index.platform_manifest(&self.matcher)?;
        let attestations = index.attestations(platform).cloned().collect();
        Some((platform.clone(), attestations))
    }

    /// The first source of `name` that serves the root's manifest, and the manifest: `held` when given,
    /// else only when it is an index. None when every source answers that it does not serve it.
    ///
    /// The root is asked by `HEAD`, and fetched only when it is not held and its media type is an index's: Docker Hub
    /// counts each `GET` of a manifest against its pull limit, and an image manifest names no target (D49). A source
    /// whose hosts are all paused is passed, as is one that fails; when no source serves, the earliest pause met is the
    /// error, else the failure.
    async fn root(
        &self,
        root: &Digest,
        name: &str,
        held: Option<&Bytes>,
    ) -> Result<Option<(Upstream, Option<Bytes>)>, Error> {
        let text = root.to_string();
        let mut limited: Option<Paused> = None;
        let mut failed = false;
        let sources = match self.registries.sources(name, Reference::Digest(&text)) {
            Ok(sources) => sources,
            Err(e) => {
                warn!(name, error = %e, "the registry config has no source of the name");
                return Ok(None);
            }
        };
        let host = name.split_once('/').map_or(name, |(host, _)| host);
        let label = if self.registries.configured(host) {
            host.to_owned()
        } else {
            OTHER.to_owned()
        };
        for mut source in sources {
            source
                .candidates
                .retain(|endpoint| endpoint.authority != self.mirror);
            if source.candidates.is_empty() {
                continue;
            }
            let upstream = Upstream {
                source,
                label: label.clone(),
            };
            let path = format!("/{}/manifests/{text}", upstream.source.repository);
            let fetched = match self.index(&upstream, path, root, held).await {
                Ok(fetched) => fetched,
                Err(met) => {
                    limited = Some(met.earliest(limited));
                    continue;
                }
            };
            match fetched {
                Fetched::Got(index) => return Ok(Some((upstream, index))),
                Fetched::Missing => {}
                Fetched::Failed => failed = true,
            }
        }
        match limited {
            Some(limited) => Err(limited.into()),
            None if failed => Err(unreachable()),
            None => Ok(None),
        }
    }

    /// Whether `upstream` serves the root's manifest at `path`, and the manifest: `held` when given, else only when
    /// upstream's media type is an index's.
    async fn index(
        &self,
        upstream: &Upstream,
        path: String,
        root: &Digest,
        held: Option<&Bytes>,
    ) -> Result<Fetched<Option<Bytes>>, Paused> {
        let Some((response, _)) = self
            .send(upstream, Method::HEAD, &path, manifest::ACCEPT)
            .await?
        else {
            return Ok(Fetched::Failed);
        };
        let result = outcome(response.status);
        metrics::fetched(&upstream.label, result);
        if result != Outcome::Ok {
            return Ok(unserved(response.status));
        }
        if let Some(bytes) = held {
            return Ok(Fetched::Got(Some(bytes.clone())));
        }
        let index = response
            .headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|media_type| INDEXES.contains(&media_type.trim()));
        if !index {
            return Ok(Fetched::Got(None));
        }
        Ok(match self.manifest(upstream, path, Some(root)).await? {
            Fetched::Got(bytes) => Fetched::Got(Some(bytes)),
            Fetched::Missing => Fetched::Missing,
            Fetched::Failed => Fetched::Failed,
        })
    }

    /// The manifest `digest` from the store, else from `origin`; `None` when upstream lacks it, an error when peers do
    /// (D336).
    async fn manifest_from(
        &self,
        origin: Origin<'_>,
        digest: &Digest,
    ) -> Result<Option<Bytes>, Error> {
        Ok(match origin {
            Origin::Upstream(upstream) => {
                if let Some(bytes) = self.store.read(digest).await? {
                    return Ok(Some(bytes.into()));
                }
                let path = format!("/{}/manifests/{digest}", upstream.source.repository);
                self.manifest(upstream, path, Some(digest)).await?.found()?
            }
            Origin::Peers => Some(
                self.nearby_bytes(Wanted::Manifest, digest, self.limits.manifest)
                    .await?
                    .ok_or_else(unreachable)?,
            ),
        })
    }

    /// The attestation manifest `digest` of `target`, kept with its blobs.
    async fn attestation(
        &self,
        discovering: &Discovering<'_>,
        origin: Origin<'_>,
        target: &Digest,
        digest: &Digest,
        budget: &mut Budget,
    ) -> Result<Option<Artifact>, Error> {
        let Some(bytes) = self.manifest_from(origin, digest).await? else {
            return Ok(None);
        };
        let Ok(Children::Image { config, layers }) = manifest::children(&bytes) else {
            debug!(%digest, "an attestation manifest that is no image manifest is dropped");
            return Ok(None);
        };
        let artifact = Artifact {
            target: target.clone(),
            manifest: digest.clone(),
            kind: Kind::Attestation,
            blobs: std::iter::once(config)
                .chain(layers)
                .map(|blob| blob.digest)
                .collect(),
        };
        // One whose descriptors lack a size is no referrer, and is kept all the same.
        let manifest = Referrer::parse(&bytes).ok();
        self.keep(
            discovering,
            origin,
            &bytes,
            manifest.as_ref(),
            artifact,
            budget,
        )
        .await
    }

    /// The Sigstore bundles that `origin` lists about `target`, and the legacy `.sig` manifests peers list, kept with
    /// their blobs. Upstream, a `.sig` manifest is found by its tag, not listed.
    async fn referred(
        &self,
        discovering: &Discovering<'_>,
        origin: Origin<'_>,
        target: &Digest,
        artifacts: &mut Vec<Artifact>,
        budget: &mut Budget,
    ) -> Result<(), Error> {
        let (mut descriptors, signatures) = match origin {
            Origin::Upstream(upstream) => (self.referrers(upstream, target).await?, false),
            Origin::Peers => (self.peers.referrers(target).await, true),
        };
        descriptors.retain(|d| {
            (d.may_be_bundle()
                || (signatures && d.artifact_type.as_deref() == Some(SIMPLE_SIGNING)))
                && d.size <= self.limits.manifest
        });
        if descriptors.len() > self.limits.referrers {
            warn!(%target, referrers = descriptors.len(), kept = self.limits.referrers, "a target has too many referrers");
            descriptors.truncate(self.limits.referrers);
        }
        for descriptor in descriptors {
            if budget.spent() {
                break;
            }
            let digest = descriptor.digest;
            let Some(bytes) = self.manifest_from(origin, &digest).await? else {
                continue;
            };
            // The list is a hint: a manifest refers to the target only when its own subject says so.
            let (kind, referrer) = match Referrer::parse(&bytes) {
                Ok(referrer)
                    if referrer.subject.as_ref() == Some(target) && referrer.is_bundle() =>
                {
                    (Kind::Bundle, referrer)
                }
                Ok(referrer)
                    if signatures
                        && referrer.subject.is_none()
                        && referrer.listed_type() == SIMPLE_SIGNING =>
                {
                    (Kind::Signature, referrer)
                }
                _ => {
                    debug!(%target, referrer = %digest, "a referrer that is no bundle or signature of the target is dropped");
                    continue;
                }
            };
            let artifact = Artifact {
                target: target.clone(),
                manifest: digest,
                kind,
                blobs: referrer.blobs().map(|blob| blob.digest.clone()).collect(),
            };
            if let Some(artifact) = self
                .keep(
                    discovering,
                    origin,
                    &bytes,
                    Some(&referrer),
                    artifact,
                    budget,
                )
                .await?
            {
                artifacts.push(artifact);
            }
        }
        Ok(())
    }

    /// The descriptors the referrers API lists for `target`, page by page, or the fallback tag's when it answers 404.
    async fn referrers(
        &self,
        upstream: &Upstream,
        target: &Digest,
    ) -> Result<Vec<Descriptor>, Error> {
        let repository = &upstream.source.repository;
        let mut descriptors = Vec::new();
        let mut path = format!("/{repository}/referrers/{target}");
        for page in 0..self.limits.pages {
            let Some((response, answered)) = self
                .send(upstream, Method::GET, &path, referrers::INDEX)
                .await?
            else {
                return Err(unreachable());
            };
            if page == 0 && response.status == StatusCode::NOT_FOUND {
                metrics::fetched(&upstream.label, Outcome::NotFound);
                return self.fallback(upstream, target).await;
            }
            let next = response
                .headers
                .get_all(LINK)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .find_map(link::next)
                .and_then(|next| link::below(next, &answered.root))
                .map(str::to_owned);
            let Some(bytes) = self.body(upstream, response, None).await.found()? else {
                return Ok(descriptors);
            };
            match referrers::index(&bytes) {
                Ok(listed) => descriptors.extend(listed),
                Err(e) => {
                    warn!(%target, error = %e, "a referrers answer that is no index is dropped");
                    return Ok(descriptors);
                }
            }
            match next {
                Some(next) => path = next,
                None => return Ok(descriptors),
            }
        }
        warn!(%target, pages = self.limits.pages, "a target has more pages of referrers than are read");
        Ok(descriptors)
    }

    /// The descriptors the referrers fallback tag of `target` lists, if it exists.
    async fn fallback(
        &self,
        upstream: &Upstream,
        target: &Digest,
    ) -> Result<Vec<Descriptor>, Error> {
        let path = format!(
            "/{}/manifests/{}",
            upstream.source.repository,
            referrers::fallback_tag(target)
        );
        let Some(bytes) = self.tag(upstream, path).await?.found()? else {
            return Ok(Vec::new());
        };
        Ok(referrers::index(&bytes).unwrap_or_else(|e| {
            warn!(%target, error = %e, "a referrers fallback tag that is no index is dropped");
            Vec::new()
        }))
    }

    /// The manifest of the legacy `.sig` tag of `target`, kept with its blobs, if it exists.
    async fn signature(
        &self,
        discovering: &Discovering<'_>,
        upstream: &Upstream,
        target: &Digest,
        budget: &mut Budget,
    ) -> Result<Option<Artifact>, Error> {
        let path = format!(
            "/{}/manifests/{}",
            upstream.source.repository,
            referrers::signature_tag(target)
        );
        let Some(bytes) = self.tag(upstream, path).await?.found()? else {
            return Ok(None);
        };
        let digest = speculaire_oci::hash::of("sha256", &bytes)
            .expect("sha256 is an algorithm the agent hashes");
        let Ok(manifest) = Referrer::parse(&bytes) else {
            debug!(%target, "a .sig tag that is no image manifest is dropped");
            return Ok(None);
        };
        let artifact = Artifact {
            target: target.clone(),
            manifest: digest,
            kind: Kind::Signature,
            blobs: manifest.blobs().map(|blob| blob.digest.clone()).collect(),
        };
        let origin = Origin::Upstream(upstream);
        self.keep(
            discovering,
            origin,
            &bytes,
            Some(&manifest),
            artifact,
            budget,
        )
        .await
    }

    /// Keeps `artifact`, `bytes` being its manifest and `manifest` those bytes read, with its blobs: `None` when a blob
    /// is not upstream, which drops the artifact, and an error when peers do not give it (D336). A blob its manifest
    /// lists above `sbom.max_size` is left out unfetched, its artifact kept, for the verifier to reject by that size
    /// (D150).
    ///
    /// What is kept is taken from `budget`. An artifact of more layers than the limit is dropped unfetched, and a
    /// `.sig` keeps its first ones, which are all the verifier reads (D373); one that needs a blob once the bytes are
    /// spent is dropped.
    async fn keep(
        &self,
        discovering: &Discovering<'_>,
        origin: Origin<'_>,
        bytes: &[u8],
        manifest: Option<&Referrer>,
        mut artifact: Artifact,
        budget: &mut Budget,
    ) -> Result<Option<Artifact>, Error> {
        // Its blobs are its config, then its layers.
        let layers = artifact.blobs.len().saturating_sub(1);
        if layers > self.limits.layers {
            warn!(manifest = %artifact.manifest, layers, kept = self.limits.layers, "an artifact has too many layers");
            if artifact.kind != Kind::Signature {
                return Ok(None);
            }
            artifact.blobs.truncate(1 + self.limits.layers);
        }
        let above: Vec<&Digest> = manifest
            .into_iter()
            .flat_map(Referrer::blobs)
            .filter(|blob| blob.size > self.limits.blob)
            .map(|blob| &blob.digest)
            .collect();
        for blob in &artifact.blobs {
            if above.contains(&blob) {
                warn!(%blob, max = self.limits.blob, "an artifact blob listed larger than sbom.max_size is left out");
                continue;
            }
            if discovering.hold(blob) {
                continue;
            }
            if budget.bytes == 0 {
                return Ok(None);
            }
            let kept = match origin {
                Origin::Upstream(upstream) => {
                    self.blob(discovering, upstream, blob, budget).await?
                }
                Origin::Peers => {
                    let content = self
                        .nearby_bytes(Wanted::Blob, blob, self.limits.blob)
                        .await?
                        .ok_or_else(unreachable)?;
                    budget.bytes = budget.bytes.saturating_sub(content.len() as u64);
                    discovering.keep(blob, &content).await?;
                    true
                }
            };
            if !kept {
                return Ok(None);
            }
        }
        discovering.keep(&artifact.manifest, bytes).await?;
        budget.artifacts = budget.artifacts.saturating_sub(1);
        Ok(Some(artifact))
    }

    /// Fetches the blob `digest` into the store, checking it in flight: whether it is kept. What it reads is taken from
    /// `budget`, kept or not.
    async fn blob(
        &self,
        discovering: &Discovering<'_>,
        upstream: &Upstream,
        digest: &Digest,
        budget: &mut Budget,
    ) -> Result<bool, Error> {
        let path = format!("/{}/blobs/{digest}", upstream.source.repository);
        let Some((response, _)) = self.send(upstream, Method::GET, &path, "*/*").await? else {
            return Err(unreachable());
        };
        if response.status != StatusCode::OK {
            metrics::fetched(&upstream.label, outcome(response.status));
            unserved::<()>(response.status).found()?;
            return Ok(false);
        }
        let mut writer = self.store.writer(digest).await?;
        let mut body = response.body;
        while let Some(frame) = body.frame().await {
            let Ok(frame) = frame else {
                metrics::fetched(&upstream.label, Outcome::Error);
                return Err(unreachable());
            };
            if let Ok(data) = frame.into_data() {
                budget.bytes = budget.bytes.saturating_sub(data.len() as u64);
                writer.write(&data).await?;
                if writer.written() > self.limits.blob {
                    warn!(%digest, max = self.limits.blob, "an artifact blob is larger than sbom.max_size");
                    metrics::fetched(&upstream.label, Outcome::Error);
                    return Ok(false);
                }
            }
        }
        match discovering.commit(writer).await {
            Ok(()) => {
                metrics::fetched(&upstream.label, Outcome::Ok);
                Ok(true)
            }
            Err(store::Error::Mismatch(_)) => {
                warn!(%digest, "an artifact blob does not match its digest");
                metrics::fetched(&upstream.label, Outcome::DigestMismatch);
                Ok(false)
            }
            Err(e) => Err(e.into()),
        }
    }

    /// The tag at `path`, asked by `HEAD` and fetched only when it exists (D38).
    async fn tag(&self, upstream: &Upstream, path: String) -> Result<Fetched<Bytes>, Paused> {
        let Some((response, _)) = self
            .send(upstream, Method::HEAD, &path, manifest::ACCEPT)
            .await?
        else {
            return Ok(Fetched::Failed);
        };
        let result = outcome(response.status);
        metrics::fetched(&upstream.label, result);
        match result {
            Outcome::Ok => self.manifest(upstream, path, None).await,
            Outcome::NotFound => Ok(Fetched::Missing),
            Outcome::DigestMismatch | Outcome::RateLimited | Outcome::Error => {
                Ok(unserved(response.status))
            }
        }
    }

    /// The manifest at `path`, checked against `digest` when the path names one.
    async fn manifest(
        &self,
        upstream: &Upstream,
        path: String,
        digest: Option<&Digest>,
    ) -> Result<Fetched<Bytes>, Paused> {
        let Some((response, _)) = self
            .send(upstream, Method::GET, &path, manifest::ACCEPT)
            .await?
        else {
            return Ok(Fetched::Failed);
        };
        Ok(match outcome(response.status) {
            Outcome::Ok => self.body(upstream, response, digest).await,
            Outcome::NotFound => {
                metrics::fetched(&upstream.label, Outcome::NotFound);
                Fetched::Missing
            }
            other => {
                debug!(path, status = %response.status, "upstream refused a manifest");
                metrics::fetched(&upstream.label, other);
                unserved(response.status)
            }
        })
    }

    /// The body of a 200, up to the manifest limit and checked against `digest`, counted; one that does not match is
    /// missing.
    async fn body(
        &self,
        upstream: &Upstream,
        response: Response,
        digest: Option<&Digest>,
    ) -> Fetched<Bytes> {
        if response.status != StatusCode::OK {
            metrics::fetched(&upstream.label, outcome(response.status));
            return unserved(response.status);
        }
        let Some(bytes) = read(response.body, self.limits.manifest).await else {
            metrics::fetched(&upstream.label, Outcome::Error);
            return Fetched::Failed;
        };
        if let Some(digest) = digest
            && speculaire_oci::hash::of(digest.algorithm(), &bytes).as_ref() != Some(digest)
        {
            warn!(%digest, "an artifact manifest does not match its digest");
            metrics::fetched(&upstream.label, Outcome::DigestMismatch);
            return Fetched::Missing;
        }
        metrics::fetched(&upstream.label, Outcome::Ok);
        Fetched::Got(bytes)
    }

    /// Asks each candidate of the upstream's source in turn, its paused hosts passed: the first answer that is no
    /// refusal, whatever its status, with the candidate that gave it, else `None`.
    ///
    /// # Errors
    ///
    /// When a host refused, or was paused, and no other answered.
    async fn send<'u>(
        &self,
        upstream: &'u Upstream,
        method: Method,
        path: &str,
        accept: &'static str,
    ) -> Result<Option<(Response, &'u Endpoint)>, Paused> {
        let request = Request {
            method,
            path: path.to_owned(),
            repository: upstream.source.repository.clone(),
            headers: vec![(ACCEPT, HeaderValue::from_static(accept))],
        };
        let mut limited = None;
        for endpoint in &upstream.source.candidates {
            let host = &endpoint.authority;
            if let Some(until) = self.pauses.until(host, Instant::now()) {
                limited = Some(Paused::new(host, until).earliest(limited));
                continue;
            }
            match self
                .client
                .send(endpoint, &upstream.source.credentials, &request)
                .await
            {
                Ok(response) => {
                    let Some(refusal) = response.refusal() else {
                        self.pauses.answered(host);
                        return Ok(Some((response, endpoint)));
                    };
                    metrics::fetched(&upstream.label, Outcome::RateLimited);
                    let until = self.pauses.refused(host, refusal, Instant::now());
                    limited = Some(Paused::new(host, until).earliest(limited));
                }
                // Discovery asks again whatever ends it (D134, D151), so a host's failures are `info` lines; its first
                // is a warning, then one an hour at most, as the runtime may reach a host the agent cannot (D207).
                Err(error) => {
                    if self.unanswered.warns(host, Instant::now()) {
                        warn!(host, path, %error, "upstream does not answer for artifacts");
                    } else {
                        info!(host, path, %error, "upstream does not answer for artifacts");
                    }
                }
            }
        }
        if let Some(limited) = limited {
            return Err(limited);
        }
        metrics::fetched(&upstream.label, Outcome::Error);
        Ok(None)
    }
}

/// What one pass of a root's discovery may still keep: once either is spent, the pass keeps no more.
struct Budget {
    artifacts: usize,
    bytes: u64,
}

impl Budget {
    fn spent(&self) -> bool {
        self.artifacts == 0 || self.bytes == 0
    }
}

/// A host refused to serve more for now, or was paused, and no other answered (D38).
struct Paused {
    host: String,
    until: Instant,
}

impl Paused {
    fn new(host: &str, until: Instant) -> Self {
        Self {
            host: host.to_owned(),
            until,
        }
    }

    /// Of `self` and the limit met before, `kept`, the one that ends first.
    fn earliest(self, kept: Option<Self>) -> Self {
        match kept {
            Some(kept) if kept.until <= self.until => kept,
            _ => self,
        }
    }
}

impl From<Paused> for Error {
    fn from(paused: Paused) -> Self {
        Self::Unverifiable {
            reason: Reason::RateLimited { host: paused.host },
            retry_at: paused.until,
        }
    }
}

/// Discovery's end when a source cannot serve for now: asked again after [`RETRY`] (D121, D322).
fn unreachable() -> Error {
    Error::Unverifiable {
        reason: Reason::Unreachable,
        retry_at: Instant::now() + RETRY,
    }
}

/// What a status other than 200 or a refusal says of what was asked: failed on a 5xx, else missing (D322).
fn unserved<T>(status: StatusCode) -> Fetched<T> {
    if status.is_server_error() {
        Fetched::Failed
    } else {
        Fetched::Missing
    }
}

fn outcome(status: StatusCode) -> Outcome {
    match status {
        StatusCode::OK => Outcome::Ok,
        StatusCode::NOT_FOUND => Outcome::NotFound,
        _ => Outcome::Error,
    }
}

async fn read(body: Body, max: u64) -> Option<Bytes> {
    let max = usize::try_from(max).unwrap_or(usize::MAX);
    let collected = Limited::new(body, max).collect().await.ok()?;
    Some(collected.to_bytes())
}

#[cfg(test)]
mod tests;
