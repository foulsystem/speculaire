// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The artifact store: content-addressed files in the blob cache's layout, `<dir>/blobs/<alg>/<hex>` written through
//! `<dir>/tmp/`, and per root the artifacts discovery found for it in `<dir>/roots/<alg>/<hex>.json`.
//!
//! A blob is hashed while it is written and kept only when its digest matches (D7). One blob may belong to many
//! roots, such as the empty config every Sigstore bundle names, so it is kept once.
//!
//! The node serves the store to peers: its blobs as [`Content`], announced as an [`Inventory`], and the artifacts about
//! each manifest as [`Referrers`] (D124). `Store::collect` deletes what no listed root names, and the inventory opens
//! only after the first collection, so a root removed while the agent was stopped is never announced (D131).
//!
//! A root the mirror was asked for before any runtime lists it is marked in `<dir>/fetched/<alg>/<hex>`, which holds
//! the time of the fetch in seconds since the epoch: a collection keeps it for a grace from then (D153).
//!
//! `<dir>/VERSION` names the format of these files. A start that finds a format it does not know, which only a later
//! version writes, empties the store, whose content the node fetches again, and counts it (D262).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use speculaire_mirror::referrers::Referrers;
use speculaire_oci::hash::Hash;
use speculaire_oci::reference::Digest;
use speculaire_runtime::content::{self, Blob, Content};
use speculaire_runtime::inventory::{Change, Inventory, Update};
use tokio::io::AsyncWriteExt as _;
use tokio::sync::{broadcast, mpsc, watch};
use tracing::{debug, info, instrument, warn};

use crate::metrics;

/// What a root's artifact is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A Sigstore bundle referrer: a signature or an attestation (D43).
    Bundle,
    /// The manifest of the legacy cosign `.sig` tag.
    Signature,
    /// A `BuildKit` attestation manifest of an index (D49).
    Attestation,
}

/// One artifact of a root: a manifest about `target`, and every blob it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Artifact {
    /// The root itself, or a manifest the root's index names.
    pub target: Digest,
    /// The artifact's manifest.
    pub manifest: Digest,
    /// What it is.
    pub kind: Kind,
    /// The blobs the manifest names, its config first.
    pub blobs: Vec<Digest>,
}

/// An artifact store that cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file or directory of the store cannot be read or written.
    #[error("{}: {source}", path.display())]
    Io {
        /// The file or directory.
        path: PathBuf,
        /// Why.
        source: io::Error,
    },
    /// The content written is not what its digest says.
    #[error("the content of {0} does not match its digest")]
    Mismatch(Box<Digest>),
    /// A root's record is no record.
    #[error("the record {}: {message}", path.display())]
    Record {
        /// The record.
        path: PathBuf,
        /// Why it cannot be read.
        message: String,
    },
}

/// How many blobs a follower of the store may fall behind before it lists them again.
const BACKLOG: usize = 1024;

/// The format of the store's files, which `<dir>/VERSION` holds; a store without the file is the first, as 0.1 wrote
/// it (D262). A change a version reads only with new code gets the next.
const FORMAT: u32 = 1;
/// The file holding [`FORMAT`].
const FORMAT_FILE: &str = "VERSION";
/// The parts of the store an unknown format empties.
const PARTS: [&str; 3] = ["blobs", "roots", "fetched"];

/// The artifact store below one directory.
#[derive(Debug)]
pub struct Store {
    directory: PathBuf,
    parts: AtomicU64,
    bytes: AtomicU64,
    /// The record of each root, as on disk: what [`Referrers`] and [`Store::recorded`] read.
    roots: Mutex<HashMap<Digest, Vec<Artifact>>>,
    /// The blobs kept and deleted, as they are.
    changes: broadcast::Sender<Change>,
    /// Whether a collection ran, which the inventory waits for.
    collected: watch::Sender<bool>,
    /// What discoveries under way may hold before a record names it.
    pending: Mutex<Pending>,
}

/// What a collection keeps (D144, D148): the root each discovery under way started on and the blobs it found or kept,
/// held until that discovery ends, and what the discoveries that ended during a collection held, until no collection
/// runs, since such a collection may have read the records before theirs.
#[derive(Debug, Default)]
struct Pending {
    next: u64,
    discoveries: HashMap<u64, HashSet<Digest>>,
    collections: usize,
    ended: HashSet<Digest>,
}

impl Pending {
    /// Whether a collection keeps `digest`.
    fn holds(&self, digest: &Digest) -> bool {
        self.ended.contains(digest) || self.discoveries.values().any(|held| held.contains(digest))
    }
}

/// A discovery under way, from [`Store::discovering`] until dropped: what it holds, a collection keeps.
pub(crate) struct Discovering<'a> {
    store: &'a Store,
    id: u64,
}

impl Discovering<'_> {
    /// Whether the blob `digest` is held; a collection keeps it from then on until the discovery ends.
    pub(crate) fn hold(&self, digest: &Digest) -> bool {
        let mut pending = self.store.pending();
        self.held(&mut pending, digest);
        // Under the lock: a collection deletes the blob before this looks, or not at all.
        self.store.contains(digest)
    }

    /// Keeps `bytes` as the blob `digest`, held as [`Self::hold`] does; one held already is not written again.
    ///
    /// # Errors
    ///
    /// When the blob cannot be created or written, its content does not match `digest`, or it cannot be moved.
    pub(crate) async fn keep(&self, digest: &Digest, bytes: &[u8]) -> Result<(), Error> {
        if self.hold(digest) {
            return Ok(());
        }
        let mut writer = self.store.writer(digest).await?;
        writer.write(bytes).await?;
        self.commit(writer).await
    }

    /// Commits `writer`, its blob held as [`Self::hold`] does.
    ///
    /// # Errors
    ///
    /// When the content does not match the digest, or the file cannot be flushed or moved.
    pub(crate) async fn commit(&self, writer: Writer) -> Result<(), Error> {
        writer.link(self.store, Some(self)).await
    }

    fn held(&self, pending: &mut Pending, digest: &Digest) {
        if let Some(held) = pending.discoveries.get_mut(&self.id) {
            held.insert(digest.clone());
        }
    }
}

impl Drop for Discovering<'_> {
    fn drop(&mut self) {
        let mut pending = self.store.pending();
        if let Some(held) = pending.discoveries.remove(&self.id)
            && pending.collections > 0
        {
            pending.ended.extend(held);
        }
    }
}

/// A collection under way, until dropped.
struct Collecting<'a>(&'a Store);

impl Drop for Collecting<'_> {
    fn drop(&mut self) {
        let mut pending = self.0.pending();
        pending.collections -= 1;
        if pending.collections == 0 {
            pending.ended.clear();
        }
    }
}

impl Store {
    /// Opens the store below `directory`, made private to its owner (D308), deletes what an earlier run left half
    /// written, and reads the records; one that is no record is logged and left out, and discovery writes it again. A
    /// store of a format this version does not know, which only a later version writes, is emptied (D262).
    ///
    /// # Errors
    ///
    /// When a directory cannot be created, read or emptied, or the format cannot be read or written.
    pub fn open(directory: impl Into<PathBuf>) -> Result<Self, Error> {
        let directory = directory.into();
        speculaire_runtime::files::make_private(&directory).map_err(|e| io_error(&directory, e))?;
        let tmp = directory.join("tmp");
        // Best effort: a part left behind only takes room, and creating `tmp` below reports a directory it cannot use.
        let _ = std::fs::remove_dir_all(&tmp);
        let load = check_format(&directory)?;
        for name in std::iter::once("tmp").chain(PARTS) {
            let path = directory.join(name);
            std::fs::create_dir_all(&path).map_err(|e| io_error(&path, e))?;
        }
        // Written last, so that a start stopped while it empties the store empties it again.
        let path = tmp.join(FORMAT_FILE);
        std::fs::write(&path, format!("{FORMAT}\n")).map_err(|e| io_error(&path, e))?;
        let to = directory.join(FORMAT_FILE);
        std::fs::rename(&path, &to).map_err(|e| io_error(&to, e))?;
        if let Some(load) = load {
            metrics::store_loaded(load);
        }
        let bytes = size_below(&directory.join("blobs"))?;
        metrics::store_bytes(bytes);
        let roots = read_records(&directory.join("roots"))?;
        Ok(Self {
            directory,
            parts: AtomicU64::new(0),
            bytes: AtomicU64::new(bytes),
            roots: Mutex::new(roots),
            changes: broadcast::channel(BACKLOG).0,
            collected: watch::channel(false).0,
            pending: Mutex::default(),
        })
    }

    /// The bytes of every blob held.
    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }

    /// Whether the blob `digest` is held.
    pub fn contains(&self, digest: &Digest) -> bool {
        self.path(digest).is_file()
    }

    /// Starts the discovery of `root`: until the returned guard drops, a collection keeps the root's record and every
    /// blob the guard held or kept (D144, D148).
    pub(crate) fn discovering(&self, root: &Digest) -> Discovering<'_> {
        let mut pending = self.pending();
        let id = pending.next;
        pending.next += 1;
        pending
            .discoveries
            .insert(id, HashSet::from([root.clone()]));
        Discovering { store: self, id }
    }

    /// The content of the blob `digest`, if held. A blob whose bytes no longer match `digest`, changed by hand or by the
    /// disk, is deleted and absent, and so is the record of each root naming it: discovery fetches it again (D323).
    ///
    /// # Errors
    ///
    /// When the blob is held but cannot be read, or, no longer matching, it or a record naming it cannot be deleted.
    pub async fn read(&self, digest: &Digest) -> Result<Option<Vec<u8>>, Error> {
        let path = self.path(digest);
        let mut hash = Hash::new(digest);
        let read = {
            let path = path.clone();
            // Off the runtime: a blob may be as large as `sbom.max_size`.
            tokio::task::spawn_blocking(move || {
                let bytes = std::fs::read(&path)?;
                hash.update(&bytes);
                let matches = hash.matches();
                // Deleted by another reader or a collection meanwhile, it is absent all the same: `NotFound` below.
                if !matches {
                    std::fs::remove_file(&path)?;
                }
                Ok::<_, io::Error>((bytes, matches))
            })
            .await
            .unwrap_or_else(|err| Err(io::Error::other(err)))
        };
        match read {
            Ok((bytes, true)) => Ok(Some(bytes)),
            Ok((bytes, false)) => {
                warn!(%digest, "a blob that no longer matches its digest is deleted");
                self.removed(digest.clone(), bytes.len() as u64);
                self.forget(digest).await?;
                Ok(None)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_error(&path, e)),
        }
    }

    /// Deletes the record of each root that is the blob `digest` or names it, so that discovery runs for the root again.
    async fn forget(&self, digest: &Digest) -> Result<(), Error> {
        let naming: Vec<Digest> = self
            .roots()
            .iter()
            .filter(|(root, artifacts)| {
                *root == digest
                    || artifacts.iter().any(|artifact| {
                        artifact.manifest == *digest || artifact.blobs.contains(digest)
                    })
            })
            .map(|(root, _)| root.clone())
            .collect();
        for root in naming {
            let path = self.record_path(&root);
            match tokio::fs::remove_file(&path).await {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(io_error(&path, e)),
            }
            self.roots().remove(&root);
            info!(%root, "the record of a root naming a deleted blob is deleted");
        }
        Ok(())
    }

    /// Counts the blob `digest` of `size` bytes as deleted.
    fn removed(&self, digest: Digest, size: u64) {
        // Saturating: a blob replaced by hand may be larger than counted.
        self.bytes
            .update(Ordering::Relaxed, Ordering::Relaxed, |bytes| {
                bytes.saturating_sub(size)
            });
        // With no follower, the change is dropped: a follower starts from a listing.
        let _ = self.changes.send(Change::Removed(digest));
    }

    /// A writer of the blob `digest`, which checks the digest while it writes.
    ///
    /// # Errors
    ///
    /// When the file cannot be created.
    pub async fn writer(&self, digest: &Digest) -> Result<Writer, Error> {
        let hash = Hash::new(digest);
        let n = self.parts.fetch_add(1, Ordering::Relaxed);
        let path = self
            .directory
            .join("tmp")
            .join(format!("{}-{n}.part", std::process::id()));
        let file = tokio::fs::File::create(&path)
            .await
            .map_err(|e| io_error(&path, e))?;
        Ok(Writer {
            file,
            path,
            digest: digest.clone(),
            hash,
            written: 0,
        })
    }

    /// Keeps `bytes` as the blob `digest`, as a writer would.
    ///
    /// # Errors
    ///
    /// As [`Self::writer`] and [`Writer::commit`].
    #[cfg(any(test, feature = "testing"))]
    pub async fn keep(&self, digest: &Digest, bytes: &[u8]) -> Result<(), Error> {
        let mut writer = self.writer(digest).await?;
        writer.write(bytes).await?;
        writer.commit(self).await
    }

    /// Records `artifacts` as all that discovery found for `root`, in place of an earlier record.
    ///
    /// # Errors
    ///
    /// When the record cannot be written.
    ///
    /// # Panics
    ///
    /// Never: a record of strings is always JSON.
    pub async fn record(&self, root: &Digest, artifacts: &[Artifact]) -> Result<(), Error> {
        let record = Record {
            artifacts: artifacts.iter().map(RawArtifact::from).collect(),
        };
        let text = serde_json::to_vec(&record).expect("a record of strings is always JSON");
        let path = self.record_path(root);
        let n = self.parts.fetch_add(1, Ordering::Relaxed);
        let part = self
            .directory
            .join("tmp")
            .join(format!("{}-{n}.json", std::process::id()));
        tokio::fs::write(&part, text)
            .await
            .map_err(|e| io_error(&part, e))?;
        create_parent(&path).await?;
        tokio::fs::rename(&part, &path)
            .await
            .map_err(|e| io_error(&path, e))?;
        self.roots().insert(root.clone(), artifacts.to_vec());
        Ok(())
    }

    /// What discovery last recorded for `root`, if it did: the record as the store opened or wrote it.
    pub fn recorded(&self, root: &Digest) -> Option<Vec<Artifact>> {
        self.roots().get(root).cloned()
    }

    /// Whether discovery recorded `root`, without a copy of its record.
    pub fn is_recorded(&self, root: &Digest) -> bool {
        self.roots().contains_key(root)
    }

    /// Marks `root`, which the mirror was asked for, as fetched now: a collection keeps it for a grace (D153).
    ///
    /// # Errors
    ///
    /// When the mark cannot be written.
    pub async fn fetched(&self, root: &Digest) -> Result<(), Error> {
        let since = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        let path = self
            .directory
            .join("fetched")
            .join(root.algorithm())
            .join(root.encoded());
        create_parent(&path).await?;
        tokio::fs::write(&path, since.as_secs().to_string())
            .await
            .map_err(|e| io_error(&path, e))
    }

    /// Deletes what no root of `listed`, and no root fetched less than `grace` ago and not listed, names; withdraws
    /// each blob deleted, and returns what the grace keeps.
    ///
    /// The marks of the roots listed or fetched `grace` ago or earlier go first, then the record of each root kept
    /// neither by `listed` nor by its grace, then each blob that is neither such a root nor named by its record. The
    /// first collection, done or failed, opens the [`Inventory`].
    ///
    /// Discovery keeps a root's blobs before its record: a collection beside it keeps the root being discovered and
    /// what the discovery held or kept, until the discovery ends or, when it ends meanwhile, the collection (D144, D148).
    ///
    /// # Errors
    ///
    /// When a record or a blob cannot be listed or deleted; the next collection tries again.
    #[instrument(name = "store collection", level = "debug", skip_all, fields(listed = listed.len()))]
    pub(crate) async fn collect(
        self: &Arc<Self>,
        listed: HashSet<Digest>,
        grace: Duration,
    ) -> Result<Graced, Error> {
        let store = Arc::clone(self);
        let collected = tokio::task::spawn_blocking(move || store.collect_blocking(listed, grace))
            .await
            .unwrap_or_else(|err| Err(io_error(&self.directory, io::Error::other(err))));
        // Here rather than in the blocking task, whose thread may record to another recorder.
        metrics::store_bytes(self.bytes());
        self.collected.send_replace(true);
        collected
    }

    fn collect_blocking(
        &self,
        mut listed: HashSet<Digest>,
        grace: Duration,
    ) -> Result<Graced, Error> {
        self.pending().collections += 1;
        let _collecting = Collecting(self);
        let graced = self.graced(&listed, grace)?;
        listed.extend(graced.roots.iter().cloned());
        // Records go first: a crash in between leaves blobs that no record names, which the next collection deletes,
        // and never a record naming a blob gone.
        for (root, path) in named(&self.directory.join("roots"), ".json")? {
            let Some(root) = root.filter(|root| !listed.contains(root)) else {
                continue;
            };
            if self.pending().holds(&root) {
                continue;
            }
            std::fs::remove_file(&path).map_err(|e| io_error(&path, e))?;
            self.roots().remove(&root);
            info!(%root, "the artifacts of a root no longer listed are deleted");
        }
        // A listed root is a blob too: discovery keeps its index (D126).
        let mut named_by_listed = listed.clone();
        for artifact in self.roots().values().flatten() {
            named_by_listed.insert(artifact.manifest.clone());
            named_by_listed.extend(artifact.blobs.iter().cloned());
        }
        for (digest, path) in named(&self.directory.join("blobs"), "")? {
            let Some(digest) = digest.filter(|digest| !named_by_listed.contains(digest)) else {
                continue;
            };
            // Held to the deletion: a discovery that holds the blob meanwhile finds it gone and keeps it again.
            let pending = self.pending();
            if pending.holds(&digest) {
                continue;
            }
            let meta = std::fs::metadata(&path).map_err(|e| io_error(&path, e))?;
            // The store writes only files there: anything else came by hand, and stays.
            if !meta.is_file() {
                continue;
            }
            let size = meta.len();
            std::fs::remove_file(&path).map_err(|e| io_error(&path, e))?;
            debug!(%digest, size, "a blob no listed root names is deleted");
            drop(pending);
            self.removed(digest, size);
        }
        Ok(graced)
    }

    /// The roots fetched less than `grace` ago and not `listed`; deletes the marks of the others.
    fn graced(&self, listed: &HashSet<Digest>, grace: Duration) -> Result<Graced, Error> {
        let now = SystemTime::now();
        let mut graced = Graced::default();
        for (root, path) in named(&self.directory.join("fetched"), "")? {
            let Some(root) = root else {
                continue;
            };
            let mark = std::fs::read(&path).map_err(|e| io_error(&path, e))?;
            // A mark that names no time is spent: the root waits for a listing as any other.
            let ends = std::str::from_utf8(&mark)
                .ok()
                .and_then(|text| text.trim().parse().ok())
                .and_then(|secs| SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(secs)))
                .and_then(|fetched| fetched.checked_add(grace))
                .filter(|ends| *ends > now && !listed.contains(&root));
            match ends {
                Some(ends) => {
                    graced.ends = Some(graced.ends.map_or(ends, |first| first.min(ends)));
                    graced.roots.insert(root);
                }
                None => std::fs::remove_file(&path).map_err(|e| io_error(&path, e))?,
            }
        }
        Ok(graced)
    }

    /// Every blob held.
    fn digests(&self) -> Result<HashSet<Digest>, Error> {
        let named = named(&self.directory.join("blobs"), "")?;
        Ok(named.into_iter().filter_map(|(digest, _)| digest).collect())
    }

    fn roots(&self) -> MutexGuard<'_, HashMap<Digest, Vec<Artifact>>> {
        self.roots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn pending(&self) -> MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn path(&self, digest: &Digest) -> PathBuf {
        self.directory
            .join("blobs")
            .join(digest.algorithm())
            .join(digest.encoded())
    }

    fn record_path(&self, root: &Digest) -> PathBuf {
        self.directory
            .join("roots")
            .join(root.algorithm())
            .join(format!("{}.json", root.encoded()))
    }
}

/// What a collection kept for its grace (D153).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Graced {
    /// The roots fetched and not listed whose grace runs.
    pub(crate) roots: HashSet<Digest>,
    /// When the first of their graces ends.
    pub(crate) ends: Option<SystemTime>,
}

/// A blob being written to the store, deleted unless committed.
pub struct Writer {
    file: tokio::fs::File,
    path: PathBuf,
    digest: Digest,
    hash: Hash,
    written: u64,
}

impl Writer {
    /// Appends `chunk`.
    ///
    /// # Errors
    ///
    /// When the file cannot be written.
    pub async fn write(&mut self, chunk: &[u8]) -> Result<(), Error> {
        self.hash.update(chunk);
        self.file
            .write_all(chunk)
            .await
            .map_err(|e| io_error(&self.path, e))?;
        self.written += chunk.len() as u64;
        Ok(())
    }

    /// The bytes written so far.
    pub fn written(&self) -> u64 {
        self.written
    }

    /// Keeps the file as its blob when the content matches the digest.
    ///
    /// # Errors
    ///
    /// When it does not match, or the file cannot be flushed or moved.
    #[cfg(any(test, feature = "testing"))]
    pub async fn commit(self, store: &Store) -> Result<(), Error> {
        self.link(store, None).await
    }

    /// Keeps the file as its blob when the content matches the digest, held by `discovering` before the link: a
    /// collection beside it leaves the blob.
    async fn link(
        mut self,
        store: &Store,
        discovering: Option<&Discovering<'_>>,
    ) -> Result<(), Error> {
        if !self.hash.matches() {
            return Err(Error::Mismatch(Box::new(self.digest.clone())));
        }
        self.file
            .flush()
            .await
            .map_err(|e| io_error(&self.path, e))?;
        // Synced before the link: a crash leaves the blob whole or absent, never torn under its name.
        self.file
            .sync_data()
            .await
            .map_err(|e| io_error(&self.path, e))?;
        let target = store.path(&self.digest);
        create_parent(&target).await?;
        if let Some(discovering) = discovering {
            discovering.held(&mut store.pending(), &self.digest);
        }
        // A link fails on a blob held already, which a rename would replace while another root reads it.
        // Without an await up to the count: a discovery that ends at its time limit leaves no blob uncounted.
        match std::fs::hard_link(&self.path, &target) {
            Ok(()) => {
                let bytes = store.bytes.fetch_add(self.written, Ordering::Relaxed) + self.written;
                metrics::store_bytes(bytes);
                // With no follower, the change is dropped: a follower starts from a listing.
                let _ = store.changes.send(Change::Added(self.digest.clone()));
                Ok(())
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(io_error(&target, e)),
        }
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // Committed or not, the part goes: a file that cannot be deleted is cleared at the next start.
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Content for Store {
    async fn open(&self, digest: &Digest) -> Result<Option<Blob>, content::Error> {
        let path = self.path(digest);
        let opened = tokio::task::spawn_blocking(move || {
            let file = std::fs::File::open(path)?;
            let size = file.metadata()?.len();
            Ok::<_, io::Error>((file, size))
        })
        .await
        .unwrap_or_else(|err| Err(io::Error::other(err)));
        match opened {
            Ok((file, size)) => Ok(Some(Blob::from_open(file, size))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(content::Error::Io(e)),
        }
    }
}

impl Inventory for Store {
    fn follow(
        self: Arc<Self>,
        updates: mpsc::Sender<Update>,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        // A send fails only once the receiver is gone, which ends the follow.
        Box::pin(async move {
            let _ = self.send_updates(&updates).await;
        })
    }
}

impl Store {
    /// [`Inventory::follow`], until the receiver closes: `None`.
    async fn send_updates(self: Arc<Self>, updates: &mpsc::Sender<Update>) -> Option<()> {
        let mut collected = self.collected.subscribe();
        tokio::select! {
            () = updates.closed() => return None,
            // The store holds the sender, so the wait ends only once a collection ran.
            _ = collected.wait_for(|collected| *collected) => {}
        }
        // Subscribed before the listing: a blob kept meanwhile comes again after it, which changes nothing.
        let mut changes = self.changes.subscribe();
        loop {
            let store = Arc::clone(&self);
            let listed = tokio::task::spawn_blocking(move || store.digests())
                .await
                .unwrap_or_else(|err| Err(io_error(&self.directory, io::Error::other(err))));
            let listing = listed.unwrap_or_else(|err| {
                // The blobs kept from now on are still announced.
                warn!(error = %err, "the artifact store cannot be listed: its blobs are not announced");
                HashSet::new()
            });
            updates.send(Update::Listing(listing)).await.ok()?;
            loop {
                let change = tokio::select! {
                    () = updates.closed() => return None,
                    change = changes.recv() => change,
                };
                match change {
                    Ok(change) => updates.send(Update::Change(change)).await.ok()?,
                    // Changes were missed: list again. The store holds the sender, so it is never closed.
                    Err(_) => break,
                }
            }
        }
    }
}

impl Referrers for Store {
    fn referrers(&self, target: &Digest) -> Vec<Digest> {
        let mut manifests: Vec<Digest> = Vec::new();
        for artifact in self.roots().values().flatten() {
            if artifact.target == *target && !manifests.contains(&artifact.manifest) {
                manifests.push(artifact.manifest.clone());
            }
        }
        manifests
    }
}

/// What the store below `directory` is: none, the format this version writes, or another, which it empties.
fn check_format(directory: &Path) -> Result<Option<metrics::Load>, Error> {
    let path = directory.join(FORMAT_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let found = directory.join("roots").exists();
            return Ok(found.then_some(metrics::Load::Loaded));
        }
        Err(e) => return Err(io_error(&path, e)),
    };
    if text.trim().parse::<u32>().ok() == Some(FORMAT) {
        return Ok(Some(metrics::Load::Loaded));
    }
    warn!(
        path = %path.display(),
        format = text.trim(),
        "the artifact store is of a format this version does not know, from a later one; it is emptied",
    );
    for part in PARTS {
        let part = directory.join(part);
        if let Err(e) = std::fs::remove_dir_all(&part)
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(io_error(&part, e));
        }
    }
    Ok(Some(metrics::Load::Discarded))
}

/// The record of each root below `roots`; one that cannot be read is logged and left out.
fn read_records(roots: &Path) -> Result<HashMap<Digest, Vec<Artifact>>, Error> {
    let mut records = HashMap::new();
    for (root, path) in named(roots, ".json")? {
        let Some(root) = root else {
            warn!(path = %path.display(), "a file in the roots of the artifact store names no root");
            continue;
        };
        let read = std::fs::read(&path)
            .map_err(|e| io_error(&path, e))
            .and_then(|text| parse_record(&path, &text));
        match read {
            Ok(artifacts) => {
                records.insert(root, artifacts);
            }
            Err(err) => warn!(error = %err, "a record of the artifact store is left out"),
        }
    }
    Ok(records)
}

/// Each file `<directory>/<algorithm>/<hex><suffix>`, with the digest its name gives, if it gives one.
fn named(directory: &Path, suffix: &str) -> Result<Vec<(Option<Digest>, PathBuf)>, Error> {
    let mut named = Vec::new();
    for algorithm in std::fs::read_dir(directory).map_err(|e| io_error(directory, e))? {
        let algorithm = algorithm.map_err(|e| io_error(directory, e))?;
        let path = algorithm.path();
        if !path.is_dir() {
            continue;
        }
        let algorithm = algorithm.file_name();
        for file in std::fs::read_dir(&path).map_err(|e| io_error(&path, e))? {
            let file = file.map_err(|e| io_error(&path, e))?;
            let name = file.file_name();
            let digest = name.to_string_lossy().strip_suffix(suffix).and_then(|hex| {
                Digest::parse(&format!("{}:{hex}", algorithm.to_string_lossy())).ok()
            });
            named.push((digest, file.path()));
        }
    }
    Ok(named)
}

/// The artifacts of the record `text`, read from `path`.
fn parse_record(path: &Path, text: &[u8]) -> Result<Vec<Artifact>, Error> {
    let invalid = |message: String| Error::Record {
        path: path.to_owned(),
        message,
    };
    let record: Record = serde_json::from_slice(text).map_err(|e| invalid(e.to_string()))?;
    record
        .artifacts
        .into_iter()
        .map(|raw| raw.parse().map_err(|e| invalid(e.to_string())))
        .collect()
}

#[derive(Serialize, Deserialize)]
struct Record {
    artifacts: Vec<RawArtifact>,
}

#[derive(Serialize, Deserialize)]
struct RawArtifact {
    target: String,
    manifest: String,
    kind: Kind,
    blobs: Vec<String>,
}

impl From<&Artifact> for RawArtifact {
    fn from(artifact: &Artifact) -> Self {
        Self {
            target: artifact.target.to_string(),
            manifest: artifact.manifest.to_string(),
            kind: artifact.kind,
            blobs: artifact.blobs.iter().map(ToString::to_string).collect(),
        }
    }
}

impl RawArtifact {
    fn parse(self) -> Result<Artifact, speculaire_oci::reference::ReferenceError> {
        Ok(Artifact {
            target: Digest::parse(&self.target)?,
            manifest: Digest::parse(&self.manifest)?,
            kind: self.kind,
            blobs: self
                .blobs
                .iter()
                .map(|blob| Digest::parse(blob))
                .collect::<Result<_, _>>()?,
        })
    }
}

async fn create_parent(path: &Path) -> Result<(), Error> {
    let parent = path.parent().expect("a path below the store has a parent");
    tokio::fs::create_dir_all(parent)
        .await
        .map_err(|e| io_error(parent, e))
}

/// The bytes of the files one level below each directory below `blobs`, `<alg>/<hex>`.
fn size_below(blobs: &Path) -> Result<u64, Error> {
    Ok(named(blobs, "")?
        .iter()
        .filter_map(|(_, path)| std::fs::symlink_metadata(path).ok())
        .filter(std::fs::Metadata::is_file)
        .map(|meta| meta.len())
        .sum())
}

fn io_error(path: &Path, source: io::Error) -> Error {
    Error::Io {
        path: path.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests;
