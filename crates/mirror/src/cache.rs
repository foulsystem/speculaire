// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The *blob cache* of a CRI-O node (D67, D88): every manifest and blob the mirror served, by digest, on disk.
//!
//! `<directory>/blobs/<algorithm>/<hex>` holds what is kept; `<directory>/tmp/` holds what is being written. A file
//! enters `blobs/` by rename once its digest matches and its bytes are on disk, so no file there is partial or wrong.
//! The relay commits on a task of its own, so CRI-O gets a manifest or a blob's end without waiting for the disk, and a
//! pull meanwhile finds it absent (D337, D367). `blob_cache.max_size` bounds what is kept and what is in flight
//! together (D205): above it, the cache evicts down to 95 % of it (D366), the least recently served blobs first, and
//! the blobs of the images CRI-O lists last.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use futures_util::future::BoxFuture;
use speculaire_oci::reference::Digest;
use speculaire_runtime::content::{Blob, Content, Error};
use speculaire_runtime::inventory::{Change, Inventory, Update};
use tokio::io::AsyncWriteExt as _;
use tokio::sync::{Notify, broadcast, mpsc};
use tracing::{debug, warn};

use crate::metrics::CacheSeries;

struct Entry {
    size: u64,
    /// The tick of the last time the blob was served, or was kept.
    last: u64,
}

#[derive(Default)]
struct State {
    entries: HashMap<Digest, Entry>,
    total: u64,
    clock: u64,
}

impl State {
    fn tick(&mut self) -> u64 {
        self.clock += 1;
        self.clock
    }
}

/// The cache.
pub struct Cache {
    directory: PathBuf,
    /// The bound on what is kept and what is in flight.
    max: AtomicU64,
    /// The bytes its writers wrote to files neither kept nor deleted yet.
    in_flight: Arc<AtomicU64>,
    state: Mutex<State>,
    parts: AtomicU64,
    /// Each blob kept and each blob gone, sent while the state is locked, so in the order the state changed.
    changes: broadcast::Sender<Change>,
    /// Notified when a blob kept leaves the cache over its bound.
    crossed: Notify,
    series: CacheSeries,
}

/// Changes a follower of the cache may lag behind before it lists the cache again.
const BACKLOG: usize = 1024;

/// A blob being written: a file in `tmp/` that [`Writer::commit`] moves into the cache, and that is deleted otherwise.
pub struct Writer {
    file: tokio::fs::File,
    path: PathBuf,
    written: u64,
    /// The cache's count, which holds `written` until the file is kept or deleted.
    in_flight: Arc<AtomicU64>,
    /// The blob's size: a write past it is refused (D306).
    size: u64,
    committed: bool,
}

impl Cache {
    /// Opens the cache in `directory`, bounded by `max` bytes: makes `directory` private (D308), deletes what an
    /// earlier run left in `tmp/`, and counts what is kept.
    ///
    /// # Errors
    ///
    /// When the directories cannot be made or read.
    pub fn open(directory: impl Into<PathBuf>, max: u64) -> io::Result<Self> {
        let directory = directory.into();
        speculaire_runtime::files::make_private(&directory)?;
        let blobs = directory.join("blobs");
        std::fs::create_dir_all(&blobs)?;
        let tmp = directory.join("tmp");
        match std::fs::remove_dir_all(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        std::fs::create_dir_all(&tmp)?;
        let mut found: Vec<(std::time::SystemTime, Digest, u64)> = Vec::new();
        for algorithm in std::fs::read_dir(&blobs)? {
            let algorithm = algorithm?;
            if !algorithm.file_type()?.is_dir() {
                continue;
            }
            let name = algorithm.file_name().to_string_lossy().into_owned();
            for blob in std::fs::read_dir(algorithm.path())? {
                let blob = blob?;
                let meta = blob.metadata()?;
                let hex = blob.file_name().to_string_lossy().into_owned();
                // Whatever else is in the directory is not ours to count or to delete.
                let Ok(digest) = Digest::parse(&format!("{name}:{hex}")) else {
                    continue;
                };
                if meta.is_file() {
                    found.push((
                        meta.modified().unwrap_or(std::time::UNIX_EPOCH),
                        digest,
                        meta.len(),
                    ));
                }
            }
        }
        // The files' times stand for when each was last served: touching on a hit keeps them so.
        found.sort_by_key(|(time, ..)| *time);
        let mut state = State::default();
        for (_, digest, size) in found {
            let last = state.tick();
            state.total += size;
            state.entries.insert(digest, Entry { size, last });
        }
        let cache = Self {
            directory,
            max: AtomicU64::new(max),
            in_flight: Arc::default(),
            state: Mutex::new(state),
            parts: AtomicU64::new(0),
            changes: broadcast::channel(BACKLOG).0,
            crossed: Notify::new(),
            series: CacheSeries::new(),
        };
        cache.report();
        Ok(cache)
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn path(&self, digest: &Digest) -> PathBuf {
        self.directory
            .join("blobs")
            .join(digest.algorithm())
            .join(digest.encoded())
    }

    fn report(&self) {
        self.series.size(self.state().total);
    }

    /// Bytes kept.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.state().total
    }

    /// The bound, in bytes.
    #[must_use]
    pub fn max(&self) -> u64 {
        self.max.load(Ordering::Relaxed)
    }

    /// Changes the bound (`blob_cache.max_size` reloads live, D30), which applies at the next [`Cache::evict`].
    pub fn set_max(&self, max: u64) {
        self.max.store(max, Ordering::Relaxed);
    }

    fn in_flight(&self) -> u64 {
        self.in_flight.load(Ordering::Relaxed)
    }

    /// Whether what is kept and what is in flight are above the bound.
    #[must_use]
    pub fn over(&self) -> bool {
        self.size() + self.in_flight() > self.max()
    }

    /// Returns when a blob kept leaves the cache over its bound, or has since the last call.
    pub(crate) async fn crossed(&self) {
        self.crossed.notified().await;
    }

    /// The blob with `digest`, read without counting as served: the order of eviction stays as it was.
    pub(crate) async fn peek(&self, digest: &Digest) -> Option<Blob> {
        let size = self.state().entries.get(digest)?.size;
        let file = tokio::fs::File::open(self.path(digest)).await.ok()?;
        Some(Blob::from_open(file.into_std().await, size))
    }

    /// Whether the cache holds `digest`.
    #[must_use]
    pub fn contains(&self, digest: &Digest) -> bool {
        self.state().entries.contains_key(digest)
    }

    /// Every digest the cache holds.
    #[must_use]
    pub fn digests(&self) -> Vec<Digest> {
        self.state().entries.keys().cloned().collect()
    }

    /// A file to write a blob of `size` to. A blob of no known size gets none: nothing would bound it (D386).
    ///
    /// # Errors
    ///
    /// When the file cannot be created.
    pub async fn writer(&self, size: u64) -> io::Result<Writer> {
        let n = self.parts.fetch_add(1, Ordering::Relaxed);
        let path = self
            .directory
            .join("tmp")
            .join(format!("{}-{n}.part", std::process::id()));
        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .await?;
        Ok(Writer {
            file,
            path,
            written: 0,
            in_flight: Arc::clone(&self.in_flight),
            size,
            committed: false,
        })
    }

    /// What an eviction brings the cache down to: 95 % of the bound.
    fn target(&self) -> u64 {
        let max = self.max();
        max - max / 20
    }

    /// Whether the cache, emptied, has room for a blob of `size`: writing a larger one would evict every blob kept.
    #[must_use]
    pub fn fits(&self, size: u64) -> bool {
        size <= self.target()
    }

    /// Evicts until what is kept and what is in flight are within 95 % of the bound, so that the next blobs find room
    /// without another eviction (D366): the least recently served blobs first, except those in `protected`, which go
    /// only when nothing else is left.
    ///
    /// Returns the digests evicted.
    pub fn evict(&self, protected: &HashSet<Digest>) -> Vec<Digest> {
        let mut evicted = Vec::new();
        let target = self.target();
        // Ordered once, not per victim: the state is locked meanwhile, and every hit takes it.
        let mut order: Vec<(bool, u64, Digest)> = self
            .state()
            .entries
            .iter()
            .map(|(digest, entry)| (protected.contains(digest), entry.last, digest.clone()))
            .collect();
        order.sort_unstable_by_key(|(protected, last, _)| (*protected, *last));
        for (_, last, digest) in order {
            {
                let state = self.state();
                if state.total + self.in_flight() <= target {
                    break;
                }
                // Served since it was ordered, or gone: it is no longer among the least recently served.
                if state
                    .entries
                    .get(&digest)
                    .is_none_or(|entry| entry.last != last)
                {
                    continue;
                }
            }
            match std::fs::remove_file(self.path(&digest)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => {
                    // A file that cannot be deleted stays in the count: stop, rather than loop.
                    warn!(error = %e, digest = %digest, "the blob cache could not delete a blob");
                    break;
                }
            }
            if self.forget(&digest) {
                self.series.evicted();
                evicted.push(digest);
            }
        }
        debug!(count = evicted.len(), "the blob cache evicted blobs");
        evicted
    }
}

impl Writer {
    /// Appends a chunk.
    ///
    /// # Errors
    ///
    /// When the file cannot be written, or the chunk would take it past the blob's size.
    pub async fn write(&mut self, chunk: &[u8]) -> io::Result<()> {
        let length = chunk.len() as u64;
        if self.written.saturating_add(length) > self.size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("a blob longer than its size of {} bytes", self.size),
            ));
        }
        // Counted, not refused for the bound: a blob CRI-O pulls now is the most recently served, and pushes older ones
        // out (D205). Its size bounds it (D306).
        self.written += length;
        self.in_flight.fetch_add(length, Ordering::Relaxed);
        self.file.write_all(chunk).await
    }

    /// Keeps the file as the blob `digest`, by rename: the caller has checked the digest.
    ///
    /// # Errors
    ///
    /// When the file cannot be flushed, synced or moved; it is deleted then.
    pub async fn commit(mut self, cache: &Cache, digest: &Digest) -> io::Result<()> {
        self.file.flush().await?;
        // Synced before the rename: a crash leaves the blob whole or absent, never torn under its name (D337).
        self.file.sync_data().await?;
        let target = cache.path(digest);
        if let Some(parent) = target.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::rename(&self.path, &target).await?;
        self.committed = true;
        let size = self.written;
        let mut state = cache.state();
        let last = state.tick();
        // A blob kept twice, by two pulls at once, is the same file: count it once.
        if let Some(old) = state.entries.insert(digest.clone(), Entry { size, last }) {
            state.total -= old.size;
        } else {
            let _ = cache.changes.send(Change::Added(digest.clone()));
        }
        // Counted twice until the writer drops: an eviction meanwhile errs on the side of the disk.
        state.total += size;
        drop(state);
        cache.report();
        if cache.over() {
            cache.crossed.notify_one();
        }
        Ok(())
    }

    /// How many bytes were written.
    #[must_use]
    pub const fn written(&self) -> u64 {
        self.written
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        if !self.committed {
            // A file that is gone already is the goal; one that cannot be deleted is cleared at the next start.
            let _ = std::fs::remove_file(&self.path);
        }
        self.in_flight.fetch_sub(self.written, Ordering::Relaxed);
    }
}

impl Content for Cache {
    async fn open(&self, digest: &Digest) -> Result<Option<Blob>, Error> {
        let size = {
            let mut state = self.state();
            let last = state.tick();
            let Some(entry) = state.entries.get_mut(digest) else {
                return Ok(None);
            };
            entry.last = last;
            entry.size
        };
        let path = self.path(digest);
        // One trip to the blocking pool opens the file, looks at it and moves its time to now. The blob streams from
        // that handle: an eviction meanwhile deletes only the name.
        let looked = tokio::task::spawn_blocking(move || {
            let file = std::fs::File::open(path)?;
            let meta = file.metadata()?;
            let held = meta.is_file() && meta.len() == size;
            if held {
                touch(&file);
            }
            Ok(held.then_some(file))
        })
        .await
        .unwrap_or_else(|err| Err(io::Error::other(err)));
        match looked {
            Ok(Some(file)) => Ok(Some(Blob::from_open(file, size))),
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(Error::Io(e)),
            // Deleted or changed behind our back: it is not in the cache.
            _ => {
                self.forget(digest);
                Ok(None)
            }
        }
    }
}

impl Cache {
    /// Stops counting `digest`, whose file the caller deleted or found missing, unless its file is there again at the
    /// size counted: a commit of the same digest renamed it in meanwhile, and commits count under the same lock.
    /// Returns whether it stopped.
    fn forget(&self, digest: &Digest) -> bool {
        let mut state = self.state();
        let Some(size) = state.entries.get(digest).map(|entry| entry.size) else {
            return false;
        };
        if std::fs::metadata(self.path(digest))
            .is_ok_and(|meta| meta.is_file() && meta.len() == size)
        {
            return false;
        }
        state.entries.remove(digest);
        state.total -= size;
        // Nobody following is no error.
        let _ = self.changes.send(Change::Removed(digest.clone()));
        drop(state);
        self.report();
        true
    }
}

/// What the node serves on CRI-O: each blob kept, until it is evicted (D67).
impl Inventory for Cache {
    fn follow(self: Arc<Self>, updates: mpsc::Sender<Update>) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            // Subscribed before the listing: a change made meanwhile comes again after it, which changes nothing.
            let mut changes = self.changes.subscribe();
            loop {
                let listing = self.digests().into_iter().collect();
                if updates.send(Update::Listing(listing)).await.is_err() {
                    return;
                }
                loop {
                    let change = tokio::select! {
                        () = updates.closed() => return,
                        change = changes.recv() => change,
                    };
                    match change {
                        Ok(change) => {
                            if updates.send(Update::Change(change)).await.is_err() {
                                return;
                            }
                        }
                        // Changes were missed: list again.
                        Err(broadcast::error::RecvError::Lagged(_)) => break,
                        Err(broadcast::error::RecvError::Closed) => return,
                    }
                }
            }
        })
    }
}

/// Sets the modification time of `file` to now, so that a restart orders the blobs by when they were last served. The
/// agent owns the file, which lets a read-only handle set its times.
fn touch(file: &std::fs::File) {
    // A failure only costs the order after a restart.
    let _ = file.set_modified(std::time::SystemTime::now());
}

#[cfg(test)]
mod tests;
