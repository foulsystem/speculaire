// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The blob cache on a temporary directory.

use std::collections::HashSet;

use bytes::Bytes;
use futures_util::TryStreamExt as _;
use proptest::prelude::*;

use super::*;

fn digest(n: u8) -> Digest {
    Digest::parse(&format!("sha256:{}", format!("{n:02x}").repeat(32))).unwrap()
}

async fn keep(cache: &Cache, digest: &Digest, bytes: &[u8]) {
    let mut writer = cache.writer(bytes.len() as u64).await.unwrap();
    writer.write(bytes).await.unwrap();
    assert_eq!(writer.written(), bytes.len() as u64);
    writer.commit(cache, digest).await.unwrap();
}

async fn read(cache: &Cache, digest: &Digest) -> Option<Vec<u8>> {
    let blob = cache.open(digest).await.unwrap()?;
    let size = blob.size();
    let chunks: Vec<Bytes> = blob
        .stream(0, size)
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    Some(chunks.concat())
}

/// Other users of the node cannot read the layers of private images (D308).
#[tokio::test]
async fn the_cache_is_private_to_its_owner() {
    use std::os::unix::fs::PermissionsExt as _;
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let dir = tempfile::tempdir().unwrap();
    let directory = dir.path().join("cache");
    std::fs::create_dir(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cache = Cache::open(&directory, 1 << 20).unwrap();
    assert_eq!(mode(&directory), 0o700);
    keep(&cache, &digest(1), b"layer").await;
    let blob = directory.join("blobs/sha256").join("01".repeat(32));
    assert_eq!(mode(&blob), 0o600);
}

#[tokio::test]
async fn a_blob_kept_is_served_by_its_digest_and_counted() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path(), 1 << 20).unwrap();
    assert_eq!(cache.size(), 0);
    assert!(read(&cache, &digest(1)).await.is_none());
    keep(&cache, &digest(1), b"hello").await;
    assert!(cache.contains(&digest(1)));
    assert_eq!(cache.size(), 5);
    assert_eq!(read(&cache, &digest(1)).await.unwrap(), b"hello");
    // The file is where D67 puts it, and nothing is left in tmp/.
    let hex = digest(1).encoded().to_owned();
    assert_eq!(
        std::fs::read(dir.path().join("blobs/sha256").join(hex)).unwrap(),
        b"hello"
    );
    assert_eq!(
        std::fs::read_dir(dir.path().join("tmp")).unwrap().count(),
        0
    );
    // Keeping the same digest again counts it once.
    keep(&cache, &digest(1), b"hello").await;
    assert_eq!(cache.size(), 5);
    assert_eq!(cache.digests(), [digest(1)]);
}

#[tokio::test]
async fn a_writer_that_is_not_committed_leaves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path(), 1 << 20).unwrap();
    let mut writer = cache.writer(7).await.unwrap();
    writer.write(b"partial").await.unwrap();
    assert_eq!(
        std::fs::read_dir(dir.path().join("tmp")).unwrap().count(),
        1
    );
    drop(writer);
    assert_eq!(
        std::fs::read_dir(dir.path().join("tmp")).unwrap().count(),
        0
    );
    assert_eq!(cache.size(), 0);
}

#[tokio::test]
async fn a_writer_refuses_bytes_past_the_blobs_size() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path(), 1 << 20).unwrap();
    let mut writer = cache.writer(5).await.unwrap();
    writer.write(b"abc").await.unwrap();
    writer.write(b"de").await.unwrap();
    let err = writer.write(b"!").await.unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(writer.written(), 5);
    writer.commit(&cache, &digest(1)).await.unwrap();
    assert_eq!(read(&cache, &digest(1)).await.unwrap(), b"abcde");
}

#[tokio::test]
async fn opening_again_deletes_leftovers_and_counts_what_was_kept() {
    let dir = tempfile::tempdir().unwrap();
    {
        let cache = Cache::open(dir.path(), 1 << 20).unwrap();
        keep(&cache, &digest(1), b"one").await;
        keep(&cache, &digest(2), b"three").await;
    }
    std::fs::write(dir.path().join("tmp/9-9.part"), b"left by a killed agent").unwrap();
    // Not ours: a stray file and a directory with another name are neither counted nor deleted.
    std::fs::write(dir.path().join("blobs/sha256/not-a-digest"), b"x").unwrap();
    std::fs::create_dir_all(dir.path().join("blobs/other")).unwrap();
    std::fs::write(dir.path().join("blobs/stray"), b"x").unwrap();
    let cache = Cache::open(dir.path(), 1 << 20).unwrap();
    assert_eq!(
        std::fs::read_dir(dir.path().join("tmp")).unwrap().count(),
        0
    );
    assert_eq!(cache.size(), 8);
    let mut held = cache.digests();
    held.sort_by_key(ToString::to_string);
    assert_eq!(held, [digest(1), digest(2)]);
    assert!(dir.path().join("blobs/sha256/not-a-digest").exists());
    assert_eq!(read(&cache, &digest(2)).await.unwrap(), b"three");
}

#[test]
fn a_tmp_that_cannot_be_deleted_fails_the_opening_with_the_deletions_error() {
    let dir = tempfile::tempdir().unwrap();
    // A file where tmp/ is: its deletion fails, and not as absent, as root too.
    std::fs::write(dir.path().join("tmp"), b"").unwrap();
    let err = Cache::open(dir.path(), 1 << 20).err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::NotADirectory);
}

#[tokio::test]
async fn a_blob_that_cannot_be_deleted_stops_the_eviction_and_stays_counted() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path(), 1 << 20).unwrap();
    keep(&cache, &digest(1), b"one").await;
    keep(&cache, &digest(2), b"two").await;
    // A directory with a file in it where the oldest blob was: unlinking it fails, and not as absent, as root too.
    let path = dir.path().join("blobs/sha256").join(digest(1).encoded());
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    std::fs::write(path.join("file"), b"").unwrap();
    cache.set_max(0);
    assert_eq!(cache.evict(&HashSet::new()), Vec::<Digest>::new());
    assert!(cache.contains(&digest(1)));
    assert!(cache.contains(&digest(2)));
    assert_eq!(cache.size(), 6);
}

#[tokio::test]
async fn the_size_kept_and_the_evictions_are_counted() {
    let (handle, _guard) = crate::fetch::tests::recorder();
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path(), 25).unwrap();
    for n in 1..=3 {
        keep(&cache, &digest(n), &[n; 10]).await;
    }
    assert!(cache.over());
    assert_eq!(cache.evict(&HashSet::new()), [digest(1)]);
    assert!(!cache.over());
    crate::fetch::tests::assert_counted(
        &handle,
        &[
            "speculaire_blob_cache_bytes 20",
            "speculaire_blob_cache_evictions_total 1",
        ],
    );
}

/// An eviction reads the manifests of every listed image, so a full cache must not evict for each blob it keeps (D366).
#[tokio::test]
async fn an_eviction_leaves_room_for_the_next_blobs() {
    use futures_util::FutureExt as _;

    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path(), 1000).unwrap();
    for n in 0..=100 {
        keep(&cache, &digest(n), &[n; 10]).await;
    }
    cache.crossed().await;
    let evicted = cache.evict(&HashSet::new());
    for n in 101..=104 {
        keep(&cache, &digest(n), &[n; 10]).await;
    }
    assert!(cache.crossed().now_or_never().is_none());
    assert_eq!(evicted, (0..6).map(digest).collect::<Vec<_>>());
}

#[tokio::test]
async fn blobs_in_flight_claim_the_bound_with_what_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path(), 10).unwrap();
    let mut writer = cache.writer(11).await.unwrap();
    writer.write(&[1; 6]).await.unwrap();
    assert_eq!(cache.in_flight(), 6);
    // A write past the bound is counted, not refused: the cache is over it until what it keeps goes.
    writer.write(&[1; 5]).await.unwrap();
    assert_eq!(cache.in_flight(), 11);
    assert!(cache.over());
    drop(writer);
    assert_eq!(cache.in_flight(), 0);
    keep(&cache, &digest(1), &[1; 6]).await;
    assert_eq!(cache.in_flight(), 0);
    // A blob in flight pushes the cache over: what is kept goes.
    let mut writer = cache.writer(5).await.unwrap();
    writer.write(&[2; 4]).await.unwrap();
    assert!(!cache.over());
    writer.write(&[2; 1]).await.unwrap();
    assert!(cache.over());
    assert_eq!(cache.evict(&HashSet::new()), [digest(1)]);
    assert!(!cache.over());
}

#[tokio::test]
async fn a_blob_evicted_once_opened_still_streams() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path(), 1 << 20).unwrap();
    keep(&cache, &digest(1), b"one").await;
    let blob = cache.open(&digest(1)).await.unwrap().unwrap();
    cache.set_max(0);
    assert_eq!(cache.evict(&HashSet::new()), [digest(1)]);
    let chunks: Vec<Bytes> = blob
        .stream(0, 3)
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();
    assert_eq!(chunks.concat(), b"one");
}

#[tokio::test]
async fn a_blob_kept_again_while_evicted_stays_counted() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path(), 1 << 20).unwrap();
    keep(&cache, &digest(1), b"one").await;
    // An eviction deletes the file and has yet to forget it when another pull keeps the blob again.
    std::fs::remove_file(dir.path().join("blobs/sha256").join(digest(1).encoded())).unwrap();
    keep(&cache, &digest(1), b"one").await;
    assert!(!cache.forget(&digest(1)));
    assert!(cache.contains(&digest(1)));
    assert_eq!(cache.size(), 3);
}

#[tokio::test]
async fn a_blob_that_cannot_be_opened_is_an_error_and_stays_counted() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path(), 1 << 20).unwrap();
    keep(&cache, &digest(1), b"one").await;
    // A file where its directory was: opening the blob fails, and not as absent.
    let blobs = dir.path().join("blobs/sha256");
    std::fs::remove_dir_all(&blobs).unwrap();
    std::fs::write(&blobs, b"").unwrap();
    assert!(cache.open(&digest(1)).await.is_err());
    assert!(cache.contains(&digest(1)));
}

#[tokio::test]
async fn the_order_of_service_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    {
        let cache = Cache::open(dir.path(), 1 << 20).unwrap();
        for n in 1..=3 {
            keep(&cache, &digest(n), &[n; 10]).await;
        }
        // Make the times distinct and old, then serve the first: its time moves to now.
        for (n, age) in [(1, 300), (2, 200), (3, 100)] {
            let file = std::fs::File::options()
                .write(true)
                .open(dir.path().join("blobs/sha256").join(digest(n).encoded()))
                .unwrap();
            file.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(age))
                .unwrap();
        }
        assert!(read(&cache, &digest(1)).await.is_some());
    }
    let cache = Cache::open(dir.path(), 25).unwrap();
    assert_eq!(cache.evict(&HashSet::new()), [digest(2)]);
}

/// What a test does to the cache, to the blobs `digest(n)` for `n` in `0..4`, of `n + 1` bytes each.
#[derive(Clone, Copy, Debug)]
enum Step {
    Keep(u8),
    Read(u8),
    /// Deletes the file, or makes it longer, behind the cache's back.
    Damage {
        n: u8,
        delete: bool,
    },
    Forget(u8),
    /// Sets the bound and evicts, the blobs whose bit is set protected.
    Evict {
        max: u64,
        protected: u8,
    },
}

fn step() -> impl Strategy<Value = Step> {
    let n = || 0..4_u8;
    prop_oneof![
        n().prop_map(Step::Keep),
        n().prop_map(Step::Read),
        (n(), any::<bool>()).prop_map(|(n, delete)| Step::Damage { n, delete }),
        n().prop_map(Step::Forget),
        (0..12_u64, any::<u8>()).prop_map(|(max, protected)| Step::Evict { max, protected }),
    ]
}

fn blob(n: u8) -> Vec<u8> {
    vec![n; usize::from(n) + 1]
}

/// Runs `steps` against a model: the blobs counted, least recently served first, and whether each file is intact.
async fn follow(steps: &[Step]) -> Result<(), TestCaseError> {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path(), u64::MAX).unwrap();
    let mut model: Vec<(u8, bool)> = Vec::new();
    for &step in steps {
        let at = |model: &[(u8, bool)], n| model.iter().position(|&(m, _)| m == n);
        match step {
            Step::Keep(n) => {
                keep(&cache, &digest(n), &blob(n)).await;
                if let Some(i) = at(&model, n) {
                    model.remove(i);
                }
                model.push((n, true));
            }
            Step::Read(n) => {
                let read = read(&cache, &digest(n)).await;
                let intact = at(&model, n).is_some_and(|i| model.remove(i).1);
                if intact {
                    model.push((n, true));
                }
                prop_assert_eq!(read, intact.then(|| blob(n)), "{:?}", step);
            }
            Step::Damage { n, delete } => {
                let path = cache.path(&digest(n));
                if delete {
                    let _ = std::fs::remove_file(path);
                } else if path.exists() {
                    std::fs::write(path, [blob(n), blob(n)].concat()).unwrap();
                }
                if let Some(i) = at(&model, n) {
                    model[i].1 = false;
                }
            }
            Step::Forget(n) => {
                let gone = at(&model, n).filter(|&i| !model[i].1);
                if let Some(i) = gone {
                    model.remove(i);
                }
                prop_assert_eq!(cache.forget(&digest(n)), gone.is_some(), "{:?}", step);
            }
            Step::Evict { max, protected } => {
                let protected: HashSet<Digest> = (0..4)
                    .filter(|n| protected & (1 << n) != 0)
                    .map(digest)
                    .collect();
                let mut evicted = Vec::new();
                while model.iter().map(|&(n, _)| u64::from(n) + 1).sum::<u64>() > max {
                    let victim = (0..model.len())
                        .min_by_key(|&i| (protected.contains(&digest(model[i].0)), i))
                        .expect("blobs are counted over the bound");
                    evicted.push(digest(model.remove(victim).0));
                }
                cache.set_max(max);
                prop_assert_eq!(cache.evict(&protected), evicted, "{:?}", step);
            }
        }
        let counted: HashSet<Digest> = model.iter().map(|&(n, _)| digest(n)).collect();
        prop_assert_eq!(
            cache.digests().into_iter().collect::<HashSet<_>>(),
            counted.clone()
        );
        let size: u64 = model.iter().map(|&(n, _)| u64::from(n) + 1).sum();
        prop_assert_eq!(cache.size(), size);
        // A file on disk as it was kept is counted (#363).
        for n in 0..4 {
            let digest = digest(n);
            let kept = std::fs::read(cache.path(&digest)).is_ok_and(|bytes| bytes == blob(n));
            prop_assert!(!kept || counted.contains(&digest), "{}", digest);
        }
    }
    Ok(())
}

proptest! {
    /// After any steps, the cache counts the blobs the model does, at their size, and every file on disk; it evicts
    /// the least recently served first, those protected last, until within the bound.
    #[test]
    fn any_steps_keep_the_count_and_the_order_of_eviction(steps in prop::collection::vec(step(), 0..24)) {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(follow(&steps))?;
    }
}

#[tokio::test]
async fn a_follower_gets_the_blobs_kept_then_each_kept_and_evicted_and_a_listing_after_it_lags() {
    use std::sync::Arc;

    use speculaire_runtime::inventory::{Change, Inventory as _, Update};
    use tokio::sync::mpsc;

    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::open(dir.path(), 10).unwrap());
    keep(&cache, &digest(1), b"12345").await;
    let (sender, mut updates) = mpsc::channel(1);
    let following = tokio::spawn(Arc::clone(&cache).follow(sender));
    assert_eq!(
        updates.recv().await,
        Some(Update::Listing(HashSet::from([digest(1)])))
    );
    keep(&cache, &digest(2), b"12345").await;
    // Kept again: no change.
    keep(&cache, &digest(2), b"12345").await;
    keep(&cache, &digest(3), b"12345").await;
    assert_eq!(cache.evict(&HashSet::new()), [digest(1)]);
    for change in [
        Change::Added(digest(2)),
        Change::Added(digest(3)),
        Change::Removed(digest(1)),
    ] {
        assert_eq!(updates.recv().await, Some(Update::Change(change)));
    }
    // A blob deleted behind the cache's back is gone too.
    std::fs::remove_file(cache.path(&digest(2))).unwrap();
    assert!(cache.open(&digest(2)).await.unwrap().is_none());
    assert_eq!(
        updates.recv().await,
        Some(Update::Change(Change::Removed(digest(2))))
    );
    // More changes than the backlog, while the follower is blocked on its full channel: it lists again.
    cache.set_max(u64::MAX);
    for n in 0..u16::try_from(2 * super::BACKLOG).unwrap() {
        let many = Digest::parse(&format!("sha256:{}", format!("{n:04x}").repeat(16))).unwrap();
        keep(&cache, &many, b"x").await;
    }
    let listing = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Some(Update::Listing(listing)) = updates.recv().await {
                break listing;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(listing, cache.digests().into_iter().collect());
    drop(updates);
    following.await.unwrap();
}

#[test]
fn a_blob_fits_up_to_what_an_eviction_leaves_room_for() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Cache::open(dir.path(), 1000).unwrap();
    assert!(cache.fits(950));
    assert!(!cache.fits(951));
}
