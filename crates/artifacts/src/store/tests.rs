// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The artifact store on a temporary directory.

use metrics_exporter_prometheus::PrometheusBuilder;

use super::*;

fn digest_of(bytes: &[u8]) -> Digest {
    speculaire_oci::hash::of("sha256", bytes).unwrap()
}

#[tokio::test]
async fn a_blob_is_kept_once_when_it_matches_its_digest_and_counted_once() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let digest = digest_of(b"{}");
    assert!(!store.contains(&digest));
    assert_eq!(store.read(&digest).await.unwrap(), None);
    store.keep(&digest, b"{}").await.unwrap();
    store.keep(&digest, b"{}").await.unwrap();
    assert!(store.contains(&digest));
    assert_eq!(store.read(&digest).await.unwrap(), Some(b"{}".to_vec()));
    assert_eq!(store.bytes(), 2);
    assert!(
        dir.path()
            .join("blobs/sha256")
            .join(digest.encoded())
            .is_file()
    );
}

#[tokio::test]
async fn a_discovery_keeps_a_blob_already_held_without_writing_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let digest = digest_of(b"{}");
    let discovering = store.discovering(&digest_of(b"root"));
    discovering.keep(&digest, b"{}").await.unwrap();
    // No part can be written from here on.
    std::fs::remove_dir_all(dir.path().join("tmp")).unwrap();
    discovering.keep(&digest, b"{}").await.unwrap();
    assert_eq!(store.bytes(), 2);
}

#[tokio::test]
async fn a_blob_that_does_not_match_its_digest_is_refused_and_leaves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let digest = digest_of(b"{}");
    let refused = store.keep(&digest, b"{ }").await;
    assert!(matches!(refused, Err(Error::Mismatch(_))), "{refused:?}");
    assert!(!store.contains(&digest));
    assert_eq!(store.bytes(), 0);
    assert_eq!(
        std::fs::read_dir(dir.path().join("tmp")).unwrap().count(),
        0
    );
}

/// A blob torn by hand or by the disk: the roots naming it lose their record, so that discovery fetches it again
/// rather than verify reading it (D323).
#[tokio::test]
async fn a_held_blob_that_no_longer_matches_its_digest_reads_as_absent_and_is_deleted_with_its_records()
 {
    let dir = tempfile::tempdir().unwrap();
    let digest = digest_of(b"{}");
    let (blob, manifest, other) = (
        digest_of(b"blob"),
        digest_of(b"manifest"),
        digest_of(b"other"),
    );
    let artifact = |manifest: &Digest, blob: &Digest| Artifact {
        target: other.clone(),
        manifest: manifest.clone(),
        kind: Kind::Bundle,
        blobs: vec![blob.clone()],
    };
    let store = Store::open(dir.path()).unwrap();
    store.keep(&digest, b"{}").await.unwrap();
    // The torn blob is a root's own, the manifest of one's artifact, a blob of one's, or none of these.
    store.record(&digest, &[]).await.unwrap();
    store
        .record(&manifest, &[artifact(&digest, &other)])
        .await
        .unwrap();
    store
        .record(&blob, &[artifact(&other, &digest)])
        .await
        .unwrap();
    store
        .record(&other, &[artifact(&other, &other)])
        .await
        .unwrap();
    std::fs::write(store.path(&digest), b"{").unwrap();
    let store = Store::open(dir.path()).unwrap();
    // Deleted meanwhile, as by a collection: gone all the same.
    std::fs::remove_file(store.record_path(&blob)).unwrap();
    let mut changes = store.changes.subscribe();
    assert_eq!(store.read(&digest).await.unwrap(), None);
    assert!(!store.contains(&digest));
    assert_eq!(store.bytes(), 0);
    assert_eq!(changes.try_recv().unwrap(), Change::Removed(digest.clone()));
    for store in [store, Store::open(dir.path()).unwrap()] {
        for root in [&digest, &manifest, &blob] {
            assert_eq!(store.recorded(root), None);
        }
        assert_eq!(store.recorded(&other), Some(vec![artifact(&other, &other)]));
    }
}

#[tokio::test]
async fn a_torn_blob_whose_naming_record_cannot_be_deleted_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let digest = digest_of(b"{}");
    let store = Store::open(dir.path()).unwrap();
    store.keep(&digest, b"{}").await.unwrap();
    store.record(&digest, &[]).await.unwrap();
    std::fs::write(store.path(&digest), b"{").unwrap();
    let record = store.record_path(&digest);
    std::fs::remove_file(&record).unwrap();
    std::fs::create_dir_all(record.join("held")).unwrap();
    assert!(store.read(&digest).await.is_err());
}

#[tokio::test]
async fn a_writer_dropped_before_its_commit_leaves_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let digest = digest_of(b"{}");
    let mut writer = store.writer(&digest).await.unwrap();
    writer.write(b"{").await.unwrap();
    assert_eq!(writer.written(), 1);
    drop(writer);
    assert!(!store.contains(&digest));
    assert_eq!(
        std::fs::read_dir(dir.path().join("tmp")).unwrap().count(),
        0
    );
}

#[tokio::test]
async fn opening_again_clears_parts_and_counts_the_blobs_held() {
    let dir = tempfile::tempdir().unwrap();
    let digest = digest_of(b"layer");
    Store::open(dir.path())
        .unwrap()
        .keep(&digest, b"layer")
        .await
        .unwrap();
    std::fs::write(dir.path().join("tmp/1-0.part"), b"half").unwrap();
    let store = Store::open(dir.path()).unwrap();
    assert_eq!(store.bytes(), 5);
    assert!(store.contains(&digest));
    assert_eq!(
        std::fs::read_dir(dir.path().join("tmp")).unwrap().count(),
        0
    );
}

/// What `speculaire_artifact_store_loads_total` counts for `result`, if it counts it.
fn loads(handle: &metrics_exporter_prometheus::PrometheusHandle, result: &str) -> Option<String> {
    let series = format!("speculaire_artifact_store_loads_total{{result=\"{result}\"}} ");
    handle
        .render()
        .lines()
        .find_map(|line| line.strip_prefix(&series).map(str::to_owned))
}

#[tokio::test]
async fn a_store_of_an_unknown_version_is_discarded_and_counted_and_the_store_opens_empty() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _local = ::metrics::set_default_local_recorder(&recorder);
    let dir = tempfile::tempdir().unwrap();
    let (root, blob) = (digest_of(b"root"), digest_of(b"{}"));
    let store = Store::open(dir.path()).unwrap();
    store.keep(&blob, b"{}").await.unwrap();
    store.record(&root, &[]).await.unwrap();
    store.fetched(&root).await.unwrap();
    drop(store);
    std::fs::write(dir.path().join("VERSION"), "2\n").unwrap();
    // A later format may lack a part.
    std::fs::remove_dir_all(dir.path().join("fetched")).unwrap();

    let store = Store::open(dir.path()).unwrap();

    assert!(!store.contains(&blob));
    assert_eq!(store.recorded(&root), None);
    assert_eq!(store.bytes(), 0);
    for part in ["blobs", "roots", "fetched"] {
        let entries = std::fs::read_dir(dir.path().join(part)).unwrap().count();
        assert_eq!(entries, 0, "{part}");
    }
    assert_eq!(
        std::fs::read_to_string(dir.path().join("VERSION")).unwrap(),
        "1\n"
    );
    assert_eq!(loads(&handle, "discarded").as_deref(), Some("1"));
    assert_eq!(loads(&handle, "loaded"), None);
}

#[tokio::test]
async fn a_store_with_no_version_is_the_first_format_and_is_kept() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _local = ::metrics::set_default_local_recorder(&recorder);
    let dir = tempfile::tempdir().unwrap();
    let (root, blob) = (digest_of(b"root"), digest_of(b"{}"));
    let store = Store::open(dir.path()).unwrap();
    assert_eq!(loads(&handle, "loaded"), None, "a new store loads nothing");
    store.keep(&blob, b"{}").await.unwrap();
    store.record(&root, &[]).await.unwrap();
    drop(store);
    // As 0.1 left it.
    std::fs::remove_file(dir.path().join("VERSION")).unwrap();

    let store = Store::open(dir.path()).unwrap();

    assert!(store.contains(&blob));
    assert_eq!(store.recorded(&root), Some(Vec::new()));
    assert_eq!(
        std::fs::read_to_string(dir.path().join("VERSION")).unwrap(),
        "1\n"
    );
    assert_eq!(loads(&handle, "loaded").as_deref(), Some("1"));
    assert_eq!(loads(&handle, "discarded"), None);
}

#[tokio::test]
async fn a_record_is_read_back_and_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let root = digest_of(b"root");
    assert_eq!(store.recorded(&root), None);
    let artifact = Artifact {
        target: root.clone(),
        manifest: digest_of(b"manifest"),
        kind: Kind::Bundle,
        blobs: vec![digest_of(b"{}"), digest_of(b"bundle")],
    };
    store
        .record(&root, std::slice::from_ref(&artifact))
        .await
        .unwrap();
    assert_eq!(store.recorded(&root), Some(vec![artifact.clone()]));
    store.record(&root, &[]).await.unwrap();
    assert_eq!(store.recorded(&root), Some(Vec::new()));
}

#[test]
fn a_record_that_is_no_record_or_unreadable_is_left_out_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let (invalid, unreadable) = (digest_of(b"invalid"), digest_of(b"unreadable"));
    let path = store.record_path(&invalid);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        &path,
        r#"{"artifacts":[{"target":"x","manifest":"y","kind":"bundle","blobs":[]}]}"#,
    )
    .unwrap();
    std::fs::create_dir_all(store.record_path(&unreadable)).unwrap();

    let store = Store::open(dir.path()).unwrap();

    assert_eq!(store.recorded(&invalid), None);
    assert_eq!(store.recorded(&unreadable), None);
}

#[tokio::test]
async fn a_blob_that_is_there_but_unreadable_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let digest = digest_of(b"{}");
    std::fs::create_dir_all(store.path(&digest)).unwrap();
    assert!(store.read(&digest).await.is_err());
}

#[tokio::test]
async fn a_commit_whose_part_is_gone_is_an_error_and_holds_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let digest = digest_of(b"{}");
    let mut writer = store.writer(&digest).await.unwrap();
    writer.write(b"{}").await.unwrap();
    std::fs::remove_file(&writer.path).unwrap();
    assert!(writer.commit(&store).await.is_err());
    assert!(!store.contains(&digest));
    assert_eq!(store.bytes(), 0);
}

#[tokio::test]
async fn the_store_bytes_gauge_follows_each_blob_kept_and_deleted() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _local = ::metrics::set_default_local_recorder(&recorder);
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).unwrap());
    let gauge = || {
        handle
            .render()
            .lines()
            .find_map(|line| line.strip_prefix("speculaire_artifact_store_bytes "))
            .map(str::to_owned)
    };
    assert_eq!(gauge().as_deref(), Some("0"));
    store.keep(&digest_of(b"{}"), b"{}").await.unwrap();
    assert_eq!(gauge().as_deref(), Some("2"));
    store.keep(&digest_of(b"abc"), b"abc").await.unwrap();
    assert_eq!(gauge().as_deref(), Some("5"));
    store
        .collect([digest_of(b"abc")].into(), Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(gauge().as_deref(), Some("3"));
    assert_eq!(store.bytes(), 3);
}

#[tokio::test]
async fn the_referrers_of_a_target_are_the_manifests_recorded_about_it_each_once_across_reopens() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let (index, platform) = (digest_of(b"index"), digest_of(b"platform"));
    let artifact = |target: &Digest, manifest: &[u8]| Artifact {
        target: target.clone(),
        manifest: digest_of(manifest),
        kind: Kind::Bundle,
        blobs: Vec::new(),
    };
    // Two roots may share an artifact: an index and the platform manifest pulled by its own digest.
    let shared = artifact(&platform, b"bundle");
    store
        .record(&index, &[artifact(&index, b"sbom"), shared.clone()])
        .await
        .unwrap();
    store
        .record(&platform, &[shared, artifact(&platform, b"sig")])
        .await
        .unwrap();
    let mut about = store.referrers(&platform);
    about.sort_by_key(ToString::to_string);
    let mut expected = vec![digest_of(b"bundle"), digest_of(b"sig")];
    expected.sort_by_key(ToString::to_string);
    assert_eq!(about, expected);
    assert_eq!(store.referrers(&index), [digest_of(b"sbom")]);
    assert_eq!(store.referrers(&digest_of(b"other")), []);

    // A record that is no record, and a file that names no root, are left out of a reopened store.
    let roots = dir.path().join("roots/sha256");
    std::fs::write(
        roots.join(format!("{}.json", digest_of(b"bad").encoded())),
        "[]",
    )
    .unwrap();
    std::fs::write(roots.join("x.json"), "{\"artifacts\":[]}").unwrap();
    std::fs::write(dir.path().join("roots/stray"), "").unwrap();
    store.record(&platform, &[]).await.unwrap();
    let reopened = Store::open(dir.path()).unwrap();
    // The index still records the shared one.
    assert_eq!(reopened.referrers(&platform), [digest_of(b"bundle")]);
    assert_eq!(reopened.referrers(&index), [digest_of(b"sbom")]);
}

#[tokio::test]
async fn the_store_serves_the_blobs_it_holds() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let digest = digest_of(b"{}");
    store.keep(&digest, b"{}").await.unwrap();
    let blob = Content::open(&store, &digest).await.unwrap().unwrap();
    assert_eq!(blob.read_all(10).await.unwrap(), &b"{}"[..]);
    assert!(
        Content::open(&store, &digest_of(b"x"))
            .await
            .unwrap()
            .is_none()
    );
    // A file where the directory of an algorithm should be: there, but unreadable.
    std::fs::write(dir.path().join("blobs/sha512"), "").unwrap();
    let sha512 = speculaire_oci::hash::of("sha512", b"{}").unwrap();
    assert!(Content::open(&store, &sha512).await.is_err());
}

#[tokio::test]
async fn a_follower_gets_the_blobs_held_then_each_blob_kept() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).unwrap());
    store.collect(HashSet::new(), Duration::ZERO).await.unwrap();
    let (first, second) = (digest_of(b"{}"), digest_of(b"abc"));
    store.keep(&first, b"{}").await.unwrap();
    // A file that is no digest is no blob.
    std::fs::write(dir.path().join("blobs/sha256/x"), "").unwrap();
    std::fs::write(dir.path().join("blobs/stray"), "").unwrap();
    let (updates, mut received) = mpsc::channel(8);
    let followed = tokio::spawn(Arc::clone(&store).follow(updates));
    assert_eq!(
        received.recv().await,
        Some(Update::Listing([first.clone()].into()))
    );
    // A blob kept again is no change.
    store.keep(&first, b"{}").await.unwrap();
    store.keep(&second, b"abc").await.unwrap();
    assert_eq!(
        received.recv().await,
        Some(Update::Change(Change::Added(second)))
    );
    drop(received);
    followed.await.unwrap();
}

#[tokio::test]
async fn a_store_that_cannot_be_listed_announces_none_then_the_blobs_kept() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).unwrap());
    std::fs::remove_dir_all(dir.path().join("blobs")).unwrap();
    // A collection that fails opens the inventory too.
    assert!(store.collect(HashSet::new(), Duration::ZERO).await.is_err());
    let (updates, mut received) = mpsc::channel(8);
    let followed = tokio::spawn(Arc::clone(&store).follow(updates));
    assert_eq!(received.recv().await, Some(Update::Listing(HashSet::new())));
    let digest = digest_of(b"{}");
    store.keep(&digest, b"{}").await.unwrap();
    assert_eq!(
        received.recv().await,
        Some(Update::Change(Change::Added(digest)))
    );
    drop(received);
    followed.await.unwrap();
}

#[tokio::test]
async fn a_follower_that_missed_changes_gets_a_listing_again() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).unwrap());
    store.collect(HashSet::new(), Duration::ZERO).await.unwrap();
    let (updates, mut received) = mpsc::channel(1);
    let followed = tokio::spawn(Arc::clone(&store).follow(updates));
    assert_eq!(received.recv().await, Some(Update::Listing(HashSet::new())));
    // More blobs than the backlog holds while the follower waits on a full channel, which has taken two.
    let mut kept = HashSet::new();
    for i in 0..BACKLOG + 8 {
        let bytes = i.to_string();
        let digest = digest_of(bytes.as_bytes());
        store.keep(&digest, bytes.as_bytes()).await.unwrap();
        kept.insert(digest);
    }
    let listing = loop {
        match received.recv().await.unwrap() {
            Update::Listing(listing) => break listing,
            Update::Change(_) => {}
        }
    };
    assert_eq!(listing, kept);
    drop(received);
    followed.await.unwrap();
}

#[tokio::test]
async fn a_follower_whose_receiver_is_gone_stops() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).unwrap());
    let (updates, received) = mpsc::channel(1);
    drop(received);
    store.follow(updates).await;
}

/// Root `name`'s index, recorded with one bundle naming the empty config and a blob of its own; what it holds.
async fn signed(store: &Store, name: &str) -> (Digest, Vec<Digest>) {
    let root = digest_of(name.as_bytes());
    let (manifest, own) = (format!("{name} bundle"), format!("{name} blob"));
    let artifact = Artifact {
        target: root.clone(),
        manifest: digest_of(manifest.as_bytes()),
        kind: Kind::Bundle,
        blobs: vec![digest_of(b"{}"), digest_of(own.as_bytes())],
    };
    for bytes in [name, &manifest, "{}", &own] {
        store
            .keep(&digest_of(bytes.as_bytes()), bytes.as_bytes())
            .await
            .unwrap();
    }
    store
        .record(&root, std::slice::from_ref(&artifact))
        .await
        .unwrap();
    let mut held = vec![root.clone(), artifact.manifest];
    held.extend(artifact.blobs);
    (root, held)
}

fn held_bytes(dir: &Path) -> u64 {
    size_below(&dir.join("blobs")).unwrap()
}

fn held(dir: &Path) -> HashSet<Digest> {
    named(&dir.join("blobs"), "")
        .unwrap()
        .into_iter()
        .filter(|(_, path)| path.is_file())
        .filter_map(|(digest, _)| digest)
        .collect()
}

#[tokio::test]
async fn a_collection_deletes_what_no_listed_root_names_and_keeps_a_blob_another_still_names() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).unwrap());
    let (a, a_held) = signed(&store, "a").await;
    let (b, b_held) = signed(&store, "b").await;
    let orphan = digest_of(b"orphan");
    store.keep(&orphan, b"orphan").await.unwrap();
    // A file that names no root, or no blob, is left alone.
    std::fs::write(dir.path().join("roots/sha256/x.json"), "").unwrap();
    std::fs::write(dir.path().join("blobs/sha256/x"), "").unwrap();

    store
        .collect([a.clone(), b.clone()].into(), Duration::ZERO)
        .await
        .unwrap();
    assert!(!store.contains(&orphan));
    assert_eq!(store.bytes(), held_bytes(dir.path()));
    let (updates, mut received) = mpsc::channel(8);
    let followed = tokio::spawn(Arc::clone(&store).follow(updates));
    let both: HashSet<Digest> = a_held.iter().chain(&b_held).cloned().collect();
    assert_eq!(received.recv().await, Some(Update::Listing(both.clone())));
    // So is a directory named as a blob.
    let directory = dir
        .path()
        .join(format!("blobs/sha256/{}", digest_of(b"dir").encoded()));
    std::fs::create_dir(&directory).unwrap();

    store
        .collect([a.clone()].into(), Duration::ZERO)
        .await
        .unwrap();
    // b, its bundle and its own blob; not the empty config a names too.
    let mut removed = HashSet::new();
    for _ in 0..3 {
        let Some(Update::Change(Change::Removed(digest))) = received.recv().await else {
            panic!("each blob deleted is withdrawn");
        };
        removed.insert(digest);
    }
    let a_held: HashSet<Digest> = a_held.into_iter().collect();
    assert_eq!(removed, &both - &a_held);
    assert_eq!(held(dir.path()), a_held);
    assert_eq!(store.bytes(), held_bytes(dir.path()));
    assert!(store.contains(&digest_of(b"{}")));
    assert_eq!(store.recorded(&b), None);
    assert_eq!(store.referrers(&b), []);
    assert_eq!(store.referrers(&a), [digest_of(b"a bundle")]);
    assert!(dir.path().join("roots/sha256/x.json").is_file());
    assert!(dir.path().join("blobs/sha256/x").is_file());
    assert!(directory.is_dir());
    drop(received);
    followed.await.unwrap();
}

#[tokio::test]
async fn a_root_fetched_and_not_listed_is_kept_for_its_grace_across_a_restart_then_collected() {
    const GRACE: Duration = Duration::from_mins(10);
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).unwrap());
    let (fetched, fetched_held) = signed(&store, "fetched").await;
    store.fetched(&fetched).await.unwrap();
    let (listed, _) = signed(&store, "listed").await;
    store.fetched(&listed).await.unwrap();
    // A mark that names no time, or is no text, keeps nothing.
    let (spent, _) = signed(&store, "spent").await;
    let (torn, _) = signed(&store, "torn").await;
    let marks = [(&spent, &b""[..]), (&torn, &[0xff])].map(|(root, content)| {
        let mark = dir.path().join("fetched/sha256").join(root.encoded());
        std::fs::write(&mark, content).unwrap();
        mark
    });

    let graced = store.collect([listed.clone()].into(), GRACE).await.unwrap();
    assert_eq!(graced.roots, HashSet::from([fetched.clone()]));
    let ends = graced.ends.unwrap();
    assert!(
        ends > SystemTime::now() + GRACE - Duration::from_mins(1)
            && ends <= SystemTime::now() + GRACE
    );
    assert!(store.recorded(&spent).is_none());
    assert!(store.recorded(&torn).is_none());
    assert!(marks.iter().all(|mark| !mark.exists()));
    drop(store);

    // Restarted within the grace: still kept, even once listed then not.
    let store = Arc::new(Store::open(dir.path()).unwrap());
    let graced = store.collect(HashSet::new(), GRACE).await.unwrap();
    assert_eq!(graced.roots, HashSet::from([fetched.clone()]));
    assert!(store.recorded(&fetched).is_some());
    assert!(fetched_held.iter().all(|digest| store.contains(digest)));
    assert!(store.recorded(&listed).is_none());

    // The grace over: collected as a root no longer listed.
    let graced = store.collect(HashSet::new(), Duration::ZERO).await.unwrap();
    assert_eq!(graced, Graced::default());
    assert!(store.recorded(&fetched).is_none());
    assert_eq!(held(dir.path()), HashSet::new());
    assert_eq!(
        std::fs::read_dir(dir.path().join("fetched/sha256"))
            .unwrap()
            .count(),
        0
    );
}

#[tokio::test]
async fn a_collection_beside_a_discovery_keeps_its_root_and_what_it_held_until_it_ends() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).unwrap());
    let (a, _) = signed(&store, "a").await;
    let (root, other) = (digest_of(b"root"), digest_of(b"other"));
    let (kept, empty) = (digest_of(b"kept"), digest_of(b"{}"));
    let discovering = store.discovering(&root);
    discovering.keep(&kept, b"kept").await.unwrap();
    // The empty config `a` names, which the discovery then has no need to fetch.
    assert!(discovering.hold(&empty));
    assert!(!discovering.hold(&other));
    store.record(&root, &[]).await.unwrap();
    // Neither `a` nor the root being discovered is listed.
    store.collect(HashSet::new(), Duration::ZERO).await.unwrap();
    assert_eq!(store.recorded(&a), None);
    assert!(store.contains(&kept) && store.contains(&empty));
    assert!(store.recorded(&root).is_some());

    drop(discovering);
    store.collect(HashSet::new(), Duration::ZERO).await.unwrap();
    assert!(held(dir.path()).is_empty());
    assert_eq!(store.recorded(&root), None);
}

#[tokio::test]
async fn what_a_discovery_held_is_collected_once_it_ends_while_another_runs() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()).unwrap());
    let (ended, running) = (digest_of(b"ended"), digest_of(b"running"));
    let (gone, kept) = (digest_of(b"gone"), digest_of(b"kept"));
    let other = store.discovering(&running);
    other.keep(&kept, b"kept").await.unwrap();
    let discovering = store.discovering(&ended);
    discovering.keep(&gone, b"gone").await.unwrap();
    store.record(&ended, &[]).await.unwrap();
    store.record(&running, &[]).await.unwrap();
    drop(discovering);

    store.collect(HashSet::new(), Duration::ZERO).await.unwrap();
    assert_eq!(store.recorded(&ended), None);
    assert!(!store.contains(&gone));
    assert!(store.recorded(&running).is_some());
    assert!(store.contains(&kept));
    drop(other);
}

/// A collection may have read the records before those of a discovery that ended during it.
#[tokio::test]
async fn what_a_discovery_ending_during_a_collection_held_is_kept_until_the_collection_ends() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let root = digest_of(b"root");
    let discovering = store.discovering(&root);
    store.pending().collections += 1;
    let collecting = Collecting(&store);
    drop(discovering);
    assert!(store.pending().holds(&root));
    drop(collecting);
    assert!(!store.pending().holds(&root));
}

/// A crash after a record went and before its blobs did, or after a blob went and before its withdrawal: the next
/// agent announces only what its store holds once collected.
#[tokio::test]
async fn after_a_crash_between_deletion_and_withdrawal_the_first_listing_is_what_the_store_holds() {
    let dir = tempfile::tempdir().unwrap();
    let (a, a_held, b) = {
        let store = Store::open(dir.path()).unwrap();
        let (a, a_held) = signed(&store, "a").await;
        let (b, _) = signed(&store, "b").await;
        (a, a_held, b)
    };
    std::fs::remove_file(
        dir.path()
            .join("roots/sha256")
            .join(format!("{}.json", b.encoded())),
    )
    .unwrap();
    let gone = digest_of(b"a blob");
    std::fs::remove_file(dir.path().join("blobs/sha256").join(gone.encoded())).unwrap();

    let store = Arc::new(Store::open(dir.path()).unwrap());
    let (updates, mut received) = mpsc::channel(8);
    let followed = tokio::spawn(Arc::clone(&store).follow(updates));
    tokio::task::yield_now().await;
    assert!(
        received.try_recv().is_err(),
        "nothing is announced before a collection"
    );
    store.collect([a].into(), Duration::ZERO).await.unwrap();
    let mut expected: HashSet<Digest> = a_held.into_iter().collect();
    expected.remove(&gone);
    assert_eq!(
        received.recv().await,
        Some(Update::Listing(expected.clone()))
    );
    assert_eq!(held(dir.path()), expected);
    drop(received);
    followed.await.unwrap();
}
