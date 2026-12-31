// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The polls of the registry config (D93), a lookup in the image store (D15), the gate's copy of the image list (D169),
//! and containerd 2.3's identity check (D170): `just bench-micro`. A blob's reads run on tokio's blocking pool, which
//! counts zero: `just bench` times them (D344).
//!
//! What a benchmark borrows is built in its setup, outside the count, and leaked, so that no drop is counted either:
//! the temporary directories stay until the container that runs the benchmarks goes. Runtimes are `current_thread`:
//! work on another thread counts zero (D344).
#![expect(missing_docs, reason = "gungraun's macros generate undocumented items")]

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use gungraun::Dhat;
use gungraun::prelude::*;
use speculaire_fake_runtime::{Answers, Fake, Snapshot};
use speculaire_nri::api::Container;
use speculaire_nri::create::{self, Pod};
use speculaire_oci::platform::{Host, Matcher};
use speculaire_oci::reference::Digest;
use speculaire_oci::tagged::Tagged;
use speculaire_runtime::containerd::Containerd;
use speculaire_runtime::containerd::store::Store;
use speculaire_runtime::identity::annotation::{Annotation, IMAGE_NAME};
use speculaire_runtime::identity::{Identified, NodeIdentity};
use speculaire_runtime::images::{Image, List, RepoDigest, Update};
use speculaire_runtime::paths::Paths;
use speculaire_runtime::registries::{self, ContainerdRegistries, Registries, Reloaded};
use tokio::runtime::Runtime;

/// The hosts below `config_path`, a `hosts.toml` each.
const HOSTS: usize = 16;

/// How long `identity` runs the tasks after the fake containerd was asked its last listing, for its answer to be
/// applied before the count (D344).
const SETTLED: Duration = Duration::from_millis(200);

/// The identity checks `identity` makes, uncounted, before the counted one, which then starts on the heap a check
/// leaves (D344).
const WARM: usize = 16;

/// A directory that stays.
fn directory() -> PathBuf {
    tempfile::tempdir().expect("a temporary directory").keep()
}

/// A runtime on the benchmark's thread.
fn runtime() -> &'static Runtime {
    Box::leak(Box::new(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime"),
    ))
}

/// A containerd `config.toml` whose `config_path` holds [`HOSTS`] hosts, read, and its directory.
fn registries() -> (PathBuf, &'static ContainerdRegistries) {
    let dir = directory();
    let certs = dir.join("certs.d");
    for host in 0..HOSTS {
        let host = certs.join(format!("registry-{host}.test"));
        std::fs::create_dir_all(&host).expect("a host directory");
        std::fs::write(host.join("hosts.toml"), "[host.\"https://a.test\"]\n")
            .expect("a hosts.toml");
    }
    let config = dir.join("config.toml");
    let section = "plugins.\"io.containerd.cri.v1.images\".registry";
    let text = format!(
        "version = 3\n[{section}]\nconfig_path = {:?}\n",
        certs.display().to_string()
    );
    std::fs::write(&config, text).expect("a config.toml");
    let registries = ContainerdRegistries::new(&Paths::under(&dir), config);
    registries.reload().expect("a read");
    (dir, Box::leak(Box::new(registries)))
}

fn unchanged_registries() -> &'static ContainerdRegistries {
    registries().1
}

// A poll that finds nothing changed, as most do.
#[library_benchmark(setup = unchanged_registries)]
#[bench::hosts16()]
fn unchanged(
    registries: &'static ContainerdRegistries,
) -> Option<Result<Reloaded, registries::Error>> {
    black_box(black_box(registries).poll())
}

/// The registry config after a `hosts.toml` changed. The new one differs in length: a coarse file clock dates writes
/// within one tick alike (D93).
fn changed_registries() -> &'static ContainerdRegistries {
    let (dir, registries) = registries();
    let hosts = dir.join("certs.d/registry-0.test/hosts.toml");
    std::fs::write(hosts, "[host.\"https://bb.test\"]\n").expect("a write");
    registries
}

// A poll after a `hosts.toml` changed, which reads the registry config again.
#[library_benchmark(setup = changed_registries)]
#[bench::hosts16()]
fn changed(
    registries: &'static ContainerdRegistries,
) -> Option<Result<Reloaded, registries::Error>> {
    black_box(black_box(registries).poll())
}

/// An image store of 1k names.
fn store() -> &'static Store {
    let digest =
        Digest::parse("sha256:6c3c624b58dbbcd3c0dd82b4c53f04194d1247c6eebdaab7c610cf7d66709b3b")
            .expect("a valid digest");
    let store: &'static Store = Box::leak(Box::new(
        (0..1000)
            .map(|n| (format!("registry.test/team/image-{n}:1.0"), digest.clone()))
            .collect(),
    ));
    // A thread's first `ArcSwap` load allocates its slot, once: a running gate's threads hold theirs.
    let _ = store.get("registry.test/team/image-0:1.0");
    store
}

// A lookup in an image store of 1k names, as the gate makes one while it holds the runtime's NRI call: no allocation
// (D107).
#[library_benchmark(setup = store)]
#[bench::names1k()]
fn store_get(store: &'static Store) -> Option<Digest> {
    black_box(store.get(black_box("registry.test/team/image-500:1.0")))
}

/// CRI-O's identity path, and a list of 200 images with two repository digests and a tag each.
fn listed() -> (&'static NodeIdentity, &'static List) {
    let images = (0..200)
        .map(|n| {
            let repository = format!("registry.test/team/image-{n}");
            let digest = |kind: u8| {
                Digest::parse(&format!("sha256:{kind:02x}{n:062x}")).expect("a valid digest")
            };
            Image {
                id: digest(0),
                repo_digests: [1, 2]
                    .map(|kind| RepoDigest {
                        repository: repository.clone(),
                        digest: digest(kind),
                    })
                    .into(),
                tags: vec![Tagged::parse(&format!("{repository}:1.0")).expect("a tag")],
            }
        })
        .collect();
    let list: &'static mut List = Box::leak(Box::default());
    list.apply(Update::Listing(images));
    let identity: &'static NodeIdentity = Box::leak(Box::new(NodeIdentity::crio()));
    // A thread's first `ArcSwap` access allocates its slot, once.
    identity.keep(&List::default());
    (identity, list)
}

// The gate's copy of the image list, taken at each change of it.
#[library_benchmark(setup = listed)]
#[bench::images200()]
fn keep((identity, list): (&'static NodeIdentity, &'static List)) {
    black_box(identity).keep(black_box(list));
}

/// A fake containerd 2.3 holding an image of 16 layers, the gate's identity check against it with the store read and
/// the chain ID kept, and a container of that image.
fn identity() -> (
    &'static Runtime,
    &'static Annotation,
    create::Container<'static>,
) {
    let dir = directory();
    let blobs = dir.join("var/lib/containerd/io.containerd.content.v1.content/blobs/sha256");
    std::fs::create_dir_all(&blobs).expect("a content directory");
    let put = |value: serde_json::Value| {
        let bytes = serde_json::to_vec(&value).expect("JSON");
        let digest = speculaire_oci::hash::of("sha256", &bytes).expect("SHA-256 hashes");
        std::fs::write(blobs.join(digest.encoded()), bytes).expect("a blob");
        digest
    };
    let diff_ids: Vec<Digest> = (0..16_u8)
        .map(|layer| {
            Digest::parse(&format!("sha256:{}", format!("{layer:02x}").repeat(32)))
                .expect("a digest")
        })
        .collect();
    let config = put(serde_json::json!({
        "architecture": "amd64", "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": diff_ids.iter().map(ToString::to_string).collect::<Vec<_>>()},
    }));
    let manifest = put(serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config.to_string(), "size": 1},
        "layers": [],
    }));
    let target = put(serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": [{
            "mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": manifest.to_string(), "size": 1,
            "platform": {"os": "linux", "architecture": "amd64"},
        }],
    }));
    let chain = speculaire_oci::chain::chain_id(&diff_ids).expect("layers");
    let socket = dir.join("containerd.sock");
    let mut answers = Answers::containerd("2.3.7");
    answers.image_store = vec![("registry.test/team/app:1.0".to_owned(), target.to_string())];
    answers.snapshots = vec![Snapshot {
        snapshotter: "overlayfs".to_owned(),
        key: "container".to_owned(),
        parent: chain.to_string(),
        labels: Vec::new(),
    }];
    let fake: &'static Fake = Box::leak(Box::new(
        Fake::start(&socket, answers).expect("a fake containerd"),
    ));
    let host = Host {
        os: "linux".to_owned(),
        arch: "amd64".to_owned(),
        variant: String::new(),
    };
    let matcher = Matcher::only(&host).expect("a Linux node");
    let containerd = Containerd::new(Paths::under(&dir), &socket, None);
    let annotation = Arc::new(Annotation::new(containerd, matcher));
    let container: &'static Container = Box::leak(Box::new(Container {
        id: "container".to_owned(),
        annotations: [(
            IMAGE_NAME.to_owned(),
            "registry.test/team/app:1.0".to_owned(),
        )]
        .into(),
        ..Container::default()
    }));
    let container = create::Container::from(container);
    let runtime = runtime();
    let following = Arc::clone(&annotation);
    runtime.spawn(async move { following.follow().await });
    runtime.block_on(async {
        // What `follow` reads in the background is read first, or a loaded machine puts it in the count: both event
        // subscriptions open, the images listed again `SETTLE` after (`crates/runtime/src/containerd/store.rs`), and
        // that listing applied while the tasks run a while longer. The checks below are then as many in every run:
        // their number shapes the heap that the count starts on (D344).
        while fake.subscribers() < 2 || fake.listings() < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(SETTLED).await;
        // The store is read, and the chain ID kept, before the count.
        while !matches!(
            annotation.identify(&Pod::default(), &container).await,
            Identified::Listed { .. }
        ) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        for _ in 0..WARM {
            let identified = annotation.identify(&Pod::default(), &container).await;
            assert!(matches!(identified, Identified::Listed { .. }));
        }
    });
    let annotation: &'static Annotation = Box::leak(Box::new(annotation));
    (runtime, annotation, container)
}

// containerd 2.3's identity check of one container against a fake containerd, as the gate makes it in NRI's
// `CreateContainer`: a lookup in the image store, the image's chain ID kept, one snapshot `Stat` over the socket (D15,
// D170). The fake answers on its own thread: its side counts zero.
#[library_benchmark(setup = identity)]
#[bench::containerd23()]
fn identity_check(
    (runtime, annotation, container): (
        &'static Runtime,
        &'static Annotation,
        create::Container<'static>,
    ),
) {
    let identified = runtime.block_on(annotation.identify(&Pod::default(), black_box(&container)));
    assert!(matches!(identified, Identified::Listed { .. }));
}

library_benchmark_group!(
    name = runtime,
    benchmarks = [unchanged, changed, store_get, keep, identity_check]
);

main!(
    config = LibraryBenchmarkConfig::default().tool(Dhat::default()),
    library_benchmark_groups = runtime
);
