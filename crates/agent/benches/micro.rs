// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The gate on a cached verdict, on each identity path (D107, D172): its decision alone, and the whole `CreateContainer`
//! from the request's bytes on NRI's socket to the answer's: `just bench-micro`.
//!
//! What a benchmark borrows is built in its setup, outside the count, and leaked, so that no drop is counted either.
//! Runtimes are `current_thread`: work on another thread counts zero (D344).
#![expect(missing_docs, reason = "gungraun's macros generate undocumented items")]

use std::hint::black_box;
use std::sync::Arc;
use std::time::Duration;

use gungraun::Dhat;
use gungraun::prelude::*;
use speculaire_agent::gate::decision::{Decider, Decision, Settings};
use speculaire_fake_runtime::Fake;
use speculaire_nri::api::{self, Container, CreateContainerRequest, PodSandbox};
use speculaire_nri::{Answer, create};
use speculaire_runtime::detect::Runtime;
use speculaire_runtime::identity::annotation::IMAGE_NAME;
use speculaire_verify::{Lookup, Verdict};
use tokio::sync::watch;
use tokio::time::Instant;
use wire::{
    CONTAINER_ID, NAME, Path, Wire, containerd, gate_settings, image, list, settle, verifier,
};

#[path = "../tests/wire/mod.rs"]
mod wire;

/// The samples a setup takes, uncounted, before the counted one, which then starts on the heap a sample leaves (D344).
const WARM: usize = 16;

/// A node on a fake containerd 2.3 whose store and list hold `NAME`, an index over one manifest of 16 layers, the
/// container's snapshot on them, and an `Allow` kept for the index under `POLICY`.
struct Node {
    _dir: tempfile::TempDir,
    fake: Fake,
    runtime: tokio::runtime::Runtime,
    decider: Arc<Decider>,
    settings: Arc<Settings>,
    request: CreateContainerRequest,
}

impl Node {
    fn start(runtime_version: &str) -> Self {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let pulled = image(dir.path());
        let (fake, identity) = containerd(dir.path(), &pulled);
        let path = identity.configure(runtime_version);
        let settings = Arc::new(Settings::new(&gate_settings()));
        let decider = Arc::new(Decider::new(
            Arc::new(identity),
            verifier(&pulled),
            watch::channel(Arc::clone(&settings)).1,
        ));
        // The runtime's list, which confirms the name the pod asked for on the `nri` path (D179).
        decider.keep(&list(&pulled, Runtime::Containerd));
        let request = CreateContainerRequest {
            pod: Some(PodSandbox {
                namespace: "default".to_owned(),
                ..PodSandbox::default()
            }),
            container: Some(Container {
                id: CONTAINER_ID.to_owned(),
                annotations: [(IMAGE_NAME.to_owned(), NAME.to_owned())].into(),
                image: Some(api::Image {
                    name: NAME.to_owned(),
                    digest: pulled.target.to_string(),
                    config_digest: pulled.config.to_string(),
                }),
                ..Container::default()
            }),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let following = Arc::clone(&decider);
        runtime.spawn(async move { following.identity().follow().await });
        let node = Self {
            _dir: dir,
            fake,
            runtime,
            decider,
            settings,
            request,
        };
        // What the identity reads in the background is read first, so that the calls below are as many in every run:
        // their number shapes the heap that the count starts on (D344). The store is read, and the chain ID kept,
        // before the count.
        if path == "annotation" {
            settle(&node.runtime, &node.fake);
        }
        while node.decide() != allowed() {
            node.runtime
                .block_on(async { tokio::time::sleep(Duration::from_millis(5)).await });
        }
        for _ in 0..WARM {
            assert_eq!(node.decide(), allowed());
        }
        node
    }

    fn decide(&self) -> Decision {
        let deadline = Instant::now() + Duration::from_secs(1);
        self.runtime.block_on(self.decider.decide(
            black_box(&create::Request::from(&self.request)),
            &self.settings,
            deadline,
        ))
    }
}

fn allowed() -> Decision {
    Decision::Verdict(Lookup {
        verdict: Verdict::Allow,
        stale: false,
    })
}

/// A node on containerd 2.4.
fn nri() -> &'static Node {
    let node = Node::start("v2.4.3");
    assert_eq!(node.decider.identity().path(), "nri");
    Box::leak(Box::new(node))
}

// The decision on containerd 2.4's path, the identity in the request (D169).
#[library_benchmark(setup = nri)]
#[bench::containerd24()]
fn decide_nri(node: &'static Node) -> Decision {
    black_box(node.decide())
}

/// A node on containerd 2.3.
fn annotation() -> &'static Node {
    let node = Node::start("v2.3.8");
    assert_eq!(node.decider.identity().path(), "annotation");
    Box::leak(Box::new(node))
}

// The decision on containerd 2.3's path: the image store lookup, the chain ID kept, one snapshot `Stat` (D170). The
// fake containerd answers on its own thread: its side counts zero.
#[library_benchmark(setup = annotation)]
#[bench::containerd23()]
fn decide_annotation(node: &'static Node) -> Decision {
    black_box(node.decide())
}

/// The gate on `path`, writing each `gate` audit event to nowhere when `audit` is set.
fn wire(path: Path, audit: bool) -> Wire {
    let mut wire = Wire::start(path, audit);
    for _ in 0..WARM {
        assert_eq!(wire.create(), Answer::Allow);
    }
    wire
}

// The whole `CreateContainer` on each path, with the `gate` audit event written or not (D37): the request decoded, the
// decision, its metrics and the answer encoded and written. The verdict is kept, and `enforce` allows. The wire is
// returned, so that its drop is not counted.
#[library_benchmark(setup = wire)]
#[bench::nri(Path::Nri, false)]
#[bench::annotation(Path::Annotation, false)]
#[bench::image_id(Path::ImageId, false)]
#[bench::nri_audit(Path::Nri, true)]
#[bench::annotation_audit(Path::Annotation, true)]
#[bench::image_id_audit(Path::ImageId, true)]
fn request(mut wire: Wire) -> Wire {
    assert_eq!(wire.create(), Answer::Allow);
    black_box(wire)
}

library_benchmark_group!(
    name = agent,
    benchmarks = [decide_nri, decide_annotation, request]
);

main!(
    config = LibraryBenchmarkConfig::default().tool(Dhat::default()),
    library_benchmark_groups = agent
);
