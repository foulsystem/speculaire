// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Digest and reference parsing, which every mirror request and reflector message goes through (D107), the chain ID the
//! gate computes on containerd 2.3 (D15), and the reading of a manifest the mirror serves: `just bench-micro`.
//!
//! What a benchmark borrows is built in its setup, outside the count, and leaked, so that no drop is counted either.
#![expect(missing_docs, reason = "gungraun's macros generate undocumented items")]

use std::collections::HashSet;
use std::hint::black_box;

use gungraun::Dhat;
use gungraun::prelude::*;
use speculaire_oci::chain::chain_id;
use speculaire_oci::manifest::{self, Children};
use speculaire_oci::reference::{Digest, Reference};

const SHA256: &str = "sha256:6c3c624b58dbbcd3c0dd82b4c53f04194d1247c6eebdaab7c610cf7d66709b3b";

/// The `n`th of a run of distinct sha256 digests.
fn nth(n: u32) -> Digest {
    Digest::parse(&format!("sha256:{n:064x}")).expect("a valid digest")
}

#[library_benchmark]
fn digest_parse() -> Digest {
    black_box(Digest::parse(black_box(SHA256)).expect("a valid digest"))
}

fn parsed() -> &'static Digest {
    Box::leak(Box::new(Digest::parse(SHA256).expect("a valid digest")))
}

#[library_benchmark(setup = parsed)]
#[bench::sha256()]
fn digest_clone(digest: &'static Digest) -> Digest {
    black_box(black_box(digest).clone())
}

/// A node's holdings in D33's fleet, 2k digests, and one of them.
fn held() -> &'static (HashSet<Digest>, Digest) {
    Box::leak(Box::new(((0..2_000).map(nth).collect(), nth(1_000))))
}

// A lookup in a set of 2k digests, a node's holdings in D33's fleet.
#[library_benchmark(setup = held)]
#[bench::held()]
fn digest_lookup((held, digest): &'static (HashSet<Digest>, Digest)) -> bool {
    black_box(held.contains(black_box(digest)))
}

#[library_benchmark]
#[benches::names(args = [
    "busybox",
    "ghcr.io/org/app:1.2",
    "docker.io/library/busybox@sha256:6c3c624b58dbbcd3c0dd82b4c53f04194d1247c6eebdaab7c610cf7d66709b3b",
])]
fn reference_parse(text: &str) -> Reference {
    black_box(Reference::parse_normalized_named(black_box(text)).expect("a valid reference"))
}

/// 16 layers. A first chain ID here runs aws-lc's one-time setup outside the count.
fn layers() -> &'static [Digest] {
    let layers = (0..16).map(nth).collect::<Vec<_>>().leak();
    black_box(chain_id(layers));
    layers
}

// The chain ID of 16 layers: no allocation (D107).
#[library_benchmark(setup = layers)]
#[bench::layers16()]
fn chain(layers: &'static [Digest]) -> Option<Digest> {
    black_box(chain_id(black_box(layers)))
}

/// An image manifest of 20 layers.
fn image() -> &'static [u8] {
    let blob = |n| format!(r#"{{"mediaType":"x","digest":"{}","size":{n}}}"#, nth(n));
    let layers = (1..=20).map(blob).collect::<Vec<_>>().join(",");
    format!(r#"{{"config":{},"layers":[{layers}]}}"#, blob(0))
        .into_bytes()
        .leak()
}

#[library_benchmark(setup = image)]
#[bench::layers20()]
fn manifest_children(bytes: &'static [u8]) -> Children {
    black_box(manifest::children(black_box(bytes)).expect("a valid manifest"))
}

library_benchmark_group!(
    name = oci,
    benchmarks = [
        digest_parse,
        digest_clone,
        digest_lookup,
        reference_parse,
        chain,
        manifest_children
    ]
);

main!(
    config = LibraryBenchmarkConfig::default().tool(Dhat::default()),
    library_benchmark_groups = oci
);
