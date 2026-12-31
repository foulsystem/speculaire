// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Blob hashing as content arrives (D7, D104), and what the relay remembers of a manifest (D66): `just bench-micro`.
//!
//! What a benchmark borrows is built in its setup, outside the count, and leaked, so that no drop is counted either.
#![expect(missing_docs, reason = "gungraun's macros generate undocumented items")]

use std::hint::black_box;

use gungraun::Dhat;
use gungraun::prelude::*;
use speculaire_mirror::bench::{Lesson, arrive, digest};
use speculaire_oci::reference::Digest;

/// A 16 MiB blob, arriving in HTTP/2's default 16 KiB frames.
const BLOB: usize = 16 << 20;
const PIECE: usize = 16 << 10;

/// The blob and its digest under `algorithm`. Hashing it here also runs aws-lc's one-time setup outside the count.
fn blob(algorithm: &str) -> &'static (Digest, Vec<u8>) {
    let content = vec![0x5a; BLOB];
    let expected = digest(algorithm, &content).expect("the mirror hashes sha256 and sha512");
    Box::leak(Box::new((expected, content)))
}

#[library_benchmark(setup = blob)]
#[bench::sha256("sha256")]
#[bench::sha512("sha512")]
fn hash((expected, content): &'static (Digest, Vec<u8>)) -> bool {
    black_box(arrive(black_box(expected), black_box(content), PIECE))
}

fn lesson(children: usize) -> &'static Lesson {
    Box::leak(Box::new(
        Lesson::new(children).expect("the mirror hashes sha256"),
    ))
}

#[library_benchmark(setup = lesson)]
#[bench::children50(50)]
fn learn(lesson: &'static Lesson) {
    black_box(lesson).learn();
}

library_benchmark_group!(name = mirror, benchmarks = [hash, learn]);

main!(
    config = LibraryBenchmarkConfig::default().tool(Dhat::default()),
    library_benchmark_groups = mirror
);
