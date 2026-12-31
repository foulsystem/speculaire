// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The gate's lookup of a verdict among those of 1k images (D20, D107), and the save and load of a node's verdicts:
//! `just bench-micro`.
//!
//! What a benchmark borrows is built in its setup, outside the count, and leaked, so that no drop is counted either.
#![expect(missing_docs, reason = "gungraun's macros generate undocumented items")]

use std::hint::black_box;

use gungraun::Dhat;
use gungraun::prelude::*;
use speculaire_oci::reference::Digest;
use speculaire_verify::cache::{self, Current, Loaded, Refused};
use speculaire_verify::{Key, MatchHash, Policies, Signatures, Verdict, Verdicts};
use tokio::time::Instant;

/// The hash of one keyless policy.
fn policies() -> MatchHash {
    let policies = Policies::parse(
        "apiVersion: policy.sigstore.dev/v1beta1\nkind: ClusterImagePolicy\nmetadata:\n  name: p\nspec:\n  \
         images:\n  - glob: \"**\"\n  authorities:\n  - keyless:\n      identities:\n      - issuer: i\n        \
         subject: s\n",
    )
    .expect("the policy parses");
    MatchHash::of(policies.iter())
}

/// The images of a node, each with a rejection under one policy, whose reason the lookup must not copy.
struct Kept {
    images: Vec<Digest>,
    policies: MatchHash,
    verdicts: Verdicts,
}

fn kept() -> &'static Kept {
    let policies = policies();
    let images: Vec<Digest> = (0..1_000_u32)
        .map(|n| Digest::parse(&format!("sha256:{n:064x}")).expect("a digest parses"))
        .collect();
    let verdicts = Verdicts::default();
    for image in &images {
        let rejected = Verdict::Rejected {
            reason: "no signature".into(),
        };
        verdicts.keep(
            Key {
                image,
                policies,
                root: None,
            },
            rejected,
        );
    }
    Box::leak(Box::new(Kept {
        images,
        policies,
        verdicts,
    }))
}

#[library_benchmark(setup = kept)]
#[bench::images1k()]
fn lookup(kept: &'static Kept) -> Verdict {
    let key = Key {
        image: &kept.images[500],
        policies: kept.policies,
        root: None,
    };
    black_box(kept.verdicts.get(black_box(key)).verdict)
}

/// The verdicts of a node of 10k images, half rejected with a reason, and the bytes they save to.
struct Saved {
    policies: MatchHash,
    verdicts: Verdicts,
    signatures: Signatures,
    bytes: Vec<u8>,
    now: Instant,
}

fn saved() -> &'static Saved {
    let policies = policies();
    let verdicts = Verdicts::default();
    for n in 0..10_000_u32 {
        let image = Digest::parse(&format!("sha256:{n:064x}")).expect("a digest parses");
        let verdict = if n % 2 == 0 {
            Verdict::Allow
        } else {
            Verdict::Rejected {
                reason: "no signature".into(),
            }
        };
        let key = Key {
            image: &image,
            policies,
            root: None,
        };
        verdicts.keep(key, verdict);
    }
    let signatures = Signatures::new(0);
    let now = Instant::now();
    let mut bytes = Vec::new();
    cache::save(&verdicts, &signatures, policies, now, &mut bytes);
    Box::leak(Box::new(Saved {
        policies,
        verdicts,
        signatures,
        bytes,
        now,
    }))
}

/// The saved verdicts, and a buffer that holds them, as the gate reuses one.
fn buffered() -> (&'static Saved, Vec<u8>) {
    let saved = saved();
    (saved, Vec::with_capacity(saved.bytes.len()))
}

#[library_benchmark(setup = buffered)]
#[bench::images10k()]
fn save_10k((saved, mut out): (&'static Saved, Vec<u8>)) -> Vec<u8> {
    cache::save(
        black_box(&saved.verdicts),
        &saved.signatures,
        saved.policies,
        saved.now,
        &mut out,
    );
    black_box(out)
}

/// The saved verdicts, and an empty cache to load them into, as the gate starts.
fn empty() -> (&'static Saved, &'static (Verdicts, Signatures)) {
    (
        saved(),
        Box::leak(Box::new((Verdicts::default(), Signatures::new(0)))),
    )
}

#[library_benchmark(setup = empty)]
#[bench::images10k()]
fn load_10k(
    (saved, (verdicts, signatures)): (&'static Saved, &'static (Verdicts, Signatures)),
) -> Result<Loaded, Refused> {
    let current = Current {
        policies: saved.policies,
        root: None,
    };
    black_box(cache::load(
        black_box(&saved.bytes),
        current,
        saved.now,
        verdicts,
        signatures,
    ))
}

library_benchmark_group!(name = verify, benchmarks = [lookup, save_10k, load_10k]);

main!(
    config = LibraryBenchmarkConfig::default().tool(Dhat::default()),
    library_benchmark_groups = verify
);
