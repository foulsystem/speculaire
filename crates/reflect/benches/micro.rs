//! The reflector's index lookup in D33's fleet, 10k agents × 2k blobs (D104), and its reading, parsing and writing
//! of a message: `just bench-micro`.

use std::num::NonZeroU32;
use std::pin::pin;
use std::sync::LazyLock;
use std::task::{Context, Poll, Waker};

use divan::Bencher;
use prost::Message as _;
use speculaire_reflect::bench::Filled;
use speculaire_reflect::frame::{self, Reader, Writer};
use speculaire_reflect::message::Request;
use speculaire_reflect::proto::{
    AgentMessage, LookupRequest, LookupResponse, Peer, ReflectorMessage, Snapshot, agent_message,
    reflector_message,
};
use speculaire_reflect::{SNAPSHOT_CHUNK, Zones, seeds};

/// Counts each benchmark''s allocations, which D107 asks a hot path to avoid.
#[global_allocator]
static ALLOC: divan::AllocProfiler = divan::AllocProfiler::system();

/// D33's fleet, from a pool where each digest has about 100 holders, as `speculaire-loadgen` draws it.
static FLEET: LazyLock<Filled> = LazyLock::new(|| {
    Filled::new(10_000, 2_000, 200_000, 0, 33)
        .expect("2k digests a node are within the reflector's limit")
});

/// D33's fleet in 3 zones (D221).
static ZONED: LazyLock<Filled> = LazyLock::new(|| {
    Filled::new(10_000, 2_000, 200_000, 3, 33)
        .expect("2k digests a node are within the reflector's limit")
});

/// The node identities of D33's fleet.
static NODES: LazyLock<Vec<String>> =
    LazyLock::new(|| (0..10_000).map(|n| format!("agent-{n}")).collect());

fn main() {
    divan::main();
}

/// The 2 seeds of an image among D33's fleet of 10k agents (D51), as a member picks them for a wave.
#[divan::bench]
fn seed(bencher: Bencher<'_, '_>) {
    let nodes = &*NODES;
    let count = NonZeroU32::new(2).expect("2 is not zero");
    bencher.bench_local(|| {
        seeds(
            "registry.example/app:1.0",
            nodes.iter().map(String::as_str),
            count,
        )
    });
}

/// A lookup in the fleet without zones, and in 3 zones as each `peer.zones` answers it (D221).
#[divan::bench(args = ["zoneless", "prefer", "only"])]
fn lookup(bencher: Bencher<'_, '_>, zones: &str) {
    let (fleet, zones) = match zones {
        "prefer" => (&*ZONED, Zones::Prefer),
        "only" => (&*ZONED, Zones::Only),
        _ => (&*FLEET, Zones::Prefer),
    };
    let mut n = 0;
    bencher.bench_local(|| {
        n += 1;
        fleet.lookup(n, zones)
    });
}

/// The whole fleet announcing to an empty index, as after the reflector restarts: the index takes it under one lock.
#[divan::bench(sample_count = 3, sample_size = 1)]
fn fill() -> Option<Filled> {
    Filled::new(10_000, 2_000, 200_000, 0, 33)
}

/// 100 lookups read off one connection, as the reflector reads them in D33's steady phase: per lookup, the
/// allocations beyond its digest's string are the reader's.
#[divan::bench]
fn read(bencher: Bencher<'_, '_>) {
    let mut frames = Vec::new();
    for id in 0..100 {
        let lookup = AgentMessage {
            message: Some(agent_message::Message::Lookup(LookupRequest {
                digest: format!("sha256:{id:064x}"),
                id,
            })),
        };
        let body = lookup.encode_to_vec();
        let length = u32::try_from(body.len()).expect("a lookup is a few bytes");
        frames.extend(length.to_be_bytes());
        frames.extend(body);
    }
    bencher.bench_local(|| {
        let mut reader = Reader::<AgentMessage>::new(frame::LIMIT);
        let mut io = frames.as_slice();
        // A slice never waits.
        while let Poll::Ready(Some(message)) = pin!(reader.next(&mut io))
            .poll(&mut Context::from_waker(Waker::noop()))
            .map(|next| next.expect("the frames were written whole"))
        {
            divan::black_box(message);
        }
    });
}

/// 100 answers of D97's 8 peers written onto one connection, as the reflector writes them in D33's steady phase.
#[divan::bench]
fn write(bencher: Bencher<'_, '_>) {
    let answers: Vec<_> = (0..100)
        .map(|id| ReflectorMessage {
            message: Some(reflector_message::Message::Lookup(LookupResponse {
                peers: (0..8)
                    .map(|n| Peer {
                        node: format!("agent-{n}"),
                        address: format!("10.0.0.{n}:5001"),
                        zone: String::new(),
                    })
                    .collect(),
                id,
            })),
        })
        .collect();
    bencher.bench_local(|| {
        let mut writer = Writer::new(frame::LIMIT);
        let mut io = tokio::io::sink();
        for answer in &answers {
            // A sink never waits.
            let Poll::Ready(written) =
                pin!(writer.write(&mut io, answer)).poll(&mut Context::from_waker(Waker::noop()))
            else {
                unreachable!("a sink waited");
            };
            written.expect("an answer is within the limit");
        }
    });
}

/// One full `Snapshot` chunk of sha256 digests, parsed as the reflector reads it.
#[divan::bench]
fn parse(bencher: Bencher<'_, '_>) {
    let snapshot = Snapshot {
        digests: (0..SNAPSHOT_CHUNK)
            .map(|n| format!("sha256:{n:064x}"))
            .collect(),
        last: true,
        seq: 0,
    };
    let message = AgentMessage {
        message: Some(agent_message::Message::Snapshot(snapshot)),
    };
    bencher
        .with_inputs(|| message.clone())
        .bench_values(Request::try_from);
}
