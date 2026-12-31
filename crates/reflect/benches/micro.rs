// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The reflector's index lookup in D33's fleet at a hundredth (D104, D344), and its reading, parsing and writing of a
//! message: `just bench-micro`.
//!
//! What a benchmark borrows is built in its setup, outside the count, and leaked, so that no drop is counted either.
#![expect(missing_docs, reason = "gungraun's macros generate undocumented items")]

use std::hint::black_box;
use std::num::NonZeroU32;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use gungraun::Dhat;
use gungraun::prelude::*;
use prost::Message as _;
use speculaire_reflect::bench::Filled;
use speculaire_reflect::frame::{self, Reader, Writer};
use speculaire_reflect::message::Request;
use speculaire_reflect::proto::{
    AgentMessage, LookupRequest, LookupResponse, Peer, ReflectorMessage, Snapshot, agent_message,
    reflector_message,
};
use speculaire_reflect::{SNAPSHOT_CHUNK, Zones, seeds};

const IMAGE: &str = "registry.example/app:1.0";
const SEEDS: NonZeroU32 = NonZeroU32::new(2).expect("2 is not zero");

/// D33's fleet at a hundredth, 1k agents × 200 blobs, from a pool where each digest keeps its about 100 holders, as
/// `speculaire-loadgen` draws it, in `zones` zones (D221). Under Valgrind the whole fleet takes 6 GB and minutes a
/// run; a lookup's count hardly moves with the fleet's size, as long as the holders stay (D344).
fn filled(zones: usize) -> Option<Filled> {
    Filled::new(1_000, 200, 2_000, zones, 33)
}

/// The node identities of D33's fleet. A first pick here runs aws-lc's one-time setup outside the count.
fn nodes() -> &'static [String] {
    let nodes = (0..10_000)
        .map(|n| format!("agent-{n}"))
        .collect::<Vec<_>>()
        .leak();
    black_box(seeds(IMAGE, nodes.iter().map(String::as_str), SEEDS).count());
    nodes
}

// The 2 seeds of an image among D33's fleet of 10k agents (D51), as a member picks them for a wave.
#[library_benchmark(setup = nodes)]
#[bench::fleet()]
fn seed(nodes: &'static [String]) -> Vec<&'static str> {
    black_box(seeds(IMAGE, black_box(nodes).iter().map(String::as_str), SEEDS).collect())
}

/// The fleet for `zones`, and how a lookup in it treats them.
fn fleet(zones: &str) -> (&'static Filled, Zones) {
    let (count, zones) = match zones {
        "prefer" => (3, Zones::Prefer),
        "only" => (3, Zones::Only),
        _ => (0, Zones::Prefer),
    };
    let fleet = filled(count).expect("200 digests a node are within the reflector's limit");
    // A lookup draws the holders it answers: the same draws each run give the same count.
    fastrand::seed(33);
    (Box::leak(Box::new(fleet)), zones)
}

// 100 lookups in the fleet without zones, and in 3 zones as each `peer.zones` answers it (D221): the holders found.
#[library_benchmark(setup = fleet)]
#[bench::zoneless("zoneless")]
#[bench::prefer("prefer")]
#[bench::only("only")]
fn lookup((fleet, zones): (&'static Filled, Zones)) -> usize {
    black_box((0..100).map(|n| fleet.lookup(black_box(n), zones)).sum())
}

// 100 lookups in the fleet in 3 zones, each with the answer the reflector sends: 8 peers.
#[library_benchmark(setup = fleet)]
#[bench::prefer("prefer")]
fn answer((fleet, _): (&'static Filled, Zones)) {
    for n in 0..100 {
        black_box(fleet.answer(black_box(n)));
    }
}

// The fleet announcing to an empty index, as after the reflector restarts: the index takes it under one lock.
#[library_benchmark]
fn fill() -> Option<Filled> {
    black_box(filled(black_box(0)))
}

/// 100 lookups in frames, as one connection carries them in D33's steady phase.
fn lookups() -> &'static [u8] {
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
    frames.leak()
}

// 100 lookups read off one connection, as the reflector reads them in D33's steady phase: per lookup, the
// allocations beyond its digest's string are the reader's.
#[library_benchmark(setup = lookups)]
#[bench::lookups100()]
fn read(frames: &'static [u8]) {
    let mut reader = Reader::<AgentMessage>::new(frame::LIMIT);
    let mut io = black_box(frames);
    // A slice never waits.
    while let Poll::Ready(Some(message)) = pin!(reader.next(&mut io))
        .poll(&mut Context::from_waker(Waker::noop()))
        .map(|next| next.expect("the frames were written whole"))
    {
        black_box(message);
    }
}

/// 100 answers of D97's 8 peers.
fn answers() -> &'static [ReflectorMessage] {
    (0..100)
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
        .collect::<Vec<_>>()
        .leak()
}

// 100 answers of D97's 8 peers written onto one connection, as the reflector writes them in D33's steady phase.
#[library_benchmark(setup = answers)]
#[bench::answers100()]
fn write(answers: &'static [ReflectorMessage]) {
    let mut writer = Writer::new(frame::LIMIT);
    let mut io = tokio::io::sink();
    for answer in black_box(answers) {
        // A sink never waits.
        let Poll::Ready(written) =
            pin!(writer.write(&mut io, answer)).poll(&mut Context::from_waker(Waker::noop()))
        else {
            unreachable!("a sink waited");
        };
        written.expect("an answer is within the limit");
    }
}

/// One full `Snapshot` chunk of sha256 digests.
fn snapshot() -> AgentMessage {
    AgentMessage {
        message: Some(agent_message::Message::Snapshot(Snapshot {
            digests: (0..SNAPSHOT_CHUNK)
                .map(|n| format!("sha256:{n:064x}"))
                .collect(),
            last: true,
            seq: 0,
        })),
    }
}

// One full `Snapshot` chunk of sha256 digests, parsed as the reflector reads it.
#[library_benchmark(setup = snapshot)]
#[bench::chunk()]
fn parse(message: AgentMessage) -> Result<Request, <Request as TryFrom<AgentMessage>>::Error> {
    black_box(Request::try_from(black_box(message)))
}

/// [`snapshot`]'s chunk as the agent holds it.
fn chunk() -> Request {
    Request::try_from(snapshot()).expect("the chunk's digests parse")
}

// One full `Snapshot` chunk of sha256 digests, spelled as an agent sends it.
#[library_benchmark(setup = chunk)]
#[bench::chunk()]
fn encode(chunk: Request) -> AgentMessage {
    black_box(AgentMessage::from(black_box(chunk)))
}

library_benchmark_group!(
    name = reflect,
    benchmarks = [seed, lookup, answer, fill, read, write, parse, encode]
);

main!(
    config = LibraryBenchmarkConfig::default().tool(Dhat::default()),
    library_benchmark_groups = reflect
);
