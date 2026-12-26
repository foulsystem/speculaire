# Decisions: reflector

The control-plane index of which nodes hold which digests. Index: `docs/decisions/README.md`.

## D1: Reflectors replace the DHT; no libp2p

- **Because:**
  - The reflectors hold the complete map, so a lookup is one RTT instead of O(log n).
  - The DHT has heavy re-provide churn, and rust-libp2p's kad `MemoryStore` defaults to 1024 keys.
  - A reflector outage degrades to *fall through*, never to a failed pull.
- **Revisit when:** we need clusters without a stable control plane, or multi-cluster sharing (`docs/proposals/federation.md`).

## D2: Reflector topology and protocol (amended by D33, D51, D97, D98, D105, D184, D196, D219, D263)

- **Decision:**
  - **Placement:** reflectors are the agents on the control-plane nodes, with `role = "reflector"`. Every agent knows one URL, `reflector.url`: a load balancer in front of the control-plane nodes. It must be L4 TCP passthrough, because mTLS ends at the reflector.
  - **Membership:** each reflector has the same `reflector.members` list, of node names and addresses, in its config. An agent calls `Members` through the load balancer and checks that the answering certificate's node identity is in the returned list. It then talks to each member **directly**. It refreshes `Members` every 60 s and whenever a stream drops, and keeps the last list so it survives a load-balancer outage.
  - **Announce:** one tonic bidi stream per member. The agent sends `Hello{protocol_version, node identity, peer address}` and a `Snapshot`, then `Delta{seq}`. The reflector sends `Resync` and `Prewarm` (D51).
  - **Lookup:** sent to any member and hedged to a second.
  - **Versions:** `Hello` carries `protocol_version`. A reflector accepts its own version and the previous one, and protobuf changes are additive only, so mixed versions work during a rolling upgrade.
- **Because:**
  - A stream through the load balancer would land on one reflector only, leaving the others with partial maps. So the load balancer is used only for discovery.
  - Soft state means no persistence and no reflector-to-reflector protocol. Stream EOF is the liveness signal, so no SWIM is needed.
  - Memory is about 20M (digest, node) pairs for 10k nodes × 2k blobs, stored as interned digests → `roaring` bitmaps.
  - kubeadm clusters with several control-plane nodes already put a load balancer in front of them.
- **Revisit when:**
  - Reflector RSS exceeds 1 GiB.
  - Keeping `reflector.members` in sync by hand becomes painful. Then derive it from control-plane `Node` objects.

## D33: Reconnects are jittered, and reflector scale is load-tested (amends D2; amended by D98, D104, D202, D206, D224, D274, D275, D344)

- **Decision:**
  - After a stream drops, the agent waits a random delay between 0 and 5 s, then retries with exponential backoff and full jitter, from 1 s up to 60 s.
  - `speculaire-loadgen` (crate `apps/loadgen` (D62), `publish = false`, never packaged) simulates agents. Each simulated agent has its own node certificate from a test CA, made with `rcgen`, and sends `Hello`, a `Snapshot`, `Delta`s and `Lookup`s.
  - **Targets** for one reflector with 10k simulated agents × 2k blobs (20M pairs), under 5k lookups/s and 1k deltas/s:
    - RSS, read by the load generator from `/proc/<pid>/status` (speculaire exports no process metrics, D34), at most 1 GiB. The goal is at most 384 MiB (D206; 256 MiB before): the run reports it, but missing it does not fail the run;
    - server-side lookup p99 at most 500 µs;
    - every agent resynced within 60 s after the reflector restarts.
  - `just load` runs the test. The nightly `load` workflow (D27) runs it on amd64 and arm64, and a missed target fails the run.
  - A pull request sees the index's instructions and allocations in `gungraun.yml`'s table (D344); RSS and times stay this test's.
- **Because:**
  - D2's memory figure is an estimate, and its revisit trigger (RSS above 1 GiB) needs a measurement.
  - Without jitter, 10k agents reconnect in the same second after a reflector restart, and send 10k snapshots at once.
  - The user set the 500 µs and 256 MiB figures and accepted the others.
- **Revisit when:** a target fails. Then revisit D2.

## D51: Every member picks the same prewarm seeds (amends D2; amended by D181, D185, D186, D188, D192, D193, D196, D220)

- **Decision:**
  - For each image of `prewarm.images`, every member picks the same seeds: the `prewarm.seeds` agents (default 2, live) with the highest rendezvous hash of (image reference, node identity), among the agents streaming to it.
  - Each member sends `Prewarm` to the seeds first, then to the other agents once the seeds have announced the image's blobs.
  - An agent drops a `Prewarm` for an image it is already pulling or holds, so the copy from each other member is a no-op.
- **Because:**
  - Members share no protocol (D2), so they cannot agree by talking. Every agent streams to every member, so all members hash the same inputs and choose the same seeds without a message.
  - While an agent reconnects, members can disagree for a moment; the cost is one extra seed pulling from upstream.
- **Revisit when:** benchmarks show extra upstream pulls during prewarm.

## D97: The reflector's wire, index and limits (amends D2, D27, D76; amended by D104, D105, D184, D196, D219, D221, D307, D372)

- **Decision:**
  - **Wire:** protobuf package `speculaire.reflect.v1`, in `crates/reflect/proto/`. `protocol_version` is an integer, 1 for now. Digests travel as their text, and the reflector parses each one as an OCI digest (sha256, sha384 or sha512).
  - **Stream:** the first message is `Hello`, and only the first. Its node must be the TLS peer's, and its peer address an IP literal with a port. A `Snapshot` comes in chunks of at most 10k digests (`SNAPSHOT_CHUNK`); the chunk marked `last` replaces what the reflector held for the agent and names the `seq` of the next `Delta`. A `Delta` out of sequence gets one `Resync`, and later deltas are ignored until the next snapshot ends. A node's new stream takes its entry over, and the old one ends with `ABORTED`. A stream's end withdraws everything it announced.
  - **Lookup:** unary, hedged by the agent to a second member. It answers at most 8 holders (`LOOKUP_PEERS`), from a random position among them, never the agent asking.
  - **Limits**, each refusing the stream and counted in `speculaire_reflector_announce_rejected_total{reason}`: a TLS handshake longer than 5 s (closed, not counted: no stream exists yet), a message over 4 MiB (`size`), more than 100k digests for one node (`digests`), a peer address that is not `ip:port` (`address`), a `Hello` naming another node (`identity`), a version outside the reflector's and the previous one (`version`), anything else unparsable (`malformed`).
  - **Index:** one lock over an interned digest table, one `roaring` bitmap of node slots per digest and one of digest ids per node. Its lock comes from `crate::sync`, Shuttle's under `--cfg shuttle`, so Shuttle explores concurrent snapshots, deltas and stream ends: `just shuttle` runs 2000 random schedules, and so does the `shuttle` job of `deep.yml`, informational like `careful` (D76).
  - **Server:** handshakes run in their own tasks, so a stalled one delays no other. HTTP/2 pings every 30 s, and a connection silent 10 s after one is closed. A stopping reflector ends every stream with `UNAVAILABLE` (D39).
- **Because:**
  - 10k sha512 digests encode to about 1.4 MB, so a chunk stays well under 4 MiB, and a whole snapshot of 2k blobs is one message.
  - 100k digests is 50 times the 2k blobs a node holds in D2's estimate: no honest node reaches it, and one bad node holds at most 100k pairs.
  - A random start spreads the load of a popular blob over its holders; 8 is enough for the fetcher to skip slow or failed peers without a second lookup.
  - A unary call is cancelled and hedged cleanly, which a stream is not.
  - An IP literal needs no DNS on the fetching side and cannot point at a name the node does not own.
  - Withdrawing on a stream's end is D2's liveness signal; taking over on a new stream lets a restarted agent replace its entry before the old connection's keepalive times out.
- **Revisit when:** D33's load test misses a target, or a node legitimately holds more than 100k digests.


## D98: The agent's reflector client (amends D2, D33; amended by D102, D103, D105, D132, D275, D334)

- **Decision:**
  - **Members:** the agent dials `reflector.url` itself, accepting any node of the cluster (`Credentials::client_any`), and reads the node of the certificate that answered. A `Members` answer whose node is not in its own list is ignored, like a failed call: the agent keeps the last list and retries with D33's backoff. The channel is never dialled again behind the agent's back, so every answer comes from the checked connection.
  - **Streams:** one per member, dialled at the member's address and expecting the member's node. Each stream starts with `Hello` and a whole `Snapshot`; so does the answer to a `Resync`, and so does a stream that fell more than 1024 changes behind. Changes made while no stream is up are dropped: the next stream's snapshot carries them. Deltas send removals before additions.
  - **Peer address:** `peer.address`, else the local IP of the first stream that opens, on port 7481 (D36). It stays the same for the agent's life.
  - **Reconnects:** a stream that ran 5 s or more and ended is a drop: the agent refreshes `Members` and waits D33's 0 to 5 s, and its backoff starts again. So is a stream its reflector ended because it stops, however short (D132). A stream that ended sooner, or never opened, is a failed attempt: D33's backoff, 1 s doubling to 60 s with full jitter. `speculaire_reflector_reconnects_total{member}` counts every retry. A failure logs at `info` until the member, or the load balancer, has failed for 60 s, then at `warn`.
  - **Lookup:** to a random member whose stream is up, hedged to a second after 20 ms; the first answer wins, and a failed first call goes to the second at once. Each call gives up after 5 s. With no stream up, the lookup fails and the fetcher goes upstream.
  - **Stop:** the agent closes every stream at shutdown, D39's step 3, so each reflector withdraws it at once.
- **Because:**
  - tonic hides the peer certificate and redials on its own; dialling the TCP and TLS by hand is the only way to know which reflector answered `Members` (D16).
  - A snapshot replaces what the reflector held, so changes queued while disconnected would only be sent again.
  - D33's 0 to 5 s delay is for a reflector restart; a reflector that refuses each stream at once would otherwise get a retry every 2.5 s from each agent.
  - A rollout restarts every reflector, and an agent may start before the reflectors it streams to: failures shorter than 60 s are expected, and D37's default `warn` level is for what needs the operator.
  - D33's target puts the server's lookup p99 at 500 µs; with a LAN round trip, 20 ms is far past the normal answer, so the hedge fires only for a slow or gone member.
- **Revisit when:** D33's load test shows snapshots at reconnect dominate, or the agents' `speculaire_lookup_seconds` p99 exceeds 20 ms without a member down.

## D103: Outages fall through, counted, and a stopping agent sends what it started (amends D39, D98, D100, D102; amended by D177)

- **Decision:**
  - **Counted:** a lookup made while no stream is up asks nobody and counts in `speculaire_lookup_seconds` with `result="no_reflector"`; D102 counted none.
  - **Restart:** a restarted reflector sends no `Resync`: its index starts empty, and each agent's next stream opens with a whole snapshot (D98).
  - **Stop:** the client stops while it waits on the load balancer, instead of after the call's timeouts.
  - **Drain (D39 step 4):** the mirror's and the peer API's listeners close, and each connection is shut down gracefully: an idle one closes at once, a busy one once hyper has flushed its response and closed TLS. The drain waits for the connections, up to `shutdown.drain_timeout`, where it waited for the peer bodies.
  - **Alerts:** `docs/operations.md` § Metrics to alert on adds `no_reflector` lookups, and a share of `miss` that rises while every stream is up.
- **Because:**
  - In an outage every pull falls through. Without the count, the agent's metrics show only the fall-throughs, not their cause; counting it as `error` would mix a reflector that failed with none to ask.
  - A load balancer that hangs held the stop for 5 s to dial and 5 s to call, the half of `TimeoutStopSec` that D39 leaves after the drain.
  - hyper drops a body once it has buffered its end, before it has written it: a drain that waited for bodies let the agent exit with the end of a blob unsent, and the peer's pull went upstream.
- **Measured (M3 step 06):** `e2e/tests/outage.rs` passes on containerd 2.4 and CRI-O 1.37 in 33 s. After a reflector restarts, its lookups find every holder 0.6 to 5.3 s after it is ready: the agents' 0 to 5 s wait after a drop (D33). An agent started with both reflectors down opens its peer API 0.6 to 3.9 s after one is ready, and 9.4 to 9.5 s after its certificate appears (`config.poll_interval`, 10 s). Stopping an agent that serves a 16 MiB layer at 32 Mbit/s takes it out of lookups in 160 to 350 ms, and the unit stops in 3.1 to 3.8 s while the peer's pull completes from it. Before the drain change, that pull went upstream.
- **Revisit when:** a reflector keeps its index across restarts.

## D104: The load scenario is a library under `speculaire-loadgen`, and the reflector bounds what each agent costs it (amends D27, D33, D97; amended by D105, D116, D193, D202, D224, D344, D376)

- **Decision:**
  - **Place:** `apps/loadgen`, the package `speculaire-loadgen`, parses arguments and prints the report (D62). The library `crates/load`, `speculaire-load`, holds the scenario. It makes a test CA with `speculaire-pki`'s `testing` feature, starts the reflector as a child `speculaire agent` with `role = "reflector"` on a fake containerd, and runs one `crates/reflect` client per simulated agent, each with its own node certificate.
  - **Scenario (D33):** 10k agents each hold 2k digests drawn from a pool of 200k, so a digest has about 100 holders. They connect evenly over 30 s. Once the reflector holds every pair, 10 s of warm-up, then a measured minute of 5k lookups/s, each of a random digest by a random agent, and 1k deltas/s, one per digest removed or added. Then the reflector gets SIGTERM and starts again, and the agents' own reconnects refill it.
  - **Measures:** RSS is the largest `VmHWM` in `/proc/<pid>/status` over the reflector's two runs. The lookup p99 is the upper bound of its bucket in `speculaire_reflector_lookup_seconds`, a native histogram scraped as protobuf before and after the measured minute. Resync runs from the restart until the gauges `speculaire_reflector_agents` and `speculaire_reflector_pairs` are back at 10k and 20M. Lookups and deltas must each reach 95 % of their rate. A missed target or rate exits 1, unless `--measure-only`. The Markdown report also gives the CPU count and the open-files limit.
  - **Running:** `just load` runs both musl binaries in the build image, with the open-files limit at 1048576 and local ports from 1024 to 65535. Its arguments go to `speculaire-loadgen`. `load.yml` runs it nightly and on dispatch, whose `args` input it passes on, on `ubuntu-26.04` and `ubuntu-26.04-arm`, and puts the report in the job summary.
  - **What an agent costs the reflector:** a `Snapshot` chunk holds at most 25 digests (`SNAPSHOT_CHUNK`, D97), about 1.8 KB of sha256 text. The API's codec, `crates/reflect/src/codec.rs`, sends each message on its own, from a 1 KiB buffer, and receives into 4 KiB, which two such chunks fit. An agent may send 8 KiB on its stream, and HTTP/2's default of 64 KiB on its connection, before the reflector reads them. The index keys a digest by its bytes, inline (`Key`), made outside its lock; a snapshot costs one map access a digest. Until its last chunk, a snapshot is a bitmap of digest numbers in the agent's entry (`Index::stage`), which the last chunk swaps in (`Index::commit`).
  - **Restart:** a stopping reflector empties its index at once (`Index::close`), before its streams end.
  - **Micro-benchmarks:** gungraun (D344), in `benches/micro.rs` of `crates/reflect` (index lookup in a hundredth of D33's fleet) and of `crates/mirror` (blob hashing, D7). A `bench` feature exposes the private index and hash to them. `just bench-micro` runs them, and `gungraun.yml` on each pull request that changes `crates/`.
  - **Valgrind:** `just valgrind` runs the glibc build of the reflector under 100 agents, in memcheck, where a definite leak fails it, then in DHAT. `deep`'s `valgrind` job runs it on each pull request, informational like `careful` (D76), and keeps DHAT's profiles.
  - **Mutants (D74):** cargo-mutants skips `apps/loadgen/`, flags over `speculaire_load::run`, which the `load` workflow runs, and `crates/reflect/src/bench.rs`, benchmark support. `.cargo/mutants.toml` gives its reason for each load-generator mutant it skips.
- **Because:**
  - D62 leaves binaries only argument parsing. As a library, the scenario also runs small in `apps/speculaire/tests/load.rs`, against the built binary, in every `just check` on Linux.
  - A separate process is what `/proc` measures, with the agent's own config, TLS and metrics; in the generator's process, the agents would count in its RSS.
  - The rate floor: a generator short of CPU sends fewer lookups, and a less loaded reflector answers faster.
  - tonic keeps each stream's receive buffer at its largest message (tonic 0.14.9 `src/codec/decode.rs:223`). With 10k-digest chunks, a 2k-blob snapshot is one 150 KB message whose buffer stays for the stream's life. tonic's encoder also batches ready messages up to 32 KiB (`src/codec/encode.rs:144`), so chunks arrived in full 16 KiB frames and DHAT found each stream's buffer at 64 KiB. With 100-digest chunks, an 8 KiB buffer still doubled to 16 KiB on most streams.
  - hyper's 1 MiB windows (hyper 1.12.0 `src/proto/h2/server.rs:37`) let every reconnecting agent park its whole snapshot in the reflector while the index is busy. 8 KiB is four chunks in flight.
  - After a restart, all 10k agents send their snapshots at once. Staged as sets of keys, 270 KB each, they ran the reflector out of 8 GB.
  - A stopping reflector that withdrew each agent's 2k digests as its stream ended took 16.5 s to exit. The agents it refused meanwhile climbed their failure backoff (D98), and the last one was back 72 s after the restart. Emptied at once, the index lets it exit in 0.3 s, and every agent is back within 17 s.
  - A `Digest` is two heap strings, which each map access reads. Filling 1k agents × 2k digests held the index's lock 1.1 s on an M-series core with `Digest` keys and two accesses a digest, 0.32 s with `Key` and one.
  - Divan over criterion, and DHAT over the `dhat` crate: `docs/research/checkers.md`. Valgrind cannot follow mimalloc in the static musl binary (D46).
- **Measured (M3 step 07):** on GitHub's runners, 4 CPUs, the reflector's peak RSS still misses D33's 1 GiB; every other target is met. On 2026-11-15 the user chose to replace gRPC between agents and reflectors with our own framing, length-prefixed protobuf over the rustls connection, projected at a 593–627 MiB peak (`docs/research/reflector-transport.md`). D105 makes that change and turns the nightly run back on; its run 43694940333 meets every target, at a 494–496 MiB peak.
  - With D46's allocator, runs 43654431900 and 43656035441 of the throwaway branch `m3/07-load-try`: peak 1147–1181 MiB on x86_64 and aarch64, 1083–1104 MiB at the end of the steady phase, lookup p99 28–56 µs, resync 31.8–40.4 s, no failed lookup.
  - With mimalloc's padding off (`-DMI_PADDING=0`), runs 43658675208 and 43659875449: peak 1036 and 1051 MiB on x86_64, 963 and 973 MiB on aarch64, 924–944 MiB at the end of the steady phase, resync 36.9–50.9 s.
  - The peak is the restarted reflector's. Its 10k agents reconnect within 28 s while it fills, on the 4 CPUs the generator also uses, and it holds 40–110 MB more than in the steady phase.
  - Locally, Docker on an M-series Mac with 4 CPUs, aarch64: peak 950–1007 MiB with D46's allocator, 815 MiB with padding off, 842 MiB with mimalloc's non-secure build.
  - DHAT with 1k agents puts the index at about 170 MB for 10k agents, and each connection at about 50 KiB of h2, tonic and rustls buffers. mimalloc's padding, on from `MI_SECURE` 3 (mimalloc v3 `include/mimalloc/types.h:96`), moves each of these power-of-two buffers to the next size class.
  - `just valgrind`, locally on aarch64: memcheck finds no error and no definite leak in either run.
- **Revisit when:** a target is missed. In DHAT's profile, each agent's connection costs the reflector about 50 KiB of h2, tonic and rustls buffers, which outweighs the index (D2). 24 KiB of it are h2's write buffer and its 8 KiB read buffer, which no setting changes (h2 0.4.20 `src/codec/framed_write.rs:67`).

## D105: Agents and reflectors speak length-prefixed protobuf over TLS, not gRPC (amends D2, D13, D97, D98, D104; amended by D117, D183, D219, D328, D330, D372)

- **Decision:**
  - **Wire:** a TLS connection with the ALPN protocol `speculaire-reflect/1` (`frame::ALPN`). Each frame is a 4-byte big-endian length, then that many bytes of one protobuf message: an `AgentMessage` from the agent, a `ReflectorMessage` from the reflector (`crates/reflect/proto/`). There is no gRPC service; `protocol_version` stays 1.
  - **Connections:** `Members` is a connection of its own through the load balancer, closed after the answer. Each member gets one connection per agent, the `Announce` stream: `Hello`, snapshots, deltas, lookups and pings, with `Resync` and `Prewarm` back.
  - **Order:** the reflector handles one frame at a time and writes each reply before it reads the next frame. A `LookupRequest` carries a number that its `LookupResponse` repeats, so the agent finds the lookup an answer is for among those it sent between announcements. `Lookup` and `Members` need no `Hello` first.
  - **Size:** the reader checks a frame's length against 4 MiB before it allocates, then reads it into the connection's buffer, grown as the body arrives (D117, D328). The writer encodes into the connection's write buffer (D330) and refuses a message over the limit.
  - **Liveness:** the agent sends `Ping` every 30 s and the reflector answers `Pong`. Either side closes a connection silent for 40 s.
  - **Refusals:** `Refused{reason, message}`, then TLS `close_notify`. Its `Reason` is D97's limit (`identity`, `version`, `size`, `digests`, `address`, `malformed`), counted as before, or `superseded`, sent to the older connection of a node that opened another, or `stopping`. A frame that does not decode is `malformed`, and so is a lookup of an unparsable digest. A stopping reflector refuses each connection with `stopping` and waits for each, at most 1 s for the farewell (D103).
  - **Crate:** `crates/reflect` reads and writes frames in `frame.rs`, and compiles the messages with `prost-build`. D104's codec and HTTP/2 windows go with gRPC; its 25-digest chunks stay. tonic stays only for `containerd-client` (D13).
- **Because:**
  - Over gRPC, each connection held 54.8 KB of the reflector's heap, against 9.2 KB over a length-prefixed prototype (`docs/research/reflector-transport.md`); at 10k agents, that is the 1 GiB peak D104 missed. Most of it is h2's buffers, which no setting changes (D104).
  - D98 dials TCP and TLS by hand already, so tonic's channel brought only HTTP/2.
  - A lookup waits behind at most one frame's handling, a snapshot chunk of 25 digests (D104). Answering in order needs no writer task or queue per connection; numbered lookups let the agent keep sending them meanwhile.
  - TCP's window bounds what an agent sends before the reflector reads it, as HTTP/2's 8 KiB stream window did.
  - A ping every 30 s and a 40 s silence keep D97's HTTP/2 timings: a gone agent is withdrawn as soon as before.
  - A client of another protocol fails at the TLS handshake on ALPN, not on a garbled frame.
  - No release carries the gRPC API, so this drops no protocol version (D40), and there is no period with both.
- **Measured (M3 step 07):** run 43694940333 of `load.yml`, on GitHub's runners, 4 CPUs, meets every target of D33 on x86_64 and aarch64, with D46's allocator:
  - peak RSS 496 and 494 MiB, against 1147–1181 MiB over gRPC (D104), and 490 and 493 MiB at the end of the steady phase;
  - lookup p99 72.6 and 111.9 µs, resync 45.1 and 43.6 s, 5000 lookups and 1000 deltas a second, no failed lookup;
  - the goal of 256 MiB is still missed: the index holds about 170 MB of it (D104).
- **Revisit when:** a target of D33 is missed, or the reflector sends agents enough unasked messages (D51's `Prewarm`) that they need a queue of their own.

## D117: A frame reader keeps one buffer per connection, up to 1 KiB (amends D105; amended by D328, D330)

- **Decision:** `frame::Reader`, on both ends, reads each frame's body into one buffer, kept between frames and grown to the largest frame read. After a frame over 1 KiB (`frame::KEEP`), it frees the buffer instead.
- **Because:**
  - D107 has a reader keep one read buffer for its connection. D105 allocated each frame's body and dropped it after decoding.
  - The steady frames fit in 1 KiB and reuse the buffer: a lookup, its answer with D97's 8 peers, a delta of a few digests.
  - A snapshot chunk of 25 digests (D104), 1.8 KB, comes only at connect and resync. Kept, it would pin about 2 KiB on each of 10k idle connections; past 1 KiB it is freed, so a connection holds what D105's did. A 4 MiB frame cannot stay pinned either.
- **Measured:**
  - `just bench-micro`, `speculaire-reflect`'s `read` (100 lookups through one reader): 101 allocations and 7.2 KB, against 200 and 14.8 KB; median 3.2 µs, against 4.5 µs.
  - `just load` (D104), locally, 10 CPUs, two runs each: peak RSS 466 and 464 MiB, against 464 and 465 MiB; lookup p99 145 and 56 µs, against 188 and 158 µs. A 4 KiB `KEEP` that kept snapshot chunks peaked at 484 and 485 MiB.
- **Revisit when:** a steady frame grows past 1 KiB, or snapshot chunks grow.

## D132: A stream its reflector ends because it stops is a drop, however short (amends D98)

- **Decision:** a stream that opened and ended with `Refused` and reason `STOPPING` (D105) is a drop whatever it ran: the agent refreshes `Members`, waits D33's 0 to 5 s, and its backoff starts again. A `STOPPING` refusal of a stream that never opened stays a failed attempt.
- **Because:**
  - A reflector sends `STOPPING` only at its own stop (`server.rs` `stopping()`), and a restart is what D33's 0 to 5 s is for (D98).
  - Counted as failed attempts, the short streams of a reflector restarted every few seconds doubled the backoff towards 60 s, and only a stream that ran 5 s reset it. The sparse retries then fell into restarts: on PR #181's run 44007778956 (CRI-O 1.37), the control plane retried the worker's reflector after 9, 18 and 55 s and warned "no stream to the reflector", though that reflector was up most of the time.
  - A reflector that refuses every new stream while it stops still gets D33's backoff, so the drop cannot spin.
- **Measured:** the relay suite, which restarts the worker's agent several times a test, 4 runs each on a local CRI-O 1.36 cluster. Before: the control plane's retries towards the worker reached 58 s, its stream was up 4 to 38 % of each run, and the longest stretch without one was 19 to 66 s. After: retries stayed within 5.3 s except while that reflector was down for 21 s or more, the stream was up 34 to 60 %, and the longest stretch without one was 5 to 41 s.
- **Revisit when:** a reflector sends `STOPPING` for anything other than its own stop.

## D181: A seed's rank is a SHA-256 of the image reference as written and the node identity (amends D51; amended by D329)

- **Decision:**
  - A node's rank for an image is the first 8 bytes, big-endian, of SHA-256 over `image ‖ 0x00 ‖ node identity`. The `prewarm.seeds` highest are the seeds, best first; a tie goes to the smaller node name. `speculaire_reflect::seeds` computes it, and its test pins three cases computed with `shasum`.
  - `image` is the reference exactly as `prewarm.images` writes it, once D60's parse accepts it, with no normalisation: `busybox` and `docker.io/library/busybox:latest` rank apart.
  - The protocol fixes both: changing either is a breaking change (D40).
- **Because:**
  - Members of two versions run side by side during a rolling upgrade (D2); they pick the same seeds only if they hash the same bytes the same way. std's `RandomState` is seeded per process, so it cannot.
  - aws-lc-rs is already in the build (D88). Over 10k nodes, two 8-byte ranks tie with odds near 3·10⁻¹², and the name order settles a tie anyway.
  - Normalising would put a reference parser's version into the protocol; the string as written gives every member the same bytes from the same list.
  - Neither a reference nor a node name holds a 0x00, so the separator keeps `ab`, `c` apart from `a`, `bc`.
- **Measured:** `just bench-micro`, `speculaire-reflect`'s `seed`, 2 seeds among 10k nodes, on an Apple M5: median 459 µs (46 ns a node), one allocation of 48 B, the result.
- **Revisit when:** the choice shows in a reflector's profile at a wave's start.

## D183: A reflector queues what it pushes in one outbox per stream, which drops nothing (amends D105; amended by D285)

- **Decision:**
  - **Outbox:** each `Announce` stream that takes pushes (D184) has one, from its `Hello` on: the latest `PrewarmList` and the images waiting for a `Prewarm`, in the order queued. A newer list replaces the waiting one, and an image queued again while it waits is kept once. With 64 images waiting (`push::LIST_CAP`), a 65th is refused to its caller with `PushError::Full`. Nothing in an outbox is ever dropped, so there is no drop metric.
  - **Handle:** `Reflector::pushes` returns `Pushes`, whose `prewarm` and `list` queue for one node's stream, or fail with `PushError::NoStream`. A node's later stream takes its pushes over, as it takes its entry over (D97).
  - **Loop:** the connection's one task waits for the agent's next frame or a queued push, the frame first when both are ready. After each wake, it writes the frame's reply, if any, then the list, then the images. A reply goes out before anything queued after its request arrived, and a request waits behind at most one outbox. Pushes do not move the 40 s silence deadline, which only the agent's frames do (D105).
  - **Check:** Shuttle explores the loop and the outbox (`server::schedules`, `just shuttle`); a lost wake deadlocks it.
- **Because:**
  - One task and no channel per connection keep D105's memory and its answers in order. Its revisit, unasked messages that need a queue, arrives with M7's pushes.
  - What a reflector pushes is bounded: one list of at most 64 images (`prewarm.images`), and a `Prewarm` of a listed image. 64 images and one list bound an outbox, and the agent only needs a member's latest list.
  - Dropping a `Prewarm` would leave the node cold with no sign of it; a caller told `Full` knows what was not queued.
- **Revisit when:** a reflector pushes anything else, or an outbox's writes show in D33's lookup p99.

## D184: Only a member pushes, to an agent of protocol version 2 (amends D2, D97; amended by D188, D263)

- **Decision:**
  - **Version:** protocol version 2 takes `Prewarm` and `PrewarmList`. A reflector sends them only on a stream whose `Hello` says 2 or later, and still accepts version 1 (D2).
  - **Trust:** the agent takes pushes only on its `Announce` streams, each dialled to a member of the `Members` list expecting the member's node (D98). A push on the `Members` connection is ignored.
  - **Client:** `Client::spawn` takes a channel; each push, parsed into `push::Push` (an image `PullImage` would take, as containerd's CRI plugin parses it, or a list of at most 64), goes to it with the member's node, as `Pushed`. So does the leaving of a member whose node a new `Members` list no longer names (D191). A push that does not parse is logged and dropped, and the stream stays. A full channel holds the stream, lookups' answers included, so the agent reads it at once. The agent's prewarm worker reads it (D188).
- **Because:**
  - A push makes the node pull. Only a member, a control-plane node whose certificate the agent checked (`docs/security.md`), may ask for that.
  - A version 1 agent drops a `Prewarm` and does not know `PrewarmList`. The version tells the reflector whom a push reaches, and queueing nothing for the others costs nothing.
  - Reflectors upgrade first (D40), so a reflector of version 2 meets agents of 1 and 2, and an agent of 2 never meets a reflector of 1.
- **Revisit when:** something other than a member must push, or a third protocol version drops version 1.


## D185: A wave is released in rounds, each once the one before announced the image or `prewarm.seed_timeout` passed (amends D51; amended by D195, D220)

- **Decision:**
  - **Resolution:** a member resolves each `prewarm.images` entry through the *registry config* (D17), its own mirror left out, to the image's platform manifests and their layer digests. An index gives its image manifests, at most 32; a nested index is an error. The member checks each manifest's digest, and nothing else: the agents verify what they pull (D26).
  - **Announced:** an agent has announced an image once it announced every layer of one of its platform manifests. A `Hello` names no platform, so any one counts.
  - **Rounds:** a wave sends `Prewarm` to the seeds (D51, D181) first. Once every agent of the last round announced the image, or `prewarm.seed_timeout` (default `300` s, live) passed since it was sent, the member releases the next round: up to 4 agents for each agent sent the image so far, picked by D181's rank among the agents not sent it yet. With 2 seeds, rounds hold 8, 40, 200 and so on, until every agent streaming was sent it. An agent of a round whose stream closed no longer holds the round. The factor 4 is a constant, not a setting.
  - **Metrics:** `speculaire_reflector_prewarm_rounds_total{release}` counts rounds ended, `announced` or `timeout`; `speculaire_reflector_prewarm_sent_total{stage}` counts `Prewarm`s queued, `seed` or `release` (D34).
- **Because:**
  - A member knows only the image reference; layers are what agents announce (D97), and a platform manifest names the layers one node pulls.
  - A peer that holds a blob serves at most `peer.max_uploads` at once and answers `503` past it, and the pull then falls through to upstream (D102, `crates/mirror/src/fetch.rs:646`). Releasing every agent at once on 2 seeds would send most of them upstream; growing by 4 per holder keeps each holder's load near its upload limit, and reaches 10k nodes in 6 rounds.
  - The rank and the rounds depend only on the stream set and the list, so members with the same stream set send the same `Prewarm`s and an agent drops the copies (D51).
  - A silent seed or round, a node that cannot pull, would otherwise hold the wave forever.
- **Revisit when:** benchmarks show a round of 4 per holder slower than upstream, or holders refusing uploads during a wave.

## D186: A wave starts on a list change, on a moved tag, and a minute after a member starts; a late agent gets released images at once (amends D34, D51)

- **Decision:**
  - **Start:** a new `prewarm.images` entry starts its wave at once. The list a member starts with waits 60 s, so agents reconnect and resync first (D33). The wave's first resolution starts it, and its seeds are picked once some agent streams.
  - **Refresh:** a tag is resolved again every `prewarm.refresh` (default `3600` s, live), with a `HEAD` first; a tag whose platform manifests changed starts a new wave. An entry by digest is never resolved again.
  - **Failures:** a failed resolution is tried again after 10 s, doubled at each failure in a row up to 300 s; the warning log names the reference.
  - **Late agents:** once a wave sent to every agent streaming, an agent whose stream opens later gets its `Prewarm` after its `Hello`. One that opens mid-wave joins a later round. Every stream gets the member's `PrewarmList` after its `Hello` and at each list change. An entry removed from the list is no longer sent.
  - **Metrics:** `speculaire_reflector_prewarm_waves_total{cause}`, `list`, `refresh` or `start`, and `speculaire_reflector_prewarm_resolve_failures_total` (D34). A member reads its waves once a second, and never as it answers a `Lookup` (D107).
- **Because:**
  - Right after a member starts, few agents stream to it, so its seeds would be picked among a few and differ from the other members'.
  - Docker Hub counts manifest `GET`s against its pull limit, and not `HEAD`s; a tag that moved upstream would otherwise stay cold until the list changed.
- **Revisit when:** a list grows past what one resolution a second per entry can follow, or an agent's restart mid-wave shows in upstream pulls.

## D188: An agent pulls what members push through its runtime's CRI, one image at a time, below a disk limit (amends D34, D39, D47, D51, D90, D184; amended by D191, D195, D389)

- **Decision:**
  - **Pull:** the agent pulls a pushed image with CRI `PullImage` on the runtime's socket, the same call on containerd and CRI-O, behind the `Pull` trait a `Node` hands out (D90). The request carries no credentials: a registry that needs them is prewarmed only where the registry config holds them (D17). A pull is cut after 30 minutes.
  - **Drop:** a `Prewarm` of an image `Images` lists, or that is queued, pulling, waiting for a retry, or pulled in the last 60 s, counts `dropped` (D51).
  - **Order:** one pull at a time, in the order the pushes came, ahead of any retry. The worker reads the channel while it pulls, so a push never holds a stream (D184).
  - **Retry:** a failed or skipped pull is tried again after 30 s, doubling up to 10 minutes, while some member's latest `PrewarmList` names the image. A new `PrewarmList` makes those retries due at once and forgets the images no list names, and so does a member's leaving, which drops its list (D191).
  - **Disk:** before each pull, the agent reads the usage of the image filesystem: `statvfs` on the mount point of `ImageFsInfo`'s first entry, asked once, counted as the kubelet counts it. Above `prewarm.max_disk_percent` (default 80, live) the pull is skipped and counts `no_space`, with one warning until a pull goes through. When the usage cannot be read, the agent warns and pulls.
  - **Metric:** `speculaire_prewarm_pulls_total{result}`, `result` one of `ok`, `failed`, `dropped`, `no_space`, each series at zero from startup.
  - **Stop:** the worker stops before the client closes its streams (D39 step 3). The pull in flight is cut, and the runtime cancels it with the call.
- **Because:**
  - `PullImage` is the kubelet's own call, so the image lands where the kubelet looks, through the mirror and the registry config like any other pull.
  - One pull at a time leaves the link and the disk to the pods' own pulls. Pushes come in the order the member's waves reach the agent (D185).
  - The runtime's image list shows a pull only at its next event or relist, up to 60 s later (D121). Without the window, the same image pushed by the second member after the pull would be pulled again.
  - The kubelet's image garbage collection starts at 85 % by default (kubernetes v1.37.0 `pkg/kubelet/apis/config/v1beta1/defaults.go:157`, usage as `pkg/kubelet/images/image_gc_manager.go:392`). Stopping at 80 % keeps prewarm from making it delete images that pods use.
  - CRI-O walks its image store to answer `ImageFsInfo` (cri-o v1.37.2 `server/image_fs_info.go:15`), and the mount point does not move; `statvfs` reads the usage at no cost. containerd's kubelet-facing first entry is its snapshotter's (containerd v2.4.2 `internal/cri/server/images/imagefs_info.go:55`).
  - CRI-O sets no pull progress timeout (cri-o v1.37.2 `pkg/config/config.go:1192`), so a stalled pull would hold the worker; 30 minutes covers a large image on a slow link.
- **Revisit when:** prewarm pulls slow the pods' own pulls, or nodes need a registry credential that only the kubelet holds.

## D191: On containerd, an agent pins what it prewarms, marks the pin, and unpins once no member lists the image (amends D32, D65, D188)

- **Decision:**
  - **Pin:** after a prewarm pull goes through, while some member's latest `PrewarmList` names the image, the agent sets `io.cri-containerd.pinned=pinned` and its own mark `speculaire.prewarm=pinned` on the image's name, with the images service's `Update`. The request carries the image as `Get` returned it, and its field mask names the two labels. A `Prewarm` of an image the node holds pins it too. A name pinned already is left as it is, without the mark.
  - **Unpin:** at each new `PrewarmList`, and when a member leaves the `Members` list, which drops its list, the agent takes both labels off every name it marked that no member's latest list names. At start it reads the marked names from containerd, so a restart forgets no pin. A failed pin or unpin logs a warning; an unpin is tried again at the next list.
  - **Leave:** a pin without the mark, such as the sandbox image's from the CRI config's `pinned_images`, kind's, or an operator's, is never taken off.
  - **Unconfigure:** `speculaire unconfigure` takes off every pin the agent marked and prints `unpinned <image>` for each. A containerd that does not answer leaves the pins, with a note, and the rest goes on (D32).
  - **CRI-O:** the agent pins nothing, and logs it at debug: CRI-O pins only through `pinned_images` in its config (D65).
- **Because:**
  - The kubelet never frees an image the CRI calls pinned (kubernetes v1.37.0 `pkg/kubelet/images/image_gc_manager.go:567-569`). containerd calls an image pinned when one of its names carries the label (v2.4.2 `internal/cri/labels/labels.go:46-49`, `internal/cri/store/image/image.go:178,259`), and reloads a name on its `/images/update` event (`internal/cri/server/events.go:386-388`); v2.3.7 is the same (`events.go:387`).
  - A pull adds the label and never removes it (`internal/cri/server/images/image_pull.go:399-438`), so without the mark the agent cannot tell its pins from the sandbox image's.
  - containerd reads the request's target before the field mask, and crashes on an image without one (v2.4.2 `plugins/services/images/helpers.go:50`): the first e2e run took containerd down. The mask leaves a target a pull moved meanwhile.
  - Pinning only listed images keeps GC's say over everything else: a member's list holds at most 64 images (D187).
  - A list kept after its member left, as when a control-plane node is replaced, would keep its images pinned and retried until the agent restarts. A member whose address alone changed has not left.
- **Measured:** in e2e on containerd 2.4, kind arm64, a list that drops the image unpins it on all 3 nodes 0.54 s after the write; the case takes 2.2 to 2.5 s.
- **Revisit when:** CRI-O gains a pin that does not edit its configuration, or the kubelet frees pinned images.

## D193: Prewarm at scale is checked nightly on a 20-node kind cluster, and at D33's 10k agents by the load scenario (amends D51, D63, D104; amended by D224, D376)

- **Decision:**
  - **Cluster:** `scale.yml` runs the prewarm suite each night on kind with one control plane and 19 workers, containerd 2.4 and the newest Kubernetes, on an amd64 runner. `SPECULAIRE_E2E_WORKERS` (default 2) sets the workers `e2e-up` writes into the kind config, and `SPECULAIRE_E2E_SUITE` the one suite `e2e-test` runs. The reflectors stay on the control plane and the first worker (D94), and the suites read the nodes from the cluster. The other suites and the CRI-O legs keep 3 nodes. The workflow is dispatchable, with `workers` as input.
  - **Load:** `speculaire-loadgen --prewarm` runs D33's scenario against two reflectors of one member set, and starts a wave of one image over the steady phase: it writes the image into `prewarm.images` of both and sends each a `SIGHUP`, their only reload, as `poll_interval` is a day. A local registry serves the image's manifest, of 8 layers. Each simulated agent announces the layers 4 s after its first `Prewarm`, as a pull would. The steady phase lasts until every agent announced them. The report adds three checks, read from the `Prewarm`s the agents received: each reflector's first round is the 2 seeds D181's rank picks, each agent gets one `Prewarm` from each reflector, and no round is larger than 4 per agent sent the image before (D185). The memory and lookup targets apply to the larger of the two reflectors. Only the run of one reflector restarts it and checks the resync target. `load.yml` runs both scenarios on both architectures each night.
  - **Manual:** a real 20-node cluster is checked by hand before a release that changes prewarm, and blocks nothing.
- **Because:**
  - A runner of 4 CPUs and 16 GiB holds 20 kind nodes with room to spare (measured below), so the criterion runs at its own size.
  - Two reflectors share the runner's 4 CPUs with twice the streams, and a restart there resyncs in 62 to 72 s, past D33's 60 s: both restarted took 62.5 s on arm64, the first alone 72.2 s on amd64. The run of one reflector resyncs in 40 to 60 s.
  - A poll would start the wave on each member up to `poll_interval` apart. The later member's rounds, whose agents already hold the image, then come a second apart and run together (a first round of 50 on arm64).
  - A round's `Prewarm`s come together, and the next round only after each agent of it announced, 4 s later at least. A pause of 2 s between two `Prewarm`s of one member tells the rounds apart without the reflectors' metrics.
- **Measured** on `ubuntu-26.04`, 4 CPUs and 16 GiB, Kubernetes 1.37 and containerd 2.4.2: `e2e-up` with 20 nodes, the node image and the suites' build included, took 278 s at 4.3 GiB used and 78 % CPU; the prewarm suite took 144 s at 5.2 GiB and 29 %. The wave at 10k agents took 27 to 28 s in rounds of 2, 8, 40, 200, 1000, 5000 and 3750 on each reflector, on amd64 and arm64 alike; the larger reflector peaked at 462 to 477 MiB, with a lookup p99 of 20 to 86 µs.
- **Revisit when:** the scale run nears its 60 minutes, or a wave at 10k agents misses a D33 target.

## D195: After a prewarm pull, the agent fetches each layer it holds without a blob, so it announces the whole image (amends D185, D188)

- **Decision:**
  - **Fetch:** once a prewarm pull goes through (D188), the agent fetches, peers first (D102), each layer of the pulled platform manifest it does not hold as a blob, before its next prewarm pull. It then announces every layer, so its round ends without waiting for `prewarm.seed_timeout` (D185).
    - **containerd:** from peers through the mirror's fetcher, else, when no peer holds the layer or peers break off midway, from the sources of the registry config with the node's own mirror left out, as the reflector resolves (D185): the mirror has no upstream (D85). The agent writes the blob through containerd's content service, which checks its digest; the manifest's `gc.ref` labels, set by the pull, keep it.
    - **CRI-O:** a blob `GET` to the relay, which asks peers before upstream and keeps the blob in the *blob cache* (D67).
    - The pulled manifest is the reference's digest, else the repository digest the runtime lists for the tag.
  - **Metric:** `speculaire_prewarm_refetched_total` counts the layers fetched so (D34).
  - **Precondition, checked:** CRI-O leaves the gap too, so the agent fetches on both runtimes. c/image asks its storage destination before fetching a blob (cri-o v1.37.2 `vendor/go.podman.io/image/v5/copy/single.go:744`), which reuses a layer it holds by compressed or uncompressed digest (`vendor/go.podman.io/image/v5/storage/storage_dest.go:604-656`); the relay then serves no blob, so the *blob cache* holds none to announce. A layer reaches that state when it came with another image, was pulled before the agent ran, or left the cache by eviction. A removal while the containers run cannot cause it on CRI-O: `DeleteImage` refuses an image in use (`vendor/go.podman.io/storage/store.go:2758-2760`).
- **Because:**
  - A pull fetches no blob for a layer the node already holds unpacked, so the agent has nothing to announce for it. containerd reaches that state on a removal while the image's containers still run: its garbage collector deletes the blobs and keeps the snapshots (v2.4.2 `internal/cri/server/images/image_remove.go:44-77`), and the next pull skips them (`core/unpack/unpacker.go:508-520`).
  - A seed in that state holds its wave back the full 300 s; the gate suite hit it in CI (#269). Seeds are picked by hash (D181), so the reflector cannot avoid such a node.
  - containerd 2.4 can fetch every blob on unpack (`core/unpack/unpacker.go:150-157`, `WithFetchAllContent`), but its CRI plugin does not ask for it.
- **Cost:** such a node downloads layers it already runs, and on containerd keeps each twice, as a blob and as a snapshot. On containerd the agent reaches upstream for a layer no peer holds, as it does for artifacts (D121).
- **Measured (M8):** `e2e/tests/prewarm.rs`, kind with containerd 2.4.2: a seed holding 2 layers of the image without their blobs refetches both, and every node holds the image 1.2 s after the write; before, the wave waited for `prewarm.seed_timeout`. The gate suite's prewarm is back to the 300 s timeout (#269).
- **Revisit when:** a runtime's pull fetches the blob of a layer it holds unpacked.

## D196: Peers prefer holders in their own zone (amends D2, D51, D97, D102; amended by D219, D220, D221, D222, D223, D225)

- **Decision:**
  - **Zone:** each agent learns its zone from the live key `zone` of `[peer]`. `"auto"` (default) reads the `topology.kubernetes.io/zone` label of its own `Node` from the apiserver with the kubelet credentials (D16), again until the label exists; any other string is the zone; `""` means none. The agent sends its zone in `Hello`.
  - **Lookup:** a lookup fills its 8 holders (D97) from the asker's zone first, then from the others. The key `zones` of `[peer]`, `"prefer"` (default) or `"only"`, returns the asker's zone alone with `"only"`, for clusters whose upstream costs less than traffic between zones.
  - **Fetch:** the fetcher (D102) tries same-zone holders first.
  - **Prewarm:** `prewarm.seeds` counts seeds per zone (D51).
  - **Metrics:** peer metrics get a bounded `zone` label, `same` or `other` (D34).
  - **Keys:** both keys join `packaging/config.toml` with the code (D30); until then the docs name them by table, as D60's key test reads only the file's keys.
  - **Precondition:** before building, check that the Node authorizer lets a kubelet certificate read its own `Node`.
- **Because:**
  - Many clusters span zones, and traffic between zones costs more and takes longer: AWS bills about $0.01/GB each way, and a round trip takes about 0.1–0.3 ms within a zone against 0.5–2 ms between zones.
  - Nothing in the swarm knows a node's zone: a lookup answers 8 holders from a random position (D97), and Linux itself has no notion of a zone.
  - A hard split into one swarm per zone sends a zone that lacks a blob to upstream rather than to a peer in the next zone.
- **Cost:** the agent reads from the apiserver, which it never did: a new connection and a trust boundary that `docs/security.md` gains with the code.
- **Revisit when:** the Node authorizer refuses the read, or a zone's holders answer `503` (D24) during a wave.


## D202: The index fits each agent's digest bitmap to its digests (amends D33, D104)

- **Decision:** once a snapshot commits or a delta applies, the index replaces the agent's bitmap of digest numbers by a copy of it (`fitted` in `crates/reflect/src/index.rs`), which allocates no more than its containers hold.
- **Because:** `docs/research/reflector-memory.md` breaks the reflector's peak down by owner. A roaring array container grows by doubling, and an agent's 2k digests sit in 4 containers of about 650 numbers, each with room for 1024: 23 MB of slack at D33's 10k agents, kept for as long as each stream lasts.
- **Measured:** the index's peak heap in `just bench-micro`'s `fill` falls 169.3 → 146.7 MB. `just load` (D46's allocator), x86_64 / aarch64: peak RSS 460 / 453 → 396 / 392 MiB, lookup p99 79 / 94 → 79 / 103 µs, resync 61.1 / 41.5 → 44.1 / 43.3 s (runs 45205713811, 45210322736 of throwaway branches).
- **Cost:** one copy of an agent's bitmap, about 4 KB, a commit and a delta.
- **Revisit when:** `roaring` lets a bitmap shrink in place.

## D206: The reflector's memory goal is 384 MiB (amends D33; amended by D217)

- **Decision:** D33's RSS goal for one reflector at its load is 384 MiB. It was set with D46's secure mimalloc; plain mimalloc (D217) brings the peak to 305–318 MiB. The 1 GiB target is unchanged. The rustls rewrite that drops its per-connection read buffer is done only if the reflector must fit 256 MiB.
- **Because:**
  - `docs/research/reflector-memory.md`: with D202 and D203 the peak is 363–368 MiB, of which about 239 MB is heap. Secure mode costs about 90 MiB of it, rustls's 4 KiB read buffer per connection about 50 MiB, `Key` inline in the index about 16 MB.
  - musl's mallocng reaches 275–279 MiB, but its resync took 91.7 s, beyond D33's 60 s, in one of two runs, and its lookup p99 rose to 158 µs on aarch64.
  - Dropping rustls's buffer needs its unbuffered API or kernel TLS, a large rewrite for about 50 MiB.
  - The user chose 384 MiB on 2026-11-23.
- **Cost:** a reflector at D33's load needs a memory limit above 384 MiB, not 256 MiB.
- **Revisit when:** the reflector must fit 256 MiB, or rustls's buffered API stops keeping a read buffer per connection.

## D219: `Hello` and `Peer` carry the zone, and the protocol stays version 2 (amends D2, D97, D105, D196; amended by D261, D263)

- **Decision:**
  - **Wire:** `Hello` gains `zone` (field 4), the agent's zone, and a `Lookup` answer's `Peer` gains `zone` (field 3), the zone its holder's `Hello` said. An empty string is no zone. `PROTOCOL_VERSION` stays 2: both fields are additive, and no message gains a variant, which a version 2 reflector refuses as malformed (`crates/reflect/src/message.rs`, `Malformed::Empty`).
  - **Zone:** `speculaire_reflect::Zone` holds a Kubernetes label value: 1 to 63 ASCII letters, digits, `-`, `_` and `.`, with a letter or digit at each end. Text becomes a `Zone` once at each boundary (the config, the `Node`, `Hello`, `Peer`); no zone is `Option::None`, never an empty `Zone`. A `Hello` whose zone is neither empty nor a zone is refused with `REASON_MALFORMED` and counted under `reason="malformed"`; an answer's peer with such a zone is dropped.
  - **Key:** `[peer]` `zone` is live: `"auto"` (default), `""` for none, or a zone. A value that is none of them fails the reload, and the previous config stays (D30). Until the agent reads its `Node`, `"auto"` is no zone.
  - **Change:** the agent holds its zone in a `watch` channel that the client reads. A new zone ends each reflector stream at once, and the next stream's `Hello` says it; the index keeps each node's zone with its entry.
- **Because:**
  - prost skips unknown fields, so an agent and a reflector on either side of the change read each other's messages (tested against the previous `reflect.proto`, kept in `crates/reflect/tests/fixtures/`), and reflectors and agents upgrade in any order.
  - A new `Hello` is the one message that says who a stream is (D97), so a new zone reuses it rather than adding a message a version 2 reflector refuses.
  - A zone outside a label value's alphabet is a typo or a hostile agent: refused at the boundary, it never reaches a metric label or a lookup.
- **Cost:** a zone change resends each stream's whole snapshot (D98), as a reconnect does.
- **Revisit when:** zones change often enough that the resent snapshots show in the reflector's load.

## D220: Prewarm picks seeds and runs rounds per zone (amends D51, D185, D196; amended by D226)

- **Decision:**
  - **Seeds:** a wave groups the agents streaming to a member by the zone their `Hello` said (D219); the agents without a zone are one more group. Each group gets `prewarm.seeds` seeds, picked by D181's rank over the group's agents, so the image's upstream pulls grow from `prewarm.seeds` to `prewarm.seeds` × the groups: 3 zones and the default 2 seeds make 6.
  - **Rounds:** each group runs D185's rounds alone. Its next round is up to 4 of its agents per agent of the group already sent the image, released once its own last round announced or after `prewarm.seed_timeout`; a slow zone holds back only itself. The wave ends, and later streams get the `Prewarm` after their `Hello` (D186), once every group sent to all its agents. An agent joining a group that has ended waits until every group has.
  - **Unchanged:** with one group the wave is D185's: `crates/reflect/src/wave.rs` test `without_zones_ten_thousand_agents_get_the_rounds_of_the_load_scenario` keeps D193's 2, 8, 40, 200, 1000, 5000, 3750. `zones = "only"` changes lookups, not prewarm. `speculaire_reflector_prewarm_rounds_total` and `speculaire_reflector_prewarm_sent_total` stay without a zone label (D34), and count each group's rounds.
  - **Where:** each stream's outbox keeps its zone, and a wave reads the zones from the streams once a tick, never from the index (D107). A zone change reopens the stream (D219), so a stream's zone is fixed.
- **Because:**
  - A round crossing zones moves every layer across them once per agent; seeds in each zone pull it from upstream once per zone, and the rest stays in the zone, which is what zones save.
  - Two members with the same streams and zones still pick the same agents (D181), as each group's rank uses only its agents.
- **Cost:** upstream pulls of each prewarmed image grow with the zones: 6, not 2, with 3 zones.
- **Revisit when:** a registry's rate limits make `prewarm.seeds` × zones pulls too many, or an operator asks for seeds shared across zones.

## D221: A lookup reads the asker's zone from the index (amends D97, D196)

- **Decision:**
  - **Lookup:** the index reads the asker's zone from its own entry, never from the request. A lookup answers up to 8 holders (D97) in that zone, then, under `"prefer"`, holders out of it. Each side's walk starts at a holder of that side drawn at random, each as likely, so D97's spread holds within each zone. Agents without a zone form one more zone: under `"only"` they get zone-less holders alone.
  - **Key:** `[peer]` `zones`, `"prefer"` (default) or `"only"`, is live and read by reflectors alone; the agent ignores it. A reload sends it through a `watch` channel, as `prewarm.*` reaches the waves, and the next lookup reads it: no stream reconnects.
  - **Index:** the index numbers each zone and keeps the number in each agent's entry, with a count of nodes per zone; it keeps no bitmap of a zone's nodes. A walk's start draws up to 8 holders among all and keeps the first on its side; when all 8 miss, it counts its side and draws one of it.
  - **Metric:** `speculaire_reflector_zones` gauges the distinct zones of connected agents, zone-less ones excluded.
- **Because:**
  - A start on the walk's side drawn uniformly keeps each holder of a zone first as often; a start drawn among all holders then walked to the side favours the holder after a long run of the other side, as node numbers follow join order.
  - A zone's node bitmap answers `contains` by a binary search in an array container, while the walk already reads each holder's entry, and its zone number with it.
  - `"only"` never sends a peer across zones, and an agent without a zone may sit in any zone.
- **Measured:** `just bench-micro lookup`, 10k agents, aarch64 laptop, median: zone-less 455 ns, 3 zones `"prefer"` 508 ns (1.12×), `"only"` 497 ns (1.09×); with a bitmap per zone, 1.9×. `just load` without zones, before → after: peak RSS 306 → 304 MiB, lookup p99 266 → 290 µs (adjacent buckets of the native histogram), resync 29.8 → 24.5 s.
- **Cost:** a side of few holders among many walks every holder once, under the index lock.
- **Revisit when:** a zone's holders are so rare among many that the walk shows in the lookup p99.

## D222: The fetcher keeps the lookup's order, and peer fetches count by zone (amends D34, D102, D196)

- **Decision:**
  - **Order:** the fetcher asks the holders in the order of the lookup's answer, which puts the asker's zone first (D196), and sorts nothing itself. A holder that fails, answers `503` or `404` gives its turn to the next in that order (D102). Holders still asked when another wins go back behind the holders of their zone not asked yet and ahead of the other zones, so a resume stays in the agent's zone while it can. A lookup takes one member's answer whole (D98), so nothing merges; a reflector that sends no zones keeps its order, as reflectors upgrade first (D40).
  - **Holder:** `speculaire_mirror::fetch::Holder` carries the zone the lookup gave, `zone: Option<Zone>`. `Fetcher::link` takes the agent's zone as D219's `watch` receiver, which each download reads once.
  - **Metrics:** `speculaire_peer_fetches_total` and `speculaire_peer_fetch_seconds` gain `zone`, `same`, `other` or `none`; `none` when the agent or the peer has no zone. The new counter `speculaire_peer_fetch_bytes_total{zone}` counts blob bytes received from peers. Each series is keyed by `result` and `zone`: 15 per metric, and a zone name is never a label (D34). Uploads keep no `zone`: the peer API does not know the asker's zone, and telling it is a peer API change for one metric.
  - **Artifacts:** artifacts fetched from peers go through the same fetcher, in the same order; `speculaire_artifact_fetches_total` gains no label.
- **Because:**
  - The reflector sees both zones and `zones = "only"`, so it owns the order; a second sort on the agent would repeat it.
  - A loser of a hedge was slow once, but a peer in another zone is slow and billed on every byte.
  - `none` keeps agents without a zone out of `other`, so `other` is the traffic zones are meant to cut; bytes, not requests, are what a cloud bills between zones.
- **Cost:** `speculaire-mirror` depends on `speculaire-reflect` for `Zone`, and the fetch series triple.
- **Revisit when:** an operator needs the zone of uploads, or the agent must rank holders by its own answer times over their zone.

## D223: An agent whose zone is `"auto"` reads its own `Node` with the kubelet certificate (amends D16, D196, D212; amended by D291)

- **Decision:**
  - **Server:** `https://$KUBERNETES_SERVICE_HOST:$KUBERNETES_SERVICE_PORT` when both are set, as kubelet sets them in every pod; else `clusters[0].cluster.server` of `/etc/kubernetes/kubelet.conf`, kubeadm's; else none, and the read fails. The server is found again at each read, since kubeadm writes `kubelet.conf` after the node boots.
  - **Read:** `GET /api/v1/nodes/<node>?resourceVersion=0`, `<node>` the kubelet certificate's `system:node:` name, with the kubelet certificate in use as the client certificate and the cluster CA of D16 as root, on the `speculaire-registry` client the hook uses (D212). Each read loads both files again and builds its own client, so a rotated certificate is presented at the next read. Of the answer, only `metadata.labels["topology.kubernetes.io/zone"]` is parsed: missing or empty is no zone.
  - **When:** at start, when the identity first loads, and at each reload that makes `zone` `"auto"`; then every 60 s ±10 % while the label is absent or the read failed; never once a zone is found. A change from a zone to `"auto"` keeps the old zone until a read answers. One task alone writes the zone `watch` of D219: the main loop sends it the key and the identity's node.
  - **Failures:** 403 logs one error per process naming the Node authorizer; any other failure warns once per failing streak; both keep the zone and retry. `speculaire_zone_known` and `speculaire_zone_reads_total{result}` count them.
- **Because:**
  - Every pod gets the service variables, `enableServiceLinks` or not (kubernetes v1.37.3 `pkg/kubelet/kubelet_pods.go:743-751`), and a host agent has the kubeconfig kubeadm writes for its kubelet (`cmd/kubeadm/app/phases/kubelet/kubeletfinalize.go:86-110`), so neither leg needs a token.
  - The Node authorizer lets a node `get` its own `Node` (`plugin/pkg/auth/authorizer/node/node_authorizer.go:427-446`); `resourceVersion=0` is answered from the API server's cache.
  - kubelet sets the label at registration, and nothing moves it while the node runs (`staging/src/k8s.io/api/core/v1/well_known_labels.go:35-37`, NodeRestriction `plugin/pkg/admission/noderestriction/admission.go:664`), so a found zone is never read again.
  - A fresh client per read avoids the shared client's pool keyed by TLS config, which would keep each rotated key for the life of the agent.
- **Cost:** each agent without the label sends the API server one `GET` a minute. The client also trusts the system store, as the hook's does: a server that passes for the API server can only order lookups (D7).
- **Revisit when:** a cluster's API server refuses the read, or the reads show in its load.

## D224: The load scenario runs with agents in 3 zones, and checks each lookup's zone order (amends D33, D104, D193)

- **Decision:**
  - **Zones:** `Scenario::zones` places agent `i` in zone `load-zone-<i mod N>`; 0, D33's default, places none. `speculaire-loadgen --zones N` sets it, and `--zones-only` writes `[peer]` `zones = "only"` into each reflector's config (D221).
  - **Order:** each simulated agent checks every lookup's answer: each holder says its node's zone, and holders of the asker's zone come before the others; under `"only"` no other comes. The report counts the answers out of order, with 0 as target, so one fails the run.
  - **Prewarm:** the wave's checks of D193 read each zone apart (D220): each member's first round in a zone is the 2 seeds D181's rank picks among that zone's agents, and the rounds are reported by member and zone.
  - **Nightly:** `load.yml` runs four scenarios on each architecture: one reflector, and the prewarm wave over two, each without zones and with `--zones 3`. `scale.yml` stays zone-less: no 20-node zoned kind run.
- **Because:**
  - Zones change the reflector's lookup walk (D221) and its wave groups (D220), not the cluster. The load scenario drives both at D33's 10k agents; 20 kind nodes reach neither.
  - A wrong order costs traffic between zones, not a failed pull, so only a check of each answer sees it.
- **Measured:** `load.yml`, amd64 / arm64 (runs 46751880191, 46751901215). One reflector without zones: peak RSS 305 / 307 MiB, lookup p99 67 / 112 µs, resync 34.7 / 44.2 s. In 3 zones, `"prefer"`: 309 / 307 MiB, 103 / 133 µs, 44.0 / 47.9 s; `"only"`: 309 / 308 MiB, 86 / 122 µs, 47.2 / 42.2 s. No answer out of order. The wave over two reflectors took 27.3 to 27.6 s without zones and 22.4 to 23.1 s in 3 zones, each zone in rounds of 2, 8, 40, 200, 1000 and 2084, at a peak of 310 to 314 and 311 to 312 MiB.
- **Cost:** the nightly load takes 8 jobs, not 4.
- **Revisit when:** a zoned reflector misses a D33 target, or a cluster reports a wave whose rounds cross zones.

## D226: Under `"prefer"`, a zone's seed may take a blob from another zone's seed (amends D220, D225)

- **Decision:**
  - **Seeds:** a wave's seeds pull at once, each through its own mirror, which asks peers before upstream (D67). Under `zones = "prefer"`, a seed whose zone holds no copy yet takes a blob from another zone's seed that announced it first, as any pull does (D222). D220's `prewarm.seeds` × zones is the most upstream pulls an image takes, not their number.
  - **Test:** `a_wave_seeds_each_zone` checks that each reflector sends one seed per zone, that each seed's layer came from upstream or from across zones, and that the rest of `west` takes it from its zone, never from upstream.
- **Because:**
  - Main's run 46774197459 failed the test on three CRI-O legs: `west`'s seed pulled from upstream, then `east`'s, sent the image in the same tick, fetched the layer across zones from it. Locally (CRI-O 1.37, aarch64) the old test failed once in 6 runs, the seed's `speculaire_peer_fetch_bytes_total{zone="other"}` going up by the layer's 1 MiB.
  - Keeping a seed off the other zones would cost an upstream pull to save one copy across zones; the zone keeps every later copy.
- **Revisit when:** an operator needs one upstream pull per zone, such as to fill a registry cache in each zone.

## D263: A reflector accepts every protocol version from a floor, 2, so an upgrade may skip minors (amends D2, D40, D184, D197, D219, D239)

- **Decision:**
  - **Floor:** `MIN_PROTOCOL_VERSION` is 2, the version every release from 0.1.0 to 0.1.3 speaks. A reflector accepts every version from the floor to its own `PROTOCOL_VERSION` (`crates/reflect/src/server.rs`, `accepted`) and refuses the others with `REASON_VERSION`. Version 1 was never released: refusing it breaks no one, and every accepted version takes pushes, so the reflector no longer checks the version before it opens a stream's outbox (D184).
  - **Changes:** the protocol changes by new messages and new fields only. A new protocol version keeps the floor; raising it is breaking (D40, D251), as `docs/compatibility.md` says.
  - **Upgrades:** an upgrade may skip minors, reflectors first, then agents (D40). An agent of any release from 0.1.0 on talks to the reflectors and peers of every later one.
  - **Fixtures:** one `reflect.proto` per accepted protocol version, not per release, each the latest release's that speaks it: `crates/reflect/tests/fixtures/previous.proto`, v0.1.3's, for version 2. `message::tests` reads each message an agent and a reflector send from the fixture with this version's messages, and the other way round. A release whose `reflect.proto` changed since the previous one refreshes the fixture after it.
  - **Mixed versions:** `e2e/tests/previous.rs` keeps running the latest release's agent beside the one under test (D239). Once `PREVIOUS` is past 0.2.0, the suite also runs the oldest release a skip upgrade starts from; it is built then.
- **Because:**
  - The user chose upgrades that skip minors, with a protocol floor at version 2 and new fields only, reflectors first (2026-12-06).
  - D2's window, a reflector's own version and the previous one, would refuse an agent two versions behind, so each minor that raised the version would be a stop on the way.
  - A new field or message passes an older reader: prost skips unknown fields (D219), an agent ignores a message it does not know, and a reflector refuses one as malformed only from an agent newer than itself, which reflectors first rules out.
  - Messages of one protocol version differ only by fields added since, which one fixture per version covers; a fixture per release would grow with every release.
- **Cost:** every message and field stays in the protocol while the floor holds: dropping one is a breaking release.
- **Revisit when:** a change cannot be additive, which raises the floor.

## D274: A missed resync gets a second restart, and fails the load run only when both miss (amends D33)

- **Decision:**
  - D33's resync target stays 60 s. When the first restart misses it, `speculaire_load::run` restarts the reflector once more and times that resync too (`report::again`).
  - The run fails on the resync only when both miss. A miss then a meet passes, with a warning in its row of the report, and so in the job summary; the row shows both times either way (`report::resynced`).
- **Because:**
  - The user chose this, option A, on 2026-12-11.
  - Over 23 `load.yml` runs from 2026-11-24 to 2026-12-10, resyncs took 30 to 65 s on x86 and 22 to 62 s on arm. Runs 48592574521 and 48322528851 missed with x86 resyncs of 63 to 65 s, and no code changed between a 45.7 s pass and a 63.4 s miss.
  - Every miss came on a slow runner: the first fill took 32.5 s or more, against about 30.3 s normally. About 98.5% of the agents are back by about 38 s; the last few take up to 25 s more as their reconnect backoff grows (D33).
  - A regression slows every restart, so it still fails the run; noise that slows one restart no longer does.
- **Measured:** `load.yml` on this change (run 48752877798): one reflector met on the first restart on arm, 41.5 s, and in 3 zones on both, 42.7 / 37.6 s, each after a first fill of 30.3 s. x86 without zones drew a slow runner, first fill 37.3 s, and missed twice, 70.4 then 70.8 s: a runner slow all along slows both restarts, and still fails the run.
- **Cost:** a run that misses once takes one more restart and resync, and a regression that adds only a few seconds may pass on a lucky second restart.
- **Revisit when:** both resyncs miss on more than one night in seven, or warnings come in most nights.

## D275: A failed reconnect waits at most 10 s, and a lasting refusal up to a minute (amends D33, D98)

- **Decision:**
  - A failed attempt, to a member or to the load balancer, waits with full jitter below a bound that doubles from 1 s to 10 s (`backoff::CAP`), not to 60 s.
  - A refusal another attempt does not fix keeps D33's 1 s to 60 s (`CallError::lasting`): every `Refused` reason but `stopping` and `superseded`, a reason the agent does not know included.
  - A failure still logs at `warn` once the member, or the load balancer, has failed for 60 s (D98): that counts time, not attempts.
- **Because:**
  - The user chose this, option a, on 2026-12-11.
  - In run 48752877798, x86 without zones, the agents still away after the restart had seen their dials time out against the busy reflector, and waited 39.6 to 54.0 s before asking again: the resync's tail was the backoff's 60 s bound.
  - With waits drawn below 10 s, the agents waiting out an outage reach the reflector back at most at N per 5 s: 2k connections a second at D33's 10k agents, the rate its 0 to 5 s spread already brings to a restarted reflector. While it is down, each tries a member every 5 s on average, not every 30 s, and the kernel refuses each dial.
  - The reflector sheds no load: no connection cap, no `503` or `Retry-After`; it only refuses a stream and names why (D105). A misconfigured fleet, such as agents upgraded before the reflectors (`version`), costs it one try a minute per agent, as before; `unspecified` lasts so that a reason added later, such as one to shed load, slows older agents too.
  - Resetting the backoff when another member answers does nothing for one reflector, whose load balancer is the same reflector.
- **Measured:** `load.yml` on this change, runs 48772239353 and 48775172336: every resync met on its first restart. x86 without zones drew a slow runner in the second, first fill 42.2 s, and resynced in 51.0 s; in run 48752877798, before, one with a first fill of 37.3 s took 70.4 then 70.8 s. The rest took 27.3 to 47.1 s. A resync's time past its first fill, the tail, averaged 7.7 s and at most 12.3 s over the eight resyncs, against 17.1 s and at most 33.1 s over the eight of runs 48641053808 and 48752877798.
- **Cost:** while a reflector stays down, each agent tries it about every 5 s, not 30 s, and after 60 s logs a `warn` at each failure.
- **Revisit when:** the reflector sheds load, which the agents then follow; or a resync of the `load` workflow's x86 job without zones misses 60 s again.

## D285: A reflector's waves start with it, and only tests queue pushes by hand (amends D183)

- **Decision:**
  - `Settings::prewarm` holds the resolver and the plan's receiver; `Reflector::spawn` starts the waves with them. A reflector runs one set of waves for its life.
  - `Pushes` and `Reflector::pushes` are behind the `testing` feature: in production the waves alone queue pushes.
- **Because:** a second set of waves would leave the first's released images to every new stream, and no caller started one. A handle only tests call is API to keep for nothing.
- **Revisit when:** a caller other than the waves pushes to agents.

## D328: A frame reader's buffer grows as the body arrives, past 1 KiB (amends D105, D117)

- **Decision:** at a frame's length, `frame::Reader` reserves the body's size up to 1 KiB (`frame::KEEP`). Past that it reads at most the rest of the body at a time, and grows the buffer only once full, by at most what it holds, ending at the body's size.
- **Because:** the reader reserved and zeroed the whole body at its length: a node could make a reflector, or a member its agents, allocate 4 MiB per connection with 4 bytes and hold it until the 40 s silence. Now a buffer is at most twice the bytes that arrived, past 1 KiB. A frame up to 1 KiB still takes one allocation, and the buffer still ends at the largest frame's size.
- **Revisit when:** a steady frame grows past 1 KiB, and its extra allocations show in `just bench-micro`.

## D329: Seeds are picked by selection over every node's rank, not by sorted insertion (amends D181)

- **Decision:** `seeds` ranks every node into one vector, takes the best `prewarm.seeds` with `select_nth_unstable` and sorts them; when a node repeats among them, it sorts and dedups the whole vector instead. The ranks and their order are D181's.
- **Because:** D181's sorted insertion moved up to `count` ranks per node. A wave's round picks, by this rank, up to 4 agents per agent sent before it (D185), so `count` reaches the node count, and the insertion became quadratic: 7.7 ms for 10k nodes.
- **Cost:** one rank per node, 24 B, is allocated and freed at each pick: 240 KB over 10k nodes, where D181 allocated only the result.
- **Measured:** `just bench-micro`, `speculaire-reflect`'s `seed`, 10k nodes, on an Apple M5: 2 seeds, median 475 µs, against 464 µs; 10k seeds, with the bench changed by hand, 578 µs, against 7.65 ms.
- **Revisit when:** the allocation shows in a reflector's profile at a wave's start.

## D330: A frame writer keeps one buffer per connection, up to 1 KiB, and an agent encodes its digests without copying them (amends D105, D117)

- **Decision:** `frame::Writer`, on both ends, encodes each frame into one buffer, kept between frames as D117 keeps the reader's: exactly the largest frame's size, freed after one over 1 KiB (`frame::KEEP`). An agent builds its `Snapshot` and `Delta` from its own slices of digests instead of a copy of them.
- **Because:** D107 has a hot path reuse its buffers. `frame::write` allocated each frame, and the agent copied each chunk of digests into a `Request` before encoding it.
- **Measured:** `just bench-micro`, `speculaire-reflect`'s `write` (100 answers of 8 peers through one writer), on an Apple M5: 1 allocation and 215 B, against 100 and 21.7 KB; median 9.4 µs, against 10.3 µs.

## D334: A refreshed `Members` list counts only from a node of the last list taken (amends D98)

- **Decision:**
  - **Refresh:** once the agent took a list, a `Members` answer counts only when the node of the certificate that answered is in that list, besides the list it returns (D98). Any other is ignored like a failed call, and the last list stays.
  - **First list:** before the agent took one, a list counts from any node it names, as in D98. Nothing is kept across a restart, so each start takes its first list so.
  - **Cut off:** once the agent's refreshes have found no stream to a member up for 60 s, the last list vouches for nothing, and the first list's rule applies until a stream is up again.
  - **Static list:** the agent does not read its own `reflector.members`; only a reflector does (D2).
- **Because:**
  - D98 trusted a list because a listed reflector gave it, but on refresh "listed" was the answerer's own claim. Whoever steered the load balancer's address and held any node's key could answer a list of itself alone, and the agent dropped its streams to the members for it: every lookup, announcement and push went to that node (D184).
  - A rolling update keeps the other streams up, or brings a restarted member back within D33's 0 to 5 s, so each refresh meets a member of the last list. An answer from a member just added is refused, and the next attempt, at most 10 s later (D275), may reach another.
  - The cut-off makes a list replaced whole recoverable, as a reflector rollout that shares no node with the last list must be: the old members' streams fail, and within 60 s and one retry the agent takes the new list. It opens no more than a restart of the agent opens, and an attacker must first cut the agent off from every member for 60 s.
  - The agent's `reflector.members` would also guard the first list, but a copy a member change left stale would strand the agent until its config changed.
- **Cost:**
  - A list replaced whole leaves the agents without a reflector for up to 70 s.
  - A member removed from the list but still running keeps the agents that stream to it on the old list until it stops.
  - At its start, or once cut off for 60 s, the agent still trusts D98's first list.
- **Revisit when:** the agent reads `reflector.members`, which could then vouch for the first list too.

## D372: A reflector reads frames of at most 64 KiB from an agent (amends D97, D105)

- **Decision:** (the user, 2026-12-24) a reflector refuses an agent's message over 64 KiB (`frame::AGENT_LIMIT`) with `size`, from its length alone. An agent still reads frames of up to 4 MiB from a reflector.
- **Because:**
  - The largest message an agent sends, in every release since v0.1.0, is a chunk of 25 sha512 digests, 3.4 KB: 64 KiB is 19 times that.
  - An empty digest is 2 bytes on the wire and a 24-byte `String` once decoded: at 4 MiB, one frame of one node became 50 MB, and each connection could hold 4 MiB of an unfinished frame for 40 s, against D206's goal of 384 MiB. At 64 KiB a decode stays under 1 MB.
- **Cost:** a release that raises `SNAPSHOT_CHUNK` must stay under the limit of the reflectors it meets; a test keeps a chunk under an eighth of it.
- **Revisit when:** an agent must send a message over 8 KiB.

## D389: An agent queues at most 256 pushed images (amends D188)

- **Decision:** the prewarm worker keeps at most 256 pushed images waiting for their pull, four times the 64 of a `PrewarmList` (D183). A `Prewarm` that comes while 256 wait counts `dropped`, as one of an image listed or in flight does (D188), and is not retried: it comes again with the image's next wave, or when the agent's stream to a member opens again (D186).
- **Because:** the worker reads the channel while a pull runs, for up to 30 minutes, so that a push never holds a stream (D184, D188), and its queue had no bound: a member, or whoever holds a control-plane node's key, could grow the memory of every agent without end, each push also scanning the whole queue, until the kernel killed the agent and with it the node's gate (review of 2026-12-26, `the_queue_is_bounded_and_a_push_past_it_is_dropped`). `docs/security.md` accepts that a member makes every agent pull, at the cost of link and disk; it did not accept memory. Members push the images of their `prewarm.images`, at most 64 each and the same on every member but during a change of it, so 256 is not met.
- **Cost:** an agent that 256 images wait on loses the pushes past them until the image's next wave or its next stream (D186).
- **Revisit when:** `LIST_CAP` grows, or a cluster's members hold more than four different lists at once.
