# Metrics

Every metric speculaire exports; a new one is listed in the change that builds it (D229). `Runtime` names the runtime whose agents emit it: `both`, `containerd` or `CRI-O`. Tests fail when the rows and the metrics the code describes disagree, when `/metrics` holds a metric missing here or not for its runtime, and when the end-to-end suites of a leg never emit a row for its runtime (D34, D109, D182). Every histogram is native, so it appears only in the protobuf exposition. Labels hold only the values listed here. Alerts: [`operations.md` § Metrics to alert on](operations.md#metrics-to-alert-on).

## Mirror

| Metric | Type | Labels | Runtime | Meaning |
|---|---|---|---|---|
| `speculaire_mirror_requests_total` | counter | `kind` = `manifest`\|`blob`\|`referrers`; `result` = `served`\|`fall_through`\|`refused`\|`error` | both | Requests from the runtime to the local mirror; `refused` is upstream's refusal the CRI-O relay passed on, a 429 or a 502 (D129) |
| `speculaire_mirror_bytes_total` | counter | `source` = `local`\|`peer`\|`upstream` | both | Blob bytes served to the runtime (D100); `upstream` stays 0 on containerd (D66) |
| `speculaire_blob_cache_bytes` | gauge | — | CRI-O | Size of the *blob cache* (D67) |
| `speculaire_blob_cache_evictions_total` | counter | — | CRI-O | Blobs evicted from the *blob cache* above `blob_cache.max_size` (D67) |
| `speculaire_relay_known_digests` | gauge | — | CRI-O | Digests the relay remembers serving below a manifest, each with the repositories it served them for (D66); cleared at 200 000 pairs of digest and repository, a few hundred bytes a digest (D273, D384) |
| `speculaire_mirror_first_byte_seconds` | histogram | `kind`; `source` = `local`\|`peer`\|`upstream`\|`fall_through` | both | Time from request to the response head: of an answer, by where its bytes come from, or of a 404, 429 or 502 (`fall_through`, errors and refusals included). On containerd, `peer` ends at the first peer's head, the body streaming after it (D244) |
| `speculaire_mirror_body_seconds` | histogram | `kind`; `source` = `local`\|`peer`\|`upstream` | both | Time from request to the last byte of a body sent whole; a body cut off is not recorded |

## Peers

| Metric | Type | Labels | Runtime | Meaning |
|---|---|---|---|---|
| `speculaire_peer_fetches_total` | counter | `result` = `ok`\|`digest_mismatch`\|`busy`\|`timeout`\|`error`; `zone` = `same`\|`other`\|`none` | both | Requests to other agents, each counted when it ends: `ok` and `digest_mismatch` once per whole body, the others per peer that failed; `error` includes a refused certificate, a `404`, and a body dropped before its end, by a client that hung up or content larger than wanted, `timeout` a stall: silence for `peer.stall_timeout`, or less than 64 KiB in one (D7, D24, D52, D73, D102, D306). `zone` compares the peer's zone with the agent's: `none` when either has none (D222) |
| `speculaire_peer_fetch_seconds` | histogram | `result` and `zone`, as `speculaire_peer_fetches_total` | both | Time from the start of a request to another agent to the end its `result` names: the whole body checked for `ok` and `digest_mismatch`, the failure for the others |
| `speculaire_peer_fetch_bytes_total` | counter | `zone`, as `speculaire_peer_fetches_total` | both | Blob bytes received from other agents, a body that failed or did not match included. The share fetched across zones: `sum(rate(speculaire_peer_fetch_bytes_total{zone="other"}[5m])) / sum(rate(speculaire_peer_fetch_bytes_total[5m]))` (D222) |
| `speculaire_peer_hedges_total` | counter | — | both | Requests to a further peer started because the first were slow to answer (D102) |
| `speculaire_tag_lookups_total` | counter | `result` = `peer`\|`miss` | both | Tags the mirror asked peers for: `peer` when a holder sent a manifest, `miss` when none did and the request fell through to upstream; not counted while `mirror.resolve_tags` is off (D123) |
| `speculaire_tag_conflicts_total` | counter | — | both | Tags two peers resolved to different manifests; the first answer is served (D123) |
| `speculaire_tag_unconfirmed_total` | counter | `reason` = `other_digest`\|`no_digest` | both | Tags peers resolved that the mirror did not serve, as the `HEAD` of `speculaire_mirror_clearances_total{result="open"}` names another digest in `Docker-Content-Digest` (`other_digest`: a tag moved upstream, or a peer that lies) or no valid one (`no_digest`); the runtime resolves them upstream. None while `mirror.check_access` is off (D331) |
| `speculaire_mirror_clearances_total` | counter | `result` = `open`\|`closed`\|`absent`\|`failed` | both | Checks that upstream gives the node a manifest it or a peer holds, one `HEAD` per reference every 5 min at most: `open` a `200`, served; `closed` a `401` or `403`, `absent` a `404`, not served; `failed` no answer or another status, served only if the last check was `open`. On CRI-O only for a tag peers resolve; none while `mirror.check_access` is off (D298, D310) |
| `speculaire_peer_uploads_total` | counter | `result` = `served`\|`busy` | both | Requests to the peer API that found what they named, every referrers list included; `busy` answered `503`, at `peer.max_uploads` or while the agent stops (D24, D39, D100, D124) |
| `speculaire_peer_uploads_in_flight` | gauge | — | both | Blob bodies now being sent, which `peer.max_uploads` caps (D24) |
| `speculaire_peer_upload_bytes_total` | counter | — | both | Blob bytes sent to other agents |
| `speculaire_peer_upload_seconds` | histogram | — | both | Time from a peer's request to the last byte of a blob body sent whole, ranges included |
| `speculaire_p2p_enabled` | gauge | — | both | 1 while the kubelet certificate and the cluster CA are loaded and the certificate has not expired, 0 otherwise (D16, D95) |
| `speculaire_identity_expiry_timestamp_seconds` | gauge | — | both | When the kubelet certificate in use expires, as a Unix time; absent until one is loaded (D95) |
| `speculaire_zone_known` | gauge | — | both | 1 while the node has a zone, from `peer.zone` or its `Node`'s label, 0 otherwise (D196, D223) |
| `speculaire_zone_reads_total` | counter | `result` = `found`\|`absent`\|`denied`\|`error` | both | Reads of the node's `Node` for its zone label while `peer.zone` is "auto": `absent` when the `Node` has none, `denied` when the API server answers 403 (D196, D223) |

## Reflector client (every agent)

| Metric | Type | Labels | Runtime | Meaning |
|---|---|---|---|---|
| `speculaire_reflector_connected` | gauge | `member` | both | 1 while the `Announce` stream to that reflector is up; a member that left the list stays at 0 until restart |
| `speculaire_reflector_reconnects_total` | counter | `member` | both | Stream reconnects (D33) |
| `speculaire_lookup_seconds` | histogram | `result` = `hit`\|`miss`\|`error`\|`no_reflector` | both | `Lookup` latency seen by the agent, hedge included; `miss` named no holder, `error` failed at every member asked, `no_reflector` asked nobody as no stream was up (D102, D103) |
| `speculaire_prewarm_pulls_total` | counter | `result` = `ok`\|`failed`\|`dropped`\|`no_space` | both | Images members pushed to prewarm: pulled, failed, dropped as listed, in flight or past the 256 queued (D389), or skipped while the image filesystem is over `prewarm.max_disk_percent` (D188) |
| `speculaire_prewarm_refetched_total` | counter | — | both | Layers of a prewarmed image the agent held without a blob, fetched so that it announces them (D195) |

## Reflector server (`role = "reflector"`)

| Metric | Type | Labels | Runtime | Meaning |
|---|---|---|---|---|
| `speculaire_reflector_agents` | gauge | — | both | Connected agents |
| `speculaire_reflector_digests` | gauge | — | both | Distinct digests in the index |
| `speculaire_reflector_pairs` | gauge | — | both | (digest, node) pairs in the index |
| `speculaire_reflector_zones` | gauge | — | both | Distinct zones of the connected agents; the agents without a zone count for none (D221) |
| `speculaire_reflector_lookup_seconds` | histogram | — | both | Server-side `Lookup` latency (D33 target: p99 at most 500 µs) |
| `speculaire_reflector_resync_seconds` | histogram | — | both | Time from accepting an agent's connection to holding its first snapshot, once per connection; after a restart, its largest sample is the refill (D103, D104) |
| `speculaire_reflector_announce_rejected_total` | counter | `reason` = `identity`\|`version`\|`address`\|`size`\|`digests`\|`malformed` | both | Refused `Announce` streams (D2, D16, D97); `docs/operations.md` § Reflector refusals |
| `speculaire_reflector_prewarm_sent_total` | counter | `stage` = `seed`\|`release` | both | `Prewarm`s queued: to a wave's seeds, or to a later round or an agent whose stream opened after its wave (D185, D186) |
| `speculaire_reflector_prewarm_rounds_total` | counter | `release` = `announced`\|`timeout` | both | Rounds of a wave ended: every agent of the round announced the image, or `prewarm.seed_timeout` passed (D185); `docs/operations.md` § Prewarm |
| `speculaire_reflector_prewarm_waves_total` | counter | `cause` = `list`\|`refresh`\|`start` | both | Waves started: a new `prewarm.images` entry, a tag whose platform manifests changed, or the list the reflector started with (D186) |
| `speculaire_reflector_prewarm_resolve_failures_total` | counter | — | both | Failed resolutions of a `prewarm.images` entry, each tried again later (D186); `docs/operations.md` § Prewarm |

## Verification

| Metric | Type | Labels | Runtime | Meaning |
|---|---|---|---|---|
| `speculaire_verifications_total` | counter | `result` = `allow`\|`rejected`\|`unverifiable`; `trigger` = `manifest`\|`event`\|`synchronize`\|`gate_miss`\|`reverify` | both | Completed verifications (D20, D22); `manifest` is the first of a root a fetch through the mirror made (D152), `event` follows any other discovery or a retry (D151); `gate_miss` the first of a root a container needed before a list named it, or before its listing's discovery reached it (D172, D174); `synchronize` the first of a root a container of NRI `Synchronize` runs before a list named it, as the list waits for those at start (D175); `reverify` follows a policy or trust-root change (D21) |
| `speculaire_verification_seconds` | histogram | — | both | Time from trigger to verdict |
| `speculaire_verdicts` | gauge | `state` = `allow`\|`rejected`\|`unverifiable`\|`pending` | both | Verdicts in memory, one per key (D151) |
| `speculaire_artifact_fetches_total` | counter | `source` = `peer`\|`upstream`; `upstream`; `result` = `ok`\|`not_found`\|`digest_mismatch`\|`rate_limited`\|`error` | both | Artifact requests by outcome, one per request (D38, D121); `rate_limited` is a `429`, or a `503` with `Retry-After` (D128); `upstream` is a host with a `hosts.toml` directory, on CRI-O a `[[registry]]` table, else `other`, and empty for peer fetches (D50, D121); a peer fetch is one per manifest or blob asked of peers, `not_found` when none gave it, and a mismatch counts in `speculaire_peer_fetches_total` (D52, D126) |
| `speculaire_artifact_store_bytes` | gauge | — | both | Size of the *artifact store* |
| `speculaire_artifact_store_loads_total` | counter | `result` = `loaded`\|`discarded` | both | Starts that found the *artifact store*, one per start; `discarded` when its `VERSION` names a format this version does not know, from a later one, and the store is emptied (D262) |
| `speculaire_trust_root_expiry_timestamp_seconds` | gauge | — | both | When the trust root in use stops verifying, as a Unix time: the first expiry of its TUF metadata, or of a pinned root the latest end of its keys; 0 while none is held, `+Inf` for a pinned root whose keys have no end (D143) |
| `speculaire_cache_loads_total` | counter | `result` = `loaded`\|`discarded` | both | Loads of `verify.cache`, `/run/speculaire/cache.bin`, at startup, one per start that finds the file; `discarded` when it cannot be read or fails its checks, and the agent starts with no verdicts (D31, D165, D176) |

## Gate

| Metric | Type | Labels | Runtime | Meaning |
|---|---|---|---|---|
| `speculaire_gate_total` | counter | `mode` = `audit`\|`enforce`; `result` = `allow`\|`rejected`\|`unverifiable`\|`pending`\|`unmatched`\|`exempt`\|`overloaded`; `stale` = `true`\|`false` | both | Gate decisions (D18, D21, D23, D172): `pending` when no verdict came within `gate.wait`, `overloaded` when the gate held 256 requests already; `stale` marks a verdict kept before a policy or trust-root change, or a rejection kept before a new name of the image or a restart, and served while re-verified, up to `verify.stale_max` (D21, D393) |
| `speculaire_gate_seconds` | histogram | `path` = `nri`\|`annotation`\|`image_id` | both | `CreateContainer` handling time, waits included (target: p99 under 5 ms on a cached verdict, D172, D189) |
| `speculaire_identity_path` | gauge | `path` = `nri`\|`annotation`\|`image_id` | both | 1 for the image-identity path in use, set at NRI's `Configure`, and 0 for the one it replaces: `nri` on containerd from 2.4, `annotation` below, `image_id` on CRI-O (D15, D169, D170, D242) |
| `speculaire_nri_connected` | gauge | — | both | 1 while registered with the runtime's NRI: from its `Configure` until the connection ends (D41, D64, D168) |

## Process

| Metric | Type | Labels | Runtime | Meaning |
|---|---|---|---|---|
| `speculaire_build_info` | gauge | `version`, `runtime` = `containerd`\|`cri-o`, `runtime_version`, `nri_version` | both | 1 for the versions in use, from NRI's first `Configure`; a series a later `Configure` replaced is 0 (D68, D168); `nri_version` is what the runtime announces, nothing on CRI-O 1.35 and 1.36 (D357) |
| `speculaire_runtime_alive_tasks` | gauge | — | both | Tasks alive in the agent's async runtime, read at each scrape |
| `speculaire_runtime_global_queue_depth` | gauge | — | both | Tasks waiting in the async runtime's global queue, read at each scrape: above zero for long, the workers cannot keep up |
| `speculaire_allocator_committed_bytes` | gauge | — | both | Memory mimalloc committed to the heap, read at each scrape: its live blocks and the freed ones it keeps, resident or not; not thread stacks nor what C libraries allocate. Released builds only, whose allocator is mimalloc (D46, D273) |
| `speculaire_allocator_live_bytes` | gauge | — | both | The part of `speculaire_allocator_committed_bytes` in use, read at each scrape; the rest is freed memory the allocator keeps, or pages not filled yet. Off by up to about 1 MiB on an agent and 3% on a loaded reflector, as each thread reports now and then: read its trend. Released builds only (D397) |
| `speculaire_panics_total` | counter | — | both | Panics in any thread of the agent, each logged at error; the task that panicked is gone (D296) |
| `speculaire_config_reload_failures_total` | counter | — | both | Reloads rejected, of the agent's config or of the node's registry config, which the previous one then serves, and registry config reloads that left a credential, certificate or key file out, once per reload, and reads of the kubelet certificate or the cluster CA that failed, once per file (D30, D91, D92, D95, D154) |

Memory, CPU and file descriptors come from node-exporter and systemd (D34); the async runtime's tasks and the allocator's memory, which they cannot see, come from the agent (D116, D273).
