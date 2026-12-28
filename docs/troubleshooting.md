# Troubleshooting

Find what you see below; each row gives a check that tells one cause from the others, the fix, and where the detail lives, mostly [`operations.md`](operations.md).

The checks read four things:

- **Logs:** `journalctl -u speculaire` on a unit's node, `kubectl logs --namespace <namespace> <pod>` with the chart. The default `log.filter` is `warn`; a message this page marks `info` needs `log.filter = "info"` and a reload (D37). Logs quoted here are the message; the fields beside it name the file, host, image or node.
- **Metrics:** `curl -s http://<node>:7482/metrics` on the node gives the counters and gauges ([`quickstart.md` § 3](quickstart.md#3-check-the-agents) reads them through the API server). Histograms come only over protobuf, to Prometheus ([`operations.md` § Metrics to alert on](operations.md#metrics-to-alert-on)); [the metrics reference](metrics.md) defines each one.
- **`speculaire check-config`:** the config, the policy and the node, checked as the agent checks them at start; exit 1 names each problem (D86, D248).
- **`speculaire verify <name>@<digest>`:** an image's verdict and the reason of each check, asked of upstream, never of a peer (D156).

## Pods stuck in `ContainerCreating`

| Check | Cause | Fix |
|---|---|---|
| The node's CNI pod is in `CreateContainerError` with a [rejection reason](operations.md#rejection-reasons), or `required plugin "speculaire" not present` | The gate refuses the CNI's container, so new pods get no network | As in [Containers rejected that should start](#containers-rejected-that-should-start); while the agent is down, [`operations.md` § Break glass](operations.md#break-glass-containers-do-not-start) |
| `kubectl describe pod` shows `Pulling image` and no `Pulled`; `speculaire_peer_fetches_total{result="timeout"}` rises | Peers stall; each body resumes from the next holder after `peer.stall_timeout` (D102) | See [Pulls slower than without speculaire](#pulls-slower-than-without-speculaire) |
| On CRI-O, the warning `a registry does not answer the relay` | The relay reaches no endpoint of the registry; CRI-O waits on it, then pulls from the registry itself (D66) | Fix the node's network or `registries.conf` ([`operations.md` § The relay on CRI-O](operations.md#the-relay-on-cri-o)) |
| On CRI-O, the warning `upstream limits the relay: CRI-O gets a 429` | The registry limits the node's address; CRI-O waits out `Retry-After` up to 5 times (D129) | Add registry credentials, or a pull-through cache |

## Containers rejected that should start

Under `enforce`, `kubectl describe pod` shows the gate's reason under `CreateContainerError`; [`operations.md` § Rejection reasons](operations.md#rejection-reasons) gives each one's meaning and action. The audit `gate` event names the policies matched ([`operations.md` § Audit events](operations.md#audit-events)).

| Check | Cause | Fix |
|---|---|---|
| `required plugin "speculaire" not present` | The agent is down while the runtime requires it | [`operations.md` § Break glass](operations.md#break-glass-containers-do-not-start), step 2; then [The agent does not start](#the-agent-does-not-start) |
| `plugin 50-speculaire failed to handle CreateContainer request` | The agent did not answer within NRI's request timeout (D198, D254) | kubelet retries; if it persists, read the agent's log for a stalled or restarting agent, and `speculaire_gate_seconds` |
| `verification pending`, again and again | The verdict is not ready within `gate.wait`; `speculaire_verdicts{state="pending"}` counts the images waiting | `speculaire verify` the image: an `unverifiable` result names what is missing (see [`verify` says unverifiable](#verify-says-unverifiable)) |
| `unmatched` | No policy matches the image's names, and `gate.unmatched = "deny"` (D23) | Add a policy whose glob matches the name in the pod spec ([`policy.md`](policy.md)), or exempt the image |
| `rejected: …` | A signature, attestation or SBOM check failed: final for this policy and trust root (D20) | `speculaire verify` the image for each check's reason, then fix the image or the policy |
| `unverifiable: …` | Artifacts or the trust root could not be obtained, or the image identity could not be read; retried (D151) | As the reason's row says; [`verify` says unverifiable](#verify-says-unverifiable) |
| Many pods at once | The policy or the trust root changed for the worse, or the agent lost upstream | `gate.mode = "audit"` and a reload while you look ([`operations.md` § Break glass](operations.md#break-glass-containers-do-not-start), step 1) |

## Containers start that should be rejected

The audit `gate` event of the container says why it was allowed: set `audit.enabled = true` and read its `mode`, `result`, `exemption` and `stale` fields ([`operations.md` § Audit events](operations.md#audit-events)).

| Check | Cause | Fix |
|---|---|---|
| `mode` is `audit` | `audit` allows every container and logs what `enforce` would do (D47) | Turn on `enforce` ([`operations.md` § Before turning on `enforce`](operations.md#before-turning-on-enforce)) |
| `result` is `exempt`, `exemption` names `namespace` or `image` | `gate.exempt` matches the pod's namespace or every name of its image (D18, D179) | Narrow `gate.exempt` |
| `result` is `unmatched` | No policy matches, and `gate.unmatched = "allow"` (D23) | Add a policy, or set `gate.unmatched = "deny"` |
| `result` is `allow`, `stale` is `true` | A policy or trust-root change is being applied: the previous verdict serves until the image is verified again, for up to `verify.stale_max` (D21, D154) | Wait for `trigger="reverify"` in `speculaire_verifications_total`, or lower `verify.stale_max` |
| `result` is `allow` and `speculaire verify` allows the image | The policy accepts this signer: a `subjectRegExp` or a glob broader than meant | Narrow the policy ([`policy.md`](policy.md)) |
| No `gate` event for the container | The runtime did not ask the gate: the agent was down without `required_plugins`, the pod carries the tolerate annotation, or the container was created before the gate registered. The runtime's log says `closing plugin 50-speculaire` when it started a container ungated (D180, D254) | Require the plugin and limit the annotation ([`operations.md` § Before turning on `enforce`](operations.md#before-turning-on-enforce), steps 3 and 5); the warning `a container running since before the gate registered has a verdict that does not allow it` names the ones already running (D175) |
| `speculaire_identity_path{path="annotation"}` is 1 | containerd 2.3 names no image to NRI: an image retagged after the pull, to the same layers with another config, passes as the old one (D15, D242) | Upgrade containerd to 2.4 |

## Pulls not served by peers

On the pulling node, `speculaire_mirror_bytes_total{source="peer"}` stays flat while the pull's bytes count under `local` or `upstream`, or not at all.

| Check | Cause | Fix |
|---|---|---|
| `speculaire_mirror_requests_total` stays 0 while the node pulls | The runtime does not ask the mirror: `configure` has not run since `config_path` changed, an edit removed the mirror entry from a `hosts.toml`, or on CRI-O a later drop-in overrides speculaire's (D66, D82) | `speculaire check-config` names each file; run `speculaire configure` again ([`install.md` § The node's runtime](install.md#the-nodes-runtime)) |
| `speculaire_p2p_enabled` is 0 | No usable kubelet certificate or cluster CA: P2P is off (D16, D95) | The info log names an absent file, the error log a bad one; fix `identity.certificate` or `identity.ca` |
| `speculaire_reflector_connected` is 0 for every `member`; the warning `no stream to the reflector` | The agent reaches no reflector, so every lookup is `no_reflector` (D103). It waits at most 10 s between attempts, plus up to 5 s for a dial, so a stream comes back within about 15 s of its reflector (D275) | Check `reflector.url` and `reflector.members` ([`configuration.md` § Reflectors](configuration.md#reflectors)) and the reflectors' port; on the reflector, its `/readyz` |
| `speculaire_reflector_announce_rejected_total{reason}` rises on a reflector; its warning `announce stream refused` names the node | The reflector refuses the agent's stream: `identity`, `version`, `address`, `size`, `digests` or `malformed` | [`operations.md` § Reflector refusals](operations.md#reflector-refusals) |
| `speculaire_lookup_seconds{result="miss"}` rises while the streams are up | The reflectors know no holder: the image is new to the cluster, or its holders do not announce it | Pull it once more on another node; check the holders' `speculaire_p2p_enabled` |
| `speculaire_peer_fetches_total{result="error"}` rises; the error log `cannot listen on the peer address; trying again` on the holder, whose `/readyz` answers 503 | The holders refuse or cannot serve: a certificate refused, a blob gone (`404`), or no peer API | Fix `peer.address` on the holder, or its port in the firewall ([`configuration.md` § P2P and zones](configuration.md#p2p-and-zones)) |
| `speculaire_peer_fetches_total{result="digest_mismatch"}` rises; the warning `a peer sent content that is not its digest` | A peer sent wrong bytes and is denied for `peer.deny_ttl` (D52) | [`operations.md` § Metrics to alert on](operations.md#metrics-to-alert-on) |
| A pull by tag goes upstream | `mirror.resolve_tags = false`, or the node's `hosts.toml` lacks `resolve` from an earlier release (D82, D123) | [`operations.md` § Tags from peers](operations.md#tags-from-peers) |
| The warning `no peer sent the blob right after its head was sent: the pull goes upstream` | The peers of that blob failed mid-body; the mirror sends it upstream for 60 s (D244) | [`operations.md` § Blobs from peers on containerd](operations.md#blobs-from-peers-on-containerd) |

## Pulls slower than without speculaire

Set `log.timings = true` with `log.filter = "debug"` to see where a pull spends its time, span by span, or send the spans to a collector ([`operations.md` § Logs and audit](operations.md#logs-and-audit), [§ Tracing](operations.md#tracing)).

| Check | Cause | Fix |
|---|---|---|
| `speculaire_lookup_seconds` high; on the reflector, `speculaire_reflector_lookup_seconds` low | The network to the reflectors is slow, or a member is down and each lookup waits for the next | Remove the dead member from `reflector.members`; `speculaire_reflector_connected` names it |
| `speculaire_peer_uploads_total{result="busy"}` rises on the holders; `speculaire_peer_fetches_total{result="busy"}` on the puller | Holders are at `peer.max_uploads` and answer `503` (D24) | Raise `peer.max_uploads`, or prewarm the image so more nodes hold it ([`operations.md` § Prewarm](operations.md#prewarm)) |
| `speculaire_peer_fetches_total{result="timeout"}` or `speculaire_peer_hedges_total` rises | Peers stall past `peer.stall_timeout`, or answer slower than the hedge delay (D102) | Find the slow holders by the `peer fetch` span's `peer` field |
| `speculaire_peer_fetch_bytes_total{zone="other"}` is a large share | Pulls cross zones (D222) | Set each node's zone (`peer.zone` or the `topology.kubernetes.io/zone` label) and keep `peer.zones = "prefer"` |
| `speculaire_mirror_first_byte_seconds{source="fall_through"}` high | Pulls wait on the lookup or the peers before going upstream | As the rows above |
| On CRI-O, `speculaire_blob_cache_evictions_total` rises | Every pull goes through the relay, and the blob cache evicts what peers would ask for (D67) | Raise `blob_cache.max_size` |

D35 measures pulls against Spegel before each minor; a slower pull than the last release is a bug to report.

## The agent does not start

The unit fails, or the pod restarts. `speculaire check-config` prints one line per problem, as the agent's log does: [`operations.md` § Startup refusals](operations.md#startup-refusals) gives each message's meaning and fix (D86).

| Check | Cause | Fix |
|---|---|---|
| `the policy file <path>: …` | The policy does not parse, or uses a field outside the subset (D142) | Fix the file at the line named; [`policy.md`](policy.md) |
| `cannot connect to <socket>`, or no runtime socket answers | The runtime is down, or the agent looks at another socket | Start the runtime, or set `runtime.containerd_socket` or `runtime.crio_socket` |
| A message naming a key of the runtime's config | NRI is off, `discard_unpacked_layers = true`, `config_path` is unset, or `gate.wait` is not below half the NRI timeout | Change the key named, then restart the runtime |
| `<mirror.directory>/<file>: is missing: run `speculaire configure`` or `99-speculaire.conf: is missing` | `configure` has not run on the node, or its certificates expire within 30 days (D55, D66) | Run `speculaire configure` |
| `listening on mirror.address …`, `opening the blob cache …`, `opening the artifact store …` | The address is taken, or the directory cannot be read | Free the address or fix the directory |
| `config key unknown to this version, ignored` (warning, the agent runs) | A key of a later release, or misspelt (D241) | `speculaire check-config` refuses it; fix the name |
| The pod is at `Init:Error` | The init container's `speculaire configure` failed | [`configure` or `unconfigure` refuses](#configure-or-unconfigure-refuses) |

## The agent is not ready

The agent runs, and `/readyz` on port 7482 answers 503, which keeps the pod unready. It waits for the mirror, for the gate's registration with NRI, on a reflector for the reflector API and, once the peer address is fixed, for the peer API (D45, D168, D297).

| Check | Cause | Fix |
|---|---|---|
| The warning `cannot connect to NRI: trying again every second`; `speculaire_nri_connected` is 0 | NRI's socket is not where `nri.socket` says, or NRI is restarting with the runtime | Set `nri.socket`, or wait for the runtime's restart; the gate registers again by itself |
| The error `NRI's Configure names a runtime that is not the node's` | The socket belongs to another runtime than the one the agent checked | Fix `nri.socket` or `[runtime]`, then restart the agent |
| On a reflector, the error `cannot listen on reflector.listen; trying again at the next poll` | Another process holds the port | Free it or change `reflector.listen` |
| The error `cannot listen on the peer address; trying again` | Another process holds the port, or `peer.address` is not an address of the node | Free the port, or fix `peer.address` ([`configuration.md` § P2P and zones](configuration.md#p2p-and-zones)); the agent tries again every 10 s |
| On a reflector, `speculaire_p2p_enabled` is 0 | The kubelet certificate does not exist yet: the reflector API waits for it (D16) | Wait for kubelet's bootstrap; fix `identity.certificate` |
| `/readyz` answered 200 before, and the agent is stopping | `/readyz` answers 503 from the start of a stop (D39) | None ([`operations.md` § Stopping](operations.md#stopping)) |

## `configure` or `unconfigure` refuses

Each refusal names the file and what is wrong, and changes nothing ([`install.md` § systemd unit](install.md#systemd-unit), step 2).

| Check | Cause | Fix |
|---|---|---|
| `… names speculaire: the runtime refuses every container while the agent is not running` | `unconfigure` while `required_plugins` or `nri_validator_required_plugins` names `speculaire` (D32) | Remove it, restart the runtime, run `unconfigure` again; `--force` skips the check ([`install.md` § Removal](install.md#removal)) |
| `the registry section uses `mirrors`` | containerd's config uses `mirrors`, which containerd 2.x refuses beside `config_path` | Move them to `hosts.toml` files and set `config_path` |
| A `hosts.toml` named: not TOML, `` `host` is not a table ``, `is `host` in another case`, `is not the mirror's`, or `the first host table is `host.""`` | The file cannot be edited safely (D82, D101) | Fix that file |
| `cannot reload CRI-O` | `configure` could not run `systemctl reload crio`, as in the chart's pods (D201) | Set `auto_reload_registries = true` under `[crio.image]` and restart CRI-O ([`install.md` § The node's runtime](install.md#the-nodes-runtime)) |
| `helm uninstall` prints `<DaemonSet>: <node>: unconfigure failed:` | The pre-delete hook's `unconfigure` refused on that node (D212) | [`install.md` § Removal](install.md#removal) |

## The reflector refuses agents

A reflector counts each refused stream in `speculaire_reflector_announce_rejected_total{reason}`, and its warning `announce stream refused` names the node and the cause (D97). The agent tries again after a backoff that grows to a minute, and is refused again until the cause is fixed (D275). [`operations.md` § Reflector refusals](operations.md#reflector-refusals) gives each reason's fix; `version`, the one an upgrade causes, means agents were upgraded before the reflectors ([`install.md` § Upgrade](install.md#upgrade)).

## `verify` says unverifiable

`speculaire verify` exits 1 with `unverifiable: <detail>`, and 2 when the config cannot be used (D156). It asks upstream through the runtime's registry config, so it fails where the node's own pulls of artifacts fail.

| Check | Cause | Fix |
|---|---|---|
| `unverifiable: trust root: …`; `speculaire_trust_root_expiry_timestamp_seconds` is 0; the warning `no trust root` | The node reaches neither `verify.tuf_url` nor a valid TUF cache (D143) | Open the node's way to `verify.tuf_url`, or pin `verify.trusted_root` |
| `unverifiable: artifacts unreachable`; the log `upstream does not answer for artifacts`, a warning at a host's first failure | Neither peers nor upstream served the signatures (D207, D277) | Check the node's network and registry credentials, and that the logged host resolves on the node; an image pullable only with a pod's pull secret stays unverifiable (D17) |
| `unverifiable: upstream rate limited: <host>` | The registry answered `429` (D38, D128) | Add registry credentials, or wait for `Retry-After` |
| Exit 2 | The config or the registry config cannot be used | `speculaire check-config` names the problem |

The gate's other `unverifiable` reasons come from reading the image identity on the node, not from `verify` ([`operations.md` § Rejection reasons](operations.md#rejection-reasons)).

## High memory or disk

Read the agent's memory from `systemctl status speculaire` or `kubectl top pod` (D34), then the gauges below. `speculaire_allocator_committed_bytes` tells the heap from the rest: it counts the pages the allocator gave the heap, resident or not: about 21 MiB at start against 7 MiB of anonymous memory. Resident memory that grows while it holds is not the heap (D273).

| Check | Cause | Fix |
|---|---|---|
| `speculaire_blob_cache_bytes` near `blob_cache.max_size`, on CRI-O | The relay keeps each blob it pulls, up to the cap (D67); the warning `the blob cache could not evict` when eviction fails | Lower `blob_cache.max_size`, or fix the directory the warning names |
| `speculaire_artifact_store_bytes` grows | The artifact store keeps the signatures and SBOMs of each image the runtime lists, for `artifacts.grace` after it goes (D121); the warning `the artifact store cannot be collected` when collection fails | Remove unused images; fix the directory the warning names |
| The image filesystem fills with prewarmed images | `prewarm.images` pins its images on containerd (D191); prewarm pulls stop above `prewarm.max_disk_percent` (D188) | Shorten `prewarm.images`; `crictl images --pinned` lists the pins |
| `speculaire_verdicts` high | One verdict per image and policy set is held in memory (D151) | Remove unused images |
| On a reflector, `speculaire_reflector_pairs` high | The index holds one entry per digest and node (D33) | Prune images on the nodes; `digests` refusals cap a node at 100k |
| `speculaire_relay_known_digests` high, on CRI-O | The relay remembers each digest it served below a manifest, a few hundred bytes each, and forgets them all at 200 000, a digest counted once per repository (D66, D384) | None: it is bounded |
| `speculaire_allocator_live_bytes` grows while every gauge above holds | The heap grows with no gauge (D397) | Open an issue with the gauges' history; `just valgrind` profiles the heap of a local agent (D116) |
| `speculaire_allocator_committed_bytes` grows while `speculaire_allocator_live_bytes` holds | The allocator keeps what was freed, or its pages are part empty | Open an issue with the history of both |
| The resident memory grows while `speculaire_allocator_committed_bytes` holds | Thread stacks, as blocking file reads add threads, or memory the C libraries allocate | Open an issue with both |
