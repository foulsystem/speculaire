# Configuration

How to set speculaire up for a task. [`packaging/config.toml`](../packaging/config.toml) is the reference: it lists every key with its default, its meaning, and whether a change needs a restart (D30, D47). This guide says which keys a task needs and links each section to the reference; the policy file has its own guide, [`docs/policy.md`](policy.md).

The agent reads `/etc/speculaire/config.toml`, or the file `--config` names. A missing key takes its default, so a config holds only what differs. `speculaire check-config` checks a file and the node; `speculaire check-config --no-node` checks the file, its policy and its pinned trust root alone, where no runtime runs, as in CI or a chart's tests (D30, D248). The agent reads the file again when it changes, within `config.poll_interval`, except the keys the reference marks "Restart" ([`operations.md` § Changing the config and the policy](operations.md#changing-the-config-and-the-policy)).

## Roles

Every node runs one agent. `role` is `"agent"` on the workers and `"reflector"` on the control-plane nodes, whose agents also hold the index of which node has which digest (D2). Both read the same file otherwise: give the reflectors a copy with `role` set, as the chart's `reflector.toml` does (D210).

The agent finds its node's identity in the kubelet's client certificate, `identity.certificate`, and checks other nodes against the cluster CA, `identity.ca` (D16). The defaults are kubeadm's paths.

## The runtime

The agent talks to the runtime whose socket answers: `runtime.containerd_socket` or `runtime.crio_socket` (D64, D84). It reads containerd's config from `runtime.containerd_config`, and registers its gate on the NRI socket, `nri.socket`. Change these only on a node that moved them.

## Gate modes

[`[gate]`](../packaging/config.toml) decides which containers start ([`ARCHITECTURE.md` § Gate](../ARCHITECTURE.md#gate)).

- `gate.mode` is `"audit"`, which allows every container and records what `"enforce"` would reject, or `"enforce"`, which rejects them (D54). Run audit first: [`operations.md` § Before turning on `enforce`](operations.md#before-turning-on-enforce).
- `gate.unmatched` decides the images no policy matches: `"deny"` rejects them under enforce, `"allow"` starts them unchecked (D23).
- `gate.exempt.namespaces` and `gate.exempt.images` list the pods and images the gate allows without a verdict, by exact namespace and by image glob (D18, D172).
- `gate.wait` bounds how long a container creation waits for a verdict still pending; it holds the runtime's NRI lock meanwhile, so keep it short (D41).

## Verification

The verifier checks each image against the policies of [`verify.policy`](policy.md), and the signatures against a Sigstore trust root (D26).

- `verify.trusted_root` empty follows the Sigstore public-good root through TUF, from `verify.tuf_url`, cached in `verify.tuf_cache` and refreshed every `verify.tuf_refresh`; a path pins a `trusted_root.json` instead, for a private Sigstore or an air-gapped cluster (D143).
- `verify.stale_max` bounds how long a previous verdict serves while images are verified again after a policy or trust-root change (D21).
- `verify.cache` keeps the verdicts across a restart, on a tmpfs (D31).
- `sbom.max_size` bounds an SBOM, or any other artifact blob, the agent fetches (D12, D150). One discovery of an image fetches at most 4 times that of them (D379).
- `artifacts.directory` holds the signatures and attestations fetched, and `artifacts.grace` keeps those of an image pulled but not yet listed by the runtime (D121, D153).

## Mirror registries

[`[mirror]`](../packaging/config.toml) is the local registry the runtime pulls through. `speculaire configure` points the runtime at `mirror.address` and puts its certificates in `mirror.directory`; run it again after changing either (D56, D82).

- On containerd, every registry goes through the mirror, and `mirror.registries` is not read (D83).
- On CRI-O, `mirror.registries` lists the registries `configure` sends through the mirror, besides each one `registries.conf` names. Add a registry your images come from that neither lists (D83). The mirror keeps each blob it serves in `blob_cache.directory`, up to `blob_cache.max_size`; size it for the images a node pulls (D67, D244).
- `mirror.resolve_tags` lets peers resolve a tag before upstream does; turn it off to resolve every tag upstream (D123, [`operations.md` § Tags from peers](operations.md#tags-from-peers)). A change reaches the next tag pull once the agent reads the file: within `config.poll_interval` (10 s) of the edit, and, from the chart's ConfigMap, after the kubelet's sync too, within 100 s ([`operations.md` § Changing the config and the policy](operations.md#changing-the-config-and-the-policy)).
- `mirror.check_access` checks upstream before the mirror serves a manifest from the node or from peers, so that a pod gets only what the node could pull itself (D298). On, a tag from peers is served only when upstream names the same digest (D331). Off, the mirror serves every pod any manifest the node or its peers hold, any node can name any image for a tag, and a pull by tag from peers skips the upstream round trip: only where every pod creator may pull every image ([`security.md`](security.md), D310). A change reaches the next manifest as `mirror.resolve_tags` does, and the agent logs it at `info`, which the default `log.filter` hides.

## P2P and zones

Nodes share content once `reflector.url` names the reflectors' L4 load balancer, and `reflector.members` lists every reflector by node name and address, the same list on every node (D2). Without a URL, each node pulls alone.

- The peer API listens on `peer.address`, by default the node's address towards the reflector (D36, D56).
- `peer.max_uploads` bounds the blobs a node sends at once; a busy node answers 503 and the asker moves on (D24, D100).
- `peer.stall_timeout` bounds how long a fetch waits on a silent peer before the next one, and `peer.deny_ttl` how long a peer that sent a wrong digest is skipped (D52, D73).
- `peer.zone` names the node's zone, by default its `topology.kubernetes.io/zone` label, and `peer.zones`, read by the reflectors, says whether a lookup answers the asker's zone first (`"prefer"`) or alone (`"only"`) (D196, D221). Use `"only"` where traffic between zones costs.

## Reflectors

A reflector is an agent with `role` set to `"reflector"`, on a control-plane node. It serves the agents on `reflector.listen`, which the load balancer of `reflector.url` passes TCP to, without ending TLS (D2, D161). Each one needs the same `reflector.members`.

## Prewarm

`prewarm.images` lists images every node pulls before a workload needs them, at most 64; the reflectors read it, so set it in their config (D187).

- `prewarm.seeds` agents of each zone pull each image from upstream first, and the others from them (D51, D220).
- `prewarm.seed_timeout` bounds how long a round waits for its agents before the next round starts (D185).
- `prewarm.refresh` is how often a tag is resolved again; a new image starts a new wave (D186).
- `prewarm.max_disk_percent` is read by every agent: it pulls nothing more once its image filesystem is that full (D188).

[`operations.md` § Prewarm](operations.md#prewarm) says what each failure looks like.

## Audit

`audit.enabled` writes one event per container creation, per changed verdict and per denied peer, whatever `log.filter` lets through (D37). [`operations.md` § Audit events](operations.md#audit-events) lists their fields.

## Logs, metrics and profiling

- `log.filter` picks the diagnostic events logged, in `EnvFilter` syntax, and `log.timings` logs each span's busy and idle times (D37, D137).
- `metrics.address` serves `/metrics`, `/readyz` and `/livez`, plain HTTP (D42, D45). [`docs/metrics.md`](metrics.md) lists the metrics.
- `debug.pprof` serves a CPU profile on the same port, with no authentication: turn it on only while you profile (D237).

## Tracing

`trace.endpoint` sends the agent's spans to an OpenTelemetry collector over OTLP/gRPC, without TLS, and `trace.sample_percent` keeps that share of the traces (D233). Both change only on restart.

## Reload and shutdown

`config.poll_interval` is how often the agent looks for changed files, its own and the runtime's registry config (D30, D91). `shutdown.drain_timeout` bounds how long transfers in flight may finish after SIGTERM (D39).

## Examples

A containerd worker in a cluster with reflectors, enforcing, with the system pods exempt:

```toml
[gate]
mode = "enforce"

[gate.exempt]
namespaces = ["kube-system"]

[reflector]
url = "https://reflector.example:7483"
members = [
  { node = "cp-1", address = "10.0.0.1:7483" },
  { node = "cp-2", address = "10.0.0.2:7483" },
  { node = "cp-3", address = "10.0.0.3:7483" },
]

[audit]
enabled = true
```

A CRI-O worker in audit mode, mirroring one more registry, with a larger blob cache:

```toml
[mirror]
registries = ["docker.io", "registry.k8s.io", "quay.io", "ghcr.io", "registry.example"]

[blob_cache]
max_size = "50GiB"

[reflector]
url = "https://reflector.example:7483"
members = [
  { node = "cp-1", address = "10.0.0.1:7483" },
  { node = "cp-2", address = "10.0.0.2:7483" },
  { node = "cp-3", address = "10.0.0.3:7483" },
]
```

A reflector, which answers lookups with the asker's zone only, prewarms two images and sends its spans to a collector on the node:

```toml
role = "reflector"

[gate]
mode = "enforce"

[gate.exempt]
namespaces = ["kube-system"]

[reflector]
url = "https://reflector.example:7483"
members = [
  { node = "cp-1", address = "10.0.0.1:7483" },
  { node = "cp-2", address = "10.0.0.2:7483" },
  { node = "cp-3", address = "10.0.0.3:7483" },
]

[peer]
zones = "only"

[prewarm]
images = ["registry.k8s.io/pause:3.10", "ghcr.io/myorg/app:v1"]

[trace]
endpoint = "http://localhost:4317"
```
