# Compatibility

What an operator writes, reads or runs beside other versions of speculaire, where each surface is defined, and what a release may change in it (D251, D259). Words have the meaning of [`ARCHITECTURE.md` § Vocabulary](../ARCHITECTURE.md#vocabulary).

Releases stay `0.x`. A minor may break a surface below; its commit subject is marked `!` and the release notes say what to do. A patch never breaks one. An addition is not breaking, as an older reader skips what it does not know; a new label on an existing metric is the exception ([Metrics](#metrics)). A rename or a removal of a config key, a CLI flag or a metric goes through [Deprecation](#deprecation); every other surface changes outright, marked `!`. A runtime or Kubernetes minor that leaves [`docs/support.md`](support.md#how-the-lists-move) is no surface: it leaves in a minor, unmarked, and the release notes name it (D266).

## Config keys

Source: [`packaging/config.toml`](../packaging/config.toml), each key with its default and reload class (D30, D47); [`docs/configuration.md`](configuration.md) by task.

- **Added:** a key or a table whose default keeps the old behaviour. An older agent warns about it and ignores it; its `check-config` refuses it (D241).
- **Breaking:** a key renamed or removed, a default or a meaning changed, a value refused that was accepted, `role`'s values (`agent`, `reflector`) changed.

## Policy fields

Source: [`packaging/policy.yaml`](../packaging/policy.yaml) and [`docs/policy.md`](policy.md): the fields of a policy, how its policy match works, and what makes a verdict.

- **Added:** an optional field whose absence keeps the old verdicts.
- **Breaking:** a field renamed or removed, a verdict changed for the same policy, image and artifacts, a policy refused that was accepted. An operator's policy change is no release's: the agent re-verifies, serving each stale verdict meanwhile (D21).

## Metrics

Source: [`docs/metrics.md`](metrics.md), every metric with its labels and their values (D34). `/metrics` on `metrics.address` serves them.

- **Added:** a metric, or a value of an existing label.
- **Breaking:** a metric renamed or removed, a new label on an existing metric, a label removed, a type or a unit changed.

## Audit events

Source: [`docs/operations.md` § Audit events](operations.md#audit-events): the gate, verdict and peer events and their fields (D37).

- **Added:** an event, or a field of an event.
- **Breaking:** a field renamed or removed, or a field's values changed. Audit fields have no alias (D251).

## Rejection reasons

Source: the `reason` texts of [`docs/operations.md` § Rejection reasons](operations.md#rejection-reasons), and the reflector's of [§ Reflector refusals](operations.md#reflector-refusals).

- **Added:** a reason.
- **Breaking:** a reason's text changed or removed. Reason texts have no alias (D251).

## CLI

Source: this table, which `apps/speculaire/tests/docs.rs` reads against the help clap prints for each subcommand. Every subcommand also takes `--help`, and `speculaire` takes `--version`; clap exits 2 on a usage error.

| Subcommand | Flags | Arguments | Exit codes |
| --- | --- | --- | --- |
| `agent` | `--config <file>` | | 0 once stopped by SIGTERM; 1 at a [startup refusal](operations.md#startup-refusals) |
| `version` | | | 0 |
| `check-config` | `--no-node`, `--runtime <containerd\|cri-o>` | `[path]` | 0 when the files and the node are as `configure` leaves them; 1 otherwise |
| `configure` | `--config <file>`, `--runtime <containerd\|cri-o>` | | 0 when the registry config goes through the mirror; 1 otherwise |
| `unconfigure` | `--config <file>`, `--runtime <containerd\|cri-o>`, `--force` | | 0 when the mirror is out of the registry config; 1 otherwise, the NRI plugin still required among them |
| `verify` | `--config <file>`, `--runtime <containerd\|cri-o>`, `--json` | `<image>` | 0 allowed; 1 not allowed; 2 cannot be verified as asked (D156) |

- **Added:** a subcommand, a flag, a field of `verify --json`'s object.
- **Breaking:** a subcommand or a flag renamed or removed, an exit code's meaning changed, a field of `verify --json` renamed or removed. `check-config`'s `reload:` and `deprecated:` line prefixes stay; the rest of each command's output is log text.

## Reflector protocol

Source: [`crates/reflect/proto/speculaire/reflect/v1/reflect.proto`](../crates/reflect/proto/speculaire/reflect/v1/reflect.proto): mutual TLS with node identities, ALPN `speculaire-reflect/1`, length-prefixed frames. An agent's `Hello` names its protocol version; a reflector speaks version 2 and accepts every version from the floor, 2, to its own (D263). Every release from 0.1.0 on speaks 2, so an upgrade may skip minors; reflectors still upgrade first.

- **Added:** a field or a message that the other side skips, or a protocol version above the floor.
- **Breaking:** the floor raised, the ALPN changed, a field's number or type changed.
- **Checked:** `crates/reflect` reads each message of the latest release's `reflect.proto` with this one's, and the other way round. `e2e/tests/previous.rs` runs the latest release's agent beside the one under test (D239); once that release is past 0.2.0, the suite also runs the oldest release a skip upgrade starts from.

## Peer API

Source: this table, from [`crates/mirror/src/peer.rs`](../crates/mirror/src/peer.rs). Mutual TLS on `peer.address` with node identities (D14, D16).

| Request | Answer |
| --- | --- |
| `GET`, `HEAD /v2/<name>/manifests/<digest>` | 200 from the runtime's content, then the artifact store |
| `GET`, `HEAD /v2/<name>/manifests/<tag>` | 200 for a tag the runtime lists (D123) |
| `GET`, `HEAD /v2/<name>/blobs/<digest>` | 200, or 206 for one `Range`, 416 for a range past the end |
| `GET /v2/<name>/referrers/<digest>` | 200, the artifacts the artifact store holds about it, in any repository, filtered by `artifactType` (D124); 400 for anything but a digest |
| anything else, or content no longer held | 404 |
| any, while stopping or with `peer.max_uploads` blob bodies under way | 503 (D24, D177) |

- **Added:** a route, or a header that a client may ignore.
- **Breaking:** a route removed, or a route or an answer changed. A node of any release from 0.1.0 on fetches from one of this minor, and the other way round (D263).

## Node state

The files speculaire keeps on a node across restarts and upgrades. Each later release reads what an earlier one wrote, from 0.1.3 on, or discards it on purpose and counts it; none refuses to start on it (D262). No release reads what a later one wrote: an unknown format is discarded like a damaged file. The agent deletes the four paths of its own as it stops after `unconfigure` (D276).

| Path, default | Written by | Format | Version | A later release on an earlier file |
| --- | --- | --- | --- | --- |
| `mirror.directory`, `/var/lib/speculaire/mirror/`: `ca.crt`, `server.crt`, `server.key`, `client.pem` | `configure` | PEM | none: X.509 | reads them; `configure` renews them 30 days before they expire (D14, D82) |
| `artifacts.directory`, `/var/lib/speculaire/artifacts/`: `blobs/`, `roots/*.json`, `fetched/` | the agent | content by digest; JSON records | `VERSION`, `1`; none in 0.1, which is `1` | reads format `1`; empties a store of another and counts `speculaire_artifact_store_loads_total{result="discarded"}`, then fetches again (D262) |
| `blob_cache.directory`, `/var/lib/speculaire/blobs/`: `blobs/` | the agent, on CRI-O | content by digest | none: each file is its digest's bytes | reads it; skips a name that is no digest (D67) |
| `verify.tuf_cache`, `/var/lib/speculaire/tuf/` | the agent, `verify` | TUF metadata | the TUF specification's own | answers only when the repository fails, every signature and expiry checked (D143) |
| `verify.cache`, `/run/speculaire/cache.bin`, cleared at reboot | the agent | binary | a header, `2`; `1` up to 0.2.1 | reads `2`; discards another and counts `speculaire_cache_loads_total{result="discarded"}`, then verifies again (D31, D176) |
| `<config_path>/<registry>/hosts.toml`, `_default/hosts.toml` | `configure` on containerd | containerd's `hosts.toml` | none | `configure` changes nothing on 0.1.3's; `unconfigure` removes it, back to before 0.1.3's `configure` (D55, D82) |
| `/etc/containers/registries.conf.d/99-speculaire.conf`, `/etc/containers/certs.d/127.0.0.1:7480/` | `configure` on CRI-O | `registries.conf`; PEM | none | as on containerd (D55, D66) |
| the label `speculaire.prewarm=pinned` beside containerd's `io.cri-containerd.pinned=pinned` | the agent | an image label | none | reads it (D191) |

[`fixtures/node/`](../fixtures/node/README.md) holds the registry files of each release's `configure` on each runtime, before and after, which `configure` and `unconfigure` run over in the tests. A release adds its directory there; a release that changes a format above bumps its version and keeps reading, or discards on purpose, the earlier one, with a test.

- **Added:** a file a version writes and an older one ignores.
- **Breaking:** a version that neither reads nor discards on purpose what an earlier one, from 0.1.3 on, left; `unconfigure` that leaves what one wrote.

## Ports, paths and names

Source of each default: its key in [`packaging/config.toml`](../packaging/config.toml); the unit, [`packaging/speculaire.service`](../packaging/speculaire.service).

| Port | Key | What |
| --- | --- | --- |
| `127.0.0.1:7480` | `mirror.address` | the mirror, TLS with client auth, for the runtime only |
| `node-ip:7481` | `peer.address` | the peer API |
| `[::]:7482` | `metrics.address` | `/metrics`, `/readyz`, `/livez`, plain HTTP |
| `[::]:7483` | `reflector.listen` | the reflector, on `role = "reflector"` |

| Path | Set by | What |
| --- | --- | --- |
| `/usr/bin/speculaire` | the unit | the binary |
| `/etc/speculaire/config.toml` | `--config` | the config |
| `/etc/speculaire/policy.yaml` | `verify.policy` | the policy |
| `/var/lib/speculaire/` | the unit's `StateDirectory` | the node state's defaults |
| `/run/speculaire/` | the unit's `RuntimeDirectory` | the verdict cache's default |
| `<config_path>/<registry>/hosts.toml`, `_default/hosts.toml` | `configure` on containerd | the mirror's entry in the registry config (D82) |
| `/etc/containers/registries.conf.d/99-speculaire.conf`, `/etc/containers/certs.d/127.0.0.1:7480/` | `configure` on CRI-O | the registry config's drop-in and the mirror's certificates (D66) |

- **The NRI plugin name** is `speculaire`: the gate registers under it, and a runtime's NRI config requires it by that name.
- **The toleration annotation** is the operator's key, set in the runtime's NRI validator and on static pods ([§ Before turning on `enforce`](operations.md#before-turning-on-enforce)); the gate reads none of its own.

- **Added:** a port or a path behind a new key.
- **Breaking:** a default port or path changed, the plugin name changed.

## Chart values

Source: spnngl/charts' [`charts/speculaire/values.yaml`](https://github.com/spnngl/charts/blob/main/charts/speculaire/values.yaml) and its `values.schema.json`. The chart's own version says when they break.

## Not public

These change in any release without `!`:

- Log text, startup refusals' wording included, and spans; the audit events are public.
- `/debug/pprof` (`debug.pprof`).
- The hidden subcommands `sleep` and `wait-daemonset`, run by the chart's uninstall hook of the same version.
- The Rust crates' APIs: every crate is `publish = false`.
- The reflector's index: soft state, rebuilt from the agents' announcements.
- The mirror's choice of source, peers or upstream. It withholds, never forges, and a 404 makes the runtime fall through.
- How the gate derives the image identity (D15, D65), and which agents a member makes the seeds of a wave; the `prewarm` keys and metrics are public.

## Deprecation

A config key, a CLI flag or a metric renamed or removed in 0.N keeps working under its old name until 0.N+2 may remove it (D251, D259). Each mechanism lands with its first rename. Tests parse the previous release's config and policy: a key or a policy field that leaves without an alias fails them, unless the change is marked `!` and edits their fixture (D261).

- **Config key:** one `old → new` table in the config parser. The agent warns once per load, at startup and at each reload: `config key deprecated, use its new name`, with the fields `key` and `replacement`. `check-config` prints `deprecated: <old> is now <new>` and exits 0. A key set under both names is refused at load: two sources for one setting.
- **CLI flag:** a clap alias; the command prints `warning: --<old> is deprecated, use --<new>` on stderr.
- **Metric:** one alias table beside the metric names; the agent emits the metric under both names. [`docs/metrics.md`](metrics.md) lists the old name with its replacement.
- **Release notes:** a `Deprecated` heading lists each old name, its replacement and the minor that may remove it.
