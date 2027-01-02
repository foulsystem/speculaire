# Decisions: build, CI and release

Index: `docs/decisions/README.md`. CI and release conventions are researched in `docs/research/ci-dedens.md`.

## D4: No io_uring in v1

- **Decision:** plain tokio, with storage behind a `BlobSource` trait. The systemd unit denies `io_uring_setup`, `io_uring_enter` and `io_uring_register`.
- **Because:**
  - **Measure first.** The workload is a few large sequential streams, mostly served from page cache and bound by the network. io_uring's wins (batched submission, registered buffers, zero-copy send) target many small operations or CPU-bound senders.
  - **Ecosystem.** Every dependency (hyper, tonic, rustls, containerd-client) is epoll/tokio. The io_uring runtimes (tokio-uring, glommio, monoio) are stale or have no hyper support.
  - **Cancellation.** The hedged race drops futures at every `.await`. Dropping an in-flight io_uring operation must not free its buffer while the kernel still owns it, so every buffer would need an owned-buffer hand-off.
  - **Security.**
    - seccomp cannot inspect io_uring operations, so allowing io_uring makes the unit's `SystemCallFilter` bypassable.
    - Container default seccomp profiles block it, which matters in the DaemonSet phase.
    - `kernel.io_uring_disabled` (kernel ≥ 6.6) turns it off on hardened hosts.
  - The peer path is TLS, so even `sendfile` doesn't apply.
  - Details: `~/src/github.com/spnngl/agent-skills/skills/kernel/io-uring/`.
- **Revisit when:** a benchmark shows the agent CPU-bound at serving, at more than 1 core per 10 Gb/s. Then prototype a plaintext-peer `sendfile` path first. Try io_uring only after that, behind a cargo feature with owned buffers, and after reading the io-uring skill.

## D13: Stack and binaries (amended by D34, D46, D57, D105, D107, D116, D217, D245, D284)

- **Decision:**
  - **Stack:** Rust edition 2024, tokio (multi-thread), axum/hyper, tonic/prost, `containerd-client` 0.9, rustls with the `aws-lc-rs` provider (+ `rcgen` for D14's local certificates), `sd-notify`, `toml`.
  - **Metrics:** the `metrics` 0.24 facade plus `metrics-exporter-prometheus` 0.18 with `default-features = false`. The agent builds the recorder with `build_recorder`, serves `PrometheusHandle::render` from its own axum `/metrics` route, and calls `run_upkeep` on an interval.
  - **Logs:** `tracing` 0.1, `tracing-subscriber` 0.3 (`env-filter`, `json`), `tracing-journald` 0.3.
  - **Binaries:** static-PIE musl with plain `mimalloc` (D46, D217) and `cargo auditable`. They are built natively per architecture inside a digest-pinned `rust:<channel>-alpine`, with no `cross` or `cargo-zigbuild`, and linked with lld through dedens' `.cargo/lld-cc` wrapper (aarch64 static-PIE).
  - Code follows `~/src/github.com/spnngl/agent-skills/skills/rust/rs-coding/SKILL.md`. Lints follow dedens' `[workspace.lints]` (`unsafe_code = "deny"`, clippy `pedantic` plus selected restriction lints).
- **Because:**
  - This is the stack Dragonfly's Rust client proved at scale.
  - `metrics` is a facade, so library crates emit metrics without depending on an exporter. The exporter's default features add its own HTTP listener and a push gateway, which the agent does not use.
  - `aws-lc-rs` is the only crypto provider `sigstore-verify` ships (sigstore-rust 0.16 `crates/sigstore-crypto/Cargo.toml:10-12`), so rustls uses it too and the build image compiles its C code.
  - One artifact works on every distro, and in a scratch image later.
  - **Measured** (M0 spike 06): `sigstore-verify` 0.16.0 with `aws-lc-rs` builds in `rust:1.99.1-alpine` with dedens' `.cargo/` as a `static-pie linked` binary on aarch64 (7.5 MB unstripped, 32 s clean on 10 CPUs) and on x86_64 (8.4 MB, 1 min 29 s clean, built and run under Docker Desktop's amd64 emulation). There was no C or link failure.
  - Native Alpine builds avoid cross-toolchain drift for C dependencies (rs-coding `musl.md`). dedens rejected QEMU, cross and zigbuild for the same reason (`docs/research/ci-dedens.md` §3).
- **Revisit when:** —

## D34: Metrics are a fixed catalog, with native histograms over protobuf (amends D13; amended by D50, D61, D109, D116, D182, D186, D188, D222, D259, D273)

- **Decision:**
  - **Catalog:** `docs/metrics.md` lists every metric with its type, labels and meaning. A test renders `/metrics` after the e2e suite and fails if a metric is missing from the catalog, or listed there but never emitted.
  - **Labels:** only values from a small fixed set, or bounded by config: `member` (a reflector name) and `upstream` (a registry host named by the *registry config*, else `other`, D50). A label never holds a digest, image, repository, namespace, pod or peer node. The one exception is `speculaire_build_info`, whose version labels have a single value per process.
  - **Naming:** `with_recommended_naming(true)`, base units (`_seconds`, `_bytes`), and no global labels; Prometheus adds `instance`.
  - **Histograms:** every histogram is native. `metrics-exporter-prometheus` gets its `protobuf` feature. All histograms use `set_native_histogram_for_metric(Matcher::Prefix("speculaire_"), NativeHistogramConfig::new(1.1, 160, 1e-6)?)`: schema 3 (buckets about 9% wide, so at most about 4.5% error) and 160 buckets, of which 154 span 100 µs to 60 s.
  - **Exposition:** the axum `/metrics` route negotiates the format the way the exporter's own listener does (`src/exporter/http_listener.rs:167`). For the protobuf `Accept` type it serves `render_protobuf`, and otherwise `render` (text).
  - **Process metrics** (memory, CPU, file descriptors) come from node-exporter and systemd's cgroup accounting; speculaire exports none.
- **Because:**
  - The user chose protobuf and native histograms, and reliance on node-exporter and systemd.
  - Without buckets, the exporter renders histograms as summaries, which cannot be aggregated across nodes (`metrics-exporter-prometheus` 0.18.3 `src/exporter/builder.rs:293-308`).
  - Native histograms need no bucket list per metric, and one config covers both the 500 µs lookup target (D33) and 60 s verifications.
  - A label per peer node or per image would multiply series by up to 10k on every node.
- **Cost:**
  - Text exposition leaves out native histograms entirely (`src/recorder.rs:214-217`). A scraper that does not request protobuf, or a backend without native-histogram support, sees counters and gauges only. Prometheus asks for protobuf only with native-histogram ingestion turned on; the setting depends on its version.
  - The `protobuf` feature runs `prost-build` (`build.rs`), so the build image needs `protoc`. The reflector's messages need it anyway (D105).
- **Revisit when:** users run a backend without native-histogram support. Then add classic buckets per metric with `set_buckets_for_metric`, which works in both formats.

## D19: Dev loop is Docker plus CI (amended by D57)

- **Decision:**
  - Locally (macOS), build and test inside `rust:<channel>-alpine` containers, and run e2e with kind on Docker through `just e2e` (D63).
  - CI runs the same recipes on native amd64 and arm64 runners.
- **Because:**
  - Docker already gives a native Linux arm64 environment on the Mac.
  - kind nodes run systemd, so the agent runs as a real unit inside them.
- **Revisit when:** —

## D25: License is Apache-2.0 (amended by D398)

- **Decision:**
  - The project is Apache-2.0 (`LICENSE`).
  - Code ported from another project starts with a comment that names the upstream file and tag. The first port from a project adds that project's copyright line to `NOTICE`.
- **Because:**
  - The user chose Apache-2.0. It matches containerd, NRI and sigstore-rust.
  - We port parts of containerd and NRI (D9, D17, D29), and Apache-2.0 §4 requires keeping their notices.
- **Revisit when:** —

## D27: CI and release copy dedens' conventions (amended by D48, D58, D59, D63, D71, D72, D74, D75, D76, D77, D97, D104, D157, D194, D197, D246, D250, D252, D290, D294, D315, D316, D338, D339, D376)

- **Decision:**
  - **Workflow:**
    - `just` is the only entry point, and a change is done when `just check` passes.
    - Every CI step calls a `just` recipe.
    - A single aggregate `required` job is the only required check (D48).
  - **Workflows** (`docs/research/ci-dedens.md` §1 and §6 "Copy as is"). The repo is `spnngl/speculaire`, so they call the reusable workflows in `spnngl/.github` as dedens does:
    - `ci`: `check`, then `musl` on native amd64/arm64, then `deps` (hack, msrv, minimal-versions, deny), `oracle` (D29) and `e2e`, then `required`;
    - `lint` (actionlint, zizmor);
    - `commit` (Conventional Commits);
    - `fuzz` (nightly cron);
    - `load` (nightly cron, and dispatch with an `args` input for `speculaire-loadgen`, D104): `just load`, the reflector load test (D33);
    - `bench`: nightly on kind, and by `workflow_dispatch` on a real cluster, `just bench` against Spegel (D35);
    - `mutants` and `deep` (careful, shuttle), both informational;
    - `advisories`, `codeql`, `betterleaks`, `renovate`;
    - `release`, which reuses `ci`.
  - **Hygiene:**
    - Actions are pinned by SHA and container images by digest.
    - Every workflow starts with `permissions: {}`.
    - Checkout uses `persist-credentials: false`.
    - Every job has a timeout.
  - **Release:**
    - a reproducible double build;
    - nfpm deb and rpm with the systemd unit, checked by lintian and rpmlint, plus install tests;
    - deterministic tarballs and `SHA256SUMS`;
    - a per-arch image and a multi-arch manifest;
    - `actions/attest-build-provenance` on the files and on the image digest.
  - **Differences from dedens:**
    - no macOS leg, because the code is Linux-only;
    - a new `e2e` matrix of {`ubuntu-26.04`, `ubuntu-26.04-arm`} × {containerd 2.3.x, 2.4.x}, which consumes the musl binary built in the same run;
    - one kind node image per containerd version, tracked by Renovate;
    - the image runs as root, because it needs the kubelet key and containerd's content directory;
    - DNS-specific benchmarks, Kani and the turmoil simulation are dropped.
- **Because:**
  - these conventions are proven in a sibling Rust project by the same author, and keeping local runs equal to CI removes "works on my machine".
  - **Measured** (M0 spike 00, kind v0.33.0, Docker Desktop on arm64, containerd 2.3.7 and 2.4.2 on `kindest/node:v1.37.0`): a node image that replaces `/usr/local/bin/containerd`, `containerd-shim-runc-v2` and `ctr` with a release tarball, checked against its `sha256`, starts a 3-node cluster. The node ships containerd 2.3.4, NRI enabled with `/var/run/nri/nri.sock`, no `config_path` and `discard_unpacked_layers = true`, so the node image patches the last two (kind `containerdConfigPatches`). A kind node must match the host architecture. systemd 257 in the node runs a unit with every D53 setting (`systemd-analyze security` lists them all), and a static-PIE binary built in `rust:1.99.1-alpine` with dedens' `.cargo/` runs there. Registry config shows in `containerd config dump`, not in `crictl info`.
  - **Measured in CI** (M0 spike workflow, run 42925541544): the same harness, with spikes 01 and 04, passes on `ubuntu-26.04` and `ubuntu-26.04-arm` against containerd 2.3.7 and 2.4.2, with Docker 29.4.2, 4 CPUs and 15 GiB per runner, in 5 to 7 minutes per leg including the Rust build. Each leg pulls about 8 Docker Hub images anonymously without hitting a rate limit.
- **Revisit when:** —

## D28: Dogfood: releases carry what the gate checks (amended by D157, D194, D199, D252)

- **Decision:**
  - Each release image gets SLSA build provenance (`attest-build-provenance`) and an SPDX SBOM (`syft`, which reads the `cargo auditable` data) attached with `actions/attest-sbom`.
  - Both are pushed as OCI referrers (`push-to-registry: true`).
  - An e2e test runs speculaire's own image under a policy that requires both, signed by the release workflow's identity.
- **Because:**
  - GitHub attestations are Sigstore bundles stored as referrers, the most common real-world producer of the format D8 verifies.
  - The project should pass its own gate. dedens ships no SBOM (`docs/research/ci-dedens.md` §3).
- **Revisit when:** —

## D29: Go is a test oracle, never shipped (amended by D48, D70, D79, D162, D246, D357)

- **Decision:**
  - Production code is pure Rust.
  - `oracle/` is a separate Go module whose `go.mod` pins `containerd/containerd` at the newest supported 2.4.x, and `containerd/nri` at the version that containerd vendors. Renovate tracks both pins. Containerd 2.3's NRI behaviour stays covered by e2e. The module builds one test-only binary, `speculaire-oracle`, with these subcommands:
    - `nri-runtime`: a fake NRI runtime on `pkg/adaptation` (`adaptation.New(name, version, …)`, `adaptation.go:172`). It drives the `nri` crate through registration, `Configure`, a `Synchronize` split into several requests, and `CreateContainer`, with no containerd running.
    - `hosts`, `config`, `reference`, `platform` and `nri-version`: each reads cases as JSON lines on stdin and prints upstream's own result. The sources are, in order: `core/remotes/docker/config`, the config loader, `github.com/distribution/reference`, `platforms`, and NRI's `api.InferVersionFromRuntime` (D9).
  - Differential tests feed the same cases to our Rust ports and to the oracle, and require identical output. The cases are containerd's own test cases, the e2e node configs and the fuzz corpus.
  - `just oracle` builds and runs the oracle inside a digest-pinned `golang:<version>-alpine` image, so no Go is needed on the host. In CI it is the `oracle` job of `ci`, a dependency of `required`.
  - The oracle never appears in release artifacts, packages or images, and no Rust crate depends on it.
- **Because:**
  - The hosts, config, reference, platform and NRI-version ports must behave exactly like upstream, and an error in reference or platform handling is a security bug (D11, D15). Calling containerd's own code is the only exact check, and a Renovate bump that changes upstream behaviour turns the job red.
  - `pkg/adaptation` is the runtime side NRI tests its own plugins against, so it tests the `nri` crate in seconds, without kind.
  - **Rejected:** writing the NRI plugin in Go and forwarding to the Rust agent. That would ship two languages and two binaries, and add a round trip while containerd holds the node-wide NRI lock.
  - **Rejected:** pure Rust without an oracle. Drift from containerd would stay silent until a user hit it.
- **Revisit when:** an upstream Rust NRI crate ships its own runtime harness (D9). Then drop `nri-runtime`. Keep the other subcommands while we maintain the ports.

## D35: Benchmarks against Spegel, with the tool Spegel publishes with (amended by D106, D114, D236, D246, D258, D344)

- **Decision:**
  - **Tool:** `spegel-org/benchmark` at a pinned release, tracked by Renovate, run with its `suite` command. It deploys DaemonSets of the static `ghcr.io/spegel-org/benchmark` images (v1 and v2 of 10 MB, 100 MB and 1 GB, each in 1 and 4 layers), reads each pod's pull duration from its events, then rolls v1 to v2, 20% of pods at a time. Like the oracle (D29), it is test tooling and never shipped.
  - **Three runs per suite,** on the same nodes and the same containerd:
    1. baseline: no mirror;
    2. Spegel, at its latest release, installed with its Helm chart at default values;
    3. speculaire, as the systemd unit, with `gate.mode = "audit"` and a policy that matches the benchmark images. Those images are unsigned, so every pull runs discovery and verification, and the gate lets the `rejected` verdict through. This prices the verification work into the run.
  - **Node access:** `just bench <kubeconfig>` needs only a cluster-admin kubeconfig and nodes with `crictl` and `/bin/bash`, which the tool's own image cleanup runs through a `hostPath: /` pod. The tool skips tainted nodes, so control-plane nodes run no benchmark pods. `just bench` installs packages, reads cgroups and resets nodes through a privileged pod per node that enters the host's namespaces (`nsenter -t 1`).
  - **Between runs,** every node is reset: the previous mirror is removed (`helm uninstall`, or `speculaire unconfigure` and package removal), the benchmark images are removed with `crictl rmi`, and the page cache is dropped. The run then checks that no `hosts.toml` holds a mirror entry and that no benchmark blob is left in containerd's content store, and aborts otherwise.
  - **Measured per image set and phase** (first rollout, update):
    - p50, p95 and max pull duration, from the tool;
    - agent CPU time and peak memory per node, read from the agent's cgroup (`cpu.stat`, `memory.peak`): the speculaire unit's, Spegel's pod's;
    - for speculaire, `speculaire_gate_seconds` p99.
  - **Files:** `bench/` holds the recipe, the node-access pod, the speculaire policy and the result files.
  - **Two tiers:**
    - **kind, nightly:** the `bench` workflow runs the 10 MB and 100 MB sets on a 3-node kind cluster, on amd64 and arm64, and writes the comparison to the job summary. It is informational: one host has no real network, so it catches regressions, not absolute numbers.
    - **Real cluster, before each minor release:** `bench` by `workflow_dispatch`, every image set, on an existing kubeadm cluster, given as a kubeconfig secret of the workflow, with at least 2 control-plane nodes (the reflectors, behind `reflector.url`, D2) and 10 workers, amd64 and arm64. The results go to `bench/results/<speculaire version>.json`.
  - **Per pull request:** the micro-benchmarks' instructions and allocations (D344). Times and the release bar stay this decision's.
  - **Release bar:** on the real cluster, for every image set and phase, speculaire's p50 and p95 pull durations are at most 5% above Spegel's, and its CPU time and peak memory per node are at most Spegel's. A miss blocks the minor release until it is fixed, or explained in the release notes.
- **Because:**
  - The user asked for benchmarks against Spegel. Its own tool, images and method make our numbers comparable with its published results (`spegel-org/benchmark-results`: AKS, 10 × `Standard_D8ds_v5` workers), and remove the suspicion of a benchmark tuned for us.
  - Pod events are what users see: they include containerd's whole pull, mirror and *fall through* included.
  - The benchmark depends on Kubernetes and kubeadm only, never on how the cluster was provisioned.
  - Spegel's uninstall and our `unconfigure` each leave different state behind, so the reset checks the node instead of trusting either.
  - The 5% margin absorbs run-to-run noise; a loss larger than that is a regression.
- **Cost:** the real-cluster tier needs a cluster that can be dedicated to it for a few hours each minor release, and the privileged node pods need cluster-admin.
- **Measured:** the real-cluster tier's first run, on 2026-12-03, smaller than this tier asks: the 10 MB and 100 MB sets, 4 rounds (D227), amd64 only, `just bench` from `7e57c18f`, Spegel v0.8.1. Seven nodes of an OVH sandbox held by `BENCH_NODE_SELECTOR` (D236): Flatcar 4820.1.1, Kubernetes v1.36.6, containerd 2.3.5; 3 control-plane reflectors with no balancer, 4 workers pulling (one of 2 CPUs, three of 8). Speculaire over Spegel, geometric mean of the pooled p50 1.17, of p95 0.98. A pull from upstream matches Spegel's, create p50 0.97–1.01, but 100MB-4's 2.96 s against 2.46; a pull a peer serves stays slower, update p50 0.17–0.82 s against 0.12–0.75 s (D227, D205). p95 misses the bar on 10MB-1 create (2.23 s against 1.83) and 100MB-1 update (1.06×). CPU per set on the node with the most 1.46 / 0.17 / 0.60 / 0.63 s against Spegel's 0.25 / 0.32 / 0.44 / 0.46, 10MB-1 being the first set after each agent starts; peak `anon` 41.2 MiB against 25.3, `file` 124.8 against 31.7; gate p99 324 ms on every set, `gate.wait`'s bucket, as on kind. The bar is missed on p50, p95, CPU and memory.
- **Measured:** its second run, on 2026-12-04, from `fe3f837a`, after profiling the first with `debug.pprof` (D237) and `perf` on the nodes: the same nodes, sets and rounds. Speculaire over Spegel, geometric mean of the pooled p50 1.11, of p95 1.15, 0.95 without 100MB-4 create's 16.2 s from upstream. Update p50 0.14–0.90 s against 0.12–0.56 s. CPU per set 1.08 / 0.19 / 0.68 / 0.71 s against Spegel's 0.26 / 0.33 / 0.40 / 0.60; peak `anon` 36.5 MiB against 24.6, and 28–29 on the 100 MB sets where it was 36–41, since a peer read holds at most 64 KiB (PR #358); `file` 124 against 31.6. The profiles' causes: 10MB-1's CPU, as high on control-plane nodes that run no bench pod, is the agents' start-up discovery (D121) still running, where each request to a peer opens a connection with a full mutual TLS handshake (D215) and signing with the kubelet's RSA-2048 key took 40% of a reflector node's CPU; a pull a peer serves waits for the whole blob to be fetched, hashed and staged (D102, D205), which also puts a 100 MB layer in `file` for about a second, and encrypts it twice (D14, D16). The bar is missed on p50, p95, CPU and memory.
- **Measured:** its third run, on 2026-12-04, from v0.1.2 (`8e61cd79`) and its released binary: the same nodes, sets and rounds. Speculaire over Spegel, geometric mean of the pooled p50 1.19, of p95 0.89, 0.97 without 100MB-1 create, where Spegel's p95 took 10.3 s from upstream. Create p50 matches Spegel's but 100MB-4's 2.62 s against 2.39; update p50 0.16–0.88 s against 0.11–0.63 s. CPU per set 0.24 / 0.17 / 0.87 / 0.71 s against Spegel's 0.22 / 0.31 / 0.35 / 0.46: 10MB-1's start-up cost is gone with kept peer links (D238) and start-up discovery yielding to pulls (D240), the 100 MB sets cost 1.5–2.5 times Spegel's. Peak `anon` 24.6 MiB against 15.2 (Spegel's read 24.6–25.3 in the first two runs), `file` 105.8 against 31.7; gate p99 324 ms. The bar is missed on p50, p95 (100MB-1 update, 1.08×), CPU (10MB-1 by 0.02 s, the 100 MB sets) and memory.
- **Measured:** its fourth run, on 2026-12-05, from v0.1.3 (`34ea0590`) and its released binary: the same nodes, sets and rounds. Speculaire over Spegel, geometric mean of the pooled p50 1.05, of p95 1.00. Create p50 within 3% of Spegel's, 100MB-4's 2.54 s against 2.92; update p50 0.14–0.73 s against 0.13–0.69 s, 100MB-4's 0.69 s against 0.50. CPU per set 0.25 / 0.15 / 0.68 / 0.54 s against Spegel's 0.23 / 0.29 / 0.42 / 0.47: the 100 MB sets cost 22–24% less than in the third run, a peer's blob now streamed to containerd as it arrives (D244), and still 1.15–1.6 times Spegel's. Peak `anon` 21.9 MiB against 14.9, `file` 5.9 against 31.6, down from 105.8 since nothing is staged; gate p99 324 ms. The bar is missed on p50 (updates of 10MB-1 1.09×, 10MB-4 1.08×, 100MB-4 1.36×), p95 (100MB-1 create 1.14×, 10MB-1 update 1.051×), CPU (10MB-1 by 0.02 s, the 100 MB sets) and memory.
- **Measured:** its fifth run, on 2026-12-11, from v0.2.0 (`afc5cb71`) and its released binary, after the release, whose bench ran on kind only: the same nodes, sets and rounds, Spegel v0.8.3, after 2 hours of spnngl/charts' chart 0.8.0 under `enforce`. Speculaire over Spegel, geometric mean of the pooled p50 1.07, of p95 1.02; pulls without a mirror were slower than in the fourth run, p95 2.45–4.38 s against 1.80–2.32 on the 10 MB sets. Create p50 within 4% of Spegel's but 100MB-4's 2.98 s against 2.71; update p50 0.14–0.72 s against 0.11–0.66 s, 100MB-4's 0.51 s against 0.56. CPU per set 0.26 / 0.15 / 0.57 / 0.55 s against Spegel's 0.21 / 0.27 / 0.38 / 0.50. Peak `anon` 19.8 MiB against 15.4, `file` 7.0 against 32.0; gate p99 324 ms. The bar is missed on p50 (updates of 10MB-1 1.30×, 10MB-4 1.12×, 100MB-1 1.10×; 100MB-4 create 1.10×), p95 (10MB-1 update 1.27×, 10MB-4 create 1.22×), CPU (10MB-1 by 0.05 s, the 100 MB sets 1.1–1.5×) and memory.
- **Revisit when:** `spegel-org/benchmark` stops being maintained; then fork it into `bench/`.

## D40: SemVer, fixes for the latest minor only (amended by D63, D197, D212, D247, D251, D263, D266)

- **Decision:**
  - **Versions:** SemVer. Releases stay `0.x` until the gate ships `enforce`; in `0.x`, a breaking change bumps the minor. A breaking change is one that removes or renames a setting, a CLI command or flag, or a metric, or drops a protocol version or a containerd minor.
  - **Fixes,** security ones included, go to the latest minor release only.
  - **containerd:** every minor from 2.3 on that upstream still supports. A containerd minor is dropped in our first minor release after its upstream end of life. 2.4 and later is the main target (D15).
  - **Kubernetes:** e2e runs the newest Kubernetes that kind ships for each containerd version in the matrix (D27); other versions are expected to work, since speculaire only talks to containerd and the kubelet's certificates.
  - **Upgrade order:** reflectors first, then agents, one minor at a time. A reflector accepts its own protocol version and the previous one (D2).
  - **Vulnerabilities** are reported through GitHub private vulnerability reporting (`SECURITY.md`).
- **Because:**
  - The user chose this policy.
  - One maintained line matches the project's size; backports would double CI.
- **Revisit when:** a user needs a longer-lived line; then add an LTS branch with its own CI.

## D46: musl binaries use mimalloc, always (amends D13; amended by D203, D217, D273)

- **Decision:** the musl build of `speculaire` uses plain mimalloc, without the `mimalloc` crate's `secure` feature (D217; `MI_SECURE=4` before), as its `#[global_allocator]`, through a `[target.'cfg(target_env = "musl")'.dependencies]` entry. Tool builds (Miri, fuzz, mutants) and non-musl builds keep the system allocator. The build image sets `SOURCE_DATE_EPOCH=0`.
- **Because:**
  - dedens measured it (dedens D152, D154): no gain for the attacker in any probe case, at 0.89 of the fastest allocator against mallocng's 0.68. A cargo feature would ship two binaries with different safety, and only one of them tested.
  - mimalloc's `options.c` embedded `__DATE__` and `__TIME__` up to 3.3.2; without `SOURCE_DATE_EPOCH=0` the reproducible double build (D27) differed. 3.7.3 embeds neither: the variable stays for any C dependency that does.
- **Cost:** a higher churn peak (dedens: 184 MiB against mallocng's 94) and about 16k lines of C built by `cc`.
- **Revisit when:** `just bench` (D35) shows the allocator costing more than the 5% release bar.

## D48: The required CI job is `required`; `just check` is the check (amends D27, D29; amended by D72, D374)

- **Decision:** the aggregate CI job that branch protection requires is named `required`. `just check` is called "the check". "Gate" means only the NRI gate (ARCHITECTURE.md § Vocabulary).
- **Because:** dedens calls both "the gate", which in speculaire is the component that admits containers. One word with two meanings breaks the vocabulary rule in `AGENTS.md`.
- **Revisit when:** —

## D50: The `upstream` label names only configured registry hosts (amends D34; amended by D121)

- **Decision:** a registry host with its own directory in the `hosts.toml` tree (D17) keeps its name as the `upstream` label value. Every other host is `upstream="other"`. Peer fetches leave the label empty.
- **Because:** pod authors choose registry hosts, so "a host from the registry config" was not bounded: a pod naming a new host would add series on every node. The `hosts.toml` tree is written by the admin.
- **Revisit when:** admins need per-host numbers for hosts without a `hosts.toml` directory; the audit log (D37) already names them.

## D57: One pinned toolchain, one build image, and `just dev` on macOS (amends D13, D19; amended by D58, D62, D116, D118, D125, D140, D246, D253)

- **Decision:**
  - `rust-toolchain.toml` pins stable `1.99.1` with clippy and rustfmt; the justfile pins one nightly, for rustfmt (`rustfmt.toml` uses unstable options) and `-Z` flags, and RAPx its own (D140). `rust-version` is `1.95`, which `just msrv` checks.
  - `build/Containerfile` is the one build image, from the digest-pinned `rust:<channel>-alpine` whose tag is the pinned stable. Its `build` stage has lld, mimalloc's C toolchain, cargo-auditable and rust-audit-info; its `dev` stage adds the nightly rustfmt, just and the tools of `just check` and the dependency checks.
  - On macOS, `just dev <recipe>` runs any recipe in the `dev` stage; `just musl <target>` builds in the `build` stage. Named volumes keep the cargo registry and each architecture's target directory between runs. `SPECULAIRE_CONTAINER` picks the engine, default `docker`.
- **Because:**
  - A new stable brings new clippy lints, which `-D warnings` turns into errors: an unpinned toolchain breaks the check without a change in the code. Renovate bumps the pin and the image tag together.
  - One image for both local runs and the musl build keeps one list of tool versions. Recipes that re-run themselves in a container when they detect macOS would hide where they run.
  - `1.95` is dedens' `rust-version`: the shipped binary is built with the pin, so the MSRV only bounds the std APIs the code uses (`clippy::incompatible_msrv`).
  - **Measured** (M1 step 00, Docker Desktop on arm64): `just dev check`, `just hack`, `just msrv`, `just minimal-versions` and `just deny` pass; `just musl aarch64-unknown-linux-musl` gives a `static-pie linked` binary that runs in a `scratch` image, lists its 23 crates through `rust-audit-info`, holds no machine path, and has the same SHA-256 from two clean target directories.
- **Revisit when:** a contributor builds on a machine without a container engine.

## D58: CI runs the check on the runner, and the musl build in the build image (amends D27, D57; amended by D246, D317)

- **Decision:**
  - The `check` and `deps` jobs of `ci` run their recipes on the runner, with the pinned toolchains (`just toolchains`), `Swatinem/rust-cache`, and tools from `taiki-e/install-action` at `build/Containerfile`'s versions. The `musl` jobs run `just musl` in the build image.
  - Each tool version carries a `# renovate:` comment with the same `depName` in both files, so one Renovate pull request bumps both.
  - `just musl` fails unless the binary is `static-pie linked` and carries its cargo-auditable list.
  - A `ci` job lands with the M1 step that gives it content, and joins `required.needs` then: `e2e` in step 02, `oracle` in step 06. The `fuzz` workflow lands with the first fuzz target (step 07).
- **Because:**
  - The dev image compiles its tools from source: about four minutes on every run without a layer cache, against seconds for prebuilt binaries. dedens runs its `check` the same way.
  - A job without content passes and so proves nothing in `required`.
  - **Measured** (M1 step 01, PR #3): every job passed in about 5 minutes; the CI aarch64 binary has the SHA-256 of the local `just musl` build (`3058d2cc…3833`), and `required` failed when a throwaway commit failed `check`.
- **Cost:** the tool versions live in two files; a hand edit to one of them makes local and CI runs differ until Renovate's next pull request.
- **Revisit when:** the build image is published to a registry, so CI can pull it instead of building it.

## D59: e2e is a Rust test crate on a kind cluster that `just` recipes manage (amends D27; amended by D63, D208, D214, D246)

- **Decision:**
  - `e2e/` is a workspace crate. Its suites in `e2e/tests/` drive the cluster through `kubectl` and `docker exec`, and every test is `#[ignore]`d: `just check` builds them, and `just e2e-test <minor>` runs them with `--ignored`.
  - The justfile manages the cluster: `just e2e <minor>` runs `e2e-up`, `e2e-test` and `e2e-down` (on exit, pass or fail). `e2e-up` builds `e2e/node/Containerfile`, starts the cluster `speculaire-<minor without dot>` from `e2e/kind.yaml`, copies the binary of `just musl` to each node, and waits until every node is `Ready`.
  - The justfile pins one containerd release per supported minor (D40), kind, and kubectl, each with a `# renovate:` comment. `just e2e-tools` downloads kind and kubectl into `target/e2e/`, checking their published SHA-256. The node image patches `discard_unpacked_layers = false` and `config_path` into containerd's config, and its build fails when the patch no longer applies.
  - The suites' pod image is `e2e::TEST_IMAGE`, pinned by tag and digest.
- **Because:**
  - Rust keeps the suites typed, in the language of the code they test, and needs no other runner. `#[ignore]` keeps a suite that cannot run from looking like a pass.
  - The CI job and a Mac run the same recipe; the musl binary comes from the run's own `musl` job in CI.
  - Pins let Renovate propose each bump as a pull request that e2e tests; the M0 harness resolved the newest release at run time, so a release could break a run with no change in the repository.
  - Renovate's presets skip `tests/` directories, so the image constant lives in `e2e/src/lib.rs`.
  - **Measured** (M1 step 02, Docker Desktop on arm64): `just e2e 2.3` and `just e2e 2.4` each pass in about 45 s from a warm image cache, and exit non-zero when the pod's image digest is wrong; afterwards no `speculaire-*` cluster or container remains. kind's `--wait` covers only the control plane: a worker was not yet `Ready` when the suite started. In CI (PR #4) the four legs pass in 1 to 2 minutes each, with the binary of their run's `musl` job.
- **Cost:** containerd pulls by digest whatever tag precedes it, so a wrong tag in `TEST_IMAGE` goes unnoticed until Renovate rewrites it.
- **Revisit when:** a suite needs more than one cluster at a time.


## D61: `speculaire_build_info` exists from startup, and every build has `protoc` (amends D34; amended by D68, D168, D353)

- **Decision:**
  - `speculaire_build_info` is set when the recorder is installed, with `containerd_version=""` and `nri_version=""`. NRI's `Configure` fills both (D9, M6).
  - `protoc` comes from Alpine's `protobuf-dev` in the build image, and from `taiki-e/install-action` at a Renovate-tracked release in the runner jobs of `ci` (D58).
  - `deny.toml` allows BSD-3-Clause (`matchit`, axum's router) and Zlib (`foldhash`, through `prost-build`).
- **Because:**
  - The version is the first thing to read when the gate never registers, and that is when `Configure` never came.
  - `metrics-exporter-prometheus` 0.18.3 `build.rs` runs `prost_build::compile_protos` when the `protobuf` feature is on, so every job that compiles the agent needs `protoc`.
- **Cost:** once `Configure` fills the versions, the series with empty labels stays exported; the recorder has no call that removes a series.
- **Revisit when:** M6 sets the versions: drop the empty series, or move the runtime versions to a series of their own.

## D62: Binaries live in `apps/`, libraries in `crates/` (amends D57; amended by D156)

- **Decision:**
  - `apps/<name>` holds each binary package: `apps/speculaire` (package `speculaire`, the shipped binary) and, later, `apps/loadgen`. A binary package parses arguments and calls libraries; it holds no other logic.
  - `crates/<name>` holds each library, as package `speculaire-<name>`: `crates/agent` is `speculaire-agent` today.
  - The binary's integration tests live in `apps/speculaire/tests/`, where Cargo builds the binary for them (`CARGO_BIN_EXE_speculaire`).
  - `e2e/` and `oracle/` stay at the top level.
- **Because:** the user asked for libraries and binaries apart. A library holds code a fuzz target, a test or another binary can reuse; a binary-only crate cannot be linked by them.
- **Revisit when:** Cargo lets a test, a fuzz target or another package link a binary package's code.

## D63: e2e covers containerd and CRI-O on the 3 newest Kubernetes minors kind ships (amends D27, D40, D59; amended by D94, D113, D120, D130, D193, D208, D246, D249, D266)

- **Decision:**
  - **Runtimes:** containerd and CRI-O. cri-dockerd has no NRI, so the gate cannot run there.
  - **Support window** (replaces D40's Kubernetes bullet): the 3 newest Kubernetes minors kind ships, 1.36, 1.37 and 1.38 from speculaire 0.4.0 (D266). On each, the containerd minors of D40, and the CRI-O minor equal to the Kubernetes minor. Dropping a Kubernetes or CRI-O minor is a breaking change (D40).
  - **Matrix,** each leg on `ubuntu-26.04` and `ubuntu-26.04-arm`, 14 legs: containerd 2.3 and 2.4 on Kubernetes 1.38; containerd 2.4 on 1.37 and 1.36; CRI-O 1.38, 1.37 and 1.36, each on its own Kubernetes minor. Every supported containerd minor runs on the newest Kubernetes; the newest containerd runs on the older ones.
  - **Node images:** one per runtime release and Kubernetes minor, `FROM` the digest-pinned `kindest/node` of that minor. containerd's image is D59's. CRI-O's installs CRI-O's static bundle (`cri-o.<arch>.v<version>.tar.gz`, checked against its `.sha256sum`) with the bundle's `install` script, which also points `/etc/crictl.yaml` at CRI-O; it disables containerd's unit, keeping containerd installed because kind's entrypoint rewrites containerd's config at every boot; and a drop-in sets `default_runtime = "runc"`.
  - **Cluster config:** CRI-O's kind config sets `criSocket: unix:///var/run/crio/crio.sock` for init and join. `e2e/kind.yaml`'s `ClusterConfiguration` patch names `kubeadm.k8s.io/v1beta4`, the only version kind v0.33.0 writes from Kubernetes 1.36 (`pkg/cluster/internal/kubeadm/config.go:677`); kind applies a patch naming an `apiVersion` only to that version (`pkg/internal/patch/resource.go:70`). The `v1beta3` variant left with Kubernetes 1.35.
  - **Recipes:** `just e2e <runtime> <version> [<kubernetes minor>]`, with `<runtime>` `containerd` or `crio`. containerd's Kubernetes minor defaults to the newest; CRI-O's is its own. The justfile pins one release per runtime minor and one `kindest/node` digest per Kubernetes minor, each with a `# renovate:` comment; Renovate moves each pin within its minor only, since a new minor changes the matrix. `e2e/node/<runtime>/Containerfile` takes the `kindest/node` and the release as build arguments. On CRI-O, `e2e-up` appends `e2e/node/crio/kind-patches.yaml` to `e2e/kind.yaml`. The cluster is `speculaire-<runtime><minor>-k<kubernetes minor>`, without dots, and `e2e-down` with the same arguments deletes it. The suites read the runtime, its release and the Kubernetes minor from `SPECULAIRE_E2E_*`, and check each node's `containerRuntimeVersion` and `kubeletVersion` against them.
- **Because:**
  - The user asked for every CRI runtime, tested on the Kubernetes versions speculaire supports.
  - CRI-O's minor follows Kubernetes', so one CRI-O leg per Kubernetes minor covers both. D40's "newest Kubernetes only" leaned on speculaire talking to containerd alone; CRI-O ties the runtime to the Kubernetes minor.
  - crun, the bundle's default runtime, reaches systemd's cgroup manager through D-Bus, which a kind node does not run: with it, kubeadm times out and CRI-O logs `Container creation error: cannot open sd-bus: No such file or directory`. runc uses `/run/systemd/private`, as under kind's containerd.
  - **Measured** (CRI-O spike 00, M0b): on Docker Desktop arm64, a CRI-O cluster is created in 37 to 39 s and every node turns `Ready` with runtime `cri-o://<version>`; kind's `--wait` again covered the control plane only, so the harness waits for every node. `hello` (M0 step 00) runs under every D53 setting and connects to `/var/run/crio/crio.sock` and `/var/run/nri/nri.sock`; a busybox pod runs. `crio status config` shows NRI on by default: `enable_nri = true`, `nri_listen = "/var/run/nri/nri.sock"`, `nri_plugin_registration_timeout = "5s"`, `nri_plugin_request_timeout = "2s"`, `nri_disable_connections = false`, default validator off. containerd 2.4 on Kubernetes 1.35 and 1.36 passes M0's step 00 checks. In CI (run 42999583274 of the throwaway branch `spike/crio`), the 14 legs passed on the first push, in 3.5 to 6.8 minutes each, CRI-O clusters created in 41 to 54 s.
- **Cost:**
  - 14 legs where D59 had 4.
  - `kind load` imports through containerd, so CRI-O nodes pull every image from its registry, kind's control-plane images included: each CRI-O leg depends on `registry.k8s.io` and on the test image's registry.
- **Revisit when:** kind ships a new Kubernetes minor (the oldest leaves the window), kind ships a CRI-O node image, or a containerd minor reaches its upstream end of life.

## D68: `speculaire_build_info` names the runtime (amends D61; amended by D168)

- **Decision:** `speculaire_build_info` has the labels `version`, `runtime`, `runtime_version` and `nri_version`. `runtime` and `runtime_version` are NRI `Configure`'s `runtime_name` and `runtime_version`: `containerd` or `cri-o`, and its release. All three runtime labels are empty until `Configure`, as D61 says.
- **Because:**
  - The agent runs under containerd or CRI-O (D64), and a `containerd_version` label would sit empty on every CRI-O node.
  - `Configure` names the runtime itself: containerd sends `containerd` (CRI-O spike 01), and CRI-O sends `cri-o` (v1.37.2 `internal/nri/nri.go:121`).
- **Revisit when:** D61's revisit, in M6.


## D70: The oracle lands with its pins and `version`; each subcommand lands with the port it checks (amends D29; amended by D79, D80, D81, D162, D246, D357)

- **Decision:**
  - `oracle/` is the Go module `github.com/foulsystem/speculaire/oracle`. M1 ships it with one subcommand, `speculaire-oracle version`, which prints the containerd and NRI versions it links, from its build info, as one JSON line: `{"containerd":"v2.4.2","nri":"v0.12.3"}`.
  - D29's subcommands land with the Rust ports they check: `hosts`, `config`, `reference` and `platform` in M2, `nri-runtime` and `nri-version` in M6. The CRI-O ports of M2, `registries.conf` and `certs.d` (D66), get a subcommand on `go.podman.io/image/v5` at the version the newest supported CRI-O requires.
  - Each subcommand reads cases as JSON lines on stdin and prints one JSON line per case on stdout. The Rust side is a test helper crate in `crates/` (D62) that runs the binary.
  - `just oracle` runs `gofmt -l`, `go mod verify`, `go vet`, `go test` and `speculaire-oracle version` in the digest-pinned `golang:<version>-alpine` image of the justfile. The CI job `oracle` runs it, needs no other job, and `required` needs it (D48).
  - The NRI pin moves only with containerd's: Renovate leaves NRI alone and runs `go mod tidy` after a containerd update, which raises NRI to what containerd requires. A test fails when `go mod graph` shows containerd requiring another NRI than the one selected.
- **Because:**
  - A subcommand without its port has nothing to compare against, and a test that only runs upstream code checks nothing of ours.
  - The build info is what the binary links, so `version` cannot disagree with the code the later subcommands call.
  - Renovate cannot read containerd's requirement; Go's version selection can, and the test turns any drift red.
- **Measured (M1 step 07, arm64):** `just oracle` prints `{"containerd":"v2.4.2","nri":"v0.12.3"}`; with `go get github.com/containerd/nri@v0.12.5`, `go test` fails with `github.com/containerd/containerd/v2@v2.4.2 requires NRI "v0.12.3", go.mod selects "v0.12.5"`.
- **Revisit when:** containerd 2.5 is supported (D40): the oracle moves to the newest minor by hand.

## D79: `just oracle` runs the Rust differential tests, and the oracle reaches containerd's unexported code (amends D29, D70)

- **Decision:**
  - `just oracle` builds `speculaire-oracle` into `target/oracle/` and then runs `just oracle-test`, which runs every test target named `oracle` (`cargo test --workspace --test oracle -- --nocapture`) with `SPECULAIRE_ORACLE` set to the binary. The tests run natively on Linux and in the dev image elsewhere (D57), where the static Linux binary of the machine's architecture runs too. The CI job `oracle` installs the pinned Rust toolchain and `protoc` for it.
  - `speculaire-oracle-harness` (`crates/oracle-harness`) reads the variable: unset, a test skips and says so; set to a missing file, it fails. In the job the recipe sets it, so no test passes by being skipped; `--nocapture` keeps each test's "N cases agree with containerd" line in the log.
  - `hosts` calls containerd's unexported `parseHostsFile` and `loadHostDir` through `//go:linkname` (with an empty `linkname.s`, so the declarations may lack a body); `config` runs `LoadConfigWithPlugins` and the CRI image service's decoder. Errors are answered as `{"error": ...}`, a panic of containerd's code too: a daemon would have died, which is an error for a config.
  - The `config` subcommand runs 513 times a case where containerd's version 1 migration renames two plugin sections of a file to one name, which then merge through a Go map, and answers `{"unstable": true}` when the answers differ; it runs any other case once. A test compares only the cases with a stable answer.
  - `just oracle-build` builds the binary alone. The shards of the `mutants` workflow run it and set the variable, so the differential tests judge the mutants of a port: without the oracle they skip, and a mutant that only they see counts as missed.
  - A test mutates every fuzz seed 400 times with a fixed generator (delete, replace or insert a byte of the seed) and sends the results as cases, so the corpus the fuzzers start from gets the differential check on every run.
- **Because:**
  - A parser compared with upstream only on the cases someone thought of agrees with upstream on those cases. The mutations found most of the divergences of D78, and cost about a second.
  - Linking the unexported functions checks the code containerd runs, not a copy of it; the build fails when the symbols move.
- **Measured (M2 step 00, arm64):** `just oracle` runs both tests in under 2 s once built.
- **Revisit when:** containerd exports the host config parsers: drop the linkname.

## D71: cargo-vet gates every crate version of `Cargo.lock` inside `required` (amends D27; amended by D265, D290, D339, D376)

- **Decision:**
  - `supply-chain/` holds cargo-vet's store. It imports the audit sets of mozilla, google, bytecode-alliance, zcash, isrg and embark-studios, trusts the nine crates.io publishers those sets already trust (dtolnay, cuviper, epage, kennykerr, BurntSushi, Amanieu, alexcrichton, seanmonstar, sunfishcode), and exempts the rest. Every crate is held to cargo-vet's default, `safe-to-deploy`.
  - `just vet` runs `cargo vet --locked`, which reads `imports.lock` and needs no network. In CI it is a step of the `deps (deny)` job, so `required` needs it without a job of its own.
  - A pull request that adds a crate, or bumps one that no audit or trust covers, fails `deps (deny)`. Its author, or for a Renovate update its reviewer, runs `just vet-exempt` on the branch and commits `supply-chain/`, or writes an audit or a trust instead.
  - Only the main workspace is vetted. `fuzz/` and `oracle/` run in CI and never ship.
  - `supply-chain/` is left in cargo-vet's format: taplo skips it, because cargo-vet rewrites it on each command.
  - cargo-vet is pinned, with one renovate depName, in `ci.yml` and in the dev stage of `build/Containerfile` (D58).
- **Because:**
  - Each new crate, and each new version nobody vouched for, becomes a decision a person makes in review, not a line Renovate adds.
  - Trusting the publishers the imported sets already trust lets their releases through without an exemption per bump: 63 fewer exemptions to renew.
  - An exemption covers one version, so a Renovate bump of an exempted crate fails until someone renews it. A workflow could renew it, but its pushes start CI only with a write token, which is a secret this repository does not hold.
- **Cost:**
  - A bump of one of the 72 exempted crates needs `just vet-exempt` by hand.
  - Each trust ends one year after it was written (2027-11-11): renew them with `cargo vet trust --all <user>` before then, or `just vet` fails.
- **Measured (2026-11-11, cargo-vet 0.10.3):**
  - `cargo vet init` exempts 164 crates; the six imports leave 135 exempted; the nine trusts then 72 exempted and 92 fully audited.
  - A new dependency (`bytesize 2.7.0`) fails with `bytesize:2.7.0 missing ["safe-to-deploy"]` and passes after `just vet-exempt`; `bytes` moved from an exempted 1.12.1 to 1.12.0 fails the same way; `itoa` (dtolnay) moved from 1.0.19 to 1.0.18 passes unchanged.
  - In CI, PR #20's `deps (deny)` passes; a throwaway PR adding `bytesize` fails it on `just vet`, with the same message.
- **Revisit when:** exemption renewals pass one a week, or the repository gains a write token for automation.

## D72: Coverage gates through `required`, and nextest runs the tests (amends D27, D48; amended by D289, D317, D376)

- **Decision:**
  - `just cov` runs `cargo llvm-cov nextest` on the workspace without `e2e`, whose code runs only against a kind cluster. It prints a summary, and writes the report its arguments ask for. `rust-toolchain.toml` lists `llvm-tools`. `apps/speculaire/tests/agent.rs` counts the binary it starts.
  - The CI job `coverage` writes `just cov --cobertura --output-path target/cobertura.xml` and uploads it with `actions/upload-code-coverage` (label `code-coverage/llvm-cov`). It runs on pull requests, which it checks out at their head commit, and on pushes to `main`, which give the ruleset's `code_coverage` rule its baseline. It is the only job with `code-quality: write`, and `required` needs it.
  - A failed upload only warns (`fail-on-error: false`): the upload API answers 404 to this repository, a personal account's, so the rule gets no report and blocks nothing. The job still runs every test under instrumentation and logs the summary. The action skips pull requests from forks, which would also give the rule no data.
  - cargo-nextest runs the tests of `just check` and `just cov`, configured in `.config/nextest.toml`: a test still running after 2 minutes is killed with its process group, and a test whose child still holds the test's stdout or stderr 500 ms after it ends fails. `cargo test --doc` covers doctests, which nextest skips. `e2e/` keeps `cargo test`, which runs its test binaries one after another.
  - In the build image, `just cov` cancels the path remapping of the musl rustflags (D46), which would hide from llvm-cov which files are the workspace's.
- **Because:**
  - The `code_coverage` rule does not wait for an upload: unless `required` waits for `coverage`, a pull request could merge before its coverage is known.
  - A job of its own keeps `code-quality: write` away from the tools `check` installs (and, D317, from the one that runs the tests).
  - The rule compares the pull request's head with `main`, so the report's lines must be the head's, not those of the merge commit.
  - A hung test otherwise holds the job until its 30-minute timeout, without saying which test hangs.
- **Measured (2026-11-11):**
  - 87.50 % of lines and 85.22 % of regions, on macOS and in the build image alike.
  - A planted test spawning `sleep` with the test's stdout ends `LEAK-FAIL`.
  - In PR #22, the upload failed with `Coverage upload failed (HTTP 404): Not Found` on `PUT /repos/spnngl/speculaire/code-coverage/report`, with Code Quality enabled and no code coverage setting in the repository's settings.
- **Revisit when:** the upload API accepts this repository's reports: make a failed upload fail the job again, and check that a pull request lowering coverage is blocked. Or when the first pull request from a fork arrives.

## D74: cargo-mutants tests the diff of each pull request, in shards, outside `required` (amends D27; amended by D125, D293, D341, D342, D343)

- **Decision:**
  - `just mutants` runs cargo-mutants on a worktree of `HEAD`, with `.cargo/mutants.toml`: nextest as the test tool (D72), every feature, every package's tests for each mutant (`test_workspace`), `e2e/**` excluded. `fuzz/` is a workspace of its own, which cargo-mutants never lists, so it needs no glob (`just mutants-stale` reports one as matching no file). `just mutants-diff` limits the run to the mutants of a diff against `origin/main`; `just mutants-stale` fails on an exclusion that matches no mutant, naming it.
  - `test_workspace` is on because `apps/speculaire/tests/agent.rs` starts the binary and is what sees `serve.rs` and `systemd.rs`: their package's own tests reach neither.
  - `--timeout 240` stays dedens' value. The slowest killed mutant took 11 s in its test phase. A hang is killed by nextest after 2 minutes (D72), before cargo-mutants' 240 s, so it counts as caught: a change that hangs a test is an observed change. No `mutants` nextest profile.
  - One change is excluded, with its reason in the file: `+` to `-` in `serve`'s two `Instant::now() + period`, whose polls start at once and find nothing, because no file has changed since the read before them.
  - `.github/workflows/mutants.yml` runs on pull requests that touch Rust sources, `Cargo.lock`, the cargo-mutants or nextest settings, the workflow or the justfile. `plan` lists the diff's mutants and splits them in up to 4 shards of about 40, `stale` runs `just mutants-stale`, each `shard` runs its part without a baseline, and `summary` writes the missed and timed-out mutants on the run's page. It is not in `required`.
  - cargo-mutants is pinned in `mutants.yml`, with a renovate depName; cargo-nextest's pin is that of `ci.yml`.
- **Because:**
  - A mutant no test notices is a line no test checks. Run on the diff, the cost grows with the change, not with the workspace.
  - 4 shards, not dedens' 8: the account runs 20 jobs at once, and `ci.yml` starts about 31.
  - Outside `required`, a slow or flaky shard cannot block a merge; the summary still shows each missed mutant.
- **Measured (2026-11-11, cargo-mutants 27.1.0, macOS arm64):**
  - The workspace lists 142 mutants; 19 are `e2e/` and 2 are excluded, so 121 are tested (72 of them in the config values).
  - Without `test_workspace`: 44 missed of 123. With it, before new tests: 29 missed, 71 caught, 23 unviable. After the new tests: 98 caught, 23 unviable, 0 missed, 0 timeouts, in 13 minutes (baseline: 4 s build and 2 s test).
  - PR #24 on CI: `plan`, `stale`, one shard (3 mutants: 2 caught, 1 unviable, 40 s of tests in a 66 s job) and `summary` green. A throwaway PR (#25) planted two faults: a pattern matching nothing turned `stale` red, naming it (`exclude_re matches no mutant: 'nowhere\.rs...'`); a removed test of `audit_filter` turned `shard (0)` red with `MISSED log.rs:86:39: replace && with || in audit_filter` and `log.rs:86:23: replace == with != in audit_filter` (run 43104969323), both in the `missed.txt` that `summary` prints. A throwaway docs-only PR (#26) started `ci`, `betterleaks` and `conventional-commits`, and no `mutants` run. The throwaways are closed.
- **Revisit when:** a shard nears its 350 minutes, the missed mutants pile up unread (then put `mutants` in `required`), or a hung test counts as caught too easily.

## D75: A second fuzz target writes config files from the keys (amends D27; amended by D294)

- **Decision:**
  - `config_values` fuzzes `config::parse` with a TOML document that `fuzz/src/values.rs` writes from the fuzzer's bytes. `KEYS` lists every key of `packaging/config.toml`, each with literals its parser accepts, first, and literals it refuses. A draw takes about one key in eight, as a dotted key of the root table, with a literal or a string of raw bytes. The document goes through the `config` target's round trip, now the function `round_trip`, which both targets share.
  - `config` stays for raw bytes: TOML's syntax errors, and text no list foresaw.
  - `arbitrary` comes from `libfuzzer-sys`, which re-exports it, so `fuzz/` gains no dependency and `speculaire-agent` gains no `arbitrary`, no feature and no `Arbitrary` derive.
  - `just check` holds `KEYS` to the reference file: a smoke test fails when a key of `packaging/config.toml` has no entry or an entry names no key, and another when the first literals of all keys do not parse. The target has two seeds, all zeros (the first literal of every key) and a counting pattern.
- **Because:**
  - Raw bytes rarely spell a value a parser accepts, so the `config` target stopped at the first refusal: in M1 `just fuzz config 60` (about 730 000 runs, with the dictionary) missed every panic planted after the parse, such as `prewarm.seeds >= 10`.
  - A `Config` derived from `arbitrary` would hold only values that parse, and never reach the parsers' errors.
  - A list keeps the generator readable; the unit test keeps it in step with the file.
- **Cost:** a key's literals are written by hand, and a new value type needs its own. A document names a key once, so it never tests a repeated key (the `config` target does).
- **Measured (2026-11-11, cargo-fuzz 0.13.2, macOS arm64, `just fuzz <target> 300`, `cargo fuzz coverage`):**
  - Line coverage of `speculaire-agent` after a 5-minute run, `config` corpus (3 358 817 runs, 3 879 inputs) and `config_values` corpus (1 621 597 runs, 1 540 inputs): `crates/agent/src/config/value.rs` 81.98 % (40 of 222 lines missed) and 89.19 % (24 missed); `crates/agent/src/config.rs` 60.87 % (72 of 184 missed) and 58.15 % (77 missed).
  - What `config_values` adds: a pinned trusted root, a reflector URL, their printing, a zero interval's refusal, a log filter's refusal. What it loses against `config`: the TOML syntax error's position. What neither reaches, being no part of `parse` or its round trip: the accessors (`get`, `as_str`, `env_filter`), `keep_restart_keys`, `load`, and `ParseError`'s `Display`.
  - A panic planted after the parse (`prewarm.seeds >= 10` in `round_trip`): `config_values` finds it in 10 s, 11 s and 12 s of three runs on a fresh corpus without its seeds, and in 2 s with them (the counting seed reaches it); `config` found nothing in 300 s (one run, 2 775 933 runs).
  - The `fuzz` workflow, dispatched on PR #27's branch (run 43106442458): `targets` and one job per target, `fuzz (config)` and `fuzz (config_values)`, green in 6 minutes each.
- **Revisit when:** a target's coverage stops growing before its parsers' last lines, or `KEYS` falls behind its smoke test too often.

## D76: cargo-careful runs the tests under AddressSanitizer on each pull request, in one job (amends D27; amended by D97, D140)

- **Decision:**
  - `just careful [sanitizer] [package]` runs `cargo careful test` on the pinned nightly (`nightly`), with its own target dir `target/careful` and no leak check (`detect_leaks=0`: a leak is no memory error). It names the host target, as `just fuzz` does (dedens D141). Without a package it runs `--workspace --exclude e2e`: every package but `e2e`, which needs a kind cluster. `fuzz/` is not a member; `just check` replays its seeds (D27).
  - `.github/workflows/deep.yml` has the job `careful`, running `just careful address` on `ubuntu-26.04`, on pull requests that change a Rust file, a manifest, `Cargo.lock`, `rust-toolchain.toml`, the justfile or the workflow. It is informational, outside `required`.
  - cargo-careful is pinned in `deep.yml` (`CARGO_CAREFUL_VERSION`, with a renovate depName). `just toolchains` adds `rust-src` to the nightly, for the standard library rebuild.
  - The musl allocator (D46) is out of scope: careful builds for the host's glibc target, with no mimalloc.
  - It runs on glibc Linux only, and not in `just dev` (D57): the build image is musl, where a sanitized sysroot refuses a static libc (`sanitizer is incompatible with statically linked libc`), and without `crt-static` the ASan runtime (`librustc-nightly_rt.asan.a`) is missing for the musl target. A rebuilt sysroot there lacks the C runtime objects too, with no sanitizer (`cannot open crt1.o`). macOS cannot link the sanitized builds. The image gains no cargo-careful.
- **Because:**
  - AddressSanitizer sees what the tests of safe code cannot: an out-of-bounds read or use after free behind `unsafe` in a dependency, or the unsafe code D13's `deny(unsafe_code)` will one day allow. The standard library's debug assertions check the preconditions of `unsafe` functions that a release build skips.
  - One job, not dedens' one per package: the whole run takes under 2 minutes, and a job per package takes one each of the account's 20 concurrent jobs (D74). Revisit at 20 minutes.
  - Informational, so that a nightly bump that breaks the sanitizer cannot block a merge.
- **Cost:** C dependencies (aws-lc-rs, mimalloc) are not instrumented. No local run on macOS or in `just dev`: reproduce on a glibc Linux or in a `rust:bookworm` container with `just toolchains` and cargo-careful 0.4.10.
- **Measured (2026-11-11, cargo-careful 0.4.10, `nightly-2026-10-26`):**
  - `just careful address` on a glibc container (aarch64): 26 tests, all pass, no report. PR #28 on CI: `deep` run 43110216779, `careful` green in 91 s (the `just careful address` step 55 s, uncached, the sysroot rebuild included).
  - Planted fault: a `*bytes.as_ptr().add(4)` read one byte past a 4-byte `Vec`, in a test with `#[expect(unsafe_code, reason)]`, on a throwaway PR (#29, closed): `careful` red in run 43110331343 with `ERROR: AddressSanitizer: heap-buffer-overflow`. `get_unchecked(4)` would stop earlier, on the standard library's own precondition check, with no ASan report.
  - A throwaway docs-only PR (#30, closed) started no `deep` run.
  - `just dev careful address` cannot pass: the failures above, seen on aarch64 Alpine. The Done-when item of the plan names it; it is not met, and the decision above is the observed outcome.
- **Revisit when:** the job passes 20 minutes (then one job per package, as dedens does), a nightly bump breaks the sanitized build twice in a row, or the build image gains a glibc stage.

## D77: RAPx analyses the workspace on each pull request and every week, outside `required` (amends D27; amended by D140, D376)

- **Decision:**
  - `just rapx-install` builds RAPx at `rapx_rev` (dedens' commit of RAPx's main, with its fix for async closures, safer-rust/RAPx#319) on its own nightly, `rapx_nightly` (D140), with the nightly's `rustc-dev`, `rust-src` and `llvm-tools-preview`, and Z3 (Homebrew on macOS, `libz3-dev` on Linux). `just rapx [args]` runs `cargo rapx`, by default `check -f -m` (use-after-free, double free, leaks); `just rapx opt` gives optimization hints. Its own target dir, `target/rapx`: RAPx runs `cargo clean --workspace` before each analysis.
  - `.github/workflows/rapx.yml` runs on a Monday cron, on `workflow_dispatch`, and on pull requests that change a Rust file, a manifest, `Cargo.lock`, the justfile or the workflow. One job, `rapx`, puts the `check` and the `opt` output in its summary. A new push cancels the PR's run. It is outside `required`.
  - `rapx_rev` and `rapx_nightly` move together, by hand: RAPx builds on rustc internals.
  - `build/Containerfile`'s dev stage gains no RAPx: it needs Z3 and `rustc-dev` on a pinned nightly, and a local run is `just rapx-install` once.
- **Because:**
  - A run costs a few minutes (dedens: 3 to 5), and `Box::into_raw` and `mem::forget` leak without `unsafe`, which `deny(unsafe_code)` cannot see.
  - The weekly run catches a nightly or dependency change no pull request made.
  - Outside `required`, a nightly bump that breaks RAPx cannot block a merge.
- **Cost:** `rapx` exits 0 on findings (it fails only when it cannot run), so a red job means a pin to bump, never a finding; findings are read in the summary. Here they are false positives so far.
- **Measured (2026-11-11, RAPx 0.7.65 at `8d9d0a2`, `nightly-2026-10-26`, macOS arm64):**
  - `just rapx`: exit 0 in 13 s once built, with each of the three packages (`speculaire-agent`, `e2e`, `speculaire`) checked. 15 warnings, all in safe code that expands macros or async state machines: 8 double frees and 3 use-after-frees reported in "no symbol available" at `crates/agent/src/serve.rs` and `systemd.rs` (`ping.tick().await`), 4 dangling pointers in clap's `update_from_arg_matches_mut` (`apps/speculaire/src/main.rs:23`) and `reload`. The workspace has no `unsafe`, so none is real.
  - `just rapx opt`: exit 0, 3 cloning hints (`crates/agent/src/log.rs:49` and `:58`, `crates/agent/src/telemetry.rs:30`), no other category.
  - Planted fault: `Box::into_raw(Box::new([0_u8; 64]))` in a `pub fn`, never freed: `just rapx` printed `Memory Leak detected in function planted_leak`, with the exit code still 0.
  - PR #31 on CI (`rapx` run 43113130790, `ubuntu-26.04`, Z3 from apt): green in 2 min 51 s, the install 102 s (uncached), `check` 27 s, `opt` 2 s; the same 15 warnings and 3 hints as locally, with both sections in the summary. A throwaway docs-only PR (#32, closed) started no `rapx` run.
  - `workflow_dispatch` on `main` after the merge (run 43115119048): green in 2 min 7 s, the install 76 s, `check` 20 s, `opt` 1 s.
  - Install: building RAPx from source against a Z3 that Homebrew later upgraded left `cargo-rapx` unable to start (`Library not loaded: libz3.5.3.dylib`); `cargo install --force` with the recipe's variables repairs it.
- **Revisit when:** a nightly bump breaks RAPx twice in a row (then drop the PR trigger and keep the weekly run), a PR run passes 15 minutes, or RAPx finds a real leak (then fail the job on a finding).


## D94: The e2e cluster has two reflectors behind an Envoy, an upstream registry, and a dual-stack pass on every leg (amends D63; amended by D112, D113, D130, D159, D190, D200, D208)

- **Decision:**
  - **Reflectors:** the agents of the control plane and of the first worker run `role = "reflector"` (D2 puts reflectors on control-plane nodes; kind's second control plane would add an etcd member and kind's own balancer for nothing the peer suites test). Both are in every agent's `reflector.members`, by node name and kind-network address, port 7483; the second worker is the client no reflector runs on.
  - **Balancer:** `just e2e-up` starts `<cluster>-lb` on kind's network: Envoy, at the release that kind v0.33.0 runs in front of its API servers (`pkg/cluster/internal/loadbalancer/const.go:20`, a tag there, a digest in the justfile), with a static config that passes TCP through on 7483 to both reflectors' `reflector.listen`, round robin, with a TCP health check every second. Every agent's `reflector.url` is `https://<balancer address>:7483`. To stop a backend, `e2e::balancer::Balancer::stop` rejects the balancer's connections to port 7483 on that node with a TCP reset, until its guard drops; the health check fails and the balancer moves on. The agent stays up, so the same helper serves "a reflector is gone for discovery", and an outage of the agent itself (`Cluster::stop_agent`) stays a separate case.
  - **Upstream:** `just e2e-up` starts `<cluster>-upstream.e2e.test`, D88's registry image on port 80, and points every node's runtime at it over plain HTTP before `speculaire configure`. `e2e::upstream::Upstream::push` creates an image of one random layer, so no node holds its blobs; `requests` parses the access log into (method, path, status), and `blob_gets` counts the `GET`s of each blob of an image.
  - **Node helpers** (`e2e::node`): stop, start, restart, reload, kill and reset (empty logs, restart) an agent, and read its PID and logs (D200); a `tc netem` qdisc on the node's `eth0` until its guard drops; corrupt the file a node serves a blob from (containerd's content store, the agent's blob cache on CRI-O); read a node's metrics.
  - **Dual stack:** `SPECULAIRE_E2E_IP_FAMILY=dual` makes `just e2e-up` write `networking.ipFamily: dual` and name the cluster `<cluster>-dual`; the balancer, `reflector.url` and `reflector.members` then use IPv6 addresses. The Kubernetes argument stays last, and the variable selects the family for `e2e-test` and `e2e-down` too.
  - **Legs:** each of the 14 legs runs the suites twice, IPv4 then dual stack, netem included. `e2e-down` with arguments removes only its cluster's containers, by the label `speculaire-e2e.cluster=<cluster>`.
- **Because:**
  - Step 00 of M3 asks for a cluster where peers are testable: nodes that pull from each other, two reflectors behind an L4 balancer as D2 deploys them, and an upstream whose access log tells which blobs did not come from a peer.
  - Rejecting at the node rather than rewriting Envoy's endpoints keeps one generator of Envoy's config, the recipe.
  - A fresh random image is the only one no node can hold: containerd shares content by digest across images, and CRI-O reuses layers.
  - **Measured:** on Docker Desktop arm64, `just e2e-up` brings up both runtimes in both families, and the suites pass on containerd 2.4 (IPv4 and dual) and CRI-O 1.36 (IPv4) and 1.37 (dual); a pull of a new image through the mirror `GET`s each of its blobs once from the upstream; a 300 ms netem delay raises the TCP connect time from a node to the kubelet of another to 0.3 s. In CI (run 43424016737), the 14 legs passed both passes, netem included on `ubuntu-26.04` and `ubuntu-26.04-arm`; containerd legs took 2.8 to 3.2 minutes and CRI-O legs 5.5 to 6.3, against 1.5 to 2.1 and 3.3 to 3.5 before (run 43408250321).
  - On the runners, `systemd-socket-activate --inetd` closed its connections before the child's output arrived, so the stand-in listener is a Perl one-liner.
- **Cost:**
  - Every leg runs the suites twice: containerd legs take about 1.5 times as long and CRI-O legs 1.8 times, still under a quarter of the e2e job's 30-minute timeout.
  - `tc netem` needs `sch_netem` in the host's kernel: Docker Desktop's and the runners' have it.
  - Until step 02 of M3 the reflectors listen on nothing, so `e2e/tests/harness.rs` puts a stand-in listener on port 7483 to check the balancer.
- **Revisit when:** a leg passes 20 minutes (then the dual-stack pass and the slowest peer suites move to a nightly workflow), or kind's balancer image changes.


## D106: The bench's kind tier runs speculaire without gate or policy, with the e2e cluster's reflectors (amends D35; amended by D114, D178, D227, D236)

- **Decision:**
  - **Image sets:** `just bench <kubeconfig> [<set>...]` runs the tool's `measure` once per set, each set being `<size>-<layers>`, 10 MB and 100 MB in 1 and 4 layers by default. `suite` always adds the 1 GB sets.
  - **speculaire's settings,** until the gate (M5) and the policy (M6) exist: `packaging/config.toml`'s defaults, with `role = "reflector"` on every node labelled `node-role.kubernetes.io/control-plane`, those nodes in `reflector.members` by `InternalIP` and port 7483, and `reflector.url` on the first of them. The run has no `gate.mode`, no policy and no `speculaire_gate_seconds`, so it prices the mirror and the peers only. The real-cluster tier puts `reflector.url` on its balancer (D2).
  - **Agent cost:** CPU time per set is the growth of the cgroup's `usage_usec` across the set; peak memory is `memory.peak` at the end of the run, page cache charged to the cgroup included. Both report the node with the most.
  - **Node pod:** Debian slim, pinned by digest: busybox's `nsenter` has no `-a`.
  - **Workflow `bench`:** nightly at 03:00 UTC and on dispatch, `just e2e-up containerd 2.4` on the newest Kubernetes, then `just bench` on it, on `ubuntu-26.04` and `ubuntu-26.04-arm`, 60 minutes each. The tables go to the job summary and `target/bench` to an artifact. The arm64 runner registers QEMU for amd64 first: the bench images are amd64 only. Dispatch runs the kind tier until the real-cluster tier has a cluster.
  - **Pins:** `spegel-org/benchmark`, Spegel's chart, Helm and the node pod's image, in the justfile, tracked by Renovate.
- **Because:**
  - Step 08 of M3 asks for the kind tier now; the gate and the policy arrive in M5 and M6.
  - On kind, the 1 GB sets would take most of the budget for numbers one host cannot make real.
  - The e2e cluster's balancer exists only in kind (D94); the first reflector serves `Members` as well.
  - **Measured:** the first run (43702879308, Kubernetes 1.37.0, containerd 2.4.2, Spegel v0.8.1) took 12 minutes on each runner, `just musl` 5.5 and `just bench` 5. Two workers pull, so p50 is the faster pull and p95 the slower. p50 pull seconds, no mirror / Spegel / speculaire:

    | Set | Phase | amd64 | arm64 |
    |---|---|---|---|
    | 10MB-1 | create | 1.07 / 0.93 / 0.81 | 1.21 / 1.90 / 1.09 |
    | 10MB-1 | update | 0.75 / 0.11 / 0.28 | 0.87 / 0.10 / 0.34 |
    | 10MB-4 | create | 0.99 / 1.06 / 1.05 | 1.10 / 1.17 / 0.97 |
    | 10MB-4 | update | 0.85 / 0.11 / 0.41 | 0.93 / 0.11 / 0.95 |
    | 100MB-1 | create | 3.73 / 3.72 / 1.85 | 3.88 / 3.89 / 2.00 |
    | 100MB-1 | update | 2.56 / 0.80 / 1.16 | 1.52 / 0.67 / 1.10 |
    | 100MB-4 | create | 2.13 / 2.62 / 1.85 | 2.42 / 2.37 / 1.83 |
    | 100MB-4 | update | 1.40 / 0.98 / 1.00 | 1.36 / 0.62 / 1.11 |

    An update rolls one worker at a time, so its p50 is the second worker's pull from the first: speculaire's takes up to 0.8 s more than Spegel's. Per set, speculaire used 0.03 to 0.30 CPU seconds against Spegel's 0.08 to 0.20, and peaked at 233 MiB on amd64 and 215 on arm64 against 31 and 33. On Docker Desktop arm64, `just bench` writes the same tables in 9 minutes.
- **Cost:** 25 runner-minutes a night, and the kind tier's numbers carry no release bar.
- **Revisit when:** the gate and the policy exist (then D35's third run applies in full), or a run passes 45 minutes.


## D107: Hot paths borrow, reuse and keep fixed sizes on the stack; each change shows its saving (amends D13; amended by D189, D344)

- **Decision:** code on a per-request, per-blob, per-frame or per-agent path follows these rules, in this order:
  - **Borrow:** parse into types that borrow the input (`&str`, `&[u8]`) and convert to owned data once, where it must outlive the input. Share a buffer that outlives one owner as `bytes::Bytes`, sliced, never copied.
  - **Reuse:** a loop that fills a buffer allocates it once and `clear()`s it each turn. A reader keeps one read buffer for its connection.
  - **Stack:** a value of fixed size lives on the stack: a digest is `[u8; 32]`, a frame header is an array. A small collection with a known bound uses an array or `arrayvec`; `smallvec` only where a measure shows most values fit inline.
  - **Fixed layouts:** a binary header of fixed layout (the D105 frame length, NRI's ttrpc header) is read and written through `zerocopy` types (`FromBytes`, `IntoBytes`, `big_endian::U32`), not by hand-shifted bytes. `unsafe_code` stays `deny`: `zerocopy`'s derives are the only way to such layouts.
  - Cold paths (startup, config reload, errors) stay plain: owned `String`s and `Vec`s where they read better.
- **Because:** the reflector's memory was its connections' buffers (D104, D105: 49 KB per connection under gRPC, 9 KB with our framing), and pulls through speculaire trail Spegel's by up to 0.8 s (D106). Allocations and copies on hot paths cost both, and the allocator's secure mode (D46) makes each allocation dearer.
- **Proof:** a change made for speed or memory names its measure in the commit body: `just bench-micro-diff`'s instructions and allocations (D344), a DHAT profile from `just valgrind`, `just load`, or `just bench`. A change that only removes an allocation or a copy, keeping the code as clear, needs no measure.
- **Cost:** lifetimes in parsed types, and `zerocopy` (a Google crate with no runtime dependencies) to vet (D71).
- **Revisit when:** a lifetime spreads through more than one crate's public API, which then takes owned or `Bytes` data instead.

## D109: Catalog rows of metrics not built yet name their milestone (amends D34; amended by D182, D229)

- **Decision:**
  - A row of `docs/metrics.md` whose metric no code emits yet gets a `Planned` cell naming the milestone that builds it (`M4`, …). The change that builds the metric removes the cell.
  - `crates/agent/src/telemetry.rs` has a unit test that runs every `describe` function of the agent, the mirror and the reflector under a recording `metrics::Recorder`, and fails unless the names described are the rows without a `Planned` cell.
  - The tests of `/metrics` (`apps/speculaire/tests/agent.rs`, `e2e/tests/unit.rs`) keep failing on a metric missing from the catalog.
- **Because:**
  - D34's test of a listed metric never emitted cannot pass while the catalog holds 11 metrics of M4 to M6, and the catalog is where their labels are agreed before the code.
  - One agent's `/metrics` never holds every metric: the reflector's only on its role, the relay's only on CRI-O, a labelled counter only once counted, and histograms only in protobuf. Every metric is described once in code, so the described names are the complete list, in a test of milliseconds with no runtime.
- **Cost:** a metric described but never set passes. A metric set but not described is caught by the tests of `/metrics` only when they emit it.
- **Revisit when:** a metric is set without its `describe`, or the catalog is generated from the code.

## D112: The e2e cluster has four upstreams and a signed test image; the proxy throttles and a node can lose an upstream (amends D94; amended by D120, D141, D164, D268)

- **Decision:**
  - **Start:** after `kind create cluster`, `just e2e-up` runs `cargo run -p e2e --bin upstreams` (`e2e::upstream::start`). It starts the upstreams, pushes the test images to each, writes each node's runtime config for them and restarts the runtime, before the agents are installed. Each upstream is `<cluster>-<role>.e2e.test` (`e2e::upstream::Kind`), and `e2e-down` removes it by the cluster's label:
    - **`upstream`:** D94's, `registry:3` on plain HTTP, which the runtime config names.
    - **`referrers`:** zot (`zot-minimal` v2.1.23) on plain HTTP, port 80, which the runtime config names: the referrers API.
    - **`private`:** `registry:2.8.3` on TLS behind `docker_auth` 1.14.0 at `<cluster>-token.e2e.test:5001`, M2's private registry (D88). Its CA and the login are only in the runtime config: on containerd, `registry.configs."<host>".auth` in `config.toml` and `ca` in the host's `hosts.toml`; on CRI-O, an entry in `registries.conf.d`, `/etc/containers/certs.d/<host>/ca.crt`, and `/etc/crio/e2e-auth.json`, which a drop-in names as `global_auth_file`.
    - **`public`:** `registry:3` on TLS, its CA in each node's system trust store, with no `hosts.toml` and no `registries.conf` entry.
  - **Test images:** `e2e/signed:1` and `e2e/unsigned:1` are the suites' busybox (`e2e::TEST_IMAGE`) for the node's platform, each with its own annotation, so its own digest. They are built once per cluster in zot: `cosign` v3.1.3, in its container with a key pair made for the run, signs and attests `e2e/signed:1` offline (`--key`, `--tlog-upload=false`, `--use-signing-config=false`). It writes a signature, a SLSA provenance (`e2e/fixtures/slsa.json`) and an SPDX document (`e2e/fixtures/spdx.json`) as Sigstore bundle referrers, then a legacy signature and SLSA attestation (`--new-bundle-format=false`) under the `.sig` and `.att` tags. `regctl image copy --referrers --digest-tags` copies both images to the three others, which list the referrers under the fallback tag `sha256-<hex>`. Each node holds the public key at `/etc/speculaire-e2e/cosign.pub`.
  - **Access logs:** `Request` holds the user agent, from registry's combined format and from zot's JSON entries.
  - **Proxy:** `e2e::registry::Proxy`, the proxy the suites put in front of a registry: its `throttle(pattern, retry_after, times)` answers `429` with `Retry-After` to the next `times` requests whose path matches, or to all with `None`, until `unthrottle`. The proxy logs every request in the combined format, which `Proxy::requests` reads.
  - **Reject:** `Cluster::reject(node, host)` resets the node's TCP connections to every address of the host's container, with `iptables` and `ip6tables`, until its guard drops, as `Balancer::stop` does.
  - The relay suite writes its logins to CRI-O's `global_auth_file` and restores it after.
- **Because:**
  - Step 00 of M4 asks for the upstreams the verification suites pull from: one with the referrers API, one without (registry:2 and :3 answer `404` there, so clients fall back to the tag), one with a login and a CA only the runtime knows, and one the runtime config does not name.
  - zot implements the referrers API of distribution spec 1.1, ships as one static binary in a multi-arch image, and logs each request with its user agent.
  - Signing in zot puts the referrers where the API lists them; `regctl` then writes the fallback tag as a client must for a registry without the API.
  - The cluster reaches nothing beyond kind's network, and cosign v3 fetches the public-good signing config through TUF by default (`cmd/cosign/cli/options/sign.go:164`, `attest.go:132` at v3.1.3).
  - Rust rather than bash: the harness's `Certificates` and `TokenServer` already make the private registry, and a failure names the command that failed.
  - **Measured:** on Docker Desktop arm64, `e2e/tests/upstreams.rs` and every other suite pass on containerd 2.4 and CRI-O 1.37. A node pulls both images from each upstream with its own config only. zot lists the three referrers; registry:2 and registry:3 answer `404` there and list the same three under the fallback tag; all four serve the `.sig` and `.att` tags. The proxy answers `429` with `Retry-After` and logs the client's user agent. A rejected upstream fails at once from its node and answers the others. Building and copying the test images took 9.7 to 16.4 s, and 64.8 s while other builds shared the machine. In CI, an e2e leg (both passes) took 9.0 to 10.9 min, from 8.2 to 9.5 min before (runs 43728506365 and 43717787646).
- **Cost:** two more images from ghcr.io, and 10 to 20 s for the test images, in each `just e2e-up`.
- **Revisit when:** registry:3 gains the referrers API, or cosign drops the legacy `.sig` and `.att` formats.

## D113: Pull requests run the newest containerd and CRI-O legs; main runs all 14 (amends D63, D94; amended by D160, D190, D208, D249, D374)

- **Decision:**
  - On a pull request, `ci.yml`'s `e2e` runs 4 of D63's 14 legs: containerd 2.4 and CRI-O 1.37, both on Kubernetes 1.37, on both architectures, each with both of D94's passes. A push to `main` runs all 14.
  - Every other leg carries `main-only: true`, and the matrix's `exclude` drops those legs on pull requests, so their jobs never start. Job names stay D63's, and `required` still needs `e2e` (D48).
  - When D63's matrix changes, the newest containerd and the newest CRI-O stay unmarked.
- **Because:**
  - With about 15 pull requests open at once, 14 legs each left pull requests waiting hours for runners. A leg takes 9 to 11 minutes (D112): about 140 runner-minutes per push at 14 legs, 40 at 4.
  - The newest pair runs every suite on both runtimes and both architectures. The other legs differ only in the runtime or Kubernetes minor, which few changes touch.
  - A job's `if` cannot read matrix values, and a skipped step still starts its job on a runner.
- **Cost:** a regression on an older runtime or Kubernetes minor shows on `main` after the merge. Whoever merges watches `main`'s run and fixes forward.
- **Revisit when:** runners keep up with 14 legs per pull request, or `main` breaks on a `main-only` leg twice in a milestone.

## D114: The bench's peak memory is the cgroup's `anon`, page cache shown apart (amends D35, D106)

- **Decision:**
  - **Sampled:** during each set, `bench/node/usage.sh` reads `anon` and `file` from the agent's cgroup `memory.stat` every second, on every node. `memory.peak` is no longer read.
  - **Reported:** per set and node, the peak of each in `results.json` (`memory.anon`, `memory.file`); the table shows, per agent, the highest peak of each over the sets, on the node with the most.
  - **Release bar:** D35's peak memory is the peak of `anon`. `file` carries no bar.
- **Because:** `memory.peak` counts the page cache charged to the cgroup with the process's own memory, and the kernel reclaims page cache under pressure, `anon` only by swapping. In D106's first run speculaire peaked at 215 to 233 MiB against Spegel's 31 to 33, and nothing told the two apart.
- **Measured:** the first run (amd64, arm64) gave speculaire an `anon` peak of 115.5 and 121.5 MiB against Spegel's 21.3 and 23.3, and a `file` peak of 25.6 and 0.8 MiB. Page cache explains little of D106's 215 to 233 MiB: kernel memory, such as socket buffers, or peaks shorter than a second hold the rest.
- **Cost:** a one-second sample misses a peak shorter than a second, and a sampler per node runs through each set.
- **Revisit when:** the agent pins page cache the kernel cannot reclaim, such as by locking or mapping blobs.

## D116: Metrics and spans say where a pull spends its time; profiles run in a glibc image on frame pointers (amends D13, D34, D37, D57, D104; amended by D230, D232, D233, D273, D376)

- **Decision:**
  - **Metrics** (catalog in `docs/metrics.md`, D34):
    - `speculaire_mirror_first_byte_seconds` gets a `source` label: `local`, `peer` or `upstream` for where the bytes came from, `fall_through` for the `404`.
    - `speculaire_mirror_body_seconds{kind,source}`: from the request to the body's last byte, for a body sent to its end.
    - `speculaire_peer_fetch_seconds{result}`: one observation per attempt at one holder, with the results of `speculaire_peer_fetches_total`.
    - `speculaire_peer_upload_seconds`: one observation per blob body sent to a peer, from its request to its last byte.
    - `speculaire_reflector_resync_seconds`, on the reflector: per agent connection, from its accept to the commit of the agent's opening `Snapshot`: what a restarted reflector waits for each agent (D103, D104).
    - `speculaire_runtime_alive_tasks` and `speculaire_runtime_global_queue_depth`: gauges read from tokio's stable `RuntimeMetrics` at each scrape. They come from inside the process, where node-exporter cannot see; memory, CPU and file descriptors stay with node-exporter (D34).
    - Each handle is registered once, at start or at the first use of its label values, and kept: a hot path never looks a metric up by name (D107).
  - **Spans**, at `DEBUG` under `log.filter` (D37): one per mirror request (`kind`, `digest`, `source`, `result`), one per peer fetch attempt (the peer's address, the holder's rank), one per reflector connection (the node identity). A span records no header, token or credential.
  - **Span timings:** the setting `timings` of `[log]`, default `false`, reloaded live, logs each span's busy and idle time when it closes (`FmtSpan::CLOSE`). A JSON layer on stderr logs these closes, and no event, under either sink: `tracing-journald` has no span events, and systemd sends stderr to the journal too. A second reloadable `EnvFilter` holds `log.filter` for that layer.
  - **Profile image:** `build/Containerfile`'s `profile` stage, from the digest-pinned `rust:<channel>-slim-trixie` (glibc), holds perf, Valgrind, inferno and rustfilt. `just profile` and `just valgrind` build the release binaries with line tables in it and run them in a privileged container.
  - **`just profile <target>`:** perf samples each agent of the run at 999 Hz through its frame pointers, attached by pid so that the agent itself gets the run's `SIGTERM`. Each agent gets a folded stack file and an SVG flamegraph in `target/profile/<target>/`, next to the run's report. Targets: `load`, D33's load for 30 s; `peer`, 30 pulls of a 64 MiB blob.
  - **Peer pull:** `speculaire-loadgen peer` (`crates/load`) starts a reflector, a holder and a puller as `speculaire agent`s on fake containerds. Each node's containerd config puts `root` in its temporary directory, where the holder's blob is (D110); a test pulls twice. The puller's fake answers `Content/Info` with `NotFound`, so its mirror fetches from the holder. A client with the mirror's client certificate pulls the blob without `Range`, as containerd does, and the report gives the time to the first and the last byte.
  - **`just valgrind`** runs in the profile image as well, and adds DHAT on the agents of a peer pull (5 pulls of 16 MiB). The `deep` job runs it on the runner's Docker.
  - **Frame pointers:** every Linux build, release and musl binaries included, has `-C force-frame-pointers=yes` (`.cargo/config.toml`), so that perf and eBPF profilers walk a node's stacks without DWARF.
- **Because:**
  - Pulls through speculaire trail Spegel's by up to 0.8 s (D106), and the metrics could not say where: one first-byte histogram, without the source, the body or the peers' side.
  - A label per digest or peer would break D34's bound; a debug span carries them for one node, for the time of a diagnosis.
  - Tokio's queue and task counts exist only inside the process.
  - perf ships in Debian, attaches to a running pid, runs in Docker Desktop's VM, and its folded stacks need no browser; samply's profiles need the Firefox Profiler. Valgrind needs glibc's allocator (D46), and one image gives the laptop and the `deep` job the same Valgrind and protoc.
  - A frame-pointer walk costs perf no DWARF unwinding and works on the shipped binaries.
  - **Measured** (Docker Desktop, arm64, 10 CPUs, loopback): the peer pull's p50 to first byte / last byte is 3.2 / 4.1 ms for 1 MiB, 17.4 / 27.7 ms for 10 MiB and 100.8 / 188.1 ms for 64 MiB. The first byte waits for the whole blob to be fetched, hashed and staged (D102): about 1.5 ms per MiB, more than half of the pull. Under perf, a 64 MiB pull costs the puller 182 ms of CPU and the holder 64 ms. In the puller: SHA-256 18%, on the task that reads from the peer; TLS decryption 9% and encryption 9%; socket reads 8% and writes 6%; the blocking pool's writes to the staging file 12% and reads back from it 8%; `memcpy` 8%. In the holder: TLS encryption 25%, file reads 22%, socket writes 16%. On loopback the blob path costs milliseconds per 10 MB, so most of D106's gap at 10 MB, 0.17 to 0.24 s, lies outside it; the metrics above, on kind, are to find where.
  - **Measured** on kind with `just bench` (D106): Docker Desktop, arm64, 3 nodes, Kubernetes 1.37.0, containerd 2.4.2, Spegel v0.8.1, each agent's `/metrics` read before and after each set, 2 runs. The update's p50, one worker pulling what the other holds, is 0.55 to 0.59 s at 10 MB and 0.73 to 0.86 s at 100 MB through speculaire, 0.04 to 0.12 s and 0.20 to 0.30 s through Spegel. That pull reaches the mirror only by digest, and all of it from a peer. Its mirror took, per blob, 7 ms to the first byte and 10 ms to the last at 10 MB, 32 to 42 ms and 49 to 80 ms at 100 MB; 3 ms per manifest and 0.2 ms per lookup. The rest is containerd resolving the tag at the registry, as D6 has it: a `crictl pull` by tag of an image the node holds, without a mirror, takes 0.44 to 0.48 s against ghcr.io. Spegel resolves tags from its peers (`--resolve-tags`, on by default). So D6 makes most of D106's gap, about 0.45 s; the mirror's 0.03 to 0.16 s is the rest, and the first byte's wait for the whole blob (D102) half of that.
  - **Measured**, frame pointers, on the same host shared with other builds, without then with the flag, alternated: the arm64 musl binary grows 0.8% (10.57 to 10.66 MB). `just bench-micro`, 4 rounds each: the index lookup's median 1.7 to 4.2 µs without and 1.3 to 2.8 µs with, SHA-256 of 16 MiB at best 5.14 ms both. `just load --agents 2000 --measure-only`, 2 rounds each: peak RSS 181 and 181 MiB without, 182 and 185 MiB with; resync 16.8 and 9.0 s without, 12.0 and 10.8 s with; lookup p99 345 µs and 2.8 ms without, 205 µs and 2.8 ms with (the second round of each ran beside other builds). No difference stands out of the noise.
- **Cost:** profiles need a privileged container. The `deep` job's Valgrind build starts cold each run. Frame pointers cost one register and a push per call, below what the measures above can show; a release still checks its pulls against Spegel with `just bench` (D35).
- **Revisit when:** a diagnosis needs off-CPU time (perf's `--off-cpu`, or eBPF); or frame pointers cost more than 2% in `just load` or `just bench`.

## D118: `just dev` mounts the tree at its own path and builds it in its own directory of the volume (amends D57; amended by D125)

- **Decision:**
  - `just dev <recipe>` mounts the tree at its host path, and the git directory of a linked worktree at its own, and sets `CARGO_TARGET_DIR` to `/target<host path>` in `speculaire-dev-<arch>`. The registry volume stays shared.
  - `just musl`, `just conformance` and `just load` keep `/src` and `speculaire-musl-<arch>`: `.cargo/config.toml` remaps `/src` out of the release binary, which D57's reproducibility measure holds to.
- **Because:** every worktree was mounted at `/src` and built in `/target`. Cargo tracks a source by path and mtime, so a worktree run after another one reused artifacts of the other's sources: `just dev check` tested old code, and doctests failed with "can't find crate for `speculaire_*`".
- **Measured:** worktrees A (this change) and B (A plus a failing test) ran `just dev check` one after the other: B ran 573 tests and failed on its own, then A ran its 572 and passed, recompiling nothing: each built in its own directory of the volume, about 7 GB each.
- **Cost:** each worktree builds from scratch once, and its directory stays in the volume after the worktree is removed, until deleted (`docker run --rm -v speculaire-dev-<arch>:/target alpine rm -rf /target<path>`).
- **Revisit when:** parallel worktrees run `just musl`, which then reuse each other's artifacts the same way.

## D120: e2e pulls Docker Hub's images through mirror.gcr.io and the ECR Public Gallery (amends D63, D112; amended by D122, D246)

- **Decision:**
  - **Order:** an image of Docker Hub comes from mirror.gcr.io, then, for an official image (`library/`), from `public.ecr.aws/docker`, then from Docker Hub, as spnngl/images' builds do (`.github/actions/bake-build/action.yml:80-90`).
  - **Host:** the harness pulls each image through `e2e::hub::pulled`, which tries the sources in that order and uses the first that serves it; `regctl image copy` from Docker Hub tries them the same way (`e2e::hub::from_first`). `just e2e-up` pulls `kindest/node`, the node images' `alpine` and Envoy through the `pull` binary of the same crate.
  - **Nodes:** each node image carries the mirrors in its runtime config: `/etc/containerd/certs.d/docker.io/hosts.toml` (`e2e/node/containerd/docker-hub.toml`) and `/etc/containers/registries.conf.d/10-docker-hub.conf`. `speculaire configure` puts the mirror before them (D66, D82), and the agent takes them as the registry's sources, in order (D78).
  - The references stay `docker.io/…@sha256:…`, which Renovate tracks.
- **Because:**
  - CI runners share Docker Hub's anonymous pull limit: legs failed on `429` from a node's pull of busybox (runs 43754605532, 43761469786).
  - Every image is pinned by digest, so each source serves the same bytes or none. mirror.gcr.io and `public.ecr.aws/docker` served busybox 1.37.0 under the same digest.
  - A login needs a secret that pull requests from forks do not get.
  - `public.ecr.aws/docker` mirrors the official images alone, under the path `docker/library/`: containerd reaches it with `override_path`.
- **Cost:** the e2e nodes' runtimes run with mirrors that a default node lacks, and the `configure` suite edits containerd's `docker.io/hosts.toml` as the admin's. mirror.gcr.io caches popular images only; any other falls through to Docker Hub. The build image (`rust`), `golang`, `debian` and `binfmt` of the other recipes still come from Docker Hub.
- **Revisit when:** a mirror fails a leg, or Docker Hub lifts the limit for CI runners.

## D122: The justfile's recipes pull Docker Hub's images through D120's mirrors (amends D120)

- **Decision:**
  - `just hub-pull <image>` tries D120's sources in order and prints the reference it is there under. It replaces the e2e crate's `pull` binary, so no recipe builds Rust to pull an image.
  - `just image <stage>` builds `build`, `dev` and `profile` of `build/Containerfile`. It pulls the stage's base through `hub-pull` and passes it as the named build context of the `FROM` reference (`--build-context <reference>=docker-image://<pulled>`), as `just e2e-up` does for the node images' `alpine`.
  - `oracle-build` and `conformance` run `golang`, and the bench workflow runs `binfmt`, under the reference `hub-pull` prints. The bench pods' `debian` comes through the nodes' mirrors (D120).
  - The `FROM` lines and the justfile's variables keep `docker.io/…@sha256:…`, so Renovate's extraction is unchanged.
- **Because:**
  - CI's musl, conformance and oracle jobs, the mutants shards and the load, deep and bench workflows pull these images, under the same anonymous limit as e2e.
  - Each source serves the digest's bytes or none: two clean builds of the musl binary on the base pulled from mirror.gcr.io have the same SHA-256 (D57).
- **Cost:** `docker build` of `build/Containerfile` without `just image` still pulls its base from Docker Hub, off CI (D318).
- **Revisit when:** D120 is revisited.

## D125: Off Linux, `just mutants` runs in the dev image and builds in the volume (amends D57, D74, D118; amended by D293)

- **Decision:**
  - Off Linux, `just mutants`, and so `just mutants-diff`, runs itself through `just dev`, and says so on stderr.
  - `just mutants` builds in `mutants/target` below `CARGO_TARGET_DIR` when set, else below `target/`: in `just dev`, the worktree's directory of `speculaire-dev-<arch>` (D118); on Linux and CI, `target/mutants/target` as before.
  - The dev image has cargo-mutants, at `mutants.yml`'s version under the same `depName` (D58).
- **Because:**
  - macOS compiles `#[cfg(target_os = "linux")]` code out, so no test there can catch its mutants: #161 merged with 3 mutants of `crio/images.rs`'s inotify watch missed, which CI's shards found (#172). Run by itself, a macOS author's pre-push `just mutants-diff` now tests what the shards test.
  - D57 kept recipes from re-running themselves in a container, which hides where they run; `just oracle` already does (D79), and the message names the place. A step that needs remembering is one a pre-push run skips.
  - On the bind mount, cargo misses the rlibs it just built: every mutant fails with `E0463 can't find crate`, and cargo-mutants counts it unviable and exits 0.
- **Measured** (Docker Desktop, arm64, from macOS):
  - `just mutants-diff` of a throwaway commit adding an untested Linux-only `wake()` to `crio/images.rs`: 7 mutants in 5 min 24 s, 4 missed, 2 caught, 1 unviable, exit 2. Built on the bind mount (`CARGO_TARGET_DIR` below the tree): 7 unviable, each `can't find crate for oci_spec`, exit 0.
  - `just mutants --file crates/runtime/src/crio/images.rs` on `main`: 15 mutants in 7 min 43 s, 9 caught, 6 unviable, none missed, exit 0.
- **Cost:** a run off Linux needs a container engine; mutants of code built only off Linux, such as `crio/images.rs`'s stand-in `watch`, go untested, as on CI. Each worktree's mutants build stays in its directory of the volume (D118).
- **Revisit when:** speculaire runs on an OS other than Linux, or a contributor builds without a container engine (D57).

## D130: The rate-limit suite runs in the IPv4 pass only (amends D63, D94; amended by D141, D159)

- **Decision:** `e2e/tests/limits.rs` returns at once in the dual-stack pass (D94): its test runs once per leg, in the IPv4 pass, on both runtimes. Every other suite runs in both passes.
- **Because:** the test waits out a 120 s `Retry-After`, and what it checks, a host paused and taken up again, does not depend on the address family. Twice per leg would add 2 min to each of the 14.
- **Measured (M4 step 02):** locally on Docker Desktop arm64 with kind, the suite's test took 130 s on containerd 2.4 and 138 s on CRI-O 1.37; both images' artifacts were in the store 120.6 s after the `429`. On PR #179's CI the test took 130 s in the IPv4 pass of each leg, and the legs 13.4 min (containerd 2.4, x86_64), 13.1 min (containerd 2.4, arm64) and 16.0 min (CRI-O 1.37, arm64).
- **Revisit when:** a leg nears its 20 min budget, then the suite goes nightly; or the pause depends on the address family.

## D140: The pinned nightly keeps the parallel frontend's default; RAPx gets its own nightly (amends D57, D76, D77)

- **Decision:**
  - `nightly` moves to `nightly-2026-11-17`, past `nightly-2026-11-14`, which turned rustc's parallel frontend on with 2 threads by default. No recipe sets `--jobs-frontend`: rustfmt, `-Z direct-minimal-versions`, cargo-careful and cargo-fuzz run with the default.
  - `rapx_nightly` pins RAPx's own nightly, `nightly-2026-10-26`, which moves with `rapx_rev`, by hand. `just rapx-install` and `just rapx` use it; nothing else does.
  - No nightly recipe for the local check loop: `cargo check` and `cargo clippy` stay on the pinned stable, everywhere.
  - Stable keeps the sequential frontend, and so the musl build and every binary we ship.
- **Because:**
  - More threads than 2 bought nothing measurable on this workspace; 8 slowed the fuzz build. Cargo already runs about as many crates as cores, so the frontend's threads only help the few crates compiled alone.
  - The edit-check loop takes about 1 s on stable already, on macOS and in `just dev`; the nightly saves at most 0.3 s of it, and nothing on clippy, the lint `just check` runs. A second toolchain in the loop adds a second build directory and a second set of lints.
  - RAPx's `rapx_rev` does not build on the new nightly (44 errors on rustc internals). Its release that does, 0.7.75 (RAPx `8ef7f386`), stops on a compiler panic on the workspace, `item_name: no name for DefPath { … Closure … }` from `rapx::def_ids::other_api::is_align_offset` (RAPx `77201d8e`), with 1 frontend thread too: a RAPx bug, not the parallel frontend's.
  - The rustc blog post of 2026-11-16 warns that a parallel frontend's diagnostics may come in a different order and its binaries may not be reproducible: D57's reproducible musl build stays on stable.
- **Measured** (Apple M5, 10 cores, cargo's default jobs, shared with other agents' builds, load average 20 to 85; medians in seconds, cold from an empty target directory, incremental after an edit of `crates/mirror` or `crates/agent`):
  - `cargo check --workspace --all-targets --all-features`: cold 30.8 on stable, 33.4 / 26.6 / 27.1 with 2 / 4 / 8 frontend threads; incremental 1.0 on stable, 1.1 / 0.95 / 1.2.
  - `cargo clippy`, same arguments: cold 27.8 on stable, 37.8 with 8 threads; incremental 1.0 and 1.55.
  - `cargo fuzz build` (24 targets, release): cold 134 on `nightly-2026-10-26`, 117 / 106 / 117 / 236 with 1 / 2 / 4 / 8 threads; incremental 48, then 89 / 52 / 58 / 69.
  - `cargo careful test --no-run`, the standard library rebuild included: cold 67 to 78 on `nightly-2026-10-26`, 62 to 64 / 64 to 67 / 61 to 67 with 2 / 4 / 8 threads; incremental 2.4 to 4.2 for all.
  - In `just dev` (Docker Desktop on the same Mac, 10 CPUs, 7.7 GiB): `cargo check` cold 67 on stable (59 to 76), 31 to 55 on the nightly with no trend from 1 to 8 threads; incremental 1.0 on stable, 0.6 to 0.8 on the nightly. `cargo clippy` incremental 1.1 on stable, 1.1 to 1.5 on the nightly.
  - rustfmt of `nightly-2026-11-17` leaves the workspace and `fuzz/` unchanged.
- **Revisit when:** the parallel frontend reaches stable (then use it for everything, after checking two clean musl builds still match), or a RAPx release builds and runs on the pinned nightly (then one nightly again).

## D141: The recorded Sigstore fixtures live in `fixtures/sigstore/`, for the crates' tests and e2e's upstreams (amends D112, D130; amended by D164)

- **Decision:**
  - **Place:** `fixtures/sigstore/`, at the top of the repository, holds D139's recording as its workflow uploaded it, byte for byte (`.gitattributes`: `-text`): one OCI layout per case under `layouts/`, `expected.json`, `trusted_root.json`, `tuf/` and the `key` case's `cosign.pub`. Its `README.md` names the run and how to record again. It stays under 2 MB. `typos` skips its JSON and its layouts.
  - **Not recorded:** `github-private-attestation.sigstore.json`, a bundle from GitHub's private Sigstore instance, is sigstore-rust's at `sigstore-verify-v0.16.0` (Apache-2.0, `NOTICE`). The negative cases are built by code, from the recordings: `Fixture::signature_of` (a case whose only artifact is another case's `.sig`) and `Fixture::flipped` (one byte of a bundle's DSSE signature changed, with the referrer manifest that names it).
  - **Crates' tests:** `speculaire-artifacts` has a `testing` feature. `testing::Layout` reads a case's layout and computes what discovery records of it (`Layout::artifacts`); `testing::Fixture::load` keeps that in a store of its own, in a temporary directory: the root if an index, each artifact's manifest and blobs, the record. A unit test serves every layout to discovery, with the referrers API and without, and checks it records what `Fixture::load` holds.
  - **e2e:** `just e2e-up` copies each layout with `regctl image copy --referrers --digest-tags` from `ocidir://` to zot and to the plain upstream, as `e2e/fixtures:<case>` (`e2e::upstream::FIXTURES`): zot answers its referrers API, `registry:3` serves the recorded fallback tags and `.sig` tags. Every node has the recorded trusted root at `/etc/speculaire/trusted_root.json` (`Cluster::pin`); `Cluster::policy` writes `/etc/speculaire/policy.yaml`. The e2e job installs protoc: through `speculaire-artifacts` the suites build the runtime client, which compiles its `.proto`.
  - **The verify suite:** `e2e/tests/verify.rs`, M5's suite, runs in the IPv4 pass only, as D130's does. Its first test pulls every case from zot, then from the plain upstream, and checks the worker records what `Layout::artifacts` computes and keeps every blob of it. On arm64 it skips the two BuildKit cases, image indexes of `linux/amd64` alone, which no arm64 node pulls; the unit test covers them.
- **Because:**
  - The crates' tests and e2e read the same recording, so it lives above both. The test harness signs with `--tlog-upload=false`, so its bundles cannot pass verification against a trusted root; the recordings can, offline, with their pinned root.
  - Built negative cases cost no new recording, and each new recording writes to the public Rekor log (D139).
  - The verification suites (M5) assert outcomes, so they run once per leg; the address family changes nothing they check.
- **Measured:** the fixtures are 154 files, 345 kB. Locally on Docker Desktop arm64 with kind, the harness's test images took 6.9 s without the fixtures and 7.9 s with them (containerd 2.4); the verify suite's test, 11 cases each from zot then the plain upstream, took 18.8 s on containerd 2.4 and 7.2 s on CRI-O 1.37. The unit test takes 7.6 s on macOS.
- **Revisit when:** the fixtures near 2 MB; the recording's certificates or TUF metadata expire for a test that cannot pin its time; a multi-platform recording lets arm64 pull the BuildKit cases.


## D157: `release` builds one scratch image index, attests it and runs `speculaire verify` on it (amends D27, D28; amended by D194)

- **Decision:**
  - **Triggers:** a version tag `v*`, and `workflow_dispatch` from main. A dispatch pushes the tag `dispatch-<run id>`, with no GitHub release and no version tag; a version tag pushes `<version>`. Later milestones add the rest of D27's release list to the tag's run.
  - **Binaries:** `release` runs `just musl` on each architecture's runner, as ci's `musl` job does, and does not reuse `ci`.
  - **Image:** `packaging/Containerfile` copies the static binary into `scratch` and runs it as root (D27). One `docker buildx build` of both architectures pushes one OCI index of two images to `ghcr.io/spnngl/speculaire`. It has no `RUN`, so no emulator. BuildKit's own provenance and SBOM are off.
  - **Attestations:** on the index digest, `actions/attest-build-provenance` (`https://slsa.dev/provenance/v1`) and `actions/attest-sbom` with an SPDX SBOM that `syft` reads from both binaries' `cargo auditable` data. Both are pushed as referrers and logged in the public-good Rekor.
  - **Check:** the `verify` job runs `speculaire verify` on the index under `packaging/policy/release.yaml`. That policy requires a signature by `release.yml` at `refs/heads/main` or `refs/tags/v…`, the provenance and an SBOM. The job asks ghcr.io anonymously and fetches the public-good TUF root. The runner has no runtime, so it gives `--runtime containerd` and a containerd config without registry config, which sends ghcr.io's requests to ghcr.io (D17). This job replaces D28's e2e test.
- **Because:**
  - `ci` already gated each commit on main. Reusing it would add its e2e matrix to every dispatch.
  - One binary per architecture and no `RUN` give one index from one job, with no QEMU.
  - The `verify` job checks what a node pulls: the pushed index, anonymously, with the public trust root. An e2e test would check a local build under a pinned root instead.
  - **Measured** (locally, before the first run): `syft` lists 461 packages for the two binaries. `speculaire verify` in a container without a runtime, with this policy pointed at the fixtures' recorded provenance and `attest-sbom` cases, prints `allow`, with the provenance and SBOM checks passing.
- **Revisit when:** the tag's run gains packages, tarballs or the reproducible double build; GitHub's attestations leave the public-good Sigstore instance; a node needs an image that runs without root.

## D159: The e2e suites wait less, CRI-O's relay suite runs in the IPv4 pass only, and the suites build while the cluster comes up (amends D94, D130; amended by D190, D225)

- **Decision:**
  - **Shorter waits:** the rate-limit suite's window is 45 s, not 120 s: still longer than discovery's first backoff step, 30 s (D128), so a pause that ignored `Retry-After` still shows. A test that waits for an agent to read a changed file sets that node's `config.poll_interval` to 1 s while it lives: the relay suite on CRI-O, the reflector's rotated certificate, the outage suite's late certificate. The corrupted-blob test of `fetch.rs` delays C by 300 ms, not 1 s; the relay's kill test throttles its proxy to 5 MB/s, not 2. Each still checks what it did.
  - **Passes:** on CRI-O the relay suite runs in the IPv4 pass alone, as D130's and D141's do. Every other suite runs in both passes.
  - **Bring-up:** `just e2e-up` builds the suites, `cargo test -p e2e --no-run`, in the background while it builds the node image and kind creates the cluster, and waits for that build before the upstreams start.
- **Because:**
  - PR #219's CRI-O legs took 17.7 min (arm64) and 21.3 min (x86_64), past D94's 20 min. Before moving suites to main or nightly (D94's revisit), the time went to fixed waits: the rate-limit window (2.2 min), the default 10 s poll (two per reflector rotation, one per relay login and late certificate), a 1 s netem delay on every packet of a TLS fetch, and the relay suite twice on CRI-O (2.4 min each pass against 15 s on containerd).
  - On CRI-O the relay suite turns peers off (`url = ""`), and the dual-stack pass changes only the balancer's and the reflectors' addresses (D94): its second run checks nothing the first did not.
  - The suites' build, about 50 s on a runner without a cache, needs nothing from the cluster.
- **Measured:**
  - In CI, the four PR legs (PR #219 then PR #227, minutes): CRI-O 1.37 x86_64 21.3 then 12.4, arm64 17.7 then 12.8; containerd 2.4 x86_64 16.6 then 11.2, arm64 15.6 then 12.4. On CRI-O x86_64 the IPv4 pass took 8.5 min and the dual-stack pass 3.6 (job 136183276120): relay 93 s, limits 55 s, fetch 34 s, outage 37 s, reflector 2 s.
  - Locally on Docker Desktop arm64 with kind, CRI-O 1.37, one test at a time, before then after: the corrupted-blob test 60 s then 21 to 24 s; the relay login test 21 s then 9 s; the relay kill test 19 s then 12 s; the rotated-certificate test about 18 s then 3 s; the late-certificate test 20.5 s then 10.4 s; each other relay test about 1 s less, as its end restarts the agent once, not twice.
- **Revisit when:** a PR leg passes 18 min again (then the dual-stack pass and the slowest peer suites move to main, D94), or the dual-stack pass gives the relay an IPv6 path (a node's upstream over IPv6).


## D160: `main` runs CI on its newest commit only (amends D113)

- **Decision:**
  - `ci.yml`'s runs on `main` share one concurrency group without cancelling: one run goes on, the newest push waits behind it, and a newer push replaces the waiting one. A run in progress is never cancelled.
  - Pull requests keep their own group and still cancel their previous run on a new push.
- **Because:** on 2026-11-20 about 10 merges in a morning queued 11 runs on `main`, each with D113's 14 legs. The run of a 06:39 merge started its last legs at 10:30, so a failure on `main` showed 4 hours late, and pull requests waited behind the same runners.
- **Cost:** a commit merged while a run waits gets no run of its own. When `main` fails, the cause is any commit since the last green run, not one.
- **Revisit when:** merges to `main` are rare enough that runs no longer queue, or a failure on `main` takes a bisection between skipped commits more than once in a milestone.


## D162: `nri-runtime` is a session on `pkg/adaptation` and NRI's own stub, with a raw mode for the frames NRI never writes (amends D29, D70; amended by D357)

- **Decision:**
  - `nri-version` answers each `{runtime, version}` case with `{"nri_version": ...}` or `{"error": ...}` from `api.InferVersionFromRuntime`.
  - `nri-runtime` is one session per process. Each line on stdin is a command, an object whose only key names it, and gets one answer line: `start`, `state`, `stub`, `wait`, `create`, `close` and `report` drive `pkg/adaptation`; `raw`, `accept` and `oversize` drive the raw mode. `speculaire_oracle_harness::nri::Runtime`, from `Oracle::nri_runtime`, writes them; NRI's logs go to the test's stderr.
  - `start` runs `pkg/adaptation` with no pre-installed plugin, sets its registration and request timeouts, adds NRI's default validator when `required_plugins` names any, and can replace the NRI version `Configure` announces, with `""` as CRI-O 1.35 and 1.36 send (D64). `state` is what every plugin that connects next gets in `Synchronize`, which `pkg/adaptation` splits itself.
  - `report` names each connected plugin, its subscribed events, its failure policy's `fail_request` (D198) and the `Synchronize` requests it got, counted through `pkg/adaptation`'s metrics hook without the oversized attempts that never left. `close` closes every plugin's connection, as a runtime that exits does: `Stop` leaves external plugins connected (`pkg/adaptation/plugin.go:387-403` at v0.12.3).
  - The oracle reads and writes `pkg/adaptation`'s unexported fields (`nriVersion`, `plugins`, a plugin's `mux`, `events`, `closed`) by reflection.
  - `stub` connects NRI's own `pkg/stub` plugin, run inside the oracle, which allows every container or rejects each with a given text.
  - The raw mode owns the socket and frames the mux itself. It delivers the plugin's frames on ConnID 1 to a ttrpc client of the plugin service, which `create` calls; it reads, counts and drops the frames of every other ConnID, so the plugin's calls to the runtime on ConnID 2 stall while the runtime's calls are answered. `oversize` writes one frame whose header says `maxPayloadSize + 1` and whose payload is that long.
- **Because:**
  - `pkg/adaptation` exports neither its plugins nor a way to set the announced version. Reflection checks the code containerd runs, as D79's linkname does, and a renamed field panics the oracle, which turns `just oracle` red.
  - `pkg/adaptation`'s mux splits every write at `maxPayloadSize` and reads every ConnID, so neither frame can come from it.
  - `pkg/stub` is the library NRI's sample plugins use: it is the reference the `nri` crate is compared with, and it tests the oracle without the crate. The samples are modules of their own, which the oracle cannot import.
- **Measured (M6 step 00, arm64):** the six NRI tests of `crates/oracle-harness/tests/oracle.rs` take 1.1 s in the dev image. 400 containers of 25 KiB each, 10 MiB, reach the stub in 3 `Synchronize` requests.
- **Revisit when:** `pkg/adaptation` exports its plugins or the announced version: drop the reflection.


## D164: The `runnable` fixture is busybox for amd64 and arm64, recordable alone, and the newest recording's root is pinned (amends D112, D139, D141)

- **Decision:**
  - **The case:** `runnable` is `docker.io/library/busybox:1.37.0`, the e2e test image (`e2e::TEST_IMAGE`), with a file of its own for its own digest, for `linux/amd64` and `linux/arm64`. `fixtures.yml` signs its image index keyless, as `buildkit-signed`'s, and its oracle row promises `signature` passes. It is the one fixture a pod runs and the gate allows on every node: `e2e::upstream::RUNNABLE`, allowed by `e2e::upstream::runnable_policy`, which reads the signer from `expected.json`. `e2e::upstream::SIGNED` stays for discovery tests: signed with no transparency log entry, it never verifies (D142).
  - **Recording one case:** `fixtures.yml` takes the input `cases`, `all` (the default) or `runnable`. With `runnable`, the run builds, signs, exports and checks that case alone, and its `expected.json` keeps the committed rows of the other cases. Its `trusted_root.json` and `tuf/` replace the committed ones: the newest recording's root is the one the tests and the nodes pin. `crates/verify`'s oracle test checks every case's every check against the pinned root, and `runnable` on both platforms.
  - **Times and hashes:** the tests read the TUF repository's expiry and its trusted root's target name from `tuf/`, not from constants, so a new snapshot needs no test change.
  - **Size:** `fixtures/sigstore/` stays under 6 MB (was 2 MB): busybox's layers are 2.2 MB on `linux/amd64` and 1.9 MB on `linux/arm64`.
- **Because:**
  - The gate's suites need an image that both verifies and runs. The `FROM scratch` cases have no command, and `SIGNED` has no Rekor entry.
  - Recording one case keeps every other case's digest, so the tests pinning them stay, and the run writes one Rekor entry, not about twenty (D139).
  - A newer root holds the older roots' keys while they verify: Sigstore keeps a retired key in the trusted root with its validity end.
  - busybox is already every node's test image (D112) and ships both platforms the e2e legs run; `COPY` onto it needs no emulator.
- **Measured (M6 step 04, run 44767333052, 2026-11-20):** `fixtures/sigstore/` holds 4.4 MB, `layouts/runnable/` 4.1 MB of it. The run's `trusted_root.json` and `tuf/` targets are byte for byte the committed ones; only `tuf/timestamp.json` changed (version 837 to 839).
- **Revisit when:** a newer trusted root no longer verifies an older case; the fixtures near 6 MB; a gate suite needs a runnable image with attestations.


## D178: The bench's speculaire run gates in audit under a policy every bench image fails, reports the gate's p99, and checks each node after its reset (amends D106; amended by D227)

- **Decision:**
  - **Settings:** D106's, plus `gate.mode = "audit"` written out, and `bench/policy.yaml` at `verify.policy`'s default path: keyless signatures by any identity, for `ghcr.io/spegel-org/benchmark`. The bench images are unsigned, so each pull is verified and each bench container's decision is a rejected verdict audit lets through. Both tiers, kind nightly and a real cluster before a minor release, run these.
  - **Preconditions:** the run waits until every agent is connected to its reflectors and registered with NRI (`speculaire_nri_connected 1`). After each set it aborts when the agents' `speculaire_gate_total` or `speculaire_verifications_total{result="rejected"}` did not grow: the gate decided nothing, or the policy matched no bench image.
  - **Gate p99:** before and after each set, the run saves each agent's `/metrics` in the protobuf exposition. `histogram`, a binary of the e2e crate, subtracts each node's `speculaire_gate_seconds` before from after, merges the nodes, and prints the samples and their p99, the upper bound of its native bucket. An agent with fewer samples after than before restarted, and the run aborts. Per set, both phases together: `results.json` gains `gate` (`decisions`, `rejected`, `p99_seconds`), the summary a third table.
  - **Node check:** after the reset, `bench/node/check.sh` looks once on each node for a `[host.` entry in the `_default` or `ghcr.io` `hosts.toml` and for a `spegel-org/benchmark` blob in containerd's content store. The run aborts with one line per leftover, each naming its node. `e2e/tests/bench.rs` leaves both on a worker and runs the script.
  - **Inputs:** `just bench <kubeconfig>` builds a missing `just musl` binary itself. `bench.yml` installs protoc: building the e2e crate needs it, and its absence failed the nightly of 2026-11-21 (44894951306).
- **Because:**
  - D35's third run prices what an operator turns on first, audit under a policy. A policy no bench image matches leaves each decision `unmatched` and verifies nothing; one they fail prices discovery, verification and the gate's wait for a verdict.
  - The text exposition omits native histograms (D34): reading the protobuf one reuses `speculaire_load::exposition`, the decoder the load and the e2e suites (D174) share, over a parser in shell.
  - One look, apart from the reset, names every leftover at once and runs alone in a test; the reset keeps its wait for containerd's garbage collection.
- **Measured:** the dispatched run 44945169635 (2026-11-21, Kubernetes 1.37.0, containerd 2.4.2, Spegel v0.8.1) took 16 minutes on arm64 and 20 on amd64, `just bench` 5.3 and 6.3. Per set, 8 decisions over the nodes: on each worker and in each phase, one for the bench image and one `unmatched`. Gate p99 in ms, amd64 / arm64:

    | Set | Gate p99 ms |
    |---|---|
    | 10MB-1 | 324 / 324 |
    | 10MB-4 | 324 / 324 |
    | 100MB-1 | 0.03 / 0.06 |
    | 100MB-4 | 297 / 81 |

    A container of an image pulled faster than its verification waits for the verdict, at most `gate.wait`, 0.3 s, in the bucket up to 324 ms; one whose verdict landed during the pull is decided in microseconds. speculaire's create p50 was 0.94 to 2.58 s against Spegel's 1.45 to 5.64. On Docker Desktop arm64 the gate's p99 was 324 ms in every set.
- **Cost:** `just bench` builds the e2e crate. The gate's p99 on kind carries no release bar, as D106's numbers.
- **Revisit when:** the bench images are signed, or `spegel-org/benchmark` adds images outside `ghcr.io/spegel-org/benchmark`: the policy must still match and fail them.

## D182: Each e2e leg must emit every catalog row of its runtime, read from protobuf scrapes taken before each agent stop and after the suites (amends D34, D109; amended by D200, D229)

- **Decision:**
  - **Runtime column:** each row of `docs/metrics.md` names the runtime whose agents emit it: `both`, `containerd` or `CRI-O`. Only `speculaire_blob_cache_bytes` and `speculaire_blob_cache_evictions_total` are `CRI-O` (D67).
  - **Emitted:** a metric is emitted on a leg when its family name appears in at least one protobuf scrape of any agent of the leg, whatever its labels or value. A counter or gauge described at startup counts at zero; a native histogram counts once it has observed a sample.
  - **Scrapes:** `just e2e-test` names the leg's directory, `target/e2e/scrapes/<cluster>` without `-dual`, in `SPECULAIRE_E2E_SCRAPES`. The harness saves a node's `/metrics` in the protobuf exposition before each stop, restart, kill or disable of the agent, and `just e2e-test` saves every node's after the last suite. The `e2e::node` helper that stops the agent scrapes first, as do the systemd-only suites before their own `systemctl` (D200). The agent drops no family while it runs, so these hold every family of every agent process.
  - **Reverse check:** `catalog`, a binary of the e2e crate, fails naming each row without a `Planned` cell, for `both` or the leg's runtime, that no scrape holds. `just e2e` runs it after the IPv4 pass of every leg, on pull requests and on main. The IPv4 pass clears the directory; the dual-stack pass only adds scrapes to it.
  - **Forward check:** `e2e/tests/unit.rs` reads each node's protobuf exposition and fails on a family the catalog does not list for the cluster's runtime.
  - **Exclusions:** a row the suites cannot emit is excluded by name here, with its reason; none is.
- **Because:**
  - D34 promised a test failing on a row "listed there but never emitted", and none existed: D109's unit test holds the rows to what the code describes, and a described counter that no path increments, or a histogram no path observes, passed both.
  - The text exposition omits native histograms (D34), so a check on it could neither see a histogram's row emitted nor a histogram missing from the catalog.
  - An agent's families live until it stops; a scrape before each stop is the last view of that process, and one after the suites covers the agents left running. Scraping on a schedule would miss a family a short-lived process held.
  - One check per leg, after the IPv4 pass, needs no second cluster; the dual-stack pass runs the same code paths over other addresses (D94).
- **Measured:** locally on Docker Desktop arm64, the IPv4 pass of `just e2e`: CRI-O 1.37 took 12.3 min, with 132 scrapes holding all 39 rows required; containerd 2.4 12.4 min, with 106 scrapes holding all 37. A scrape takes 92 ms, about 12 s per pass. No row needed a new case. With `speculaire_reflector_resync_seconds`'s row removed, the protobuf forward check failed on the control plane, and main's, on the text exposition, passed.
- **Cost:** a row the suites stop exercising fails every leg until a case emits it again or this decision excludes it. A family seen under any label passes, so a label value never set goes unnoticed. A stop that bypasses the helpers, or a crash, loses the families since the last scrape.
- **Revisit when:** a suite stops an agent other than through the helpers, or a metric is emitted only on some runtime versions of a leg.

## D190: Pull requests run the e2e suites in the IPv4 pass only; main runs both passes (amends D94, D113, D159; amended by D208, D272)

- **Decision:**
  - On a pull request, each of D113's 4 legs runs D94's IPv4 pass and D182's catalog check, and skips the dual-stack pass: the step's `if` is `github.event_name != 'pull_request'`. A push to `main` runs both passes on all 14 legs.
  - The slowest peer suites stay on pull requests: D159's revisit named them too, but no single suite outweighs the dual-stack pass.
- **Because:**
  - With M7's prewarm suite (`e2e/tests/prewarm.rs`, IPv4 only, 2.2 min on CRI-O x86_64), three of the 4 PR legs passed D159's 18 min. Its waits are the protocol's own: a member's start wave 60 s after it starts (D186), a seed's retry backoff (D188).
  - The dual-stack pass costs 3.8 to 5.1 min per leg and changes only the balancer's and the reflectors' addresses (D94): it runs the IPv4 pass's code paths over other addresses (D182).
- **Measured:** in CI, the 4 PR legs before the prewarm suite (run 45055897010), with it in both passes (run 45063817399), then in the IPv4 pass only (run 45068768077), minutes, IPv4 and dual-stack steps in brackets: CRI-O 1.37 x86_64 17.2 (12.1, 4.6), 18.2 (13.7, 3.8), 14.7 (14.3); arm64 16.7 (11.9, 4.3), 19.6 (14.5, 4.5), 14.1 (13.8); containerd 2.4 x86_64 14.5 (9.5, 4.5), 18.9 (13.1, 5.4), 13.3 (12.8); arm64 15.4 (9.9, 5.0), 17.9 (12.3, 5.1), 12.9 (12.5).
- **Cost:** a regression only an IPv6 address shows reaches `main` before CI sees it, as D113's older legs do. Whoever merges watches `main`'s run and fixes forward.
- **Revisit when:** a PR leg without the dual-stack pass passes 18 min (then the slowest peer suites move to main), or `main` breaks on the dual-stack pass alone twice in a milestone.


## D192: The pin e2e case removes unused images with `crictl rmi --prune`, the kubelet's image collection is checked by hand (amends D51)

- **Decision:**
  - The prewarm suite's pin cases stand in for the kubelet's image garbage collection with `crictl rmi --prune` on the worker that is no reflector, which removes every image no container uses and the CRI does not call pinned.
  - The kubelet's own collection, at `imageGCHighThresholdPercent: 1`, `imageGCLowThresholdPercent: 0`, is checked by hand on a kind node before a change to pinning.
- **Because:**
  - `crictl rmi --prune` skips pinned images by the same CRI field the kubelet reads (cri-tools v1.37.0 `cmd/crictl/image.go:466`, kubernetes v1.37.0 `pkg/kubelet/images/image_gc_manager.go:567-569`).
  - The kubelet collects every 5 minutes (`pkg/kubelet/kubelet.go:231`), and its run at startup frees nothing: with `imageMinimumGCAge` at 0 s it defaults to 2 minutes, and images count from the kubelet's start (`image_gc_manager.go:500`); at 1 ns the run fails with `invalid capacity 0 on image filesystem`, stats not ready. A case on it waits 5 minutes; D159's 18 minutes per leg cannot hold that.
- **Measured:** by hand on containerd 2.4, kind v1.37.0 arm64, thresholds 1 and 0 with a kubelet restart: the run 5 min after the restart removed the unused, unpinned images, among them the control image, and kept the pinned ones; the run at the restart freed 0 bytes.
- **Revisit when:** the kubelet runs image collection on demand, or CI's per-leg limit rises above 25 minutes.


## D194: speculaire's own image is a development image, unsigned; users run the one spnngl/images builds (amends D27, D28, D157; amended by D199, D213, D228, D252, D362)

- **Decision:**
  - `image.yml`, formerly `release.yml`, runs on a `workflow_dispatch` from any branch. It builds the index of D157 and pushes it as `ghcr.io/spnngl/speculaire:dev-<commit sha>`, for development and tests only.
  - It signs nothing and attests nothing, and has no `verify` job. Its jobs hold `contents: read`, and the push job `packages: write`. A version tag triggers nothing.
  - `packaging/policy/release.yaml` is removed.
  - The image users run is `ghcr.io/spnngl/images/speculaire`. spnngl/images builds it, and signs and attests it. The docs point there.
  - D28's dogfood check leaves this repository; spnngl/images runs it (D199).
- **Because:** one place builds what users run. Two signed images of one binary would need two policies, and users would have to pick one.
- **Cost:**
  - Nothing here checks speculaire's gate against an attested image of its own. The Sigstore checks rest on the fixtures (D139) alone.
  - A version tag here publishes nothing. The binaries exist only as `image.yml`'s artifacts, kept 7 days.
  - The images `release.yml` pushed to `ghcr.io/spnngl/speculaire` stay there, signed.
- **Revisit when:** spnngl/images stops building speculaire, or a release here needs its own artifacts, such as D27's packages and tarballs.

## D197: Before each minor release, a kind suite runs the previous release's agents against the reflectors under test (amends D27, D40; amended by D228, D239, D263)

- **Decision:**
  - Once the first minor that speaks the reflector protocol is released, the e2e cluster runs that release's agents against the reflectors of the commit under test, on the IPv4 pass, before each minor release.
  - Until then, `a_reflector_accepts_the_versions_of_its_range` (`crates/reflect/tests/reflector.rs:322`) is the only check.
- **Because:** D40's upgrade order rests on a reflector accepting its own protocol version and the previous one. That test checks it in one process, with both versions built from one commit, and no release speaks the reflector protocol yet.
- **Cost:** one more kind run before each minor release, and a harness that installs two binaries on one cluster.
- **Revisit when:** the reflector protocol gets a version the previous minor cannot speak, which D40 would call breaking.

## D199: spnngl/images runs `speculaire verify` on the speculaire image it pushes (amends D28, D194)

- **Decision:**
  - After it signs and attests, spnngl/images's workflow runs `speculaire verify` from that image on the pushed digest, under a policy naming that workflow and requiring its provenance and SBOM, anonymously and over the public-good TUF root, as D157's `verify` job did.
  - The work is in spnngl/images, after spnngl/images#375 merges. Nothing changes here.
- **Because:** D157's job made the project pass its own gate (D28). D194 left the image to spnngl/images and dropped the job, so nothing runs the gate on an attested speculaire image.
- **Cost:** the policy lives in spnngl/images and names its workflow; a rename there fails the check until the policy follows.
- **Measured:** spnngl/images#409 added it: `.github/actions/bake-push` runs `containers/<image>/verify.sh` after attesting, when there is one, and `containers/speculaire/verify.sh` runs `speculaire verify --runtime containerd` from the pushed image under `containers/speculaire/policy.yaml` (keyless, `build-apps.yml@refs/heads/main`, SLSA provenance v1, SBOM required). Its first run on main (images run 46057782697, job 140738246706) printed `allow`: authority, provenance and SBOM (234 packages) passed. A policy naming `build-bootc.yml` was rejected with `identity mismatch`.
- **Revisit when:** spnngl/images stops building speculaire (D194).

## D200: The e2e suites act on the agent only through `e2e::node` helpers; D182's scrapes key on the helpers that stop it (amends D94, D182)

- **Decision:**
  - **Helpers:** `e2e/src/node.rs` holds every `systemctl` and `journalctl` call on the agent. `Cluster` stops it (`stop_agent`, `stop_agent_then`, `stop_agent_no_wait`, `wait_stopped`), starts, restarts, reloads and kills it, resets it with empty logs, and reads its PID, its node's clock, its logs and its audit events. The suites and `e2e::prewarm` call these; restarting the runtime and editing configs stay in the suites.
  - **Logs:** `agent_logs` and `audit` return `e2e::logs::Entry`: receipt time, level, message, and fields by lower-case name. The journal's JSON export (`F_<FIELD>`, `PRIORITY`) and the agent's JSON lines (`fields.<field>`, `level`) parse to the same entry. A line outside the log format, such as the exit error, is an entry without a level.
  - **Scrapes:** each helper that stops, restarts, kills or empties the agent scrapes first (D182). The systemd-only suites call `Cluster::scrape` before their own stop.
  - **Systemd-only:** `unit.rs`, `unit_reload.rs`, `unit_restart.rs`, `preflight.rs` and `operations.rs` test the unit and the guide's commands, and keep `systemctl`. A unit test in `node.rs` fails on any other line of the suites that runs `systemctl` or `journalctl` without naming the runtime.
- **Because:**
  - A DaemonSet's agent has no unit (M8). Behind one helper, a DaemonSet run swaps each body, signals from the node and the pod's logs, and the suites stay as they are.
  - D182 matched the command string, which a stop by signal or by `kubectl` never contains. Keyed on the helper, the scrape follows the stop whatever runs it.
  - The two log formats name fields differently; one entry type lets a suite read a field once.
- **Measured:** the unit test failed on `main`, naming 64 lines in 14 files.
- **Cost:** a suite that needs a new action on the agent adds a helper. A systemd-only suite that stops the agent scrapes by hand.
- **Revisit when:** the systemd-only suites get pod twins, or a suite needs a journal field that the JSON lines lack.

## D203: speculaire runs without transparent huge pages (amends D46; amended by D217, D311)

- **Decision:** first thing in `main`, on Linux, `speculaire` sets `PR_SET_THP_DISABLE` (`nix`), the process's flag, unless its environment names `MIMALLOC_ALLOW_THP`, in upper or lower case, as mimalloc reads it: then mimalloc's own handling stands (`0` sets the same flag before `main`, any other value keeps the pages). dedens D154 does the same.
- **Because:**
  - mimalloc v3 `madvise(MADV_HUGEPAGE)`s its arenas (`src/prim/unix/prim.c:412`), and the kernel backs them with 2 MiB pages over memory never touched. At D33's load, with D202, the reflector's peak RSS falls 396 / 392 → 366 / 363 MiB (x86_64 / aarch64; runs 45210322736, 45214012205 by environment; at most 368 / 364 MiB in 45222923734 with this code), lookup p99 79 / 103 → 103 / 103 µs (one bucket, noise), resync 44.1 / 43.3 → 52.2 / 42.9 s (`docs/research/reflector-memory.md`).
  - Rejected: the crate's `no_thp` feature, which only drops mimalloc's `madvise`, so nothing under THP `always` (it measured the same on the runners, whose THP is `madvise`); `mi_option_set` (`unsafe`, and too late: mimalloc reads the option before `main`); `-DMI_DEFAULT_ALLOW_THP=0` in `CFLAGS`, lost to a build that sets its own; rustix, which has no such call.
  - On every Linux build, not only musl's, so that `apps/speculaire/tests/agent.rs` sees it in `just check`; glibc's heap also takes huge pages under THP `always`.
- **Cost:** `nix` and `cfg_aliases`, exempted (D71). More TLB misses on a large heap: none showed in the lookup p99.
- **Revisit when:** `just bench` (D35) shows a pull slower for it, or mimalloc stops asking for huge pages by default.


## D208: e2e runs the agents as the chart's pods too: 1 DaemonSet leg on pull requests, 4 on main, 14 nightly (amends D59, D63, D94, D113, D190; amended by D225, D269, D272, D314, D349, D374, D376)

- **Decision:**
  - **Mode:** `SPECULAIRE_E2E_INSTALL=daemonset` (`unit` by default) makes every `just e2e*` recipe act on a cluster whose name and scrape directory end in `-ds`. `e2e-up` writes each node's `/etc/speculaire/config.toml` and copies the binary as for the unit, since the suites run the CLI on nodes; then labels the control plane and the first worker `speculaire.e2e/reflector`, the reflectors' nodes of D94, Envoy kept, and runs `helm install --wait` of spnngl/charts' `charts/speculaire` with `e2e/chart/values.yaml`: `config.source: host`, the node's trust store, which holds the public upstream's CA, and the reflectors' label. On CRI-O, `e2e/chart/crio.yaml` mounts the private upstream's auth file, and each node sets `auto_reload_registries = true` in `/etc/crio/crio.conf.d/10-e2e-auto-reload.conf` (D201).
  - **Chart:** the justfile's `chart_rev` pins a commit of spnngl/charts' `main`, which `e2e-up` fetches into `target/e2e/`; `SPECULAIRE_CHART` names another chart directory. `e2e-tools` downloads Helm, `helm_version`, with the bench's (D106).
  - **Image:** `packaging/Containerfile` over the run's musl binary, saved as an archive and imported with regctl into the plain upstream as `speculaire:e2e`, which the chart's `image.repository` names. kind's `load` cannot feed CRI-O's store; nothing comes from ghcr.
  - **Helpers (D200):** `stop_agent` sets the chart's opt-out label on the node and returns once the agent's container has ended, as `systemctl stop` does, while the kubelet may still be removing the pod; `start_agent` removes the label and waits for `/readyz`. `kill_agent` sends SIGKILL to the container's process from the node, and the kubelet restarts it; `reload_agent` sends SIGHUP. `restart_agent` deletes the pod, and `restart_with_empty_logs` also drops its kept logs; both, like `start_agent`, fail once a container of the new pod fails, and then keep its log and label the node out, as systemd leaves a failed unit stopped. Before a helper ends a container, it follows the container's log and appends it to `/var/log/speculaire-e2e/agent.log` on the node: `agent_logs` and `audit` read that file then the running container's log, by the runtime's timestamp, audit events by their target. The helpers ask the node's runtime with `crictl`, not the API server, which learns of a started container about a second after it serves. `stop_agent_no_wait` and `drop_in` are the unit's alone.
  - **Suites:** the tests of the unit itself skip in this mode, each writing `skipped: <reason>` past the test harness's capture (`e2e::skip!`): in `e2e/tests/`, `unit.rs` but the catalog check, `unit_reload.rs`, `unit_restart.rs`, `operations.rs`, the drain-on-stop and NRI-gap cases of `e2e/tests/gate.rs`, and CRI-O's switch of `auto_reload_registries` in `configure.rs`. In both modes the enforce case's required plugin carries the chart's toleration annotation, the held NRI socket lies under `/var/run/nri`, and `Cluster::configure` returns once CRI-O read what `configure` wrote.
  - **CI:** `e2e.yml`, a reusable workflow, holds D63's matrix, its newest pair marked `newest: true`, and runs one install mode. `ci.yml` calls it for the unit, as D113 and D190 say, and for the chart: containerd 2.4 on x86_64 on a pull request, containerd 2.4 and CRI-O 1.37 on both architectures on `main`, IPv4 only; `required` needs both. `e2e-nightly.yml` runs the 14 legs in DaemonSet mode at 02:17 UTC and on dispatch, and on `main` a failure opens an `e2e-nightly` issue or comments on the open one. Each leg prints `kubectl get pods` after the suites, and a failed one uploads the pods' logs with the scrapes.
- **Because:**
  - The chart is how Kubernetes clusters run the agent (M8). A DaemonSet changes what runs it, not what it does: the same suites, behind D200's helpers, check it.
  - `config.source: host` keeps the nodes' config, which the suites edit in place, as the unit reads it.
  - The opt-out label is how an operator takes a node out; a pod deletion is a restart, as `systemctl restart` is.
  - The kubelet's own deletion of the agent's pod is a request that clears NRI's closed plugin (D180), so the gap case cannot happen on pods.
  - CRI-O reads `registries.conf.d` 200 ms after the last change (`server/server.go:51` at CRI-O v1.37.2): a pull right after `configure` raced it.
  - containerd holds a read lock on NRI plugin sync through each CRI call, a stop's whole grace period included, and a registering plugin's write lock waits for it and holds back later calls (`vendor/github.com/containerd/nri/pkg/adaptation/adaptation.go:793-815`, `internal/cri/server/container_stop.go:55` at containerd v2.3.7). An agent pod that starts while a pod ends slowly cannot stop until that pod has: a test pod ignoring SIGTERM held one for 15 s, so the suites end their pods `--now`. The unit's stop goes through systemd, not the runtime.
  - With the agent down for the kubelet's restart, about a second against systemd's 100 ms, CRI-O pulls from the upstream itself: the suites' throttling proxy kept only the last of CRI-O's `Accept` headers, one per media type (`vendor/go.podman.io/image/v5/docker/docker_client.go:1032` at CRI-O v1.37.2), and now joins them.
  - A pull request pays one leg for the chart, on one architecture, since the image and chart do not differ by architecture; main and the nightly run cover the rest.
  - A DaemonSet leg is slower by the kubelet: a pod's restart, through the API server, the `DaemonSet` controller and the `configure` init container, takes 3 to 8 s in CI where systemd's takes under a second, and most tests restart or stop an agent at least once. On CRI-O, the slower of the two to start a container, the leg passed D190's 18 min, then this decision's 21 min once the pod twins landed (#284), so it runs on `main` only. Only it mounts the auth file and reloads `registries.conf.d` (D201): a change that breaks those shows on `main` and in the nightly run, after it merges.
- **Measured:** in CI, minutes. The pull request's legs, in runs 45304944124 then 46042417011: DaemonSet containerd 2.4 x86_64 16.3, 17.2, CRI-O 1.37 x86_64 18.2, 20.4; the unit's containerd 2.4 x86_64 14.4, 13.6, arm64 13.6, 14.0, CRI-O 1.37 x86_64 15.4, 16.4, arm64 14.7. The nightly's 14 DaemonSet legs (runs 45304934613, 46042409397): containerd 15.6 to 17.7, CRI-O 17.4 to 19.4. On CRI-O 1.37 x86_64 the suites took 940 s against the unit's 598 s (jobs 140657971199, 140657971228), 5 to 11 s more per test: relay 61 s more, artifacts 59 s, verify 42 s, outage 35 s, gate 28 s.
  - After step 05's pod twins (#284, run 46074321053), jobs including setup: DaemonSet containerd 2.4 x86_64 19, CRI-O 1.37 x86_64 22, past 21; CRI-O's leg moved to `main`.
- **Cost:** one job per pull request and four per push to `main`; the nightly run's 14 runner jobs. A pull request's containerd DaemonSet leg has 21 min against the unit's 18. A pull request no longer checks the chart on CRI-O: the auth-file mount and the `registries.conf.d` reload are checked only after merge. A chart change reaches e2e only when `chart_rev` moves.
- **Revisit when:** the CRI-O DaemonSet leg fits 18 min again (then it comes back to pull requests), or the containerd one passes 21 min.

## D213: Users install the chart spnngl/charts publishes, which pins spnngl/images's image by digest (amends D194; amended by D228, D258, D266)

- **Decision:**
  - Users install `oci://ghcr.io/spnngl/charts/speculaire`, which spnngl/charts builds, signs and publishes; this repository publishes no chart. `docs/install.md` § Helm chart points there, and to the chart's README for its values.
  - The chart's `image.repository` is `ghcr.io/spnngl/images/speculaire`. An empty `image.tag` runs `appVersion`, pinned by the digest in the `artifacthub.io/images` annotation of the chart's `Chart.yaml` (`templates/_helpers.tpl`, `speculaire.image`).
  - A new image reaches users through two hand-merged Renovate pull requests. spnngl/images moves its pinned commit of this repository's `main` weekly and tags the image with the commit's first 8 characters; spnngl/charts then moves `appVersion`, the tag and the digest together, and publishes a chart version. Nothing here bumps either; after speculaire's first release the tag is its version (spnngl/images's `containers/speculaire/AGENTS.md`).
  - spnngl/images's `containers/speculaire/policy.yaml` (D199) is the policy users check the chart's image with.
- **Because:** each repository publishes what it builds, so the chart and the image each have one source (D194). A digest in the chart fixes what every node runs for one chart version.
- **Cost:**
  - A change merged here reaches chart users after two hand merges, up to a week apart.
  - A chart's templates can call a subcommand its pinned image does not have yet. The charts pull request that needs a newer binary waits for spnngl/images's bump, or sets `appVersion` and the digest by hand.
  - Whoever publishes a chart version picks the image every node runs; the agents' own pods start with no gate on their node (`docs/security.md`).
- **Measured:** on 2026-11-28, with no Helm registry config and no Docker credentials, Helm 4.3.2 pulled chart 0.3.1: `appVersion` `3e1010cf`, image `ghcr.io/spnngl/images/speculaire:3e1010cf@sha256:f16749f3f1fba446250a319d16d06ec1c51ac4b614cd242a13116b20d5b02199`. `speculaire verify` from that image on that digest, as spnngl/images's `containers/speculaire/verify.sh` runs it, under its `policy.yaml`, printed `allow`: authority `build-apps` (`build-apps.yml@refs/heads/main`), provenance and SBOM (232 packages) passed. Commit `3e1010cf` predates D201, D204 and D212: the chart's CRI-O `configure` init container runs `systemctl`, and its uninstall hook runs `wait-daemonset` and `sleep`, which that image's `--help` does not list, until the image moves to a commit from `3dd98cb3` on.
- **Revisit when:** speculaire has its first release, or spnngl/charts or spnngl/images stops publishing it.


## D214: Each e2e suite runs its tests one at a time (amends D59)

- **Decision:** `just e2e-test` passes `--test-threads=1` to every suite. No suite holds a lock of its own.
- **Because:**
  - Most suites change a node, its agent, its runtime or the reflectors, and ten held a `static` lock for it, each with its own copy of the helper. The others only read, and took 4 s or less each in parallel (CI run 46188831160).
  - A new suite that changes a node cannot forget the lock.
- **Revisit when:** a suite of tests that only read takes over a minute.

## D217: musl binaries use plain mimalloc (amends D13, D46, D203, D206)

- **Decision:** the musl build's `#[global_allocator]` is mimalloc without the crate's `secure` feature. The rest of D46 stands: musl builds only, `SOURCE_DATE_EPOCH=0`, and D203's flag against transparent huge pages. D206's goal stays 384 MiB.
- **Because:**
  - Secure mode multiplied the agent's anonymous memory by 3 to 4 for a heap that peaks at 2.4 MB, and put the bench's agent at 4 times Spegel's (D114, `docs/research/agent-memory.md`). Plain mimalloc brings it within 11 MiB of Spegel's, and the reflector about 57 MiB lower, at the same speed (Measured).
  - D206's goal stays: 320 MiB would sit 2 MiB over the local peak, and 256 MiB still needs the rustls rewrite D206 names.
- **Cost:** the heap loses secure mode's guard pages, encoded free lists, randomised allocation order and double-free checks, so a heap overflow or use after free in a dependency's `unsafe` or in mimalloc's C is easier to exploit (`docs/security.md`). speculaire's own code has no `unsafe` (`unsafe_code = "deny"`, D13); AddressSanitizer runs the tests (D76), each parser of outside data has a fuzz target, and cargo-vet holds every dependency to an audit (D71).
- **Measured:** on 2026-12-01, secure (`main` at `bc112724`) against plain (`02eb9a9a`), x86_64 / aarch64 where both ran.
  - `just bench`, D35's kind tier (runs 46536240646, 46536194318): the agent's peak `anon` falls 86.5 / 81.3 → 31.7 / 30.7 MiB, against Spegel's 20.4–21.9 MiB. CPU seconds per set and pull times stay within the runs' noise.
  - D33's load on the runners (runs 46536235898, 46536189297): the reflector's peak RSS falls 364 / 363 → 307 / 305 MiB, lookup p99 stays 66.6 / 111.9 µs, resync 33.0 / 45.9 → 44.2 / 45.2 s, under D33's 60 s. Locally on aarch64, 2 runs each: 373–375 → 313–318 MiB, p99 173–188 → 158–173 µs, resync 20 → 18–20 s.
  - `docs/research/agent-memory.md`'s run, aarch64, 4 runs each: the puller's peak `anon` falls 63–71 → 19–22 MiB, the holder's 16–27 → 8–10 MiB, with the time to last byte unchanged, p50 67–70 ms.
  - Two clean `cargo auditable` builds of the aarch64 binary give the same SHA-256 (D27).
- **Revisit when:** a memory-safety advisory hits a crate or C library the agent runs, or the workspace allows `unsafe_code`.

## D225: The zones suite labels the kind nodes into two zones (amends D159, D196, D208; amended by D226, D271, D272)

- **Decision:**
  - **Zones:** `e2e/tests/zones.rs` labels the nodes `topology.kubernetes.io/zone` with `kubectl label` while the agents run: the reflectors' nodes `west`, the second worker `east` or none. Each labelled agent then reloads with `zone = ""` and again with `"auto"`, which reads its `Node` at once (D223), instead of waiting up to 66 s for its next read. A guard removes every label, puts each node's config back and has each agent read again, pass or fail; each test first checks that no node has a label.
  - **Tests:** one cluster state each: every agent learns its zone and each reflector counts 2; a pull whose zone holds the image takes no byte from the other zone; under `"prefer"` it crosses when its zone holds none; under `"only"` it goes upstream; a wave with `prewarm.seeds = 1` sends upstream one seed per zone and the rest of `west` gets it from its seed; an agent without a zone fetches under `zone="none"` and, under `"only"`, gets no holder of a zone.
  - **Where:** every leg's IPv4 pass (D190), but the pull requests' DaemonSet leg, which `SPECULAIRE_E2E_SKIP=zones` leaves it out of (D208). `e2e::prewarm::Prewarm::write` takes `prewarm.seeds`, and `Upstream::blob_gets_by_node` attributes upstream's blob `GET`s to nodes for both suites.
- **Because:**
  - kind creates its nodes without a zone, and kubelet sets labels only at registration; a label added later is what the agent of a cloud node reads at start, through the same `GET`.
  - The tests reach every zone rule D219 to D223 added through the agents, the reflectors and the upstream's log, as `fetch.rs` does for peers.
  - The pull requests' DaemonSet leg already took 19.2–21.7 min across M9's pull requests, and 22.4 min with the suite; the pull requests' unit legs run the same tests on the same containerd.
- **Measured:** locally, containerd 2.4, aarch64: the suite takes 49.5 s, 0.15 s from the reload to every agent knowing its zone. In CI (run 46759034346) it took 68 s on the DaemonSet leg, and the pull requests' unit legs 14.5–17.8 min, CRI-O on x86_64 the slowest. Against a reflector that ignores `"only"` and puts every agent in one prewarm group, `a_wave_seeds_each_zone`, `agents_without_a_zone` and `only_never_crosses` fail.
- **Cost:** about 50 s to 70 s per leg; a zone bug that only the chart's pods show reaches CI only on `main`, after the merge.
- **Revisit when:** a leg passes its budget, 18 min for the unit's and 21 min for the DaemonSet's, or kind sets a zone at creation.

## D227: The bench repeats its three runs in interleaved rounds (amends D106, D178)

- **Decision:**
  - **Rounds:** `BENCH_ROUNDS`, 1 when unset, repeats the three runs: each round resets each node and runs no mirror, Spegel, then speculaire over every set. Each set of each round keeps its samples, CPU seconds and peaks in `<run>/<set>/<round>.json`.
  - **Pooled:** each run's `<set>.json` and the tables take the pull percentiles over every round's samples, each node's mean CPU seconds per set over the rounds, and each node's highest peaks. The gate's p99 merges every round's readings; the run still aborts when a round rejected nothing. `results.json` gains `rounds`.
  - **Workflow:** dispatch takes `rounds`, 4 by default; the nightly runs one round. Timeout 90 minutes.
- **Because:**
  - Each cell of one round holds 2 samples, one per untainted worker, so p50 is the faster node and p95 the slower. Upstream pulls from `ghcr.io` on the runners are bimodal, about 2 s or about 4 s for 100 MB, for every run alike: on one runner and one round no mirror ranged 0.78–4.16 s on 10MB-4. Two runs of `d69c5105` read 100MB-1 create p50 at 2.90 s against Spegel's 1.27, then 2.08 against 1.21; `bc112724`'s two read 2.49 against 4.15 and 0.95 against 1.34.
  - Interleaving spreads a drift of the runner or of `ghcr.io` over the three runs alike; back-to-back rounds of one run would charge it to that run.
  - The nightly is informational (D106); 4 rounds take about 17 minutes of bench on each runner instead of 5.
- **Measured:** 4 rounds took 32 to 35 minutes per job, `just bench` 17. Geometric mean over the 8 cells of speculaire's pooled p50 over Spegel's, amd64 / arm64, by commit (runs): `bc112724` 1.05 / 1.04 (46875118575, 46880828558), `703d15b5` 1.05 / 1.22 (46880471833), `16a2d07c` 1.10 / 1.12 (46875125194), `a27250d0` 1.09 / 1.00 (46875131094, 46880833187), `d69c5105` 1.04 / 0.94 (46875136325, 46881132421). No commit between them moved pulls beyond one run's spread: a single 4-round run still spans 0.94–1.22. The pull a peer serves in the update phase, the faster node's, is slower than Spegel's in 9 of the 10 jobs, by 0.1–0.25 s (11–48%) at the median for 100 MB, and was in every run since `a530faa`: D205 stages and checks the whole blob before its body goes out, where Spegel streams.
- **Cost:** a dispatched bench takes 35 minutes per job instead of 20.
- **Revisit when:** the kind tier needs to resolve 5% (D35's bar): more samples per round need more workers, or a registry in the cluster in place of `ghcr.io`.

## D228: v0.1.0 is the first release: a `v` tag and a GitHub release here, the image and the chart tagged with its version (amends D194, D197, D213; amended by D239, D252, D258)

- **Decision:**
  - **Release:** a release is an annotated `v<version>` tag on a commit of `main` plus a GitHub release with notes: what the version does, the runtimes it supports and its known limits. Nothing is built or published here (D194). v0.1.0, on the merge commit of this decision, is the first.
  - **Image:** spnngl/images follows this repository's `v` tags instead of `main`'s commits and tags `ghcr.io/spnngl/images/speculaire` with the version, `0.1.0` (its `containers/speculaire/AGENTS.md`). Once it has pushed the image, a pull request here moves `e2e::node::PREVIOUS` to that version and index digest (D239).
  - **Chart:** the chart's `appVersion` is that version, its image pinned by digest as D213 says; spnngl/charts's Renovate follows the image's SemVer tags.
  - **Mixed versions:** v0.1.0 speaks the reflector protocol, so D197's suite runs before the next minor release, v0.1.0's agents against the reflectors under test.
  - **Release bar:** v0.1.0 ships with D35's bar missed on the kind tier and the real-cluster tier not run; its notes name the gap.
- **Because:**
  - Users install the chart; a version in its `appVersion` and in the image tag tells them what each node runs and which minor gets fixes (D40), where an 8-character commit did not.
  - The user chose to release once the bench's regression check showed noise, with the remaining gap explained in the notes, as D35 allows.
- **Measured:** `bench.yml` with 4 rounds (D227) on `48112d8c` (run 46902473817): geometric mean of speculaire's pooled p50 over Spegel's, 1.04 on amd64 and 1.15 on arm64; the regression check before it read 1.05 / 1.04 on `bc112724` and 1.04 / 0.94 on `d69c5105`, a spread of one run. The gap that stays, in every run: a pull a peer serves is 0.1–0.25 s slower than Spegel's at the median for 100 MB, since D205 stages and checks the whole blob before the body goes out; CPU per 100 MB set 0.21–0.45 s against Spegel's 0.13–0.27 s (TLS between nodes, SHA-256 of every blob, staging, and each pull verified under the audit policy); peak `anon` 31–38 MiB against 21–23 MiB (D217). D35's real-cluster tier has not run: the sandbox cluster needs containerd's `config_path`.
- **Measured:** on 2026-12-02, without registry credentials: `helm pull oci://ghcr.io/spnngl/charts/speculaire --version 0.4.0` gives `appVersion` 0.1.0 and renders `ghcr.io/spnngl/images/speculaire:0.1.0@sha256:3815e9be595dd2c462977f75fb62c34832f398e604b232ab2fbe9317b3d8fb70`, the image spnngl/images built from `v0.1.0`; `speculaire verify` from that image on that digest, under spnngl/images's `containers/speculaire/policy.yaml`, prints `allow`: signature, SLSA provenance and SBOM (233 packages) pass.
- **Measured:** v0.1.1, `bench.yml` with 4 rounds on `5ee84e15` (run 47068462975): the same geometric mean 1.44 on amd64 and 1.01 on arm64; amd64's gap is `ghcr.io`'s slow mode (D227) on every upstream pull of speculaire's run, 100MB-1 create 4.3–5.0 s against Spegel's 2.0–2.3, while peer-served pulls match Spegel's and the blob path is unchanged since v0.1.0; CPU and peak `anon` as v0.1.0's. `load.yml` (run 47068468529) met every bar: reflector peak RSS 308–315 MiB, lookup p99 86–133 µs, resync 41.5–51.4 s.
- **Measured:** v0.1.2, `bench.yml` with 4 rounds on `03f09764` (run 47408492410): geometric mean 1.19 on amd64 and 0.90 on arm64; peak `anon` 24.8 / 22.5 MiB against Spegel's 23.0 / 21.8, down from 32 MiB at v0.1.1 (D107); CPU per set within the runs' noise of v0.1.1's. `load.yml` (run 47408497853) met every bar once arm64's 3-zone job, whose resync took 80.3 s with unchanged reflector code, was run again: reflector peak RSS 307–315 MiB, lookup p99 61–133 µs, resync 32.5–45.9 s.
- **Measured:** v0.1.3, `bench.yml` with 4 rounds on `1e1c6fc8` (run 47554860444): geometric mean 1.02 on amd64 and 0.90 on arm64; with a peer's blob streamed to containerd (D244), CPU per 100 MB set 0.22–0.32 s against v0.1.2's 0.28–0.45 and Spegel's 0.12–0.21, peak `anon` 22.1 / 18.9 MiB against Spegel's 21.5 / 22.3, peak `file` 4.6 / 4.4 MiB against Spegel's 32.4 / 30.6 and v0.1.2's 103. `load.yml` (run 47554863170) met every bar: reflector peak RSS 305–320 MiB, lookup p99 43–122 µs, resync 30.5–50.5 s. No Renovate runs on this repository, so the version change also moved `e2e::node::PREVIOUS` to 0.1.2 (D239).
- **Measured:** v0.2.0, `bench.yml` with 4 rounds on `d8504205` (run 48641047605): geometric mean 0.95 on amd64 and 0.93 on arm64 (v0.1.3: 1.02 and 0.90); CPU per 100 MB set 0.20–0.31 s against Spegel's 0.12–0.22, peak `anon` 21.7 / 18.1 MiB against Spegel's 21.2 / 23.8, peak `file` 5.0 / 4.5 MiB against 32.2 / 30.3. `load.yml` (run 48641053808), its prewarm scenarios included, met every bar: reflector peak RSS 309–317 MiB, lookup p99 51–158 µs, resync 44.5–57.1 s. `just ci-streak` failed (D250): load 5 of 7, two scheduled runs on x86_64 resyncing in 63.4 and 64.7 s against the 60 s bar, with no agent change since the last green run but crate bumps; e2e-nightly 6 of 7, one arm64 DaemonSet leg; next-runtimes 0 of 3, its one run, on CRI-O's main, before `c386c2c` expected CRI-O 1.38's gate. The release went ahead on 2026-12-10, its notes listing these misses.
- **Measured:** v0.2.1, `bench.yml` with 4 rounds on `12633907` (run 48819816268): the geometric mean of speculaire's pooled p50 over Spegel's, over the 8 cells of set and phase, 1.20 on amd64 and 1.42 on arm64. The same mean reads 0.93 and 0.64 over v0.2.0's run, whose line above came by another reckoning, and 0.74–1.29 and 0.70–1.34 over the nightly runs since v0.1.2: arm64's 10MB-1 update, 0.75 s against Spegel's 0.11, weighs most, and the pull path changed since v0.2.0 only by the relay's gauge (D273) and the eviction of unused upstream clients (D119). CPU per 100 MB set 0.16–0.32 s against Spegel's 0.12–0.19, peak `anon` 20.2 / 24.1 MiB against Spegel's 22.0 / 22.4, peak `file` 4.5 / 4.5 MiB against 32.2 / 30.3. `load.yml` (run 48819820851) met every bar with no second resync (D274): reflector peak RSS 309–320 MiB, lookup p99 67–173 µs, resync 39.1–54.2 s. The patch went ahead on 2026-12-11, the kind tier informational (D35).
- **Measured:** v0.3.0, `bench.yml` with 4 rounds on `944bde1a` (run 51846036241): the mean v0.2.1's line gives, 1.37 on amd64 and 1.60 on arm64; 1.02 and 1.00 over the four create cells, 1.85 and 2.56 over the four update cells. Updates pay for D298's `HEAD` upstream, which a tag from peers waits for: 10MB-1's update takes 0.46 / 0.53 s against Spegel's 0.11 / 0.08. It took 0.06–0.14 s on amd64 in every run from v0.2.1 to 2026-12-14's nightly, and 0.21–0.93 s in every scheduled run since D298 merged on 2026-12-15. `mirror.check_access = false` drops the wait (D310); no run measured it. CPU per 100 MB set 0.17–0.24 s against Spegel's 0.10–0.22, peak `anon` 20.0 / 19.5 MiB against 21.1 / 22.6, peak `file` 4.5 / 4.5 MiB against 32.0 / 30.6. `load.yml` (run 51846039265) met every bar: reflector peak RSS 327–332 MiB, lookup p99 51–133 µs, resync 36.0–43.4 s. `just ci-streak` fails (D250): `nightly.yml`, new on 2026-12-25 (D376), has no scheduled run yet, and `betterleaks-github.yml`, `mutants-nightly.yml` and `scorecard.yml` too few; `fuzz.yml` 5 of 7, both misses `cargo-fuzz` failing to install; `next-runtimes.yml` 2 of 3. Of the workflows `nightly.yml` replaced, bench and scale read 7 of 7, load 6 of 7, one run cancelled as the repository moved, and e2e-nightly 1 of 7, since the chart refused Kubernetes 1.35 (D349). The user chose on 2026-12-25 to release without D35's real-cluster tier and to leave Kubernetes 1.38, and 1.35's removal (D349), to 0.4.0.
- **Cost:** each release adds a tag and notes by hand, and three repositories move in order: tag, image, chart.
- **Revisit when:** a release needs its own artifacts (D194), or D35's real-cluster bench runs.


## D229: The metrics catalog lists only built metrics (amends D109, D182)

- **Decision:**
  - A row of `docs/metrics.md` comes with the change that builds its metric; the `Planned` column is gone.
  - D109's unit test runs the `describe` function of every crate that has one, the artifact store's included, and fails unless the names described are exactly the rows. D182's reverse check requires every row of the leg's runtime.
- **Because:** every milestone is done, yet `speculaire_artifact_fetches_total` and `speculaire_artifact_store_bytes` kept their `M4` cell after M4 built them, so neither test covered them. A mark that must be removed by hand hides a metric from both tests when forgotten. A metric's labels are agreed in its decision before the code, which the catalog only repeats.
- **Revisit when:** —

## D230: No profiler in the agent; node profiles come from perf or an eBPF profiler (amends D116; amended by D237, D252)

- **Decision:**
  - The agent links no profiler and serves no `/debug/pprof`. A node's CPU profile comes from outside the process, through the frame pointers D116 keeps: `perf record --call-graph fp -p <pid>`, or a continuous eBPF profiler such as Parca Agent or Grafana Alloy's `pyroscope.ebpf` (`docs/operations.md` § Profiling).
  - Release binaries stay stripped, so such a profile names no function of the agent. A build with `CARGO_PROFILE_RELEASE_STRIP=debuginfo` keeps the symbol table; `just profile` (D116) has it.
- **Because:**
  - The user asked whether pprof fits. A prototype of the `pprof` crate 0.15 (`frame-pointer`, `prost-codec`) in a static-pie musl aarch64 binary of the build image sampled through musl's frames, but brought 19 crates new to `Cargo.lock`, a second `prost` (0.12, beside 0.14) and `prost-build`.
  - Stripped as the release is, 3 s at 99 Hz gave 288 samples and no function name; names came only with the symbol table kept. In-process pprof needs the same symbols as an outside profiler, and adds a signal handler and an endpoint that costs CPU on D42's listener, which has no authentication.
  - An outside profiler needs no code, setting or trust boundary, attaches to a running agent, and sees every process of the node.
- **Revisit when:** a user needs CPU profiles where neither perf nor an eBPF profiler may run, or asks for function names on release nodes; the symbol table's cost on the agent is then to measure.


## D232: A debug span per unit of work outside the mirror's (amends D116)

- **Decision:**
  - Beside D116's three spans, each unit of work gets one at `DEBUG`, listed with its fields in `docs/operations.md` § Logs and audit: a slow-path `CreateContainer` and the NRI connection that carries it, a root's verification and each of its keys, a root's discovery, a store collection, a prewarm pull and its refetch, a stream to a reflector, a lookup, a zone read, and a read of the identity's, the policy's, the pinned root's or the registry config's files.
  - The gate's fast path (D189) gets none: it answers a kept verdict in microseconds, with nothing inside to time, and the `gate` audit event records it (D37). A request the runtime's deadline drops closes its span with no `result`.
  - Each span is `#[instrument(skip_all)]` with its fields named, so it records no argument unless named, and no header or credential.
- **Because:**
  - D116's spans time pulls only. With `log.timings`, these say where a slow container creation, verdict or prewarm waits: on the verdict, discovery, a lookup or a registry.
  - A disabled span costs a check of its callsite's level and allocates nothing: the gate's allocation test still counts none, and the whole-request benchmark (D189) moved within its noise. Over two runs each on one laptop, its fastest sample on the three paths spanned 5.4 to 6.8 µs before and 5.7 to 6.5 µs after.
- **Revisit when:** —


## D233: Spans go to an OpenTelemetry collector when `trace.endpoint` names one (amends D37, D116; amended by D234, D295)

- **Decision:**
  - With `trace.endpoint` set to an `http://` URL, the agent sends the spans of its own crates over OTLP/gRPC, whatever `log.filter` says: D116's and D232's, with their fields, and no event and no span of a library. `""`, the default, sends none and builds no exporter.
  - `trace.sample_percent`, 100 by default, keeps that share of the traces, by trace ID. Both keys take a restart (D47).
  - Every span names the service `speculaire`, the host's name and `speculaire.role`; `OTEL_RESOURCE_ATTRIBUTES` adds more.
  - The exporter speaks gRPC without TLS, on the tonic `containerd-client` already brings: the collector runs on the node, or as a DaemonSet beside it. Its batch queue holds 2,048 spans and drops the newest while the collector is behind or down; the spans of the last seconds before a stop are lost.
- **Because:**
  - `log.timings` shows one node's spans as lines; a collector joins them into traces across nodes and keeps them, and every tracing backend reads OTLP.
  - It costs the static musl aarch64 binary 0.77 MB, 4.6 % (16.62 MB to 17.39 MB in CI's artifacts), and 9 crates new to `Cargo.lock`: tonic and prost are those of `containerd-client`.
  - Library spans would trace the exporter's own requests; events would send log lines out, which D37 keeps on the node.
- **Revisit when:** a collector must be reached across the network, which needs TLS; or a user needs the dropped spans counted.


## D234: A peer fetch names its span to the peer it asks (amends D233)

- **Decision:**
  - A peer fetch sends its span in a W3C `traceparent` header when it is exported (D233). The peer API gives each request a `peer request` span at `DEBUG` (`digest`, `status`), linked to the fetch that header names.
  - The peer API trusts the header for that link and nothing else: the request keeps its own trace and its own sampling, and a header that is not version `00` in lowercase hex, or names no valid span, is ignored. A link survives sampling when both traces are kept: at `trace.sample_percent` p, p² of them.
- **Because:**
  - A slow pull's trace shows `peer fetch` on the fetching node, while the time goes on the node asked. The link leads from one to the other with no change to the reflector's protocol.
  - A parent from a peer would let any node with a node identity choose which of our traces are kept, and join our spans to traces it makes up; a link keeps the sampling ours.
- **Revisit when:** a user needs peer requests in the fetching node's trace, as children.


## D236: `BENCH_NODE_SELECTOR` holds the bench to the nodes it names (amends D35, D106)

- **Decision:**
  - `BENCH_NODE_SELECTOR`, a label selector of the form `<label>=<value>[,...]`, names the nodes `bench/bench.sh` runs on; unset, every node, as before. It keeps on those nodes the node pods, and so the installs and the resets, and the reflectors and agents. Two `MutatingAdmissionPolicy`s of the bench, `bench/node-selector.yaml`, put the selector's labels in the `nodeSelector` of each DaemonSet's template and each pod created in `speculaire-bench`, `spegel` and `spegel-benchmark`: Spegel's chart and the measuring tool's DaemonSets select no node. The bench applies them before its first pod, waits until a server dry run comes back held, and deletes them on exit.
  - The bench refuses to start while a DaemonSet in any namespace runs a speculaire image, or a Spegel image outside `spegel`: such a mirror would serve the bench's pulls, and the reset would remove it.
  - The bench installs speculaire's binary in `/opt/bin` and its unit in `/etc/systemd/system`, and the node pod puts `/opt/bin` first in `PATH`: `/usr` is read-only on Flatcar, which keeps containerd and `ctr` in `/opt/bin`.
  - Reflectors stay on the control-plane nodes among the selected ones, as on kind (D106), with `reflector.url` on the first of them when the cluster has no balancer in front of them.
- **Because:**
  - A shared cluster has nodes that are not the bench's. Kubernetes' `PodNodeSelector` acts on pods only: a DaemonSet's controller schedules by its template, and its rollout would wait for pods it cannot place.
  - An admission policy is the API server's own and needs no webhook to run; the bench owns it for its run only.
- **Revisit when:** the measuring tool takes a node selector, or a cluster runs an API server without `MutatingAdmissionPolicy` (Kubernetes 1.36 serves it as v1).


## D237: `debug.pprof` serves a CPU profile at `/debug/pprof/profile` (amends D42, D230)

- **Decision:**
  - With `debug.pprof = true`, a live key (D47), the status listener (D42) answers `GET /debug/pprof/profile?seconds=N` with a CPU profile of the whole agent, as a gzipped `perftools.profiles.Profile`, which `go tool pprof`, Parca and Pyroscope read. `seconds` is 30 by default, from 1 to 120, and any other value gets 400; a profile asked while one runs gets 409. With `false`, the default, the path answers 404, and nothing of the profiler exists: its `SIGPROF` handler and timer live only while a profile runs.
  - The `pprof` crate samples at 99 Hz on the frame pointers D116 keeps. The agent writes the protobuf itself, on the workspace's `prost`, and gzips it with `flate2`, rather than take `pprof`'s `prost-codec`. No index page, and no heap profile: the musl binaries allocate with mimalloc (D217), which `pprof` does not see.
  - Function names come from the binary's symbol table, as an outside profiler's do (D230): the image of spnngl/images keeps it, and a stripped binary's profile names no function. The walk starts at the interrupted function's return address, so a sample counts in that function's caller.
- **Because:**
  - The user asked for an option to turn `/debug/pprof` on: a profile over the port Prometheus already reaches, where neither perf nor an eBPF profiler may run on the node.
  - It costs the static musl binaries 0.34 MB on aarch64, 2.0 % (17.43 MB to 17.78 MB in CI's artifacts), and 0.37 MB on x86_64, 1.8 % (20.33 MB to 20.70 MB), and 25 crates new to `Cargo.lock`: `pprof`, `backtrace` and its symbolizer (`addr2line`, `gimli`, `object`), `symbolic-demangle`, `findshlibs`, a second `nix` (0.26) and `flate2`. With `prost-codec` it was 40, among them a second `prost` (0.12) and `prost-build`.
  - Live and off by default: a node is profiled without a restart, and pays nothing until then. The first profile allocates `pprof`'s sample table, about 18 MB, which stays with the parsed symbol table until the agent restarts, and needs a writable temporary directory for the samples that table evicts: the unit's `PrivateTmp`, an `emptyDir` on `/tmp` in a pod.
  - D42's listener has no authentication: while on, anyone who reaches it can make the agent sample itself for up to two minutes at a time, and read its function names (`docs/security.md`).
- **Revisit when:** a user needs heap, lock or wall-clock profiles, or the status listener gets authentication.

## D239: The mixed-version suite runs on `main`, with the previous release's agent on one worker (amends D197, D228; amended by D256, D263, D377)

- **Decision:**
  - `e2e/tests/previous.rs` runs the agent of `e2e::node::PREVIOUS`, the image of spnngl/images for the latest release pinned by digest, on the second worker, beside the agents and reflectors under test. It checks that each of the two versions fetches from the other an image the other announced, nothing from upstream, that a prewarm the reflectors push reaches the previous agent, and that it runs with a table it does not know and warns about it (D241).
  - It runs on the IPv4 pass of the unit install, on every push to `main`, not on pull requests. The binary comes out of the image, by `docker create` and `docker cp`, when the suite starts, and keeps its name, which its journal entries carry. Its config is the node's whole, plus a table no release knows, `e2e_newer`.
  - Each release moves the pin, by hand, once spnngl/images has pushed its image (D228), so the suite tracks the latest release, the previous one of the next minor.
- **Because:**
  - A rolling upgrade mixes versions among the agents, not only between agents and reflectors: one previous agent on a cluster under test checks the reflector protocol, the peer API and the pushes in one run.
  - On `main`, a break shows within a commit rather than at the release. The image is spnngl/images's, since a release here builds nothing (D228).
  - Nothing scrapes the previous agent: D182's catalog checks are of the agent under test, and an old agent's metric could hide one the new agent lost.
  - From v0.1.3 the previous release has D241, so a setting `main` adds no longer breaks the suite; until then it stripped each table that set no key, since v0.1.1 refused `[debug]` (D237).
  - The pin moves by hand: no Renovate runs on this repository, and the image exists only after the tag.
- **Measured:** the suite takes 6 to 47 s on a local kind cluster, on containerd 2.4 and CRI-O 1.37, and `unit.rs` and `fetch.rs` pass after it.
- **Measured:** with v0.1.3's agent, its three tests take 8 s on containerd 2.4 and 13 s on CRI-O 1.37 on a local kind cluster, and `unit.rs` and `fetch.rs` pass after it.
- **Revisit when:** a release changes the agent's on-disk state, which the suite then crosses both ways, or the chart's pods need the same check.

## D245: The agent's runtime runs at most 4 worker threads (amends D13)

- **Decision:** the agent's tokio runtime runs one worker thread per CPU, as `std::thread::available_parallelism` counts them, at most 4 (`WORKERS_MAX` in `crates/agent/src/serve.rs`). `TOKIO_WORKER_THREADS` no longer sets it. The blocking pool keeps tokio's defaults.
- **Because:**
  - Each worker that runs a pull keeps its own mimalloc heap of freed buffers, so the agent's `anon` grows with the CPUs it sees (`docs/research/agent-memory.md`). D35's real tier puts the agent's peak `anon` at 21.9 MiB against Spegel's 14.9 on its 8-vCPU nodes, 15.9 against 12.2 on its 2-vCPU node, and level with Spegel on the kind tier's 4-CPU runners.
  - A pull is a few tasks: the fetch, the response, the hash in flight (D7). On a node that pulls 4 layers at once, 4 workers keep every stream on its own core; more workers add heaps and work stealing, and no pull gets faster (Measured).
  - The reflector, the same process on the control plane (D2), meets D33's targets with 4 workers, with the same margins (Measured).
- **Cost:** on more than 4 CPUs, more than 4 concurrent pulls share 4 workers, and a reflector cannot use more than 4 cores for its streams.
- **Measured:** on 2026-12-06, `main` at `56123483` against the cap, aarch64, Docker Desktop with 10 CPUs.
  - `just bench` 100MB-1 and 100MB-4, D35's kind tier, 2 rounds each, nodes seeing 10 CPUs: the agent's peak `anon` falls 22.58 → 18.37 MiB, against Spegel's 22.53 and 22.28 in the same runs. CPU seconds per set 0.18 / 0.17 → 0.18 / 0.14; update p50 0.28 / 0.26 → 0.30 / 0.24 s, within the runs' noise.
  - `speculaire-loadgen peer --size-mib 64`, changed to pull 4 at a time, 10 times, in the `profile` image, 4 runs each, by worker count, 10 / 4 / 2: the puller's peak `RssAnon` 6.9–7.7 / 5.5 / 4.6–4.8 MiB, the holder's 11.1–14.8 / 9.9–11.1 / 8.2–13.5 MiB; time to last byte, p50, 107–114 / 96–105 / 138–152 ms; CPU, median of runs, puller 2.82 / 2.73 / 2.37 s, holder 1.74 / 1.82 / 1.46 s. 2 workers add a third to the time to last byte; 4 add nothing.
  - `just load --agents 2000`, D33's load against one reflector, 2 runs each: the reflector's peak RSS 106 / 106 → 102 / 102 MiB, lookup p99 158 / 145 → 133 / 173 µs, resync 5.0 / 5.1 → 5.0 / 5.1 s.
- **Revisit when:** a bench on more than 4 CPUs shows a pull or the reflector's resync held back by the 4 workers, or the agent's work per byte moves off its workers.

## D246: pins.yml reports each pin behind its upstream in one issue; a person bumps it (amends D27, D29, D35, D57, D58, D59, D63, D70, D120; amended by D256)

- **Decision:** `.github/workflows/pins.yml` runs `build/pins.sh` every Monday and by hand. The script reads every pin and compares it to the newest release of the same shape upstream: crates.io for a crate, the tags for a GitHub repository, the `HEAD` for a `git-refs` commit, Docker Hub or the registry for an image. The workflow keeps one issue labelled `pins` listing what is behind, with the files naming each, and closes it when nothing is. A pull request bumps a pin, and CI tests it. Where D27, D29, D35, D57, D58, D59, D63, D70 and D120 say Renovate tracks, proposes or bumps a pin, this is what does.
  - **Pins:** the value under each `# renovate: datasource=… depName=…` comment in the justfile, the Containerfiles and the workflows; each `docker.io` or `ghcr.io` image pinned by tag and digest in a Containerfile, a workflow or `e2e/src/`, but this repository's own; each action pinned by commit, against its `# <tag>` comment.
  - **Scope:** a justfile pin named `<name>_<major>_<minor>` against its minor's newest (D63), any other image against its major's, the rest against the newest of the same shape. Pre-releases do not match a release's shape.
  - A pin that follows another carries no comment: Envoy moves with kind (D94).
  - `renovate.json5` and its validation stay, and the comments keep Renovate's syntax, so turning Renovate on later changes no pin.
- **Because:**
  - No Renovate runs on this repository (D239): on 2026-12-06 the three CRI-O pins were each 3 patches behind, and 7 tools, 13 images, 2 actions, kubectl and Spegel were behind too.
  - The comments were already the one list of pins; the script reads them rather than a second list.
  - The workflow needs only `issues: write`; Renovate needs its app installed or a write token, which this repository does not hold (D71).
- **Cost:** a pin stays behind until a person acts on the issue. On Docker Hub the script reads the 100 tags of the pin's prefix pushed last, since `envoyproxy/envoy` alone has thousands. A new minor of a `<name>_<major>_<minor>` pin goes unreported. The Go modules of `oracle/` (D29, D70) and the crates of `Cargo.lock` are outside the check.
- **Measured:** on 2026-12-06 the script ran in 53 s on a laptop and listed 27 pins behind.
- **Revisit when:** Renovate runs on this repository, or the issue lists the same pins for a month.

## D247: Security reports get answers in fixed times, against a tested threat model (amends D40)

- **Decision:**
  - **Response times** (`SECURITY.md`): a report through GitHub private vulnerability reporting is acknowledged on its advisory within 7 days; a fix, or a plan with its date, follows within 30 days of the acknowledgement; disclosure is a GitHub security advisory, with a CVE that GitHub assigns, once the fix is released.
  - **Threat model:** `docs/security.md` opens with the assets, the entry points and the actors, and links each to the boundary that stops or accepts it. Every boundary cites a decision. `crates/agent/tests/security.rs` holds the doc to it: every boundary cites a decision, every link of the threat model names a boundary that exists, and the entry points name the default listeners.
  - **Review:** each minor release's security review is ours; no external audit.
- **Because:**
  - A reporter decides whether to wait for us or to disclose by the times we promise; times a single maintainer keeps beat shorter ones we miss.
  - A boundary that names no actor, or an actor no boundary stops, is a hole nobody reviews. The 0.2 review found two bullets that no decision held and one that D198 and D243 had made false (a gate timeout lets one container through, on containerd under `enforce` no longer); a test keeps the next ones from drifting silently.
  - An external audit costs more than the project's size bears; the user chose a self review.
- **Revisit when:** a report misses one of the times, or a second maintainer joins.

## D249: The unit install's suites run weekly on containerd's and CRI-O's main (amends D63, D113; amended by D314, D352)

- **Decision:**
  - `next-runtimes.yml` runs every Monday and by `workflow_dispatch`, outside `required`: two legs, containerd's main and CRI-O's main, each on Kubernetes' newest minor, on `ubuntu-26.04` (x86_64), the unit install's IPv4 pass with the catalog check (D182). A failed run on the default branch opens one issue labelled `next-runtimes`, or comments on the open one, as `e2e-nightly.yml` does.
  - Each leg tests one commit: containerd's from `git ls-remote` of `refs/heads/main`, CRI-O's from the marker its main publishes for its last bundle, `latest-bundle-main.txt` in the `cri-o` bucket. The job summary links the commit.
  - `just e2e <runtime> main` takes the commit from `SPECULAIRE_E2E_COMMIT`. containerd's node image builds it from source, static and without cgo (`make STATIC=1`), in the justfile's `golang`, with the whole history so that `git describe` names its version, such as `v2.4.0-388-g90767ebaf`. CRI-O's installs that commit's bundle, `cri-o.<arch>.<commit>.tar.gz`, checked against its `.sha256sum`. Version `main` runs on any Kubernetes minor, the newest by default.
  - On a commit, the suites check the runtime's version as they check a release's (D63), but against the version the runtime reports, which `e2e-test` reads with `crictl version`: a commit names no version.
- **Because:**
  - A change upstream that breaks the gate, the mirror or the runtime config surfaces weeks before the release that ships it, while it can still be reported or fixed upstream.
  - containerd publishes no build of main outside its nightly run's artifacts, which need a token, expire, and name no version from a shallow checkout, so the agent would take the `annotation` path (D242). Built from source a commit is reproducible locally, and takes about 40 s.
  - CRI-O publishes a static bundle for every commit of main, the format the release legs already install.
  - One architecture finds what upstream main breaks; the release legs keep both (D63).
- **Measured:** the first run, 2026-12-06, from the branch.
  - containerd's main at `90767ebaf`, `v2.4.0-388-g90767ebaf`: every suite passes, in 24 min with the musl build.
  - CRI-O's main at `2eb61527`, version 1.38.0 on NRI v0.12.5: every suite but `gate` passes. `gate` fails on D180's tripwire, `gate.rs:1415`: its NRI drops a closed plugin before the validator counts it (containerd/nri#338), and the first container created after the agent stops is rejected. The upstream fix closes D180's gap on CRI-O; the steps after the tripwire, D198's among them, did not run.
- **Revisit when:** containerd publishes builds of main, or a break on one architecture alone gets past this run to a release.

## D250: Scheduled workflows pass 7 runs in a row before a minor release; CodeQL is GitHub's default setup (amends D27; amended by D256, D257, D314)

- **Decision:**
  - `just ci-streak` lists the last 7 scheduled runs on `main` of each workflow with a schedule, and fails unless all 7 of each passed. It runs by hand before a minor release; no workflow runs it.
  - CodeQL runs as the repository's default setup, on Rust, Go and the workflows, on each push to `main`, each pull request and weekly. `codeql.yml` is gone.
  - `e2e::node::PREVIOUS` moves by hand, as D228 and D239 say, until Renovate's app covers this repository.
- **Because:**
  - The user asked, on 2026-12-06, for 7 consecutive green scheduled runs of every workflow before 0.2.0.
  - Code scanning refuses an advanced setup's results while the default setup is on: each scheduled run of `codeql.yml` failed with "CodeQL analyses from advanced configurations cannot be processed when the default setup is enabled" (runs 43909269525, 45242793349, 46499257711), while each default-setup run passed. The default setup also covers the oracle's Go (D29) and the workflows.
  - `renovate.json5` already tracks `PREVIOUS` (Measured); what is missing is Renovate itself. It has opened no pull request and no dependency dashboard here, while spnngl/charts, spnngl/images, spnngl/.github and spnngl/dedens each have both.
- **Measured:** on 2026-12-06, Renovate 45.16.2 run locally on `01ab1c39` (`--platform=local --dry-run=lookup`) extracts `ghcr.io/spnngl/images/speculaire` at 0.1.3 from `e2e/src/node.rs` through the regex manager of the e2e images, and proposes a digest update: spnngl/images has pushed the tag `0.1.3` again, as index `sha256:c4ad3b3b…` in place of the pinned `sha256:b4b3aed4…`. `just ci-streak` on that day: advisories, fuzz, load and scale 7 of 7; bench and e2e-nightly 6 of 7 (a tool download's HTTP 500, and #369, closed by #378); rapx 3 of 7, weekly since 2026-11-16; codeql 0 of 3.
- **Cost:** a weekly workflow reaches 7 runs in 7 weeks, and a new scheduled workflow, as `pins.yml` (D246) or `next-runtimes.yml` (D249), holds the streak until it has run 7 times.
- **Revisit when:** Renovate's app covers this repository: Renovate then opens the pull request that moves `PREVIOUS`, and the step by hand of D228 and D239 goes.

## D251: 0.x until the user calls 1.0; additions are not breaking, a deprecated name lasts two minors (amends D40; amended by D266)

- **Decision:**
  - **Versions** (replaces D40's trigger, "until the gate ships `enforce`"): releases stay `0.x` with no trigger; 1.0 is the user's call, taken in a later decision. In `0.x` a breaking change bumps the minor and its commit subject is marked `!`; a patch release never breaks.
  - **Additions** are not breaking: a new config key or table, metric, label value, audit field, `verify --json` field or protobuf field. A new label on an existing metric is breaking: it splits each of the metric's series.
  - **Deprecation:** a config key, CLI flag or metric that is renamed or removed keeps working under its old name. The agent warns once per load, at startup and at each reload, naming the old name and its replacement; `check-config` prints a `deprecated:` line for each and exits 0; the release notes list it. A name deprecated in 0.N may be removed, as a breaking change, from 0.N+2. A renamed metric is emitted under both names until then. Every other surface, audit fields and reason texts among them, changes outright, marked `!`.
  - **Fixes,** security ones included, go to the latest minor release only, as in D40.
  - **Surfaces:** what "breaking" covers is [`docs/compatibility.md`](../compatibility.md)'s list (D259), with D40's dropped containerd, CRI-O or Kubernetes minor per D63.
  - D40's containerd, upgrade-order and vulnerabilities bullets stand, and D63's support window.
- **Because:**
  - The user chose it on 2026-12-06: speculaire stays `0.x` longer, and 1.0 has no date. The gate has shipped `enforce` (D174, D198), so D40's trigger no longer named a future event.
  - SemVer leaves `0.x` without rules, and Cargo's caret takes each `0.x` minor as incompatible: the minor is where a break can go, the patch where none can. `!` makes each break findable in the history (AGENTS.md).
  - A reader of an addition skips what it does not know: an older agent ignores a newer key (D241), protobuf skips unknown fields, a dashboard never asks for a new metric. A new label ends the metric's series and starts others, which breaks queries and alerts that match the old label set.
  - One full minor between the release that warns and the one that removes lets every node run a version that warns before the name goes.
  - `check-config` exits 0 on a deprecated name because the name still works; D241's exit 1 stays for a key the version does not use at all. Emitting both metric names lets dashboards and alerts move before the old name goes.
  - An alias for an audit field or a reason text would double each event or reason; their readers are log pipelines that the release notes and `!` reach.
- **Cost:**
  - Each rename carries an alias, its warning and its `check-config` line in the agent for two minors. No alias exists yet: the first rename brings the code.
  - A renamed metric doubles its series until the old name is removed.
- **Revisit when:** the user decides on 1.0, or a user needs a deprecated name kept past 0.N+2.

## D252: A signed `v` tag attaches the static binaries, the unit and `SHA256SUMS`, each with build provenance, to its GitHub release (amends D27, D28, D32, D55, D194, D228, D230; amended by D362)

- **Decision:**
  - **Workflow:** `release.yml` runs on each `v*` tag push, and on a dispatch naming a tag, which checks and builds and publishes nothing.
    - `signature`: the tag verifies (`git tag -v`) against `.github/allowed_signers` as `main` has it, the maintainer's SSH key, and its commit is on `main`.
    - `build`: `just musl` at the tag, on the amd64 and arm64 runners as `ci` (D58); the binary must print the tag's version.
    - `publish`, on a tag push once both pass, alone with `contents: write`, `id-token: write` and `attestations: write`: `speculaire-<version>-<target>` for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, `speculaire.service` and `SHA256SUMS`, each attested by `actions/attest-build-provenance`, on a draft release (`gh release create --draft --verify-tag`). The maintainer writes the notes and publishes it.
  - **Binary:** `just musl` builds as spnngl/images does, `cargo auditable rustc ... -- -C strip=debuginfo`: the symbol table stays. A release binary is then the image's `/usr/bin/speculaire` byte for byte. `just release-check <version>` downloads the assets, checks `SHA256SUMS` and each file's provenance, and compares each binary with the image's of its platform.
  - **Install:** the unit installs from these assets (`docs/install.md` § systemd unit); removal is `speculaire unconfigure`, then deleting the binary and the unit by hand.
  - **Dropped:** D27's reproducible double build, nfpm deb and rpm, tarballs and image of the release, and D32's removal scripts. The dependency list `cargo auditable` embeds is the binary's SBOM; none ships beside it.
  - `image.yml` stays the development image (D194). The image users run stays spnngl/images's, and the chart spnngl/charts's.
- **Because:**
  - A node without Kubernetes, or that runs the agent under systemd, needs a binary it can check without building it.
  - The signed tag ties a release to the maintainer and `main` to the code reviewed; the provenance ties each file to `release.yml` at that tag. Read from `main`, the signers cannot be changed by the tag itself.
  - One binary in two places, the release and the image, is checked by one `sha256sum`; a stripped asset would need a reading of both binaries' sections to match the image.
  - `.symtab` and `.strtab` are not loaded, so the symbol table costs disk, not memory, and a profiler names the agent's functions on every install (D230, D237).
  - Packages need a maintainer per distribution and tests per package format; no user asked for them.
- **Measured:** v0.1.3.
  - The image's binaries, `ghcr.io/spnngl/images/speculaire:0.1.3` (`sha256:c4ad3b3b72d34b4b592a0cdb7f3e3282752346fcb3efdc477516ac3bb9fde4fb`), differ from `ci`'s `just musl` artifacts of the tag's commit (run 47566225424) by their symbol table and build ID only: equal once both are `strip --strip-all` and lose `.note.gnu.build-id`. x86_64 24.9 against 20.7 MB, aarch64 23.2 against 17.8 MB.
  - The new `just musl` command on `v0.1.3`'s tree, in the build image on arm64 (Docker Desktop), gives the image's aarch64 binary byte for byte: SHA-256 `21d841fbce7107ab018099956ef31e6c81ed21e2c402857b96645ce40fb341b1`. x86_64 was not built locally; its strip comparison above holds, and `release.yml`'s first run shows it.
  - `git tag -v`: v0.1.3, unsigned, fails with `error: no signature found`; a tag signed by the listed key passes; one signed by another key fails with `No principal matched.`
- **Cost:**
  - Each release needs the maintainer's SSH key, and a new signer a change on `main`.
  - Every `just musl` binary, in CI and e2e included, is 4 to 5.5 MB larger.
  - Release assets wait for a person to publish the draft, so a tag alone is no release.
- **Revisit when:** a distribution or a user needs deb or rpm packages, GitHub's attestations leave the public-good Sigstore instance, or spnngl/images stops building speculaire.

## D253: The build image caches downloaded crates, not the registry index (amends D57)

- **Decision:** each `cargo install` of `build/Containerfile` keeps `/usr/local/cargo/registry` in a cache mount, with a tmpfs over its `index`, so every build fetches the index files it reads.
- **Because:**
  - A `cargo install` of several crates revalidates the cached index file of its first crate only: each crate gets a fresh source, and only the first is asked to update (`src/ops/cargo_install.rs:189,773-807`), while a sparse source not asked to update trusts its cached file (`src/sources/registry/http_remote.rs:461`), both at cargo `rust-1.99.0`. A version published after the cache mount last fetched a crate's file is then not found.
  - Without the index, the cache mount still saves the downloads, the slow part; the index costs a few hundred small sparse requests.
- **Measured:** on 2026-12-07, after #385's bump, the `dev` stage failed in 0.56 s, before any index update, with "could not find `cargo-hack` in registry `crates-io` with version `=0.6.47`", and the same for cargo-deny 0.22.3 and cargo-llvm-cov 0.9.4, published on 2026-12-03, 2026-12-03 and 2026-12-06; typos-cli 1.53.0, published on 2026-12-01, installed. With cargo 1.100.1 and a cached `cargo-hack` index file lacking 0.6.47 under an old ETag, `cargo install --locked just@1.59.0 cargo-hack@0.6.47` fails the same way, and `cargo install --locked cargo-hack@0.6.47 just@1.59.0` installs it. CI builds only the `build` and `profile` stages, on runners whose cache mounts start empty.
- **Revisit when:** cargo updates the index for every crate of one `cargo install`.

## D256: Renovate tracks every pin and moves `PREVIOUS`; pins.yml is gone (amends D239, D246, D250; amended by D264, D265)

- **Decision:**
  - Renovate's hosted app runs on this repository from 2026-12-07, on `renovate.json5`: a pull request for each pin behind, and the rest on its Dependency Dashboard (#393). `pins.yml`, `build/pins.sh` and the `pins` issue are gone. Where D27, D29, D35, D57, D58, D59, D63, D70 and D120 say Renovate tracks, proposes or bumps a pin, Renovate does again.
  - **Pins:** D246's, which `renovate.json5` reads, its image manager now in every workflow; beyond D246's, `Cargo.lock`, the oracle's Go modules and this repository's own image. D246's scope stays in `renovate.json5`'s rules, and Envoy still carries no comment (D94).
  - **`PREVIOUS`:** Renovate's pull request moves it, to a new digest when spnngl/images pushes the tag again, to a new tag after a release. The step by hand of D239 and D250 goes.
  - **Merge:** the shared preset automerges, once the ruleset's checks pass, the non-major updates under `.github/` and every action update; a person merges the rest.
- **Because:**
  - D246's and D250's revisit condition holds: Renovate runs here. It opens the pull request that pins.yml left to a person, and reads what pins.sh did not.
  - Two trackers of one list report each pin twice.
- **Measured:** on 2026-12-07 the dashboard lists every pin pins.sh read but bench.yml's binfmt, outside the image manager's files until now. Renovate 45.6.6 run locally on this change (`--platform=local --dry-run=lookup`) extracts the justfile's 16 pins, `PREVIOUS` with its digest update to `sha256:c4ad3b3b…`, and binfmt at `qemu-v10.2.3`, the newest; without the regex versioning, Renovate skipped binfmt's tag as unversioned.
- **Cost:** an automerged update under `.github/` reaches `main`, `release.yml` included, without a review (`docs/security.md`).
- **Revisit when:** Renovate stops running here, or its pull requests sit unmerged for a month.

## D257: `just ci-streak` asks a weekly workflow for its last 3 scheduled runs, a daily one for 7 (amends D250)

- **Decision:** `just ci-streak` reads each scheduled workflow's crons. A workflow whose every cron names a day of the week, today `next-runtimes.yml` and `rapx.yml`, passes when its last 3 scheduled runs on `main` passed; any other, the daily ones, when its last 7 did.
- **Because:** the user, on 2026-12-07: 7 runs of a weekly workflow take 7 weeks, longer than the gap between minors, and a new weekly workflow would hold every release that long (D250's cost).
- **Measured:** on 2026-12-08, `just ci-streak` prints advisories, fuzz, load and scale 7 of 7, bench and e2e-nightly 6 of 7, rapx 3 of 3, and next-runtimes 0 of 3, not yet scheduled on `main`.
- **Cost:** 3 weeks of green is a shorter record for the workflows that run least: a flake there shows less often.
- **Revisit when:** a workflow runs on another period, monthly or hourly: the recipe knows only weekly and daily.


## D258: Every Cost a user meets is a line of `docs/support.md` § Known limits; D35's results are its `Measured` lines (amends D35, D174, D213, D228)

- **Decision:**
  - **Known limits:** `docs/support.md` § Known limits lists, one line each with its decision, every Cost and accepted gap a user of a node or cluster meets. A change that adds, narrows or lifts one edits the list in the same change; a release's notes link the list instead of copying it (D228). A Cost only this repository's development meets stays in its decision alone.
  - **D35:** the real-cluster tier's results are the `Measured` lines of D35, one per run, as every run so far wrote them; `bench/results/` is not created.
  - **D213:** its revisit fired: since v0.1.0 spnngl/images tags the image with the release's version (D228), so nothing changes. It is revisited when spnngl/charts or spnngl/images stops publishing speculaire.
  - **D228:** both its revisit conditions hold: releases attach their own artifacts (D252), and D35's real-cluster tier ran four times, from 2026-12-02 to 2026-12-05, the last from v0.1.3. Neither changes the release: the bar of D35 is read on the real cluster's run, and a miss is still explained in the notes. It is revisited when spnngl/images or spnngl/charts stops following the `v` tags.
  - **D174:** its revisit named a `cache.bin` that D165 and D176 built in `/run/speculaire`, a tmpfs a boot empties: a cold node still starts with no verdict, and D174 stands. It is revisited when verdicts survive a reboot.
- **Because:** the Cost lines were written for whoever changes the code, in 15 topic files; a user read none of them before deploying. One list, each line pointing to its reason, keeps a single source per limit.
- **Measured:** on 2026-12-09, `main` held 87 Cost lines and 255 Revisit lines; the triage in this decision's pull request sorts each Cost into a known limit (30 lines in the list), an internal cost, or one superseded by a later decision, and opens #428 (cargo-vet renewals at Renovate's pace, D71's revisit) and #429 (e2e legs past 20 minutes, the revisits of D94, D130 and D225). No other Revisit had fired without a decision acting on it.
- **Cost:** a limit written only in its decision stays unseen by users until someone adds its line.
- **Revisit when:** the list passes about 60 lines, too long to read before a deploy: then split it per runtime.


## D264: Renovate reads a workflow's tool versions from their `# renovate:` comments alone (amends D256)

- **Decision:** `renovate.json5` turns off the github-actions manager's `uses-with` dependencies, the versions it reads in the `with:` inputs of known actions: `taiki-e/install-action`'s `tool`, `extractions/setup-just`'s `just-version`. Each such version is a `# renovate:`-annotated pin, which the shared preset's manager tracks (D246, D256).
- **Because:** Renovate 45.14 started reading `tool` (renovatebot/renovate#47276), and splits it on spaces: `protoc@3.${{ env.PROTOC_VERSION }}` became protoc at `3.${{`, and #431 rewrote every workflow's expression into `protoc@3.20.3 env.PROTOC_VERSION }}`. The other tools came out at `${{`, `env.<NAME>` and `}}` as crates of those names. `just-version` is the one literal, tracked twice.
- **Measured:** on 2026-12-09, Renovate 45.24.6 run locally (`--platform=local --dry-run=extract`) extracts 118 `uses-with` dependencies, 14 of them protoc at `3.${{`, and the regex manager `protocolbuffers/protobuf` at `36.2` in the same 14 jobs. A lookup of `bench.yml` (`--dry-run=lookup`) proposed protoc `3.20.3`, #431, and `36.2` as a major before the change; after it, protoc is `disabled` and `protocolbuffers/protobuf` stays at `36.2`.
- **Cost:** an action input with no `# renovate:` comment goes untracked.
- **Revisit when:** a workflow passes an action a version with no `# renovate:` comment.

## D265: Renovate automerges every update but majors and the toolchain; crates come weekly in one pull request; `just vet` reads live imports, and Darksonn, ctz and cpu are trusted (amends D71, D256; amended by D315, D376)

- **Decision:**
  - **Automerge:** `renovate.json5` asks GitHub to merge, once the ruleset's checks pass (`required`, betterleaks, Conventional Commits), every digest, pin, patch and minor update: images, actions, tools, the oracle's Go modules and crates. A person merges majors, the shared preset's action majors included, a new Rust minor or major with its build image's tag (D57), and a new release in `PREVIOUS`, whose suite runs only on `main` (D239). A new digest of `PREVIOUS`'s tag merges itself: spnngl/images rebuilds every image each Sunday without its cache and pushes the tag again, with the same binary layer and a newer CA bundle; `main`'s run of the suite still catches a broken one. A Rust patch, toolchain and build image's tag together, merges itself too, and so does a new digest of the image's tag: Docker rebuilds `rust:<version>-alpine` on a new Alpine base with the same toolchain. The pull request's checks build with either; `rust-version` (D57) does not move.
  - **Crates:** the cargo manager's updates, `Cargo.lock` and `Cargo.toml`, come in one pull request, before 6 am on Monday, Paris time; a major gets its own.
  - **`just vet`** runs `cargo vet` without `--locked`: it fetches the imported sets and the publisher of each new version, and writes to `supply-chain/imports.lock` what it used. A Renovate branch thus passes for a release of a trusted publisher without a commit to `supply-chain/`; a person commits the rewritten `imports.lock` when it shows up.
  - **Trusts:** `safe-to-deploy` until 2027-11-11, as D71's: Darksonn (Alice Ryhl) for axum, bytes, loom, slab, tokio, tokio-macros, tokio-stream and tokio-util; ctz (Joe Birr-Pixton) for ring, rustls, rustls-native-certs, rustls-pki-types and rustls-webpki; cpu (Daniel McCarney) for rcgen, rustls-native-certs and rustls-webpki. mozilla and bytecode-alliance trust Darksonn and ctz already; no imported set trusts cpu, who publishes rustls-webpki's releases since 0.103.17.
- **Because:**
  - The user, on 2026-12-09: Renovate should merge patch and minor updates when the pipeline is green. The checks a pull request runs are the review those updates got by hand.
  - D71's revisit fired (#428): seven commits by hand in three days renewed an exemption or recorded a publisher. Under `--locked`, cargo-vet never fetches a publisher (`src/storage.rs:271`, cargo-vet v0.10.3), so even a trusted publisher's release failed until someone recorded it.
  - One weekly pull request for the crates runs `deps (deny)` once, not once per crate.
  - The user, on 2026-12-14, for `PREVIOUS`'s digest: #523 waited ten hours for a person, and one such pull request would come each week. Its binary layer was byte-identical (`sha256:91a3296b…`); only the CA bundle and the layer holding LICENSE and NOTICE differed.
  - The user, on 2026-12-21, for the build image's digest (#568): the same wait for a person, for a rebuild of the same toolchain; patches too.
- **Measured (2026-12-09, cargo-vet 0.10.3):** the trusts remove 13 exemptions. After `cargo update`, 37 crate versions move; `cargo vet --locked` fails on all 37 with or without the trusts, `cargo vet` on 25 without them and on 24 with them: rustls-webpki 0.103.17 (cpu) passes. The 24 left are crates of publishers nobody trusts here, or trusted for other crates only (h2 by seanmonstar, byteorder by BurntSushi).
- **Cost:**
  - An automerged update reaches `main`, `release.yml`'s tools included, with only CI as its review (`docs/security.md`). A crate update runs the code of its new versions in CI and on nodes after the next release, reviewed only through cargo-vet's audits and trusts.
  - `just vet` needs the network, and an imported set that drops an audit fails a pull request that changed nothing.
  - The weekly crates pull request still fails `deps (deny)` most weeks, on an exempted crate: someone runs `just vet-exempt` on its branch, which then merges itself.
- **Revisit when:** an automerged update breaks `main` or a release, or the weekly crates pull request needs `just vet-exempt` four weeks running.

## D266: `docs/support.md` holds the support policy: fixes, upgrades, and the runtime and Kubernetes minors, each of which leaves in an unmarked minor release (amends D15, D40, D63, D213, D251; amended by D349)

- **Decision:**
  - **One source:** `docs/support.md` says which releases get fixes and which upgrade to which (D40, D262, D263), and lists the runtime and Kubernetes minors with their upstream end of support and their gaps. The README, `SECURITY.md`, `ARCHITECTURE.md`, `docs/operations.md` and the chart's README point there and name no version of their own.
  - **containerd:** each minor from 2.3 on that upstream supports (D15, D40). A new minor joins within one speculaire minor: at most one minor release ships after its `.0` without it.
  - **CRI-O and Kubernetes:** the 3 newest Kubernetes minors kind ships, CRI-O at the same minor (D63). A minor joins in the first minor release after kind ships its node image.
  - **Leaving** (replaces D40's and D63's "breaking"): a minor leaves in a minor release, never a patch, unmarked by `!`, and the release notes name it. containerd's leaves in the first minor release after its upstream end of support, CRI-O's and Kubernetes' when it leaves kind's 3 newest. Its row, its `justfile` pin and e2e leg (D63), the agent's floor (D86) and the chart's `kubeVersion` move together.
  - **The chart** (amends D213): `kubeVersion` is the oldest Kubernetes minor of `docs/support.md`, 1.35 from chart 0.7.0, 1.36 from chart 0.9.0. The chart keeps its own SemVer; Renovate bumps its minor with speculaire's minor and its patch with speculaire's patch (spnngl/charts' `renovate.json5`).
  - **Tested:** `apps/speculaire/tests/docs.rs` reads both tables against the `justfile`'s pins and the oldest runtime minor against `MINIMUM` of `speculaire_runtime::containerd` and `::crio`.
- **Because:**
  - The policy was spread over D15, D40, D63 and D213, the README, `SECURITY.md` and the chart, and had drifted: chart 0.6.0 accepted Kubernetes 1.33 and 1.34, which D63 does not test and on which CRI-O at that minor is below the agent's floor (D86).
  - The user (plan v0.2, answer 8): dropping a minor upstream no longer supports is not breaking. A cluster on such a minor already runs unsupported software; marking the release `!` would tell users of supported minors to read for a change that is not theirs. A Kubernetes or CRI-O minor leaves kind's 3 newest when kind ships the next minor, about two months before upstream ends it (a minor every 4 months, each supported 14), so the same rule holds there.
  - Upstream ends: containerd `RELEASES.md:144-145` at v2.4.3 (2.3 LTS to 2028-04-30, 2.4 to 2027-05-16); Kubernetes `data/releases/schedule.yaml` of kubernetes/website at `81c1bdff7c` (1.35 to 2027-02-28, 1.36 to 2027-06-28, 1.37 to 2027-10-28); CRI-O follows Kubernetes (`README.md:54-59` at v1.37.5).
- **Measured:** 1.38 joins with no change to the code. On 2026-12-06, every suite and the metrics catalog passed on containerd 2.4 on a `kindest/node` built from Kubernetes v1.38.0-rc.0 (`kind build node-image --type release`, aarch64). On 2026-12-28 they passed on Kubernetes v1.38.0, built the same way, with containerd 2.4.4 and with CRI-O `7be6a85e`, the head of `release-1.38`, before its first release.
- **Cost:** a cluster on a minor that has left gets no warning from a release but its notes; the agent still refuses a runtime below its floor (D86). A Kubernetes minor below `kubeVersion` cannot install the chart.
- **Revisit when:** kind stops shipping a Kubernetes minor upstream still supports, or 1.0 (D251).

## D268: The private e2e upstream is registry:3, and docker_auth stamps RFC 7638 key IDs (amends D112)

- **Decision:** the private upstream runs `e2e::registry::REGISTRY_IMAGE`, registry 3.1.4 as the plain and public ones; `TOKEN_REGISTRY_IMAGE` is gone. docker_auth 1.14.0's config sets `token.disable_legacy_key_id: true`, so a token's `kid` is the RFC 7638 thumbprint of the RSA key of `server.crt`, which registry:3 trusts through `REGISTRY_AUTH_TOKEN_ROOTCERTBUNDLE`. Renovate's config is unchanged.
- **Because:**
  - Renovate's #455 moved both pins, which share the name `docker.io/library/registry`, to 3.1.4. registry:3 refused every token and `regctl registry login` failed on `unauthorized` in every leg's `just e2e-up`.
  - registry:3 finds a token's key by its `kid` among the thumbprints of the root certificates' keys and the `kid`s of a `jwks` file (`registry/auth/token/accesscontroller.go:352-364`, `token.go:183-187`, distribution v3.1.4); docker_auth stamps libtrust's key ID unless told otherwise (`auth_server/server/config.go:416-420`, docker_auth 1.14.0).
  - For an RSA key, docker_auth's thumbprint (`config.go:440-450`) is the registry's (`util.go:72-80`). For an EC key, docker_auth hashes the curve's base point (`config.go:451-457`), so the certificate keeps its RSA key.
  - One config line, against a Renovate rule holding a pin a major back: one registry image to pull and pin.
- **Measured (2026-12-10, Docker Desktop arm64, containerd 2.4):** `just e2e-up` logs in to the private upstream and pushes to it; the `upstreams`, `relay` and `artifacts` suites pass, the private upstream's tests and the relay's own Bearer registry included.
- **Cost:** no e2e upstream runs registry:2.
- **Revisit when:** docker_auth drops `disable_legacy_key_id`, or registry:3 stops trusting a root certificate's thumbprint.


## D269: `docs/quickstart.md` runs as written on the DaemonSet legs, and `docs/install.md` holds both install paths (amends D55, D208)

- **Decision:**
  - **Quickstart:** `docs/quickstart.md` takes a new user from nothing to `enforce` on kind with the published chart and `docs/examples/quickstart-values.yaml`: a cluster, `helm install`, `/readyz`, a pull from a peer, an audit event, a policy and `enforce` through `helm upgrade`, and an unsigned image refused.
  - **e2e runs the page (amends D208):** `e2e/tests/quickstart.rs` reads the page's fenced `sh` blocks and the values file with `include_str!`, and runs the blocks in order in one `bash`, in a temporary directory, against the leg's cluster. `STEPS` names each block by its first line and says what the test does with it: skip it (creating, preparing and deleting the cluster, which the leg's cluster replaces), take the values file from the checkout in place of its `curl`, run it, or run it and check its output for the result the page states. Before running, the test replaces kind's node names with the leg's and the chart's reference with the leg's chart (D208's `chart_rev`), and adds the leg's own values, which pick the image, the runtime and its mounts, except `config` and `reflector`, which the page sets. It uninstalls the leg's release first, and installs it again afterwards with its saved values. `the_steps_follow_the_page`, which needs no cluster, fails when a block is added, removed or moved until `STEPS` follows.
  - **Legs:** the suite runs on the DaemonSet legs, and returns at once on the unit's: the newest containerd on x86_64 for pull requests, the newest containerd and CRI-O on both architectures on `main`, every leg nightly (D208).
  - **Install (amends D55):** `docs/install.md` holds the chart and the systemd unit, per runtime, then upgrade and removal; the unit installs from the release's assets, checked with `sha256sum` and `gh attestation verify` (D252). `docs/operations.md` starts after the install. `e2e/tests/operations.rs` follows the unit's steps of `docs/install.md` as written, as it followed `docs/operations.md`'s.
- **Because:**
  - A page that e2e runs cannot rot: a renamed value, metric, label or log field fails the leg. Running the page's own text, not a copy in the test, keeps one source.
  - The leg's cluster stands in for the page's kind cluster: a second cluster per leg would not fit the runners' memory or D225's 21 minutes. The skipped blocks are kind's, which every leg runs anyway.
  - One page per question: the quickstart tries the chart, `install.md` installs, `operations.md` runs; `docs/operations.md` mixed the three.
- **Measured (2026-12-10, Docker Desktop arm64):** the suite passes in 56 s on containerd 2.4 and 55 s on CRI-O 1.37, Kubernetes 1.37, the reinstall of the leg's release included. With `mode = "audits"` in the values file, the agents' init containers fail, the page's `helm install --wait` gives up after Helm's 5 minutes, and the suite fails naming it, then gives the cluster its release back. In CI (run 48542680905), the suite took 57 s and the pull request's containerd DaemonSet leg 22:00, against 21:25 and 21:34 for the two pull requests before it and 20:49 to 23:09 on `main`: the legs were already over D225's 21 minutes, inside the job's 30.
- **Cost:** the suite pulls `busybox:1.37` from Docker Hub, the page's image, on every DaemonSet leg. A page edit that adds or moves a block needs a test edit.
- **Revisit when:** a DaemonSet leg nears its job's 30 minutes, Docker Hub limits the runners' pulls, or the quickstart needs a block the leg's cluster cannot run.


## D271: The pull requests' DaemonSet leg leaves out the prewarm and verify suites too (amends D225; amended by D272)

- **Decision:** the pull requests' DaemonSet leg runs with `SPECULAIRE_E2E_SKIP="zones prewarm verify"`. `main`'s DaemonSet legs and the nightly's run every suite, and the pull requests' unit legs run all three.
- **Because:**
  - The leg passed D225's 21 minutes once the quickstart suite came (D269). Of its suites, the slowest are `prewarm`, `gate` and `verify`, and `gate`'s NRI plugin in the chart's pod is what the leg is for.
  - The pull requests' unit legs run both suites on the same containerd; the chart's pods change how the agents are started and stopped, which `gate`, `pod`, `limits` and `outage` still reach on the leg.
- **Measured:** suites on the containerd DaemonSet leg of x86_64 (runs 48533843966, 48542680905, 48558256336 on pull requests, 48565506445 on `main`): `prewarm` 141–145 s, `gate` 131–143 s, `verify` 114–123 s, `configmap` 103–114 s, `outage` 92–111 s, `artifacts` 72–106 s; the leg took 21:24, 22:00 and 21:24 on the pull requests. Leaving out `prewarm` and `verify` saves about 4.3 minutes, for about 17 to 17.7. The pull requests' unit legs took 13.9–17.4 min, inside their 18.
- **Cost:** a prewarm or verify bug that only the chart's pods show reaches `main` before CI sees it.
- **Revisit when:** the leg passes 21 minutes again, or a change to the chart touches the prewarm or the trust roots the verify suite reads.

## D272: The dual-stack pass and the prewarm and zones suites run nightly; the DaemonSet legs leave out relay too (amends D190, D208, D225, D271; amended by D360, D374, D376)

- **Decision:**
  - **Unit legs:** pull requests' and `main`'s run the IPv4 pass alone, with `SPECULAIRE_E2E_SKIP="prewarm zones"`, plus `previous` on pull requests (D239).
  - **DaemonSet legs:** pull requests' and `main`'s run with `SPECULAIRE_E2E_SKIP="zones prewarm verify relay"`.
  - **Nightly:** `e2e-nightly.yml` runs the 14 legs as the unit too, in both passes (D190), besides its 14 DaemonSet legs: every suite runs there.
- **Because:**
  - D94's, D130's and D225's revisits fired (#429): `main`'s legs passed their budgets, 18 min for the unit's and 21 for the DaemonSet's, and D94 named the move, the dual-stack pass and the slowest peer suites to a nightly run.
  - Leaving out suites shortens a leg; the job count does not. `prewarm` is the slowest suite on every leg, its waits the protocol's own (D190); `zones` is the next peer suite. `relay` takes 223–256 s on CRI-O's DaemonSet legs, twice the unit's, and `verify` twice the unit's too: the unit legs run both, and nothing in them depends on how the agent is started.
  - Every suite still runs on every leg each night, whose failure opens an issue (D208): a bug they alone see waits a day, not a release.
- **Measured:** `main` runs 48602306850, 48631633536, 48653921193 and pull request runs 48602709216, 48607532385, 48647659254, 48659906052, each suite's time from its `Running` line to the next. Legs, minutes, then without the dual-stack pass and the suites above, median in brackets: `main`'s unit 18.0–23.7 (20.3), 11.2–15.3 (12.6), the dual-stack pass 3.8–5.5 of it; `main`'s DaemonSet 21.0–26.1 (23.9), 15.3–18.0 (16.6); the pull requests' unit 14.0–17.9 (15.5), 11.0–14.6 (12.3); their DaemonSet 17.6–19.2 (19.0), 17.4–18.9 (18.7). Suites, seconds, containerd then CRI-O: `prewarm` 136–148 on every leg; `zones` 44–67; on the unit `relay` 12–15 then 76–124 and `verify` 51–64 then 66–100; on the DaemonSet `relay` 14–18 then 223–256 and `verify` 113–125.
- **Cost:** a prewarm, zone or IPv6 bug reaches `main` and waits for the nightly. The nightly's unit legs take what `main`'s took, up to 30 min once (run 48597106787, a slow arm64 runner), against the job's 30.
- **Revisit when:** a leg passes its budget again, the pull requests' DaemonSet leg passing 19.5 min first, or a nightly unit leg reaches its job's timeout.

## D273: The agent exports the memory its allocator holds, and the relay's digests (amends D34, D46, D116; amended by D384, D397)

- **Decision:** on musl, each scrape reads mimalloc's committed bytes into `speculaire_allocator_committed_bytes`, from `mi_stats_get_json` through the `mimalloc` crate's `stats_json`. The relay's `speculaire_relay_known_digests` counts the digests it remembers serving (D66). There is no heap profile.
- **Because:**
  - Resident memory that grows while every gauge holds had no readable cause (#464). The committed bytes follow the heap: the pages mimalloc gave it, live blocks and freed ones it keeps, resident or not, 21.5 MiB at start against 7.4 MiB of anonymous memory. Resident memory that grows while they hold is thread stacks or the C libraries' allocations. Only the process knows them, as with D116's task gauges.
  - The relay's map was the largest structure without a gauge: up to 200 000 digests with their names, tens of MiB.
  - A heap profile needs a profiling allocator. mimalloc had none when this was decided. 3.7.3 has a sampling one, not tried on the musl build: its API is experimental, and calling it from Rust needs the crate's `profile` feature and `unsafe`. jemalloc's would replace D46's allocator, and a counting `GlobalAlloc` wrapper needs `unsafe` and costs each allocation on the hot path (D107). `just valgrind` profiles the heap of a local agent (D116).
- **Cost:** a glibc build, which runs only in tests and tools, has no allocator gauge.
- **Revisit when:** an issue shows memory that neither gauge nor `just valgrind` explains, or mimalloc's profiling API is no longer experimental.

## D289: The coverage job fails under 80 % of lines (amends D72; amended by D376)

- **Decision:** `just cov` ends with `cargo llvm-cov report --summary-only --fail-under-lines 80`, so the `coverage` job, which `required` needs, fails when the workspace's tests, without `e2e`, cover less than 80 % of lines. `check` keeps its own nextest run.
- **Because:**
  - The upload gets a 404 (D72), so the ruleset's `code_coverage` rule blocks nothing, and the job ran every test a second time to check nothing: a pull request deleting tests passed.
  - 80 % is the rule's own minimum (`docs/research/checkers.md`). The threshold is absolute: the rule's "drop at most 2" needs `main`'s baseline, which only the upload API keeps.
  - `just check` stays the one local check (D48): a contributor runs it without llvm-tools, and `coverage` runs in a job of its own for `code-quality: write` (D72).
- **Measured (2026-12-11):** `main` at b865efd, in the build image: 96.26 % of lines (35 288, 1 321 missed), 93.91 % of regions.
- **Cost:** a pull request may still lower coverage by up to 16 points in one go; the job still repeats `check`'s tests.
- **Revisit when:** the upload API accepts this repository's reports, and the rule gates each pull request against `main` (D72's revisit), or coverage falls within 2 points of 80 %.


## D290: Property tests use proptest, 256 cases in `check` and 65 536 nightly (amends D27, D71; amended by D340)

- **Decision:**
  - proptest 1.12 is a workspace dev-dependency with `default-features = false, features = ["std"]`. A property test stays when it finds a bug, kills a mutant the examples miss, or replaces more lines of examples than it adds. Three do:
    - **`read_head`** (`speculaire-mirror`): a head gives a size only for the content from the offset, `offset == first <= last < size == last + 1`. It found the bug fixed in 985caeae: a `Content-Range` ending before its start was accepted.
    - **The blob cache** (`speculaire-mirror`): after any steps (keep, serve, evict with protection, a file deleted or grown behind the cache), it counts what a model counts and evicts in the model's order. It kills two mutants of `Cache::evict`'s `NotFound` arm that the examples missed.
    - **`seeds`** (`speculaire-reflect`): the seeds are the best-ranked distinct nodes, by a model. It replaces three examples.
  - `just check` runs them at proptest's 256 cases. `just properties [cases]` runs the workspace's tests at 65 536 cases, under nextest's `properties` profile, which kills a test after 10 minutes. `fuzz.yml` runs it nightly in a `properties` job.
  - The failing cases proptest writes to `proptest-regressions/` beside a test are committed: they run first, every time. `crates/mirror/proptest-regressions/fetch/tests.txt` holds the case of 985caeae.
  - proptest's crates are dev-dependencies, so cargo-vet holds them to `safe-to-run`. proptest, rand 0.10 and cpufeatures 0.3 are exempted; chacha20, rand_core 0.10, rand_xorshift and unarray pass imported audits.
- **Because:**
  - The fuzz targets check that a parser never panics and agrees with an oracle (D27, D75). A rule over every input, or over any sequence of steps against a model, is neither.
  - The other candidates earned nothing, so they were dropped: duration and digest round trips, the frame reader across chunked and dropped reads, the reconnect backoff's bounds and the verify cache's round trip. Their files had no missed mutant, or one only the error's kind shows (`Digest::parse`), and each property added lines.
  - Without `fork` and `timeout`, proptest brings no rusty-fork, wait-timeout or bit-set; nextest already kills a hung test (D72).
- **Measured (2026-12-13):**
  - **Mutants:** `cargo mutants --test-workspace=false` on the touched files and the candidates', 465 mutants. Before, 9 missed. After, 7 missed: the two of `Cache::evict` are caught.
  - **Lines:** tests +197 −155.
  - **`check`:** its nextest step took 24.9–35.3 s before and 25.2–30.8 s after, three warm runs each: within the noise.
  - **Nightly:** 65 536 cases take 175 s of tests on an M-series Mac, 167 s of it the blob cache's.
- **Cost:** seven more crates in `Cargo.lock` and three exemptions to renew. Each model is code to keep beside the code it checks. A nightly failure reproduces only once its seed is committed.
- **Revisit when:** a candidate above gains a mutant its examples miss, or the nightly job finds nothing in six months.

## D293: Mutants build with line tables, stop at the first failure, and `mutants-diff` tries each package's own tests first (amends D74, D125; amended by D342)

- **Decision:**
  - cargo-mutants builds with the `mutants` profile of `Cargo.toml`, `dev` with `debug = "line-tables-only"`, and passes nextest `--max-fail=1:immediate`, which kills the running tests at the first failure (`.cargo/mutants.toml`). Both hold for `just mutants`, `just mutants-diff` and CI's shards. A hang with no failure is still killed after 2 minutes and caught (D74).
  - `just mutants-diff` runs `just mutants` twice: each mutant against its own package's tests (`--test-workspace=false`), then, with `--iterate`, those it missed or timed out on against every package's. A first pass that misses none is the only one; otherwise the second's `mutants.out` holds the result, with the first's catches in `previously_caught.txt` and its run in `mutants.out.old`.
  - CI's shards keep one pass over every package's tests: `--iterate` drops the caught mutants before `--shard` splits the rest, so a shard's second pass would test another shard's mutants. D342 gives them two passes, the second without `--shard`.
- **Because:**
  - A mutant's build rebuilds and relinks the test binaries of every package above the mutated one, and full debuginfo doubles it.
  - After the first failure, the mutant is caught, and nextest waited for the slowest test still running: `apps/speculaire/tests/load.rs`'s, 17 s.
  - A test of the mutant's package is also a test of the workspace, so a mutant caught in the first pass is caught by the workspace's tests, and the second pass gives every other mutant those tests, D74's reason for `test_workspace`. The result is the workspace's, at the cost of the package's tests where they suffice, which is most mutants.
- **Measured (2026-12-13, cargo-mutants 27.1.0, nextest 0.9.152, dev image on Docker Desktop with 10 CPUs, macOS host):**
  - **d8a13811's diff** (`crates/mirror`, `crates/registry`): 26 mutants, 12 caught, 14 unviable, 0 missed in every run. Before: 708 s, a caught mutant's build 17–25 s and tests 18–21 s, one hang 128 s. Line tables: 552 s, builds 9–13 s. First failure: 536 s, tests 3–8 s. Package's tests only: 219 s. Line tables and first failure over every package's tests, as a shard runs: 374 s. The new `mutants-diff`: 178 s, its first pass catching all (224 s on the `mutants` profile's first build).
  - **Two passes, without the other changes:** 8ec0b08a's diff (`crates/agent`), 6 mutants, 3 caught and 3 unviable, takes 159 s before and 28 s. 12633907's (`crates/agent`, `crates/artifacts`), 17 mutants, 16 caught and 1 unviable, takes 578 s before and 140 s: the first pass, 106 s, misses `serve.rs`'s `run -> Ok(())`, which the second, 34 s, catches through `apps/speculaire`'s tests.
  - **CI's shards, in two passes (D342), 2026-12-23 on `ubuntu-26.04`:** shard 9 of 56 over the whole tree takes 2 820 s in one pass over every package's tests and 518 s in two, with the same 60 caught; shard 37 takes 8 940 s and 489 s, with the same 99 caught and 1 missed (run 51369048761).
- **Cost:** a mutant missed by its package's tests is built and tested twice. A test that fails by chance on a mutant still counts it caught, now without the rest of the run.
- **Revisit when:** cargo-mutants can shard after `--iterate`, so CI's shards can take two passes too, or most local runs need the second pass.

## D294: The fuzz smoke test is one test per target, built at `opt-level = 1` (amends D27, D75)

- **Decision:**
  - `just fuzz-smoke`, part of `just check`, runs one test per target, `survives::<target>`: the target on each of its seeds, every prefix of the seed and every single-bit flip of its first 256 bytes, as the one serial test before it did. libtest runs them on parallel threads.
  - `fuzz/src/lib.rs`'s `targets!` lists the targets once and writes both `TARGETS` and the tests, so a target cannot lack its test; `targets_match_the_shims` still holds the list to `fuzz_targets/`.
  - `fuzz/Cargo.toml`'s `test` profile builds at `opt-level = 1`, debug assertions and overflow checks kept. Only that workspace's `cargo test` uses it: cargo-fuzz builds `release`, and no shipped binary comes from `fuzz/`, so D57's builds and their SHA-256 are untouched.
  - The load test (`a_small_load_in_zones_gets_its_answers_in_zone_order`, 17 s) stays as it is.
- **Because:**
  - The serial test was the largest step of a warm `just check`, about 60 s on a Mac and 111 s of CI's `check`, while the other cores idled.
  - Each variant runs a whole parser, mostly in dependencies built without optimization; `opt-level = 1` cuts the parallel run 4-fold.
  - Fewer bit flips (the other option) would have run fewer inputs; this runs the same ones.
- **Measured (2026-12-14; locally an M-series Mac with 10 cores under other agents' builds, warm `just check` after touching `crates/mirror/src/fetch/tests.rs`, median of 3):**
  - **Local:** 100.3 s before (99.2–101.7), 52.1 s after (48.6–70.8). `just fuzz-smoke` alone: 61 s before, 8–9 s after. The tests alone: 60 s serial; 21.4 s split at `opt-level = 0`; 5.2 s split at `opt-level = 1`, the slowest `survives::containerd_config` (a temporary file per variant).
  - **CI's `check` job:** 343 s before (main bd1f2e5a), the smoke test 111.4 s after a 20.1 s build. On this change's pull request, with no cache yet for `opt-level = 1`: 453 s, the smoke test 6.4 s after a 217 s build of all of `fuzz/`'s dependencies.
- **Cost:** a CI run that misses rust-cache for `fuzz/`, such as the first after a change to `fuzz/Cargo.toml`, builds its dependencies at `opt-level = 1`, 217 s.
- **Revisit when:** one target's test sets the run's time, or the cold build of `fuzz/` costs more than its tests save.


## D295: The OpenTelemetry SDK logs its export errors and dropped spans through the agent's logs (amends D233)

- **Decision:** `opentelemetry-otlp` builds with `internal-logs`. The SDK's own events become `tracing` events of targets `opentelemetry`, `opentelemetry_sdk` and `opentelemetry-otlp`, which `log.filter` takes as any library's: at the default `warn`, a failed export (`BatchSpanProcessor.ExportError`, error, after the exporter's `Export.Failed.Exhausted` warning), the first span the full queue drops (`BatchSpanProcessor.SpanDroppingStarted`) and the count dropped, at shutdown (`BatchSpanProcessor.SpansDropped`). The exporter's layer still takes only the spans of the agent's crates: these events are never exported, so a failing export cannot feed itself.
- **Because:** with the feature off, a wrong `trace.endpoint` or a collector down left nothing on the node, and the spans were lost unseen. `tracing` is already in the tree: no crate is new to `Cargo.lock`.
- **Cost:** 75 KB, 0.3 % of the static musl aarch64 binary (23.16 MB to 23.24 MB).
- **Measured:** the agent on the fake runtime with `trace.endpoint = "http://127.0.0.1:1"`, after one mirror request, logs `{"level":"ERROR","fields":{"name":"BatchSpanProcessor.ExportError","error":"Operation failed: TonicTracesClient export failed with gRPC code: Unavailable: transport error: tcp connect error: tcp connect error: Connection refused (os error 111)"},"target":"opentelemetry_sdk"}`; without the feature it logs no line.
- **Revisit when:** a user needs the dropped spans counted in a metric, which the SDK keeps private.


## D311: rustix sets `PR_SET_THP_DISABLE`; nix leaves the direct dependencies (amends D203)

- **Decision:** `huge_pages_off` calls `rustix::thread::disable_transparent_huge_pages(true)` (rustix's `thread` feature) in place of `nix::sys::prctl::set_thp_disable`. Its result is still ignored, and the `MIMALLOC_ALLOW_THP` check is unchanged. nix 0.32 leaves the workspace; nix 0.26 stays, through pprof.
- **Because:**
  - D203 rejected rustix as having no such call; it has one since v0.36.0 (commit 51040e35): at v1.1.6, `src/thread/prctl.rs:670-681`, beside `transparent_huge_pages_are_disabled` at `:666`. rustix is already a direct dependency (D121, D188, D204, D233), so the call costs no crate.
  - `nix` 0.32 and its build dependency `cfg_aliases` leave `Cargo.lock`, and with them D203's exemption (D71).
- **Revisit when:** rustix drops the call, or the agent no longer needs `prctl`.


## D312: Kani proves ttrpc's header and the reflector's frame length too (amends D163)

- **Decision:**
  - `just kani` runs `cargo kani -p speculaire-nri -p speculaire-reflect`: every package with a proof. The `kani` job of `deep.yml` runs it, Kani 0.68.0, Linux only.
  - **ttrpc (D166):** `Header::length` in `crates/nri/src/ttrpc.rs` is the one check of a message's length against `MAX_MESSAGE` (4 MiB), shared by `Reader::next` and `read_message`, which each had their own. Its proof: for every 10-byte header, the length and stream read big-endian, the kind and flags as they are, and a length it yields is at most `MAX_MESSAGE`; one over is `Oversize` with the length claimed.
  - **Reflector (D105):** `message_size` in `crates/reflect/src/frame.rs` turns a frame's 4-byte length into the message's size, refused over the reader's limit. Its proof: for every 4 bytes and every limit, the size is the bytes big-endian, and a size it yields is within the limit; one over is `Size` with both.
  - Each proof is `#[cfg(kani)]`, beside its function, and needs no annotation in the code it proves.
- **Because:** these are the other two decoders that read a length from outside data and allocate for it; Kani proves each over every input in under half a second, where the fuzz targets only sample.
- **Measured (2026-12-19, aarch64 Linux container on an M-series Mac, Kani 0.68.0):**
  - Verification time: NRI frame 0.09 s (88 checks), ttrpc header 0.42 s (378 checks), reflector length 0.38 s (292 checks). `just kani` from a cold target directory, the build included: 16.3 s.
  - The check moved by one fails each proof: ttrpc's `> MAX_MESSAGE + 1` on `claimed <= MAX_MESSAGE`, its `>= MAX_MESSAGE` on `length > MAX_MESSAGE`; the reflector's `> limit + 1` on `size <= limit` (and the overflow of `limit + 1`), its `>= limit` on `size > limit`.
- **Revisit when:** a new decoder reads a length from outside data: it gets a proof, and its package joins `just kani`.


## D313: No crossbeam, rayon, deductive verifier or SIMD crate of our own

- **Decision:** evaluated on 2026-12-19 and rejected: crossbeam, rayon, the deductive verifiers Prusti, Creusot, Aeneas with Charon and google/anneal, and fearless_simd as a direct dependency.
- **Because:**
  - **crossbeam:** the agent and the reflector are tokio; crossbeam's channels block a thread. The one shared lock that could be hot is the reflector's index `Mutex` (D2), and the profiles show connection buffers (D33's Revisit, about 50 KiB per agent), not the lock.
  - **rayon:** we have no CPU-bound batch. Hashing streams per blob, and eviction already runs in `spawn_blocking`. A second pool competes with tokio and the kubelet, and adds memory against D217.
  - **Prusti, Creusot, Aeneas with Charon, anneal:**
    - Each needs its own nightly: Prusti `nightly-2026-08-15` with Viper and Java; Creusot v0.16 `nightly-2026-12-06` with Why3 and SMT solvers, and `creusot-std` in the shipped crates; Charon `nightly-2026-11-25` and proofs written by hand in Lean; anneal is Lean, its README says "alpha … not yet a trustworthy oracle", and it targets `unsafe` code, which we deny.
    - None handles our async code, `regex-automata`, sigstore or aws-lc. Kani (D163, D312) already proves small pure functions without specifications in the source.
  - **fearless_simd:** already in the tree through roaring 0.12, which dispatches its array-store set operations at runtime with it. We own no data-parallel loop: SHA-256 and TLS are aws-lc's assembly, UTF-8 checks simdutf8's, byte search memchr's.
- **Revisit when:**
  - **crossbeam:** `just profile load` shows the reflector's index lock.
  - **rayon:** a batch shows in a profile.
  - **verifiers:** one verifies async Rust on stable, or a pure function too large for Kani's bound needs a proof.
  - **fearless_simd:** a loop of ours shows in a profile.


## D314: `alert.yml` keeps one issue per failing scheduled workflow (amends D208, D249, D250; amended by D350, D374, D376, D381)

- **Decision:** `alert.yml` runs when a scheduled run of `advisories`, `bench`, `e2e-nightly`, `fuzz`, `load`, `next-runtimes`, `rapx` or `scale` completes. A run that failed or timed out opens the issue ``Scheduled <workflow> fails``, or comments on the open one; a run that passed closes it. A cancelled or skipped run, and a run another trigger started, does nothing.
  - **Job:** `issues: write` alone, nothing checked out, no artifact read; the trigger carries zizmor's `dangerous-triggers` ignore with that reason.
  - **Gone:** the `report` jobs of `e2e-nightly.yml` and `next-runtimes.yml`, and their `e2e-nightly` and `next-runtimes` labels. The run's page lists the failed jobs.
  - **A new scheduled workflow** joins `alert.yml`'s list in the change that adds it.
- **Because:**
  - Two workflows opened an issue and none closed it; a nightly that failed once and passed since stayed open until a person closed it. The other six scheduled workflows told nobody: `just ci-streak` (D250) shows a streak only when someone runs it.
  - One workflow for all of them is one place to read and one rule: the issue follows the schedule's last result.
  - It is foulwaf's `alert.yml` (D94, D96), with the list of workflows spnngl/speculaire has.
- **Cost:**
  - `workflow_run` runs the file as the default branch has it, so a change to `alert.yml` reports from its merge on.
  - A run dispatched by hand no longer reports; those of `e2e-nightly.yml` and `next-runtimes.yml` on `main` did.
  - #547, ``e2e-nightly fails``, predates the title and stays open until a person closes it.
- **Revisit when:** a failure that deserves a page rather than an issue, or a scheduled workflow whose run the issue cannot link to its cause.

## D315: the shared workflows come from `foulsystem/.github`, pinned by commit SHA; Trivy, dependency review and Security Insights join them (amends D27, D265; amended by D339, D381)

- **Decision:** `lint.yml`, `renovate.yml`, `commit-check.yml`, `betterleaks.yml`, `betterleaks-github.yml`, `dependency-review.yml`, `trivy-fs.yml` and `security-insights.yml` call the reusable workflows of `foulsystem/.github` at the commit SHA of its `main`, with a `# main` comment. `spnngl/.github` is no longer called.
  - **Renovate** bumps the SHA (`foulsystem/.github` is enabled in `renovate.json5`, against the shared preset), and the pull request merges once the ruleset's checks pass (D265).
  - **Added:** `betterleaks.yml` runs on pushes to `main` too, so code scanning has the base analysis; `betterleaks-github.yml` scans the pull requests, issues and comments daily (and joins `alert.yml`); `dependency-review.yml` checks the dependencies a pull request adds; `trivy-fs.yml` scans `Cargo.lock`, `oracle/go.sum` and the Containerfiles and manifests, and fails on a High or Critical finding with a fixed version; `security-insights.yml` validates `security-insights.yml` against the OpenSSF schema.
  - **`lint.yml` runs poutine too:** the workflows' pipes from `curl` to a shell, builds of a pull request's code in a privileged workflow and known-vulnerable actions; its findings go to code scanning, so the caller grants `security-events: write`. zizmor's `ref-version-mismatch` is off for the callers of `foulsystem/.github`, whose comment `# main` names a branch, not a tag.
  - **`commit.yml` is `commit-check.yml`:** it checks every commit and the title of the pull request; the branch name is not checked, `m3/05-fetch` and `build/…` not being Conventional Branch's.
  - **`.trivyignore.yaml`** lists what the design needs, each entry with its paths and its reason: the root users of the development, build and kind node images, and the privileged node-access pod of the benchmark. Trivy reads the base branch's copy on a pull request.
  - **Not required yet:** `trivy-fs`, `security-insights` and `betterleaks-github` stay outside the ruleset; `dependency-review` joins it in its own change.
  - **`.betterleaks.toml`** moves to betterleaks 2's format: its `[[allowlists]]` of three test keys are one `prefilter`, which skips those paths; a scan of the history finds nothing.
  - **Fixed with it:** `golang.org/x/net` v0.60.0 of the oracle, two High advisories, moved to 0.64.0.
- **Because:**
  - foulwaf's repository already runs these checks through the same workflows, each with a blocked egress policy, a pinned tool and its tests: one copy to maintain, not two.
  - A SHA pin makes a change of the shared workflows a pull request here, run by the checks it changes, where `@main` reached every run at once.
- **Cost:**
  - The workflows call actions of `foulsystem/.github` at `@main` inside (`setup-trivy`, `setup-betterleaks`, `betterleaks-sarif`): the SHA pins the workflow, not those. They are the same organisation's code, as `@main` was before.
  - A new SHA waits no days: a branch has no release timestamp, so the preset's `minimumReleaseAge` does not apply to it.
  - `trivy-fs` fails a pull request on a fixed High or Critical finding that arrived with the day's database, none of its own.
- **Revisit when:** the shared workflows' actions are pinned by SHA too, or `foulsystem/.github` is released by tag.

## D316: every job of speculaire's workflows starts with harden-runner, in audit mode, until its endpoints are known (amends D27)

- **Decision:** the first step of every job that runs steps, in every workflow of the repository, is `step-security/harden-runner`, pinned by SHA like any action, with `egress-policy: audit`. A job moves to `block` in its own pull request, with the endpoints its audited runs listed and a link to the runs, after about 7 runs of it, in this order: `required` and `alert` (none); `advisories`, `deps` and the coverage upload; `check` and `coverage`; the e2e, bench, load, scale and fixtures jobs last, which pull many images.
  - **Not in the repository's own workflows:** the jobs that only call a reusable workflow of `foulsystem/.github`, which carries its own step, blocked (D315).
  - **A rule** in `.github/AGENTS.md`: a new job starts with the step.
- **Because:**
  - A job that runs `cargo`, `go`, `docker pull` and `curl` of a pinned tool, as ours do, can reach any host from a compromised dependency or a hijacked action; the runner has the job's token. Blocking egress to the hosts the job needs is the one control that bounds that, and the audit is how the list is learned without breaking a run.
  - `spnngl/.github` removed it once, and nothing records why; this adds it back, with the reason it is here.
- **Cost:**
  - Audit mode sends each job's network activity (hosts, ports, the processes that opened them, and file events) to StepSecurity's API, the Cost `docs/security.md` records. It blocks nothing, so it protects nothing until a job is `block`.
  - A job in `block` fails on a host its audits did not see, e.g. a registry used only by one matrix leg; the failure names the host, and the fix is one line.
  - About 2 s a job.
- **Revisit when:** StepSecurity's agent breaks a runner image, or the audits show a job whose endpoints change from run to run, which only `audit` can serve.

## D317: The coverage upload is a job of its own, and install-action has no fallback (amends D58, D72; amended by D348, D376)

- **Decision:**
  - `coverage` holds `contents: read` only and uploads `target/cobertura.xml` as the artifact `cobertura` (1 day). `coverage-upload` needs it, runs no repository code (no checkout), downloads the artifact and holds the only `code-quality: write`. Its `fail-on-error: false` stays (D72's 404). `required.needs` gains it.
  - Every `taiki-e/install-action` step sets `fallback: none`.
- **Because:**
  - `coverage` runs the repository's code and its dependencies' build scripts under instrumentation; with the write permission in the same job, a hijacked crate's build script could hold a token that writes to the repository's code quality data. The token now exists only in a job that runs one pinned action on a file.
  - The upload action resolves the commit and the pull request from the event, not from a checkout (`resolve_upload_context.py`, at v1.4.4).
  - install-action's default falls back to `cargo binstall` and then `cargo install` when a tool has no pinned manifest entry or its download fails: it fetches unverified binaries or builds from crates.io on a runner. `none` makes that a failure the pull request shows.
- **Cost:** a tool install-action cannot fetch from its manifest fails the job until the manifest has it, where it was installed by another route. One more job and an artifact round trip (about 20 s).
- **Revisit when:** the upload API accepts the repository's reports: `fail-on-error` goes, and the job is checked on a coverage drop (D72).

## D318: CI's runners pull Docker Hub's images from mirrors for every `docker pull` (amends D122; amended by D352)

- **Decision:**
  - The local action `.github/actions/docker-hub-mirrors` writes `/etc/docker/certs.d/docker.io/hosts.toml`: mirror.gcr.io, then `public.ecr.aws/docker` (`override_path`, `library/*` only), then Docker Hub, each with `pull`, `resolve` and `referrers`. dockerd's containerd image store reads it at each pull.
  - `e2e`, `image`, `bench`, `load`, `scale` and `fixtures` use it after their checkout. `musl` writes the same file in a step before its checkout: it checks out its caller's tag, and poutine's `untrusted_checkout_exec` flags a local action run after a checkout of a ref the workflow does not choose. `fixtures`' BuildKit mirrors list both hosts too (BuildKit takes a path in a mirror).
- **Because:** `just hub-pull` covers the recipes' images only; a plain `docker pull`, `docker run` or a `FROM` a recipe forgot, and an action's own image, counted against the runner's anonymous Docker Hub limit. The runner's dockerd now applies the order to all of them, as `foulsystem/.github`'s `rust-ci.yml` does at 84ed176.
- **Cost:** `musl.yml` holds a copy of the action's file, which a change to one must make to the other. The file is a runner's dockerd setting, so a job that pulls through another client (kind's nodes, BuildKit in its container) keeps its own mirror list (D120).
- **Revisit when:** D122 or D120 is.


## D338: OpenSSF Scorecard scores `main` after each push and weekly, and the README shows the score (amends D27; amended by D363)

- **Decision:**
  - `scorecard.yml` runs ossf/scorecard-action v2.6.0 on `main` after each push, every Monday at 07:27 UTC and when a branch protection rule changes. It publishes the results to api.scorecard.dev, and a rejected publication fails the run; it uploads the SARIF to code scanning and as an artifact (5 days). It is foulwaf's `scorecard.yml` (foulwaf's D76).
  - **Shape:** what the Scorecard API accepts from a publishing workflow, as the file's header lists it: no top-level `env` or `defaults`, write permissions only in the job (`security-events`, `id-token`), and only the steps harden-runner, checkout, scorecard-action, upload-artifact and upload-sarif. `cache-mode: none` keeps caches out of the job that signs the results; `.github/actionlint.yaml` lets the key through. harden-runner is in `audit`, as D316 has every new job.
  - **Outside `required`** (D48), and its alerts outside the ruleset: most are about the repository's settings and history, not about a pull request's change. `alert.yml` watches its scheduled run (D314).
  - **README badges:** CI, Scorecard and License. No OpenSSF Best Practices badge: the project is not registered at bestpractices.dev, and the badge needs its project number.
  - **Repository settings** are the maintainer's. As of 2026-12-23: the ruleset on `main` has no bypass actor and blocks deletion and force pushes; secret scanning, push protection, private vulnerability reporting and Dependabot alerts are on; Dependabot's pull requests are off, Renovate opens them.
  - **Not required: a branch up to date with `main` before merging.** Scorecard's Branch-Protection check scores lower for it.
- **Because:**
  - Scorecard reads the repository from outside, as a user weighing the project does: pinned actions, token permissions, SAST, fuzzing, dependency updates, security policy, branch protection. Its findings name what the checks CI runs do not see, the settings above among them.
  - The weekly run keeps the Maintained check current when nothing is pushed; a change of a branch protection rule scores again at once.
  - Monday 07:27 comes after every other schedule of the repository (02:00 to 05:00, and Monday's at 03:43 and 04:00) and their runs, and off the hour, when GitHub delays scheduled runs most.
- **Cost:**
  - One job per push to `main` and per week. `id-token: write` lets it sign the published results with the workflow's identity.
  - The results, findings about settings included, are public on scorecard.dev.
  - A weekly workflow holds `just ci-streak` until it has 3 scheduled runs (D250, D257).
  - Branch-Protection loses the points of up-to-date branches: requiring them would make every open pull request rebase and rerun its checks after each merge, while `ci.yml` runs again on every push to `main` and catches a bad combination there.
- **Revisit when:** the project is registered at bestpractices.dev, for its badge; the job's audited endpoints are known, for `block` (D316).

## D339: RustSec advisories leave `required`; `dependency-review` is required instead (amends D27, D71, D315)

- **Decision:**
  - `ci.yml`'s `deps (deny)` leg runs `just deny`, now `cargo deny check licenses bans sources`; `just vet` stays in it (D71). `just deny advisories` runs the rest.
  - `advisories.yml` runs `just deny advisories` daily at 05:00 UTC, by hand, and on each pull request and push to `main` that changes `Cargo.lock`, outside `required`. `alert.yml` watches its scheduled run (D314). `fuzz/Cargo.lock` is not a trigger: cargo-deny reads the main workspace only. `oracle/go.sum` is not one either: `trivy-fs` scans it (D315).
  - The `main` ruleset requires `dependency-review / Dependency Review` beside `required`, `commit-check / Commit Check` and `betterleaks / Secret Scanning`. Its caller runs on every pull request, with no path filter, so the check never stays pending.
- **Because:**
  - An advisory published against a crate `Cargo.lock` already holds failed `required` on every open pull request, whatever it changed, until someone bumped or ignored the crate.
  - `dependency-review` fails only on what a pull request adds or changes, from the GitHub Advisory Database, which imports RustSec's. A vulnerable version a Renovate bump brings still stops the merge; one found later on an old version opens the daily run's issue.
  - The pull request run of `advisories` shows the unmaintained and yanked crates a change of `Cargo.lock` brings, which the Advisory Database does not list.
- **Cost:**
  - Between a RustSec advisory and the next daily run, nothing reports it; the Advisory Database can lag RustSec, and an unmaintained or yanked crate a pull request adds fails a check that does not block the merge.
  - The reusable job blocks egress but for its four hosts. For a dependency whose repository the GitHub API does not know it asks deps.dev, and an unreachable deps.dev fails it with "fetch failed" (`foulsystem/.github` `dependency-review.yml` header, at 0bdb932); a rerun clears it (`docs/operations.md`).
- **Revisit when:** the Advisory Database stops importing RustSec, or `dependency-review` fails on outages more than about once a month.

## D340: Pull requests run the property tests at the nightly's 65 536 cases on one slice of the tests (amends D290; amended by D376)

- **Decision:**
  - `just properties [cases] [partition]` passes a `partition` to nextest's `--partition`, e.g. `hash:2/3`; without one it runs as before, and `fuzz.yml`'s nightly job calls it unchanged.
  - `deep.yml`'s `properties` job runs `just properties 65536 hash:<k>/<n>` on each pull request `deep.yml` runs on, outside `required` (D48): `n` is `SLICES`, 1, and `k` is the run ID mod `n`, plus 1. `PROPTEST_RNG_SEED` is the run ID. The step prints k/n, the seed, the commit and the replay: `git fetch origin <commit> && git checkout FETCH_HEAD && PROPTEST_RNG_SEED=<seed> just properties 65536 hash:<k>/<n>`. A rerun of the job takes the same slice and seed.
  - `deep.yml` runs by hand too (`workflow_dispatch`), and its concurrency group cancels only pull request runs. It has no schedule, so `alert.yml` does not watch it.
- **Because:**
  - At 256 cases a property test finds on a pull request little of what 65 536 find, and the nightly finds it only after the merge. 4 096 cases on every property test was the other way; the nightly's count on part of the tests keeps one count to reason about.
  - `deep.yml` holds the slow, informational checks of a pull request, behind the path filter a change of the tests needs. `ci.yml` runs on pushes to `main` too, where the nightly already runs these tests.
  - `hash:` places a test by its name, so a test keeps its slice as others are added; the run ID spreads the slices across pull requests and pushes.
  - proptest's seed is random and printed nowhere unless a case fails; a seed in the log lets the run alone replay its cases.
  - **n = 1:** the whole run fits the 10-minute budget, and one test sets its length: a slice holding the blob cache's property takes as long as the whole run, and one without it skips most of what the job is for.
- **Measured (2026-12-23, `fuzz.yml`'s nightly `properties` job on `ubuntu-26.04`, runs 50467550221, 50604745054, 50776055701, 51026395079, 51298611354):**
  - **Build:** 2 min 27 s to 2 min 50 s with no cache (4 runs), 1 min 21 s from the cache.
  - **Tests:** 125–172 s for 1 309–1 331 tests. The blob cache's property takes 103–148 s, `seeds` 20–41 s, `read_head` 3–7 s; the longest of the rest, `apps/speculaire/tests/load.rs`'s, 10–17 s each.
  - **Job:** 4 min 8 s to 6 min 24 s, setup about 30 s of it.
- **Cost:** a run of up to about 6 minutes on each pull request changing the code. The job fails, without blocking the merge, on a case the change did not bring. A rerun retries the same cases, not new ones.
- **Revisit when:** a run nears 10 minutes: raise `SLICES`.


## D341: Each mutants shard runs in a cgroup capped at 12 GB without swap (amends D74)

- **Decision:** `mutants.yml`'s shards run `just mutants` under `sudo systemd-run --scope --uid --gid -p MemoryMax=12G -p MemorySwapMax=0 -p OOMPolicy=continue`, as the runner's own user. `env` passes it `PATH`, `HOME`, `CI`, `CARGO_INCREMENTAL`, `CARGO_TERM_COLOR` and `SPECULAIRE_ORACLE`: the runner's sudo is sudo-rs, which resets the environment and ignores a bare `--preserve-env`, and without `SPECULAIRE_ORACLE` the oracle's tests would skip (D79). A mutant whose test allocates without end has that test killed by the kernel, which nextest reports as a failure and cargo-mutants as caught; the shard goes on. It is foulwaf's step (its D96), at v0.2.0.
  - **Gone:** `.cargo/mutants.toml`'s exclusion of `pace`'s `/` to `*` or `%` and `*` to `+` in `crates/load/src/agents.rs`, whose lookups took the runner's memory before nextest's 2 minutes; the cap now catches them.
- **Because:**
  - A mutant that turns a loop's step or a bound into a constant can allocate until the runner dies: foulwaf lost a shard and its runner that way (`Vec::leak` in a loop that no longer advanced). The runner's death loses every outcome of the shard and reports nothing. The cap is under the runner's 16 GB, so the runner's own processes keep the rest, and the kernel kills the largest process of the scope, the leaking test.
  - `OOMPolicy=continue`: systemd's default, `stop`, ends the whole scope at the first kill.
  - `MemorySwapMax=0`: with swap, the test would page until the 2-minute nextest timeout (D74) instead of failing at once.
- **Measured (2026-12-23, `ubuntu-26.04`, PR #605):** the runner has 15 GiB of memory, 2 GiB of swap, 4 CPUs and systemd 259; `sudo` needs no password. In the scope, `memory.max` reads `12884901888`, and a Python allocation of 13 GiB is killed (exit 137) while the scope goes on (exit 0). A throwaway commit put `pace` in the diff: of its 5 mutants, the 3 formerly excluded had `a_small_wave_in_zones_keeps_to_each_zones_rounds` killed by SIGKILL after 54–64 s and counted caught, the other 2 failed their tests; 5 caught in 8 minutes (run 51364493118). The run also showed `sudo: preserving the entire environment is not supported, '--preserve-env' is ignored`; with the variables passed by `env`, the scope printed them and ran `speculaire-oracle version`, and the same 5 were caught in 5 minutes (run 51368843709).
- **Cost:** a mutant that legitimately needs more than 12 GB counts as caught. The variables a test reads must be listed in the step. `sudo` and `systemd-run` are those of GitHub's hosted Ubuntu runners; a self-hosted runner without them fails the shard.
- **Revisit when:** the runners change size, or a test of the unmutated tree nears the cap.

## D342: Each mutants shard runs two passes, the second without the shard's filter (amends D74, D293; amended by D359)

- **Decision:** `just mutants-twice`, which `mutants.yml`'s shards and `just mutants-diff` run, tests each mutant its arguments choose against its own package's tests (`--test-workspace=false`), then, when some were missed or timed out, those against every package's. The second pass runs `--iterate` with no filter and no baseline: its `previously_caught.txt` is the tree's whole list (`--list --colors=never`) less the first pass's `missed.txt` and `timeout.txt`, so it tests exactly those. `target/mutants/outcomes.json` holds both passes' counts: the caught and unviable of both, the missed and timed out of the second. It is foulwaf's recipe (its D96), at v0.2.0.
- **Because:**
  - D293 kept CI's shards to one pass because `--iterate` drops the caught mutants before `--shard` splits the rest. Without `--shard`, and with a `previously_caught.txt` naming all but the shard's own misses, the second pass tests no other shard's mutants.
  - Only the workspace's tests make a mutant's build relink every package's test binaries; the first pass builds and runs its package's alone, and catches most mutants (D293).
- **Measured (2026-12-23, `ubuntu-26.04`, cargo-mutants 27.1.0, PR #606, run 51369048761):** shards 9 and 37 of 56 over the whole tree, the same commit, one pass over the workspace's tests against two:

  | Shard | One pass | Two passes |
  |---|---|---|
  | 9 | 2 820 s: 60 caught, 41 unviable | 518 s: 332 s for 101 mutants, 57 caught, 3 missed, 41 unviable; the list under 1 s; 186 s for the 3, caught |
  | 37 | 8 940 s: 99 caught, 1 missed, 1 unviable | 489 s: 6 minutes for 101 mutants, 99 caught, 1 missed, 1 unviable; 2 minutes for the 1, missed again |

  The results are the same, in a fifth to an eighteenth of the time. The mutant missed both ways is `crates/registry-config/src/go.rs:351:21`, `>` to `>=` in `parse_duration`.
- **Cost:** a mutant its package's tests miss is built and tested twice. The second pass finds the first's misses by name: if cargo-mutants' `--list` and `missed.txt` ever named a mutant differently, it would test the whole tree, until the job's timeout.
- **Revisit when:** cargo-mutants applies `--shard` after `--iterate` itself, or changes how it names mutants.

## D343: `mutants-nightly.yml` tests a seventh of the tree each night and serves a `mutants caught` badge (amends D74)

- **Decision:**
  - `mutants-nightly.yml` runs at 03:50 UTC, and by hand for a given seventh. cargo-mutants' `--shard k/56` splits the whole tree, and night d (Monday 0, Sunday 6) runs shards 8d to 8d + 7, each in its own job as a shard of `mutants.yml` runs (D79, D341, D342), without the diff. It is foulwaf's workflow (its D96), at v0.2.0.
  - A shard job has 150 minutes. Inside it, `timeout` stops the mutants after 120 with SIGINT, which cargo-mutants takes as an interruption; the outcomes so far stay, and the shard's other mutants count as untested, as do those the first pass missed and the second did not reach: only the second runs the workspace's tests. It has no `--kill-after`: with one, Ubuntu 26.04's `timeout`, uutils', sends SIGKILL to its own process group as soon as the command exits and returns 137, an error. A run that ignores SIGINT ends at the job's timeout, an error too.
  - Missed mutants, timeouts and untested mutants fail nothing; they go to the run's summary and to the shard's artifact. An error fails the run, and `alert.yml` keeps its issue (D314).
  - The `badge` job alone has `contents: write`; it checks out no code. On the orphan `badges` branch it commits the seventh's counts (`mutants/seventh-<d>.json`: date, commit, run, caught, missed, timeout, unviable, untested) and its missed and timed-out mutants, then `mutants.json`, a shields endpoint: caught over caught, missed and timed out in the last run of each seventh, with "n/7 of the tree" until all seven have run. The README shows it.
- **Budget,** at the nominal times of the crons (UTC). The account runs 20 jobs at once.

  | Window | Other scheduled jobs | Shards |
  |---|---|---|
  | 02:00–02:20 | `load`: 10 | 0 |
  | 02:17–03:20 | `e2e-nightly`: 31, queued at 20 | 0 |
  | 03:00–03:30 (to 03:48 seen) | `fuzz`: 40, `bench`: 4, `betterleaks-github` (03:17): 1 | 0 |
  | 03:43–04:15, Mondays | `next-runtimes`: 4 | 8 |
  | 04:00–04:20 | `scale`: 3; Mondays `rapx`: 1 | 8 |
  | 05:00 | `advisories`: 1 | 8 |
  | 07:27, Mondays | `scorecard`: 1 | 0 |

  From 03:50 to 06:20, at most 16 jobs run, on Mondays from 04:00 to 04:15, and 11 on other nights from 04:00 to 04:20: 4 or more stay for pull requests.
- **Because:**
  - `mutants.yml` tests a pull request's diff (D74): code no change touches is never mutated, and its missed mutants go unseen. A whole-tree run is about 20 runner-hours, so it is split over a week of nights.
  - From 02:00 to about 03:50 the scheduled workflows already take the account's 20 jobs: a shard then would queue them or be queued. From 03:50 to 06:20, 150 minutes, they take 8 at most, so 8 shards leave room for pull requests' jobs. 8 a night is the whole tree in 7 nights, as foulwaf.
  - A shard that runs out of time keeps what it tested, and its untested count shows the gap, where a job's own timeout would cancel the job and lose its outcomes.
  - One writing job, with nothing checked out, is the least a badge needs: the shards that run the tree's code hold only `contents: read`.
- **Measured (2026-12-23, PR #607, `ubuntu-26.04`):**
  - The tree lists about 5 750 mutants on Linux, 101 a shard. Run whole, shards 16 and 17 took their first pass in 14 minutes each: 17 caught 66 with 35 unviable; 16 caught 50, missed 5 and had 46 unviable, and its second pass caught the 5 in 6 minutes. With the build and the oracle, the jobs took 17 and 22 minutes (run 51369113209). A night is then about 3 runner-hours: the 120 minutes bound a slow shard, not a usual one.
  - Stopped at 6 minutes, shard 16 ended with 124 and counted 22 caught, 27 unviable and 52 untested; the `badge` job committed `mutants/seventh-2.json` and `mutants.json` to `badges` (run 51391448574).
  - The runner's `timeout` is uutils coreutils 0.10.0. A command that exits on SIGINT makes it exit 124, or 137 with `--kill-after=1m` (run 51387521399), as the first stopped shard did (run 51382306187).
- **Cost:**
  - GitHub starts scheduled runs late: 6.5 to 7.5 hours in December 2026, keeping their order but not their gaps. The budget holds at the nominal times only; a late run queues behind or ahead of the others, and fails nothing.
  - A shard slower than 120 minutes never tests its tail, and the badge scores only the tested part.
  - `badges` is a branch the ruleset does not guard: anyone who can push may rewrite the badge.
- **Revisit when:** shards keep under 30 minutes for a month (the whole tree in one night, 8 jobs at a time), most shards stop untested for a week (more shards, or fewer a night), the account's concurrency changes, or a scheduled workflow moves into 03:50–06:20.

## D344: Micro-benchmarks count instructions and allocations under gungraun, base against head on each pull request (amends D33, D35, D104, D107; amended by D374)

- **Decision:**
  - **Tool:** gungraun 0.20.2 replaces divan in the `benches/micro.rs` of `crates/{agent,mirror,oci,reflect,runtime,verify}`. Callgrind counts the instructions and DHAT the heap bytes and blocks of the benchmark function alone. What it borrows is built in `setup`, which neither counts, and leaked, so that no drop counts either. Runtimes are `current_thread`: gungraun counts the benchmark's thread, and work on another counts zero.
  - **Fake containerd:** a setup that reaches it (`decide_annotation`, `identity_check`, `request`) first waits for what the identity reads in the background: both event subscriptions open, the second image listing asked, then 200 ms of the tasks (`settle`, `crates/agent/tests/wire/mod.rs`). Then it polls until the answer is the expected one, which now takes as many calls in every run, and takes 16 more samples, uncounted (`WARM`). Its gRPC answers carry no `date` header (`auto_date_header(false)`, `crates/fake-runtime/src/lib.rs`).
  - **Benchmarks (36):** `agent` `decide_nri`, `decide_annotation`, `request` (3 paths, audit off and on); `mirror` `hash` (sha256, sha512), `learn`; `oci` `digest_parse`, `digest_clone`, `digest_lookup`, `reference_parse` (3), `chain`, `manifest_children`; `reflect` `seed`, `lookup` (3 zone modes), `answer`, `fill`, `read`, `write`, `parse`, `encode`; `runtime` `unchanged`, `changed`, `store_get`, `identity_check`; `verify` `lookup`, `save_10k`, `load_10k`. `lookup` and `fill` run on a hundredth of D33's fleet: 1k agents × 200 blobs from a pool of 2k, still about 100 holders a digest; `lookup` seeds its random draw. divan's `read_all` and `stream` leave: a blob's reads run on tokio's blocking pool and count zero.
  - **`just bench-micro [args]`** runs them in the `profile` image (D116) under Docker, macOS included, with Docker's seccomp profile off, which refuses the `personality` call by which gungraun turns address randomisation off. Results go to `target/gungraun/results`; the arguments go to gungraun (a filter, `--save-baseline`). The image installs `gungraun-runner` at the library's version in `Cargo.lock`, which `just image` passes as a build argument.
  - **`just bench-micro-diff [base]`,** from foulwaf's `gungraun-diff` (its D112): the benchmarks of `base` (default `origin/main`) from `git archive`, then the checkout's against them, and a Markdown table of instructions, bytes and blocks, each with its change in percent. A base without gungraun gives the checkout's numbers alone.
  - **CI:** `gungraun.yml` runs `just bench-micro-diff` on `ubuntu-26.04` on each pull request and push to `main` that changes `crates/`, the manifests, the toolchain, the `justfile`, `build/Containerfile` or itself, and by hand, and writes the table to the job's summary, the results to an artifact. Informational: outside `required`, and the job never fails the run. No schedule, so `alert.yml` does not watch it.
  - **Compared counts are x86_64's.** Callgrind on arm64 loses call stacks now and then, so a count there is for a quick look.
  - Wall-clock times stay with `just bench` (D35) and `just load` (D33).
- **Because:**
  - divan timed: shared runners' times vary run to run, so D104 kept it out of CI and each Measured line was one laptop's median. A count repeats on one runner (Measured). divan has had no release since 2025-04.
  - divan counted allocations through Rust's global allocator alone. DHAT sees C's too: D167's `chain` "no allocation" is 15 of 120 B, aws-lc's hash context.
  - The `profile` image is pinned by digest and tracked by Renovate, and its Valgrind (3.24, Debian trixie) is above the 3.20 gungraun is tested with: no second image, unlike foulwaf's.
- **Measured (2026-12-23):**
  - **Repeatability,** two runs of one commit on `ubuntu-26.04` (AMD EPYC 9V45, 4 CPUs; run 51427397020, attempts 1 and 2, on the 32 benchmarks): bytes and blocks identical on all; instructions identical on 18, within 0.1 % on 11 (the largest `request` `image_id_audit` 0.061 %, `lookup` `zoneless` 0.054 %), and past it on three: `decide_annotation` 0.82 % (78 321 and 78 960) and `identity_check` 0.16 % (67 286 and 67 394), whose gRPC round trip to the fake containerd's thread varies in the HTTP/2 client and its waits, and `save_10k` 0.12 % (65 429 606 and 65 507 858), as `cache::save` sorts the entries of a std `HashMap`, whose order its random seed changes each run (`crates/verify/src/cache.rs:133-143`). Run 51459548412, base against head on one runner with the same benchmarks' code, added `request` `nri_audit` 0.124 % (107 774 and 107 908; 107 888 and 107 914 before), and `decide_annotation`'s allocations moved too (40 and 38 blocks, 23 814 and 23 761 bytes, 0.22 %); the others stayed within 0.02 %. Run 51465945006, the same way, moved `request` `nri` 0.116 % (75 211 and 75 124) with `nri_audit` at 0.016 %, and `identity_check` 0.201 %; outside these benchmarks, at most 0.016 % (`fill`). The swing is thus on the NRI path with the fake containerd, audit event or not (cause below). The spike's run 51386007778 had shown three more, fixed before: `request` on containerd moved 30–40 %, as the fake's second image listing, asked before setup ended, was answered inside the count; setup now runs the tasks 200 ms past it. `lookup` drew its holders unseeded (up to 5 %). `stream` (6.7 %) left.
  - **The fake containerd's swing (2026-12-24),** Callgrind's function counts of two runs of one commit, in the `profile` image on an Apple M5: two causes in the harness, now gone, and one in what the benchmarks measure.
    - **The `date` header.** hyper's HTTP/2 server adds `date` to each answer (`hyper-1.13.1/src/proto/h2/server.rs:481-484`). When the second turns between the last setup call and the counted one, h2's client decodes the new value as a Huffman literal and copies it into its table: in `decide_annotation`, `Decoder::try_decode_string` 0 and 318 in Huffman decoding alone, `decode_literal` 0 and 152, `Table::get` 64 and 115, `malloc` 1 980 and 2 090: 1 191 instructions more of about 73 000. containerd's gRPC server, Go's, sends no `date`.
    - **The heap the count starts on.** Each call spawns the HTTP/2 client's request task through hyper's `TokioExecutor::execute`, a tokio task cell aligned to 128 bytes: 41 `_int_memalign` calls a sample, which split glibc's free chunks. The heap's layout then hangs on how many calls ran before the count, and setup polled until the answer was right, as many times as the load let it: `request` `nri` counted `malloc_consolidate` 132 and 0, `_int_malloc` 407 and 350. 128 warm-up samples after the polling did not converge (`decide_annotation` 72 850 to 73 041, 0.26 %); waiting first, then polling, did (73 026 to 73 041).
    - **Left, the round trip in the count.** `decide_annotation` and `identity_check` count the snapshot's `Stat` (`Annotation::identify` calls `snapshot_base`, `crates/runtime/src/identity/annotation.rs:125-128`), a gRPC call to the fake containerd's thread. How often the benchmark's thread parks for the answer (`park_thread_timeout`, `Clock::now`, `Driver::turn`) and the heap that setup's reads left, cut wherever the answer's bytes fell (`_int_free_create_chunk`, `_int_memalign`, `malloc_consolidate`), follow the scheduler: about 200 instructions on the runner, 70 902 to 74 359 (4.9 %) on the laptop under a CPU hog. The `request` benchmarks make no `Stat` in the count, and hold. Taking the call out of the count would leave nothing of what these two measure, and serving the fake on the benchmark's thread would count its side. tokio's `select!`, which picks its first branch at random, moves the gate's loop by about 20 instructions.
    - **Spread, five runs of one commit** (Apple M5, arm64), before and after: `decide_annotation` 1.22–1.62 % and 0.04 %, its blocks 38–40 and 38; `request` `nri` 0.59 % and 0.06 %, `nri_audit` 0.29–0.45 % and 0.04 %, `annotation_audit` 0.13–0.15 % and 0.03 %, `image_id_audit` 0.15–0.17 % and 0.02 %, `annotation` 0.03 % and 0.03 %, `image_id` 0.03 % and 0.06 %. On `ubuntu-26.04`, five runs of `gungraun.yml` (51565426819, 51565484723, 51565492756, 51565500627, 51565508333), `origin/main` against this change on each runner: `decide_annotation` 0.99 % and 0.24 % (78 222 to 78 410), `identity_check` 0.34 % and 0.20 % (66 699 to 66 830), `request` `nri_audit` 0.24 % and 0.01 %, `annotation_audit` 0.11 % and 0.02 %, every `request` within 0.05 %, `save_10k` 0.19 % and 0.13 %, the rest within 0.03 %; bytes and blocks identical on all.
  - **Threads:** `decide_annotation` on tokio's multi-thread runtime counts 32 118 instructions and 21 blocks, on `current_thread` 78 325 and 38: 59 % of the instructions and 17 allocations ran on workers.
  - **Time:** the whole run takes about 50 s with a warm build on an Apple M5 (Docker, arm64), 68 s on the runner; a cold build adds about 2 min (CI: 286 s in all).
  - **Hash path:** under Valgrind on x86_64, aws-lc 0.48 takes its AVX code for SHA-256 and SHA-512, as Valgrind shows an Intel CPU without SHA extensions. The runner's AMD CPU takes SHA-NI for SHA-256 and C for SHA-512, as aws-lc picks AVX on Intel only (`aws-lc-sys-0.48.0/aws-lc/crypto/fipsmodule/sha/internal.h:268,278,298`, `sha256.c:338-360`, `sha512.c:633-651`). On arm64 Valgrind and the M5 take the same SHA-256 instructions.
  - **Full fleet:** under Callgrind, `fill`'s setup for D33's whole fleet peaks at 6.58 GB and takes 348 s (natively 159 MB and 5 s), past Docker Desktop's 8 GB. `lookup` counts 246 923, 247 311 and 248 027 instructions at 100, 400 and 1 000 agents.
- **Cost:**
  - A count is not a time: cache misses, mispredicted branches and I/O waits cost nothing in it.
  - The allocator is glibc's on the runner's architecture, not the shipped musl and mimalloc (D46).
  - Work on other threads counts zero: the blocking pool's file I/O, the fake containerd's side of `identity_check` and `decide_annotation`, the relay.
  - `hash` counts aws-lc's AVX path on x86_64, which production takes on neither SHA: it shows our piece loop and its allocations, not production's hashing.
  - Counts move between runs of one commit. `decide_annotation` and `identity_check` by up to about 0.3 % on the runner, and by several percent on a loaded machine: their count holds a round trip to the fake containerd's thread (Measured). `save_10k` by up to about 0.15 %, as `cache::save` sorts a `HashMap`'s entries and the sort's work follows their order, which the map's random seed changes each run; the bytes it writes do not move, and the seed is the product's. The others stay under 0.1 %. Bytes and blocks do not move.
  - No count reaches D33's full fleet: its peak heap is `just load`'s and `just valgrind`'s.
  - On macOS the run goes through Docker, and arm64's counts are not compared.
- **Revisit when:** Valgrind's arm64 call stacks hold (then arm64 counts compare too); or the relay's chunk path gets a part that runs on one thread, which a benchmark can then count (dropped from this switch, as its I/O runs on other threads); or, between runs of one commit, a count of `decide_annotation` or `identity_check` moves past 0.3 % on the runner, `save_10k`'s past 0.15 %, or another's past 0.1 %.


## D347: A failed e2e pull saves the node's state beside the journals, and the e2e agents log the peer fetch at debug (amends D69)

- **Decision:**
  - **Capture:** the suites' pull helpers, `pull` and `pulled` of `e2e/tests/peers/mod.rs` and `pulled` of `e2e/tests/tags.rs`, pull through `Cluster::pull` (`e2e/src/capture.rs`). A pull that fails writes `captures/<node>-<test>-<nanoseconds>.txt` in the leg's journals, `target/e2e/journals/<cluster>`, which `just e2e-test` names in `SPECULAIRE_E2E_JOURNALS`; without it the capture goes to stderr. The file holds the pull's output, the node's clock, `ctr -n k8s.io content active` on containerd, the agent's `/metrics`, and each reflector's holders, as it returns them to the node, of the image's blobs, and of the tag's key in the tags suite. A part that cannot be read says why in its place.
  - **Expected failures:** a pull a test expects may fail, such as the fetch suite's first pull of a corrupted blob (D346), runs `crictl pull` itself and leaves no capture.
  - **Log filter:** `just e2e-up` sets `log.filter = "info,speculaire_mirror::fetch=debug,speculaire_reflect::client=debug"` on every node, so the journal names each peer that was not asked, did not give the content or broke off, and each failed lookup.
  - CI uploads the journals, captures included, only when a leg fails (D27).
- **Because:**
  - The tags suite's flaky pulls left a journal at `info` and nothing else: which peers the node was given, what it fetched from them, and what containerd still held were gone when the cluster was deleted. The state is read right after the failure, before containerd's next collection aborts an ingest (D346).
  - One hook in the shared helpers covers every suite that asserts a pull through them; a capture names its node and test, so several failures in one leg do not overwrite each other.
  - The fetch path and the lookup client log their per-peer outcomes at `debug` only; the rest of the agent stays at `info`, which the journal checks read.
- **Measured (2026-12-23, containerd 2.4 leg on Docker Desktop arm64, unit install):** the fetch suite, 6 tests in about 90 s, wrote 81.6 KB of agent journal in `-o json` over 3 nodes at `info` and 105.1 KB with the debug targets (8.5 and 11.3 KB as text); 12 to 16 debug entries. The passing tags suite wrote none. A capture is about 12 KB, most of it the metrics.
- **Cost:** a leg's journal grows by the debug entries of its peer fetches, about a quarter on the fetch suite. A pull outside these helpers, such as the relay, artifacts and announce suites', leaves no capture. The journal keeps, as before, only the entries since a suite last emptied the agent's logs (`restart_with_empty_logs`).
- **Revisit when:** a failure's capture lacks what its cause needed, or the debug entries crowd the journal of a leg.


## D348: cargo-fuzz is built from crates.io, pinned and locked, since install-action has no manifest for it (amends D317)

- **Decision:** `fuzz.yml` installs cargo-fuzz with `cargo install --locked cargo-fuzz@$CARGO_FUZZ_VERSION`, its binary kept in a cache keyed by the version, as `deep.yml` does Kani's driver. install-action installs protoc alone there, with `fallback: none`. Every other install-action tool stays on its manifest.
- **Because:**
  - install-action has no manifest for cargo-fuzz (v2.91.6, nor its `main` on 2026-12-24); D317's `fallback: none` then fails every fuzz job before it builds (runs 51298611354 and 51559037614, issue #598). The fuzz jobs before D317 got it through the `cargo-binstall` fallback (run 51026395079), the route D317 closed.
  - crates.io checks the crate's checksum, `--locked` builds its own `Cargo.lock`, and the version is the one Renovate moves; nothing falls back to a route the workflow does not name.
  - `fuzz.yml` runs on schedule and dispatch only, so no pull request had run its install-action step with D317's input.
- **Cost:** a cache miss builds cargo-fuzz for about a minute per target. Its dependencies are not vetted (D71): it is a tool of the job, as Kani's driver is.
- **Revisit when:** install-action ships a manifest for cargo-fuzz.

## D349: The nightly DaemonSet legs skip Kubernetes 1.35, which the chart at `chart_rev` refuses (amends D208, D266; superseded by D266 as 1.35 leaves)

- **Decision:**
  - `e2e-nightly.yml` passes `exclude: '[{"leg":{"kubernetes":"1.35"}}]'` to `e2e.yml` for its DaemonSet legs: 10 of D208's 14 run, the containerd 2.4 and CRI-O 1.35 legs on Kubernetes 1.35 do not. Its unit legs keep all 14.
  - `chart_rev` stays at spnngl/charts `a5d7e39f`, chart 0.10.0, whose D302 checks `e2e/tests/admission.rs` asserts. The chart's `kubeVersion` there is `>=1.36.0-0`.
  - `docs/support.md` names the gap in the Kubernetes table's notes and in Known limits: on 1.35, chart 0.8.1, speculaire 0.2.1, or the systemd unit.
- **Because:**
  - spnngl/charts `c1fbb24` (charts#544, merged 2026-12-13) raised `kubeVersion` to `>=1.36.0-0` in chart 0.9.0, for speculaire 0.3.0 dropping 1.35 (#388), before that release. Since c06c2a42 moved `chart_rev` to chart 0.10.0 on 2026-12-15, `helm install` failed on all 4 nightly 1.35 legs every night: `chart requires kubeVersion: >=1.36.0-0 which is incompatible with Kubernetes v1.35.8`.
  - No chart commit has both D302 and `kubeVersion` 1.35: pinning `chart_rev` back to `c90c7316` would make the admission suite fail instead. The user keeps the chart's `kubeVersion` as it is.
  - Pull requests and `main` run the chart on the newest legs only (D208), both on 1.37, so only the nightly met it.
- **Cost:** no DaemonSet coverage on Kubernetes 1.35 while speculaire still lists it; D266's rule that the row and the chart's `kubeVersion` move together does not hold until 1.35 leaves.
- **Revisit when:** Kubernetes 1.35 leaves `docs/support.md` (#388): then drop the exclude with its leg.

## D350: An e2e leg stops itself a minute before its job's timeout (amends D314; amended by D352, D360)

- **Decision:**
  - `e2e.yml` and `next-runtimes.yml` set `SPECULAIRE_E2E_DEADLINE`, in Unix seconds, to a minute before their job's `timeout-minutes`. Past it, `just e2e` stops `e2e-up` or `e2e-test` with `timeout`, saves the journals, deletes the cluster and fails. Without the variable, as on a laptop, nothing is bounded.
  - `alert.yml` still ignores a cancelled run (D314).
  - `just e2e-journals` goes on past a node it cannot read, and `just e2e-up` keeps the nodes of a cluster that fails to start (`kind create cluster --retain`), for their journals.
- **Because:**
  - GitHub ends a job past `timeout-minutes` as cancelled, not failed: `if: failure()` skips the upload of the journals, and the run concludes `cancelled`, which opens no issue. Nightly runs 46135350542 (2026-11-28) and 49347985447 (2026-12-14) each lost a leg that way.
  - A deadline, not a duration: the two passes of a nightly unit leg share one job.
- **Measured:** the slowest passing leg took 28.6 of its 30 minutes (run 51601905885). On failed legs, saving the journals, deleting the cluster and uploading took under 10 s.
- **Revisit when:** a leg is cancelled at its job's timeout again: the minute is too short.

## D351: Pull requests save no build cache outside `ci.yml`'s rules, and the fuzz corpora are artifacts (amends D27; amended by D376)

- **Decision:**
  - `deep.yml` and `mutants.yml` have no `rust-cache` step, and `rapx.yml` saves its cache on `main` only, as `ci.yml` and `e2e.yml` do.
  - `fuzz.yml` uploads each target's corpus as the artifact `fuzz-corpus-<target>`, kept 90 days, and starts from the newest one that a run of this repository uploaded.
- **Because:**
  - A repository's caches share 10 GB, and GitHub evicts the least recently used. On 2026-12-24 they held 10.6 GB: two generations of `ci.yml`'s, about 5 GB each, and a pull request's `properties`, 0.5 GB. No fuzz corpus was left two days after the last run that saved them, so the next would have started from the seeds.
  - A cache that a pull request saves serves that pull request only. `deep` and `mutants` never run on a push to `main`, so the first run of each pull request built from nothing anyway.
  - An artifact is outside the quota. A fork's pull request can upload one under any name, so the fetch keeps those whose head repository is this one.
- **Cost:** a second push to a pull request builds these jobs again. In six `deep` runs of 2026-12-24, `just careful address` took 168–181 s from the cache and 309–394 s without, `just shuttle` 9–11 s and 56–82 s. Neither workflow is in `required`.
- **Revisit when:** the caches of one `main` generation no longer fit in the quota, or `deep` joins `required`.

## D352: `next-runtimes.yml` runs its legs through `e2e.yml` (amends D249, D318, D350)

- **Decision:**
  - `e2e.yml` takes its legs as JSON, by default D63's matrix, and its job's minutes, 30 by default. A leg may carry the `commit` of version `main`, and without `kubernetes` runs on the newest minor.
  - `next-runtimes.yml` finds the two commits in one job, `commits`, then calls `e2e.yml` with them, on x86_64, with 60 minutes.
  - `e2e.yml` alone sets `SPECULAIRE_E2E_DEADLINE` (D350), from those minutes.
- **Because:** `next-runtimes.yml` was a copy of `e2e.yml`'s job, and had drifted: it lacked D318's `docker-hub-mirrors` step, which it now gets.
- **Cost:** when one of the two commits cannot be read, neither leg runs.
- **Revisit when:** the legs on main need steps the release legs do not.

## D362: The repository is `foulsystem/speculaire`; what was signed as `spnngl/speculaire` keeps that name (amends D194, D252)

- **Decision:**
  - The repository moved from `spnngl` to the organization `foulsystem` on 2026-12-25. Links, the Go module and the package metadata name the new address; earlier decisions keep the old one, which GitHub redirects.
  - A release's provenance names the repository that built it: `foulsystem/speculaire` from the next release on, `spnngl/speculaire` for 0.2.0 and 0.2.1. `docs/install.md` and `just release-check` check each with `gh attestation verify --owner`.
  - `image.yml` and `fixtures.yml` push to `ghcr.io/foulsystem/speculaire` and `ghcr.io/foulsystem/speculaire-fixtures`.
  - The recorded Sigstore fixtures (D139) and the tests that read them keep the `spnngl/speculaire` signer until they are recorded again.
  - spnngl/images and spnngl/charts stay where they are, and so do the image and the chart users install, and the `speculaire.spnngl.github.io/` annotation and label keys.
- **Because:** a signature holds the name it was made under, so renaming it in a check makes the check fail.
- **Measured:** on 2026-12-25, after the move, `gh attestation verify --repo` finds no attestation for the assets of 0.2.0 and 0.2.1 under either name (HTTP 404); `--owner spnngl` with the old signer workflow verifies all eight.
- **Cost:**
  - The `gh attestation verify --repo` command in the docs of 0.2.0 and 0.2.1 no longer works.
  - A policy that names this repository's `release.yml` as signer has to name both repositories while it covers 0.2 releases.
- **Revisit when:** spnngl/images or spnngl/charts moves too, or `spnngl/speculaire` is created again, which ends the redirects.

## D363: The project answers the OpenSSF Best Practices criteria from `.bestpractices.json` (amends D338)

- **Decision:**
  - The project is [18696](https://www.bestpractices.dev/projects/18696) on the OpenSSF Best Practices site and aims at its Passing level, as foulwaf does (foulwaf's D76). The README shows its badge, and `security-insights.yml` names the self-certification.
  - `.bestpractices.json` holds the proposed answers, each with its evidence; the site reads it from `main`, and the maintainer reviews and saves them there. It leaves out what only the maintainer can answer: what they know of secure design and common errors, and how reports are answered.
  - `CONTRIBUTING.md` says how to report a bug and contribute a change, which Passing requires; the rules themselves stay in `AGENTS.md`.
- **Because:** Scorecard's CII-Best-Practices check scores 0 without a registration, and answers kept in the repository are reviewed like code and can be proposed again after a change.
- **Cost:** an answer whose evidence moves has to be changed in the file and saved again on the site.
- **Revisit when:** Passing is reached, for Silver; a second maintainer joins, which Gold needs.

## D374: Pull requests run the jobs their changes need, never e2e, and `gungraun` runs on main (amends D48, D113, D208, D272, D314, D344; amended by D376, D377)

- **Decision:**
  - **e2e runs on `main` alone,** its unit and DaemonSet legs on both architectures, and by hand on a branch: `gh workflow run ci.yml --ref <branch>` runs every job.
  - **Skipped jobs:** `ci.yml`'s `changes` gives the paths a pull request changes to `build/ci-skip.sh`, which prints the jobs to skip: `musl` with `conformance`, `coverage` with `deps`' `hack`, `msrv` and `minimal-versions`, and `oracle`. A path the script does not name skips nothing but e2e. `check` and `deps (deny)` always run. A push to `main` skips nothing.
  - **`required`** passes a skipped job only if `changes` named it.
  - **`gungraun.yml`** runs on pushes to `main`, one run per commit, and by hand on a branch, against where it left `main`.
  - **`deep`, `mutants` and `rapx`** leave a pull request that changes `e2e/` alone: it is test code that needs a cluster, `check` lints it and runs its unit tests, and `rapx` still reads it every week.
  - **`alert.yml`** also keeps an issue open while `ci` fails on `main`.
- **Because:**
  - `musl` and e2e took 89 of the 108 runner-minutes of a pull request's `ci` (run 51771719051), and jobs waited up to 31 minutes for a runner.
  - `check` runs for a change to the docs alone, as Rust tests read them: links, configuration keys, metrics.
  - A `paths:` filter on the workflow would leave `required` unreported, and the pull request unmergeable.
- **Measured (2026-12-25):** the script on the files of the last 80 merged pull requests, at that run's job times and 15 minutes of `gungraun`: 2,636 runner-minutes instead of 9,515, one run each. 59 of the 80 still need `musl`. The time `main` takes is not in it.
- **Cost:**
  - An e2e failure, one in a changed e2e test included, shows after the merge. `main` runs its newest commit only (D160), so it may come from any of several merges: 13 of its last 60 runs finished, 46 were replaced.
  - A slower or hungrier benchmark shows after the merge, unless its author runs `gungraun` on the branch.
- **Revisit when:** e2e breaks on `main` twice in a milestone, or a break reaches `main` through a job the script skipped.

## D376: Pull requests build x86_64 alone, the slow checks run at night, and one nightly builds the binaries once (amends D27, D71, D72, D77, D104, D116, D193, D208, D265, D272, D289, D314, D317, D340, D351, D361, D374)

- **Decision (the user, 2026-12-25):**
  - **On `main` alone:** `ci.yml`'s aarch64 `musl` and `conformance`, `msrv` and `minimal-versions`. The last two keep no build cache.
  - **At night:** `just valgrind` moves from `deep.yml` to `nightly.yml`. `deep.yml`'s `properties` job goes, with the `partition` of `just properties`: `fuzz.yml` runs every property test at 65 536 cases each night.
  - **Weekly:** `rapx.yml` no longer runs on pull requests.
  - **`nightly.yml`** replaces `e2e-nightly.yml` and the schedules of `bench.yml`, `load.yml` and `scale.yml`: it builds the binaries once and calls the three, which still run by hand and then build their own. `alert.yml` keeps one issue for all of it.
  - **`coverage-upload`** goes, and the ruleset's `code_coverage` rule with it. `just cov` still fails under 80 % of lines.
  - **`just vet`** runs `cargo vet --locked` first, and fetches the imported sets and publishers only when that fails.
- **Because:**
  - A pull request that changes the shipped code cost about 80 runner-minutes after D374. These jobs were about 37 of them, and rarely failed: none of `rapx`'s last 100 runs did.
  - `bench`, `load`, `scale` and `e2e-nightly` each built both binaries, about 20 runner-minutes a time.
  - The upload API refuses every report: "Code quality is not enabled for this repository" (HTTP 403). The rule never compared anything.
  - `deps (deny)` failed twice on #682 as raw.githubusercontent.com answered 503 to `cargo vet`, for a pull request that changed no crate. `--locked` alone would undo D265: a trusted publisher's release would need a commit.
  - The repository's caches held 10.7 GB of the 10 allowed, 2.1 GB of them `msrv`'s and `minimal-versions`'.
- **Cost:**
  - A break on aarch64 alone, with `rust-version` or with the lowest versions shows after the merge; a leak or a rare property case, the next day.
  - One failed nightly job marks the whole run failed, so `just ci-streak` counts the four as one, from its first run.
  - A pull request may lower coverage down to 80 %, as before.
- **Revisit when:** `main` breaks twice in a milestone on one of these.

## D377: Pull requests run one e2e leg, and there is no merge queue (amends D239, D374)

- **Decision (the user, 2026-12-25):**
  - A pull request runs `ci.yml`'s `e2e` on one leg, the unit install on the newest containerd, x86_64, with the suites `main`'s unit legs run, `previous.rs` among them. `required` needs it. The other unit legs and the DaemonSet legs stay on `main`.
  - `build/ci-skip.sh` skips it, with `musl`, unless the pull request changes the binary, `e2e/` or `e2e.yml`.
  - No merge queue.
- **Because:**
  - e2e broke on `main` twice on the day of D374, its condition to revisit. #689 changed the format of `cache.bin`, which `previous.rs` still expected to load: all 14 unit legs failed, so any one of them would have stopped it. #687 left two tests racing with a save in the background.
  - A merge queue runs its checks once per pull request, not once per batch: about 296 more runner-minutes for each merge, with every leg.
- **Measured (2026-12-25):** the leg takes 12 minutes, after 8.5 of `musl`. Of the last 80 merged pull requests, 74 would run it, 7 of which did not need `musl` before.
- **Cost:**
  - The checks of such a pull request take about 21 minutes at least, and a flaky e2e test can hold it back.
  - A break on CRI-O, on aarch64, with an older containerd or Kubernetes, or in the chart's pods still shows after the merge.
- **Revisit when:** e2e breaks on `main` twice in a milestone on legs pull requests do not run, or the leg fails more often for itself than for the change.

## D353: One local action installs `just` and `protoc` in the workflows (amends D61)

- **Decision:**
  - `.github/actions/tools` installs `just`, and `protoc` unless its `protoc` input is empty, at versions Renovate reads in `action.yml`. Every workflow that checks out this repository's code uses it; `musl.yml` alone installs `just` itself (D318).
  - The tools of one job, `cargo-nextest` or `cargo-fuzz`, stay pinned in their workflow.
  - `mutants.yml`, `gungraun.yml`, `deep.yml` and `rapx.yml`, which run on listed paths, list `action.yml`: a bump runs them, as it did when each held the version.
- **Because:**
  - The same steps, versions and Renovate comments were copied into 14 workflows.
  - The copied comments gave a reason that is gone: `metrics-exporter-prometheus` 0.19.0 compiles its `.proto` with `protox`. `containerd-client`, `crates/nri` and `crates/reflect` are what need `protoc` now.
- **Revisit when:** no crate runs `protoc` at build time: drop the input.

## D359: `just mutants-twice` leaves cargo-mutants' own files alone (amends D342)

- **Decision:** `just mutants-twice` no longer writes `target/mutants/outcomes.json`, the counts of both passes (the user, 2026-12-24). Its exit code is unchanged, and each pass's `outcomes.json` stays in `mutants.out.old` and `mutants.out`.
- **Because:** nothing read the file. `mutants.yml` uploads `mutants.out`, and `mutants-nightly.yml` counts from cargo-mutants' files, which exist too when its time limit ends a pass.
- **Revisit when:** a second reader needs the counts of both passes: move `mutants-nightly.yml`'s count into the recipe.

## D360: The nightly's e2e legs have 45 minutes, and every leg stops itself three minutes before its limit (amends D272, D350)

- **Decision:**
  - `e2e-nightly.yml` passes `e2e.yml` 45 minutes for its DaemonSet and unit legs (the user, 2026-12-24). Pull requests' and `main`'s legs keep 30.
  - `e2e.yml` sets `SPECULAIRE_E2E_DEADLINE` to three minutes before the job's `timeout-minutes`, for every caller, where D350 left one.
- **Because:**
  - D272's revisit fired: a nightly leg reached the 30 minutes on 2026-11-28 and on 2026-12-14 (D350), and the slowest passing one ended 24 s before its own stop. A slower runner fails a leg whose suites pass.
  - Past its deadline a leg still saves the journals, deletes the cluster and uploads. That took under 10 s where D350 measured it; three minutes leave room for a slow runner.
- **Measured:** the slowest leg of each nightly run from 2026-12-21 to 2026-12-24 (50764739185, 51015976087, 51290459894, 51549709473, 51601905885): DaemonSet 27.4–28.6 minutes, unit 25.3–27.1. The slowest of 18 legs of `main`'s run 51725067744 took 19.6, against its 27.
- **Cost:** a hung nightly leg holds its runner for 42 minutes instead of 29.
- **Revisit when:** a nightly leg passes 38 minutes, or one is cancelled at its job's timeout again.

## D361: The conformance suite runs in a CI job of its own after `musl` (amends D85; amended by D376)

- **Decision:** `ci.yml`'s job `conformance` runs `just conformance` on both architectures, on the binaries `musl` built, and `required` needs it (the user, 2026-12-24). `musl.yml` only builds, and loses its `conformance` input.
- **Because:** e2e waits for `musl`, and no e2e leg needs the suite's result. In run 51649078498 the suite was the last 85 s of `musl`'s aarch64 job, 61 s of them building `fake-runtime`.
- **Cost:** two more jobs in each run of `ci.yml`. Each builds the build image and `fake-runtime` from nothing, where the `musl` job had the image and the dependencies at hand.
- **Revisit when:** the queue for runners delays e2e by more than the suite took.

## D381: `alert.yml` calls the shared workflow (amends D314, D315)

- **Decision:** `alert.yml` calls `foulsystem/.github`'s `alert.yml` in place of its own job, pinned by the commit SHA of its `main` as D315's callers are, with `push: '["ci"]'`. It follows the same workflows and writes the same titles, ``Scheduled <workflow> fails`` and ``Pushed ci fails``, so an issue already open keeps matching. What changes:
  - **Concurrency:** the group is the called job's, `alert-<workflow>`. The caller sets none, since a second group around the same job adds nothing.
  - **Egress:** the called job blocks all but `api.github.com` (D316), where this one audited.
  - **A failed search** of the open issues stops the step, which runs under `pipefail`; it read as "no open issue" and opened a second one.
  - **The issue's body** reads "The run fails", no longer "The run on main fails".
- **Because:** foulwaf had the same job and fok needed a third; the shared workflow was written from the two. A fix to it, the `pipefail` among them, then reaches each repository through Renovate's bump of the pin (D315).
- **Cost:** the job's text is in another repository, at the pinned commit.
- **Revisit when:** speculaire needs an alert the shared workflow's `push` input cannot say, such as a run started by hand.

## D397: The agent exports the live part of its heap, whose threads report every 64 KiB (amends D273)

- **Decision:** on musl, each scrape also reads mimalloc's allocated bytes into `speculaire_allocator_live_bytes`, from the JSON D273 reads. At start, the agent sets mimalloc's `stats_merge_threshold` to 64 KiB, over `MIMALLOC_STATS_MERGE_THRESHOLD`. A count below zero reads 0.
- **Because:**
  - Committed bytes that grow are either in use or kept by the allocator, and nothing told which. mimalloc's release builds count the live bytes since 3.7.3 (`MI_STATS` 1).
  - Each thread counts for itself, and reports once it has allocated and freed 4 MiB: more than an agent's whole heap, about 1 MiB live. Against a counting allocator, an agent serving a peer read from -3.7 to 5.8 MiB, and an idle one 0.
  - At 64 KiB, an agent reads 0.2 to 0.7 MiB low, and a reflector at D33's load, 235 MiB live, from 1.3 MiB low to 7 MiB high. What remains is mostly blocks of pages not full yet, which mimalloc counts late.
- **Cost:** the threads take the shared counters more often. D33's load and 64 MiB pulls from a peer showed no difference, on a busy machine: resync 39.4 s against 38.7 s, the means of four runs each.
- **Revisit when:** mimalloc counts its live bytes exactly, or a profile shows the merge.

## D398: speculaire is under MPL-2.0, with its notice in each source file (amends D25)

- **Decision:** the user chose the Mozilla Public License, Version 2.0, on 2026-12-31, in place of Apache-2.0, as foulwaf did (its D262). The releases up to v0.3.4 stay under Apache-2.0.
  - **The notice:** each source file of ours (Rust, Go, assembly, shell, jq, protobuf, `.cargo/lld-cc`) starts with the text of the license's Exhibit A, after the `#!` line if it has one. `just license-headers`, a part of `just check`, fails on one without it. A config, a workflow, a recipe, a document or a test's data has none: `LICENSE` covers them.
  - **Ported code** stays under its upstream's license, which `NOTICE` names with its copyright; the notice of a file that holds some is for our part of it. The files copied whole, `crates/nri/proto/`, get no notice, nor does `previous.proto`, a copy of a release's file (D219).
  - **The text of Apache-2.0,** which most of the ported code needs, was `LICENSE` and is now `LICENSES/Apache-2.0.txt`.
  - **Exhibit B is not used,** so the code may be combined with code under the GPL family (section 3.3).
  - `cargo deny` ignores the license of our own crates, so that MPL-2.0 does not become an accepted license for a dependency.
- **Because:** the user, who holds the copyright of all that is not ported, wants it. Who distributes a changed speculaire must offer the source of the files they changed, and the rest of a work that holds speculaire may be under other terms.
- **Cost:** a new file needs the notice. A company that refuses any copyleft may refuse speculaire. What distributes the binary ships `LICENSES/Apache-2.0.txt` beside `LICENSE` and `NOTICE`.
- **Revisit when:** a project that wants to use speculaire cannot because of the license.
