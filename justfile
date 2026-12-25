# The only entry point, for humans and CI (D27). Ported from dedens `justfile` at v0.1.0-131-gfd00747: its recipes, cut to
# speculaire's.

set shell := ["bash", "-euo", "pipefail", "-c"]

# The one pinned nightly: rustfmt (rustfmt.toml uses unstable options), `-Z` flags, cargo-careful and cargo-fuzz. Its
# parallel frontend keeps its default 2 threads: more measured no faster (D140). Stable is pinned in rust-toolchain.toml.
nightly := "nightly-2026-11-17"
# RAPx builds on rustc internals: its own nightly, which moves with `rapx_rev`, by hand (D140). A commit of RAPx's main
# with its fix for async closures (safer-rust/RAPx#319). Release 0.7.75 has the fix but builds on a newer nightly, and
# stops on a compiler panic on the workspace (D140).
rapx_nightly := "nightly-2026-10-26"
rapx_rev := "8d9d0a2f0389f48891b9e8bd3321a70a932e2e90"
# The container engine of `dev` and `musl`: `SPECULAIRE_CONTAINER=podman just dev check`.
container := env("SPECULAIRE_CONTAINER", "docker")

# The e2e pins (D27, D59, D63): one release per supported runtime minor (D40), one node image per Kubernetes minor
# kind ships, kind, and the kubectl of the newest node image. Renovate moves each pin within its minor.
# renovate: datasource=github-releases depName=containerd/containerd
containerd_2_3 := "2.3.8"
# renovate: datasource=github-releases depName=containerd/containerd
containerd_2_4 := "2.4.3"
# renovate: datasource=github-releases depName=cri-o/cri-o
crio_1_35 := "1.35.13"
# renovate: datasource=github-releases depName=cri-o/cri-o
crio_1_36 := "1.36.10"
# renovate: datasource=github-releases depName=cri-o/cri-o
crio_1_37 := "1.37.5"
# renovate: datasource=docker depName=docker.io/kindest/node
node_1_35 := "v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0"
# renovate: datasource=docker depName=docker.io/kindest/node
node_1_36 := "v1.36.4@sha256:099e049362a1526b2db71494e1947aae99bd16290d7c895f2b7ea312e3cbfaed"
# renovate: datasource=docker depName=docker.io/kindest/node
node_1_37 := "v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
# The Kubernetes minor of a containerd cluster when `just e2e` names none.
kubernetes_newest := "1.37"
# renovate: datasource=github-releases depName=kubernetes-sigs/kind
kind_version := "0.33.0"
# renovate: datasource=github-releases depName=kubernetes/kubernetes
kubectl_version := "1.37.4"
# The helm that installs the chart in DaemonSet mode (D208) and Spegel for the bench (D106).
# renovate: datasource=github-releases depName=helm/helm
helm_version := "4.3.3"
# The commit of spnngl/charts' main whose `charts/speculaire` an e2e cluster in DaemonSet mode installs (D208).
chart_rev := "a5d7e39f32ff7b6f30d04f081829e77f6fe232bc"
# The reflectors' load balancer of an e2e cluster (D94): the Envoy release kind v0.33.0 runs in front of its API servers.
# It moves with kind, so it carries no `# renovate:` comment (D246).
envoy := "v1.36.2@sha256:4972515dd9a069b44beb43cebba7851596e72a8c61cd7a7c33d8f48efc5280ba"
# The image that builds and runs the Go oracle (D29).
# renovate: datasource=docker depName=docker.io/library/golang
golang := "1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa"
# The commit of the distribution-spec conformance suite that `just conformance` runs (D85); the mirror serves its pull half.
# renovate: datasource=git-refs depName=https://github.com/opencontainers/distribution-spec
conformance_rev := "97274622c11112caa21efb8c52acca3c6b8fa7f1"
# The build tags of go.podman.io/image: OpenPGP in Go instead of gpgme (cgo), and no storage drivers.
go_tags := "containers_image_openpgp,exclude_graphdriver_btrfs,exclude_graphdriver_devicemapper"
# `just e2e-tools` downloads kind, kubectl and helm here; the e2e recipes put them first in PATH.
e2e_dir := justfile_directory() / "target/e2e"
e2e_path := (e2e_dir / "kind-" + kind_version) + ":" + (e2e_dir / "kubectl-" + kubectl_version) + ":" + (e2e_dir / "helm-" + helm_version)
# The chart an e2e cluster in DaemonSet mode installs, which the configmap suite upgrades and the lifecycle suite installs
# again (D208, D210, D212).
e2e_chart := "${SPECULAIRE_CHART:-" + e2e_dir / "charts-" + chart_rev / "charts/speculaire}"

# The bench (D35, D106): the measuring tool, the mirror compared, and the node-access pod.
# renovate: datasource=github-releases depName=spegel-org/benchmark
benchmark_version := "0.0.7"
# renovate: datasource=github-releases depName=spegel-org/spegel
spegel_version := "0.8.3"
# renovate: datasource=docker depName=docker.io/library/debian
bench_node := "trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979"
bench_dir := justfile_directory() / "target/bench-tools"
bench_path := bench_dir / "benchmark-" + benchmark_version
# How the e2e and bench tools' releases name this host's OS and architecture.
tool_os := if os() == "macos" { "darwin" } else { os() }
tool_arch := if arch() == "aarch64" { "arm64" } else if arch() == "x86_64" { "amd64" } else { arch() }

# List recipes.
default:
    @just --list

# Install the pinned stable (rust-toolchain.toml) and the pinned nightly's rustfmt and standard library sources
# (`just careful`).
toolchains:
    rustup toolchain install
    rustup toolchain install {{ nightly }} --profile minimal --component rustfmt,rust-src

# The check of every change (D48): format, spelling, unused dependencies, lint, docs, tests, the fuzz smoke tests.
check: (rustfmt "--check")
    taplo fmt --check
    typos
    cargo shear --locked --deny-warnings
    cargo shear --locked --deny-warnings fuzz
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    cargo clippy --manifest-path fuzz/Cargo.toml --all-targets --locked -- -D warnings
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --locked
    cargo nextest run --workspace --all-features --locked
    cargo test --doc --workspace --all-features --locked
    just fuzz-smoke

# The tests with `cases` cases for each property test instead of the 256 of `check` (D290): the nightly run. A
# `partition`, nextest's `hash:<k>/<n>`, runs the k-th of n slices of the tests, as `deep.yml` does (D340).
properties cases="65536" partition="":
    PROPTEST_CASES={{ cases }} cargo nextest run --profile properties --workspace --all-features --locked {{ if partition == "" { "" } else { "--partition " + partition } }}

# Format Rust (pinned nightly rustfmt) and TOML.
fmt: rustfmt
    taplo fmt

# `cargo fmt` of the workspace and fuzz/ with the pinned nightly's rustfmt.
[private]
rustfmt *args:
    #!/usr/bin/env bash
    set -euo pipefail
    rustfmt="$(rustup which --toolchain {{ nightly }} rustfmt)"
    RUSTFMT="$rustfmt" cargo fmt --all {{ args }}
    RUSTFMT="$rustfmt" cargo fmt --manifest-path fuzz/Cargo.toml {{ args }}

# Every feature combination of every crate builds (cargo-hack).
hack:
    cargo hack check --workspace --all-targets --feature-powerset --locked

# The workspace builds with its `rust-version` (cargo-hack installs that toolchain).
msrv:
    cargo hack check --workspace --all-targets --rust-version --locked

# The workspace builds with the lowest versions its manifests allow; Cargo.lock is restored afterwards.
minimal-versions:
    #!/usr/bin/env bash
    set -euo pipefail
    backup=$(mktemp)
    cp Cargo.lock "$backup"
    trap 'mv "$backup" Cargo.lock' EXIT
    rustup run {{ nightly }} cargo update -Z direct-minimal-versions
    cargo check --workspace --all-targets --all-features

# Licenses, duplicate crates and sources (cargo-deny, deny.toml), as `required` runs them, or the checks named: just deny
# advisories (D339)
deny *checks="licenses bans sources":
    cargo deny check {{ checks }}

# `e2e` runs only against a kind cluster, so it is left out; CI uploads the report of
# `just cov --cobertura --output-path target/cobertura.xml` (D72). Under 80 % of lines, the ruleset's minimum, it fails
# (D289).
# Line coverage of the workspace's tests: a summary, and the report arguments ask for
cov *report:
    #!/usr/bin/env bash
    set -euo pipefail
    # The pinned stable's own cargo and rustc first: llvm-tools belongs to that toolchain.
    rustc="$(rustup which rustc)"
    export PATH="$(dirname "$rustc"):$PATH"
    # In the build image the host is musl, whose rustflags remap /usr/local/cargo for release binaries
    # (.cargo/config.toml). Cargo appends this after them, and rustc applies the last match: the report keeps the
    # real paths, which it needs to tell the workspace from its dependencies. `just dev` mounts the tree at its own
    # path, which no rustflag remaps.
    host="$(rustc -vV | sed -n 's/^host: //p')"
    if [[ $host == *-musl ]]; then
        export "CARGO_TARGET_$(tr 'a-z-' 'A-Z_' <<< "$host")_RUSTFLAGS=--remap-path-prefix=/usr/local/cargo=/usr/local/cargo"
    fi
    cargo llvm-cov nextest --no-report --workspace --exclude e2e --all-features --locked
    cargo llvm-cov report --summary-only --fail-under-lines 80
    if [[ -n "{{ report }}" ]]; then
        cargo llvm-cov report {{ report }}
    fi

# Ported from dedens `justfile` at v0.1.0-131-gfd00747 (D103, D142, D168 there; D74 here).
# Mutation testing (cargo-mutants, settings in .cargo/mutants.toml, needs cargo-nextest), outside `required`. `args`
# go to cargo-mutants: `just mutants -p speculaire-agent`; add `--iterate` to test only what the last run did not
# catch. Tests the committed HEAD in its own worktree, target/mutants/tree, one run at a time: `--in-place` edits
# files, and a killed run can leave a mutant applied, so the tree is reset first. A tree deleted by `cargo clean` stays
# registered: `add --force` replaces that one registration, where `git worktree prune` would also drop every worktree
# this filesystem cannot see, as in the dev container. Builds in <target dir>/mutants/target, results in
# target/mutants/mutants.out. Off Linux, runs in the dev image (`just dev`), where Linux-only code compiles (D125).
[positional-arguments]
mutants *args:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ "$(uname -s)" != Linux ]]; then
        echo 'mutants: in the dev image, where Linux-only code compiles (D125)' >&2
        exec {{ just_executable() }} dev mutants "$@"
    fi
    out="$(pwd)/target/mutants"
    # `just dev` points CARGO_TARGET_DIR at its volume: on the bind mount, every mutant misses crates just built (D125).
    build="${CARGO_TARGET_DIR:-$(pwd)/target}/mutants/target"
    tree="$out/tree"
    mkdir -p "$out"
    if ! mkdir "$out/lock" 2>/dev/null; then
        echo "another run holds $out/lock: wait for it, or remove the lock if none runs" >&2
        exit 1
    fi
    trap 'rmdir "$out/lock"' EXIT
    head="$(git rev-parse HEAD)"
    if [[ -e "$tree/.git" ]]; then
        git -C "$tree" checkout --quiet --force --detach "$head"
    else
        git worktree add --quiet --force --detach "$tree" "$head"
    fi
    cd "$tree"
    CARGO_TARGET_DIR="$build" cargo mutants --in-place --timeout 240 --output "$out" "$@"

# Ported from foulwaf `justfile` at v0.2.0 (D96 there; D293, D342 here).
# Mutation testing in two passes, with the result of one over the workspace's tests (D293, D342), of the mutants
# cargo-mutants' arguments choose (`--in-diff`, `--shard`, `-f`): each against its own package's tests, then those it
# missed or timed out on against every package's. The second pass skips the baseline, which the first ran or skipped
# on the same tree. The counts of both passes go to target/mutants/outcomes.json. Exit 2 is missed mutants, 3
# timeouts; with `--list`, only lists.
[positional-arguments]
mutants-twice *args:
    #!/usr/bin/env bash
    set -euo pipefail
    for arg; do
        if [[ "$arg" == --list ]]; then exec {{ just_executable() }} mutants "$@"; fi
    done
    out=target/mutants
    first="$out/mutants.out"
    # A filter without mutants leaves no `mutants.out`, and a first pass no `mutants.out.old`: none may be left from an
    # earlier run.
    rm -rf "$first" "$first.old" "$out/outcomes.json"
    status=0
    {{ just_executable() }} mutants --test-workspace=false "$@" || status=$?
    case $status in
    0)
        if [[ -d "$first" ]]; then
            jq '{total_mutants, caught, missed, timeout, unviable}' "$first/outcomes.json" > "$out/outcomes.json"
        fi
        exit 0
        ;;
    2 | 3) ;;
    *) exit "$status" ;;
    esac
    # `--iterate` drops the previously caught mutants before `--shard` splits the rest, so the second pass marks every
    # mutant of the tree but the first pass's missed and timed-out ones as caught, and is given no filter. Names compare
    # without colours, which `CARGO_TERM_COLOR` would otherwise add.
    {{ just_executable() }} mutants --list --colors=never \
        | { grep -vxF -f <(cat "$first/missed.txt" "$first/timeout.txt") || [[ $? -eq 1 ]]; } \
        > "$first/previously_caught.txt"
    status=0
    {{ just_executable() }} mutants --iterate --baseline=skip || status=$?
    case $status in
    0 | 2 | 3) ;;
    *) exit "$status" ;;
    esac
    jq -s '.[0] as $a | .[1] as $b | {total_mutants: $a.total_mutants, caught: ($a.caught + $b.caught),
        missed: $b.missed, timeout: $b.timeout, unviable: ($a.unviable + $b.unviable)}' \
        "$out/mutants.out.old/outcomes.json" "$first/outcomes.json" > "$out/outcomes.json"
    exit "$status"

# Mutation testing of the code changed since the branch left `base` (`--in-diff`), in `mutants-twice`'s two passes:
# minutes, where `just mutants` takes longer. `args` as for `just mutants`.
[positional-arguments]
mutants-diff base="origin/main" *args:
    #!/usr/bin/env bash
    set -euo pipefail
    shift
    mkdir -p target/mutants
    git diff "{{ base }}...HEAD" > target/mutants/branch.diff
    {{ just_executable() }} mutants-twice --in-diff "$(pwd)/target/mutants/branch.diff" "$@"

# The exclusions of .cargo/mutants.toml that match no mutant or file (D74), each listed, failing if any. Mutants are
# listed without the configuration, with no build, and without colours, which CI's `CARGO_TERM_COLOR=always` would
# put in the names. Perl matches the names: `--re` keeps every field deletion. The list is taken first, so a failing
# cargo-mutants stops the recipe rather than leaving every pattern unmatched.
mutants-stale:
    #!/usr/bin/env bash
    set -euo pipefail
    patterns="$(taplo get -f .cargo/mutants.toml exclude_re)"
    globs="$(taplo get -f .cargo/mutants.toml exclude_globs)"
    names="$(cargo mutants --list --no-config --colors=never)"
    stale=0
    printf '%s\n' "$names" | perl -e '
        chomp(my @names = <STDIN>);
        my $stale = 0;
        for my $re (split /\n/, shift) {
            next if grep { /$re/ } @names;
            print "exclude_re matches no mutant: \x27$re\x27\n";
            $stale = 1;
        }
        exit $stale;
    ' "$patterns" || stale=1
    while IFS= read -r glob; do
        found="$(cargo mutants --list-files --no-config --colors=never --file="$glob")"
        if [[ -z "$found" ]]; then
            echo "exclude_globs matches no file: '$glob'"
            stale=1
        fi
    done <<< "$globs"
    exit "$stale"

# The last scheduled runs on `main` of each workflow with a schedule, 7 of a daily one and 3 of a weekly one, failing
# unless all of each passed (D250, D257). Run by hand before a minor release; needs `gh`, logged in.
ci-streak:
    #!/usr/bin/env bash
    set -euo pipefail
    short=0
    for file in .github/workflows/*.yml; do
        grep -q '^  schedule:' "$file" || continue
        workflow="$(basename "$file")"
        # Weekly when every cron names a day of the week.
        need=7
        sed -n 's/^ *- cron: "\(.*\)"$/\1/p' "$file" | awk '$5 == "*" { daily = 1 } END { exit daily }' && need=3
        runs="$(gh run list --workflow "$workflow" --event schedule --branch main --limit "$need" --json createdAt,status,conclusion,url \
            --jq '.[] | "  \(.createdAt) \(if .conclusion == "" then .status else .conclusion end) \(.url)"')"
        green="$(grep -c ' success ' <<< "$runs" || true)"
        echo "$workflow: $green of $need green"
        [[ -z "$runs" ]] || echo "$runs"
        [[ "$green" == "$need" ]] || short=1
    done
    exit "$short"

# Ported from dedens `justfile` at v0.1.0-131-gfd00747 (D144 there; D76 here).
# The workspace's tests on a standard library built with its debug assertions and UB checks (cargo-careful, pinned
# nightly, D76), under a sanitizer when given: just careful address; one package's alone when named: just careful
# address speculaire-agent. On glibc Linux only: macOS cannot link the sanitized builds, and the musl build image (D57)
# has neither the ASan runtime nor the C runtime objects of a rebuilt standard library. Own target dir. Outside
# `just check`.
careful sanitizer="" package="":
    #!/usr/bin/env bash
    set -euo pipefail
    # The pinned nightly's own cargo and rustc first: cargo-careful builds the standard library with them. The host's
    # target is named: cargo-careful defaults to the one it was built for, which on musl breaks AddressSanitizer.
    rustc="$(rustup which --toolchain {{ nightly }} rustc)"
    export PATH="$(dirname "$rustc"):$PATH" CARGO_TARGET_DIR=target/careful
    host="$(rustc -vV | sed -n 's/^host: //p')"
    # No leak check: a leak is no memory error, and the threads still alive at exit would report.
    export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0}"
    cargo careful test --target "$host" {{ if sanitizer == "" { "" } else { "-Zcareful-sanitizer=" + sanitizer } }} {{ if package == "" { "--workspace --exclude e2e" } else { "-p " + package } }} --all-features --locked

# The micro-benchmarks, `benches/micro.rs` of each crate (D344): instructions under Callgrind, heap bytes and blocks
# under DHAT, counted by gungraun in the profile image (D116), on Linux and macOS alike. Results in
# target/gungraun/results; the counts compare on one machine only. Arguments go to gungraun, such as a filter or
# `--save-baseline=<name>`.
# Measure the hot paths: just bench-micro
[positional-arguments]
bench-micro *args:
    {{ just_executable() }} _bench-micro . head "$@"

# The micro-benchmarks of the tree at `base` (as `git archive` gives it, in target/gungraun/base), then of the checkout
# against them, and the table of the difference, in Markdown on stdout (D344). A `base` without gungraun gives the
# checkout's numbers alone. CI writes the table to the job's summary.
# Ported from foulwaf `justfile` at 8098fad (`gungraun-diff`, D112 there).
bench-micro-diff base="origin/main":
    #!/usr/bin/env bash
    set -euo pipefail
    tree=target/gungraun/base
    rm -rf target/gungraun/results "$tree"
    mkdir -p "$tree"
    rev="$(git rev-parse --verify "{{ base }}^{commit}")"
    # `-m`: the files are newer than any build of an earlier base, which cargo would otherwise take as fresh.
    git archive "$rev" | tar -x -m -C "$tree"
    baseline=
    if grep -q '^gungraun = ' "$tree/Cargo.toml"; then
        {{ just_executable() }} _bench-micro "$tree" base --save-baseline=base >&2
        baseline=--baseline=base
    fi
    {{ just_executable() }} _bench-micro . head ${baseline:+"$baseline"} --save-summary=json >&2
    echo "| Benchmark | Instructions | Δ | Bytes allocated | Δ | Blocks allocated | Δ |"
    echo "| --- | ---: | ---: | ---: | ---: | ---: | ---: |"
    find target/gungraun/results -name summary.json | sort | xargs jq -r -f build/bench-micro-diff.jq

# gungraun's run of the micro-benchmarks of the tree at `tree`, read-only, in the profile image, results in
# target/gungraun/results (D344). The volume speculaire-gungraun-<arch>-<build> keeps each `build`'s target: cargo tells
# a changed source by its time alone. Docker's seccomp profile refuses the `personality` call by which gungraun turns
# address randomisation off.
# Ported from foulwaf `justfile` at 8098fad (`_gungraun`, D112 there).
[positional-arguments]
[private]
_bench-micro tree build *args: (image "profile")
    #!/usr/bin/env bash
    set -euo pipefail
    shift 2
    mkdir -p target/gungraun/results
    {{ container }} run --rm -i --security-opt seccomp=unconfined -v "$(cd '{{ tree }}' && pwd):/src:ro" \
        -v "$(pwd)/target/gungraun/results:/results" -v speculaire-registry:/usr/local/cargo/registry \
        -v 'speculaire-gungraun-{{ arch() }}-{{ build }}:/target' -e CARGO_TARGET_DIR=/target -e GUNGRAUN_HOME=/results \
        localhost/speculaire-profile bash -euo pipefail -s -- "$@" <<'EOF'
    # The container runs as root: the results go to the checkout's owner.
    trap 'chown -R "$(stat -c %u:%g /results)" /results' EXIT
    cargo bench --locked --workspace --bench micro --features speculaire-reflect/bench,speculaire-mirror/bench -- "$@"
    EOF

# `just profile` and `just valgrind` run in the glibc profile image (D116), privileged for perf, on the release
# build with symbols, in a volume of their own.
in_profile := container + ' run --rm -i --privileged -v "$(pwd):/src" -v speculaire-registry:/usr/local/cargo/registry -v speculaire-profile-' + arch() + ':/target -e CARGO_TARGET_DIR=/target -e CARGO_PROFILE_RELEASE_DEBUG=line-tables-only -e CARGO_PROFILE_RELEASE_STRIP=none -e RUST_LOG --ulimit nofile=1048576:1048576 --sysctl "net.ipv4.ip_local_port_range=1024 65535" localhost/speculaire-profile'

# Docker Hub's `image` (`docker.io/…`) from mirror.gcr.io, then from `public.ecr.aws/docker` for an official image
# (`library/`), then from Docker Hub, as e2e's harness (`e2e::hub`, D120, D122): prints the reference it is here
# under, pulling it unless one is.
[private]
hub-pull image:
    #!/usr/bin/env bash
    set -euo pipefail
    path='{{ image }}'
    path="${path#docker.io/}"
    sources=("mirror.gcr.io/$path")
    [[ "$path" == library/* ]] && sources+=("public.ecr.aws/docker/$path")
    sources+=('{{ image }}')
    for source in "${sources[@]}"; do
        if {{ container }} image inspect "$source" >/dev/null 2>&1; then echo "$source"; exit 0; fi
    done
    # A registry fails now and then: every source is tried up to 5 times, 2 s apart, as `curl --retry` does.
    for attempt in 1 2 3 4 5; do
        (( attempt == 1 )) || sleep 2
        for source in "${sources[@]}"; do
            if {{ container }} pull --quiet "$source" >/dev/null; then echo "$source"; exit 0; fi
        done
    done
    echo "hub-pull: no source serves {{ image }}" >&2
    exit 1

# The `stage` of build/Containerfile as localhost/speculaire-<stage> (D57, D116). The Docker Hub image its `FROM` lines
# lead to is a named context of the one `hub-pull` pulled (D122).
[private]
image stage:
    #!/usr/bin/env bash
    set -euo pipefail
    from='{{ stage }}'
    until [[ "$from" == docker.io/* ]]; do
        from="$(sed -n "s/^FROM \([^ ]*\) AS $from\$/\1/p" build/Containerfile)"
        [[ -n "$from" ]] || { echo 'image: no stage {{ stage }} on a Docker Hub image' >&2; exit 1; }
    done
    pulled="$({{ just_executable() }} hub-pull "$from")"
    gungraun="$(grep -A1 '^name = "gungraun"$' Cargo.lock | sed -n 's/^version = "\(.*\)"$/\1/p')"
    {{ container }} build --quiet --target '{{ stage }}' --build-arg NIGHTLY={{ nightly }} --build-arg GUNGRAUN_VERSION="$gungraun" \
        --build-context "$from=docker-image://$pulled" -t 'localhost/speculaire-{{ stage }}' -f build/Containerfile build \
        >/dev/null

# The reflector under a short load (D104), twice: Valgrind's memcheck, failing on a definite leak or a memory error, then
# DHAT; then DHAT on the agents of a short peer pull (D116). The profiles go to target/valgrind/dhat, named after the
# run, the node and the pid. Needs Docker; outside `just check`.
valgrind: (image "profile")
    #!/usr/bin/env bash
    set -euo pipefail
    mkdir -p target/valgrind
    {{ in_profile }} bash -euo pipefail -s <<'EOF'
    cargo build --release --locked -p speculaire -p speculaire-loadgen
    bin=/target/release dhat=/src/target/valgrind/dhat
    rm -rf "$dhat" && mkdir -p "$dhat"
    # Small enough for Valgrind's pace; the measures mean nothing under it, so no target fails the run.
    load=("$bin/speculaire-loadgen" --agents 100 --blobs 500 --pool 10000 --lookups 100 --deltas 50 --join 10
        --warmup 5 --steady 20 --measure-only --)
    # No undefined-value check: it flags a branch in hyper's HTTP/1 head parsing (hyper 1.12.0 src/proto/h1/io.rs:205)
    # that the optimiser reads early, and leaks are what this run is for.
    "${load[@]}" valgrind --leak-check=full --show-leak-kinds=definite --errors-for-leak-kinds=definite \
        --undef-value-errors=no --error-exitcode=1 "$bin/speculaire"
    "${load[@]}" valgrind --tool=dhat --dhat-out-file="$dhat/load.%q{SPECULAIRE_LOAD_NODE}.%p.json" "$bin/speculaire"
    "$bin/speculaire-loadgen" peer --size-mib 16 --pulls 5 -- \
        valgrind --tool=dhat --dhat-out-file="$dhat/peer.%q{SPECULAIRE_LOAD_NODE}.%p.json" "$bin/speculaire"
    # The container runs as root: the profiles go to the checkout's owner.
    chown -R "$(stat -c %u:%g /src)" "$dhat"
    EOF

# A CPU flamegraph of each agent of a run (D116): `load`, the reflector under D33's load for 30 s, or `peer`, a 64 MiB
# blob pulled 30 times from a peer through a second agent's mirror. perf samples each process by its frame pointers;
# target/profile/<target>/ gets the run's report, and per process a folded stack file and an SVG, named after its node
# and pid. Needs Docker; outside `just check`.
# Profile the peer pull: just profile peer
profile target: (image "profile")
    #!/usr/bin/env bash
    set -euo pipefail
    case '{{ target }}' in
        load) run=(--steady 30 --measure-only --) ;;
        peer) run=(peer --size-mib 64 --pulls 30 --) ;;
        *) echo "profile: no target '{{ target }}': load or peer" >&2; exit 1 ;;
    esac
    mkdir -p target/profile
    {{ in_profile }} bash -euo pipefail -s '{{ target }}' "${run[@]}" <<'EOF'
    cargo build --release --locked -p speculaire -p speculaire-loadgen
    bin=/target/release out="/src/target/profile/$1"
    shift
    rm -rf "$out" && mkdir -p "$out"
    # perf follows the agent's pid through `exec`, so SIGTERM reaches the agent itself, which then exits with success as
    # the run requires, and perf ends with it.
    "$bin/speculaire-loadgen" "$@" sh -c 'perf record --quiet -F 999 --call-graph fp \
        -o "$0/$SPECULAIRE_LOAD_NODE.$$.data" -p $$ 2>/dev/null & exec "$@"' "$out" "$bin/speculaire" | tee "$out/report.md"
    while grep -qx perf /proc/[0-9]*/comm 2>/dev/null; do sleep 0.2; done
    for data in "$out"/*.data; do
        name="${data%.data}"
        perf script -i "$data" --no-inline 2>/dev/null | rustfilt | inferno-collapse-perf >"$name.folded"
        inferno-flamegraph --title "${name##*/}" <"$name.folded" >"$name.svg"
    done
    chown -R "$(stat -c %u:%g /src)" "$out"
    EOF

# Ported from dedens `justfile` at v0.1.0-131-gfd00747 (D16 there; D77 here).
# Install RAPx at `rapx_rev` and what it builds on: `rapx_nightly`'s rustc-dev, rust-src and llvm-tools, and Z3 (on
# macOS from Homebrew, `brew install z3`; on Linux, libz3-dev).
rapx-install:
    #!/usr/bin/env bash
    set -euo pipefail
    if command -v brew >/dev/null; then
        z3="$(brew --prefix z3)"
        export Z3_SYS_Z3_HEADER="$z3/include/z3.h" LIBRARY_PATH="$z3/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
    fi
    rustup toolchain install {{ rapx_nightly }} --profile minimal --component rustc-dev,rust-src,llvm-tools-preview
    rustc="$(rustup which --toolchain {{ rapx_nightly }} rustc)"
    RUSTC="$rustc" rustup run {{ rapx_nightly }} cargo install --git https://github.com/safer-rust/RAPx --rev {{ rapx_rev }} rapx --locked

# Ported from dedens `justfile` at v0.1.0-131-gfd00747 (D16 there; D77 here).
# RAPx static analysis, outside the gate: use-after-free, double free and leaks by default; `just rapx opt` for
# optimization hints. Own target dir: RAPx runs `cargo clean --workspace` before each analysis.
rapx *args="check -f -m":
    #!/usr/bin/env bash
    set -euo pipefail
    # The nightly's own cargo first in PATH: RAPx calls `cargo`, which `rustup run` leaves to a Homebrew cargo
    # ahead in PATH, and the dependencies it builds don't load in RAPx's rustc.
    rustc="$(rustup which --toolchain {{ rapx_nightly }} rustc)"
    export PATH="$(dirname "$rustc"):$PATH"
    CARGO_TARGET_DIR=target/rapx RUSTC="$rustc" rustup run {{ rapx_nightly }} cargo rapx {{ args }}

# Without `--locked`, cargo-vet fetches the imported sets and the publisher of each new version, and records in
# supply-chain/imports.lock what it used: a trusted publisher's release passes with no commit (D265).
# Each crate of Cargo.lock is audited by an imported set, published by a trusted publisher, or exempted (cargo-vet)
vet:
    cargo vet

# Run on a branch that fails `just vet` after a bump, then commit supply-chain/ (D71).
# Exempts the crate versions no audit or trust covers, then drops what is no longer needed
vet-exempt:
    cargo vet regenerate exemptions
    cargo vet prune

# Formatting, `go mod verify`, `go vet` and `go test`, then the binary in target/oracle and `speculaire-oracle version`;
# then the differential tests (`oracle-test`), natively on Linux and in the build image elsewhere, where the Go binary
# (a static Linux binary of this machine's architecture) also runs. Volumes speculaire-go-mod and
# speculaire-go-build-<arch> keep the module and build caches. `just musl` never builds it, so no artifact holds it.
# Build, check and run the Go test oracle (D29), then the Rust tests that compare with it (D70)
oracle: oracle-build
    if [[ "$(uname -s)" == Linux ]]; then {{ just_executable() }} oracle-test; else {{ just_executable() }} dev oracle-test; fi

# The shards of the mutants workflow ask the binary too (D79).
# Build and check the Go test oracle into target/oracle/speculaire-oracle
oracle-build:
    mkdir -p target/oracle
    golang="$({{ just_executable() }} hub-pull 'docker.io/library/golang:{{ golang }}')"; \
    {{ container }} run --rm -v "$(pwd)/oracle:/src" -w /src -v "$(pwd)/target/oracle:/out" -v speculaire-go-mod:/go/pkg/mod \
        -v "speculaire-go-build-{{ arch() }}:/root/.cache/go-build" -e CGO_ENABLED=0 -e GOFLAGS=-tags={{ go_tags }} "$golang" sh -euc ' \
            unformatted=$(gofmt -l .); [ -z "$unformatted" ] || { echo "gofmt: $unformatted" >&2; exit 1; }; \
            go mod verify; go vet ./...; go test ./...; \
            go build -trimpath -o /out/speculaire-oracle .; /out/speculaire-oracle version'

# The tests that ask target/oracle/speculaire-oracle the cases they run (SPECULAIRE_ORACLE, crates/oracle-harness); the
# output stays on, so that the log shows each comparison ran and was not skipped.
[private]
oracle-test:
    SPECULAIRE_ORACLE="$(pwd)/target/oracle/speculaire-oracle" cargo test --workspace --test oracle --locked -- --nocapture

# The tree is mounted at its own path, with the git directory a worktree points to, and builds in /target<its path>:
# worktrees share volume speculaire-dev-<arch>, each with its own build (D118). Volume speculaire-registry keeps the
# registry.
# Run a recipe in the dev image (D57), as on macOS: just dev check
dev *recipe:
    #!/usr/bin/env bash
    set -euo pipefail
    {{ just_executable() }} image dev
    tree="$(pwd)"
    mounts=(-v "$tree:$tree")
    git="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)"
    if [[ -n "$git" && "$git" != "$tree"/* ]]; then
        mounts+=(-v "$git:$git")
    fi
    {{ container }} run --rm "${mounts[@]}" -w "$tree" -v speculaire-registry:/usr/local/cargo/registry \
        -v "speculaire-dev-{{ arch() }}:/target" -e CARGO_TARGET_DIR="/target$tree" localhost/speculaire-dev just {{ recipe }}

# The distribution-spec conformance suite against the mirror of the musl binary, in the Go image (D85): the agent runs in
# a container seeded with content, and the suite pulls from it. Needs Docker and `just musl <arch>-unknown-linux-musl`.
conformance:
    #!/usr/bin/env bash
    set -euo pipefail
    bin='target/musl/{{ arch() }}-unknown-linux-musl/speculaire'
    if [[ ! -x "$bin" ]]; then
        echo "conformance: no $bin: run just musl {{ arch() }}-unknown-linux-musl" >&2
        exit 1
    fi
    mkdir -p target/conformance target/musl-fake
    # The fake containerd of the agent's tests (D87): the node of this run has no runtime.
    {{ just_executable() }} image build
    {{ container }} run --rm -v "$(pwd):/src:ro" -v "$(pwd)/target/musl-fake:/out" \
        -v speculaire-registry:/usr/local/cargo/registry -v "speculaire-musl-{{ arch() }}:/target" \
        -e CARGO_TARGET_DIR=/target localhost/speculaire-build \
        sh -c 'cargo build --release --locked --target "$1" -p speculaire-fake-runtime \
            && cp "/target/$1/release/fake-runtime" /out/' sh '{{ arch() }}-unknown-linux-musl'
    golang="$({{ just_executable() }} hub-pull 'docker.io/library/golang:{{ golang }}')"
    {{ container }} run --rm -e CONFORMANCE_REV='{{ conformance_rev }}' -v "$(pwd)/$bin:/usr/bin/speculaire:ro" \
        -v "$(pwd)/target/musl-fake/fake-runtime:/usr/bin/fake-runtime:ro" \
        -v "$(pwd)/conformance:/conformance:ro" -v "$(pwd)/packaging:/packaging:ro" \
        -v "$(pwd)/target/conformance:/results" -v speculaire-go-mod:/go/pkg/mod \
        -v "speculaire-go-build-{{ arch() }}:/root/.cache/go-build" "$golang" sh /conformance/run.sh

# The files a release's `configure` writes on a node, which the tests run this version's `configure` and `unconfigure`
# over (D262): runs the release's binary, from its image, with its default config, in a node image of `just e2e-up`,
# where only CRI-O runs and `systemctl` does nothing. Keeps the runtime's registry files and the mirror's certificates
# before and after in fixtures/node/<release>/<name>/, and their modes in `modes`. `name` starts with the runtime.
# Regenerate: just node-fixtures 0.1.3 containerd-2.4 localhost/speculaire-node:containerd-2.4.3-k1.37
node-fixtures release name node:
    #!/usr/bin/env bash
    set -euo pipefail
    case '{{ name }}' in
        containerd-*) runtime=containerd paths='etc/containerd/config.toml etc/containerd/certs.d' ;;
        cri-o-*) runtime=cri-o paths='etc/containers/registries.conf etc/containers/registries.conf.d etc/containers/certs.d' ;;
        *) echo 'node-fixtures: {{ name }}: containerd-<minor> or cri-o-<minor>' >&2; exit 1 ;;
    esac
    out="$(pwd)/fixtures/node/{{ release }}/{{ name }}"
    rm -rf "$out"
    mkdir -p "$out"
    work="$(mktemp -d)"
    trap 'rm -rf "$work"' EXIT
    created="$({{ container }} create 'ghcr.io/spnngl/images/speculaire:{{ release }}')"
    {{ container }} cp "$created:/usr/bin/speculaire" "$work/speculaire"
    {{ container }} rm "$created" >/dev/null
    {{ container }} run --rm --privileged --entrypoint bash -v /var/lib/containers -v "$work/speculaire:/opt/speculaire:ro" \
        -v "$out:/out" -e "runtime=$runtime" -e "paths=$paths" '{{ node }}' -c '
        set -euo pipefail
        keep() {
            mkdir "/out/$1"
            for path in $paths var/lib/speculaire; do
                if [[ -e "/$path" ]]; then tar -C / -cf - "$path" | tar -C "/out/$1" -xf -; fi
            done
        }
        if [[ "$runtime" == cri-o ]]; then
            crio >/tmp/crio.log 2>&1 &
            for _ in $(seq 100); do [[ -S /var/run/crio/crio.sock ]] && break; sleep 0.2; done
            printf "#!/bin/sh\n" >/usr/local/sbin/systemctl
            chmod 0755 /usr/local/sbin/systemctl
        fi
        keep before
        : >/tmp/config.toml
        /opt/speculaire configure --runtime "$runtime" --config /tmp/config.toml
        keep after
        cd /out && find before after -type f -exec stat -c "%a %n" {} + | sort -k 2 >modes
    '

# The binary embeds its dependency list through cargo-auditable (D13, D46); the recipe fails unless it is static-pie
# and carries that list. `cargo rustc` passes `-C strip=debuginfo` to the final link only, outside the crates' hashes:
# the symbol table stays for profilers (D237), and the binary is the release asset and the binary of spnngl/images's
# image, byte for byte (D252). Volumes speculaire-registry and speculaire-musl-<arch> keep the registry and the build.
# Build the static-PIE musl binary into target/musl/<target>/speculaire: just musl aarch64-unknown-linux-musl
musl target:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ "{{ target }}" != "{{ arch() }}-unknown-linux-musl" ]]; then
        echo "musl: a container runs the host's architecture: use {{ arch() }}-unknown-linux-musl" >&2
        exit 1
    fi
    {{ just_executable() }} image build
    mkdir -p "target/musl/{{ target }}"
    {{ container }} run --rm -v "$(pwd):/src:ro" -v "$(pwd)/target/musl/{{ target }}:/out" \
        -v speculaire-registry:/usr/local/cargo/registry -v "speculaire-musl-{{ arch() }}:/target" \
        -e CARGO_TARGET_DIR=/target localhost/speculaire-build \
        sh -c 'cargo auditable rustc --release --locked --target "$1" -p speculaire -- -C strip=debuginfo \
            && cp "/target/$1/release/speculaire" /out/ \
            && rust-audit-info /out/speculaire | grep -q "\"name\":\"speculaire\"" \
            && file /out/speculaire | tee /dev/stderr | grep -q "static-pie linked"' \
        sh "{{ target }}"

# Checks a release's assets (D252): SHA256SUMS, the build provenance of release.yml on each file, and each binary
# against `/usr/bin/speculaire` of spnngl/images's image of that version, per platform. 0.2.0 and 0.2.1 are signed as
# spnngl/speculaire, and their attestations stayed with that account (D362). Needs gh and the container engine.
# Check the assets of a release: just release-check 0.2.0
release-check version:
    #!/usr/bin/env bash
    set -euo pipefail
    dir="target/release-check/{{ version }}"
    rm -rf "$dir"
    mkdir -p "$dir"
    case '{{ version }}' in
        0.2.0 | 0.2.1) owner=spnngl ;;
        *) owner=foulsystem ;;
    esac
    gh release download "v{{ version }}" --repo foulsystem/speculaire --dir "$dir"
    (cd "$dir" && sha256sum -c SHA256SUMS)
    for asset in "$dir"/*; do
        gh attestation verify "$asset" --owner "$owner" \
            --signer-workflow "$owner/speculaire/.github/workflows/release.yml" --source-ref "refs/tags/v{{ version }}"
    done
    for platform in amd64:x86_64 arm64:aarch64; do
        image="$dir/image-${platform%%:*}"
        id="$({{ container }} create --platform "linux/${platform%%:*}" "ghcr.io/spnngl/images/speculaire:{{ version }}")"
        {{ container }} cp "$id:/usr/bin/speculaire" "$image"
        {{ container }} rm "$id" > /dev/null
        cmp "$image" "$dir/speculaire-{{ version }}-${platform#*:}-unknown-linux-musl"
        echo "${platform%%:*}: the image's binary is the release's"
    done

# D33's load against one reflector (D104): the musl `speculaire` and `speculaire-loadgen`, in the build image with the
# open-files limit raised and every local port open to the agents' connections; a missed target fails. Arguments go to
# `speculaire-loadgen`, such as `--agents 2000` on a laptop, and `RUST_LOG` filters its logs. Needs
# `just musl <arch>-unknown-linux-musl`.
# Run the load scenario and report D33's targets: just load
load *args:
    #!/usr/bin/env bash
    set -euo pipefail
    target='{{ arch() }}-unknown-linux-musl'
    bin="target/musl/$target/speculaire"
    if [[ ! -x "$bin" ]]; then
        echo "load: no $bin: run just musl $target" >&2
        exit 1
    fi
    mkdir -p target/musl-load
    {{ just_executable() }} image build
    {{ container }} run --rm -v "$(pwd):/src:ro" -v "$(pwd)/target/musl-load:/out" \
        -v speculaire-registry:/usr/local/cargo/registry -v "speculaire-musl-{{ arch() }}:/target" \
        -e CARGO_TARGET_DIR=/target localhost/speculaire-build \
        sh -c 'cargo build --release --locked --target "$1" -p speculaire-loadgen \
            && cp "/target/$1/release/speculaire-loadgen" /out/' sh "$target"
    echo 'load: the open-files limit is raised to 1048576, and the local ports to 1024-65535, in the container' >&2
    {{ container }} run --rm -e RUST_LOG --ulimit nofile=1048576:1048576 --sysctl net.ipv4.ip_local_port_range='1024 65535' \
        -v "$(pwd)/$bin:/usr/bin/speculaire:ro" \
        -v "$(pwd)/target/musl-load/speculaire-loadgen:/usr/bin/speculaire-loadgen:ro" \
        localhost/speculaire-build speculaire-loadgen {{ args }} -- /usr/bin/speculaire

# Needs Docker, and the binary of `just musl <arch>-unknown-linux-musl`, which it installs on each node.
# Build the node image, start the cluster, run the suites, delete the cluster (D63): just e2e crio 1.37. A commit of the
# runtime's main: SPECULAIRE_E2E_COMMIT=<commit> just e2e crio main (D249). Past SPECULAIRE_E2E_DEADLINE, in Unix
# seconds, the run is stopped and fails, its journals saved (D350).
e2e runtime version kubernetes="": e2e-tools
    #!/usr/bin/env bash
    set -euo pipefail
    # A failed run saves the journals first, for CI to keep.
    trap 'status=$?; (( status == 0 )) || {{ just_executable() }} e2e-journals {{ runtime }} {{ version }} {{ quote(kubernetes) }} || true
        {{ just_executable() }} e2e-down {{ runtime }} {{ version }} {{ quote(kubernetes) }}' EXIT
    bounded() {
        if [[ -n "${SPECULAIRE_E2E_DEADLINE:-}" ]]; then
            timeout --kill-after=10 "$((SPECULAIRE_E2E_DEADLINE - $(date +%s)))" "$@"
        else
            "$@"
        fi
    }
    bounded {{ just_executable() }} e2e-up {{ runtime }} {{ version }} {{ quote(kubernetes) }}
    bounded {{ just_executable() }} e2e-test {{ runtime }} {{ version }} {{ quote(kubernetes) }}
    # Every row of docs/metrics.md for the runtime was emitted, checked once per leg, after the IPv4 pass (D182).
    eval "$({{ just_executable() }} e2e-cluster {{ runtime }} {{ version }} {{ quote(kubernetes) }})"
    if [[ "$family" == ipv4 ]]; then
        cargo run -p e2e --locked --quiet --bin catalog -- '{{ runtime }}' "$scrapes"
    fi

# Build the node image and start the cluster, for debugging: just e2e-up containerd 2.4 1.35. The cluster has one
# control plane and SPECULAIRE_E2E_WORKERS workers, 2 by default; the prewarm suite alone runs on more (D193).
# SPECULAIRE_E2E_INSTALL=daemonset installs the chart, from the directory SPECULAIRE_CHART names or else at
# `chart_rev`, instead of the unit (D208).
e2e-up runtime version kubernetes="": e2e-tools
    #!/usr/bin/env bash
    set -euo pipefail
    export PATH="{{ e2e_path }}:$PATH"
    eval "$({{ just_executable() }} e2e-cluster {{ runtime }} {{ version }} {{ quote(kubernetes) }})"
    # The reflectors take the control plane and the first worker (D94); the prewarm suite needs a node that is neither.
    workers="${SPECULAIRE_E2E_WORKERS:-2}"
    if [[ ! "$workers" =~ ^[1-9][0-9]*$ ]] || (( workers < 2 )); then
        echo "e2e: SPECULAIRE_E2E_WORKERS is $workers: 2 or more" >&2
        exit 1
    fi
    bin='target/musl/{{ arch() }}-unknown-linux-musl/speculaire'
    if [[ ! -x "$bin" ]]; then
        echo "e2e: no $bin: run just musl {{ arch() }}-unknown-linux-musl" >&2
        exit 1
    fi
    # The suites and the upstreams' binary build while the node image and the cluster come up (D159).
    mkdir -p '{{ e2e_dir }}'
    # A leg's scrapes start with its IPv4 pass; the dual-stack pass adds to them (D182).
    if [[ "$family" == ipv4 ]]; then
        rm -rf "$scrapes"
    fi
    build_log="{{ e2e_dir }}/$cluster-build.log"
    cargo test -p e2e --locked --no-run >"$build_log" 2>&1 &
    build=$!
    trap 'kill "$build" 2>/dev/null || true' EXIT
    if [[ "$install" == daemonset ]]; then
        chart="{{ e2e_chart }}"
        if [[ -z "${SPECULAIRE_CHART:-}" && ! -f "$chart/Chart.yaml" ]]; then
            checkout='{{ e2e_dir }}/charts-{{ chart_rev }}'
            rm -rf "$checkout"
            git init --quiet "$checkout"
            git -C "$checkout" fetch --quiet --depth 1 https://github.com/spnngl/charts.git '{{ chart_rev }}'
            git -C "$checkout" checkout --quiet FETCH_HEAD
        fi
        # The image of packaging/Containerfile around this run's binary, which the upstreams' binary pushes to the plain
        # upstream; every node pulls it from there, CRI-O's as containerd's.
        context="{{ e2e_dir }}/$cluster-image"
        platform="$(case '{{ arch() }}' in x86_64) echo amd64 ;; *) echo arm64 ;; esac)"
        rm -rf "$context"
        mkdir -p "$context/speculaire-$platform"
        cp "$bin" "$context/speculaire-$platform/speculaire"
        docker build --quiet --provenance=false -f packaging/Containerfile -t "localhost/speculaire-e2e:$cluster" \
            "$context" >/dev/null
        docker save -o "$context/image.tar" "localhost/speculaire-e2e:$cluster"
        # docker writes it 0600; regctl reads it as another user.
        chmod 0644 "$context/image.tar"
        docker rmi "localhost/speculaire-e2e:$cluster" >/dev/null
        export SPECULAIRE_E2E_IMAGE="$context/image.tar"
    fi
    # Docker Hub's images through its mirrors (D120, D122). The Containerfile's alpine is a named context of the one
    # pulled.
    pull() { {{ just_executable() }} hub-pull "$1"; }
    alpine="$(sed -n 's/^FROM \(docker\.io\/[^ ]*\) AS download$/\1/p' 'e2e/node/{{ runtime }}/Containerfile')"
    base="$(pull "docker.io/kindest/node:$node")"
    download="$(pull "$alpine")"
    # containerd's main builds from source, with the justfile's golang (D249).
    source=()
    if [[ '{{ runtime }} {{ version }}' == 'containerd main' ]]; then
        golang='docker.io/library/golang:{{ golang }}'
        source=(--build-arg SOURCE=main --build-arg "GOLANG=$golang" --build-context "$golang=docker-image://$(pull "$golang")")
    fi
    image="localhost/speculaire-node:{{ runtime }}-$release-k$kubernetes"
    docker build --quiet --build-arg "NODE=$base" --build-arg "RELEASE=$release" ${source[@]+"${source[@]}"} \
        --build-context "$alpine=docker-image://$download" -t "$image" \
        -f 'e2e/node/{{ runtime }}/Containerfile' 'e2e/node/{{ runtime }}' >/dev/null
    config="{{ e2e_dir }}/$cluster.yaml"
    {
        if [[ "$family" == dual ]]; then
            printf 'networking:\n  ipFamily: dual\n'
        fi
        printf 'nodes:\n  - role: control-plane\n'
        for ((i = 0; i < workers; i++)); do
            printf '  - role: worker\n'
        done
        cat e2e/kind.yaml
        if [[ '{{ runtime }}' == crio ]]; then
            cat e2e/node/crio/kind-patches.yaml
        fi
    } >"$config"
    # Retained: a node that fails to start has its journal read.
    kind create cluster --retain --name "$cluster" --image "$image" --config "$config" --wait 180s
    # The init container has no systemctl to reload CRI-O: CRI-O watches `registries.conf.d` instead (D201). The
    # upstreams' binary restarts it.
    if [[ "$install" == daemonset && '{{ runtime }}' == crio ]]; then
        for node in $(kind get nodes --name "$cluster"); do
            docker exec "$node" sh -c \
                "printf '[crio.image]\nauto_reload_registries = true\n' >/etc/crio/crio.conf.d/10-e2e-auto-reload.conf"
        done
    fi
    wait "$build" || { cat "$build_log" >&2; exit 1; }
    # The upstreams, the test images on each, and each node's runtime config for them (D94, D112).
    SPECULAIRE_E2E_CLUSTER="$cluster" SPECULAIRE_E2E_RUNTIME='{{ runtime }}' SPECULAIRE_E2E_RELEASE="$release" \
        SPECULAIRE_E2E_KUBERNETES="$kubernetes" SPECULAIRE_E2E_IP_FAMILY="$family" \
        cargo run -p e2e --locked --quiet --bin upstreams
    # The peer harness (D94): a load balancer in front of the reflectors, the agents of the control plane and of the
    # first worker. Every container of the cluster has its label, for `e2e-down`.
    labels=(--network kind --label speculaire-e2e --label "speculaire-e2e.cluster=$cluster")
    address() { # <container>: its address on kind's network, IPv6 on a dual-stack cluster
        local field=IPAddress
        [[ "$family" == dual ]] && field=GlobalIPv6Address
        docker inspect -f "{{{{(index .NetworkSettings.Networks \"kind\").$field}}" "$1"
    }
    socket() { # <address> <port>
        [[ "$1" == *:* ]] && echo "[$1]:$2" || echo "$1:$2"
    }
    docker rm -f -v "$cluster-lb" >/dev/null 2>&1 || true
    members=''
    envoy_config="{{ e2e_dir }}/$cluster-envoy.yaml"
    listen='address: 0.0.0.0'
    [[ "$family" == dual ]] && listen='address: "::", ipv4_compat: true'
    cat >"$envoy_config" <<EOF
    static_resources:
      listeners:
        - name: reflectors
          address:
            socket_address: { $listen, port_value: 7483 }
          filter_chains:
            - filters:
                - name: envoy.filters.network.tcp_proxy
                  typed_config:
                    "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
                    stat_prefix: reflectors
                    cluster: reflectors
      clusters:
        - name: reflectors
          connect_timeout: 1s
          type: STATIC
          lb_policy: ROUND_ROBIN
          health_checks:
            - { timeout: 1s, interval: 1s, no_traffic_interval: 1s, unhealthy_threshold: 1, healthy_threshold: 1, tcp_health_check: {} }
          load_assignment:
            cluster_name: reflectors
            endpoints:
              - lb_endpoints:
    EOF
    for node in "$cluster-control-plane" "$cluster-worker"; do
        a="$(address "$node")"
        members+="${members:+, }{ node = \"$node\", address = \"$(socket "$a" 7483)\" }"
        echo "              - endpoint: { address: { socket_address: { address: \"$a\", port_value: 7483 } } }" >>"$envoy_config"
    done
    envoy="$(pull 'docker.io/envoyproxy/envoy:{{ envoy }}')"
    docker create --name "$cluster-lb" "${labels[@]}" "$envoy" >/dev/null
    docker cp "$envoy_config" "$cluster-lb:/etc/envoy/envoy.yaml"
    docker start "$cluster-lb" >/dev/null
    url="https://$(socket "$(address "$cluster-lb")" 7483)"
    # The reference config, with peers on, at log.filter "info" so that a healthy start leaves entries in the journal,
    # and "debug" for the peer fetch and the lookup client, whose failures a failed pull's journal needs (D347).
    agent_config="{{ e2e_dir }}/$cluster.toml"
    filter='info,speculaire_mirror::fetch=debug,speculaire_reflect::client=debug'
    # The trusted root the upstreams pinned on every node: the agents never reach Sigstore's TUF repository.
    sed -e "s/^#filter = \"warn\"$/filter = \"$filter\"/" -e "s|^#url = \"\"$|url = \"$url\"|" \
        -e "s|^#members = \[\]$|members = [$members]|" \
        -e 's|^#trusted_root = ""$|trusted_root = "/etc/speculaire/trusted_root.json"|' packaging/config.toml >"$agent_config"
    grep -qxF "filter = \"$filter\"" "$agent_config"
    grep -q '^trusted_root = ' "$agent_config"
    grep -q '^url = ' "$agent_config"
    grep -q '^members = ' "$agent_config"
    # The paths of an install from the release's assets: the binary, the unit and the config (D69, D252). The suites run the binary on the nodes in both
    # installs; the chart's pods read the node's config (`config.source: host`).
    for node in $(kind get nodes --name "$cluster"); do
        docker cp "$bin" "$node:/usr/bin/speculaire"
        docker exec "$node" mkdir -p /etc/speculaire
        docker cp "$agent_config" "$node:/etc/speculaire/config.toml"
        if [[ "$node" == "$cluster-control-plane" || "$node" == "$cluster-worker" ]]; then
            docker exec "$node" sed -i 's/^#role = "agent"$/role = "reflector"/' /etc/speculaire/config.toml
            docker exec "$node" grep -q '^role = "reflector"$' /etc/speculaire/config.toml
        fi
        # The admin's step of docs/install.md § systemd unit (D55): the mirror's certificates and the runtime's entries
        # come before the agent, whose preflight looks for them. The chart's init container takes it.
        if [[ "$install" == unit ]]; then
            docker cp packaging/speculaire.service "$node:/usr/lib/systemd/system/speculaire.service"
            docker exec "$node" speculaire configure
            docker exec "$node" sh -c 'systemctl daemon-reload && systemctl enable --now speculaire'
        fi
    done
    # kind's --wait covers the control plane only.
    kubectl --context "kind-$cluster" wait --for=condition=Ready nodes --all --timeout=180s
    if [[ "$install" == daemonset ]]; then
        # The reflectors' nodes, as e2e/chart/values.yaml names them.
        kubectl --context "kind-$cluster" label node "$cluster-control-plane" "$cluster-worker" speculaire.e2e/reflector=
        values=(--values e2e/chart/values.yaml --set runtime=containerd)
        if [[ '{{ runtime }}' == crio ]]; then
            values=(--values e2e/chart/values.yaml --values e2e/chart/crio.yaml --set runtime=cri-o)
        fi
        helm --kube-context "kind-$cluster" install speculaire "$chart" --namespace speculaire --create-namespace \
            --wait --timeout 5m "${values[@]}" --set image.repository="$cluster-upstream.e2e.test/speculaire" \
            --set image.tag=e2e >/dev/null
    fi

# Run the suites against the cluster of `just e2e-up`; arguments go to the test binary: just e2e-test crio 1.37 '' a_pod_runs.
# SPECULAIRE_E2E_SUITE names the one suite to run, such as `prewarm`; SPECULAIRE_E2E_SKIP, the suites to leave out.
e2e-test runtime version kubernetes="" *args:
    #!/usr/bin/env bash
    set -euo pipefail
    eval "$({{ just_executable() }} e2e-cluster {{ runtime }} {{ version }} {{ quote(kubernetes) }})"
    export PATH="{{ e2e_path }}:$PATH"
    suites=()
    if [[ -n "${SPECULAIRE_E2E_SUITE:-}" ]]; then
        suites=(--test "$SPECULAIRE_E2E_SUITE")
    elif [[ -n "${SPECULAIRE_E2E_SKIP:-}" ]]; then
        for file in e2e/tests/*.rs; do
            suite=$(basename "$file" .rs)
            [[ " $SPECULAIRE_E2E_SKIP " == *" $suite "* ]] || suites+=(--test "$suite")
        done
    fi
    # A commit of main runs under the version its runtime names, which the suites check as a release's (D249).
    if [[ '{{ version }}' == main ]]; then
        release="$(docker exec "$cluster-control-plane" crictl version | sed -n 's/^RuntimeVersion: *v\{0,1\}//p')"
    fi
    SPECULAIRE_E2E_CLUSTER="$cluster" SPECULAIRE_E2E_RUNTIME='{{ runtime }}' SPECULAIRE_E2E_RELEASE="$release" \
        SPECULAIRE_E2E_KUBERNETES="$kubernetes" SPECULAIRE_E2E_IP_FAMILY="$family" SPECULAIRE_E2E_SCRAPES="$scrapes" \
        SPECULAIRE_E2E_INSTALL="$install" SPECULAIRE_E2E_CHART="{{ e2e_chart }}" \
        SPECULAIRE_E2E_JOURNALS="{{ e2e_dir }}/journals/$cluster" \
        cargo test -p e2e --locked ${suites[@]+"${suites[@]}"} -- --ignored --test-threads=1 {{ args }}
    # The suites scrape each agent before they stop it; this scrapes the agents the last suite left running (D182).
    mkdir -p "$scrapes"
    accept='Accept: application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited'
    for node in $(kind get nodes --name "$cluster"); do
        scrape="$scrapes/$node-end-$(date +%s%N).pb"
        docker exec "$node" curl -sf -H "$accept" http://127.0.0.1:7482/metrics >"$scrape" || rm -f "$scrape"
    done
    # Each restart of a chart's pod is a suite's kill of its agent (D208).
    if [[ "$install" == daemonset ]]; then
        kubectl --context "kind-$cluster" get pods --namespace speculaire --output wide
    fi

# Save each node's journal, the agent's with every field, and the load balancer's log into target/e2e/journals/<cluster>:
# just e2e-journals crio 1.37
e2e-journals runtime version kubernetes="":
    #!/usr/bin/env bash
    # Without `-e`: a node that is down costs its own journal, not the others'.
    set -uo pipefail
    export PATH="{{ e2e_path }}:$PATH"
    eval "$({{ just_executable() }} e2e-cluster {{ runtime }} {{ version }} {{ quote(kubernetes) }})"
    dir="{{ e2e_dir }}/journals/$cluster"
    mkdir -p "$dir"
    for node in $(kind get nodes --name "$cluster"); do
        docker exec "$node" journalctl --no-pager -o short-iso-precise >"$dir/$node.log"
        if [[ "$install" == unit ]]; then
            docker exec "$node" journalctl --no-pager -u speculaire -o json >"$dir/$node.speculaire.json"
        else
            # The logs of the containers the suites ended, which the node helpers kept, then the running one's (D208).
            docker exec "$node" sh -c 'cat /var/log/speculaire-e2e/agent.log 2>/dev/null; true' >"$dir/$node.speculaire.log"
            pod="$(kubectl --context "kind-$cluster" get pods --namespace speculaire \
                --field-selector "spec.nodeName=$node" --output name)"
            if [[ -n "$pod" ]]; then
                kubectl --context "kind-$cluster" logs --namespace speculaire --timestamps --all-containers \
                    "$pod" >>"$dir/$node.speculaire.log" 2>&1
            fi
        fi
    done
    if [[ "$install" == daemonset ]]; then
        kubectl --context "kind-$cluster" describe pods --namespace speculaire >"$dir/pods.txt" 2>&1
    fi
    docker logs "$cluster-lb" >"$dir/$cluster-lb.log" 2>&1
    echo "e2e: journals in $dir" >&2

# The cluster's upstream and load balancer go too; without arguments, so do the containers a killed suite left.
# Delete the e2e cluster `just e2e-up` made with the same arguments and SPECULAIRE_E2E_IP_FAMILY, or every e2e
# cluster: just e2e-down
e2e-down runtime="" version="" kubernetes="":
    #!/usr/bin/env bash
    set -euo pipefail
    export PATH="{{ e2e_path }}:$PATH"
    pattern='speculaire-*'
    label=speculaire-e2e
    if [[ -n '{{ runtime }}' ]]; then
        eval "$({{ just_executable() }} e2e-cluster {{ runtime }} {{ version }} {{ quote(kubernetes) }})"
        pattern="$cluster"
        label="speculaire-e2e.cluster=$cluster"
    fi
    for c in $(kind get clusters 2>/dev/null); do
        # Unquoted: a glob.
        if [[ "$c" == $pattern ]]; then
            kind delete cluster --name "$c"
        fi
    done
    docker ps -aq --filter "label=$label" | xargs -r docker rm -f -v >/dev/null

# Print the shell variables of an e2e cluster: `release`, `kubernetes`, `node` (the kindest/node tag and digest),
# `family`, `install`, `cluster`, and `scrapes`, the directory of the leg's metrics scrapes, which both passes share (D182). CRI-O runs on its own Kubernetes minor; containerd on the one named, by default the newest
# (D63). Version `main` is the commit of the runtime's main SPECULAIRE_E2E_COMMIT names, on any Kubernetes minor (D249). SPECULAIRE_E2E_IP_FAMILY=dual makes a dual-stack cluster, whose name ends in `-dual` (D94);
# SPECULAIRE_E2E_INSTALL=daemonset one whose agents are the chart's pods, whose name ends in `-ds` (D208).
[private]
e2e-cluster runtime version kubernetes="":
    #!/usr/bin/env bash
    set -euo pipefail
    family="${SPECULAIRE_E2E_IP_FAMILY:-ipv4}"
    case "$family" in
        ipv4) suffix='' ;;
        dual) suffix=-dual ;;
        *) echo "e2e: SPECULAIRE_E2E_IP_FAMILY is $family: ipv4 or dual" >&2; exit 1 ;;
    esac
    install="${SPECULAIRE_E2E_INSTALL:-unit}"
    case "$install" in
        unit) installed='' ;;
        daemonset) installed=-ds ;;
        *) echo "e2e: SPECULAIRE_E2E_INSTALL is $install: unit or daemonset" >&2; exit 1 ;;
    esac
    case '{{ runtime }} {{ version }}' in
        'containerd 2.3') release='{{ containerd_2_3 }}' ;;
        'containerd 2.4') release='{{ containerd_2_4 }}' ;;
        'crio 1.35') release='{{ crio_1_35 }}' ;;
        'crio 1.36') release='{{ crio_1_36 }}' ;;
        'crio 1.37') release='{{ crio_1_37 }}' ;;
        'containerd main' | 'crio main') release="${SPECULAIRE_E2E_COMMIT:?names the commit of main}" ;;
        *) echo 'e2e: no {{ runtime }} {{ version }}: containerd 2.3, 2.4 or main, or crio 1.35, 1.36, 1.37 or main' >&2; exit 1 ;;
    esac
    kubernetes='{{ kubernetes }}'
    if [[ '{{ runtime }} {{ version }}' == 'crio 1.'* ]]; then
        if [[ -n "$kubernetes" && "$kubernetes" != '{{ version }}' ]]; then
            echo 'e2e: CRI-O {{ version }} runs on Kubernetes {{ version }} only' >&2
            exit 1
        fi
        kubernetes='{{ version }}'
    fi
    kubernetes="${kubernetes:-{{ kubernetes_newest }}}"
    case "$kubernetes" in
        1.35) node='{{ node_1_35 }}' ;;
        1.36) node='{{ node_1_36 }}' ;;
        1.37) node='{{ node_1_37 }}' ;;
        *) echo "e2e: no Kubernetes $kubernetes: 1.35, 1.36 or 1.37" >&2; exit 1 ;;
    esac
    leg="speculaire-{{ runtime }}{{ replace(version, ".", "") }}-k${kubernetes//./}"
    printf 'release=%s\nkubernetes=%s\nnode=%s\nfamily=%s\ninstall=%s\ncluster=%s\nscrapes=%s\n' "$release" \
        "$kubernetes" "$node" "$family" "$install" "$leg$suffix$installed" '{{ e2e_dir }}/scrapes/'"$leg$installed"

# Download the pinned kind, kubectl and helm into target/e2e, checking their published SHA-256.
e2e-tools:
    #!/usr/bin/env bash
    set -euo pipefail
    fetch() { {{ just_executable() }} -f {{ quote(justfile()) }} fetch-tool "$@"; }
    kind='https://github.com/kubernetes-sigs/kind/releases/download/v{{ kind_version }}/kind-{{ tool_os }}-{{ tool_arch }}'
    fetch '{{ e2e_dir }}/kind-{{ kind_version }}' kind "$kind" "$kind.sha256sum"
    kubectl='https://dl.k8s.io/release/v{{ kubectl_version }}/bin/{{ tool_os }}/{{ tool_arch }}/kubectl'
    fetch '{{ e2e_dir }}/kubectl-{{ kubectl_version }}' kubectl "$kubectl" "$kubectl.sha256"
    helm='https://get.helm.sh/helm-v{{ helm_version }}-{{ tool_os }}-{{ tool_arch }}.tar.gz'
    fetch '{{ e2e_dir }}/helm-{{ helm_version }}' helm "$helm" "$helm.sha256sum" '{{ tool_os }}-{{ tool_arch }}/helm'

# Needs a cluster-admin kubeconfig. The samples and results.json go to target/bench/<UTC time>, the tables to stdout.
# Each node runs the binary of `just musl` for its architecture. The bench images are amd64 only: arm64 nodes run them
# through binfmt_misc. BENCH_NODE_SELECTOR=<label>=<value> holds the bench to the nodes it selects (D236).
# Bench speculaire against no mirror and Spegel (D35, D106), BENCH_ROUNDS times (D227): just bench ~/.kube/config 10MB-1
bench kubeconfig *sets="10MB-1 10MB-4 100MB-1 100MB-4": e2e-tools bench-tools
    #!/usr/bin/env bash
    set -euo pipefail
    export PATH="{{ e2e_path }}:{{ bench_path }}:$PATH"
    BENCH_NODE='docker.io/library/debian:{{ bench_node }}' SPEGEL_VERSION='{{ spegel_version }}' \
        bench/bench.sh {{ quote(kubeconfig) }} "target/bench/$(date -u +%Y%m%dT%H%M%SZ)" {{ sets }}

# Download the pinned benchmark into target/bench-tools, checking its published SHA-256.
[private]
bench-tools:
    #!/usr/bin/env bash
    set -euo pipefail
    benchmark='https://github.com/spegel-org/benchmark/releases/download/v{{ benchmark_version }}/benchmark_{{ benchmark_version }}'
    {{ just_executable() }} -f {{ quote(justfile()) }} fetch-tool '{{ bench_dir }}/benchmark-{{ benchmark_version }}' benchmark \
        "${benchmark}_{{ tool_os }}_{{ tool_arch }}.tar.gz" "${benchmark}_checksums.txt" benchmark

# Download `url` as `dir/name` unless it is there, checking its SHA-256 in `sums`, a published file of one checksum or
# of `<sha256>  <file>` lines; with a `member`, `url` is a tarball and `name` its file `member`. A runner's network
# fails now and then: each download retries for about half a minute.
[private]
fetch-tool dir name url sums member="":
    #!/usr/bin/env bash
    set -euo pipefail
    tool={{ quote(dir / name) }}
    [[ -x "$tool" ]] && exit
    get() { curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 --connect-timeout 10 "$@"; }
    mkdir -p {{ quote(dir) }}
    get -o "$tool.download" {{ quote(url) }}
    want="$(get {{ quote(sums) }} | awk -v file={{ quote(file_name(url)) }} 'NF == 1 || $2 == file { print $1 }')"
    got="$(shasum -a 256 "$tool.download" | cut -d' ' -f1)"
    [[ -n "$want" && "$want" == "$got" ]] || { echo "fetch-tool: {{ url }}: sha256 $got, want $want" >&2; exit 1; }
    if [[ -n {{ quote(member) }} ]]; then
        tar -xzOf "$tool.download" {{ quote(member) }} >"$tool.part"
        rm "$tool.download"
    else
        mv "$tool.download" "$tool.part"
    fi
    chmod +x "$tool.part"
    mv "$tool.part" "$tool"

# Derived from packaging/config.toml: the file with its keys uncommented, in fuzz/target/seeds/config, which libFuzzer
# and the smoke tests read, and a token dictionary of its tables, keys and quoted strings, so that libFuzzer can write `mode = "enforce"`.
[private]
fuzz-seeds:
    mkdir -p fuzz/target/seeds/config
    sed 's/^#\([a-z]\)/\1/' packaging/config.toml >fuzz/target/seeds/config/reference.toml
    grep -ohE '^\[[a-z_.]+\]|^#?[a-z_]+ =|"[^"]*"' packaging/config.toml | sed 's/^#//' | sort -u | \
        sed 's/\\/\\\\/g; s/"/\\"/g; s/.*/"&"/' >fuzz/target/config.dict

# The pinned nightly's cargo and rustc go first in PATH: cargo-fuzz needs `-Z` flags, and rustup's proxies would pick
# the stable of rust-toolchain.toml. The host's target is named: cargo-fuzz defaults to the one it was built for.
# libFuzzer writes to fuzz/corpus/<target>; fuzz/seeds/<target> and the derived seeds only seed it.
# Fuzz one target with libFuzzer (pinned nightly, cargo-fuzz), in `fork` processes when given: just fuzz config 60
fuzz target="config" seconds="300" fork="0": fuzz-seeds
    #!/usr/bin/env bash
    set -euo pipefail
    rustc="$(rustup which --toolchain {{ nightly }} rustc)"
    export PATH="$(dirname "$rustc"):$PATH"
    host="$(rustc -vV | sed -n 's/^host: //p')"
    cd fuzz
    mkdir -p "corpus/{{ target }}" "seeds/{{ target }}" "target/seeds/{{ target }}"
    cargo fuzz run --target "$host" {{ target }} "corpus/{{ target }}" "seeds/{{ target }}" "target/seeds/{{ target }}" \
        -- -max_total_time={{ seconds }} -fork={{ fork }} $(test -f target/{{ target }}.dict && echo -dict=target/{{ target }}.dict)

# Shrink a target's corpus to the inputs that add coverage (libFuzzer's `-merge=1`).
fuzz-cmin target:
    #!/usr/bin/env bash
    set -euo pipefail
    rustc="$(rustup which --toolchain {{ nightly }} rustc)"
    export PATH="$(dirname "$rustc"):$PATH"
    host="$(rustc -vV | sed -n 's/^host: //p')"
    cd fuzz
    cargo fuzz cmin --target "$host" {{ target }} "corpus/{{ target }}"

# The reflector's index and the NRI multiplexer's queues under Shuttle's randomised schedules (D97, D163), in their own
# target directory: `--cfg shuttle` rebuilds every crate.
shuttle:
    RUSTFLAGS='--cfg shuttle' CARGO_TARGET_DIR=target/shuttle cargo test -p speculaire-reflect -p speculaire-nri --lib --locked schedules

# Kani's proofs (D163, D312) of every package with one: the NRI multiplexer's and ttrpc's headers, the reflector's frame
# length. Needs `cargo install --locked kani-verifier@0.68.0` then `cargo kani setup`, whose bundle is Linux's only: the
# `kani` job of `deep.yml` runs it.
kani:
    cargo kani -p speculaire-nri -p speculaire-reflect

# Replay every target's seeds, their truncations and bit flips on stable (part of `just check`).
fuzz-smoke: fuzz-seeds
    cargo test --manifest-path fuzz/Cargo.toml --lib --locked
