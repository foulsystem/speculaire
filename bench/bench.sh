#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# D35's benchmark, as D106 runs it: spegel-org/benchmark's `measure` of each image set with no mirror, then with
# Spegel, then with speculaire, its gate in audit with a policy that every bench image fails (D178), on the cluster of a
# cluster-admin kubeconfig, the three runs repeated in BENCH_ROUNDS rounds (D227). Each node is reset and checked before
# each run. Writes the samples and results.json into the output directory, and the tables in Markdown to stdout.
#
# Usage, from the repository's root: bench/bench.sh <kubeconfig> <output dir> <set>..., a set being
# <size>-<layers> such as 100MB-4. kubectl, helm, benchmark, jq and cargo come from PATH; BENCH_NODE names the node pod's
# image, SPEGEL_VERSION the Spegel chart's version, BENCH_ROUNDS the rounds (1 when unset), BENCH_NODE_SELECTOR the
# nodes, as `<label>=<value>[,...]` (every node when unset, D236). Each node's speculaire is the binary of `just musl`
# for its architecture, built when missing.
set -euo pipefail

kubeconfig="$1" out="$2"
shift 2
sets=("$@")
rounds="${BENCH_ROUNDS:-1}"
selector="${BENCH_NODE_SELECTOR:-}"
ns=speculaire-bench
runs=(baseline spegel speculaire)

protobuf='application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited'

k() { kubectl --kubeconfig "$kubeconfig" "$@"; }
# The samples of a native histogram over a set, and a percentile of them: e2e/src/bin/histogram.rs.
histogram() { cargo run -p e2e --locked --quiet --bin histogram -- "$@"; }
log() { echo "bench: $*" >&2; }
die() {
    log "$*"
    exit 1
}
pod() { # <node>: its node pod
    awk -v node="$1" '$1 == node { print $2 }' "$out/pods.tsv"
}
on() { # <node> <command>...: runs the command in the node's host namespaces, with this script's stdin
    local pod
    pod="$(pod "$1")"
    shift
    k -n "$ns" exec -i "$pod" -- nsenter -t 1 -a -- "$@"
}
binary() { # <node>: the speculaire binary for the node's architecture
    case "$(jq -r --arg n "$1" '.items[] | select(.metadata.name == $n) | .status.nodeInfo.architecture' "$out/nodes.json")" in
        amd64) echo target/musl/x86_64-unknown-linux-musl/speculaire ;;
        arm64) echo target/musl/aarch64-unknown-linux-musl/speculaire ;;
        *) die "$1: no speculaire for its architecture" ;;
    esac
}
socket() { # <address> <port>
    [[ "$1" == *:* ]] && echo "[$1]:$2" || echo "$1:$2"
}

reset() { # every node to no mirror, no bench image, a cold page cache (D35)
    if helm --kubeconfig "$kubeconfig" status --namespace spegel spegel >/dev/null 2>&1; then
        helm --kubeconfig "$kubeconfig" uninstall --namespace spegel spegel --wait --timeout 5m >/dev/null
    fi
    k delete namespace spegel spegel-benchmark --ignore-not-found --wait >/dev/null
    for node in "${nodes[@]}"; do
        on "$node" bash -s <bench/node/reset.sh || die "$node: the reset failed"
        left="$(on "$node" bash -s -- "$node" <bench/node/check.sh)" ||
            die "the reset left what the next run would see:"$'\n'"${left:-$node: the check failed}"
    done
}

install_spegel() {
    helm --kubeconfig "$kubeconfig" upgrade --install --create-namespace --namespace spegel spegel \
        oci://ghcr.io/spegel-org/helm-charts/spegel --version "$SPEGEL_VERSION" --wait --timeout 5m >/dev/null
}

install_speculaire() { # the reflectors first, on the control-plane nodes, then the agents
    local url members='' node bin
    url="https://$(socket "$(jq -r '.[0].address' "$out/reflectors.json")" 7483)"
    for node in "${reflectors[@]}"; do
        members+="${members:+, }{ node = \"$node\", address = \"$(socket "$(jq -r --arg n "$node" \
            '.[] | select(.node == $n) | .address' "$out/reflectors.json")" 7483)\" }"
    done
    # Every agent, a reflector being one, gates in audit with bench/policy.yaml (D178).
    sed -e "s|^#url = \"\"$|url = \"$url\"|" -e "s|^#members = \[\]$|members = [$members]|" \
        -e 's/^#mode = "audit"$/mode = "audit"/' packaging/config.toml >"$out/agent.toml"
    sed 's/^#role = "agent"$/role = "reflector"/' "$out/agent.toml" >"$out/reflector.toml"
    sed 's|^ExecStart=/usr/bin/speculaire |ExecStart=/opt/bin/speculaire |' packaging/speculaire.service \
        >"$out/speculaire.service"
    grep -q '^url = ' "$out/agent.toml"
    grep -q '^members = ' "$out/agent.toml"
    grep -q '^mode = "audit"$' "$out/agent.toml"
    grep -q '^role = "reflector"$' "$out/reflector.toml"
    grep -q '^ExecStart=/opt/bin/speculaire agent$' "$out/speculaire.service"
    for node in "${reflectors[@]}" "${agents[@]}"; do
        bin="$(binary "$node")"
        # /opt/bin and /etc/systemd/system: /usr is read-only on Flatcar (D236).
        on "$node" sh -c 'mkdir -p /opt/bin && cat >/opt/bin/speculaire.part && chmod 0755 /opt/bin/speculaire.part &&
            mv /opt/bin/speculaire.part /opt/bin/speculaire' <"$bin"
        on "$node" sh -c 'cat >/etc/systemd/system/speculaire.service' <"$out/speculaire.service"
        if [[ " ${reflectors[*]} " == *" $node "* ]]; then
            on "$node" sh -c 'mkdir -p /etc/speculaire && cat >/etc/speculaire/config.toml' <"$out/reflector.toml"
        else
            on "$node" sh -c 'mkdir -p /etc/speculaire && cat >/etc/speculaire/config.toml' <"$out/agent.toml"
        fi
        on "$node" sh -c 'cat >/etc/speculaire/policy.yaml' <bench/policy.yaml
        on "$node" sh -c 'speculaire configure >/dev/null && systemctl daemon-reload &&
            systemctl enable --quiet --now speculaire.service' </dev/null
    done
    # Every agent streams to every reflector, and its gate is registered with the runtime's NRI, before the first pull.
    for node in "${nodes[@]}"; do
        for _ in $(seq 60); do
            on "$node" curl -sf http://127.0.0.1:7482/metrics </dev/null >"$out/metrics" || true
            connected="$(grep -c '^speculaire_reflector_connected{.*} 1$' "$out/metrics" || true)"
            registered=no
            grep -qx 'speculaire_nri_connected 1' "$out/metrics" && registered=yes
            [[ "$connected" == "${#reflectors[@]}" && "$registered" == yes ]] && continue 2
            sleep 1
        done
        die "$node: its agent streams to $connected of ${#reflectors[@]} reflectors; its gate registered with NRI: $registered"
    done
}

metrics() { # <run> <dir> <before|after>: each node's agent's metrics, in the text and the protobuf exposition
    local node
    [[ "$1" == speculaire ]] || return 0
    for node in "${nodes[@]}"; do
        on "$node" curl -sf http://127.0.0.1:7482/metrics </dev/null >"$2/metrics-$3-$node.txt"
        on "$node" curl -sf -H "Accept: $protobuf" http://127.0.0.1:7482/metrics </dev/null >"$2/metrics-$3-$node.pb"
    done
}

counter() { # <dir> <pattern>: how much the counters whose series match the pattern grew over the set, on all nodes
    local node when
    for node in "${nodes[@]}"; do
        for when in before after; do
            awk -v when="$when" -v pattern="$2" '$1 ~ pattern { sum += $2 }
                END { print (when == "before" ? -sum : sum) }' "$1/metrics-$when-$node.txt"
        done
    done | awk '{ sum += $1 } END { print sum + 0 }'
}

gate() { # <run> <dir>...: the gate's decisions over the set's rounds and their p99, proving that it gated in audit
    # with a policy
    local run="$1" readings=() dir node decisions seconds rejected=0 more
    shift
    if [[ "$run" != speculaire ]]; then
        echo null
        return
    fi
    for dir in "$@"; do
        for node in "${nodes[@]}"; do
            readings+=("$dir/metrics-before-$node.pb" "$dir/metrics-after-$node.pb")
        done
        more="$(counter "$dir" '^speculaire_verifications_total\\{.*result="rejected"')"
        ((more > 0)) || die "$run: $dir: no verification rejected a bench image: does bench/policy.yaml match them?"
        rejected=$((rejected + more))
    done
    read -r decisions seconds < <(histogram speculaire_gate_seconds 99 "${readings[@]}") ||
        die "$run: no p99 of the gate's decisions"
    ((decisions > 0)) || die "$run: the gate decided no container"
    jq -n --argjson decisions "$decisions" --argjson p99 "$seconds" --argjson rejected "$rejected" \
        '{ decisions: $decisions, p99_seconds: $p99, rejected: $rejected }'
}

usage() { # <run>: "<node> <usec>" of the run's agent on each node that runs it
    [[ "$1" == baseline ]] && return
    for node in "${nodes[@]}"; do
        on "$node" bash -s -- "$1" cpu <bench/node/usage.sh | sed "s/^/$node /"
    done
}

sample() { # <run> <dir>: samples the memory of the run's agent on each node into <dir>/memory-<node>, until `peaks`
    sampling=()
    [[ "$1" == baseline ]] && return
    for node in "${nodes[@]}"; do
        # kubectl itself, not a function's subshell, so that killing it closes the sampler's output.
        kubectl --kubeconfig "$kubeconfig" -n "$ns" exec -i "$(pod "$node")" -- nsenter -t 1 -a -- \
            bash -s -- "$1" memory <bench/node/usage.sh >"$2/memory-$node" &
        sampling+=("$!")
    done
}

peaks() { # <dir>: stops the samplers, then prints "<node> <anon> <file>", the peaks of each node's samples
    local file
    ((${#sampling[@]} == 0)) || kill "${sampling[@]}" 2>/dev/null || true
    wait "${sampling[@]}" 2>/dev/null || true
    for file in "$1"/memory-*; do
        [[ -s "$file" ]] || continue
        awk -v node="${file##*/memory-}" '$1 > anon { anon = $1 } $2 > file { file = $2 }
            END { print node, anon + 0, file + 0 }' "$file"
    done
}

measure() { # <run> <round>: each set, into $out/<run>/<set>/<round>.json
    local run="$1" round="$2" set dir
    for set in "${sets[@]}"; do
        dir="$out/$run/$set/$round"
        mkdir -p "$dir"
        log "$run: round $round of $rounds: $set"
        usage "$run" >"$dir/usage-before"
        metrics "$run" "$dir" before
        sample "$run" "$dir"
        benchmark measure --kubeconfig "$kubeconfig" --output-dir "$dir" \
            --images "ghcr.io/spegel-org/benchmark:v1-$set" "ghcr.io/spegel-org/benchmark:v2-$set" >"$dir/measure.log" 2>&1 ||
            die "$run: $set: benchmark measure failed: $dir/measure.log"
        usage "$run" >"$dir/usage-after"
        metrics "$run" "$dir" after
        peaks "$dir" >"$dir/memory"
        # The pull durations in seconds, the agent's CPU seconds and peak anon and file bytes on each node.
        jq -n --slurpfile bench <(cat "$dir"/benchmark-*.json) --rawfile before "$dir/usage-before" \
            --rawfile after "$dir/usage-after" --rawfile memory "$dir/memory" '
            def column($n): split("\n") | map(select(. != "") | split(" ") | { (.[0]): (.[$n] | tonumber) })
                | add // {};
            ($before | column(1)) as $start
            | { create: ($bench[0].create.samples | map(.duration / 1e9)),
                update: ($bench[0].update.samples | map(.duration / 1e9)),
                cpu_seconds: ($after | column(1) | with_entries(.value = (.value - $start[.key]) / 1e6)),
                memory: { anon: ($memory | column(1)), file: ($memory | column(2)) } }' >"$dir.json"
    done
}

pool() { # <run>: each set's rounds, into $out/<run>/<set>.json
    local run="$1" set dirs
    for set in "${sets[@]}"; do
        mapfile -t dirs < <(seq -f "$out/$run/$set/%g" "$rounds")
        gate "$run" "${dirs[@]}" >"$out/$run/$set/gate"
        # Nearest-rank percentiles of the pull durations over every round, each node's mean CPU seconds and highest
        # peaks over the rounds, and the gate's decisions, over both phases.
        jq -s --slurpfile gate "$out/$run/$set/gate" '
            def stats: sort | { p50: .[(length * 0.5 | ceil) - 1], p95: .[(length * 0.95 | ceil) - 1], max: .[-1] };
            def each(f): map(f | to_entries) | flatten | group_by(.key) | map({ (.[0].key): map(.value) }) | add // {};
            { create: (map(.create[]) | stats), update: (map(.update[]) | stats),
              cpu_seconds: (each(.cpu_seconds) | map_values(add / length)),
              memory: { anon: (each(.memory.anon) | map_values(max)), file: (each(.memory.file) | map_values(max)) },
              gate: $gate[0] }' "${dirs[@]/%/.json}" >"$out/$run/$set.json"
    done
}

for tool in kubectl helm benchmark jq cargo; do
    command -v "$tool" >/dev/null || die "no $tool on PATH"
done
[[ "$rounds" =~ ^[1-9][0-9]*$ ]] || die "BENCH_ROUNDS $rounds: not a positive number"
if [[ -n "$selector" ]]; then
    [[ "$selector" =~ ^[^=,!]+=[^=,]*(,[^=,!]+=[^=,]*)*$ ]] ||
        die "BENCH_NODE_SELECTOR $selector: not <label>=<value>[,...]"
    labels="$(jq -cn --arg s "$selector" '$s | split(",") | map(split("=") | { (.[0]): .[1] }) | add')"
fi
cargo build -p e2e --locked --quiet --bin histogram
mkdir -p "$out"
# A mirror the bench did not install would serve its pulls, and its reset would remove it: the bench owns only the
# namespace spegel's Spegel.
others="$(k get daemonsets --all-namespaces -o json | jq -r '.items[] | .metadata as $set
    | select([.spec.template.spec.containers[], .spec.template.spec.initContainers[]?] | map(.image)
        | any(test("/speculaire[:@]")) or (any(test("/spegel-org/spegel[:@]")) and $set.namespace != "spegel"))
    | "\($set.namespace)/\($set.name)"')"
[[ -z "$others" ]] || die "a mirror the bench did not install runs: "$'\n'"$others"
k get nodes ${selector:+--selector "$selector"} -o json >"$out/nodes.json"
mapfile -t nodes < <(jq -r '.items[].metadata.name' "$out/nodes.json")
((${#nodes[@]} > 0)) || die "no node matches BENCH_NODE_SELECTOR $selector"
jq '[.items[] | select(.metadata.labels | has("node-role.kubernetes.io/control-plane"))
    | { node: .metadata.name, address: first(.status.addresses[] | select(.type == "InternalIP") | .address) }]' \
    "$out/nodes.json" >"$out/reflectors.json"
mapfile -t reflectors < <(jq -r '.[].node' "$out/reflectors.json")
((${#reflectors[@]} > 0)) || die "no node labelled node-role.kubernetes.io/control-plane, for the reflectors"
mapfile -t agents < <(printf '%s\n' "${nodes[@]}" | grep -vxF -f <(printf '%s\n' "${reflectors[@]}") || true)
for node in "${nodes[@]}"; do
    bin="$(binary "$node")"
    [[ -x "$bin" ]] || just musl "$(basename "$(dirname "$bin")")" >&2
done

cleanup() { # the bench's state, what a failed reset left included
    # One PID per word.
    # shellcheck disable=SC2046
    kill $(jobs -p) 2>/dev/null || true
    [[ ! -s "$out/pods.tsv" ]] || (reset) || true
    k delete namespace "$ns" --ignore-not-found --wait >/dev/null || true
    [[ -z "$selector" ]] || k delete -f "$out/node-selector.yaml" --ignore-not-found >/dev/null || true
}
trap cleanup EXIT
sed "s|@image@|$BENCH_NODE|" bench/node.yaml >"$out/node.yaml"
if [[ -n "$selector" ]]; then
    sed "s|@labels@|$labels|" bench/node-selector.yaml >"$out/node-selector.yaml"
    k apply -f "$out/node-selector.yaml" >/dev/null
    k create namespace "$ns" --dry-run=client -o yaml | k apply -f - >/dev/null
    # The API server applies a new policy a moment later: no pod starts before a dry run of the node pods comes back
    # held.
    held=no
    # A jq filter.
    # shellcheck disable=SC2016
    holds='. as $got | $want | to_entries | all($got[.key] == .value)'
    for _ in $(seq 30); do
        if k apply --dry-run=server -f "$out/node.yaml" -o json | jq -e --argjson want "$labels" \
            ".items[] | select(.kind == \"DaemonSet\") | .spec.template.spec.nodeSelector // {} | $holds" >/dev/null &&
            k -n "$ns" run held --image="$BENCH_NODE" --restart=Never --dry-run=server -o json |
            jq -e --argjson want "$labels" ".spec.nodeSelector // {} | $holds" >/dev/null; then
            held=yes
            break
        fi
        sleep 1
    done
    [[ "$held" == yes ]] || die "the API server holds no pod of $ns to BENCH_NODE_SELECTOR: $out/node-selector.yaml"
fi
k apply -f "$out/node.yaml" >/dev/null
k -n "$ns" rollout status daemonset/node --timeout=180s >/dev/null
k -n "$ns" get pods -l app=speculaire-bench-node \
    -o jsonpath='{range .items[*]}{.spec.nodeName}{"\t"}{.metadata.name}{"\n"}{end}' >"$out/pods.tsv"

# Rounds interleave the runs, so that a drift of the host or of ghcr.io over the bench weighs on each run alike.
for round in $(seq "$rounds"); do
    for run in "${runs[@]}"; do
        log "$run: round $round of $rounds: reset"
        reset
        case "$run" in
            spegel) install_spegel ;;
            speculaire) install_speculaire ;;
        esac
        measure "$run" "$round"
    done
done
for run in "${runs[@]}"; do
    pool "$run"
done

# results.json: per run, each set's pull seconds, the agent's CPU seconds and peak memory per node, and its gate.
for run in "${runs[@]}"; do
    for set in "${sets[@]}"; do
        jq --arg run "$run" --arg set "$set" '{ ($run): { sets: { ($set): . } } }' "$out/$run/$set.json"
    done
done | jq -s --arg spegel "$SPEGEL_VERSION" --arg speculaire "$(git rev-parse --short HEAD)" \
    --argjson rounds "$rounds" --slurpfile nodes "$out/nodes.json" '
    { rounds: $rounds,
      kubernetes: $nodes[0].items[0].status.nodeInfo.kubeletVersion,
      runtimes: ($nodes[0].items | map(.status.nodeInfo.containerRuntimeVersion) | unique),
      nodes: ($nodes[0].items | length), spegel: $spegel, speculaire: $speculaire,
      runs: (reduce .[] as $part ({}; . * $part)) }' >"$out/results.json"

jq -r --argjson sets "$(printf '%s\n' "${sets[@]}" | jq -R . | jq -s .)" '
    def s: . * 100 | round | tostring | if length < 3 then ("00" + .)[-3:] end | .[:-2] + "." + .[-2:];
    def pulls: "\(.p50 | s) / \(.p95 | s) / \(.max | s)";
    def most: [.[]] | max // null | if . == null then "-" else s end;
    . as $r
    | "### D35 bench: \($r.nodes) nodes, Kubernetes \($r.kubernetes), \($r.runtimes | join(", ")), Spegel v\($r.spegel), speculaire \($r.speculaire)",
      "",
      "Pull seconds, p50 / p95 / max, on the untainted nodes, over \($r.rounds) round\(if $r.rounds > 1 then "s" else "" end):",
      "",
      "| Set | Phase | No mirror | Spegel | speculaire |",
      "|---|---|---|---|---|",
      ($sets[] as $set | ("create", "update") as $phase
        | "| \($set) | \($phase) | \([$r.runs.baseline, $r.runs.spegel, $r.runs.speculaire]
            | map(.sets[$set][$phase] | pulls) | join(" | ")) |"),
      "",
      "Agent CPU seconds per set, the mean of the rounds, and peak memory in MiB over the sets and rounds, on the node with",
      "the most: anon is the agent itself, file the page cache charged to it. The release bar compares anon (D114).",
      "",
      "| Agent | \($sets | join(" | ")) | Peak anon MiB | Peak file MiB |",
      "|---|\($sets | map("---") | join("|"))|---|---|",
      (("spegel", "speculaire") as $run | $r.runs[$run]
        | "| \($run) | \([$sets[] as $set | .sets[$set].cpu_seconds | most] | join(" | "))"
          + " | \([.sets[].memory.anon[] / 1048576] | most) | \([.sets[].memory.file[] / 1048576] | most) |"),
      "",
      "The gate of speculaire per set, both phases, over the nodes: its CreateContainer decisions, and their p99 in ms,",
      "the upper bound of a native histogram bucket.",
      "",
      "| Set | Decisions | Gate p99 ms |",
      "|---|---|---|",
      ($sets[] as $set | $r.runs.speculaire.sets[$set].gate
        | "| \($set) | \(.decisions) | \(.p99_seconds * 1000 | s) |")' \
    "$out/results.json"
