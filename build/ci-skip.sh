#!/usr/bin/env bash
# The jobs of `ci.yml` a pull request skips, as a JSON array, from the paths it changes on stdin, one per line (D374).
# A path no pattern names skips nothing but e2e, which runs on main alone.
set -euo pipefail

binary=false rust=false oracle=false
while IFS= read -r path; do
    case "$path" in
    # `hack` and `msrv` compile it, on main alone it runs.
    e2e/*) rust=true ;;
    # In the workspace, but not in the binary.
    apps/loadgen/* | apps/*/tests/* | crates/log-capture/* | crates/oracle-harness/* | crates/*/benches/* | crates/*/tests/*)
        rust=true oracle=true
        ;;
    oracle/*) oracle=true ;;
    .github/actions/* | .github/workflows/ci.yml | .github/workflows/musl.yml)
        binary=true rust=true oracle=true
        ;;
    # What `check` and `deps (deny)` cover, which always run.
    *.md | .github/* | docs/* | fuzz/* | supply-chain/* | .bestpractices.json | .cargo/mutants.toml | LICENSE | \
        NOTICE | _typos.toml | deny.toml | renovate.json5 | rustfmt.toml | security-insights.yml | taplo.toml) ;;
    *) binary=true rust=true oracle=true ;;
    esac
done

skip=(e2e e2e-daemonset)
$binary || skip+=(musl conformance)
$rust || skip+=(coverage coverage-upload)
$oracle || skip+=(oracle)
jq -cn '$ARGS.positional' --args "${skip[@]}"
