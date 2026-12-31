#!/usr/bin/env bash
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# The jobs of `ci.yml` a pull request skips, as a JSON array, from the paths it changes on stdin, one per line (D374,
# D377). A path no pattern names skips nothing but `e2e-daemonset`, which runs on main alone.
set -euo pipefail

binary=false e2e=false rust=false oracle=false
while IFS= read -r path; do
    case "$path" in
    # Run against the binary, which it does not change.
    e2e/*) e2e=true rust=true ;;
    .github/workflows/e2e.yml) e2e=true ;;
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
        LICENSES/* | NOTICE | _typos.toml | deny.toml | renovate.json5 | rustfmt.toml | security-insights.yml | taplo.toml) ;;
    *) binary=true rust=true oracle=true ;;
    esac
done

skip=(e2e-daemonset)
$binary || skip+=(conformance)
$binary || $e2e || skip+=(musl e2e)
$rust || skip+=(coverage)
$oracle || skip+=(oracle)
jq -cn '$ARGS.positional' --args "${skip[@]}"
