# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Ported from foulwaf `conformance/benches/diff.jq` at 8098fad.
# One row of `just bench-micro-diff`'s table (D344), from a gungraun summary (`--save-summary=json`, schema 7): the
# instructions of Callgrind and the bytes and blocks allocated of DHAT, each with its change against the baseline.

# 1234567 as "1,234,567".
def thousands: tostring | until(test("^[0-9]{4}") | not; sub("^(?<a>[0-9]+)(?<b>[0-9]{3})"; "\(.a),\(.b)"));

# The change in percent, signed, to two decimals; "new" without a baseline, gungraun's text when it is not a number,
# as "inf" from 0, which jq's `tonumber` would read as the largest double.
def change:
  if .change == null then "new"
  else .change.diff_pct | (if type == "string" and test("inf") then . else tonumber? // . end) | if type == "number" then
    (. * 100 | round / 100) as $p | if $p == 0 then "0 %" elif $p > 0 then "+\($p) %" else "\($p) %" end
  else . end
  end;

def cells($metrics; $name): $metrics[$name] | "\(.values.new | thousands) | \(change)";

(.profiles[] | select(.tool == "Callgrind") | .data.total.metrics) as $callgrind
| (.profiles[] | select(.tool == "DHAT") | .data.total.metrics) as $dhat
| "| `\(.group)::\(.function_name)\(.id // "" | if . == "" then . else ".\(.)" end)` | \(cells($callgrind; "Ir")) | \(cells($dhat; "TotalBytes")) | \(cells($dhat; "TotalBlocks")) |"
