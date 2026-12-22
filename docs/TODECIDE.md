# To decide

Open questions, each with a proposed default. Once a question is answered, record the answer as a decision (`docs/decisions/README.md`) and delete the question.

## gungraun on every pull request that touches a hot path

Run instruction counts and allocations, base against head, on pull requests that change the relay, the reflector's lookup or the NRI frame decoder, and show the difference in the step summary. It gates nothing: `just bench` against Spegel stays the gate before a minor (D35).

- **Default:** yes, in a workflow outside `required`, with Valgrind from `ghcr.io/spnngl/images/valgrind`, as foulwaf's D112 does.
- **Prerequisite:** gungraun benches. The Divan benches of D104 do not run under it, so each hot path needs a second bench file.
- **Amends:** D33, D35.
