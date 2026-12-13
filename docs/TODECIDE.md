# To decide

Open questions, each with a proposed default. Once a question is answered, record the answer as a decision (`docs/decisions/README.md`) and delete the question.
## Two tests set the time of a warm `just check` (D27, D72)
Measured on 2026-12-13 on an M-series Mac, warm, after touching one test of `crates/mirror`: `just check` takes about 108 s, of which the build takes 3 s (0.3 s of it linking), nextest 29 s and `just fuzz-smoke` 68 s. Two tests set those times. `fuzz/src/smoke.rs`'s `every_target_survives_its_seeds_and_their_variants` runs every target on every seed, prefix and bit flip, one after another, in a debug build: about 60 s on the Mac and 148 s of CI's 343 s `check` job. `apps/speculaire/tests/load.rs`'s `a_small_load_in_zones_gets_its_answers_in_zone_order` takes 17 s and ends every nextest run of the workspace.
Options:
1. One smoke test per target, which nextest runs in parallel; `fuzz/`'s tests built at `opt-level = 1`.
2. Bit flips of the first 64 bytes rather than 256.
3. Keep both tests as they are.
Proposed default: 1, kept if a warm `just check` loses at least 30 s; the load test as it is.
