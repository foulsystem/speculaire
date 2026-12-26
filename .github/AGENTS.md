# .github

Ported from dedens `.github/AGENTS.md` at v0.1.0-131-gfd00747.

- Shared workflows come from `foulsystem/.github`, pinned by commit SHA with a `# main` comment (D315). Third-party actions are pinned by full SHA with a `# vX` comment, and images by digest.
- A tool version carries a `# renovate:` comment. The shared Renovate regex reads only `KEY: "version"` lines, so `taiki-e/install-action` takes `tool@${{ env.TOOL_VERSION }}` from a job `env`. A tool in `build/Containerfile` too keeps the same `depName` in both (D58).
- Every workflow opens with a comment saying what it runs and when, sets `permissions: {}` and grants per job, and has a `concurrency` group that cancels only pull request runs; `alert.yml`'s is its called job's (D381). Every job running steps has `timeout-minutes`; every checkout has `persist-credentials: false`.
- The `main` ruleset requires `ci.yml`'s `required` (D48), `commit-check / Commit Check`, `betterleaks / Secret Scanning` and `dependency-review / Dependency Review` (D339). A new `ci` job joins `required.needs`, whose results it checks; one that some pull requests do not need joins `build/ci-skip.sh` too (D374).
- A job that runs steps starts with the `harden-runner` step, `audit` until its endpoints are known, then `block` (D316).
- `actionlint` and `zizmor` lint these files (`lint.yml`); run both locally before pushing.
- A workflow with a `schedule` joins the list of `alert.yml`, which keeps one issue open per failing scheduled workflow (D314).
