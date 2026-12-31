# Contributing

## Reporting a bug or asking for a feature

Open a [GitHub issue](https://github.com/foulsystem/speculaire/issues), which keeps every report and its answer public. For a bug, include the version or commit, the runtime (containerd or CRI-O) and its version, the configuration, and the steps that trigger it. [`docs/troubleshooting.md`](docs/troubleshooting.md) goes from a symptom to its cause.

A vulnerability is reported privately instead, as [`SECURITY.md`](SECURITY.md) says, which also says what counts as one.

## Contributing a change

Changes reach `main` through pull requests only. Before you open one:

- Read [`ARCHITECTURE.md`](ARCHITECTURE.md) and the decisions the change touches, through their index, [`docs/decisions/README.md`](docs/decisions/README.md). A change that makes or changes a choice records it there, in the same pull request.
- Follow the rules of [`AGENTS.md`](AGENTS.md): they bind every contributor, agent or human.
- Add tests with every change of behaviour: a test that fails without the change and passes with it. A parser of outside data gets a fuzz target. CI requires 80 % line coverage.
- Run `just check`, the check CI requires of every change. On macOS, `just dev check` runs it in the Linux dev image.
- Write commit subjects as [Conventional Commits](https://www.conventionalcommits.org/) (`type(scope)!: description`); CI checks them.

By contributing, you agree that your contribution is licensed under [MPL-2.0](LICENSE), the project's license. A new source file starts with its notice, which `just license-headers` checks (D398).
