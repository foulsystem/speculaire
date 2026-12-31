# Spéculaire

[![CI](https://github.com/foulsystem/speculaire/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/foulsystem/speculaire/actions/workflows/ci.yml?query=branch%3Amain)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/foulsystem/speculaire/badge)](https://scorecard.dev/viewer/?uri=github.com/foulsystem/speculaire)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18696/badge)](https://www.bestpractices.dev/projects/18696)
[![Mutants caught](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Ffoulsystem%2Fspeculaire%2Fbadges%2Fmutants.json)](https://github.com/foulsystem/speculaire/actions/workflows/mutants-nightly.yml)
[![License](https://img.shields.io/github/license/foulsystem/speculaire)](LICENSE)

A peer-to-peer container image mirror and supply-chain gate for the CRI runtimes containerd and CRI-O, written in Rust.

> **Status:** releases, on the [GitHub releases](https://github.com/foulsystem/speculaire/releases) page, stay `0.x`, where a minor may rename or remove a setting, a CLI flag or a metric after two minors of warnings (D251): try it in `audit` on a cluster you can rebuild first.

## What it does

- **Shares image layers between nodes,** so each layer is downloaded from the registry about once per cluster. When no node has the content, the runtime pulls from the registry as usual.
- **Shares signatures, attestations and SBOMs** the same way, then verifies them on each node with Sigstore.
- **Blocks containers whose image fails your policy,** through an NRI plugin. It starts in `audit` mode, and only rejects in `enforce`.
- **Uses the control-plane nodes as reflectors.** They know which node holds which content, so there is no DHT.
- **Prewarms** a list of images onto nodes before workloads need them.

It is inspired by [Spegel](https://github.com/spegel-org/spegel), which it is benchmarked against.

## Requirements

- Linux on x86_64 or aarch64
- containerd or CRI-O, and Kubernetes, at a minor [`docs/support.md`](docs/support.md#runtimes) lists, with what each lacks
- a kubeadm cluster
- systemd, or Kubernetes through the [Helm chart](docs/install.md#helm-chart)

## Documentation

- [`docs/quickstart.md`](docs/quickstart.md): a kind cluster whose nodes pull from each other and refuse an unsigned image, in ten minutes.
- [`docs/install.md`](docs/install.md): the chart and the systemd unit, per runtime; upgrades and removal.
- [`docs/configuration.md`](docs/configuration.md): the settings each task needs, with examples.
- [`docs/policy.md`](docs/policy.md): the policy file, with an example of each kind of signer.
- [`docs/operations.md`](docs/operations.md): turning on the gate, break glass, rejection reasons, alerts.
- [`docs/troubleshooting.md`](docs/troubleshooting.md): from a symptom to its cause and fix.
- [`docs/metrics.md`](docs/metrics.md): every metric, with its labels.
- [`docs/security.md`](docs/security.md): what it trusts, and the risks it accepts.
- [`docs/compatibility.md`](docs/compatibility.md): what a release may change, and how a name is deprecated.
- [`docs/support.md`](docs/support.md): which versions get fixes and upgrade to which, the supported runtimes and Kubernetes, and the known limits.
- [`ARCHITECTURE.md`](ARCHITECTURE.md): how it works, and the words it uses.
- [`docs/decisions/`](docs/decisions/README.md): every design choice and its reason.
- [`CONTRIBUTING.md`](CONTRIBUTING.md): reporting a bug and contributing a change.
- [`SECURITY.md`](SECURITY.md): reporting a vulnerability.

## License

[MPL-2.0](LICENSE). The parts ported from other projects stay under their own licenses, which [`NOTICE`](NOTICE) names.
