# Node files of earlier releases

The files each release's `configure` wrote on a node (D262), which `crates/runtime/src/wiring/tests/previous.rs` runs
this version's `configure` and `unconfigure` over: the first must change nothing, the second must leave the files as
they were before the release's `configure`.

- `<release>/<node>/before/`: the runtime's registry files of the node image, and the mirror's directory, before.
- `<release>/<node>/after/`: the same files after `speculaire configure --runtime <runtime>` on the default config.
- `<release>/<node>/modes`: the mode of each file.

`<node>` names a runtime and its minor, one per node image of `just e2e-up`: `containerd-2.3`, `containerd-2.4`,
`cri-o-1.37`. The keys are throwaway, made in a container (`.betterleaks.toml`). The files are byte for byte what the
release wrote (`.gitattributes`).

## Recording

Each release adds its directory, recorded once from its published image:

```sh
just node-fixtures <release> containerd-2.3 localhost/speculaire-node:containerd-2.3.8-k1.37
just node-fixtures <release> containerd-2.4 localhost/speculaire-node:containerd-2.4.3-k1.37
just node-fixtures <release> cri-o-1.37 localhost/speculaire-node:crio-1.37.2-k1.37
```

A release's directory is never recorded again: it is what that release left on nodes. A test that fails on it is a
change that breaks an upgrade from it.

`0.1.3` was recorded from
`ghcr.io/spnngl/images/speculaire:0.1.3@sha256:c4ad3b3b72d34b4b592a0cdb7f3e3282752346fcb3efdc477516ac3bb9fde4fb`, the
image `PREVIOUS` in `e2e/src/node.rs` named until 0.2.0. `0.2.0` was recorded from
`ghcr.io/spnngl/images/speculaire:0.2.0@sha256:ee9d28eb850fb7ca8edb45931f06e6fc88533513994e7b2ff241864f7b421850`,
`PREVIOUS` until 0.2.1. `0.2.1` was recorded from
`ghcr.io/spnngl/images/speculaire:0.2.1@sha256:c4572b135633f9314d2e99d7e81b89e4c3c44c751f6b71abed2f7e7ad0aa06b9`.
