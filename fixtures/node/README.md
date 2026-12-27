# Node files of earlier releases

The files each release's `configure` wrote on a node (D262), which `crates/runtime/src/wiring/tests/previous.rs` runs
this version's `configure` and `unconfigure` over: the first must change nothing, the second must leave the files as
they were before the release's `configure`.

- `<release>/<node>/before/`: the runtime's registry files of the node image, and the mirror's directory, before.
- `<release>/<node>/after/`: the same files after `speculaire configure --runtime <runtime>` on the default config.
- `<release>/<node>/modes`: the mode of each file.

`<node>` names a runtime and its minor: `containerd-2.3`, `containerd-2.4`, `cri-o-1.37`. The keys are throwaway, made in a container (`.betterleaks.toml`). The files are byte for byte what the
release wrote (`.gitattributes`).

## Recording

Each release adds its directory, recorded once from its published image, one `<node>` at a time, in the node image
`just e2e-up <runtime> <minor>` built (`localhost/speculaire-node:<runtime>-<version>-k<kubernetes>`):

```sh
just node-fixtures <release> <node> localhost/speculaire-node:<runtime>-<version>-k<kubernetes>
```

A release's directory is never recorded again: it is what that release left on nodes. A test that fails on it is a
change that breaks an upgrade from it.

Recorded from:

- `0.1.3`: `ghcr.io/spnngl/images/speculaire:0.1.3@sha256:c4ad3b3b72d34b4b592a0cdb7f3e3282752346fcb3efdc477516ac3bb9fde4fb`
- `0.2.0`: `ghcr.io/spnngl/images/speculaire:0.2.0@sha256:ee9d28eb850fb7ca8edb45931f06e6fc88533513994e7b2ff241864f7b421850`
- `0.2.1`: `ghcr.io/spnngl/images/speculaire:0.2.1@sha256:c4572b135633f9314d2e99d7e81b89e4c3c44c751f6b71abed2f7e7ad0aa06b9`
- `0.3.0`: `ghcr.io/spnngl/images/speculaire:0.3.0@sha256:31d223fb6bc107fe055937bfb0ec463d25b4b7103423c801802d7362db81d17c`
- `0.3.1`: `ghcr.io/spnngl/images/speculaire:0.3.1@sha256:57666c97b8e82f625e4c2b95584d5bc661c750c64560c119fca5f50584614242`
- `0.3.2`: `ghcr.io/spnngl/images/speculaire:0.3.2@sha256:32fca97aa5dcbd643b8e421fc0f6a949c36273fcfc8a92ca381fec99549d0c50`
- `0.3.3`: `ghcr.io/spnngl/images/speculaire:0.3.3@sha256:2eef5101401b867ff92859f9b61b4966c7a27e6fb12ac53b2a43f843696d5897`
- `0.3.4`: `ghcr.io/spnngl/images/speculaire:0.3.4@sha256:f4c4ee646a0aa7b0ce042c10507323ebdbf12613095e236c2f0df67d9ca22483`
