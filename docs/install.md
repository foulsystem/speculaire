# Install

Spéculaire runs on each node of a kubeadm cluster, as the Helm chart's pods or as a systemd unit; both run the same binary and read the same config. [`quickstart.md`](quickstart.md) tries the chart on kind. [`support.md`](support.md) lists the runtime and Kubernetes minors each release runs on. Once installed, the gate starts in `audit` (D47): [`operations.md` § Before turning on `enforce`](operations.md#before-turning-on-enforce) takes it to `enforce`.

## The node's runtime

Before either install, on every node:

- **NRI** is on and accepts plugins: the agent refuses to start otherwise ([`operations.md` § Startup refusals](operations.md#startup-refusals)).
- **containerd:** `discard_unpacked_layers = false`, which keeps the layers a node serves its peers; the agent refuses to start without it (D86). `config_path` names one directory, such as `/etc/containerd/certs.d`, where `configure` writes the mirror entry. Unset, it is the list `/etc/containerd/certs.d:/etc/docker/certs.d`, which CRI's default pull, through the transfer service, reads as one directory: the agent refuses it unless CRI pulls locally, as under `use_local_image_pull = true` (D270).
- **CRI-O, with the chart:** `auto_reload_registries = true` under `[crio.image]`, in a file of `/etc/crio/crio.conf.d/`, then a restart of CRI-O: the chart's pods cannot run `systemctl reload crio`, and `configure` exits 1 naming the key without it (D201).

## Helm chart

spnngl/charts publishes the chart, which runs the agents and, on the nodes labelled `node-role.kubernetes.io/control-plane`, the reflectors, as two DaemonSets (D213). Install it into a namespace of its own, whose Pod Security level allows the host network and host directories the pods need. Whoever may create pods, add ephemeral containers, `exec` or `attach`, or change the DaemonSets or the ConfigMap there controls every node ([`security.md` § Actors](security.md#actors)): keep those rights to the cluster's admins. `kube-system` works too, but shares them with every other node component (D303).

```sh
kubectl create namespace speculaire
kubectl label namespace speculaire pod-security.kubernetes.io/enforce=privileged
helm install speculaire oci://ghcr.io/spnngl/charts/speculaire --version <chart version> --namespace speculaire \
  --set runtime=<containerd|cri-o> --set-file config.toml=config.toml --set-file config.policy=policy.yaml
```

A chart minor follows a speculaire minor, and its `appVersion` names the speculaire release it runs, pinned by digest. On each node, an init container runs `speculaire configure`, as the unit's step 2 does, and the readiness probe reads `/readyz`, as its step 3 does.

- **`runtime`:** `containerd` or `cri-o`, which picks the node directories the pods mount. A release serves one runtime: on a cluster that runs both, install one release per runtime, split with `nodeSelector`.
- **`config.toml`:** the agent's config, as TOML. Set `reflector.url` and `reflector.members` to the reflectors, or each node pulls from upstream alone; [`examples/quickstart-values.yaml`](examples/quickstart-values.yaml) does it for one control-plane node, and [`configuration.md`](configuration.md) has each setting by task.
- **`config.policy`:** the policy file, [`policy.md`](policy.md).
- **`gate.tolerateAnnotation`:** the annotation key the runtime's NRI validator tolerates, which the chart puts on its own pods; a prefixed key, `<domain>/<name>`. Set it in the runtime before it requires `speculaire` ([`operations.md` § Before turning on `enforce`](operations.md#before-turning-on-enforce), step 3; D302).
- **Identity:** the pods mount kubeadm's `/etc/kubernetes/pki/ca.crt` and `/var/lib/kubelet/pki`. On another layout, point `identity.ca` and `identity.certificate` at paths that `extraVolumes` mounts.

The chart's [README](https://github.com/spnngl/charts/tree/main/charts/speculaire#install) names every value. A live key, the policy included, reaches the agents without a restart, a restart key with `kubectl rollout restart` of both DaemonSets ([`operations.md` § Changing the config and the policy](operations.md#changing-the-config-and-the-policy)).

speculaire's image is `ghcr.io/spnngl/images/speculaire`, which spnngl/images builds, signs and attests (D194). To check one before you run it, add a policy naming its signer to the file `verify.policy` names (D142), such as spnngl/images's own [`containers/speculaire/policy.yaml`](https://github.com/spnngl/images/blob/main/containers/speculaire/policy.yaml) (its build workflow, its provenance and an SBOM; D199), and run `speculaire verify ghcr.io/spnngl/images/speculaire@<digest>` (D156). On a node, the agent applies the same policy to each pull of that image. With the chart, put it in `config.policy`: under `enforce` the agents gate the uninstall hook's pods, which run that image (D212). `ghcr.io/foulsystem/speculaire` holds unsigned `dev-<commit>` images, for development and tests only.

## systemd unit

1. Download the assets of the version's [GitHub release](https://github.com/foulsystem/speculaire/releases) (D252): `speculaire-<version>-<arch>-unknown-linux-musl` for the node's `x86_64` or `aarch64`, `speculaire.service` and `SHA256SUMS`, and check them:

   ```sh
   sha256sum --check --ignore-missing SHA256SUMS
   for asset in speculaire-<version>-<arch>-unknown-linux-musl speculaire.service; do
     gh attestation verify "$asset" --owner foulsystem \
       --signer-workflow foulsystem/speculaire/.github/workflows/release.yml --source-ref refs/tags/v<version>
   done
   ```

   0.2.0 and 0.2.1 were released from `spnngl/speculaire`, before the repository moved (D362): for them, write `spnngl` for `foulsystem` in both options.

   The binary is also the one the signed image `ghcr.io/spnngl/images/speculaire:<version>` runs: `cmp` it with the image's `/usr/bin/speculaire` to tie the two. Install the binary as `/usr/bin/speculaire` (mode 0755) and the unit as `/usr/lib/systemd/system/speculaire.service` (mode 0644), then run `systemctl daemon-reload`. `/etc/speculaire/config.toml` holds your settings; `packaging/config.toml` at the version's tag lists each with its default. Installing touches no runtime config (D55).
2. Run `speculaire configure` as root, with the runtime running. It finds the runtime by its socket (D84), creates the mirror certificates in `/var/lib/speculaire/mirror/`, and adds the mirror entry first in each `hosts.toml` under containerd's `config_path`, creating `_default/hosts.toml` (D82). On CRI-O it writes `/etc/containers/registries.conf.d/99-speculaire.conf`, which copies your entry of each registry in `mirror.registries` and each prefix of your `registries.conf` with the mirror first, and the certificates in `/etc/containers/certs.d/127.0.0.1:7480/`, then runs `systemctl reload crio` (D66, D83). With `auto_reload_registries = true` under `[crio.image]`, CRI-O reads the drop-in when it changes, and `configure` runs no `systemctl` (D201). It prints each file it changes and any registry or directory it leaves alone, and running it again changes nothing. It changes nothing, naming the file, when a `hosts.toml` is not TOML, has a table of yours named like the mirror, a `host` key in another case, or a `[host.""]` as its first host table, which containerd ignores there and would read after the mirror's: remove that table (D82, D101). `--runtime containerd` or `--runtime cri-o` skips the socket probe, for an image build. Then `speculaire check-config` checks the config and the node as the agent will at start, and prints which way the node reloads its registry config, on a `reload:` line.
3. Start `speculaire.service`: `systemctl enable --now speculaire`. The agent checks the node first and refuses to start, naming each file and key, in the cases of [`operations.md` § Startup refusals](operations.md#startup-refusals) (D86). `/readyz` on port 7482 answers 503 until the mirror listens and the gate has registered with the runtime's NRI, and on a reflector until its kubelet certificate exists and the reflector API listens, then 200 (D45, D168). It answers 503 again while the gate registers anew, after a runtime restart.
4. The gate starts in `audit` (D47). [`operations.md` § Before turning on `enforce`](operations.md#before-turning-on-enforce) adds `speculaire` to the runtime's required plugins: containerd's `required_plugins`, CRI-O's `nri_validator_required_plugins`.

## CRI-O

What differs from containerd, under either install:

- `configure` writes a drop-in of `registries.conf.d` and the certificates under `/etc/containers/certs.d/` in place of `hosts.toml` entries, and reloads CRI-O (unit step 2).
- Every pull of a mirrored registry goes through the agent, which fetches from the registry as the node's config says, with the auth file of `global_auth_file` ([`operations.md` § The relay on CRI-O](operations.md#the-relay-on-cri-o)). With the chart, mount that file with `extraVolumes`.
- The NRI keys sit under `[crio.nri]` and `[crio.nri.default_validator]`: `nri_validator_required_plugins` and `nri_validator_tolerate_missing_plugins_annotation`.

## Upgrade

Releases may skip minors, from 0.1.3 on ([`support.md`](support.md)). Upgrade the reflectors (control-plane nodes) first, then the other nodes. A reflector accepts the protocol of every earlier release (D263), and verdicts survive the restart in `/run/speculaire` (D31), so nodes can upgrade one at a time. A setting the new release adds can go in the config before the upgrade: an agent warns about a key it does not know and ignores it (D241).

- **Chart:** it does not order its two DaemonSets, each rolling one node at a time. An upgrade that changes the peer protocol takes two commands: `helm upgrade --reuse-values --wait --set reflector.image.tag=<new> --set reflector.image.digest=<digest>` rolls the reflectors alone, then `helm upgrade --reuse-values --wait --set image.tag=<new> --set image.digest=<digest> --set reflector.image.tag=null --set reflector.image.digest=null` rolls the agents (D212). `<digest>` is the image index's, which the chart README's § Upgrade shows how to read: a tag without it runs whatever the tag names when a node pulls, and the install notes warn of it (D304).
- **Unit:** install the new binary as in step 1, then `systemctl restart speculaire`.

## Removal

To stop using the mirror, run `speculaire unconfigure`. It removes only what `configure` added, keeping every edit of yours, reloads CRI-O as `configure` does, and then deletes the certificates. It stops while the runtime's NRI config requires `speculaire`: remove it from `required_plugins` (containerd) or `nri_validator_required_plugins` (CRI-O) and restart the runtime first, or pass `--force` (D32, D84).

- **Unit:** remove `speculaire` from the runtime's required plugins and restart the runtime. Then run `speculaire unconfigure`, stop and disable `speculaire.service`, and delete `/usr/bin/speculaire` and the unit. The agent deletes its caches as it stops after `unconfigure` (D276). `/etc/speculaire` holds your settings, and `/var/lib/speculaire` and `/run/speculaire` stay empty; delete them too unless you will install again.
- **Chart:** `helm uninstall` first runs `unconfigure` on every node of the release, in a `pre-delete` hook, then deletes the agents (D212). The nodes are then as before the install: no mirror entry, no mirror certificates, no cache of the agent's, no image pinned by the agent (D191, D276); only the empty directories `/var/lib/speculaire` and `/run/speculaire` stay. While a runtime still requires `speculaire`, the uninstall fails and Helm prints `<DaemonSet>: <node>: unconfigure failed:` with the key; the agents keep running, but the nodes already unconfigured pull without the mirror. Remove the key, restart that runtime and uninstall again; or keep Spéculaire with `kubectl rollout restart` of both DaemonSets, whose init container runs `configure` again. Under `gate.mode = "enforce"`, the agents gate the hook's pods: they need a policy for the chart's image, or their namespace exempt (`gate.exempt.namespaces`). `helm uninstall --no-hooks` leaves every node configured.
