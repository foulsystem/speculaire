# Operations

For admins running speculaire on a node, once [`install.md`](install.md) has installed it. Every setting is listed with its default in [`packaging/config.toml`](../packaging/config.toml) (D30), explained by task in [`configuration.md`](configuration.md), the policy file in [`policy.md`](policy.md), and every metric in [`docs/metrics.md`](metrics.md) (D34). Each rejection reason and each alert is listed here; a change that adds one updates this file. To go from a symptom to its cause, start at [`troubleshooting.md`](troubleshooting.md).

## Ports and limits

To move the mirror off port 7480, set `mirror.address` to another loopback `ip:port`, run `speculaire configure` again, then restart the agent (D56). `configure` rewrites its own entries to the new address wherever they are, and remakes the certificates when the IP changed.

At `log.filter = "info"`, the agent logs the address each listener got as it opens, in an `address` field: `status listener open`, `mirror open`, `reflector open` and `peer API open`. Port 0 in `metrics.address`, `mirror.address`, `reflector.listen` or `peer.address` takes a port the kernel picks, which that line names; the tests listen this way. The reflectors are told the peer address as set, port 0 included, so other nodes cannot reach a peer API on port 0. The runtime reaches the mirror only on the port `configure` wrote.

At start the agent raises its soft open-file limit to its hard limit and logs both, `open-file limit` or `open-file soft limit raised to the hard limit`; outside the unit, set the hard limit where the agent starts. It also makes the directory of `verify.cache` 0700, creating it or narrowing a wider mode, and logs what it changed (D204).

## Changing the config and the policy

The agent reads `config.toml`, `policy.yaml` and a pinned `trusted_root.json` again when one changes, within `config.poll_interval` (10 s), and keeps the previous ones when the new ones are invalid (D30, D154). A restart key, marked `Restart` in `packaging/config.toml`, keeps its running value: the agent warns `config reload: this key changes only on restart; the running value stays`, naming it in `key`, until it restarts (D47). A key it does not know, a newer release's or a misspelt one, it ignores and warns `config key unknown to this version, ignored`, naming it in `key`; `speculaire check-config` refuses it (D241). A new policy or trust root serves the previous verdicts as stale while each image is verified again (D21).

- **Unit:** edit the files in `/etc/speculaire`. `systemctl reload speculaire` reads them at once; restart the unit for a restart key.
- **Chart, `config.source: host`:** the pods read the node's `/etc/speculaire`, read-only: edit the node's files, as for the unit. Restart a node's pod for a restart key.
- **Chart, `config.source: configMap`, the default:** set `config.toml`, `config.policy` and `config.trustedRoot` and run `helm upgrade`, or edit the release's ConfigMap with `kubectl edit configmap <release>`; a later `helm upgrade` sets the ConfigMap from the release's values again, with `--force-conflicts`, as the edit took those fields. No pod restarts. The kubelet writes the new files into each pod at its next sync of that pod, every minute plus up to 30 s, so the agents read them within 100 s (D210). Any change of a pod, such as `kubectl annotate pods --all --overwrite --namespace <namespace> speculaire/synced="$(date +%s)"`, has its kubelet write them at once. For a restart key, run `kubectl rollout restart daemonset/<release>-agent`, and `daemonset/<release>-reflector` for the reflectors (D210).

## The relay on CRI-O

On CRI-O every pull of a mirrored registry goes through the agent, which fetches from the registry as the node's own config says (`registries.conf`, its drop-ins, `certs.d`, the credential files; the auth file is the one `[crio.image] global_auth_file` names, read from CRI-O) and keeps each blob in `blob_cache.directory`, bounded by `blob_cache.max_size` (D66, D67, D88, D89). An edit of that config, or of containerd's `config.toml` and `hosts.toml` files, shows within `config.poll_interval` (10 s), with no signal; SIGHUP reads it at once (D91).

- A pull that fails with the agent down succeeds on kubelet's retry, straight from the registry.
- An image that needs a pod pull secret is pulled by CRI-O itself: the mirror answers 404 to its manifest.
- A registry that limits the node reaches CRI-O as a 429 with the registry's `Retry-After`, which CRI-O waits out up to 5 times; one that fails, by a 5xx, a broken body or no answer, as a 502. Each is a warning, `upstream limits the relay: CRI-O gets a 429` or `upstream failed the relay: CRI-O gets a 502`, naming the host, the status or failure, the image and the reference, and `speculaire_mirror_requests_total{result="refused"}` counts it (D129). A 429 is the registry's limit on the node's address: add registry credentials, or a pull-through cache.
- A registry whose `registries.conf` prefix has a port is not mirrored: `configure` lists it as left alone, and CRI-O pulls it directly (D88).
- `a registry does not answer the relay` (warning) names a failure to reach every endpoint of a source; `speculaire_mirror_requests_total{result="error"}` counts the requests the relay could not answer, and the agent stops at startup, naming the directory, when it cannot open `blob_cache.directory`.
- A credential that lives in a credential helper is not used (D80, D89): the registry is asked anonymously, and the first such request after each read of the registry config warns, naming the helper.
- A registry config that does not parse (`registry config reload failed`, one error naming the file, the line and the column) leaves the previous one in use and does not make the agent unready; fix the file, and the next poll reads it (D91).
- A credential, certificate or key file that cannot be used (`registry config reloaded with a file left out`, one error per file, naming it and the line and column) does not fail the config: the registries that need it are asked anonymously or without a client certificate, until the file is fixed and the next poll reads it (D92).

## Before turning on `enforce`

1. Run `gate.mode = "audit"` until `speculaire_gate_total{mode="audit"}` shows no `rejected`, `unverifiable` or `unmatched` results you did not expect. A `subjectRegExp` or `issuerRegExp` must match the whole SAN or issuer, where cosign and policy-controller accept a part of it (D136): in a policy ported from them, write `https://github.com/myorg/.*`, not `https://github.com/myorg/`.
2. Exempt images that must run without a signature with `gate.exempt` (D18). An exemption needs a running agent; while the agent is stopped, only the toleration annotation of step 3 lets a pod start.
3. Pick a toleration annotation for the static control-plane pods. Set it in the runtime's validator section, and add that annotation, set to `"true"`, to each static pod manifest. Without it, a stopped agent keeps the control plane from restarting (`containerd/nri` `plugins/default-validator/default-validator.go:53-65`). With the chart, use the key of its `gate.tolerateAnnotation`, which it puts on its own pods, so a rebooted node starts the agent first (D44). Pick a prefixed key, `<domain>/<name>`: NRI also reads `<key>/pod` and `<key>/container.<name>` (`containerd/nri` v0.12.5 `pkg/plugin/annotations.go:40-59`), which a prefix makes invalid annotation keys; the chart refuses an unprefixed one (D302). Other pods, the CNI's included, need no annotation: they start once the agent is ready (D209).
   - containerd: `tolerate_missing_plugins_annotation` under `[plugins.'io.containerd.nri.v1.nri'.default_validator]`.
   - CRI-O: `nri_validator_tolerate_missing_plugins_annotation` under `[crio.nri.default_validator]`, in a file of `/etc/crio/crio.conf.d/`.

   Any pod that carries the annotation starts ungated while the agent is down, so limit who may set it. The chart ships a ValidatingAdmissionPolicy that allows it only in the release namespace and `admissionPolicy.namespaces`, `kube-system` by default (D260). Under the unit, apply your own, such as this one, which allows it only in `kube-system`, where the static pods' mirror pods live; replace the key with yours:

   ```yaml
   apiVersion: admissionregistration.k8s.io/v1
   kind: ValidatingAdmissionPolicy
   metadata:
     name: speculaire-tolerate-annotation
   spec:
     failurePolicy: Fail
     matchConstraints:
       namespaceSelector:
         matchExpressions:
           - {key: kubernetes.io/metadata.name, operator: NotIn, values: [kube-system]}
       resourceRules:
         - {apiGroups: [""], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [pods]}
     variables:
       # The key, and the keys NRI reads below it: <key>/pod and <key>/container.<name>.
       - name: keys
         expression: "object.metadata.?annotations.orValue({}).filter(k, k == 'speculaire.spnngl.github.io/tolerate-missing-plugins' || k.startsWith('speculaire.spnngl.github.io/tolerate-missing-plugins/'))"
       - name: old
         expression: "request.operation == 'UPDATE' ? oldObject.metadata.?annotations.orValue({}) : {}"
     validations:
       # An update that keeps each value passes: a pod admitted before the policy can still lose its finalizers.
       - expression: "variables.keys.all(k, k in variables.old && variables.old[k] == object.metadata.annotations[k])"
         message: only pods in kube-system may set the tolerate annotation
         reason: Forbidden
   ---
   apiVersion: admissionregistration.k8s.io/v1
   kind: ValidatingAdmissionPolicyBinding
   metadata:
     name: speculaire-tolerate-annotation
   spec:
     policyName: speculaire-tolerate-annotation
     validationActions: [Deny]
   ```
4. On every node, `speculaire check-config` exits 0; in CI, `speculaire check-config --no-node` checks the files without a node (D248). It exits 1, with the startup refusals below and each file that lacks what `configure` makes, when a `hosts.toml` lacks the mirror entry, so `configure` has not run there or an edit removed it (D55, D82), or when a certificate is missing, expires within 30 days or is not for `mirror.address`. On CRI-O it exits 1 when a later drop-in overrides speculaire's entry for a registry, or the admin changed their entry since `configure`; run `configure` again (D66).
5. Turn on fail-closed in the same section, then restart the runtime (D64):
   - containerd: `enable = true` and `required_plugins = ["speculaire"]`, then `systemctl restart containerd`.
   - CRI-O: `nri_enable_default_validator = true` and `nri_validator_required_plugins = ["speculaire"]`, then `systemctl restart crio`.

## Startup refusals

`speculaire agent` stops before it serves, and `speculaire check-config` exits 1, with one line per problem: `<file or socket>: <message>` (D86). Each message names the key. The last two rows come from `agent` only, which listens and opens the blob cache where `check-config` does not. Restart the runtime after changing its config.

A policy file that does not parse stops both before any runtime check, with one line: `the policy file <path>: document <n>, <field>: <message>`, or the line and column of a YAML error. A field outside D142's subset, such as `keyless.url` or `key.kms`, is refused rather than ignored; `packaging/policy.yaml` shows the fields accepted. Without the file, no policy matches and `gate.unmatched` decides (D23).

A running agent reads the policy file and a pinned trust root again on SIGHUP and when they change. One that does not parse logs `the policy file reload failed; the previous one stays in use` (or `the pinned trust root reload failed`) with the same line, and the previous one serves. A change logs `the policies or the trust root changed: verifying again`: each image keeps its previous verdict, marked stale, for up to `verify.stale_max`, until it is verified again under `trigger="reverify"` (D154). The roots of running containers go first; a runtime that does not answer the CRI logs `the running containers are unknown: verifying again in no set order` (D155).

| Message | Meaning | Action |
|---|---|---|
| `cannot connect to <socket>` / `<socket> did not answer ...` | The runtime does not answer the CRI `Version` call within 5 s | Start the runtime, or set `runtime.containerd_socket` or `runtime.crio_socket` |
| no runtime socket answers, or both | Neither or both runtimes run (D64) | Run one runtime, or point the keys at the right sockets |
| `answers as "<name>", not <runtime>` | The socket belongs to the other runtime | Fix `[runtime]` |
| `<runtime> <version> is older than <floor>` | The runtime is below the oldest minor [`support.md`](support.md#runtimes) lists (D86, D266) | Upgrade it |
| `reports the version "<text>", which is no release` | The version is not `major.minor.patch` | Report it: the agent cannot tell what it runs on |
| `` `discard_unpacked_layers = true` `` | containerd deletes the layers it unpacked, so the node cannot serve them (D15) | Set it to `false` in `[plugins.'io.containerd.cri.v1.images']` (`[plugins.'io.containerd.grpc.v1.cri'.containerd]` in a config of version 2) |
| `` `config_path` is not set `` | containerd reads no `hosts.toml`: `mirrors` is in use (D14) | Set `config_path = "/etc/containerd/certs.d"` under `[plugins.'io.containerd.cri.v1.images'.registry]`, and move `mirrors` to `hosts.toml` files |
| `` `config_path` of [...] is the list `` | CRI pulls through the transfer service, which reads the list, containerd's default, as one directory, so no pull reaches the mirror (D270) | Set `config_path = "/etc/containerd/certs.d"` under `[plugins.'io.containerd.cri.v1.images'.registry]` |
| `does not export the settings of the CRI image service` | containerd 2.4's `io.containerd.cri.v1.images` is disabled or failed to start | Fix containerd's own logs first |
| `` `disable = true` ``, `` `disable_connections = true` `` or `io.containerd.nri.v1.nri is in disabled_plugins` | containerd's NRI is off or closed to plugins that start on their own (D54) | Set the key to `false`, or remove the plugin from `disabled_plugins` |
| `` `enable_nri = false` `` or `` `nri_disable_connections = true` `` | CRI-O's NRI is off or closed (D54, D64) | Set `enable_nri = true` and `nri_disable_connections = false` under `[crio.nri]` |
| `` `gate.wait = <wait> s` is not below half of `<key> = <timeout>` `` | The runtime could give up on the gate's answer, and fail the container, before the gate answers (D41, D64). The key is containerd's `plugin_request_timeout` (config and imports) or CRI-O's `nri_plugin_request_timeout`; unset or zero, it is NRI's 2 s | Lower `gate.wait`, or raise the key under `[plugins.'io.containerd.nri.v1.nri']` or `[crio.nri]` and restart the runtime |
| `CRI-O's inspect API answered ...` | `GET /config` on `crio.sock` failed | Check CRI-O |
| `cannot read containerd's config` | `config.toml` or an import is not valid | Fix the file named |
| `the registry section is invalid: ...` | containerd would refuse its registry section | Fix the section in the file named |
| `<mirror.directory>/<file>: is missing: run `speculaire configure`` (also: expires within 30 days, not for `mirror.address`, not issued by the CA, not a certificate followed by a key) | The mirror's certificates are absent or no longer fit (D55) | Run `speculaire configure` |
| `99-speculaire.conf: is missing` | CRI-O pulls do not go through the mirror (D66) | Run `speculaire configure` |
| `mirror.address` is not loopback | The mirror would listen beyond the node (D56) | Use a loopback address |
| `listening on mirror.address ...` (also `metrics.address`) | Another process holds the address | Free it or change the address (D56) |
| `opening the blob cache <directory>` | On CRI-O, the agent cannot create or read `blob_cache.directory` (D67) | Fix the directory or `blob_cache.directory` |
| `opening the artifact store <directory>` | The agent cannot create or read `artifacts.directory` (D121) | Fix the directory or `artifacts.directory` |

## Break glass: containers do not start

Work through these steps in order, and stop at the first one that helps.

1. **The gate rejects images it should allow.** Set `gate.mode = "audit"` and run `systemctl reload speculaire`. The mode reloads live (D30): the agent registers with NRI again, which reads its failure policy only then (D198), and pods start on kubelet's next retry.
2. **The agent is down.** The runtime's validator rejects every container: `required plugin "speculaire" not present`. The one exception is the first container created after the agent goes, if its pod already runs: it starts ungated, as the runtime logs `closing plugin 50-speculaire, failed to handle CreateContainer request` (CRI-O before 1.38, whose NRI is before v0.12.5; containerd from 2.3.8 and 2.4.3 and CRI-O from 1.38 reject it too, D180, D254). Run `systemctl restart speculaire`. If it does not start, run `speculaire check-config` and read `journalctl -u speculaire`: both give the refusals of "Startup refusals".
3. **The agent cannot be started.** Remove `speculaire` from `required_plugins` and run `systemctl restart containerd`; on CRI-O, from `nri_validator_required_plugins`, then `systemctl restart crio`. Running containers survive a runtime restart. New containers then start ungated.

## Rejection reasons

Shown in `kubectl describe pod` under `CreateContainerError`. One more comes from NRI, not the gate: `plugin 50-speculaire failed to handle CreateContainer request: <cause>`, on containerd from 2.3.8 and 2.4.3 and CRI-O from 1.38 under `enforce`, when the agent did not answer within NRI's request timeout, 2 s by default, or its connection closed mid-call. The agent asked NRI to reject then rather than start the container ungated; CRI-O before 1.38 starts it (D198, D254). kubelet retries once the agent registers again; if it persists, read `journalctl -u speculaire` for a stalled or restarting agent. On a node, `speculaire verify <name>@<digest>` gives an image's verdict in these words, then each matched policy, authority, attestation and SBOM check with its result and reason; `--json` gives the same as one object. It asks upstream through the runtime's registry config, never a peer, and exits 0 when the image is allowed, 1 when not, 2 when the config cannot be used (D156).

The image of a Kubernetes `image` volume is held to the same policies and exemptions as a container's own. When it is what refuses the container, the reason starts with `image volume <names>: `, the names being those the policies were matched on (D390).

| Reason | Meaning | Action |
|---|---|---|
| `verification pending` | The verdict was not ready within `gate.wait`, CRI-O listed no image of that ID within it, or the gate held 256 requests already (D22, D172) | None; kubelet retries. Investigate if it persists |
| `rejected: image identity mismatch` | On containerd 2.3, the image the name annotation resolves to is not the one the container's snapshot rests on (D15, D170, D242) | Check for a retag between pull and create |
| `unverifiable: image name not in containerd's image store` | On containerd 2.3, neither the agent's copy of the `k8s.io` image store nor containerd, asked for it, has an image of the container's name, or containerd did not answer (D170, D355) | Check `ctr -n k8s.io images ls` for the name, and the agent's debug log |
| `unverifiable: image layers cannot be read` | On containerd 2.3, the image's index, manifest or config is missing from containerd's content store, unreadable, or has no image for the node's platform (D170) | Check the agent's debug log; pull the image again |
| `unverifiable: container snapshot cannot be read` | On containerd 2.3, the container's snapshot is not in the snapshotter of the pod's runtime handler as `config.toml` names it, or the `Stat` failed (D170, D171) | Check the handler's `snapshotter` in `config.toml` and the agent's debug log |
| `unverifiable: image ID is not a config digest` | On CRI-O, no manifest CRI-O lists for the image has the image ID as its config digest, or the node holds none of them to read it from (D65, D172) | Check `crictl images --digests` for the image; with `insecure_allow_unpredictable_image_contents` CRI-O's image IDs are no config digests |
| `unverifiable: no image identity in the request` | On containerd 2.4, `CreateContainer` named no image name or digest, on containerd 2.3 no parsable `io.kubernetes.cri.image-name`, or on CRI-O no `io.kubernetes.cri-o.ImageRef` (D169, D170) | Report it: a runtime that sends none is not supported |
| `unverifiable: image volume without an image identity` | The mount of an `image` volume leads to no image of the runtime's store: on CRI-O, an OCI artifact that is no image, or a `subPath` when the agent runs in a pod, which does not see the node's mounts (D390) | Mount the whole image, or exempt the pod's namespace; at `log.filter = "debug"` the agent says what it could not read |
| `unmatched` | No policy matches the image, and `gate.unmatched = "deny"` (D23) | Add a policy, or exempt the image |
| `rejected: <detail>` | A signature, attestation or SBOM check failed (D20) | Fix the image; the verdict is final for this policy and trust root |
| `rejected: attestation <predicateType> missing (.att tags are not supported)` | No bundle naming the image signs an in-toto statement of that predicate type, compared exactly; one that exists only as a `.att` tag is not read (D43, D149) | Attest again with a current cosign or `actions/attest`, which attach a bundle as a referrer |
| `rejected: attestation <predicateType>: <reason>` | A bundle attests that predicate type, but fails as a signature would, with one of the `signature invalid`, `certificate issuer` or `identity mismatch` reasons below (D149) | As for that reason |
| `rejected: no signature` | No Sigstore bundle names the image as its subject, and no `.sig` is stored for it (D145, D147) | Sign the image with cosign v3, which attaches a bundle as a referrer |
| `rejected: signature invalid: <cause>` | A bundle names the image but does not verify against the trust root: altered, without a transparency-log entry, or bound to another digest (D142, D145) | Sign the image again |
| `rejected: signature invalid: the .sig signs <digest>, not this image` | A `.sig` is stored for the image, but its simple signing payload names another image: a peer or a registry served another image's `.sig` (D147) | Sign the image itself; check which node or registry serves that `.sig` |
| `rejected: signature invalid: the .sig has no SET (annotation dev.sigstore.cosign/bundle)` | A `.sig` names the image but was never logged, as `cosign sign --tlog-upload=false` makes (D142, D147) | Sign again with the transparency log, or with cosign v3 |
| `rejected: identity mismatch: signed by <SAN> (issuer <issuer>)` | A bundle verifies, but its signer matches none of the authority's identities; `by a key` when a key signed it for a keyless authority, or another key (D136, D145) | Add that identity to the policy, or sign with the expected identity |
| `rejected: certificate issuer <DN> is unknown to the trust root` | Another Sigstore instance signed the bundle, such as GitHub's private one for private repositories (D43, D145) | Sign or attest on public-good Sigstore |
| `rejected: signature over sbom.max_size: <n> bytes` | A bundle's manifest lists it above `sbom.max_size`, so discovery left it out (D150) | Raise `sbom.max_size`, or attest a smaller SBOM |
| `rejected: SBOM missing` | The policy requires an SBOM, and no bundle attests one (`https://spdx.dev/Document`, `/v2.3` or `https://cyclonedx.org/bom`) nor does a BuildKit attestation manifest of the index hold one; a `.sbom` tag is not read (D12, D150) | Attest an SBOM with `cosign attest` or `actions/attest-sbom`, or build with `docker buildx --sbom=true` and sign the index |
| `rejected: SBOM unsigned: <reason>` | An SBOM exists, but its attestation, or the index holding the BuildKit one, fails the authorities' signers with that signature reason (D12, D49, D150) | As for that reason; sign the index for a BuildKit SBOM |
| `rejected: SBOM over sbom.max_size: <n> bytes` | The SBOM's manifest lists it above `sbom.max_size`, so discovery left it out (D150) | Raise `sbom.max_size`, or attest a smaller SBOM |
| `rejected: SBOM unparsable: <where>` | The SBOM is not SPDX 2.3 JSON or CycloneDX 1.4 or later JSON, as its predicate type says (D12, D150) | Generate it again with a current syft, Trivy or BuildKit |
| `rejected: SBOM without packages` | The SBOM lists no package but the image it describes: its generator found nothing (D12, D150) | Check the generator's scope; scan the image, not an empty directory |
| `unverifiable: trust root: <cause>` | The node holds no trust root: TUF and its cache both failed, as once the metadata held has expired (D388), or its cache held none at start and the first refresh is still running (D143, D371) | Check that the node reaches `verify.tuf_url`; it is retried automatically |
| `unverifiable: <detail>` | Artifacts or the trust root could not be obtained (D17, D20); `artifacts unreachable` when no peer nor upstream served them, or an upstream request failed mid-discovery (D322), or when upstream was asked once more before a rejection (D382) | Check upstream reachability and credentials; at `log.filter = "info"`, `upstream does not answer for artifacts` names the request and the network error (D207). It is retried 10 s later, then after twice the wait each time, up to 5 min (D151) |
| `unverifiable: upstream rate limited: <host>` | The registry answered `429`, or `503` with `Retry-After`; discovery to that host pauses, for every image, until its `Retry-After`, at most 1 h, and resumes by itself. The journal says it at `info` as `verdict of <digest> under <policies>: unverifiable: upstream rate limited: <host>`, and as `discovery of <digest>: …` for an image no policy matches (D38, D128, D151) | Add registry credentials, or wait |

An image rejected for a signature, an attestation or an SBOM it does have may hold more artifacts than a node keeps (D379). Its agent then logs one of these warnings, with the image or the artifact: `the discovery of a root stopped at its caps`, `an index has too many attestation manifests`, `an artifact has too many layers`. Remove the artifacts the image does not need; when their size is the cause, raising `sbom.max_size` raises the bound with it.

A signed image can also stay rejected after a disk fault, in rare cases, when its names match two policies or more (D323). The agent's journal then has the warning `a blob that no longer matches its digest is deleted` before the rejection. Restart the agent: it asks every repository of the image again. Check the disk too.

## Reflector refusals

A reflector ends an agent's `Announce` stream with a `Refused` frame naming the reason (D105), and counts it in `speculaire_reflector_announce_rejected_total{reason}`; its `warn` log names the node and the cause (D97). The agent tries again after a backoff that grows to a minute (D275), and is refused again until the cause is fixed.

| Reason | Meaning | Action |
|---|---|---|
| `identity` | The `Hello` names another node than the TLS certificate's (D16) | Find the node: a bug, or a node forging announcements |
| `version` | The agent speaks a protocol version the reflector does not accept: below the floor, 2, or above the reflector's own (D263) | Upgrade the reflectors first |
| `address` | The peer address is not an IP literal with a port | Report a bug |
| `size` | A frame's length is over 64 KiB, 19 times the largest an agent sends (D372) | Report a bug |
| `digests` | The node announces more than 100k digests | Prune the node's images, or report it if it holds that many legitimately |
| `malformed` | A frame does not decode, or holds a message the protocol does not allow there, such as a second `Hello`, a string that is not a digest, or a zone that is not a label value | Report a bug |

## Prewarm

A reflector resolves each `prewarm.images` entry through the node's *registry config*, sends it to the seeds, then releases it in rounds (D185, D186). Each zone gets its own `prewarm.seeds` seeds and rounds, the agents without a zone one more, so each image is pulled from upstream `prewarm.seeds` times per zone: 6 with 3 zones and the default 2 (D220). `speculaire_reflector_prewarm_waves_total{cause}` counts the waves started, and `speculaire_reflector_prewarm_sent_total{stage}` the `Prewarm`s queued.

- **A round timed out** (`speculaire_reflector_prewarm_rounds_total{release="timeout"}`): some agent sent the image did not announce every layer of one platform manifest within `prewarm.seed_timeout`, and the next round went out anyway. Check that agent's pull: a seed that cannot reach upstream, or a node whose platform the image lacks.
- **A resolution failed** (`speculaire_reflector_prewarm_resolve_failures_total`): the reflector could not fetch the image's manifests from upstream, and tries again, waiting up to 5 min; the warning log `cannot resolve a prewarm.images entry` names the reference and the error. Check the reference and the control-plane node's registry config and credentials.
- **A pin failed** (warning logs `a prewarmed image stays unpinned`, `an image no list names stays pinned`): on containerd, the agent could not set or take off the pin of an image it prewarmed, so the kubelet may free an unpinned one, and keeps a pinned one until the next list change tries again. The log names the image and containerd's error. `crictl images --pinned` shows the pins; those the agent made carry the label `speculaire.prewarm=pinned`, which `speculaire unconfigure` takes off (D191).

## Tags from peers

A pull by tag asks the peers whose runtime lists that tag before upstream (D123). The mirror serves the peer's manifest, as one the node holds, only when upstream gives the node that tag or digest with the node's own credentials, checked by a `HEAD` at most every 5 min; else it answers 404 and the runtime asks upstream with the pod's pull secret (D298). The `HEAD` goes out beside the request to peers, and the answer waits for both (D310). On a cluster where every pod creator may pull every image, `mirror.check_access = false` turns the check off live, logged at `info` ([`security.md`](security.md)). So a tag resolves from peers while upstream is down only if the node checked it within the last 5 min or found it open at its last check. `speculaire_mirror_clearances_total{result}` counts the checks; a rising `closed` is pods asking for an image the node cannot pull without a secret. The peer's manifest is served only when its digest is the one upstream's `HEAD` names in `Docker-Content-Digest`; another, a tag moved upstream or a peer that lies, or none, is a 404 and the runtime resolves the tag upstream, logged at `info` and counted by `speculaire_tag_unconfirmed_total{reason}` (D331). With `mirror.check_access = false` no `HEAD` is sent: a peer can name any image for a tag, and a tag moved upstream keeps resolving to the image peers hold ([`security.md`](security.md)). To resolve every tag upstream, set `mirror.resolve_tags = false` and reload: the next tag request answers 404 and the runtime asks upstream. No restart and no `configure` is needed; containerd's `hosts.toml` keeps `resolve`. `speculaire_tag_lookups_total{result}` counts the tags peers resolved (`peer`) and missed (`miss`). On containerd, a node configured by an earlier release sends the mirror no tag until `speculaire configure` runs again and adds `resolve` to its `hosts.toml` entry (D82).

## Blobs from peers on containerd

The mirror answers a blob from peers as soon as one answers, and streams its bytes as they come, holding back the last chunk until the whole matches its digest (D244). containerd checks the digest again as it commits the blob.

- `no peer sent the blob right after its head was sent: the pull goes upstream` (warning) names a blob whose peers failed or sent wrong bytes, and the mirror sends that blob upstream for 60 s. containerd reads the rest of a blob cut short from upstream; a wrong blob, which containerd refuses, fails the pull, and kubelet's retry goes upstream or to other peers.

## Logs and audit

- `journalctl -u speculaire` shows the agent's logs, at `warn` and above by default. Change `log.filter` (`EnvFilter` syntax) and reload to see more (D37).
- At `log.filter = "debug"` (or `speculaire_mirror=debug,speculaire_reflect=debug`), set `log.timings = true` and reload to log each span as it closes, as JSON on stderr with `time.busy` and `time.idle`. Turn it off once read: each request writes a line. The spans, with their fields (D116, D232):
  - `mirror request` (`kind`, `digest`, `source`, `result`) closes at the body's last byte; within it, `lookup` (`digest`) and `peer fetch` (`peer`, `rank`, `result`) at the attempt's end. On the node asked, `peer request` (`digest`, `status`) closes once the answer's head is ready, linked to that `peer fetch` when both export spans (D234).
  - `reflector connection` (`peer`, `node`) on a reflector, and `reflector stream` (`node`, `address`) on an agent, close at the connection's end.
  - `nri connection` (`socket`); within it, `gate request` (`namespace`, `pod`, `container`, `path`, `result`) for each container creation that waits for its verdict.
  - `verification` (`image`) per root, and within it `key verification` (`policies`) per key, which logs its outcome as it ends; `discovery` (`root`, `again`); `store collection` (`listed`).
  - `prewarm pull` (`image`), and within it `refetch` (`image`); `zone read` (`node`); `file read` (`file`) and `registry config read`.
- Set `audit.enabled = true` and reload to record one `gate` event per container creation, one `verdict` event per changed verdict, and one `peer` event per peer denied for a wrong digest (D52). Read them with `journalctl -t speculaire-audit` (D37); "Audit events" lists their fields.
- When the gate registers, it checks the containers already running: each one whose verdict lands as `rejected: …` or `unverifiable: …` gets one warning, `a container running since before the gate registered has a verdict that does not allow it`, naming its namespace, pod, container, image and reason, again only when the verdict changes. The gate stops none; its next start is decided as any (D175). `journalctl -u speculaire -p warning --grep 'running since before'` lists them.
- Registry credentials and tokens never appear in either.
- In the chart's pod, the agent writes both to the container's log as JSON lines, with `level`, `target` and its fields under `fields`. `kubectl logs --namespace kube-system <pod>` shows them; the audit events are the lines whose `target` is `speculaire::audit`: `kubectl logs --namespace kube-system <pod> | jq -c 'select(.target == "speculaire::audit")'`. A pod held at `Init:Error` failed `speculaire configure`: `kubectl logs --namespace kube-system <pod> --container configure` says why, as does the init container's termination message. The agent reads a changed config at the next `config.poll_interval`; `pkill -HUP -x speculaire` on the node reloads it at once (D211).

## Audit events

Each event has a field `event` naming it. journald stores a field under its name in capitals behind `F_`: `journalctl -t speculaire-audit F_EVENT=gate -o json` gives the `gate` events with `F_NAMESPACE`, `F_POD` and the rest; without journald, the JSON on stderr has them in `fields` as named here (D37, D173). A field with nothing to name is empty.

kubelet retries a rejected container creation with a backoff, and each retry is a creation: a rejected pod leaves one `gate` event per retry, as `speculaire_gate_total` counts one per retry.

| Event | Field | Value |
|---|---|---|
| `gate` | `namespace` | The pod's namespace |
| `gate` | `pod` | The pod's name |
| `gate` | `container` | The container's name |
| `gate` | `image_name` | The names the policies were matched on, comma-separated: the image as the pod names it on containerd once the runtime lists the image under it; otherwise, and on CRI-O, which passes no such name, every repository of the image (D65, D179) |
| `gate` | `image_volume` | `true` when the event is about an image the container mounts as an `image` volume, `false` for the container's own. Each image has its event, and `image_name`, `result` and `reason` are that image's (D390) |
| `gate` | `image_identity` | The image identity read: containerd's listed digest, CRI-O's image ID (D15); empty when none was read |
| `gate` | `identity_path` | `nri`, `annotation` or `image_id`, as `speculaire_identity_path` names it (D170) |
| `gate` | `matched_policies` | The names of the policies the image's names match, comma-separated |
| `gate` | `mode` | `gate.mode` |
| `gate` | `result` | As `speculaire_gate_total` labels it: `allow`, `rejected`, `unverifiable`, `pending`, `exempt`, `unmatched` or `overloaded` |
| `gate` | `reason` | The rejection reason `enforce` gives, under either mode ("Rejection reasons"); empty when it allows |
| `gate` | `stale` | Whether the verdict was stale (D21) |
| `gate` | `exemption` | `namespace` or `image`, the exemption that applied (D18) |
| `verdict` | `image_identity` | The manifest digest the verdict keys (D20) |
| `verdict` | `matched_policies` | The names of the policies verified, comma-separated |
| `verdict` | `trust_root_hash` | The trust root's hash, or `none` (D143) |
| `verdict` | `result` | `allow`, `rejected`, `unverifiable` or `pending` |
| `verdict` | `reason` | The verdict's reason; empty for `allow` |
| `verdict` | `signer_identities` | Each `<policy>: <subject> (issuer <issuer>)`, or `<policy>: a key`, that satisfied a policy, semicolon-separated |
| `peer` | `node` | The denied peer's node identity (D52) |
| `peer` | `peer` | Its address |
| `peer` | `digest` | The digest it sent other content for |
| `peer` | `until` | When its denial ends |

## Profiling

Set `debug.pprof = true` and reload: the status listener then serves a CPU profile of the agent, which `go tool pprof http://<node>:7482/debug/pprof/profile?seconds=30` fetches and opens, as do Parca and Pyroscope (D237). `seconds` runs from 1 to 120; a profile asked while one runs gets 409. A sample counts in the caller of the function it interrupted. The port has no authentication, so set the key back to `false` once done ([`security.md`](security.md)).

Function names come from the binary's symbol table, which the release binaries keep, as does the image of spnngl/images: they are the same binary (D252). The profiler needs a writable `/tmp`: the unit has its own (`PrivateTmp`), and the chart mounts an `emptyDir` there.

Without the key, a profiler outside the agent walks its stacks on the frame pointers its Linux binaries keep (D230): `perf record --call-graph fp -p "$(pidof speculaire)" -- sleep 30` on the node, or a continuous eBPF profiler such as Parca Agent or Grafana Alloy's `pyroscope.ebpf`. `just profile` does it on a laptop (D116).

## Tracing

Set `trace.endpoint` to an OpenTelemetry collector's OTLP/gRPC port, such as `"http://localhost:4317"`, and restart: the agent sends it every span of "Logs and audit" with its fields, whatever `log.filter` says, and no log line (D233). The exporter has no TLS, so run the collector on the node or as a DaemonSet with a host port. `trace.sample_percent` keeps that share of the traces; lower it on a large cluster. Each span names `service.name = speculaire`, `host.name` and `speculaire.role`; `OTEL_RESOURCE_ATTRIBUTES=k8s.cluster.name=prod` in the agent's environment adds more. While the collector is down or behind, up to 2,048 spans wait and the newest are dropped. A failed export logs the error `BatchSpanProcessor.ExportError` with its reason, and the first span dropped the warning `BatchSpanProcessor.SpanDroppingStarted` (D295).

## Stopping

`systemctl stop speculaire` runs D39's steps in order (D177):

1. `/readyz` answers 503.
2. The mirror answers every request 404, so pulls fall through to upstream, and the peer API answers 503.
3. The node withdraws from the reflectors.
4. Transfers in flight get up to `shutdown.drain_timeout` (10 s) to finish; the agent logs `transfers still in flight at shutdown.drain_timeout are cut` for those it cuts.
5. The cache is saved.
6. The gate disconnects from NRI, and the agent exits.

Until step 6, the gate decides each container creation from memory, as when running. Keep `shutdown.drain_timeout` under the unit's `TimeoutStopSec=20s`, less the save and 1 s for the status listener's last answers, or systemd kills the agent before it saves. Once stopped, pulls fall through to upstream, and with `required_plugins` set, container creation is rejected.

## Metrics to alert on

Histograms are native and served only over protobuf, so Prometheus must have native-histogram ingestion turned on (D34). A native histogram has no `_count`, `_sum` or `_bucket` series: `histogram_count`, `histogram_sum` and `histogram_quantile` read it.

| Metric | Alert when |
|---|---|
| `speculaire_gate_total{mode="enforce",result=~"rejected\|unverifiable\|pending\|unmatched"}` | The rate rises above its usual level |
| `speculaire_peer_fetches_total{result="digest_mismatch"}` | It increases: a peer sent bytes that do not match their digest, and is skipped until `peer.deny_ttl` passes; the warning log `a peer sent content that is not its digest`, and the `peer` audit event if on, name its node. The pull it was for failed, as the runtime refused the blob, and kubelet retried; on containerd every pull of the blob on that node fails until the garbage collector aborts its ingest, about a second, which kubelet's 10 s back-off outlasts (D52, D244, D267) |
| `histogram_count(speculaire_lookup_seconds{result="error"})` | It rises: lookups fail at every reflector asked, and pulls fall through to upstream (D102) |
| `histogram_count(speculaire_lookup_seconds{result="no_reflector"})` | It rises: the agent streams to no reflector, asks nobody, and pulls fall through to upstream (D103) |
| `histogram_count(speculaire_lookup_seconds{result="miss"})` | Its share of lookups rises while every `speculaire_reflector_connected` is 1: the reflectors answer, but lack what the nodes hold; look for refused streams (`speculaire_reflector_announce_rejected_total`) and for nodes whose `speculaire_p2p_enabled` is 0 (D103) |
| `speculaire_tag_conflicts_total` | It increases: two peers resolved one tag to different manifests; the warning log `two peers resolved a tag to different digests` names it. Usually a tag moved while nodes still hold the old image; else a node may lie (D123) |
| `speculaire_tag_unconfirmed_total{reason="no_digest"}` | It rises: a registry names no `Docker-Content-Digest` on a manifest `HEAD`, so its tags never come from peers, only their layers; the `info` log `peers resolved a tag to a digest upstream does not name` names it (D331) |
| `speculaire_tag_unconfirmed_total{reason="other_digest"}` | It rises for long: peers resolve tags to digests upstream does not name. A tag moved upstream counts until nodes pull it again; a count that lasts, or on a tag that never moves, may be a node that lies: compare with `speculaire_tag_conflicts_total` and the `info` logs, which name the tag and both digests (D331). On CRI-O, a tag whose image shares its config with another image a peer holds counts too (D65) |
| `speculaire_mirror_requests_total{result="error"}` | It increases: the mirror could not read content it may hold, and answered 404; the warning log names the error (D85) |
| `speculaire_mirror_requests_total{result="refused"}` | It rises on CRI-O: a registry limits the node (429) or fails (502), and pulls wait or fail; the warning logs name the host (D129) |
| `speculaire_config_reload_failures_total` | It increases: the agent is still on its previous config, registry config, policy file or pinned trust root, or a registry config read left a credential, certificate or key file out, or the kubelet certificate or the cluster CA cannot be loaded and the previous one stays; the error log names the file and the line (D30, D91, D92, D95, D154). A read is counted once, when the file changes, so `increase()` falls back to 0 once its window passes while the agent is still on the previous one: keep the alert open until the file is fixed and the next reload logs no error. On CRI-O, one that names `crio.sock` while CRI-O restarts clears itself: the agent reads again once the socket is back (D354) |
| `increase(speculaire_panics_total[10m])` | Above 0: a bug ended a task of the agent, and what it ran, such as a listener, may have stopped while `/readyz` still answers 200; the error log `a thread panicked: the task it ran is gone` names where. Restart the agent, and report the log line with the panic message the agent prints after it (D296) |
| `speculaire_cache_loads_total{result="discarded"}` | It increases outside an upgrade that changed the file's format: `cache.bin` was damaged, and the agent started with no verdicts, so containers wait on verifications again; the warning log `saved verdicts discarded` names why (D165, D176) |
| `speculaire_artifact_store_loads_total{result="discarded"}` | It increases: the agent started on an *artifact store* a later version wrote, as after a downgrade, and emptied it; the node fetches its artifacts again, and the warning log `the artifact store is of a format this version does not know` names the format (D262) |
| `speculaire_identity_path{path="annotation"}` | It is 1: the node runs containerd 2.3, whose NRI names no image, with its known identity gap; the warning log `identity gap, D15` says so at each NRI registration (D15, D170, D242) |
| `speculaire_trust_root_expiry_timestamp_seconds` | 0, or less than 3 days away: Sigstore re-signs its TUF timestamp each day for 7, so the agent cannot reach `verify.tuf_url` (the warning log `no trust root` says why) or a pinned root nears its end; once it passes, new verifications become `unverifiable`; cached verdicts keep serving (D143) |
| `speculaire_p2p_enabled` | 0 for more than 10 min: the node has no usable kubelet certificate or cluster CA, or its certificate expired, and pulls only from upstream; the info log names an absent file, the error log a bad one (D16, D95) |
| `speculaire_zone_known` | 0 for more than 10 min on a node whose `peer.zone` is "auto": the node has no zone, and its lookups prefer no holder. The info log `the node has no topology.kubernetes.io/zone label` means the node lacks the label: set it, or set `peer.zone`. The error log `the API server refused to read the node's Node` (`speculaire_zone_reads_total{result="denied"}`) means the API server runs without the Node authorizer: set `peer.zone`. The warning log `the node's zone label cannot be read` (`result="error"`) names why, such as no API server: no `KUBERNETES_SERVICE_HOST` and no `/etc/kubernetes/kubelet.conf`. The agent reads again every minute (D196, D223) |
| `speculaire_identity_expiry_timestamp_seconds` | Less than a tenth of the certificate's lifetime away: kubelet renews it once 70 to 90% of its lifetime has passed, so it stopped renewing; once it passes, P2P stops on the node (D95) |
| `max by (instance) (speculaire_reflector_connected)` | 0 for more than 5 min: the agent streams to no reflector, and pulls fall through to upstream. A member that left the list keeps its series at 0 until the agent restarts, so alert on no stream at all, not on one member; a reflector that is down shows on itself (`up`, `speculaire_reflector_agents`) |
| `speculaire_prewarm_pulls_total{result="no_space"}` | It increases: the image filesystem is fuller than `prewarm.max_disk_percent`, so the node prewarms nothing and pods pull at start; the warning log `prewarm pulls are skipped` gives the usage. Free disk or raise the limit (D188) |
| `speculaire_reflector_announce_rejected_total` | It increases: a reflector refuses an agent's stream, whose announcements are then missing from lookups (§ Reflector refusals) |
| `speculaire_reflector_prewarm_rounds_total{release="timeout"}` | It increases: an agent sent a prewarmed image did not announce it within `prewarm.seed_timeout` (§ Prewarm) |
| `speculaire_reflector_prewarm_resolve_failures_total` | It increases: a reflector cannot resolve a `prewarm.images` entry, and its wave does not start (§ Prewarm) |
| `speculaire_nri_connected` | 0 for more than 1 min: with `required_plugins`, container creation is rejected (D41) |
| `count by (node) (kube_node_info) unless on (node) count by (node) (kube_pod_info{namespace="<namespace>", created_by_name=~"<release>-(agent\|reflector)"})`, from kube-state-metrics | A node for more than 10 min, other than those the chart's `nodeSelector` leaves out: the node runs no speculaire pod, so no gate, as when it carries the label `speculaire.spnngl.github.io/disabled`, which its own kubelet may set ([`security.md`](security.md#boundaries)) |
| `speculaire_gate_seconds` | p99 above half of `plugin_request_timeout`: a timeout fails the container under `enforce` on containerd from 2.3.8 and 2.4.3 and CRI-O from 1.38, and starts it ungated otherwise (D41, D198, D254) |

## Pull requests: `dependency-review` fails with "fetch failed"

For contributors. `dependency-review`, a check the `main` ruleset requires, blocks the network but for the GitHub API, the Scorecard API and deps.dev. For a dependency whose repository the GitHub API does not know, it asks deps.dev, and fails with `fetch failed` when deps.dev does not answer. It says nothing about the dependency: rerun the job (`gh run rerun <run-id> --failed`). RustSec advisories against crates already in `Cargo.lock` come from the daily `advisories` run and its issue, outside the required checks (D339).


## Contributors: reading `gungraun`'s table

On a push to `main` that changes `crates/` or the build, the `gungraun` job runs the micro-benchmarks of the commit before, then of the new one, on one runner, and writes their table to the job's summary: instructions (Callgrind), then bytes and blocks allocated (DHAT), each with its change against the base (D344). It fails nothing. Pull requests do not run it (D374): for a change about speed or memory, run `gh workflow run gungraun.yml --ref <branch>`, which compares the branch with where it left `main`.

- A count compares only with one from the same runner and Valgrind: the table's own base, not another run's numbers, nor a laptop's. `just bench-micro-diff` on a Mac runs arm64, whose counts are not compared.
- How much a row's instructions move on its own depends on its kind (D344): `decide_annotation` and `identity_check` up to about 0.3 % (their count holds a gRPC round trip to the fake containerd's thread); `save_10k` up to about 0.15 % (it sorts a `HashMap`'s entries, whose order changes each run); every other row under 0.1 %. Bytes and blocks do not move. A change past that is the code's.
- A count is not a time: cache misses and I/O waits cost nothing, and work on other threads counts zero. `hash` counts aws-lc's AVX path, which the runner does not take natively. Times are `just bench`'s and `just load`'s.
- `inf` is a change from 0, such as a first allocation; `new` a benchmark the base lacks.
- Callgrind's and DHAT's files are the job's `gungraun` artifact.
