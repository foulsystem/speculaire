# Policy

The policy file says which signers each image needs before the gate lets a container of it start. Its path is [`verify.policy`](../packaging/config.toml); [`packaging/policy.yaml`](../packaging/policy.yaml) is an example (D26). `speculaire check-config` checks it, and the agent reads it again when it changes ([`operations.md` § Changing the config and the policy](operations.md#changing-the-config-and-the-policy)).

Without the file, no policy matches any image, and `gate.unmatched` decides (D23, D142). The agent and `speculaire verify` read the same file (D156).

## Format

The file holds YAML documents separated by `---`. Each is a sigstore policy-controller `ClusterImagePolicy` of `apiVersion: policy.sigstore.dev/v1beta1`, with these fields only (D11, D142). Any other field, or a value of the wrong kind, refuses the whole file.

| Field | Meaning |
|---|---|
| `metadata.name` | The policy's name, unique in the file. The audit events and `speculaire verify` name the policy by it. |
| `spec.images[].glob` | The images the policy covers, as a glob on the repository name ([Globs](#globs)). At least one. |
| `spec.authorities[]` | The ways to pass the policy: one authority passing is enough. At least one. |
| `spec.authorities[].name` | The authority's name, optional. |
| `spec.authorities[].keyless.identities[]` | A Fulcio certificate whose OIDC issuer and subject match one entry: `issuer` or `issuerRegExp`, and `subject` or `subjectRegExp`. At least one entry. |
| `spec.authorities[].key.data` | A PEM `PUBLIC KEY` block, inline. |
| `spec.authorities[].attestations[]` | In-toto attestations the image needs, each `name` and `predicateType`; every one must be there, signed by the authority's signer. |
| `spec.sbom` | `required`: the image needs an SBOM, signed by the authority's signer (D12, D150). A speculaire field: leave it out of a policy that policy-controller reads too. |

An authority has `keyless` or `key`, not both. Each signature is checked against the node's trust root, [`verify.trusted_root`](../packaging/config.toml), and needs its transparency log entry (D26).

An image must pass every policy whose glob matches it (D11). `subjectRegExp` and `issuerRegExp` match the whole value, where cosign and policy-controller accept a match of a part (D136): `https://github\.com/myorg/.*`, not `https://github.com/myorg/`. Fields policy-controller has that need a cluster or a second trust root are refused: `key.kms`, `key.secretRef`, `keyless.url`, `keyless.ca-cert`, `keyless.trustRootRef`, `ctlog`, `rfc3161timestamp`, `source`, `static`, `spec.mode`, `spec.match`, `spec.policy` and an attestation's `policy` (D142).

## Globs

A glob matches the image's normalised repository name, without its tag or digest (D142):

- `nginx` in a pod spec is `docker.io/library/nginx`, and `myorg/app` is `docker.io/myorg/app`. `index.docker.io/` at the start of a glob reads as `docker.io/`.
- `*` matches any run of characters but `/`, and `**` any run at all. The glob matches the whole name: `ghcr.io/myorg/*` covers `ghcr.io/myorg/app`, not `ghcr.io/myorg/app/api`; `ghcr.io/myorg/**` covers both.
- `*` alone is `docker.io/library/*`, and `*/*` is `docker.io/*/*`, as in policy-controller.
- The domain matches in any case, and with or without `:443` or `:80`: `ghcr.io/myorg/*` covers `GHCR.io/myorg/app` and `ghcr.io:443/myorg/app` (D394).
- A glob holds letters, digits and `-_:/*.` only. One that names a tag or a digest, a `:` in its last segment or any `@`, is refused: it would match nothing.

On CRI-O, which passes no image name to the gate, every name of the image chooses the policies (D65, D179). `gate.exempt.images` uses the same globs (D18), but matches the domain only as it is written (D394).

## Examples

Keyless: images of `ghcr.io/myorg/` signed by a release workflow of the organisation, run on a tag.

```yaml
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: myorg-releases
spec:
  images:
  - glob: ghcr.io/myorg/**
  authorities:
  - name: release-workflow
    keyless:
      identities:
      - issuer: https://token.actions.githubusercontent.com
        subjectRegExp: https://github\.com/myorg/[^/]+/\.github/workflows/release\.yml@refs/tags/v.+
```

Key: images of a vendor that signs with its own key.

```yaml
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: vendor-key
spec:
  images:
  - glob: registry.vendor.example/**
  authorities:
  - key:
      data: |
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE6wJ+7IL+2qMfqSoQq/zsCQXk4iTY
        MJJ+shgTbUF05rabtVFHArO2kN3Rb5hqBvkC1TrZ2vnPUyrd3PdyTkGVTg==
        -----END PUBLIC KEY-----
```

Attestation: images built by GitHub's hosted builders, which `actions/attest-build-provenance` signs with SLSA provenance. The signature alone does not pass: the provenance must be there too.

```yaml
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: myorg-provenance
spec:
  images:
  - glob: ghcr.io/myorg/**
  authorities:
  - name: github-attestation
    keyless:
      identities:
      - issuer: https://token.actions.githubusercontent.com
        subjectRegExp: https://github\.com/myorg/.+
    attestations:
    - name: provenance
      predicateType: https://slsa.dev/provenance/v1
```

SBOM: Docker Hub's official images, each with an SBOM. The SBOM passes in an attestation of predicate type `https://spdx.dev/Document`, `https://spdx.dev/Document/v2.3` or `https://cyclonedx.org/bom` signed by the authority's signer, or in a BuildKit attestation layer of an index the signer signs; it must parse and list a package (D12, D150). `sbom.max_size` bounds it.

```yaml
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: official-images
spec:
  images:
  - glob: "*"
  authorities:
  - name: docker-library
    keyless:
      identities:
      - issuer: https://token.actions.githubusercontent.com
        subjectRegExp: https://github\.com/docker-library/.+
  sbom: required
```

## What `check-config` says

`speculaire check-config` exits 1 at the first field it refuses, and the agent does not start with the file, or keeps the previous one on a reload (D154). The message names the file, the document from 1, the field and why: `error: the policy file <path>: document <n>, <field>: <why>`. A file that is not YAML gets the parser's line and column instead. Each example below is followed by the part after `<path>: `.

A field outside the subset:

```yaml
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: p
spec:
  images:
  - glob: ghcr.io/myorg/**
  authorities:
  - keyless:
      url: https://fulcio.example
      identities:
      - issuer: https://token.actions.githubusercontent.com
        subject: https://github.com/myorg/app/.github/workflows/release.yml@refs/heads/main
```

```text
document 1, spec.authorities[0].keyless.url: unknown field `url`, expected `identities`
```

A glob with a tag:

```yaml
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: p
spec:
  images:
  - glob: ghcr.io/myorg/app:v1
  authorities:
  - keyless:
      identities:
      - issuer: https://token.actions.githubusercontent.com
        subjectRegExp: https://github\.com/myorg/.+
```

```text
document 1, spec.images[0].glob: `ghcr.io/myorg/app:v1` names a tag or a digest, but a glob matches the repository name only
```

Both `key` and `keyless` in one authority:

```yaml
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: p
spec:
  images:
  - glob: ghcr.io/myorg/**
  authorities:
  - keyless:
      identities:
      - issuer: https://token.actions.githubusercontent.com
        subjectRegExp: https://github\.com/myorg/.+
    key:
      data: |
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE6wJ+7IL+2qMfqSoQq/zsCQXk4iTY
        MJJ+shgTbUF05rabtVFHArO2kN3Rb5hqBvkC1TrZ2vnPUyrd3PdyTkGVTg==
        -----END PUBLIC KEY-----
```

```text
document 1, spec.authorities[0]: set key or keyless, not both
```

An identity with `subject` and `subjectRegExp`:

```yaml
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: p
spec:
  images:
  - glob: ghcr.io/myorg/**
  authorities:
  - keyless:
      identities:
      - issuer: https://token.actions.githubusercontent.com
        subject: https://github.com/myorg/app/.github/workflows/release.yml@refs/heads/main
        subjectRegExp: https://github\.com/myorg/.+
```

```text
document 1, spec.authorities[0].keyless.identities[0]: set subject or subjectRegExp, not both
```

A key from a KMS:

```yaml
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: p
spec:
  images:
  - glob: ghcr.io/myorg/**
  authorities:
  - key:
      kms: awskms:///alias/release
```

```text
document 1, spec.authorities[0].key.kms: unknown field `kms`, expected `data`
```

`spec.sbom` other than `required`:

```yaml
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: p
spec:
  images:
  - glob: ghcr.io/myorg/**
  authorities:
  - keyless:
      identities:
      - issuer: https://token.actions.githubusercontent.com
        subjectRegExp: https://github\.com/myorg/.+
  sbom: optional
```

```text
document 1, spec.sbom: unknown variant `optional`, expected `required`
```

Two policies of one name:

```yaml
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: p
spec:
  images:
  - glob: ghcr.io/myorg/**
  authorities:
  - keyless:
      identities:
      - issuer: https://token.actions.githubusercontent.com
        subjectRegExp: https://github\.com/myorg/.+
---
apiVersion: policy.sigstore.dev/v1beta1
kind: ClusterImagePolicy
metadata:
  name: p
spec:
  images:
  - glob: quay.io/myorg/**
  authorities:
  - keyless:
      identities:
      - issuer: https://token.actions.githubusercontent.com
        subjectRegExp: https://github\.com/myorg/.+
```

```text
document 2, metadata.name: `p` names an earlier policy too
```
