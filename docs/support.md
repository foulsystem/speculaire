# Support

Which speculaire releases get fixes, which upgrade to which, and which runtimes and Kubernetes each runs on (D40, D266). The README, `SECURITY.md` and `docs/operations.md` point here and state no version of their own. Releases are the [GitHub releases](https://github.com/foulsystem/speculaire/releases), the first 0.1.0 (D228).

## Releases

- **Fixes,** security fixes included, go to the latest minor release only, as a patch of it (D40, D251). What a release may change is in [`docs/compatibility.md`](compatibility.md).
- **Upgrades** may skip minors: from 0.1.3 or later to any later release, reflectors (control-plane nodes) first, then the other nodes, one at a time (D263). [`docs/install.md` § Upgrade](install.md#upgrade) has the steps.
- **From 0.1.0, 0.1.1 or 0.1.2,** upgrade every node to 0.1.3 first. Those releases refuse a config key they do not know, at start and at reload, so a key of the new release stops the nodes not yet upgraded (D241); and a later release reads only the node state 0.1.3 and later left (D262).
- **Downgrades** are not supported: the older release discards the node state it cannot read (D262).

## Runtimes

Each patch release of a minor runs; the last column names the gaps of the minor, and of its patches before the one named. The e2e runs the newest patch of each minor (D63), and the agent refuses to start on a runtime older than the oldest minor here (D86). *The NRI gaps:* while the agent is down, the first container created in a pod that already runs starts ungated; under `enforce`, a creation a stalled agent does not answer starts ungated (D180, D198).

| Runtime | Minor | Upstream support ends | Gaps |
| --- | --- | --- | --- |
| containerd | 2.3 | 2028-04-30, LTS | The gate identifies the image by its name annotation, checked by chain ID (D242); the NRI gaps before 2.3.8 (D254) |
| containerd | 2.4 | 2027-05-16 | The NRI gaps before 2.4.3 (D254) |
| CRI-O | 1.35 | 2027-02-28, with Kubernetes 1.35 | The NRI gaps (D243) |
| CRI-O | 1.36 | 2027-06-28, with Kubernetes 1.36 | The NRI gaps (D243) |
| CRI-O | 1.37 | 2027-10-28, with Kubernetes 1.37 | The NRI gaps (D243) |

CRI-O closes the NRI gaps from 1.38 (D254). Gaps of a runtime rather than of a version are in [Known limits](#known-limits).

## Kubernetes

| Minor | Upstream support ends |
| --- | --- |
| 1.35 | 2027-02-28 |
| 1.36 | 2027-06-28 |
| 1.37 | 2027-10-28 |

- **Runtimes:** each containerd minor above runs on each Kubernetes minor; CRI-O runs on its own minor only (D63).
- **Distributions:** kubeadm layouts only: the agent reads the kubelet's client certificate and the cluster CA where kubeadm writes them (D16).
- **The chart's `kubeVersion`** is the oldest minor above (D213, D266), but from chart 0.9.0 it is 1.36, ahead of the release that drops 1.35 (D349).
- **Nodes:** Linux on x86_64 or aarch64 (D252).

## How the lists move

- **containerd:** each minor from 2.3 on that upstream supports. A new minor joins within one speculaire minor: at most one minor release ships after its `.0` without it (D266).
- **CRI-O and Kubernetes:** the 3 newest Kubernetes minors kind ships, CRI-O at the same minor. A minor joins in the first speculaire minor release after kind ships its node image, and the oldest then leaves (D63, D266).
- **Leaving:** a minor leaves in a minor release, never a patch: containerd's in the first after upstream ends its support (D40), CRI-O's and Kubernetes' when it leaves kind's 3 newest. That is no breaking change; the release notes name it (D266).
- **What moves with a row:** the `justfile` pin and the e2e leg (D63), the agent's floor (D86) and the chart's `kubeVersion` (D213). A test reads both tables against the pins and the floors (`apps/speculaire/tests/docs.rs`).

## Known limits

Each line is a limit a decision accepts; the decision says why. A change that adds or lifts one edits this list.

### Gate

- **containerd 2.3:** the image identity is the name annotation, checked by chain ID: a retag between pull and create to an image with identical layers and another config passes. containerd 2.4 closes it (D170, D242).
- **Agent down, containerd before 2.3.8 or 2.4.3, CRI-O before 1.38:** the first container created in a pod that already runs starts ungated, and under `enforce` a creation a stalled agent does not answer starts ungated (D180, D198, D243, D254).
- **Under `enforce`:** an agent that stalls or crashes mid-call rejects that creation, and the kubelet retries it. A change of `gate.mode` registers with NRI again: creations in that moment pass ungated, as at any agent restart (D198).
- **The agent's own pods** start ungated on their node: whoever publishes a chart version picks the image every node runs (D213).
- **The tolerate annotation:** under the unit, or with the chart's `admissionPolicy.enabled: false`, any pod may set it, and starts ungated while the agent is down. The chart's policy allows it only in the release namespace and `admissionPolicy.namespaces`; installing the chart needs the right to create cluster-scoped admission policies (D260).
- **A tightened policy** applies once images are verified again, normally within seconds (D21).
- **CRI-O:** every name of an image chooses its policies, so CRI-O can reject what containerd allows (D65, D179).
- **CRI-O:** an image whose platform manifest is in neither the artifact store nor the blob cache, as one pulled before the agent ran and since evicted, is `Unverifiable` (D172).
- **A CRI client other than the kubelet** that sets no `user_specified_image` gets the image's first reference: that name chooses the policies (D179).
- **At agent start,** fetches and new images wait up to 5 s for the running containers' images to be asked. A container started and stopped between two NRI connections of the agent is never seen; the warning goes to the journal only (D175).
- **A rebooted worker** under `required_plugins` starts its other pods about 10 s after the agent, at the kubelet's first back-off (D209).
- **A node that pulls without a 1 s pause** for a long time discovers the images already on it only afterwards; the gate still asks for each image it waits on (D240).
- **A node that cannot reach `verify.tuf_url`** for longer than its TUF metadata lasts, 7 days for the public-good repository, holds no trust root from then on, restarted or not: every image is `unverifiable` until the repository answers. A pinned `verify.trusted_root` has no such end (D143, D388).
- **Seccomp profiles from registries** (KEP-6061, Alpha in Kubernetes 1.38) run ungated where Pod Security's level is `privileged`, its default: NRI carries no reference to them, and the `baseline` level refuses them (D292).

### Registries and peers

- **An image reachable only through a pod's pull secret** is `Unverifiable`: the agent reads the node's registry config, never pull secrets (D17). Its manifests never come from the node or from peers: each pull asks upstream for them, and on containerd its layers still come from peers (D298).
- **Upstream down:** a manifest comes from the node or from peers only if upstream gave it to the node within 5 min or at the agent's last check of it; a restarted agent serves none until upstream answers. A manifest upstream no longer has is not served either (D298).
- **A tag from peers waits for upstream:** the mirror serves it only after a `HEAD` upstream with the node's credentials, sent beside the peers' request, once per tag per node every 5 min; the first pull of a new tag gets its layers from peers but resolves no faster than that `HEAD` (D298, D310). `mirror.check_access = false` drops the wait on a cluster where every pod creator may pull every image ([`configuration.md`](configuration.md)).
- **A tag whose registry names no `Docker-Content-Digest`** on a manifest `HEAD` never comes from peers: the mirror cannot tell that their manifest is upstream's, so the runtime resolves it upstream and its layers still come from peers. Docker Hub, ghcr.io, quay.io, registry.k8s.io, public.ecr.aws, mcr.microsoft.com, mirror.gcr.io, registry.gitlab.com, docker.elastic.co and nvcr.io name it; `speculaire_tag_unconfirmed_total{reason="no_digest"}` counts the others (D331).
- **An index of more than 128 manifests:** a tag from peers opens its first 128, and a platform listed after them waits for one more `HEAD` upstream every 5 min (D387).
- **A tag moved upstream** comes from upstream, not peers, once the node's check names the new digest; within the 5 min the last check holds, or while upstream does not answer, it resolves to the old image where peers hold it (D331).
- **On CRI-O, a tag whose image shares its config with another image a peer holds,** such as a one-platform copy of a multi-platform image, may not come from peers: CRI-O keeps the two as one image and lists each of its repositories with each of its digests (D65), so a peer can answer with the other digest, which upstream does not name for the tag. The mirror then resolves it upstream, and the pull fails while upstream does not answer (D331).
- **A registry whose token server needs the endpoint's headers** fails to authenticate through the mirror, and the runtime pulls it from upstream, without peers (D218).
- **A token realm that sends its form to another host by a `307` or `308`** fails the same way for a login with an identity token (D319).
- **A node that uses more than 1024 registry hosts and scopes** within their tokens' lifetimes asks for each token again, one request to its realm (D385).
- **containerd's `config_path`:** a list of directories, containerd's default when the key is unset, stops the agent while CRI pulls through the transfer service, which reads the list as one directory and so sends no pull to the mirror: set it to `/etc/containerd/certs.d` (D270).
- **containerd's `--root` flag** is invisible to the agent: such a node serves peers from containerd's content service only (D110).
- **containerd:** a peer's wrong blob fails each pull of it on the node until containerd's next periodic garbage collection, 49 times its mean collection time, more than 10 s on a loaded node, so a pod may see several failed pulls; the first retry after it goes upstream or to other peers (D244, D267, D346).
- **CRI-O:** an image whose manifest gives a blob a wrong size gets it from upstream when the size is too large, and fails its pull when it is too small (D383).
- **CRI-O:** the relay forgets the digests it knows once it holds 200 000 pairs of digest and repository, sooner on a node whose images share their layers: pulls in flight then fail and are retried (D273, D384).
- **CRI-O:** the agent relays every pull from a mirrored registry; while it is down, CRI-O pulls from upstream (D66).
- **CRI-O:** the blob cache takes up to `blob_cache.max_size` of disk beside CRI-O's storage, and 10 to 18 ms of CPU per MB relayed (D67). A pull of a blob while its data is synced after its body ended, or after a stop that cut that sync, fetches it again (D337).
- **A peer slower than 64 KiB per `peer.stall_timeout`,** 13 KB/s by default, is left for the next peer or upstream (D306).
- **CRI-O:** a blob whose manifest gives no size comes from upstream only (D306), and is not kept in the blob cache when upstream sends no `Content-Length` either (D386). A blob larger than 95 % of `blob_cache.max_size` is not kept either (D395).
- **CRI-O:** it watches `registries.conf.d` only if the directory existed when it started, else reads `configure`'s drop-in at its next restart. A pull within 200 ms of `unconfigure` fails over to its next source (D201).
- **A registry that answers 5xx** to one request of an image's artifact discovery leaves the image `Unverifiable` until it answers again, even when its other artifacts would pass it (D322).
- **A signature that fails while upstream does not answer** leaves the image `Unverifiable`, not `Rejected`, until upstream answers: denied all the same under `enforce`, under the other reason and metric label (D382).
- **A registry silent for over 30 s** in the middle of a body fails that pull, which the kubelet retries, or that discovery (D356).
- **Peers that name an artifact they do not give** send the image's artifact discovery upstream, and while upstream is unreachable leave the image `Unverifiable`, even when its other artifacts would pass it (D336).
- **Registries learn the agent's version** from its `User-Agent` (D111).
- **The chart's agent** keeps the node's `/etc/resolv.conf` as it started: a node that replaces the file by a rename, as DHCP clients do, reaches the agent at its next restart (D277).
- **Prewarm:** a node downloads layers it already runs, and on containerd keeps each twice, as a blob and as a snapshot (D195). Upstream pulls of each image grow with the zones, `prewarm.seeds` per zone (D220). An agent keeps at most 256 pushed images waiting for their pull, and drops a push past them until the image's next wave (D389).
- **An image of more than 64 `.sig` signatures** counts by 64 of them only, those of the repository asked last first: one signed again past them needs a Sigstore bundle, which cosign v3 attaches (D373, D392).
- **An image of more than 64 signatures, attestations and SBOMs,** or of more than 4 × `sbom.max_size` of them, 256 MiB by default, loses those past the bound, and is rejected when its policy needs one of them. Its layers do not count (D379).

### Node and cluster

- **kubeadm layouts only;** P2P stays off until the kubelet client certificate exists (D16).
- **A kubelet certificate rotation** reaches new handshakes up to one `config.poll_interval` late. A node of another kubeadm cluster fails with `BadSignature`, since kubeadm names every cluster CA `kubernetes` (D95).
- **An ML-DSA kubelet key** (`clientCertificateKeyAlgorithm`) makes each handshake between nodes about 10 KB larger and 0.1 ms longer with ML-DSA-65 (D291).
- **Registry config:** a change more than four directories below a watched root is read on SIGHUP only (D91). Two writes to one file within a tick of the kernel's coarse clock look like one: the second is read at the next change or on SIGHUP (D93, D96). A credential file that does not parse hides the logins of the files after it (D92).
- **`zone = "auto"`:** an agent whose `Node` has no zone label asks the API server for it once a minute (D223).
- **Connections without a key or a request** each take a handshake slot of the peer API, the mirror or a reflector for up to 10 s, 5 s on a reflector, past 1024 at once delaying new connections; on the status listener, past 64, they delay the kubelet's probes and the scrapes (D307).
- **Reflector memory:** at 10,000 agents a reflector needs a memory limit above 384 MiB (D206).
- **A reflector down for long:** each agent tries it about every 5 s, and after a minute logs a `warn` at each failure (D275).
- **Replacing every reflector at once:** an agent takes a new list only from a member of its last one, or after a minute with no stream up, so it streams to no reflector for up to 70 s. A member taken out of the list but left running keeps the agents on the old list until it stops (D334).
- **More than 4 CPUs:** the agent runs 4 worker threads, so concurrent pulls and a reflector's streams share 4 cores (D245).
- **Native histograms** appear only in the protobuf exposition: a scraper that asks for text, or a backend without native histograms, sees counters and gauges only (D34).
- **The heap has no allocator hardening:** plain mimalloc, without secure mode (D217).
- **A renamed metric** is exported under both names, doubling its series, until the old name goes two minors later (D251).
- **Cache paths:** `verify.tuf_cache`, `verify.cache`, `artifacts.directory` and `blob_cache.directory` lie two directories below `/` at least, three below `/etc`, `/usr` and `/var`, since `unconfigure` removes them (D308).
- **Removal** leaves the empty directories `/var/lib/speculaire` and `/run/speculaire` on each node; the agent deletes what it kept in them (D276).
- **Kubernetes 1.35 and the chart:** chart 0.9.0 and later refuse to install on 1.35. There, install chart 0.8.1, which runs speculaire 0.2.1, or the systemd unit; e2e runs the chart on 1.36 and 1.37 only (D349).
- **The chart** runs the image its version pins: a release reaches chart users once spnngl/images and spnngl/charts have each merged its bump (D213, D228).
