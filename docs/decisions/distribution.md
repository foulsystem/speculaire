# Decisions: distribution

Image content flow between containerd, the local mirror, peers and upstream. Index: `docs/decisions/README.md`.

## D3: Every agent announces its own peer address and port (amended by D36)

- **Because:** Spegel assumes every peer listens on the same port as the local one (`docs/research/spegel.md` §3), which breaks mixed configurations.
- **Revisit when:** —

## D5: Serve blobs from containerd's content directory (amended by D67, D85, D110)

- **Decision:** read `/var/lib/containerd/io.containerd.content.v1.content/blobs/` directly (read-only), with a gRPC `Content.Read` fallback.
- **Because:** this is Spegel's proven path, and it is the cheapest one.
- **Revisit when:** —

## D6: Tag resolution is off by default (amended by D66, D123)

- **Decision:** the mirror host gets capability `pull` only, never `resolve`.
- **Because:** with `resolve`, a peer could answer a tag with any digest it serves. Without it, tags resolve upstream (a small request) and blobs, the bulk of the bytes, still go P2P. Measured on containerd 2.3.7 and 2.4.2: the mirror sees no tag request, only manifests and blobs by digest (D22).
- **Revisit when:** users need tag pulls to survive an upstream outage. Then expose `resolve_tags = true`, documented as "trust all nodes".

## D7: Verify blob digests in flight (amended by D52, D67, D73, D102)

- **Decision:** hash every full-blob response while streaming it; on mismatch, abort and deny the peer (D52).
- **Because:** it catches a bad peer early, so it can be reported. Otherwise the error only surfaces at containerd's commit.
- **Limit:** when containerd itself sends a `Range` request (resuming a download), the agent relays the range unhashed; containerd's commit check is then the only check.
- **Revisit when:** —

## D14: The mirror is TLS with client auth on loopback; the peer API is mTLS on the node IP (amended by D32, D56, D66, D82, D85)

- **Decision:**
  - The mirror listens on `127.0.0.1:7480` (`mirror.address`, D56) with TLS and requires a client certificate.
  - `speculaire configure` generates a local CA, a server certificate for `127.0.0.1` and a client certificate for containerd, in `/var/lib/speculaire/mirror/` (root, mode 0600).
  - It writes their paths as `ca` and `client` in each `hosts.toml` mirror entry.
  - The mirror accepts only client certificates signed by that local CA.
  - The peer API listens on the node IP, port 7481, with mTLS (D16).
- **Because:**
  - A plain loopback mirror lets any local process, including any `hostNetwork` pod, read every cached private layer.
  - containerd's `hosts.toml` supports `ca` and a combined-PEM `client`, and reads them on every resolve (containerd v2.3.7 `core/remotes/docker/config/hosts.go:78-79` returns a `RegistryHosts` function that rebuilds each host, `:260` reads `ca`, `:281` loads the `client` pair from one PEM).
  - **Measured** (M0 spike 04, kind node, containerd 2.3.7, a `hosts.toml` mirror entry with `capabilities = ["pull"]`, `ca`, `client`, `dial_timeout = "200ms"`):
    - containerd sends the mirror every manifest and blob request of the pull, with the client certificate (`?ns=docker.io` on each URL). A 404 falls through to upstream, and the pull succeeds.
    - With a blob in the mirror's directory (a 20 MB layer of `nginx:alpine`), that blob answered 200 from the mirror and the other nine requests 404 and went upstream.
    - A client without a certificate fails the TLS 1.3 handshake.
    - With the mirror stopped, a pull costs about 40 ms more per image (connection refused; busybox and alpine tags, 2.1 s against 2.07 s with no `hosts.toml`).
    - After regenerating the CA and certificates and restarting only the mirror, the next pull used them with containerd untouched.
  - **The kubelet client certificate is not used here.** Before the node joins the cluster the file does not exist, and containerd then fails every pull for that registry with "unable to read CERT file". That would break `kubeadm join`'s own image pulls.
  - A root-only local key gives the same protection: an attacker with root can read the content directory anyway.
  - systemd uses host networking, so loopback works. That removes Spegel's NodePort hop and its init-container chicken-and-egg problem.
  - Ports avoid 5000, which local kind registries commonly use.
- **Revisit when:** a benchmark shows loopback TLS costing more than 10% of the agent's serving CPU.

## D17: Upstream access reuses containerd's registry config (amended by D66, D78, D88, D89, D121, D277)

- **Decision:**
  - Artifact discovery, referrers and prewarm resolution reuse containerd's *registry config*, in containerd's own formats.
  - The agent parses `/etc/containerd/config.toml` and its `imports`, then reads `registry.config_path`, `registry.configs."<host>".auth` (`username`, `password`, `auth`, `identitytoken`) and `registry.headers`. These live under `plugins."io.containerd.grpc.v1.cri".registry` (config version 2) or `plugins."io.containerd.cri.v1.images".registry` (version 3).
  - It reads each `hosts.toml` for `server`, hosts, `capabilities`, `ca`, `client`, `skip_verify`, `header` and `override_path`, and skips its own mirror entries.
  - `speculaire-registry` implements the registry Bearer token challenge (D88).
  - `speculaire configure` adds its mirror host at the top of each `hosts.toml` and keeps the existing entries.
  - Images that are pullable only with pod `imagePullSecrets` get no upstream artifact fetch. They verify from peers, or end `Unverifiable("artifacts unreachable")` (D20).
- **Because:**
  - There is one source of truth for registry access: whatever containerd can reach, the agent can reach with the same TLS and credentials.
  - With `config_path` set, containerd still uses `configs."<host>".auth` as fallback credentials and passes `headers` to its registry authorizers (v2.3.0 `internal/cri/server/images/image_pull.go:105-114`, `:504-507`); setting `mirrors` as well is a startup error (`internal/cri/config/config.go:503-506`). So the agent reads both files, and `configure` edits only `hosts.toml`.
  - Pull secrets travel with each CRI request (`image_pull.go:105-114`) and never reach a file the agent could read.
- **Revisit when:** users need pull-secret-only images verified. Then add kubelet credential-provider support.

## D78: One `registry-config` crate holds both runtimes' parsers, and reads what containerd reads (amends D17; amended by D115, D119, D158, D216)

- **Decision:**
  - The *registry config* parsers are one crate, `crates/registry-config` (`speculaire-registry-config`), a module per runtime: `containerd::config` for `config.toml`, `containerd::hosts` for `hosts.toml` and the host directories, and `crio` for CRI-O's files (D80).
  - It reads versions 1 to 4, what containerd v2.4.2 reads (`version.ConfigVersion` is 4, `version/version.go:41`), not only 2 and 3. A version 1 name (`plugins.cri`) becomes its URI, and below version 4 the image service's section takes `registry` from the CRI plugin's, as `configMigration` does (`plugins/cri/images/plugin.go:181`). A file of a newer version is refused. `imports` merge as `LoadConfigWithPlugins` does: plugin tables merge deep, any other value, an array too, is replaced.
  - Keys are matched in any case, as go-toml does (`Server`, `CA`). Map keys, host names and plugin names stay exact.
  - Credentials are not combined by the parser. `registry.configs."<host>".auth` and `registry.auths` (keyed by the host of the URL) give one `Auth` per host; `registry.headers` apply to every registry; each `hosts.toml` host keeps its own `header`. A reader that fetches from a host sends the host's `header`, and uses the `Auth` of that host only to answer a Bearer challenge, as containerd does. Every credential and header value is a `SecretString`; `Debug` prints none (D37).
  - Keys the parser does not read are ignored, never an error, and never in the typed result: containerd decodes into structs and drops them. A key it does read with the wrong type is an error that names the key and the position, as `ParseError` does (D60). Messages are not containerd's; whether there is an error is.
  - `parse_hosts_file` and `resolve` are ports of `core/remotes/docker/config/hosts.go` at v2.4.2 (D25), including its quirks: a `client` entry that is a lone string has the host directory as its key, an unreadable `hosts.toml` falls back to the certificate files, an `http` host with TLS settings is tried as `https`, then `http`. The Go standard library calls those files make (`url.Parse`, `path.Clean`, `filepath.Match`, `time.ParseDuration`, `net.SplitHostPort`) are ported at go1.27.4, the Go of the oracle image.
  - Where containerd is not deterministic, the parser picks one answer: two plugins that a version 1 migration renames to the same URI merge in Go's random map order; the port takes the sorted order, and the differential test skips a case whose upstream answer changes between runs (D79).
- **Because:**
  - Both runtimes' configs end in the same questions (which hosts, with what TLS and credentials), and `configure` and the mirror share their answers; one crate keeps the vocabulary and the secrecy rules in one place.
  - The kind node images ship version 2 configs and containerd 2.4 reads up to 4: a parser limited to 2 and 3 would refuse configs the runtime accepts.
  - Parsing what the runtime parses, no more, no less, is what makes "whatever containerd can reach, the agent can reach" true (D17).
- **Measured (M2 step 00, arm64, Docker):** the differential tests send 1199 `hosts` cases and 1266 `config` cases, made of the cases of `hosts_test.go` and the config tests, the e2e node configs, and 400 mutations of each fuzz seed. All 1199 `hosts` cases and the 1250 `config` cases with a stable answer agree with containerd; the 16 others are the random-order merges. `just fuzz containerd_config 60` ran 116575 execs and `just fuzz hosts_toml 60` 495568, with no finding. Divergences the mutations found, now fixed: Go 1.27 `url.Parse` refuses `[` outside a leading IP literal, requires an IPv6 address inside brackets and a single colon in an `http(s)` host; `filepath.Match` no longer checks the rest of a pattern once the name cannot match; go-toml refuses a byte order mark. CI run 43124137467 (the `oracle` job) shows the same results for the `hosts` and the `config` cases. A planted fault, the port swapping the first two hosts of a `hosts.toml` (throwaway PR 36, closed), turned the `oracle` job red in run 43123600342: `340 of 1199 hosts cases differ from containerd`.
- **Revisit when:** a containerd release changes the loader or `hosts.go` (the oracle's `containerd` pin moves, D70): the differential tests show the difference.

## D80: The CRI-O module reads what go.podman.io/image reads, from the files it searches (amends D66, D70; amended by D89, D235)

- **Decision:**
  - `crates/registry-config`'s `crio` module ports, from go.podman.io/image v5.40.0 (the version of CRI-O v1.37.2, as vendored there) and go.podman.io/storage v1.63.0: `registries.conf` and its drop-ins (`registries`), the per-host certificate directories (`certs`) and the credential files (`auth`). The search paths are `pkg/configfile`'s, for Linux, and are not what D66 listed:
    - `registries.conf`: the first that exists of `$XDG_CONFIG_HOME/containers` (else `$HOME/.config/containers`), `/etc/containers` and `/usr/share/containers`; drop-ins of `registries.conf.d` of each, with `registries.rootful.conf.d` (uid 0) or `registries.rootless.conf.d/<uid>` and `registries.rootless.conf.d` before the plain one, by file name, a name of a higher-priority directory hiding the same name below; then `$CONTAINERS_REGISTRIES_CONF_OVERRIDE`. `$CONTAINERS_REGISTRIES_CONF`, or CRI-O's `registries_conf`, replaces the main file and must exist; the first also drops the drop-ins; CRI-O's `registries_conf_dir` replaces the drop-in directories.
    - certificates of a host: the first `<dir>/<host:port>` that exists among the user's, the administrator's and the system's `certs.d`, with the same rootful and rootless variants, then `/etc/docker/certs.d`.
    - credentials: `global_auth_file` alone when set, else `$XDG_RUNTIME_DIR/containers/auth.json` (`/run/containers/<uid>/auth.json` without it, under the root of the tests), `$XDG_CONFIG_HOME/containers/auth.json`, `$DOCKER_CONFIG/config.json` (`~/.docker/config.json`), and the legacy `~/.dockercfg`.
  - The oracle gains `registries` (the merged registries, and the registry and pull sources of each reference, from `FindRegistry` and `PullSourcesFromReference`), `certs` (`dockerCertDir`, reached by linkname, and `SetupCertificates`) and `auth` (`GetCredentials`). A case sets the process environment the library reads, and restores it. The oracle builds with `CGO_ENABLED=0` and the tags `containers_image_openpgp,exclude_graphdriver_btrfs,exclude_graphdriver_devicemapper` (`go_tags` of the justfile): without them the module wants gpgme through cgo. An `auth` case runs 512 times, and answers `unstable` when the answers differ: a small Go map starts at a random slot.
  - What those paths depend on is a `crio::Context`: the root, the uid, `$HOME` and the variables, CRI-O's three settings. The agent runs as root and cannot see CRI-O's environment, so it uses `Context::root()`: uid 0, `/root`, no variable. A CRI-O started with `CONTAINERS_REGISTRIES_CONF` or a `registries_conf` is outside what the agent follows until a setting names it. `global_auth_file` is CRI-O's, not the agent's: the agent asks CRI-O for it (D89).
  - Keys read: `registry` with `prefix`, `location`, `insecure`, `blocked`, `mirror-by-digest-only`, and `mirror` with `location`, `insecure`, `pull-from-mirror`; `credential-helpers`. `unqualified-search-registries`, `short-name-mode` and `additional-layer-store-auth-helper` are checked as the library checks them and used for nothing; kubelet pulls fully qualified names. An alias (`[aliases]`) is read for its type only, and not parsed as a reference: a config with a malformed alias loads here and fails in CRI-O. Any other key is ignored, as the library ignores it. Keys match in any case, as BurntSushi/toml matches them; a byte order mark is skipped.
  - A format 1 file, with one `registries.search`, `registries.insecure` or `registries.block` list set, is refused, as in the library. A `[[registry]]` of a later file replaces the earlier one of its prefix whole, and a file's registries are sorted by prefix, the first of a prefix winning (`postProcessRegistries`, `updateWithConfigurationFrom`).
  - `find_registry` takes the repository name and `Registry::pull_sources` the normalized reference, as `docker_image_src.go` does. It does not parse each rewritten reference, so a location that is no valid name gives a source where the library gives an error.
  - `certs::setup` pairs `*.cert` with `*.key` and refuses a lone one, and reads each file; whether it holds PEM that matches is left to the TLS configuration built from it.
  - Credentials follow `GetCredentials`: files are searched in order, an entry whose `auth` has no `:` ends the search of its file, and an empty login is none. A credential helper is not run: a lookup that reaches one, from `credential-helpers` or `credHelpers`, answers `Lookup::Helper(name)`, where the library runs it. Where several entries of a file name one registry, the library picks by map order; the port takes the sorted order. The `auth` module holds every secret as a `SecretString` (D37).
- **Because:**
  - Reading what CRI-O's library reads is what keeps the mirror's upstream access, `check-config` and `configure` (D66) agreeing with CRI-O on every file; D66's list of paths was a summary, and the code is the source of truth.
  - A library's own checks decide whether CRI-O starts a pull at all: porting them, rather than reading with a looser TOML parser, lets `check-config` fail where CRI-O would.
  - Aliases need the reference grammar, which step 02 ports; they matter to short names only.
- **Measured (M2 step 01, arm64, Docker):** the differential tests send the oracle's `registries`, `certs` and `auth` subcommands 3796, 17 and 834 cases (the test data of go.podman.io/image v5.40.0, 100 mutations of each, layouts of the search directories, the e2e CRI-O node's files with and without an admin drop-in), and every case with a stable answer agrees: 3796 of 3796, 17 of 17, 791 of 834 (the rest has two entries for one registry, which the library picks from by map order). The 3796 `registries` cases include the e2e node's drop-in and the five registries of Done when (docker.io, registry.k8s.io, quay.io, ghcr.io, a private test registry). The first full run found one divergence, now fixed: a prefix `*foo.com` is a plain prefix, only `*.` makes a wildcard. `just fuzz registries_conf 60` ran 513294 execs and `just fuzz auth_json 60` 695838, with no finding. A planted fault, drop-ins read in reverse file-name order (throwaway PR 39, closed), turned the `oracle` and `check` jobs red in run 43132697521.
- **Revisit when:** the agent follows a CRI-O that sets `registries_conf` or the environment variables, or short names matter (step 02's reference parser then lets aliases be checked).

## D24: Peers apply backpressure (amended by D100, D102)

- **Decision:** the peer API serves at most `peer.max_uploads` concurrent blob bodies (default: 4 × CPUs). Beyond that it answers `503` at once, and the fetcher treats `503` as a fast failure and moves to the next peer.
- **Because:** in a flash crowd every node finds the same first seed; Spegel has no limit, so one node's uplink becomes the cluster bottleneck.
- **Revisit when:** a flash-crowd benchmark shows one seed peer saturating. Then add multi-peer `Range` swarming.

## D36: The peer address is the local side of the reflector connection (amends D3; amended by D56, D100)

- **Decision:**
  - By default, an agent announces as its peer address the local IP of its `Announce` stream to a member, as returned by `getsockname`, and listens on that IP, port 7481. The address is fixed at startup from the first such stream; the peer API starts listening only then. The load-balancer connection is never used: on a control-plane node that holds the load balancer's virtual IP, its local IP would be that VIP, which moves.
  - `peer.address` (`ip:port`, D56) overrides it, for nodes where peers must use another interface.
  - IPv4 and IPv6 work the same way; on a dual-stack node, the family is the one the reflector connection used.
- **Because:**
  - That IP is the one the cluster routes through to reach the control plane, which is the best guess on multi-NIC nodes without asking the admin.
  - Peers check each other by the node name in the certificate (D16), never by IP, so a wrong guess fails as an unreachable peer, which falls through, never as a trust problem.
- **Revisit when:** users report an interface the guess gets wrong on a common platform; then add that platform's rule.

## D52: A peer that sends a wrong digest is denied locally (amends D7, D37; amended by D102, D244)

- **Decision:** on a digest mismatch (D7), the agent:
  1. aborts the fetch, counts `speculaire_peer_fetches_total{result="digest_mismatch"}`, and resumes from the next peer;
  2. skips that node identity in its own lookups for `peer.deny_ttl` (default 10 min, live);
  3. logs a warning and, with the audit on, writes a `peer` audit event (D37).

  Nothing is sent to the reflector.
- **Because:**
  - D2 has no reflector message for it, and one would let any node evict another from the whole cluster.
  - The bad peer gains nothing either way (*withhold, never forge*); the denial only saves the requester repeated wasted fetches.
  - A TTL bounds the cost of a false positive, such as a disk fault that is later fixed.
- **Revisit when:** mismatches from one node show up on many requesters; then add a reflector-side report with a quorum.

## D56: `mirror.address` and `peer.address` are `ip:port` settings (amends D14, D32, D36, D47; amended by D82)

- **Decision:**
  - `mirror.address = "127.0.0.1:7480"`, a restart key (D47). Startup refuses an address that is not loopback. After changing it, the admin runs `speculaire configure` again, then restarts the agent.
  - `peer.address = "auto"`, or an `ip:port`. `"auto"` is the IP of D36 on port 7481.
  - `configure` and `unconfigure` recognise their `hosts.toml` entries by the `ca` path under `/var/lib/speculaire/mirror/`, not by address. `configure` rewrites the address of an entry it recognises to the current `mirror.address`.
- **Because:**
  - A port taken on a node needs a way out without a new build.
  - Entries recognised by address are lost once the address changes. `unconfigure` would then leave them in place and delete their certificates, and containerd fails every pull for a registry whose `hosts.toml` names a missing `ca` (D14, D32).
  - Loopback keeps D14's boundary: only local processes reach the mirror, and the client certificate stops them.
  - It has the same form as `metrics.address` and `reflector.listen`.
- **Revisit when:** —

## D66: On CRI-O, a `registries.conf.d` drop-in sends every pull to the mirror, which resolves tags upstream (amends D6, D14, D17, D22, D32; amended by D80, D83, D102, D123, D152, D201)

- **Decision:**
  - `speculaire configure` writes `/etc/containers/registries.conf.d/99-speculaire.conf`. For each registry it mirrors, the file holds one `[[registry]]` that copies the admin's effective entry for that prefix (`location`, `insecure`, `blocked`, its mirrors) and puts first `[[registry.mirror]] location = "<mirror.address>/<registry host>"` with `pull-from-mirror = "all"`.
  - It writes the mirror's `ca.crt`, `client.cert` and `client.key` to `/etc/containers/certs.d/<mirror.address>/`, each by temporary file and rename (D55).
  - After writing or removing the drop-in, `configure` and `unconfigure` run `systemctl reload crio`. `unconfigure` removes the drop-in, reloads, then deletes the certificates (D32). Both recognise their files by path.
  - `check-config` exits 1 when a mirrored registry's effective entry, after every drop-in, lacks the mirror first or differs from the admin's entry in another field. `configure` rewrites it.
  - The mirror answers `GET /v2/` with 200, and never answers 401.
  - A manifest request by tag: the mirror resolves the tag itself at upstream, with the node's registry config, never from peers (D6). It then serves that manifest, and the manifests and blobs below it, from peers or upstream. When it cannot resolve the tag, for example because upstream answers 401 to an image that needs a pod pull secret, it answers 404, and CRI-O pulls the whole image from upstream.
  - Once the mirror has served a manifest, it serves every blob below it, from peers, then upstream.
  - Upstream access on CRI-O (D17) reads `/etc/containers/registries.conf` and its drop-ins, skipping its own; per-host certificates in `/etc/containers/certs.d/`, then `/etc/docker/certs.d/`; and credentials from `global_auth_file`, else the files go.podman.io/image reads for root, starting with `/run/containers/0/auth.json`.
  - Verification starts when the mirror resolves a tag or serves a manifest (D22).
- **Because:**
  - CRI-O takes the manifest and every blob of an image from the first source that serves the manifest (go.podman.io/image v5.40.0 `docker/docker_image_src.go:56-165`). It has no per-request fallback like containerd's `hosts.toml`.
  - A later `[[registry]]` with the same prefix replaces an earlier one whole, and drop-ins load in file-name order (v5.40.0 `pkg/sysregistriesv2/system_registries_v2.go:933-942`). Hence the late name and the copied fields.
  - CRI-O reads drop-ins only on SIGHUP: `auto_reload_registries` is false by default in 1.35, 1.36 and 1.37 (v1.37.2 `pkg/config/config.go:769-772`, watcher `server/server.go:1193-1245`).
  - go.podman.io/image searches `certs.d` directories for each new client (`docker/docker_client.go:150-193`).
  - Resolving tags at upstream keeps D6's guarantee: no peer can answer a tag.
  - **Measured** (CRI-O spike 03, M0b, CRI-O 1.35.10, 1.36.7 and 1.37.2, locally on arm64 and in CI run 43021182508 on amd64 and arm64):
    - With `pull-from-mirror = "all"`, `crictl pull` and a kubelet pod by tag sent the mirror `GET /v2/`, then `GET /v2/docker.io/library/busybox/manifests/1.37`, the tag, with the client certificate. On a 404 the whole pull went upstream and succeeded.
    - With `digest-only`, a pull by tag sent the mirror nothing, and a pull by digest sent it the manifest by digest. Kubelet pulls most images by tag, so `digest-only` would bypass the mirror for them.
    - A mirror holding the index by tag, the platform manifest, the config and the layer served all four, and CRI-O fetched nothing upstream. A blob already in CRI-O's storage was not requested.
    - A mirror holding all but the layer failed the pull: `reading blob sha256:…: fetching blob: StatusCode: 404`.
    - A client without a certificate failed the handshake (`peer sent no certificates`).
    - Regenerated certificates were used by the next pull, with no reload of CRI-O.
    - A drop-in written without reload changed nothing. After `systemctl reload crio`, the journal logged `Applied new registry configuration` and pulls went to the mirror. After removal and reload, they did not.
    - With `crictl pull --creds`, CRI-O sent the mirror no `Authorization` header. After a 401 with a Basic challenge, it sent those credentials, meant for `docker.io`, to the mirror as Basic.
    - Neither the drop-in with an empty mirror nor a stopped mirror (connection refused) cost more than the noise of pulling from Docker Hub. Median of three pulls of `busybox:1.37`, without the drop-in, with an empty mirror, with the mirror stopped: 1520, 1482 and 1525 ms locally; within 65 ms of each other on every leg of the CI run. Earlier CI runs scattered by up to 760 ms either way.
- **Cost:** on CRI-O the agent sits in the path of every pull from a mirrored registry, and relays what it fetches from upstream. When it is down, CRI-O pulls from upstream.
- **Revisit when:** CRI-O gains a per-blob fallback across sources.

## D67: On CRI-O, the agent serves from its own blob cache, which the mirror fills (amends D5, D7; amended by D88, D102, D205, D337)

- **Decision:**
  - On CRI-O, the *blob cache* `/var/lib/speculaire/blobs/` replaces D5's content directory. It holds, by digest, every manifest and blob the mirror served to CRI-O. The peer API and the mirror read from it.
  - The mirror fills it with what it fetches for CRI-O, from peers or upstream (D66). It streams each blob to CRI-O and to a temporary file at once while hashing it (D7), and holds back the last chunk until the digest matches. On a match it sends the chunk and keeps the file by rename. On a mismatch it deletes the file and closes the connection without the chunk, so CRI-O never receives a whole wrong blob, and the mirror then treats the peer as D52 says.
  - A `Range` request for a blob the cache holds is served from the file. Any other `Range` request is relayed unhashed, as on containerd (D7's limit).
  - `blob_cache.max_size` (default `"20GiB"`, live) bounds it. Above the bound, the agent evicts the least recently served blobs first, and the blobs of images in CRI-O's image list (D65) last.
  - The agent announces each digest it keeps and withdraws each digest it evicts. At startup it deletes leftover temporary files and announces the rest.
  - `peer.max_uploads` (D24) bounds uploads from the cache as it does from containerd's content directory.
- **Because:**
  - CRI-O keeps no compressed blob: a layer keeps its compressed digest and size, and a tar-split of its uncompressed diff (go.podman.io/storage v1.63.0 `layers.go`). Peers need the compressed bytes, by digest.
  - Filling while serving costs CRI-O's pull nothing and fetches each blob once. Fetching again after CRI-O's pull would double upstream traffic.
  - go.podman.io/image resumes a short body with `Range: bytes=<offset>-`, and fails when the answer is not a matching `206` (v5.40.0 `docker/body_reader.go:139-190`). A wrong blob then ends in a failed pull, which kubelet retries with back-off, and D52 sends the retry to another peer.
  - **Measured** (CRI-O spike 04, M0b, CRI-O 1.35.10, 1.36.7 and 1.37.2, 1.37.2 locally on arm64 and all three in CI run 43032258229 on amd64 and arm64):
    - After a direct pull of `nginx:alpine` (8 layers, 26.3 MB compressed, 64.0 MB unpacked), no file in `/var/lib/containers/storage` of a layer's compressed size had its digest.
    - Two cold pulls each, direct, then through a proxying mirror with an empty cache. Locally: 2219 and 2023 ms direct, 2080 and 2017 ms proxied; CRI-O CPU 420 and 410 ms direct, 390 and 390 ms proxied; mirror CPU 250 and 240 ms. In CI, proxying added 20 to 560 ms to a pull of 1.0 to 1.9 s, CRI-O CPU did not grow, and the mirror used 260 to 460 ms of CPU. A warm pull from the cache took 603 ms locally and 703 to 1034 ms in CI. The cache held 26.3 MB: the layers, the config and two manifests.
    - Early CI runs stalled at the end of a response until the mirror flushed its TLS stream after each one: tokio-rustls 0.26.6 returns from a write with the tail still buffered when the socket is full (`src/common/mod.rs:278-312`).
    - A second node, whose mirror took the first node's mirror as its upstream over mTLS, pulled the image; the first node served every request from its cache and fetched nothing.
    - With the mirror flipping a byte of each blob, it kept nothing, and the pull failed: `parsing image configuration: unexpected EOF (after reconnecting, server did not process a Range: header, status 200)`. CRI-O had asked for the config blob twice.
- **Cost:** up to `blob_cache.max_size` of disk on each CRI-O node, on top of CRI-O's own storage, and 10 to 18 ms of agent CPU per MB proxied.
- **Revisit when:** CRI-O or go.podman.io/storage keeps compressed blobs.

## D73: A stalled peer fetch moves to the next peer (amends D7; amended by D102, D306)

- **Decision:**
  - A peer fetch that receives no bytes for `peer.stall_timeout` (default `5`, live) is aborted and counts `speculaire_peer_fetches_total{result="timeout"}`. The timer restarts with every chunk received, and covers the wait for the response's headers.
  - The agent then resumes from the next peer with `Range`, as for a peer that dies mid-copy, or falls through when no peer is left.
  - The stalled peer is not denied: D52 denies only a wrong digest, and a slow node may be busy rather than bad.
- **Because:**
  - A peer that keeps its connection open and sends nothing would otherwise hold the runtime's pull until its own timeout, which neither containerd nor CRI-O sets per blob.
  - A timer on silence, not on the whole transfer, does not penalise a large layer coming at a steady rate.
- **Measured (M3 step 05):** with the serving node stalled by `netem loss 100%` mid-blob, a 16 MiB pull completed from the next peer 5.3 to 5.8 s after it started, on containerd 2.4 and CRI-O 1.37 (D102).
- **Revisit when:** a loaded node stalls for more than 5 s while still sending, or pulls report the 5 s wait as too long.

## D83: The CRI-O drop-in copies the admin's entry of every mirrored registry, and the mirror's location is the entry's (amends D66; amended by D88)

- **Decision:**
  - **Which registries:** the prefixes of the new restart key `mirror.registries` (default `["docker.io", "registry.k8s.io", "quay.io", "ghcr.io"]`; a host and an optional port, no path or wildcard), and every prefix of the admin's effective config, read with every file but `99-speculaire.conf` (D80). CRI-O has no `_default`, so a registry the admin never named gets an entry only when it is in `mirror.registries`.
  - **Left out, and named in the output:** a blocked registry, an entry with no location (a wildcard prefix names no registry to relay), and an entry at the mirror's own address.
  - **Each entry** is the admin's, with its `location` and `insecure` as they are, and a first `[[registry.mirror]]` with `location = "<mirror.address>/<location of the entry>"` and `pull-from-mirror = "all"`. The library refuses `mirror-by-digest-only` beside a `pull-from-mirror`, so an entry that has the flag loses it and each of its own mirrors gets `pull-from-mirror = "digest-only"`, which is what the flag means. The entries come in prefix order.
  - **Certificates:** `ca.crt`, `client.cert` and `client.key` in `/etc/containers/certs.d/<mirror.address>/` (0644, 0644, 0600), the parts of `client.pem`. A directory of `certs.d` holding the mirror's previous CA, of an address it had before, is removed.
  - **Reload:** `configure` and `unconfigure` run `systemctl reload crio` every time, not only when a file changed. `unconfigure` removes the drop-in, reloads, and only then deletes the certificates.
  - **`check-config`** names the drop-in when it is missing, when its text is not what `configure` writes for the admin's config now, and, for each mirrored prefix, when the entry CRI-O ends up with, after every file, is not the drop-in's: a file named after `99-speculaire.conf` replaces the entry, which `configure` cannot undo, so it says so as a note.
  - **Paths** are the defaults of go.podman.io/image for root (D80); a CRI-O whose `registries_conf` or `registries_conf_dir` points elsewhere is not followed.
- **Because:**
  - A later `[[registry]]` of a prefix replaces an earlier one whole (D66), so an entry that only added the mirror would drop the admin's mirrors and `insecure`.
  - CRI-O replaces a reference's prefix with the mirror's location, so the mirror receives `/v2/<location>/…`, the name of the registry itself: it finds the upstream without redoing the admin's prefix rewriting, and a wildcard prefix with a location works.
  - A reload that fails after the files were written must run again, and it finds nothing to change; and certificates deleted while CRI-O still has the drop-in in memory fail every pull from a mirrored registry.
- **Measured (M2 step 03, arm64, Docker):** on CRI-O 1.37.2 `speculaire configure` wrote the drop-in and the three certificate files, the journal logged `Applied new registry configuration`, and `crictl pull docker.io/library/busybox:1.36.1` sent `GET /v2/` to a TLS server on `127.0.0.1:7480` with the client certificate; with that server killed the pull went on to Docker Hub and succeeded. `unconfigure` kept an admin's `50-admin.conf` with an edit made after `configure`, and a pull after it succeeded; the same on the three CRI-O legs of each architecture in CI run 43182634661.
- **Revisit when:** CRI-O gains a per-blob fallback across sources (D66), or a node's CRI-O sets `registries_conf` (D80).

## D85: The mirror is hyper over TLS 1.3, finds a held blob by its digest in the content directory, and is checked by the distribution-spec suite (amends D5, D14, D55, D82; amended by D102, D108, D110, D123, D129, D298, D361)

- **Decision:**
  - **Stack:** crate `speculaire-mirror`. `hyper` 1 (HTTP/1 only) serves each connection that `tokio-rustls` accepts, with rustls on aws-lc-rs and no `tls12` feature, so TLS 1.3 is the only version the binary has. `WebPkiClientVerifier` requires a client certificate that the local CA signed (D14). A client has 10 s for the handshake and for its request headers. The router is a `match` on the path, not axum's: a name has any number of segments, which axum's routes cannot match before `/blobs/<digest>`.
  - **Certificates:** the agent reads `ca.crt`, `server.crt` and `server.key` from the new restart key `mirror.directory` (default `/var/lib/speculaire/mirror`; `configure` writes there too, so the key moves both). It stops at startup, naming the directory and `speculaire configure`, when they cannot be loaded (D55). Each accepted connection checks the three files' stamps (D108), at most once a second, and takes new files up when they changed and load; files that do not load leave the last good ones in use and are logged (D14, Measured).
  - **Routes:** `GET /v2/` is 200. `GET` and `HEAD` of `/v2/<name>/manifests/<digest>` and `/v2/<name>/blobs/<digest>` serve what the node holds, whatever `<name>` and `?ns=`. Everything else is a 404: a tag (D6), `referrers`, a digest the node lacks, a method that is not `GET` or `HEAD`, a path of no route. The mirror never answers 401, 408 or 429; it answers 206 and 416 to a `Range`.
  - **Bodies:** a blob has `Content-Type: application/octet-stream`, `Docker-Content-Digest`, `Content-Length` and `Accept-Ranges: bytes`. A manifest is read whole (4 MiB at most) and has the `mediaType` it names, or the one its shape implies (`manifests`: an index; `config` or `layers`: an image manifest); bytes that are no manifest are a miss. One range, `a-b`, `a-` or `-n`, is `206` with `Content-Range`; one that starts past the end, or ends before it starts, is `416` with `Content-Range: bytes */<size>` (the conformance suite's `bytes=500-0` wants it); a list of ranges, another unit and text that is no range are ignored, and the whole body follows.
  - **Finding a blob:** the file `blobs/<algorithm>/<hex>` under `/var/lib/containerd/io.containerd.content.v1.content` (D5), with no call to containerd. Only when the file is missing does the mirror ask containerd's `Content` service, namespace `k8s.io`, `Info` for the size and then `Read`, over a channel it keeps; a service that is not there, or has gone, is a miss. A directory where the file should be is a miss; any other failure to look is an `error`, answered 404.
  - **Metrics** (D34): `speculaire_mirror_requests_total{kind,result}` (`served`, `fall_through`, `error`), `speculaire_mirror_bytes_total{source="local"}` and `speculaire_mirror_first_byte_seconds{kind}`, all there from startup. A ping is not counted.
  - **Conformance:** `just conformance` runs `opencontainers/distribution-spec`'s suite at the commit pinned in the justfile, in the Go image, against the musl binary in a container: `configure --runtime containerd`, the agent, content (an index, a manifest, a config, two layers) placed in the content directory by `conformance/run.sh`, and `socat` presenting the client certificate for the suite, which sends none. The suite runs read-only (`OCI_API_PUSH=false`, `OCI_RO_DATA_*`). The two tests that pull by tag fail, as `conformance/expected-failures.txt` lists with their reason; `conformance/check` fails on any other failure, and on a listed test that does not fail. It reads the suite's console report: at the pinned commit the suite panics writing `results.yaml` when push is off, and so writes no `junit.xml`. Its range tests need push, so they do not run; ranges are tested in the mirror's own tests. `just conformance` runs in the `musl` job of CI, on both architectures.
- **Because:**
  - The runtime asks for content by digest, and the content directory is a path by digest: no call per request, which keeps a miss, the common case on containerd, at the cost of one `open` (D5).
  - A TLS version that the binary does not have cannot be negotiated, and both runtimes speak 1.3 (D14, Measured).
  - Every distribution error is a fall through (ARCHITECTURE.md § Vocabulary), so no status of the mirror's can start a retry on the same host.
- **Measured (M2 step 04, arm64, Docker):**
  - `just conformance`: 14 tests passed and the 2 listed failed.
  - On a worker of the CRI-O 1.37 leg, 1000 requests for a digest that the node does not hold, on one connection: p50 83 µs, p99 0.27 ms, max 68 ms (the connection's first request).
  - `crictl pull docker.io/library/busybox:1.36.0` sent the mirror a manifest request that counted as `fall_through`, and the pull succeeded, on containerd 2.4 and CRI-O 1.37; a client without the certificate, and one that did not trust the CA, were refused.
- **Revisit when:** a node needs a mirror on TLS 1.2, or the suite's `results.yaml` panic is fixed upstream: then `check` reads `junit.xml`.

## D88: The upstream client is our own on hyper; the relay on CRI-O keeps a blob cache and tokens per host and scope (amends D17, D53, D67, D83; amended by D111, D119, D123, D129, D218, D298, D308, D309, D356, D385)

- **Decision:**
  - **Client:** crate `speculaire-registry`, our own on `hyper` 1 and `tokio-rustls`, not `oci-client`. It asks an *endpoint* (D89) for one `GET` or `HEAD` and returns the status, the headers and the body still to be read, so the relay streams a blob to CRI-O and to a temporary file while hashing it (D7, D67). TLS is built per endpoint from its own trust (the CA files, a client certificate, `insecure`), on the system's roots (`rustls-native-certs`) and aws-lc-rs; one connection pool per distinct trust. TLS 1.2 is enabled for the upstream client only: registries that a runtime reaches may speak nothing newer, and the mirror's server config still names 1.3 alone (D85).
  - **Authentication:** a 401 with a `Bearer` challenge is answered with a token from its `realm`, with `service` and `scope` (the challenge's, else `repository:<name>:pull`): a `GET` with the login as Basic, or anonymously; with an identity token, a `POST` of `grant_type=refresh_token` as go.podman.io/image does. A 401 with a `Basic` challenge is answered with the login. A challenge that nothing answers leaves the 401 as the answer, a fall through. Tokens are kept in memory per host and scope until nine tenths of their `expires_in` (60 s without one) and are replaced once when a registry stops accepting one. A redirect is followed up to five times; the `Authorization` and the endpoint's own headers go only to the endpoint's own `host:port`, and not over plain HTTP, to a redirect or a realm, when the endpoint speaks HTTPS (D309). Every credential and token is a `SecretString`, an `Authorization` value is marked sensitive, and tracing records the method, the host, the path and the status, never a header (D37).
  - **Relay:** on CRI-O, `speculaire-mirror`'s `Relay` answers every manifest and blob request (D66). A manifest by tag is resolved at upstream with the `Accept` CRI-O sent, never from a peer (D6); one that upstream refuses, such as an image that needs a pull secret, is a 404, and CRI-O pulls it itself. A manifest it serves is kept in the blob cache by its digest, and its children (`config`, `layers`, `manifests`) become the blobs the relay will serve below that name: a blob of no served manifest is a 404, though upstream has it. Sources are tried in the order the registry config gives: the first endpoint that answers 200 wins; a 404 or a failure moves on. A manifest whose bytes are not the digest asked for is not kept and not served.
  - **Blob cache:** `<blob_cache.directory>/blobs/<algorithm>/<hex>`, `<directory>/tmp/` for what is being written. `blob_cache.directory` (default `/var/lib/speculaire/blobs`, restart) and `blob_cache.max_size` (D67). A blob is streamed to CRI-O and to a temporary file; its last chunk is held back until the digest matches, then the file is renamed in. On a mismatch, or when upstream breaks off, the file is deleted and the connection closed without the chunk. A blob the cache holds is served from the file, ranges included; any other `Range` is relayed as upstream answers, unhashed and not kept. Above the bound the cache evicts the blobs least recently served first and the blobs of images in CRI-O's `ListImages` last (D65), when a fill pushes it over; leftover temporary files are deleted at startup. `speculaire_blob_cache_bytes`, `speculaire_blob_cache_evictions_total` and `speculaire_mirror_bytes_total{source="upstream"}` count it (D34).
  - **Digests** of the relay are computed with aws-lc-rs, the provider rustls already uses (D13); manifests are parsed by `speculaire-oci`, which reads the children of an image manifest and of an index and nothing else, with a fuzz target `manifest`; the challenge parser has `www_authenticate`, and the token endpoint's answer `token_answer`.
  - **Drop-in:** the CRI-O drop-in of `configure` leaves out a registry whose prefix has a port. CRI-O replaces the prefix by the mirror's location, which carries the registry as a path component (D83), and a name there has no colon, so such a registry is pulled directly by CRI-O and the mirror never sees it. `configure` reports it as left alone, with that reason.
  - **Unit:** `ProtectHome=read-only` in `packaging/speculaire.service`: the registry config the relay reads may sit below `/root` (`~/.docker/config.json`, D80).
- **Because:**
  - `oci-client` hands back a whole body or a stream whose TLS is configured per client, not per host, and holds its own token cache: the relay needs per-endpoint trust, a body it can hold back by one chunk, and no secret in a place it does not control.
  - Tokens per host and scope are what registries scope them by; a token kept past `expires_in` fails a pull in the middle, so the client stops using it a tenth early.
  - A relay that served any blob it could fetch would be an open proxy for the registry's credentials; the set of served manifests bounds it to what CRI-O was told to pull.
  - A blob is the only thing that must be whole and right before CRI-O sees its end (D67); holding the last chunk back turns a wrong body into a failed pull that kubelet retries.
- **Cost:**
  - A second HTTP client stack in the binary (hyper, shared with the mirror), a TLS 1.2 build of rustls in the client, and the aws-lc-rs digest dependency.
  - Each request to a registry that challenges with `Basic` goes out twice, first without the login, where containerd sends the login at once to a host that challenged before (v2.4.3 `core/remotes/docker/authorizer.go:121-144`, `:195-209`). The client does not remember the challenge (the user, 2026-12-24): such registries are few and self-hosted, and the password goes only where a 401 asked for it.
- **Measured (M2 step 06):** the relay spent 3.4, 4.2 and 7.2 ms of CPU per MB (three cold pulls of `nginx:alpine`, 26.3 MB cached, `on_crio_the_relay_costs_at_most_18_ms_of_cpu_per_mb`, CRI-O 1.37 kind node on arm64), inside D67's 10–18 ms. `just fuzz www_authenticate 60`: 263,775 runs, `just fuzz manifest 60`: 182,123 runs, no crash. `just e2e crio 1.37` and `just e2e containerd 2.4` pass, the nine `relay` tests of each. The planted corrupt upstream (a proxy flipping the 100th byte of every blob) leaves the cache empty of that blob and CRI-O without the whole blob.
- **Revisit when:** `oci-client` streams a body through a hasher with a TLS config per host, or M4's referrers need a client feature this one lacks; or pulls from a registry with `Basic` are seen slowed by the second request.

## D89: A `Registries` trait gives the relay its sources; CRI-O's auth file is the one its own config names (amends D17, D80; amended by D91, D92)

- **Decision:**
  - **Trait:** `speculaire_runtime::registries::Registries` has one method, `sources(name, reference) -> Vec<Source>`: for an image name (`docker.io/library/busybox`) and a tag or a digest, the sources in the order the runtime tries them. A `Source` has `candidates` (endpoints to try in turn), the `repository` at that registry and the `Credentials`. An `Endpoint` has `https`, `authority`, `root` (`/v2`, or the prefix of a registry that serves its API below one), an optional `namespace` (`?ns=`, containerd's mirrors), `tls` (CA roots, client certificate, `skip_verify`) and `headers`. The client and the relay depend on the trait and its types alone, never on a runtime or its files; a registry a runtime blocks has no source.
  - **containerd** (`ContainerdRegistries`): `config.toml` (`config_path`, `registry.configs`), `imports` and `hosts.toml` through `speculaire-registry-config`, in the snapshot of D91. The hosts come in `hosts.toml` order with the registry itself last (its `server`, or the default); a host without the `pull` capability is skipped for a blob and one without `resolve` for a tag. A host that is not the registry carries `?ns=<registry>`. A host that has TLS files and `http` is tried on HTTPS, then HTTP. Credentials are those of `registry.configs` for the endpoint's own host (the CRI image service reads them so, v2.4.2 `internal/cri/server/images/image_pull.go:108,143,545`): a user name and password, an `identitytoken`, or `auth` Base64 (`ParseAuth`); a mirror's login is never sent to the registry. The deprecated `mirrors` table is an error naming the key (D78).
  - **CRI-O** (`CrioRegistries`): `registries.conf`, its drop-ins without `99-speculaire.conf`, `certs.d` and the credential files, through the `crio` module of `speculaire-registry-config` (D80), each endpoint of a source with the mirrors first and the registry's location last (`insecure`: HTTPS without verification, then HTTP); a blocked registry has none. The credential of an endpoint is the repository's entry, then the registry's.
  - **CRI-O's auth file** is `[crio.image] global_auth_file`, read from `GET /config` on `crio.sock` (D64), never from `crio.conf` files: the agent does not know which files CRI-O read, or its environment, and the socket answers with what it runs. A file it names is the only credential file (D80); when it names none the default search applies.
  - **Credential helpers** are not run (D80): a registry whose credentials lie behind one is asked anonymously, and the log says which helper.
- **Because:**
  - The relay has to be runtime-agnostic for M4's referrers and M5's verification, which fetch from the same registries; a trait with the runtime's own types keeps `crates/registry` free of any file format.
  - The agent cannot see CRI-O's flags or environment, and parsing `crio.conf` and its drop-ins would be a second reading of what CRI-O has already merged; the socket gives the effective value (D64).
  - containerd has no credential helpers and keeps its logins in `registry.configs` per endpoint host, so a mirror's login must not be sent to the registry.
- **Measured (M2 step 06):** with `global_auth_file` unset the default search applies; the Bearer registry (`registry:2.8.3` behind `docker_auth` 1.14.0, a CA known only to the node's registry config) pulled through the relay with the credentials of `/run/containers/0/auth.json`, and the journal at `log.filter = "trace"` held neither the password, the Basic string nor a token (`eyJ`).
- **Revisit when:** a CRI-O whose `crio.sock` does not serve `GET /config`, or M5 needs the trait to give a registry's whole host list rather than the sources of one image.


## D100: The peer API shares the mirror's parser, caps blob bodies, and opens on the address the first stream fixes (amends D24, D36; amended by D103, D123, D124, D177, D238, D297)

- **Decision:**
  - **Routes:** `speculaire_mirror::peer` answers `GET` and `HEAD` of `/v2/<name>/manifests/<digest>` and `/v2/<name>/blobs/<digest>`, with one `Range` at most, through the mirror's own request parser and responses (D85). The name is not read: content is keyed by digest. Everything else is a 404: `/v2/`, tags, referrers, other methods, and a digest the node no longer holds, as when containerd's garbage collector deleted it without an event (D99).
  - **Source:** what the node announces (D99): the runtime's `Content` (containerd: `k8s.io`) or, where the node relays, the blob cache.
  - **TLS:** the node identity's server config (`Credentials::server`, D95), TLS 1.3, ALPN `http/1.1`; a client without a kubelet certificate of the cluster CA is refused in the handshake.
  - **Cap (D24):** only a blob's `GET` counts against `peer.max_uploads`, from its headers until hyper drops its body; a `HEAD` and a manifest (4 MiB at most) do not. `auto` is 4 × the CPUs the agent may run on. The key is live: a reload moves the cap for the next body.
  - **Opening (D36):** the agent opens the peer API on exactly the peer address its client fixes, `peer.address` or the local IP of the first stream with port 7481 (`Client::fixed_peer_address`). An address it cannot listen on, such as a `peer.address` the node does not own, is logged; the agent runs on without a peer API, and fetchers fall through to other peers.
  - **Shutdown (D39):** step 2 answers every new peer request `503`, `HEAD` included; step 4 closes the listener and waits, up to `shutdown.drain_timeout`, for every connection to send its response and close (D103), then cuts what is left.
  - **Metrics:** `speculaire_peer_uploads_total{result}` counts `served` for a request that found its content, `busy` for every `503`; `speculaire_peer_upload_bytes_total` counts blob bytes, as `speculaire_mirror_bytes_total` does.
- **Because:**
  - One parser for the runtime's requests and the peers' keeps one fuzz target (`mirror_request`) and one set of `Range` rules; a peer never needs a tag, since the reflector maps digests only (D6).
  - A manifest or a `HEAD` costs no uplink to speak of; capping them would turn a flash crowd's small requests into `503`s while the bodies they wait for go out.
  - The address must match what the reflectors announce, or peers dial a port nobody listens on; binding it rather than every interface keeps the API off the interfaces the admin did not choose.
- **Measured (M3 step 04):** `just e2e containerd 2.4` and `just e2e crio 1.37` pass `e2e/tests/peer.rs` in 1.1 s and 0.8 s: the second worker's peer API serves a pulled 1 MiB layer whole (SHA-256 checked) and its first 100 bytes as a `206` to the first worker's kubelet certificate, and refuses a client without a certificate and one with kube-apiserver's `apiserver-kubelet-client` certificate, of the cluster CA but not a node's. In `crates/mirror/src/peer/tests.rs`, with `peer.max_uploads = 1`, a second `GET` of a body while a 64 MiB one is in flight answers `503` at once, and once stopping a new request answers `503` while the 64 MiB body in flight completes. The agent's own drain is D110's test.
- **Revisit when:** peers need a request the mirror's parser does not route, or a node must serve on several addresses.

## D102: The fetcher races and hedges the holders, resumes with `Range`, and on containerd serves nothing it has not checked (amends D7, D24, D52, D66, D67, D73, D85, D98; amended by D103, D123, D126, D196, D205, D222, D244, D298)

- **Decision:**
  - **Where:** `speculaire_mirror::fetch::Fetcher`, linked once P2P starts to a `Lookup` (the agent's adapter over the reflector client) and the node identity. Before that, or when the lookup fails, names no holder or only denied ones, the pull falls through (D66).
  - **Race:** the first holder is asked at once, one more at each hedge delay, up to 4 at once. A holder that fails, answers `503` (D24) or `404` (a blob it no longer holds, D100) gives its turn to the next at once. The first good head wins; the others are dropped and stay candidates for a resume. Hedge delays are the 80th, 85th and 90th percentiles of the last 256 times peers took to give a good head, 50 ms at least, after Spegel v0.8.0 (`pkg/registry/registry.go:132`).
  - **Identity:** each connection requires the certificate of the node the lookup named (`Credentials::client`, D16, D95).
  - **Resume (D73):** each head, and each frame of a body, waits `peer.stall_timeout` at most. A body that breaks off or stalls resumes from the next holder with `Range: bytes=<offset>-`, whose `206` must give the same size. A stalled peer is not denied.
  - **containerd:** a `GET` without `Range` of a digest the node lacks is fetched whole and checked before the first byte goes out, in an unnamed file under `<blob_cache.directory>/staging`; a manifest whose peer says it is over 4 MiB (D85) is not fetched. A mismatch denies every peer that sent part of it and starts over without them, 3 times at most; then the pull falls through. A `HEAD` or a `Range` of a digest the node lacks falls through, as before.
  - **CRI-O (D67):** the relay asks peers before upstream for a blob's `GET` without `Range`, streams it as it streams upstream's (hashed, kept in the blob cache, last chunk held back) and on a mismatch fails the pull, which kubelet retries without the denied peers. Manifests and ranges still come from upstream.
  - **Denial (D52):** in memory, by node name, for `peer.deny_ttl`; each denial logs a warning and, with the audit on, a `peer` event (D37).
  - **Sockets:** every connection the agent opens or accepts, mirror, peer API and reflector, sets `TCP_NODELAY`.
  - **Metrics:** `speculaire_peer_fetches_total{result}` counts each failed request and each whole body (`ok` or `digest_mismatch`); hedge losers are not counted. `speculaire_peer_hedges_total` counts hedged requests, `speculaire_mirror_bytes_total{source="peer"}` the bytes sent on, and `speculaire_lookup_seconds{result="hit|miss|error"}` the agent's lookups (`NoMember`, before any reflector answers, is not timed).
- **Because:**
  - containerd keys an ingest by a stable ref and resumes it on its next attempt (`core/content/helpers.go:192-245`, `plugins/content/local/store.go:501-528` at v2.4.2), so a wrong byte it receives poisons every retry until the ingest expires. Checking before sending is the only way a wrong peer costs time, never a pull.
  - CRI-O reads a blob once and copies nothing back; holding the last chunk keeps a wrong blob from committing, and the denial sends kubelet's retry elsewhere.
  - Spegel's hedge waits for the slow tail rather than a fixed delay, so one slow peer does not slow every pull while a healthy cluster sends few duplicate requests.
  - A miss on containerd now waits for a lookup, a small gRPC message: with Nagle's algorithm it waited for the reflector's delayed ACK, and a fall-through took 32 ms at the median.
- **Limit:**
  - On containerd the response's headers wait for the whole blob; containerd gives up on headers after 30 s (`core/remotes/docker/registry.go:254-268`) and pulls it from upstream instead.
  - The staging file is not counted against `blob_cache.max_size`.
- **Measured (M3 step 05, arm64, Docker):**
  - `e2e/tests/fetch.rs` passes on containerd 2.4 (IPv4) in 62 s and on CRI-O 1.37 (dual-stack, fetches over IPv6) in 58 s: an image pulled on A comes to B with no blob `GET` at upstream; a peer whose certificate names another node than the lookup is refused and the pull falls through; a corrupted blob on A is denied with the warning and the audit `peer` event, containerd's pull succeeding from another peer and CRI-O's first pull failing (`Digest did not match`) and kubelet's retry succeeding.
  - A 16 MiB blob that A sends at 16 Mbit/s, C after a 1 s delay: with A's agent killed after 1 MiB, B's pull completed in 1.54 to 1.90 s on containerd and 1.56 s on CRI-O; with A stalled by `netem loss 100%`, in 5.33 to 5.78 s and 5.37 s, `peer.stall_timeout` at its 5 s default (D73). Once the qdisc was removed A served the next fetch.
  - In `crates/mirror/src/fetch/tests.rs`, with `peer.max_uploads = 1`, a holder answering `503` handed the fetch to the next with no hedge; a TCP relay that cuts or stalls a body checks the resume.
  - 1000 misses on one connection to a worker's mirror (`e2e/tests/mirror.rs`): before `TCP_NODELAY`, p50 32 ms and p99 140 ms on containerd; after it, p50 0.27 ms and p99 0.47 ms, with p99 up to 17 ms in some runs on Docker Desktop. The test's bound is now 25 ms, D98's 20 ms lookup p99 plus the 5 ms the mirror took alone in M2; CRI-O, which asks no peer for a miss, measured p99 1.1 ms.
  - `just fuzz peer_response 60`: 172,583 runs, no crash.
- **Revisit when:** a blob that takes peers more than 30 s to send is common on containerd; then serve it as it comes and let a mismatch fail one pull, as on CRI-O.

## D108: The mirror reloads its certificates when a D93 stamp of their files changes (amends D85, D93)

- **Decision:** `speculaire_mirror::tls::Tls` holds a `speculaire_runtime::watch::Watch` of `ca.crt`, `server.crt` and `server.key`, stamped before each read. An accepted connection compares it, at most once a second as before (D85), and reads the files again when a stamp differs or a file appeared or went.
- **Because:** D85 compared modification times only, so files replaced with their times kept (`cp -p`), or written within one tick of the kernel's coarse clock, stayed unread until the next change or a restart: the flaw D93 fixed for the config poll. One watch serves both.
- **Measured (arm64, local run):** `crates/mirror/src/tls.rs`'s test that rewrites the files and sets their modification times back failed on the previous code and passes now.
- **Revisit when:** a filesystem keeps D93's stamp across edits the mirror must see.
## D110: The content directory is below the `root` of containerd's config (amends D5, D85)

- **Decision:**
  - The mirror reads blobs from `<root>/io.containerd.content.v1.content`, `root` being the last one set in containerd's config and its imports, or `/var/lib/containerd` when none is or the config cannot be loaded (`containerd_config::load_root`).
  - `apps/speculaire/tests/agent.rs` gives containerd's config a temporary `root`, serves a 64 MiB blob from it over the mirror, and stops the agent mid-body: the body arrives whole, so the mutants of `shut_down` and `Mirror::stop` are no longer excluded.
- **Because:**
  - containerd places each plugin's directory below `root`, by the plugin's ID (v2.4.2 `cmd/containerd/server/server.go:171`); a node whose `root` moved to another disk had no blob served from its directory.
  - Before, no agent test could serve a blob: the content directory was fixed below the host's `/var/lib/containerd`, which on the CI runner exists and cannot be read.
- **Cost:** containerd's `--root` flag overrides the config and the agent cannot see it; such a node serves from its content service only, as when the directory is missing (D85).
- **Revisit when:** a supported setup sets `--root`.

## D111: The upstream client names itself `speculaire/<version>` in `User-Agent` (amends D88)

- **Decision:** every request of `speculaire-registry`, token requests and followed redirects included, carries `User-Agent: speculaire/<version>`, the agent's crate version. The client sets it; no setting changes it.
- **Because:**
  - A registry's log then tells the agent's requests from the runtime's, which name themselves `containerd/<version>` and `cri-o/<version> go/<version> os/linux arch/<arch>`. The M4 suites read the upstreams' access logs so (D112).
  - hyper sends no `User-Agent` of its own.
  - **Measured (M4 step 00):** the e2e upstreams log `speculaire/0.1.0` for the CRI-O relay's requests; `crates/registry/tests/client.rs` checks the header on each request of a Bearer pull redirected to another host.
- **Cost:** a registry learns the agent's version; the runtime already tells it its own.
- **Revisit when:** an operator needs to hide the version, or a registry treats the header specially.

## D115: A negative `dial_timeout` is a host containerd cannot dial (amends D78; amended by D119)

- **Decision:** `parse_hosts_file` accepts a negative `dial_timeout`, as Go's `time.ParseDuration` does (containerd v2.4.2 `core/remotes/docker/config/hosts.go:539-545`), and reads it as `DialTimeout::Expired`. The containerd `Registries` leaves such a host out of a registry's sources.
- **Because:**
  - Go's dialer sets a deadline in the past for a negative timeout (`net/dial.go:255` at go1.27.4), so every dial to that host fails at once and containerd tries the next host (`core/remotes/docker/resolver.go:343`). Leaving the host out does the same without the failed dial.
  - Refusing the value refused the whole file, so the agent kept the previous registry config (D91) while containerd pulled through the next host.
- **Limit:** a timeout of zero is parsed and not applied; D119 applies a positive one.
- **Revisit when:** Go reads a negative `net.Dialer.Timeout` otherwise.

## D119: The upstream client dials a host within its positive `dial_timeout` (amends D78, D88, D115)

- **Decision:**
  - The containerd `Registries` gives each candidate of a host its positive `dial_timeout` as `Endpoint::dial_timeout`. The upstream client bounds the TCP connect to such a candidate, name resolution included, by that time; without one, by its own 15 s. The whole open, TLS included, stays within 15 s, or within a longer `dial_timeout`.
  - A token endpoint is reached through the client of the endpoint whose challenge named it, so within its `dial_timeout`.
  - The client keeps one connection pool per trust and `dial_timeout`, not per trust alone (D88). When it makes one, it drops those no request used for 10 minutes, longer than a pool keeps an idle connection: a reload that rotates a certificate leaves its old pool unused.
  - A `dial_timeout` of zero, Go's dialer without a limit, keeps the client's own 15 s. CRI-O has no such setting: its endpoints have none.
- **Because:**
  - containerd gives a host with a `dial_timeout` its own transport, whose `net.Dialer` has that `Timeout` (v2.3.7 `core/remotes/docker/config/hosts.go:186-191`), and fetches its tokens with that client (`:209`). A mirror set to fail over within 200 ms waited 15 s for a dead host before the next one.
  - The pool is hyper's, keyed by the URI alone, and its connector has no endpoint: the timeout must key the client.
  - The client sees endpoints, not reloads: an unused pool is the sign of a replaced trust. Kept, each rotation of a client certificate added a pool and its rustls config for the agent's life.
- **Revisit when:** containerd applies `dial_timeout` beyond the TCP connect, or hosts with many distinct timeouts make the pools per key costly.

## D123: Peers that hold a tag resolve it, unless `mirror.resolve_tags` is off (amends D6, D66, D82, D85, D88, D99, D100, D102; amended by D127, D298, D331)

- **Decision:**
  - **Announcement:** each agent announces every tag the runtime lists (CRI `ListImages` `repoTags`, followed as D121 follows the image list), under the key `sha256("speculaire tag\0" + "<registry>/<repository>:<tag>")`, the name normalised as containerd names it (`speculaire_oci::tagged::Tagged`, D81): `busybox` is `docker.io/library/busybox`, and a name without a tag is no tag. The key sits beside the blob digests in the same holdings, on the same wire and index (D97, D99); a digest never collides with it, since no blob hashes to a domain-separated string.
  - **Lookup:** a manifest request by tag asks the reflector for the tag key, then asks the first 2 holders in lookup order, at once, for `GET /v2/<name>/manifests/<tag>` over the peer API. The first answer that is a manifest or an index of 4 MiB at most wins; the mirror computes its sha256 itself and serves it with that `Docker-Content-Digest`. When the two holders' answers differ, the agent logs a warning and counts `speculaire_tag_conflicts_total`. No holder, or no good answer, is a fall through. There is no max age: a holder answers what its runtime lists, as Spegel does.
  - **containerd:** the mirror's `hosts.toml` entry has `capabilities = ["pull", "resolve"]` (D82), so containerd sends the tag's `HEAD`, with the registry in the `ns` query (v2.4.2 `core/remotes/docker/resolver.go:245-277`, `:644-651`), then the manifests by digest, which a node lacking them fetches whole from peers (D102).
  - **CRI-O:** the drop-in already sends the tag (D66); the relay asks the tag's holders first, then upstream. A manifest by digest below one it served comes from the blob cache, else from peers, else upstream (D102 took only blobs from peers).
  - **Peer API (D100):** answers a tag the runtime lists with the manifest it holds under one of that image's repository digests in the same repository, an index first, since the asking node picks its own platform.
  - **Off:** `mirror.resolve_tags = false` (live) answers every tag 404 without a lookup, as D6 did; `hosts.toml` keeps `resolve`, so turning it back on needs no restart. Digest pulls are unchanged.
  - **Metrics:** `speculaire_tag_lookups_total{result="peer|miss"}`; the manifest's first byte counts under `speculaire_mirror_first_byte_seconds{source="peer"}` (D116).
- **Because:**
  - Resolving a tag upstream cost a pull from peers about 0.45 s on kind against ghcr.io, most of D106's gap behind Spegel, and a tag pull still failed while upstream was down. The user chose this design on 2026-11-16, accepting the risks in `docs/security.md`.
  - Asking 2 holders lets one dead or slow holder cost nothing, and shows a disagreement without waiting for a quorum.
  - containerd trusts the `HEAD`'s `Docker-Content-Digest` and `Content-Length` (`resolver.go:393-405`), so the digest must be the mirror's own hash of the bytes, never the peer's header.
- **Limit:** any node with a node identity can name any manifest for a tag; a moved tag keeps resolving to the old image while peers hold it, until their runtimes drop it. M5's signature check rejects an unsigned image, not an older signed one.
- **Measured** (M4 step 06, locally on Docker Desktop arm64, kind, containerd 2.4.2, Kubernetes 1.37, Spegel v0.8.1):
  - `just bench`'s update phase, the second worker's pull from the first, in seconds, Spegel / speculaire: 10MB-1 0.046 / 0.064, 10MB-4 0.060 / 0.071, 100MB-1 0.263 / 0.350, 100MB-4 0.213 / 0.246, against up to 0.8 s more than Spegel before (D106). The benchmark gave speculaire's 100MB-4 update a third sample, a copy of a create sample, so its table's p50 there is the first worker's upstream pull.
  - `e2e/tests/tags.rs`: with upstream rejected, the first worker pulled `e2e/signed:1` by tag from the second in 98 ms, upstream logging none of its requests.
- **Revisit when:** a tag must follow upstream within a bound; then add a max age, or a `HEAD` upstream that wins when it answers.


## D124: The peer API serves the artifact store and its referrers, announced beside the content (amends D99, D100; amended by D131)

- **Decision:**
  - **Announcement (D99):** the agent's holdings keep one set of keys per source: the runtime's content (or the blob cache), the artifact store, and the tags (D123). A listing of one source replaces only its own set. A key is announced while any source holds it, withdrawn when none does, and a stream's snapshot is their union. The store is an `Inventory`: a listing of its blobs, then each blob it keeps.
  - **Content (D100):** the peer API answers `GET` and `HEAD` of a manifest or a blob by digest from the runtime's content, then from the artifact store.
  - **Referrers:** it answers `GET /v2/<name>/referrers/<digest>`, whatever the name, with an image index of every artifact the store recorded about that manifest (`spec.md:620-636`, distribution-spec v1.1.1-57-g9727462): each descriptor carries the manifest's `mediaType`, `digest`, `size`, `artifactType` and its string annotations. None is a `200` with an empty list. `?artifactType=` keeps the descriptors of that type and sets `OCI-Filters-Applied: artifactType` (`spec.md:679-682`); without it, no such header. A `<digest>` that does not parse is a `400`, never a 404 (`spec.md:626-627`). A `HEAD` of referrers is a 404. Each list counts as `served` in `speculaire_peer_uploads_total`.
  - **`artifactType`:** the manifest's own, else its config's media type (`spec.md:632-634`). The legacy `.sig` manifest, which names no subject, is listed under its layer's, `application/vnd.dev.cosign.simplesigning.v1+json`.
  - **Crates:** `speculaire_mirror::referrers::Referrers`, a `Content` that names the manifests about a target, is what the peer API reads; the `Store` of `crates/artifacts` implements it, holding every root's record in memory from its start, and the agent wires it in. `crates/mirror` does not depend on `crates/artifacts`.
  - **Loopback mirror (D85):** unchanged; referrers stay a 404 for the runtime.
- **Because:**
  - One blob can sit in both the content and the store, such as the empty config every Sigstore bundle names (`sha256:44136fa3…`): a single set would withdraw it when the first source drops it, while the other still serves it.
  - The store is keyed by digest, as content is, so the repository in the path tells nothing (D100).
  - The `.sig` manifest's config is the generic image config, which names no artifact; its single layer's media type is what it is.
  - The mirror stays free of discovery and its registry access; `crates/artifacts` already sits above the runtime crates.
- **Limit:** the referrers index is a hint, not content-addressed: any node with a node identity can list any manifest, so a reader fetches each by digest and checks its `subject` (`docs/security.md`).
- **Measured (M4 step 03, locally on Docker Desktop arm64, kind):** `e2e/tests/artifacts.rs` passes on containerd 2.4 and CRI-O 1.37: once a worker discovered the signed test image, the other node, with kubelet's certificate, lists its 3 bundles (signature, SLSA, SPDX) and its `.sig`; filtered on the bundle type it gets the 3 and the header; a manifest with no artifact gives an empty list; every listed manifest and every blob they name come back matching their digest; the loopback mirror still answers referrers 404. In `crates/reflect/src/client/holdings.rs`, a digest held by the content and the store stays announced until both drop it. Each full local leg, cluster up and down included, took 286 s on containerd and 362 s on CRI-O.
- **Revisit when:** a reader needs referrers by repository.

## D127: A tag is announced once its image lists a repository digest in the tag's repository; the image list is read again 1 s after each hint (amends D121, D123)

- **Decision:**
  - **Announcement (D123):** a tag the runtime lists is announced only while its image also lists a repository digest in the tag's repository: exactly the tags the peer API resolves. `speculaire_mirror::listed::Listed` keeps both on one predicate.
  - **Image list (D121):** besides the read at each hint, the list is read once more 1 s after the last hint, as it already was 1 s after a watch starts.
- **Because:**
  - containerd's CRI plugin publishes each reference's `/images/create` event before its image store lists it (v2.3.7 `internal/cri/server/images/image_pull.go:203-217`), and a pull's tag comes before its repository digest. Hints that arrive during a read collapse into one read, so the last read of a pull could see the tag without the digest, and the list stayed so until the next full read, 60 s later. Meanwhile the node announced a tag its peer API answered 404, and a peer that could not reach upstream failed its pull: in CI run 43957679924, on containerd 2.3, the second worker's mirror answered the tag 404 in 5 ms, 0.86 s after the first worker's pull.
  - Discovery's roots are the repository digests (D121), so a pull's root waited for the same full read: in CI run 43971298793, on containerd 2.4, the control-plane had no artifact of `e2e/signed:1` 10 s after pulling it, and on an arm leg a node discovered an image 20 s after its pull.
  - An image imported without a repository digest, such as one `kind load` put there, has tags no peer API resolves: announcing them only spent the 2 holders a lookup asks.
- **Measured (locally on Docker Desktop arm64, kind, containerd 2.3.7, Kubernetes 1.37):** right after every reflector listed the first worker for `e2e/signed:1`, the second worker asked the first's peer API for the tag. Before, 5 of 300 rounds answered 404, still 404 3 s later, all while a build loaded the host. After, 300 of 300 answered 200 under a constant load. An agent logging each read saw, in 16 of 272 pulls, the last read at a hint list the tag without the digest; the read 1 s later listed it. `e2e/tests/tags.rs` passed 10 times in a row.
- **Revisit when:** containerd lists a reference before it publishes its event, or the peer API resolves a tag without a repository digest.

## D129: The CRI-O relay passes upstream's refusal on: a 429 with its `Retry-After`, a 502 when upstream failed (amends D85, D88; amended by D298)

- **Decision:**
  - **Statuses:** when no source serves a relayed manifest or blob, CRI-O gets the worst of the sources' answers: a `429` with upstream's `Retry-After`, as upstream wrote it, when one refused (D128's refusal: a `429`, or a `503` with `Retry-After`); else a `502` when one failed: no connection, a `5xx` or another unexpected status, a body that broke off, a manifest that is not the digest asked for, a `HEAD` without `Content-Length`; else a `404`. A `404`, `401` or `403` from upstream is a `404`: upstream has no such content, or denies it to the node, and CRI-O pulls it itself with the pod's secret (D66, D88). So is a manifest the relay does not read, of an unknown media type.
  - **Log:** each `429` or `502` is one `warn` line with the host, the status or the failure, the name and the reference (the digest, or the tag); a `404` stays at `debug`.
  - **Metrics:** `speculaire_mirror_requests_total{result="refused"}` counts them; a refusal's first byte counts under `speculaire_mirror_first_byte_seconds{source="fall_through"}`.
  - **Scope:** only the relay. containerd's mirror sends upstream only the checks of D298, and the mirror's other misses stay `404` (D85).
- **Because:**
  - CRI-O asks for the platform manifest only from the source that gave it the index, with no fallback (container-libs common/v0.70.0-87 `image/docker/docker_image_src.go:286-291`). A `404` there fails the pull for good: run 43761469786's CRI-O 1.36 leg failed after the relay turned Docker Hub's `429` into one.
  - containers/image retries a `429` up to 5 times, waiting `Retry-After`, at most 60 s, or a backoff from 2 s (`image/docker/docker_client.go:59-61,541-623`): passed on, the limit delays the pull rather than failing it. For the first manifest, CRI-O moves to its next source after a `502` as after a `404` (`docker_image_src.go:115-140`), and kubelet retries a pull that failed.
  - D85's "no status of the mirror's can start a retry on the same host" held for a mirror that has no upstream; the relay is CRI-O's upstream, and the retry is what the registry asked for.
- **Measured (M4 step 02, locally on Docker Desktop arm64, kind, CRI-O 1.37):** behind a proxy that answers `429` with `Retry-After: 5` to the first manifest request, `crictl pull` of a tag succeeds on CRI-O's retry, after at least 5 s; the proxy saw one `429`, `speculaire_mirror_requests_total{kind="manifest",result="refused"}` rose by 1, and the `warn` line named the proxy's host, the status, the name and the tag. The test took 11.2 s.
- **Revisit when:** containers/image falls back to another source for the platform manifest, or CRI-O pulls by itself on a `502`.

## D158: A file in a `hosts.toml` root is left out of the tree, though containerd fails its host (amends D78)

- **Decision:** `hosts::Tree::load` leaves out an entry of a root that is not a directory; a link to a directory is followed and kept. A file named as a host, `docker.io` or `_default`, gives that host no directory, and the host resolves through the next name, as when nothing is there.
- **Because:**
  - containerd stats a host path of any kind (v2.4.2 `core/remotes/docker/config/hosts.go:293-304`), then fails reading `hosts.toml` under the file (`:315-318`): every pull of that host fails, and the kubelet reports it. No pull depends on the sources the agent gives that host.
  - Refusing the tree, as an invalid `hosts.toml` does (D91), would keep the previous registry config for every host because of one stray file, such as a `README` named after a host.
- **Revisit when:** containerd skips such a file or reads a host from it, or the agent must refuse what containerd refuses.

## D201: On CRI-O with `auto_reload_registries = true`, `configure` and `unconfigure` leave the reload to CRI-O (amends D66, D84)

- **Decision:**
  - `configure` and `unconfigure` read `[crio.image] auto_reload_registries` from `GET /config` on `crio.sock` before they write. When it is true, they write or remove the drop-in and run no `systemctl`: CRI-O reads `registries.conf.d` again when a file in it changes. When it is false, they run `systemctl reload crio`, as D66 says.
  - A `systemctl reload crio` that cannot run or fails stops the command, naming `auto_reload_registries` under `[crio.image]`. Outside systemd, as in a pod, `configure` exits 1 unless the key is true.
  - `check-config` prints one line on stdout, `reload: ...`, saying how the runtime reads its registry config again: containerd at each pull, CRI-O when a file changes or on `systemctl reload crio`.
  - The agent of the Helm chart needs `auto_reload_registries = true` on each CRI-O node, set in a file of `/etc/crio/crio.conf.d/` before CRI-O starts (`docs/install.md` § The node's runtime).
- **Because:**
  - A pod reaches no systemd. With the key true, CRI-O 1.35, 1.36 and 1.37 watch `registries.conf.d` (v1.37.2 `server/server.go:656-661`, v1.36.7 `:579`, v1.35.10 `:578`), and reload 200 ms after the last write, creation, removal or mode change of a `.conf` file in it (v1.37.2 `server/server.go:51,1255-1265`).
  - `GET /config` answers CRI-O's whole config (v1.37.2 `server/inspect.go:153-154`), so the key is always there; D64 already reads that endpoint.
  - Reading the key first keeps `configure`'s rule: a config it cannot read changes nothing.
- **Cost:**
  - CRI-O watches `registries.conf.d` only if the directory exists when CRI-O starts (v1.37.2 `server/server.go:1215-1219`). Otherwise it reads the drop-in at its next restart.
  - `unconfigure` deletes the certificates before CRI-O's 200 ms debounce ends. A pull in that window fails its handshake with the mirror, and CRI-O takes its next source, as with a stopped mirror (D66).
- **Revisit when:** CRI-O turns `auto_reload_registries` on by default, or drops the watcher.

## D205: On containerd, a peer blob's head goes out at once and its body once checked; blobs in flight count against `blob_cache.max_size` (amends D67, D102; amended by D244, D306, D366, D386, D395)

- **Decision:**
  - **Head first (containerd):** a `GET` without `Range` of a blob the node lacks is answered `200`, with the size the first peer gave as `Content-Length`, as soon as a peer answers and the space below holds that size. The body waits until the blob is whole in `staging/` and matches its digest, as in D102, then streams from the staging file. When no peer sends it right, D102's 3 rounds over, the body fails before its first byte: hyper resets the connection.
  - **Broken:** a blob whose body failed, or whose client left before its first byte, falls through for 60 s, so containerd's next read of it goes upstream rather than to peers that just failed.
  - **Unchanged:** a manifest still waits whole and checked, since its `Content-Type` comes from its content (D85); `HEAD` and `Range` of a digest the node lacks fall through; CRI-O streams as in D102.
  - **Space:** `blob_cache.max_size` bounds every byte the mirror writes under `blob_cache.directory`: blobs kept (CRI-O's cache) and blobs in flight. A staging file claims the size its peer gave before its first byte and holds it until its last byte is sent; a claim the space cannot hold is refused, and the pull falls through. A cache write counts each chunk as it writes it, never refused, and the cache evicts until what it keeps plus what is in flight fits. A reload changes the bound for both runtimes (`speculaire_mirror::cache::Cache::set_max`).
- **Because:**
  - containerd gives up on a response's head after 30 s, `ResponseHeaderTimeout` (`core/remotes/docker/registry.go:267`, v2.3.7 and v2.4.2), then tries the next host, upstream (`core/remotes/docker/fetcher.go:347-359` at v2.4.2, `:342-354` at v2.3.7). Once the head is in, only CRI's `image_pull_progress_timeout` bounds the wait for body bytes, 5 min without progress across the pull's requests by default (`internal/cri/config/config.go:62` at v2.4.2, `:63` at v2.3.7; `internal/cri/server/images/image_pull.go:745-754`). D102's whole-blob check therefore sent upstream every blob that peers took more than 30 s to send and the node to check.
  - Streaming unchecked bytes and resetting on a mismatch was rejected: containerd checks the digest only at commit (`plugins/content/local/writer.go:135`), keeps the ingest when it fails, and resumes it at its offset on the next attempt (`core/content/helpers.go:209-210`), so wrong bytes would poison every retry, upstream's included (D102). Sending nothing before the check keeps D52's guarantee whole: no byte of a bad peer reaches the content store, and the peer is denied.
  - A body that fails with no byte read is an `io.ErrUnexpectedEOF` without progress, which containerd's reader answers by opening the blob again at offset 0, mirror first (`core/remotes/docker/httpreadseeker.go:86-103`, same lines at v2.3.7 and v2.4.2); the 60 s memo makes that open a `404`, so the pull goes on from upstream.
  - One bound for the directory is what an admin sizes: staging and the cache share it, and a bound per kind would leave room the other needs.
  - A cache write evicts rather than being refused: the blob CRI-O pulls now is the most recently served, which D67 keeps over older ones; refusing it kept the older blobs and relayed the new one unkept, which the e2e eviction cases of `e2e/tests/relay.rs` caught.
- **Limit:**
  - A blob that peers take more than 5 min to send, with no other layer of the pull progressing meanwhile, fails that pull instead of going upstream after 30 s; kubelet's retry goes upstream.
  - The `Content-Length` is the first peer's word: a peer that lies on it is caught by the digest, as any wrong byte is.
  - A blob larger than `blob_cache.max_size` never comes from peers on containerd.
- **Measured (M8):**
  - `e2e/tests/fetch.rs`, B pulling a 40 MiB blob only A holds, A throttled to 8 Mbit/s, containerd 2.4: before D205, containerd gave up on the head after 30.4 s and B got the blob from upstream (CI, arm64); with D205 the pull takes 43.6 s, all from A (kind, arm64, Docker). The bound moved from 30 s to fetch and check a blob, about 28 MiB at that rate, to 5 min without progress.
  - `just profile peer`, 30 pulls of 64 MiB through a peer on loopback (arm64, Docker), p50 before → after: first byte 90-96 ms → 1.0 ms, the head now leading the body; last byte 173-192 ms → 69-71 ms.
- **Revisit when:** containerd checks a blob's digest before it keeps any byte of a failed body; then stream unchecked bytes as on CRI-O.

## D216: `hosts::Tree` is the only reader of the host directories; containerd's per-pull read is not ported (amends D78)

- **Decision:** `containerd::hosts` reads the host directories into `Tree` (D91) and resolves a host there, as containerd's `ConfigureHosts` does on disk at each pull (v2.4.2 `core/remotes/docker/config/hosts.go:78`). The disk path, `resolve` and `host_dir`, is gone. `load_host_dir` refuses a `hosts.toml` that does not parse, as the tree does, where containerd logs it and reads the certificate files (`loadHostDir`, `hosts.go:315`). The differential test compares `parse_hosts_file`, `load_host_dir` where containerd decodes the file, and `Tree::resolve` where the tree loads, with containerd.
- **Because:** the request path never reads the host directories from disk (D91), so the disk path ran only in tests, as a second copy that the tree was checked against. The oracle is containerd itself.
- **Revisit when:** the agent must resolve a host from disk outside the snapshot.

## D218: A token request carries none of the endpoint's headers (amends D88)

- **Decision:** the request for a Bearer token to a challenge's `realm` carries neither `registry.headers` nor the `header` of the endpoint's `hosts.toml` host, wherever the realm is (`crates/registry/src/client.rs:272-275`). Those headers go only to the endpoint's own `host:port` (D88). containerd v2.3.7 differs: it gives a host's headers to its authorizer (`core/remotes/docker/config/hosts.go:204-205`), which sets them on every token request (`core/remotes/docker/auth/fetch.go:127`, `:178`).
- **Because:** headers can hold secrets, and the registry's challenge picks the realm, which may be on any host; sending them there lets whoever controls the challenge collect them. No registry we know of needs them on its token server.
- **Cost:** a registry whose token server needs a header fails to authenticate through the mirror and is pulled by the runtime straight from upstream, without peers.
- **Revisit when:** a user reports a registry whose token server needs the headers. Then send them first to a realm on the endpoint's own `host:port`, before sending them to any realm as containerd does.


## D235: The CRI-O module follows no environment variable (amends D80)

- **Decision:** `crio::Context` holds the root, the uid, `$HOME`, `registries_conf` and `global_auth_file`. `$XDG_CONFIG_HOME`, `$XDG_RUNTIME_DIR`, `$DOCKER_CONFIG`, `$CONTAINERS_REGISTRIES_CONF[_OVERRIDE]` and `registries_conf_dir` are not ported: the user's files are under `$HOME/.config`, the runtime file is `/run/containers/<uid>/auth.json`, and the drop-ins are the default directories. The oracle unsets the variables in every case.
- **Because:** the agent cannot see CRI-O's environment or command line (D80), so `Context::root()` never set them; their code and differential cases checked paths no node takes.
- **Revisit when:** a setting names CRI-O's `registries_conf_dir` or one of the variables.

## D244: On containerd too, a peer's blob streams to the runtime as it arrives, and the runtime refuses a wrong one (amends D52, D102, D205; amended by D267)

- **Decision:**
  - **Stream (containerd):** a `GET` without `Range` of a blob the node lacks is answered `200`, with the size the first peer gave as `Content-Length`, as soon as a peer answers, as in D205. Its body is the peer's, chunk by chunk as the fetcher reads it, resumed with `Range` from the next holder as in D102, and hashed as it goes. The last chunk waits until the whole matches its digest; a mismatch, or a body no holder is left to finish, fails before it, so hyper resets the connection and the body never ends whole. A mismatch denies every peer that sent part of it (D52), and D205's memo sends the blob upstream for 60 s.
  - **No staging:** `<blob_cache.directory>/staging` and its claims of `blob_cache.max_size` are gone: `[blob_cache]` is CRI-O's blob cache alone, whose writes still count against its bound (D205). A prewarm's refetch on containerd streams the same way into the content service, which refuses a wrong blob: that layer is not refetched that round (D195).
  - **Unchanged:** a manifest, at most 4 MiB (D85), and an artifact blob under `sbom.max_size` are read whole, now in memory, and checked before use, 3 rounds at most (D102); `HEAD` and `Range` of a digest the node lacks fall through; CRI-O streams as in D67 and keeps a blob in its cache only by rename once it matches.
- **Because:**
  - The user's decision of 2026-12-05: the runtimes check every blob's digest, so the mirror need not check before it sends. Staging cost each pull a peer serves the whole fetch before the first byte, a write and a read of the blob, and the blob's pages in the page cache: D35's real-cluster run 3 read a peer-served 100 MB update at p50 0.88 s against Spegel's 0.63 s, peak page cache 105.8 MiB against 31.7, CPU on the 100 MB sets 0.87 / 0.71 s against 0.35 / 0.46 s (D35).
  - containerd keeps no blob that does not match: `content.Copy` ends with `Commit` of the expected size and digest (`core/content/helpers.go:240-247` at v2.4.3), which compares them (`plugins/content/local/writer.go:111-113`, `:134-136`, same lines at v2.3.7) and renames the ingest into `blobs/` only after (`:156`). CRI-O's copy reads every blob through a reader that fails at its end on a mismatch (`image/copy/blob.go:37`, `image/copy/digesting_reader.go:53-58` at go.podman.io/image v5.40.0).
  - The wrong bytes stay in containerd's ingest, which the same pull resumes (`core/remotes/handlers.go:162-184` at v2.4.3, D205), so that pull fails, as on CRI-O (D67). Its lease ends with the transfer (`core/transfer/local/transfer.go:138-168` at v2.4.3), and the garbage collector aborts an ingest no lease holds (`core/metadata/content.go:929-959`), so kubelet's retry starts over, from another holder or upstream.
  - D205's 30 s head timeout needs no workaround once bytes flow, and a peer stalled mid-body is replaced by the fetcher's stall timeout, well within containerd's 5 min without progress.
- **Cost:** a peer's wrong blob fails one pull on containerd too, where D102 and D205 went on from another peer within the same pull.
- **Measured:**
  - `e2e/tests/fetch.rs` on kind, arm64, containerd 2.4.2: A's copy of a layer corrupted, B's first pull failed with `failed commit on ref "layer-sha256:22199b5b…": unexpected commit digest sha256:3a472e03…, expected sha256:22199b5b…: failed precondition`, the retry came from C, and the blob in B's content store matches its digest. D205's 40 MiB at 8 Mbit/s took 42.3 s, all from A, where D205 measured 43.6 s. On CRI-O 1.37 the first pull failed with c/image's `Digest did not match, expected sha256:4c9e9b16…, got sha256:dc45e524…`, the retry came from C, and the blob cache holds the right blob.
  - `just bench`, 4 rounds on the e2e kind cluster (3 nodes, arm64, containerd 2.4.2, Spegel v0.8.1), `bc76f828` before → `4ec1a30f` after: the update p50 of 100MB-1 4.69 → 0.89 s, Spegel 0.78; of 100MB-4 3.65 → 2.32 s, Spegel 2.27 then 1.58; of 10MB-4 1.74 → 0.11 s. CPU per set 0.07 / 0.49 / 0.57 / 0.69 → 0.10 / 0.05 / 0.18 / 0.30 s, Spegel's 0.12–0.27; peak `anon` 25.3 → 22.6 MiB; peak `file` 104.9 → 103.0 MiB, Spegel's 97.6–99.4, since containerd's own writes dominate it on kind.
  - `just profile peer`, 30 pulls of 64 MiB through a peer on loopback (arm64, Docker), p50 before → after: first byte 0.8 → 0.8 ms, last byte 71.6 → 60.7 ms, p90 77.5 → 61.7 ms; the puller's perf samples fell 27%, the holder's stayed.
  - Expected on D35's real-cluster tier, not run: a peer-served 100 MB update near Spegel's p50, the blob's fetch overlapping containerd's write; page cache near Spegel's, with no staging file; CPU per 100 MB set lower by the staging write and read, leaving TLS both ways and one SHA-256 more than Spegel.
- **Revisit when:** a runtime the agent supports keeps a blob without checking its digest.


## D267: On containerd, a peer's wrong blob fails each pull of it until the garbage collector aborts its ingest (amends D244; amended by D346)

- **Decision:**
  - **Accepted:** the agent does nothing about the ingest a wrong blob leaves in containerd. Each pull of the blob on the node fails with the same wrong digest until containerd's next garbage collection aborts the ingest, about a second after the failed pull; kubelet's first back-off, 10 s, outlasts it, so a pod sees one failed pull, as D244 said.
  - **Test:** after a failed pull on containerd, `e2e/tests/fetch.rs`'s `a_peer_that_serves_a_corrupted_blob_is_denied_with_a_warning_and_an_audit_event` waits until `ctr -n k8s.io content active` lists no ingest of the layer, at most 10 s, then pulls again, as kubelet's back-off does. CRI-O's path is unchanged.
  - **Upstream:** the fix is containerd's: a digest mismatch at `Commit` could discard the ingest.
- **Because:**
  - The user's decision of 2026-12-09. The test failed now and then on containerd 2.4, B's retry failing with its first pull's wrong digest 84 ms later (run 47809250945, unit mode) and 0.72 s later (run 47879572904, DaemonSet mode). D244 said the retry starts over; it does not while containerd keeps the ingest. At v2.4.3:
  - The mirror fails the body before its last chunk; containerd resumes at its offset with `Range` (`core/remotes/docker/httpreadseeker.go:86-103`), the mirror answers 404 (D205's memo), and upstream sends the tail (`core/remotes/docker/fetcher.go:346-363`). The ingest holds the whole size, `Commit` fails (`core/content/helpers.go:247-252`), and the local store keeps the ingest (`plugins/content/local/writer.go:134-136`).
  - The ingest's ref is the digest's (`layer-sha256:<hex>`, `core/remotes/handlers.go:80-113`), so the next pull opens it at its full size and commits it without a request (`core/remotes/handlers.go:162-168`): the mirror sees nothing to answer.
  - The pull's lease is deleted when the transfer ends, not synchronously (`core/transfer/local/transfer.go:137-168`), and the next collection, at least 245 ms later (`plugins/gc/scheduler.go:334-350`), aborts an ingest no lease holds (`core/metadata/gc.go:712-718`, `core/metadata/content.go:929-959`).
  - The agent aborting the ingest itself (`Content.ListStatuses`, then `Content.Abort` once the pull releases it) still races a retry that starts first, and is code against a containerd bug. A different answer to the resume (`200`, `416`, `5xx`, a refusal per client) changes nothing: any error sends containerd to the next host, and a complete ingest makes no request.
- **Cost:** a peer's wrong blob fails each pull of it on a containerd node until containerd's next garbage collection, about a second; a second pod pulling the same image on the node within that window fails too. CRI-O keeps no partial blob (D67).
- **Measured:** the test 5 times on kind, arm64, containerd 2.4.3, unit mode: each first pull failed with `unexpected commit digest`, `ctr content active` listed the layer's ingest until 65–243 ms after it, and each retry then came from C.
- **Revisit when:** containerd discards an ingest whose digest mismatches at `Commit`, or kubelet's first image back-off falls under a second.

## D277: The chart's agent resolves the registry config's hosts with the node's resolver, and a host that does not answer warns at its first failure (amends D17, D207)

- **Decision:**
  - **Resolver:** the chart's pods mount the node's `/etc/resolv.conf`, read-only, over the one the runtime gives them, and keep `dnsPolicy: ClusterFirst`. The agent then resolves each host of the registry config (D17) as the runtime does, a systemd-resolved stub on `127.0.0.53` and its per-link domains included. Under the unit the agent already runs on the node's resolver.
  - **Warning:** discovery logs `upstream does not answer for artifacts` for each candidate that fails a request by a DNS, connect, TLS or timeout failure, naming the host, the path and the error, at `warn` the first time for a host and at most once an hour after, else at `info`. The candidate that answers next does not hide it. The counter is unchanged (D207).
  - **e2e:** the journal checks of `e2e/tests/unit.rs` and `e2e/tests/pod.rs` let the line's warnings through, as `e2e/tests/artifacts.rs` cuts a node off from upstream. The chart's render tests hold the mount, and `e2e/tests/pod.rs` checks that the agent's `/etc/resolv.conf` is the node's file, from chart 0.8.1 at `chart_rev` (D208).
- **Because:**
  - On the host network, `ClusterFirst` gives a pod the kubelet's `resolvConf`, not cluster DNS. On a systemd-resolved node that is `/run/systemd/resolve/resolv.conf`, the uplink's servers, which skip the per-link routing that sends `~svc.cluster.local` to a node-local cache: an in-cluster mirror that containerd reaches through the stub did not resolve in the pod, `Name does not resolve` (#480). `None` with `dnsConfig` would hard-code the node's servers in the chart.
  - The runtime mounts the sandbox's `resolv.conf` only where the pod mounts nothing at `/etc/resolv.conf`: containerd v2.3.0 `internal/cri/server/container_create.go:1176`; CRI-O v1.37.0 adds its base mounts at `server/container_create.go:965` and the pod's at `:1055`, each replacing the mount at the same destination (`internal/factory/container/container.go:189-190`).
  - A host-network pod shares the node's loopback, so the stub answers it. The agent pulls nothing through cluster DNS, which CoreDNS, pulling through the agent, cannot serve before it runs.
  - D207 made every failure an `info` line, so a host the agent never resolved stayed out of the journal at the default filter (D37) while every `Unverifiable` verdict pointed elsewhere. A blip warns once per host, an outage once an hour.
- **Cost:** a pod keeps the file it started with when the node replaces `/etc/resolv.conf` by a rename, as DHCP clients do; a restart reads the new one (`docs/support.md` § Known limits).
- **Revisit when:** the kubelet gives host-network pods the node's own `/etc/resolv.conf`, or the agent pulls through cluster DNS.

## D298: The mirror serves a manifest from the node or from peers only when upstream gives it to the node (amends D85, D88, D102, D123, D129; amended by D310, D331, D387)

- **Decision:**
  - **Check:** before the mirror answers a manifest, by tag or by digest, with what the node holds or a peer sent, it sends upstream a `HEAD` of that reference with the node's own registry config and credentials (D17, D89), as it would fetch it, skipping its own mirror endpoint. A `200` from any endpoint opens it; else a `401` or `403` closes it; else a `404` closes it for this request only. An endpoint that does not answer counts only when none answers: CRI-O tries an insecure registry on HTTPS before HTTP. A closed manifest is a fall through: `404`, and the runtime asks upstream with the pod's pull secret, if any.
  - **Below:** on containerd, a manifest found open whose bytes the mirror serves, a tag from peers or a digest a peer sent, opens its digest and, when it is an index, the manifests it lists, under the same name for 5 minutes: the credentials that pull a manifest pull what it lists. A pull by tag sends one check.
  - **Cache:** a verdict holds 5 minutes, per name and reference, at most 4096 of them, all expired ones dropped when full. When upstream does not answer, or answers another status, a reference whose last verdict was open stays open for 5 more minutes; any other stays closed.
  - **Scope:** on containerd, every manifest the mirror would serve from containerd's content or from peers, for a request that names its registry (`ns`, which containerd always sends: v2.4.3 `core/remotes/docker/resolver.go:645-652`). On CRI-O, the tags peers resolve (D123): the relay's other manifests come from upstream with the node's credentials, or sit below one it served (D88). Blobs are unchanged: a blob is fetched only by its digest, which only a manifest names.
  - **Token:** a token endpoint that refuses the node's credentials (`401`, `403`) leaves the registry's `401` as the answer: a closed check, and on CRI-O a `404` (D129), not a `502`.
  - **Metrics:** `speculaire_mirror_clearances_total{result="open|closed|absent|failed"}`, one per check sent.
- **Because:**
  - A pod in any namespace, without a pull secret, ran a private image another pod had pulled with one: by tag from peers (D123), or by digest on the node that held it, even with `mirror.resolve_tags` off. Kubernetes 1.35 turns `KubeletEnsureSecretPulledImages` on: the kubelet pulls again to check a pod's credentials, the mirror answered that pull from containerd's content, and the kubelet recorded the image as pulled without credentials for every later pod.
  - The runtime sends the mirror nothing that tells one pod's credentials from another's. containerd sends a pull's credentials to every host of the pull, mirrors included, since the kubelet sets no server address (v2.4.3 `internal/cri/server/images/image_pull.go:105-114`, `:358-394`; Kubernetes v1.36.6 `pkg/credentialprovider/keyring.go:118`): a mirror that challenged with `401` would collect every pod's secret. CRI-O keeps the pod's secret and pulls with it only after the relay's `404` (D66, D129). So the mirror checks what a pod without a secret gets on this node: the node's own credentials, which containerd and CRI-O use for such a pod anyway.
  - A manifest `HEAD` costs one round trip and, on Docker Hub, no pull of the rate limit. Tags from peers keep their gain for every image the node could pull itself.
  - Serving every manifest while upstream is down would reopen the hole for as long as the outage; keeping what was open lets a running agent keep pulling from peers.
- **Cost:**
  - One `HEAD` upstream per tag, or per digest pulled alone, per node every 5 minutes. A pull by tag from peers waits for it, about what resolving the tag upstream costs: the first pull of a tag on a node keeps its layers from peers but loses the gain of the tag (D123).
  - While upstream is down, a node gets from peers only manifests it found open before; a restarted agent, none. An image made private upstream stays served for up to 5 minutes, or until upstream answers again. A manifest upstream no longer has, or that only nodes hold, is not shared (`docs/support.md` § Known limits).
- **Measured:** the kind `bench` workflow, 4 rounds, run 49411389159 from `1cacfbd` against run 49399422832 of main at `764be01`, on 2026-12-14: one check per pull by tag from peers (`speculaire_mirror_clearances_total{result="open"}`). speculaire's p50, over the 16 cells of set, phase and architecture: geo-mean ratio 1.91 to main; create 1.21, from amd64, where Spegel's and the pull without mirror rose too (arm64 0.96–1.00); update 3.0. Update p50 +0.52 s median (+0.08 to +0.64 s): 0.59–1.48 s against 0.06–0.89 s, still under the pull without mirror's 0.73–2.20 s. ghcr.io answers a manifest `HEAD` in about 0.25 s, 0.75 s with the token and the connection first. Before the index opened what it lists, two checks per pull (run 49399393853), update p50 was +0.51 s median as well: the tag's check is the cost.
- **Revisit when:** a registry API tells whether a manifest is public without a round trip, or peers can share verdicts they can prove.

## D306: A peer's body brings 64 KiB per `peer.stall_timeout`, and on CRI-O a blob is no longer than its manifest says (amends D73, D205; amended by D383, D386)

- **Decision:**
  - **Floor:** a peer's body that brings less than 64 KiB in a `peer.stall_timeout` of waiting on it has stalled, as a silent one has in D73: it counts `speculaire_peer_fetches_total{result="timeout"}`, resumes from the next peer with `Range` or falls through, and the peer is not denied. The time counted is the time the fetcher waits on the body, not the time its reader takes (`speculaire_mirror::fetch::FLOOR`).
  - **Size (CRI-O):** the relay keeps the size each descriptor of a manifest it served gives, beside the names of D66. A blob is asked of peers only when a manifest gave its size; a peer whose head says another size is denied for `peer.deny_ttl` as in D52, with the warning `a peer gave a size other than its manifest's`, and the next peer is asked. A peer whose body runs past that size is denied too.
  - **Bound:** a relayed blob that runs past the manifest's size, else upstream's `Content-Length`, fails before its excess reaches CRI-O, and is not kept. A cache write past the blob's size is refused (`Writer::write`), which ends D205's "never refused" for that case; within the size, writes still count and evict as in D205.
- **Because:**
  - D73 timed silence alone: a peer sending a byte every 200 ms under a 300 ms timeout held a pull for as long as it liked (security review, `fetch/tests.rs` `a_body_slower_than_the_floor_resumes_from_the_next_peer`). 64 KiB per 5 s, 13 KB/s, is far under any node that is busy rather than bad.
  - The relay took the first peer's `Content-Length` as the size and the digest check came only at the end: a peer could stream 64 MiB for a 300 kB layer to CRI-O, which copies to its own temporary file until EOF, and to the cache's `tmp/` past `blob_cache.max_size`. The manifest the relay already read says the size, and a peer that contradicts it is lying, as one that sends a wrong digest is.
  - A peer is not asked without a manifest's size: OCI and Docker v2 require one, so the case is a malformed manifest, and upstream's bound is then its own `Content-Length`.
- **Cost:** a peer slower than 13 KB/s is dropped for the next peer or upstream; on CRI-O, a blob whose descriptor gives no size comes from upstream only.
- **Revisit when:** a node that is busy rather than bad brings less than 64 KiB per `peer.stall_timeout`, or containerd's path learns manifest sizes.

## D309: A redirect or a realm in clear gets no credentials of an HTTPS registry (amends D88; amended by D319, D380)

- **Decision:**
  - The upstream client sends the `Authorization` and the endpoint's own headers to a redirect's target only when it has the endpoint's `host:port` and, for an endpoint that speaks HTTPS, the `https` scheme (`speculaire_registry::client::owned`). A redirect to plain HTTP on the same host is still followed, without them.
  - A token `realm` over plain HTTP of an endpoint that speaks HTTPS is asked anonymously: neither the login nor the identity token goes to it.
- **Because:** D88 matched the authority only, so a registry's redirect to `http://` on its own host, from a misconfigured front for instance, sent the node's login in clear to anyone on the path; a realm in clear got it too (security review, Info). curl drops credentials when a redirect changes the scheme, the host or the port (CVE-2022-27776). An endpoint configured over HTTP, an `insecure` registry, already sends them in clear, so an upgrade to HTTPS keeps them.
- **Cost:** a registry that redirects its own HTTPS requests to HTTP on its host, or names a realm in clear, gets them anonymously, and fails the pull if it needs the login there.
- **Revisit when:** a registry needs that redirect or realm authenticated.


## D310: D298's check runs beside the peers' answer, and `mirror.check_access = false` turns it off (amends D298; amended by D331)

- **Decision:**
  - **Beside:** for a manifest from peers, a tag they resolve or a digest the node lacks, the fetcher tells the mirror once the reflectors named peers to ask, and D298's `HEAD` starts then, beside the request to them. The runtime gets nothing, not even a head, until the check finds the manifest open; a closed check drops the peers' request and their answer, and the mirror answers `404` as in D298. A fetch that finds no peer sends no check, and one whose peers fail drops a check in flight, which counts nothing. A verdict held answers at once, and a manifest the node holds is checked as before: nothing to wait for beside it. The cache, the outage rule and `speculaire_mirror_clearances_total` are D298's.
  - **Switch:** `mirror.check_access`, default `true`, live. Off, the mirror serves every manifest the node or its peers hold, unchecked, as before D298, and sends no `HEAD`; the agent logs each change at `info`.
- **Because:**
  - The peers' request and the `HEAD` are independent, so a pull by tag from peers waits for the longer of the two rather than both. Starting at the lookup's answer rather than the request's start keeps D298's count of checks: a manifest no peer holds, the first pull of an image in the cluster, sends none.
  - A single-tenant cluster, where every pod creator may pull every image, has no hole for D298 to close and pays its round trip on every new tag (`docs/TODECIDE.md`'s question, closed here). `info`, not `warn`: a setting chosen is no fault, and e2e's `the_journal_holds_structured_entries_and_nothing_at_warning` keeps warnings for faults; at the default `warn` filter (D37) the config file is the record.
- **Cost:** a pull whose peers are asked but fail sends a `HEAD` it did not need, perhaps half sent. Off, any pod creator runs, by tag or by digest, any image another pod pulled with a pull secret (`docs/security.md`).
- **Measured:** the kind `bench` workflow, 4 rounds, on 2026-12-15, run 49531789522 from `3224076` against run 49531823811 of main at `722f0e3`: speculaire's p50 over the 16 cells, geo-mean ratio 0.96 to main (create 0.92, update 1.00); update p50 −0.02 s median (−0.49 to +0.36 s), within the runs' noise. On kind a peer answers a manifest in milliseconds, the `HEAD` to ghcr.io in 0.25–0.75 s (D298): the longer of the two is the check, and running them side by side saves the peer's milliseconds. Off (run 49538411642 of the same code, `check_access = false` in the bench's agent config, no check counted): geo-mean ratio 0.93 to main (create 0.93, update 0.94); update p50 −0.09 s median (−0.36 to +0.17 s). Measured beside main within the hour, D298's check costs about 0.09 s of update p50, not the +0.52 s of D298's Measured, between runs of another day.
- **Revisit when:** D298's Revisit when holds, or the reflectors answer a lookup slower than upstream a `HEAD`.

## D319: A token form redirected to another host by a `307` or `308` is not followed (amends D309)

- **Decision:** a `307` or `308` from a token `realm`, which keeps the `POST` and its form with the identity token, is followed only to the realm's own host, by D309's rule (`speculaire_registry::client::owned`); to another, the token fetch fails. A `301`, `302` or `303` still turns the form into a `GET` without it.
- **Because:** D309 kept the `Authorization` and the endpoint's headers on the endpoint's host, but the identity token travels in the form's body, which a `307` or `308` carried to whatever host its `Location` named, in clear too (security review). Go's client re-posts the body there (go1.26.1 `src/net/http/client.go:526-529,674`), so containerd and go.podman.io/image give no rule to match.
- **Cost:** a realm that sends its token form to another host by a `307` or `308` gives no token, and the pull fails if the registry needs one.
- **Revisit when:** a registry's realm needs such a redirect.


## D331: A tag from peers is served only when its digest is the one D298's `HEAD` names (amends D123, D298, D310)

- **Decision:**
  - **Compare:** for a tag peers resolve, the mirror serves their manifest only when the sha256 it computes of their bytes (D123) equals the digest in the `Docker-Content-Digest` of the `200` that opened the tag (D298). Another digest, a tag moved upstream or a peer that lies, or none, a header absent or no valid digest, is a fall through: the runtime resolves the tag upstream. Both log at `info` and count `speculaire_tag_unconfirmed_total{reason="other_digest|no_digest"}`. On containerd the answer is a `404`; on CRI-O the relay fetches the tag upstream, as for a tag no peer holds. A digest is unchanged: its bytes prove it.
  - **Cache:** a tag's open verdict keeps the digest its `200` named, and D298's 5 minutes and outage rule keep that digest with it: within them, peers are compared with it, not with a new `HEAD`. What D298's Below opens needs none.
  - **Accept:** the `HEAD` sends `speculaire_oci::manifest::ACCEPT`: the OCI and Docker v2 indexes and image manifests, every form both runtimes take but Docker schema 1, which containerd refuses (v2.4.3 `core/remotes/docker/resolver.go:173-177`; CRI-O v1.37.5 `vendor/go.podman.io/image/v5/manifest/manifest.go:56-63`). Upstream so names the top-level manifest it holds, an index when it holds one, as the runtime gets it and peers announce it (D123).
  - **Unchanged:** D310's concurrency: the header comes with the `HEAD` already sent beside the peers' request, so the honest path adds no round trip. `mirror.check_access = false` sends no `HEAD`, so nothing is compared, and D123's Limit stands then.
- **Because:**
  - D298 opened a tag on any `200`, whatever digest it named: any node with a node identity still chose the image every node ran for a tag (security review, `crates/mirror/src/clearance.rs:244`), and a moved tag kept resolving to the old image while peers held it (D123's Limit). The `HEAD` already says which digest upstream serves the node, so comparing costs nothing more.
  - A registry names the digest: the OCI distribution-spec v1.1.1 says a manifest `HEAD`'s `200` SHOULD carry it (`spec.md:213`), main says MUST (`spec.md:207`) and that older registries may omit it (`:211`); containerd itself trusts it when present and valid, else fetches the manifest to hash it (v2.4.3 `core/remotes/docker/resolver.go:397-407`). On 2026-12-23, an anonymous manifest `HEAD` with that `Accept` got it from registry-1.docker.io, ghcr.io, quay.io, registry.k8s.io, public.ecr.aws, mcr.microsoft.com, mirror.gcr.io, registry.gitlab.com, docker.elastic.co and nvcr.io.
  - Falling through when the header is absent is safe by default: the runtime resolves the tag as it would without the mirror, and the counter shows such a registry.
  - The relay keeps the sizes a served manifest gives and denies a peer that contradicts them (D306). A peer's tag manifest that named wrong sizes could deny honest peers (security review, `relay.rs:82`, `:373`); it now must be the manifest upstream names, whose sizes are upstream's, so no change there.
- **Cost:**
  - A tag whose registry sends no `Docker-Content-Digest`, or a top-level form other than the runtime's, is never served from peers; its layers still are.
  - Within D298's 5 minutes, or while upstream is down, a tag moved upstream resolves to the old digest's image when peers hold it, and to upstream for peers that hold the new one.
  - With `mirror.check_access = false`, or for a request without `ns` (D298's Scope), peers still choose what a tag names, and on CRI-O a peer's manifest can name sizes that deny honest peers (`docs/security.md`).
  - On CRI-O, a peer that holds two images of one config may answer a tag with the other image's digest although it holds upstream's too: CRI-O keeps them as one and lists each repository with each digest (D65, `crates/runtime/src/images.rs` `Image::repo_digests`), and `Peer::tag` (`crates/mirror/src/peer.rs`) serves the first index among them. The mirror counts `other_digest` and the tag resolves upstream, so its pull fails while upstream does not answer (e2e nightly runs 51290459894, 51549709473). The mirror does not ask the peers for the digest the `HEAD` named instead (the user, 2026-12-24): the case needs two images of one config on a peer, and costs only the tag's manifest from upstream while it answers.
- **Measured:** not benchmarked: the honest path reads one header of the `HEAD` D310 already sends and compares two digests.
- **Revisit when:** a registry in use sends no `Docker-Content-Digest`, or the `HEAD`'s form differs from the runtime's; or CRI-O nodes holding images of a shared config fail pulls by tag during upstream outages.

## D337: The blob cache syncs a blob's data before its rename, off CRI-O's path, and not the directory after it (amends D67; amended by D367)

- **Decision:**
  - `Writer::commit` syncs the temporary file's data (`sync_data`) after its flush and before the rename into `blobs/`. The directory is not synced after the rename.
  - The relay commits a blob on a task of its own, spawned once the digest matches and before the last chunk goes out: CRI-O gets the end of the body without waiting for the sync or the rename, D67's order.
  - A sync or a rename that fails deletes the file, so nothing is under the blob's name, and logs `the blob cache could not keep a blob`, as every failed write of the cache does; the blob was relayed whole all the same.
  - Shutdown does not wait for these tasks (D39): a commit still running when the runtime ends is lost, its file deleted or cleared from `tmp/` at the next start, and the blob is fetched again at its next pull.
- **Because:**
  - A flush only hands the bytes to the kernel: after a power loss or a kernel crash, the rename could be on disk and the data not, an empty, short or zeroed file under the blob's name. Nothing on the node hashes a kept file again: `Cache::open` counts each at its length on disk, a read checks only that length, and the relay and the peer API stream it as it is. The runtime and peers hash what they get, so a torn blob failed every pull of it on the node, and its peers denied this honest node (D52), until it was evicted. A torn manifest of the right length was not even written again: the relay opens one it holds at that length instead (`crates/mirror/src/relay.rs:373-377`).
  - `sync_data` writes the data and the length that reads it back, so a name in `blobs/` holds the whole blob or nothing.
  - A rename a crash loses leaves the blob absent, which the cache is built for: the next start clears `tmp/`, and the next pull fetches the blob again. containerd syncs the directory too (v2.4.3 `plugins/content/local/writer.go:97`, `:160`) because its content store is the record images point to; Spegel keeps no blob of its own and serves containerd's (v0.8.3 `pkg/oci/containerd/containerd.go:280`). A directory sync would be a second journal commit per blob for a fetch saved after a crash.
  - A sync takes about the blob's size over the disk's write rate (Measured), which CRI-O would wait for on each blob's last chunk. Syncing in the body's stream after the last chunk is no way off the path: hyper ends a body of known length once its last byte is written and drops the stream without polling it again, which would drop the commit (v1.13.1 `src/proto/h1/dispatch.rs:411-417`, `src/proto/h1/conn.rs:751-758`), and ends a chunked body only when the stream ends.
  - Waiting for the commits at shutdown would track every task to save one fetch each; a lost commit leaves the cache whole, the blob absent.
- **Cost:**
  - A pull of a blob between the end of its body and its rename finds it absent and fetches it again from peers or upstream, as a pull during its relay always did: the relay shares no fetch in flight. Both copies are kept by rename and counted once. Peers learn of a blob only once it is kept (D67).
  - A commit in flight at shutdown costs a fetch of the blob at its next pull.
- **Measured:**
  - The kind `bench` workflow, 4 rounds, on 2026-12-23, run 51279912564 from `6cd3b74`, with the sync before the last chunk, against run 51279917607 of main at `f5f168a`, dispatched 2 s apart: speculaire's p50 over the 16 cells, geo-mean ratio 0.96 to main (create 0.96, update 0.95); update p50 −0.01 s median (−0.24 to +0.19 s). The baseline, no mirror and so no code of either, came out at 0.85: within the runs' noise. That bench runs containerd only, where nothing writes the blob cache (D244): it shows that path unchanged, and nothing of the sync's cost.
  - That cost, timed as `sync -d` of a file just written, five times each, in Docker Desktop's Linux VM on an Apple SSD: 2–5 ms for 3 MB, 11–26 ms for 25 MB, 43–61 ms for 100 MB, about 0.5 ms per MB. No bench pulls through the CRI-O relay.
- **Revisit when:** pulls of one blob at once are seen fetching it twice, or commits queue behind a disk slower than the pulls.


## D346: On containerd, a peer's wrong blob fails pulls until containerd's next periodic collection, which the fetch e2e test runs itself (amends D267)

- **Decision:**
  - **Cost corrected:** the ingest a peer's wrong blob leaves goes at containerd's next periodic garbage collection, not about a second after the failed pull: every 49 times containerd's mean collection time, past 10 s on loaded CI runners. kubelet's first back-off can end inside that window, so a pod may see more than one failed pull. The agent still does nothing about the ingest (D267).
  - **Test:** after a failed pull on containerd, `ingest_gone` in `e2e/tests/fetch.rs` runs a collection at each poll that still lists the layer's ingest, `ctr -n k8s.io leases create`, then `ctr -n k8s.io leases delete --sync` of that lease, and still waits at most 10 s. The retry then checks what D244 and D267 mean: once containerd drops the ingest, the pull starts over and gets the blob from C.
  - **Saved blob:** the test copies the layer it corrupts on A to `/var/tmp/<hex>.e2e`, outside containerd's content store and the blob cache, and a guard moves it back right after B's first pull, also when the test panics.
- **Because:**
  - The test failed twice in about 200 CI runs, B's containerd still holding the ingest 10 s after the failed pull: run 51354157949 (unit mode, containerd 2.4, Kubernetes 1.35) and run 50412198803 (DaemonSet mode, containerd 2.4, Kubernetes 1.37, arm64). In the second, B's containerd failed the pull at 00:41:52.96 and nothing collected its ingest by the panic at 00:42:03.
  - At containerd v2.4.3, with the default `deletion_threshold = 0` (`plugins/gc/scheduler.go:95`), a deletion, such as the pull's lease ending, starts a collection at once only when none is scheduled (`:280-288`). After each collection the next always is (`:350`), at 49 times the mean collection time, the mean over `pause_threshold` 0.02 less itself, at least 245 ms (`:237`, `:335-347`). D267 measured 65–243 ms on an idle Mac; a mean collection of 205 ms or more on a loaded runner puts the next one past 10 s.
  - `ctr leases delete --sync` waits for a collection it triggers (`cmd/ctr/commands/leases/leases.go:169-189`, `plugins/leases/local.go:63-83`, `plugins/gc/scheduler.go:187-218`); containerd 2.3's `ctr` has the flag too. The collection aborts only an ingest no lease holds, the state the test waits for: it removes the wait for the runner's cadence and nothing the test checks.
  - The copy used to sit beside the blob, as `<hex>.e2e` in `blobs/sha256`, from before B's pull to the test's end, and the panic left it there. containerd's content collection walks every file there, fails to delete a name that is no digest, and stops before deleting the blobs left to walk and aborting any ingest on disk (`plugins/content/local/store.go:284-300`, `core/metadata/content.go:916-926`): A's journal in both runs logs `invalid digest for blob path` and `content garbage collection failed` at each collection after.
- **Cost:** a pod on a containerd node may see several failed pulls of a peer's wrong blob, kubelet's back-off doubling between them (`docs/support.md` § Known limits).
- **Measured:** on a kind cluster of containerd 2.4.3 and Kubernetes 1.37 on an M-series Mac, the test passed 4 runs in 4, containerd dropping the ingest 38–419 ms after the failed pull, and left no `.e2e` file on any node. The CI failures are runs 51354157949 and 50412198803.
- **Revisit when:** containerd discards an ingest whose digest mismatches at `Commit`, or its garbage collector's schedule changes.

## D356: An upstream body fails after 30 s of silence (amends D88, D322)

- **Decision:**
  - **Bound:** the body of every answer of `speculaire-registry`'s client fails with `TimedOut` once its reader has waited 30 s for a frame. Each frame starts the wait anew, and the time the reader takes between frames does not count. The limit is a constant, as the 30 s for the headers.
  - **Callers:** the relay's manifests and blobs, discovery, prewarm, the refetch, the trust root's refresh and the token endpoint's answers treat it as a body broken off: a relayed blob ends short and is not kept (D88), a discovery ends `artifacts unreachable` (D322).
  - The Kubernetes API's reads keep their own limit, 30 s for the whole answer.
- **Because:**
  - Nothing bounded a body after its headers. A registry or a middlebox that goes silent without closing held the pull, the token or the discovery until the agent restarted, and a discovery lane takes one root at a time (D146).
  - A bound on the whole body would need the blob's size and the link's rate; silence needs neither. A slow registry that keeps sending is not cut.
  - In the client, one bound serves every caller, and the next one.
- **Cost:** a registry silent for over 30 s in a body that it would have finished fails that pull, which the kubelet retries.
- **Revisit when:** a registry is seen pausing for longer in a body it finishes.

## D366: A blob cache over its bound evicts to 95 % of it (amends D205)

- **Decision:** a blob kept that takes what is kept and in flight over `blob_cache.max_size` starts an eviction, as before, which now stops at 95 % of the bound instead of at the bound (the user, 2026-12-24). The order of eviction is D67's.
- **Because:** an eviction first reads and parses the cached manifests of every image CRI-O lists, to evict their blobs last. Stopping at the bound left a full cache full, so each blob kept started another eviction and read them all again. 5 % of the bound, 1 GiB at the default, now takes the next blobs without one.
- **Cost:** a full cache holds up to 5 % less after an eviction.
- **Measured:** a bound of 1000 bytes and blobs of 10: after an eviction the next 4 blobs start none, where the first one did (`an_eviction_leaves_room_for_the_next_blobs`, `crates/mirror/src/cache/tests.rs`).
- **Revisit when:** evictions still follow each other during one pull, or the protected set is kept between evictions.

## D367: On CRI-O, a manifest is kept off CRI-O's path, as a blob is (amends D337)

- **Decision:** the relay answers a manifest from upstream or a peer at once, and writes and syncs it to the blob cache on a task of its own. What is below it is learnt before the answer, so the blobs CRI-O asks for next are served whether the manifest is kept yet or not. D337's rules for a commit that fails, or that shutdown cuts, hold for it.
- **Because:** each manifest not kept yet, two in a pull of an index, made CRI-O wait for a file's creation, sync and rename. One pull asks for each manifest once: CRI-O's copy keeps the manifests it read (v1.37.5 `vendor/go.podman.io/image/v5/internal/image/unparsed.go`, `Manifest`), so it does not wait for the relay's.
- **Cost:** a second request for the manifest before its commit ends goes to peers or upstream again. CRI-O makes one when it retries a failed image pull as an artifact (v1.37.5 `internal/storage/image.go:1013-1046`).
- **Measured:** not the gain: no bench pulls through the CRI-O relay (D337).
- **Revisit when:** a pull is seen fetching one manifest twice.

## D380: The `401` of a redirect's target is the answer, its challenge left unanswered (amends D309)

- **Decision:** the upstream client answers a `401` with a token or the login only when the endpoint's own `host:port` sent it, by D309's rule (`speculaire_registry::client::owned`). A `401` that a redirect's target on another host sends, or the endpoint's host in clear when the endpoint speaks HTTPS, is the answer: no realm is asked and the request is not repeated.
- **Because:** D88 and D309 kept the `Authorization` off a redirect's target, but the client still read that target's `WWW-Authenticate` and sent the endpoint's login, or its identity token, to whatever `realm` it named: a blob store a registry redirects to, or anyone on the path of a redirect in clear, got the node's registry login by answering `401` (review of 2026-12-26, `a_challenge_of_a_redirects_target_is_not_answered`). The token or the login so obtained went to the endpoint only, never to the target, so answering never made such a request succeed. containerd looks up the credentials by the host that sent the challenge (v2.3.8 `core/remotes/docker/authorizer.go:155,181,196`), so the target gets none of the registry's.
- **Cost:** none known: the request failed with a `401` before too, after a token fetch.
- **Revisit when:** a registry's redirect target needs a login of its own.

## D383: On CRI-O a peer whose size is not its manifest's is skipped, not denied, and a manifest's sizes bound the pulls of its name only (amends D306)

- **Decision:** (proposed, 2026-12-26)
  - **Skipped:** a peer whose head says another size than the manifest gives is not used for that blob, as a peer that says another size than the first peer's is not, and the next peer is asked. It is not denied. A peer whose body runs past the size its head said, which was the manifest's, is still denied (D306).
  - **Per name:** the relay keeps the size a manifest gives a descriptor with the name the manifest was served for (D66). A pull is bounded by the size a manifest of its own name gave.
- **Because:**
  - D306 held that a peer contradicting the manifest lies, and D331 that a manifest's sizes are upstream's. A manifest's sizes are its author's: a registry checks that a manifest's blobs exist, not their sizes (distribution v3.1.4 `registry/storage/ocimanifesthandler.go:66-135`). One image that lists a popular layer with a wrong size, pulled once on a node, denied each honest holder of that layer for `peer.deny_ttl`, for every digest.
  - The size was kept per digest, the last manifest's: the same image, with a size one byte short, cut the layer, from upstream too, for a pull in flight of another image that shares it (`the blob runs past its size`), until that image's manifest was served again.
  - The digest still decides: a peer is used only when its head says the manifest's size, and nothing past that size reaches CRI-O or the cache.
- **Cost:** a peer that lies about a size is asked again at each pull, as one that answers `404` is. An image whose manifest gives a wrong size gets its blob from upstream when the size is too large, and fails its own pull when too small.
- **Revisit when:** a peer is seen answering wrong sizes to slow pulls.

## D384: The relay's bound on known digests counts each digest once per name (amends D273)

- **Decision:** (proposed, 2026-12-26) the relay forgets every known digest when a name for a digest would be the 200 001st it holds, over every digest (`speculaire_mirror::relay::KNOWN_LIMIT`). A digest served for three names counts three times. `speculaire_relay_known_digests` still counts digests.
- **Because:**
  - The bound counted digests, and the names of one digest had none. One manifest of 20 000 descriptors, the parser's cap, served under N repository names held 20 001 × N names, 32 bytes each, and no digest past the first 20 001: the map never forgot, and D273's "tens of MiB" did not hold (`relay/tests.rs`, `a_manifest_learnt_under_many_names_stays_under_the_cap`: 600 300 names for 300 names of a manifest of 2 000).
  - A pod's author who pushes one manifest to many repositories of a mirrored registry gets there with one pull per name; the manifest served is enough, its blobs need not exist. Each manifest served also compared its name with every name of each of its digests, under the lock every blob request takes.
  - A cap on the names of one digest would stop serving a layer many images share for the oldest of them. Counting the pairs keeps every name until the whole is too large.
- **Cost:** a node whose images share their layers forgets sooner, at 200 000 pairs of digest and name. Pulls in flight then fail and are retried, as before.
- **Revisit when:** `speculaire_relay_known_digests` is seen falling to zero on a node under no attack.

## D385: The token cache holds 1024 tokens of at most 16 KiB (amends D88)

- **Decision:** (proposed, 2026-12-26) the upstream client keeps at most 1024 tokens (`speculaire_registry::token::MAX_HELD`), each of at most 16 KiB (`MAX_LENGTH`). A longer token is used for its request and not kept. When a token for a new host and scope comes and 1024 are held that have not expired, all are forgotten, and each is asked again at its next use.
- **Because:**
  - D88 kept a token until nine tenths of its `expires_in`, a number the registry names. A registry that answers each repository with a token of 1 MiB, the most the client reads, good for years, made the agent hold 1 MiB per repository name asked, for its life. On containerd the mirror covers every registry (D83), so a pod's author who runs a registry names it and the repositories.
  - Registries give tokens of 1 to 4 KiB for 60 to 300 s, and a server refuses a header past 8 or 16 KiB, so a token over 16 KiB is one no request could send.
  - Forgetting all, as the relay's known digests do (D273), over forgetting the token that expires soonest: tokens good for years would then stay and push out each honest one as it came.
- **Cost:** a node that uses more than 1024 hosts and scopes within their tokens' lifetimes asks for them again, one request to the realm each. Whoever fills the cache makes every other pull ask for its token once more.
- **Revisit when:** a node is seen asking realms for tokens it held.

## D386: On CRI-O, a blob of no known size is relayed and not kept (amends D205, D306; amended by D395)

- **Decision:** (proposed, 2026-12-26) the relay writes a blob to the blob cache only when it knows its size: the manifest's, else upstream's `Content-Length`. A blob with neither is relayed to CRI-O, hashed and held back by one chunk as any other, and no byte of it goes under `blob_cache.directory`. `speculaire_mirror::cache::Cache::writer` takes the size, so a cache write without a bound cannot be written.
- **Because:**
  - D306 bounded a relayed blob by its manifest's size, "else upstream's `Content-Length`", and assumed one of the two. A registry that serves a manifest whose descriptor has no size, and the blob chunked, had neither: the cache wrote the blob to `tmp/` for as long as the registry sent it, past `blob_cache.max_size`, which D205 says bounds every byte under the directory.
  - The eviction cannot help: it runs when a blob is kept, and a file in `tmp/` is no blob to evict.
  - A bound of `blob_cache.max_size` on such a blob was rejected: once kept, a blob near that size evicts every other one.
  - OCI and Docker v2 require a descriptor's size, and registries send a blob's `Content-Length`, so the case is a registry that is malformed twice.
- **Cost:** such a blob is fetched from upstream at each pull, and no peer gets it. CRI-O still copies it to its own temporary file until its end, as it does without the mirror.
- **Revisit when:** a registry in use serves blobs with no `Content-Length` under manifests with no sizes.

## D387: A tag opens at most 128 of the manifests its index lists (amends D298)

- **Decision:** D298's **Below** opens the index's digest and the first 128 manifests the index lists (`speculaire_mirror::clearance::MAX_VOUCHED`). A manifest listed after them is checked with its own `HEAD` when the runtime asks for it.
- **Because:** an index may list 20 000 manifests (`speculaire_oci::manifest::MAX_DESCRIPTORS`) and each one opened took a place among the 4096 verdicts kept. One pull by tag of an index of 4096 children filled them, and D298 then drops them all: every other image on the node lost its verdict, and with it the open verdict that keeps it served while upstream fails (review of 2026-12-26, `a_long_index_leaves_the_checks_of_other_images_kept`). An image has a manifest and an attestation per platform, so 128 covers 64 platforms.
- **Cost:** a runtime whose platform sits after the 128th manifest of an index sends one more check per 5 minutes. 32 pulls of such indexes still fill the verdicts, as 4096 references in pod specs do.
- **Revisit when:** an index in use lists more than 128 manifests, or the verdicts kept are seen dropped.

## D395: On CRI-O, a blob larger than the blob cache is relayed and not kept (amends D205, D386)

- **Decision:** the relay writes a blob to the cache only when its size is within 95 % of `blob_cache.max_size`, what an eviction brings the cache down to (D366). A larger one is relayed to CRI-O, hashed and held back by one chunk as any other.
- **Because:** making room for such a blob evicted every blob kept, then the blob itself.
- **Cost:** as D386: it is fetched from upstream at each pull, and no peer gets it from this node.
- **Revisit when:** images in use have layers larger than the cache.

## D396: An agent remembers 128 of the manifests an index names (amends D152)

- **Decision:** for each root listed or fetched, the agent keeps in memory the first 128 manifests its index names (`speculaire_artifacts::follow`), which it does not discover as roots of their own.
- **Because:** an index may name 20,000, and each index fetched kept them all. 128 is D387's bound: 64 platforms with an attestation each.
- **Cost:** a manifest past the 128th that the runtime fetches is discovered as a root of its own.
- **Revisit when:** as D387.
