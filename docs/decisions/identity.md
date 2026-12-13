# Decisions: node identity

Who may talk to whom between nodes. Index: `docs/decisions/README.md`.

## D16: mTLS identity is the kubelet client certificate (amended by D60, D95, D223, D291)

- **Decision:**
  - Each agent and reflector loads `/var/lib/kubelet/pki/kubelet-client-current.pem` (certificate and key in one file). It trusts the cluster CA, kubeadm's `/etc/kubernetes/pki/ca.crt`. Both paths are configurable; kubeadm is the only supported layout.
  - Both TLS sides use custom rustls verifiers that check:
    - the chain to the cluster CA;
    - the `clientAuth` extended key usage;
    - `O=system:nodes` and `CN=system:node:<name>`.

    There is no hostname check.
  - The agent reloads the file when kubelet rotates it.
  - The reflector accepts announcements only for the stream's own node identity. Lookup returns node identities, and the fetcher checks each one against the peer's certificate.
  - **Bootstrap:** until the certificate file exists (that is, before the node joins), the agent runs without P2P. The gate, the mirror and *fall through* all work, and P2P starts when the file appears. A node must not depend on P2P to join.
- **Because:**
  - Every node already has this identity and kubelet rotates it, so there is no CA to run or distribute.
  - The certificate carries `clientAuth` only and no IP SANs, so stock server verification would reject it. The custom verifier checks it with client-auth key usage instead.
  - Binding addresses to node identity means a node can lie about its own content, but cannot impersonate another node.
  - **Measured** (M0 spike 03, kubeadm via kind, rustls 0.23 with `aws-lc-rs`, one verifier for both sides built on `rustls-webpki` `verify_for_usage(client_auth)` plus `x509-parser` for the subject):
    - The file is a symlink to `kubelet-client-<timestamp>.pem`, holding the certificate and an EC P-256 key. Subject `O=system:nodes, CN=system:node:<name>`, only `clientAuth`, no SANs. kind's 10-minute signing duration gave a 15-minute lifetime rotated every 7.5 minutes; kubelet deletes the older file on rotation.
    - Handshakes succeed in both directions, with the client-auth-only certificate as server certificate.
    - A certificate from another CA fails with `UnknownIssuer`, the apiserver's kubelet client certificate (no `O`) with `subject O=[] is not system:nodes`, and a certificate for the wrong node with `expected node <a>, certificate is for node <b>`. The same errors surface from either side.
    - Resolving the certificate by `fs::canonicalize` on the symlink target picked up a rotation in a running server: the next connection presented the new serial, and no connection failed.
    - TLS 1.3 reports the client's handshake as complete before the server verifies the client certificate. A rejection arrives as an alert on the first read, so peer code treats a read error as a failed connection.
  - The certificate appears only after TLS bootstrap. With `enforce` and `required_plugins`, an agent that waited for it would block every container on a joining node.
- **Revisit when:** non-Kubernetes hosts come into scope, or another distro (k3s, RKE2, EKS, GKE, Talos) is supported. These keep the CA and the certificate elsewhere.

## D95: The identity and the CA are held in memory and read again when their file's stamp changes (amends D16; amended by D215)

- **Decision:**
  - **Held:** `speculaire_pki::node::Credentials` holds the identity, a node name, an expiry and a `CertifiedKey` whose key matches its certificate, and the cluster CA. A reload swaps either in; a handshake reads them and no file. One `Verifier` checks both sides of a link: rustls' `WebPkiClientVerifier` for the chain, `clientAuth` and validity, then the subject, then, on the client side, the node dialled. Links are TLS 1.3 only.
  - **Rotation:** the certificate file and the CA file each have a stamp (D93), taken through the symlink, so kubelet's repointed link is a new inode. Each is read at startup and on SIGHUP, and on a poll of `config.poll_interval` when its stamp differs.
  - **CA:** read the same way, with its own stamp.
  - **A file that fails** is one error naming it, counted in `speculaire_config_reload_failures_total`; what was loaded before stays, and the same bad file is not read again until it changes (D93). An absent file is one `info` line; a loaded identity whose file goes stays.
  - **P2P on:** `speculaire_p2p_enabled` is 1 while both are loaded and the identity has not expired, set at each read and each poll. `speculaire_identity_expiry_timestamp_seconds` holds its expiry.
- **Because:**
  - A file read per handshake, as the spike's `fs::canonicalize` did, puts disk I/O on every connection, and races kubelet's update: it removes the link, then renames a new one over it (client-go `util/certificate/certificate_store.go:303-311`, kubernetes v1.38.0-alpha.3-218-ge3e26fc7ab7).
  - Stamps catch a rotation with no clock to race, as for the config (D93); kubelet writes each pair to a new dated file before repointing the link (same file, 204-245), so a read through the link sees a whole file.
  - `WebPkiClientVerifier` already makes D16's chain and `clientAuth` check, and its errors are rustls' own variants: no direct dependency on `rustls-webpki`.
  - kubelet renews once 70 to 90% of the lifetime has passed (`util/certificate/certificate_manager.go:737-738`, same version), so a poll's delay never presents an expired certificate.
- **Cost:**
  - A rotation reaches new handshakes up to one `config.poll_interval` late; a link open before it closes once its request in flight ends (D238).
  - A poll between kubelet's remove and rename sees no file: one `info` line, and the pair in use stays.
  - kubeadm names every cluster CA `kubernetes`, so a certificate of another kubeadm cluster fails with `BadSignature`; `UnknownIssuer` comes only from a CA named otherwise.
  - The TLS 1.2 signature checks the verifier traits require never run, and no test reaches them: rustls makes no `DigitallySignedStruct` outside itself.
- **Measured (macOS arm64, local runs):** `rcgen` CA unit tests: every case of D16 fails as listed, from both sides; another node fails as `expected node b, certificate is for node c` on the client and passes on the server; a server-auth-only certificate fails with `InvalidPurposeContext`, an expired one with `ExpiredContext`. A handshake in memory after the files were deleted succeeds with the loaded pair. A repointed link presents the new certificate on the next poll. The agent with no certificate is ready with `speculaire_p2p_enabled 0`, and 1 after the file is written, within the 1 s poll of the test. `node_subject` fuzzed for 60 s: 246 684 runs, no crash.
- **Revisit when:** a peer link must outlive a rotation with the old certificate refused, or a distro keeps the certificate outside a file (D16).

## D215: Node links resume no TLS session (amends D95; amended by D238, D291)

- **Decision:** `Credentials::server` sends no session ticket, and `Credentials::client` and `client_any` keep no session. Every connection between nodes is a full handshake that checks both certificates against the identity and CA in use.
- **Because:**
  - A resumed handshake skips the certificate check, so a CA swapped in or a node certificate gone stale would not reach a resumed link.
  - Callers build a config per connection, so no session was ever resumed, yet rustls 0.23.46's defaults paid for it: each client config allocated a session cache (`src/client/builder.rs:172`, `src/client/client_conn.rs:535`) and stored the tickets it got, and the server made, stored and sent 2 tickets per connection (`src/server/builder.rs:113,123`), each holding the client's chain.
- **Measured (macOS arm64, in-memory handshake of `crates/pki/src/testing.rs`, release):** 1694 to 1510 bytes on the wire per handshake; the time, about 210 µs, moved within its noise.
- **Measured (same, rustls 0.23.48, D291):** rustls offers X25519MLKEM768 first since 0.23.48 (`src/crypto/aws_lc_rs/mod.rs:254-259`), so a handshake between P-256 nodes is 3817 bytes, 1505 with X25519 alone. With ML-DSA node keys under a P-256 CA: 11 002 bytes for ML-DSA-44, 14 061 for ML-DSA-65, 17 975 for ML-DSA-87; under an ML-DSA-65 CA, 20 544 for ML-DSA-65 keys. The time, best of 10 batches of 200: P-256 225 µs, ML-DSA-44 264 µs, ML-DSA-65 323 µs, ML-DSA-87 392 µs.
- **Revisit when:** handshakes between nodes show in a profile, so that resuming would pay for a check skipped.

## D238: Node links outlive one request, until idle for 5 s or a reload (amends D95, D100, D215)

- **Decision:**
  - **Fetcher:** one HTTP/1.1 link per holder, by node and address, from hyper-util'"'"'s pooled client: at most one idle per holder, closed after 5 s idle. Every request to a peer takes it: blobs and manifests, their `Range` resumes, referrers, artifacts and tags (D102, D123, D124, D126). A link that fails, or whose body is dropped unread, as a race'"'"'s loser'"'"'s is, is not reused.
  - **Reload:** once the identity or the CA loads again (`Credentials::generation`), the fetcher'"'"'s next request takes a new pool, and the links of the old one close once their requests end. The peer API tells the links open then to close, as at a stop (D39): a request in flight is answered first.
  - **Peer API:** a link stays open between requests until it idles for 10 s, hyper'"'"'s header timeout; the fetcher'"'"'s shorter 5 s keeps it from asking on a link the peer is closing. `peer.max_uploads` counts bodies, not links (D100).
  - No TLS session is resumed (D215): a link checks both certificates once, at its handshake.
- **Because:**
  - On the real cluster (D35'"'"'s second run), RSA-2048 signatures of handshakes took 40% of a reflector node'"'"'s CPU in the first minute, at least 612 full handshakes, one per request, when start-up discovery (D121) asks up to 4 holders per image (D126).
  - The registry client already uses hyper-util'"'"'s pool (`crates/registry/src/client.rs`): no pool or idle timer to write.
  - Closing on a reload keeps D215'"'"'s reason: what a reload swaps in reaches every link once its request in flight ends. Resuming would let a new connection skip the check; a kept link skips none it made.
- **Cost:**
  - A link carries one request at a time: a second request to a busy holder opens a second link, closed once done.
  - The pool keys a link by its URI'"'"'s authority, so the node name rides as the URI'"'"'s user part, `https://<node>@<address>/…`.
  - A reload drops the handshakes under way, and a request sent as the peer closes fails over to the next holder. kubelet rotates its certificate once in months; kind, every 7.5 min (D16).
- **Measured (kind, containerd 2.4, a control plane and 4 workers holding 14 images each; every agent restarted at once and read 60 s later, two runs each):** connections the peer APIs accepted, counted by an `iptables` rule on port 7481, 392 and 387 → 60 and 56; the agents'"'"' CPU time summed, from their units'"'"' `CPUUsageNSec`, 1647 and 1423 ms → 1072 and 1120 ms. kind'"'"'s kubelet keys are EC P-256, whose signatures cost less than the real cluster'"'"'s RSA-2048. Unit tests: a second fetch from a holder opens no connection, one after an identity or a CA load does, and one after a link was cut does; the peer API closes an idle link after 10 s, and the links open at a reload of its identity.
- **Revisit when:** a profile still shows handshakes between nodes, or a peer request needs several at once on one link (HTTP/2).

## D291: A node identity may hold an ML-DSA key, as kubelet's `clientCertificateKeyAlgorithm` makes from Kubernetes 1.38 (amends D16, D215, D223)

- **Decision:**
  - A node identity's key, and the cluster CA's, may be of any kind the aws-lc-rs provider of rustls signs and checks, ML-DSA-44, -65 and -87 included. Nothing in `speculaire_pki::node` checks a key's kind, so no code changes.
  - Links already speak TLS 1.3 only (D95), which ML-DSA needs. The zone read (D223) offers TLS 1.2 and 1.3, and the API server, a Go 1.27 binary, takes 1.3.
- **Because:**
  - kubelet 1.38 makes its client key with `clientCertificateKeyAlgorithm`, opt-in, ECDSA-P256 by default; ML-DSA keys "require TLS 1.3" (kubernetes v1.38.0-rc.1 `staging/src/k8s.io/kubelet/config/v1beta1/types.go:252-263`, `pkg/kubelet/certificate/keyalgorithm/keyalgorithm.go:33-75`). It writes the key as PKCS#8 `PRIVATE KEY` (`staging/src/k8s.io/client-go/util/keyutil/key.go:99-125`), which `PrivateKeyDer` reads.
  - The API server refuses an ML-DSA CSR unless its feature gate `CertificateSigningRequestMLDSA` is on (`pkg/apis/certificates/validation/validation.go:259,503-520`), and that Beta gate is off in 1.38 unless the cluster's compatibility version is 1.38 (`pkg/features/kube_features.go:1415-1418`). Without it, a kubelet with an ML-DSA key never gets a certificate, and its node never joins.
  - rustls 0.23.48 checks ML-DSA signatures and signs with ML-DSA keys from PKCS#8 (`src/crypto/aws_lc_rs/mod.rs:180-182`, `sign.rs:23-45`). kubeadm's `encryptionAlgorithm` makes an ML-DSA CA (`CHANGELOG/CHANGELOG-1.38.md:1149`, same version).
- **Cost:** an ML-DSA-65 node key makes a handshake about 10 KB larger and 0.1 ms longer (D215). Links outlive their request (D238), so a node makes few.
- **Measured (macOS arm64, unit tests):** under a P-256 CA and an ML-DSA-65 CA, every pair of P-256, ML-DSA-44, -65 and -87 nodes links both ways, to a node named and to any node; an ML-DSA node of another cluster is refused with `UnknownIssuer`, or `BadSignature` when that CA is also named `kubernetes`. kubelet's own ML-DSA-65 pair, written by Go 1.27's `crypto/x509` under an RSA-2048 CA (`crates/pki/tests/fixtures/kubelet.go`), loads as the identity of node `a` and links. A rotation from a P-256 key to an ML-DSA-65 one is presented at the next poll. The zone read presents an ML-DSA-65 certificate to a server that offers TLS 1.2 and 1.3, and reads the zone; to a server of TLS 1.2 alone it presents none, and fails with `CertificateRequired`.
- **Measured (kind v0.33.0, `kindest/node` v1.38.0-rc.1, 2026-12-13):** with the gate on and the worker's `clientCertificateKeyAlgorithm: ML-DSA-65`, kubelet's ML-DSA-65 certificate, signed by kubeadm's RSA-2048 CA, and the control plane's RSA-2048 one, both copied from the nodes, link each way, to a node named and to any node; the worker's certificate reads its zone from the cluster's API server. On the same image with containerd 2.4.3, both workers'' kubelets held ML-DSA-65 client certificates and the control plane kubeadm''s RSA-2048 one; the `peer` suite (1 test) and the `zones` suite (6 tests, reflectors on an RSA and an ML-DSA node) passed. A rotation to a new ML-DSA certificate has not run.
- **Revisit when:** a kind cluster with ML-DSA kubelet keys fails the `peer` or `zones` suite, or a supported API server stops offering TLS 1.3.
