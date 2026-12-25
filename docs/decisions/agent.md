# Decisions: agent

The agent process on a node: its settings, and how it installs into and leaves containerd's config. Index: `docs/decisions/README.md`.

## D30: One strict config file, reloaded on SIGHUP and when a file changes (amended by D37, D47, D93, D154, D210, D241, D248, D259)

- **Decision:**
  - Settings live in `/etc/speculaire/config.toml`, or the file given by `--config`. They parse into typed structs that reject unknown fields. An unknown key or a bad value stops startup, and the error names the key.
  - `packaging/config.toml` is the reference: it lists every key, commented, at its default value. A test checks that it parses to `Config::default()` once uncommented (D47). No other file lists the settings.
  - `speculaire check-config [path]` checks a config file, plus the policy and trust root it names, without starting the agent. It exits 0 when all are valid and 1 otherwise.
  - **Triggers:** a reload runs on SIGHUP (`ExecReload` in the unit). It also runs from a poll every `config.poll_interval` (default 10 s), when a watched file's `stat`, following symlinks, differs from the one taken before the previous read (D93).
  - **Watched files:**
    - the agent config;
    - `policy.yaml` and `trusted_root.json` (D26);
    - the *registry config*: containerd's `config.toml` with its `imports`, and the `hosts.toml` tree (D17).

    The kubelet certificate (D16) uses the same watcher.
  - **Apply:** a reload parses every changed file, then swaps them all at once. If any file is invalid, the previous config keeps running, the agent logs the error, and `speculaire_config_reload_failures_total` increments.
  - **Live keys:** the restart keys are listed in D47; every other key reloads live. A reload that changes a restart key keeps the old value and logs a warning that names the key.
  - A changed policy or trust root starts re-verification (D21).
- **Because:**
  - The user chose both triggers, and change detection by `stat` (D93 says what is compared). SIGHUP lets config management apply a change at once. The poll catches edits that nobody signalled and works on every filesystem. Because `stat` follows symlinks, it also sees a ConfigMap symlink swap, which an inotify watch misses (D26, DaemonSet phase).
  - A typo in a security setting (`gate.unmached`) must stop the agent, not quietly fall back to a default.
  - A bad reload keeps the old config because the gate must keep deciding. Failing closed on a typo would block every container creation on the node.
- **Revisit when:** —

## D32: `configure` and `unconfigure` change only what speculaire added (amends D14; amended by D55, D56, D66, D82, D84, D191, D212, D252)

- **Decision:**
  - `speculaire configure` edits each `hosts.toml` with a format-preserving TOML editor, so the admin's comments and ordering stay. It recognises its own entries by their `ca` path (D56).
  - `speculaire unconfigure` replaces `configure --restore`. It runs these steps in order:
    1. If containerd's NRI config lists `speculaire` in `[plugins.'io.containerd.nri.v1.nri'.default_validator] required_plugins`, it stops and prints that key. `--force` skips this check.
    2. It removes its own entries from each `hosts.toml`, and keeps everything else, including edits made after `configure`. Once a `hosts.toml` that `configure` created is empty, it deletes it.
    3. Only then does it delete `/var/lib/speculaire/mirror/`.
  - Both commands are idempotent.
  - The deb and rpm removal scripts run `speculaire unconfigure` on remove and purge, not on upgrade. If it fails, the removal stops and shows its message.
- **Because:**
  - containerd fails every pull for a registry whose `hosts.toml` names a missing `ca` or `client` file (D14). So the certificates go last.
  - Removing the agent while `required_plugins` still names it blocks every container creation on the node.
  - Restoring backups would undo admin edits made after `configure`.
- **Revisit when:** —

## D37: Logs through `tracing`, with an opt-in audit log (amends D30; amended by D52, D116, D173, D211, D233)

- **Decision:**
  - **Sinks:** `tracing-subscriber` with `tracing-journald` when `JOURNAL_STREAM` is set, and JSON on stderr otherwise.
  - **Filter:** `log.filter`, in `EnvFilter` syntax, default `"warn"`. It reloads live through `tracing_subscriber::reload`.
  - **Audit log:** off by default; `audit.enabled = true` turns it on, live. Audit events use the target `speculaire::audit` at `INFO`. Their own per-layer filter lets them through when the audit is on, whatever `log.filter` says. In journald they carry `SYSLOG_IDENTIFIER=speculaire-audit`, so `journalctl -t speculaire-audit` shows them alone. Three events exist:
    - `gate`, one per `CreateContainer`: namespace, pod, container, image name, image identity, identity path (D15), matched policies, mode, result, reason, whether the verdict was stale, and the exemption that applied, if any;
    - `verdict`, one per verification whose result differs from the previous verdict for its key: image identity, matched policies, trust-root hash, result, reason, and the signer identities (certificate subject and issuer) that satisfied each policy;
    - `peer`, one per peer denied for a digest mismatch (D52): node identity, peer address, digest, and the end of the denial.
  - **Secrets never reach a log:**
    - registry passwords, auth strings, identity tokens and Bearer tokens are held in `secrecy::SecretString`, whose `Debug` prints a placeholder;
    - HTTP tracing records method, path, status and duration, never headers;
    - private keys are never formatted.
- **Because:**
  - The user chose `tracing` and an audit log that is off by default. On a busy node, one line per container creation is too much to keep by default; the reason of a rejection already shows in `kubectl describe pod` and in metrics (D34).
  - Metrics may not carry pod or image labels (D34), so the audit log is where "which pod ran which image, and who signed it" lives.
  - A separate filter keeps a `log.filter` change from silently dropping the audit trail.
- **Revisit when:** someone needs OpenTelemetry traces or log export; add `tracing-opentelemetry` as a layer behind a cargo feature.

## D39: Shutdown withdraws first, drains, saves, and leaves NRI last (amended by D69, D103, D177, D188, D276)

- **Decision:** on SIGTERM, the agent:
  1. sends `STOPPING=1` to systemd, and `/readyz` returns 503;
  2. answers new peer requests with `503`, and new mirror requests with `404`, so containerd falls through;
  3. closes its stream to every reflector, which drops this node's entries at EOF (D2), so no lookup returns it any more;
  4. waits for in-flight mirror responses and peer uploads for up to `shutdown.drain_timeout` (default 10 s), then aborts the rest; a fetching peer resumes elsewhere with `Range` (D7);
  5. saves the cache (D31);
  6. disconnects from NRI and exits. Until then, the gate keeps deciding from memory. The status listener's answers in flight get 1 s more, then are cut.

  The unit sets `TimeoutStopSec=20s`. A stopping reflector closes the streams of its agents. They keep their streams to the other members and retry this one with jittered backoff (D33).
- **Because:**
  - Withdrawing before draining stops new work from arriving at a node that is leaving.
  - With `required_plugins` set, every container creation fails while the plugin is gone, so NRI goes last to keep that window as short as possible.
  - 10 s finishes a 1 GB blob at 1 Gb/s; a bigger transfer resumes elsewhere.
  - An unbounded last wait would let one status client, such as a 120 s CPU profile (D237), hold a node without its gate until systemd's `SIGKILL`, which skips D276's removal.
- **Revisit when:** —

## D42: `/metrics`, `/readyz` and `/livez` listen on `metrics.address`, plain HTTP (amended by D45, D237, D307)

- **Decision:** one HTTP listener serves `/metrics`, `/readyz` and `/livez` on `metrics.address`, port 7482 (default address: D45). It is plain HTTP without authentication, and a restart key (D47).
- **Because:**
  - It is what Prometheus scrapes on every node without extra credentials, as with node-exporter.
  - The catalog holds no secret and no per-pod or per-image label (D34), so the endpoints reveal only counts.
- **Revisit when:** a user needs the endpoints behind TLS; then serve them with the peer API's certificate and verifier (D16).

## D45: The health and metrics listener binds `[::]:7482` from startup (amends D42; amended by D161, D168, D297)

- **Decision:** `metrics.address` defaults to `"[::]:7482"`. The listener opens before NRI registration and before any reflector connection. `/livez` answers 200 once it listens. `/readyz` answers 200 once every component the agent has started is ready: the config is loaded, the mirror listens, the artifact store is open (D121), the gate is registered with NRI (D41), and on a reflector the reflector API listens, which waits for the node identity (D16). It answers 503 while stopping (D39). A component that a build doesn't have yet adds no condition.
- **Because:**
  - D42's default, the peer address (D36), exists only after the first `Announce` stream, which needs the kubelet certificate (D16) and a reachable member. A joining node, a node whose members are all down, and every node before reflectors exist would serve no health endpoint and no metrics, exactly when they are needed.
  - node-exporter listens on every address the same way.
- **Revisit when:** an admin needs the endpoints on one interface only; `metrics.address` already allows it.

## D47: Every setting has a key, a literal default and a reload class (amends D30; amended by D56, D60, D91, D187, D188, D210, D248)

- **Decision:**
  - Each key in `packaging/config.toml` shows a literal default. A default computed at startup is written `"auto"`: `peer.max_uploads` (4 × CPUs, D24) and `peer.address` (D36).
  - The config test (D30) uncomments every key, then checks that the file parses to `Config::default()`.
  - Keys named here, with their defaults:
    - `gate.mode = "audit"`, or `"enforce"` (ARCHITECTURE.md § Gate);
    - `gate.wait = 0.3` (D41);
    - `nri.socket = "/var/run/nri/nri.sock"` (D9);
    - `verify.policy = "/etc/speculaire/policy.yaml"` (D26);
    - `verify.trusted_root = ""`: empty follows the Sigstore public-good root through TUF; a path pins a `trusted_root.json` (D26);
    - `reflector.listen = "[::]:7483"`, and `prewarm.images = []` (image references, D26), both read only with `role = "reflector"`;
    - `prewarm.max_disk_percent = 80`, read by every agent (D188).
  - **Restart keys:** the fields of `Config` typed `Restart<T>` (`crates/agent/src/config.rs`), which `packaging/config.toml` marks with "Restart". Every other key reloads live.
- **Because:**
  - D30 makes `packaging/config.toml` the only list of settings, so a key that exists only in prose cannot be checked.
  - A file of commented defaults parses to `Config::default()` whatever the defaults are; uncommenting makes the test compare values.
  - Restart keys are those that open sockets or define who the agent is; changing them live would leave peers or containerd holding stale addresses.
- **Revisit when:** —

## D53: The systemd unit's hardening (amended by D69, D88, D204, D211, D308)

- **Decision:** the unit runs the agent as root and sets:
  - `NoNewPrivileges=yes`, `CapabilityBoundingSet=` (empty), `AmbientCapabilities=` (empty);
  - `ProtectSystem=strict`, `StateDirectory=speculaire`, `RuntimeDirectory=speculaire` (D31), `ProtectHome=read-only` (D88), `PrivateTmp=yes`, `PrivateDevices=yes`;
  - `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectKernelLogs=yes`, `ProtectControlGroups=yes`, `ProtectClock=yes`, `ProtectHostname=yes`;
  - `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `MemoryDenyWriteExecute=yes`;
  - `SystemCallArchitectures=native`, `SystemCallFilter=@system-service`, `SystemCallFilter=~@privileged io_uring_setup io_uring_enter io_uring_register` (D4), `SystemCallErrorNumber=EPERM`;
  - `LimitNOFILE=524288`.

  e2e (D27) checks the installed unit with `systemd-analyze security` and fails when a setting above is missing.
- **Because:**
  - Root is needed for the root-owned containerd and NRI sockets, the content directory and the kubelet key (D27). All of them are owned by root, and every port is above 1024, so root needs no capability.
  - `@system-service` includes `@aio` and so io_uring (`docs/research/rust-stack.md:39`); D4 needs the explicit deny.
  - The list matches dedens' unit where the two agree (`docs/research/ci-dedens.md:64`).
- **Revisit when:** a host keeps a file the agent reads under another owner; then add `CAP_DAC_READ_SEARCH` only.

## D55: The admin runs `configure`; the agent refuses to start without it (amends D32; amended by D82, D85, D212, D252, D262, D269)

- **Decision:**
  - Installing the package neither runs `speculaire configure` nor edits containerd's config. The admin runs `configure` once per node (`docs/install.md` § systemd unit).
  - At startup, the agent stops with an error naming `speculaire configure` when the mirror certificates in `/var/lib/speculaire/mirror/` (D14) are missing.
  - `speculaire check-config` also exits 1 when a `hosts.toml` that `configure` would edit lacks the speculaire entry (D56), and names the file.
  - `configure` writes each certificate and key to a temporary file in the same directory, sets its mode (0600 for keys), then renames it into place.
- **Because:**
  - containerd reads `ca` and `client` on every resolve (D14), so a file written in place can be read half-written. Setting the mode only at creation would keep the mode of a looser file that already exists (M0 spike 04).
  - Editing containerd's config changes every pull on the node, so the admin chooses when, as with `required_plugins`. Removal still runs `unconfigure` (D32), because it must undo what the admin chose to add.
  - Without the certificates the mirror cannot listen (D14). Without the entry, containerd never calls the mirror, so verification starts only at the gate (D22), and every first start waits.
- **Revisit when:** a packaging runs `configure` for the admin, as the DaemonSet's init container would.

## D60: Config values parse into types, and the remaining keys get names (amends D16, D47; amended by D87, D135, D137, D138, D187, D241)

- **Decision:**
  - Keys the decisions left unnamed, with their defaults:
    - `role = "agent"`, or `"reflector"` (D2);
    - `identity.certificate = "/var/lib/kubelet/pki/kubelet-client-current.pem"` and `identity.ca = "/etc/kubernetes/pki/ca.crt"`, D16's paths;
    - `reflector.url = ""`, meaning no reflector and no peers, or an `https://host[:port]` URL with no path;
    - `reflector.members = []`, a list of `{ node = "<node name>", address = "<ip:port>" }`.
  - **Value syntax:** durations are numbers of seconds to the millisecond, such as `10` or `0.3` (D138); sizes are strings with a binary unit (`"64MiB"`; `B`, `KiB`, `MiB`, `GiB`, `TiB`); paths are absolute; `config.poll_interval` is longer than zero; `peer.max_uploads` and `prewarm.seeds` are at least 1; `log.filter` must parse as an `EnvFilter`. Each value parses once into a type whose `Display` is its canonical spelling, the one `packaging/config.toml` shows: `"1024KiB"` prints as `"1MiB"`. `gate.exempt.images` stays strings until the gate compiles its globs; `prewarm.images` parses into references (D187).
  - The reload class lives in the type: each restart key (D47) is a `Restart<T>`.
  - `check-config` reports the file, line, column and dotted key, such as `line 22, column 1: gate.unmached: unknown field`.
  - Two tests hold `packaging/config.toml` to the code: the uncommented file parses to `Config::default()` (D47), and its TOML equals `Config::default()` serialized, so a key missing from the file fails. A third fails when ARCHITECTURE.md, `docs/*.md` or `docs/decisions/*.md` names a dotted key in backticks that the file lacks; `docs/TODECIDE.md` is skipped, because its keys are not decided.
- **Because:**
  - Parsing at the boundary keeps an invalid value from reaching the agent, and the type's `Display` is what the reference file shows, so the second test compares literals.
  - A path relative to the agent's working directory would depend on how it was started.
  - Comparing serialized TOML catches what D47's test cannot: a file with a key missing still parses to the default.
  - `serde_path_to_error` gives the dotted key; `toml` alone names only the last segment (`unmached`).
- **Revisit when:** —


## D69: The unit is `Type=notify`, with a 30 s watchdog, and restarts on failure (amends D39, D53; amended by D204, D211, D347)

- **Decision:**
  - `packaging/speculaire.service` runs `/usr/bin/speculaire agent` with `Type=notify`, `ExecReload=/bin/kill -HUP $MAINPID` (D30), `Restart=on-failure`, `WatchdogSec=30s` and `TimeoutStopSec=20s` (D39), `RuntimeDirectoryMode=0700` and `RuntimeDirectoryPreserve=yes` (D31), and D53's settings. It starts after `network-online.target`, `containerd.service` and `crio.service`, whichever exist.
  - The agent sends `READY=1` once the mirror listens (D45), `STOPPING=1` first on SIGTERM (D39, step 1), and `WATCHDOG=1` every half of `WATCHDOG_USEC` from a task of its tokio runtime. Outside systemd, without `NOTIFY_SOCKET`, it sends nothing, and a kubelet probe on `/livez` stands in for the watchdog (D204).
  - e2e (D27) installs the unit, the binary and `packaging/config.toml` at the packages' paths on every node of every leg (D63), with `log.filter = "info"` so the journal holds entries to check, and `debug` for the peer fetch and the lookup client (D347), and runs the suites against the running unit.
- **Because:**
  - `Type=notify` makes `systemctl start` wait for the listener, so a unit that cannot bind fails its start instead of running half-started. It does not wait for a reflector's API, which waits for the kubelet certificate (D16): `/readyz` reports that one.
  - A runtime whose worker threads all block stops scheduling the ping task; systemd then kills it with SIGABRT and `Restart=on-failure` starts it again. 30 s is well past any pause the agent should have, and short against the 15 min of a pod that waits on a blocked gate.
  - Ordering after the runtime units starts the agent once the sockets it reads exist; `After=` on a missing unit is a no-op.
- **Measured (M1 step 06, `just e2e containerd 2.4 1.37` and `just e2e crio 1.37`, arm64):** the unit is active on every node with `Type=notify` and `WatchdogUSec=30s`; `systemd-analyze security` reports D53's settings set, except `SystemCallFilter=~@resources`, `RestrictAddressFamilies=~AF_UNIX` and `RestrictAddressFamilies=~AF_(INET|INET6)`, which D53 leaves open; removing `ProtectClock=` and `WatchdogSec=` from one node failed the suite; `systemctl stop` exits 0 in under a second; `/run/speculaire` survives a restart; the journal holds the agent's fields with tracing-journald's `F_` prefix, such as `F_ADDRESS=[::]:7482`.
- **Revisit when:** a component holds a thread for longer than the watchdog allows by design.

## D82: `configure` makes one set of certificates and edits every `hosts.toml` under `config_path` (amends D14, D32, D55, D56; amended by D85, D101, D123)

- **Decision:**
  - **Certificates:** four files in `/var/lib/speculaire/mirror/`: `ca.crt` and `server.crt` (0644), `server.key` and `client.pem` (0600). `client.pem` is the client certificate and its key, in that order, as containerd's `client` reads them (D14). The keys are ECDSA P-256 (`rcgen` on aws-lc-rs, D13), the certificates valid for ten years from an hour before they are made, and the CA's own key is dropped after it signs the two others. Crates `speculaire-pki` (`mirror`) and `speculaire-configure`.
  - **Keep or remake:** `configure` keeps the files when all four parse, both certificates are valid for 30 more days, the CA signed both, the server certificate names the IP of `mirror.address`, and each key is its certificate's. Otherwise it makes all four anew, the CA included, so a changed IP, an expiry or a damaged file is repaired by running it again. A changed port alone keeps them: the certificate names the IP.
  - **Writing:** each file by a temporary file in its directory, set to its mode, then renamed (D55). The directory is synced after each write, removal and directory made, so the order below holds across a crash. A file that exists with the same contents and mode is not touched. A symlink is written through, and an existing `hosts.toml` keeps its mode.
  - **containerd's files:** the directories of `config_path` come from containerd's `config.toml` and its imports (D78), or containerd's defaults when there is no file. `mirrors` in the config is refused: containerd 2.x refuses it beside `config_path`. The targets are every non-empty `hosts.toml` under every directory of every root, and `_default/hosts.toml` of the first root, which `configure` creates when `_default` is missing or empty. A directory with no `hosts.toml` is left alone and named, because containerd then reads its certificate files, which a `hosts.toml` would replace; so is a `_default` that holds files.
  - **The entry:** first in each file, a `[host."https://<mirror.address>"]` table with `capabilities = ["pull"]`, `ca`, `client` and `dial_timeout = "200ms"` (D14, D6), under a comment that names `configure` and `unconfigure`. The edit is `toml_edit`'s: comments, spacing, order and every other table stay as they were, and removing the entry gives back the file it was added to, as the tests show on the examples of containerd's docs. A table whose `ca` lies in the mirror directory is the mirror's, whatever its name (D56): its name is rewritten in place to the current address, its four keys are set, and a second one is removed. A table of the admin's with the mirror's name, or a `host` key in another case, which containerd reads as `host` too, is refused, naming the file. So is a file that is not TOML, before anything is written.
  - **Order:** `configure` reads and edits everything in memory first, then writes the certificates, then the files. `unconfigure` removes the entry from each file, deletes a file that is blank afterwards (and `_default/` when that leaves it empty), then deletes the four certificates and the directory when it is empty. It never deletes a file it did not write.
  - **`check-config`** reads the agent config, then the node. A `hosts.toml` is as `configure` leaves it when adding the entry to its text changes nothing; the problem names the file. The certificates are checked as `configure` keeps them. A missing target or certificate is named too.
- **Because:**
  - containerd reads `ca` and `client` on every resolve and fails every pull of a registry whose `hosts.toml` names a missing file (D14, D32): certificates first when adding, last when removing.
  - A tool that rewrites the admin's files would lose their comments and their trust: the check that adding changes nothing is what makes a hand edit visible.
  - A directory of certificate files has to stay a directory of certificate files; the registries without a directory are the `_default`'s (`hostPaths`, containerd v2.4.2 `core/remotes/docker/config/config_unix.go`).
  - A cert for the IP survives a port change; the CA is remade with it because its key is gone, and nothing but the runtime's `ca` and `client` and the agent's listener read it.
- **Measured (M2 step 03, arm64, Docker):** `just e2e containerd 2.4` and `just e2e crio 1.37` pass the six `configure` tests: on every node `just e2e-up` ran `configure` before the agent, a second run printed nothing and changed no file (mode, SHA-256 compared), and the keys are 0600. A `crictl pull` on a worker reached an `openssl s_server` on `127.0.0.1:7480` that required a client certificate, with `subject=CN=speculaire mirror client`, and went on to upstream once the stand-in was killed. In CI run 43182634661 (PR 43) all 14 e2e legs passed the suite.
- **Revisit when:** a node needs a `hosts.toml` in a directory of certificate files, or a certificate must be renewed without remaking the CA.

## D84: The three commands find the runtime by its socket, and `unconfigure` asks the runtime's NRI config (amends D32, D64; amended by D90, D201, D209, D212)

- **Decision:**
  - `configure`, `unconfigure` and `check-config` connect to `/run/containerd/containerd.sock` and `/var/run/crio/crio.sock` (`speculaire-runtime`, `detect`), each with a 2 s limit. Exactly one must accept. Otherwise they stop before changing anything, naming both paths and what each answered (`no such socket`, the system's error, `accepted a connection`).
  - `--runtime containerd|cri-o` names the runtime and skips the probe, for an image build, where no runtime runs. Without it `configure` refuses a node whose runtime is not running.
  - **`unconfigure` stops** while the runtime requires `speculaire`, unless `--force`, before it changes anything. On containerd it reads `required_plugins` of `[plugins.'io.containerd.nri.v1.nri'.default_validator]` in `config.toml` and its imports, merged as containerd merges them (D78), and treats a missing `config.toml` as no requirement; a missing import is an error, as containerd refuses to load it. On CRI-O it reads `nri_validator_required_plugins` of `[crio.nri.default_validator]` from `GET /config` on `crio.sock`, an HTTP/1.0 request, so that the response comes whole and unchunked. The error names the key and says what to do.
  - The NRI settings of CRI-O's `GET /config` (`enable_nri`, `nri_disable_connections`, the required plugins) are `speculaire_runtime::crio::Nri`, which startup (D54) reads later; the response parser has a fuzz target.
- **Because:**
  - The runtime is the one whose socket answers (D64), and a probe is the only way a command run by an admin can know without reading both configs.
  - With `required_plugins` naming the agent, the runtime blocks every container creation once the agent is gone (D32).
  - CRI-O's merged config is what CRI-O runs with, including `crio.conf.d`; the file alone would miss a drop-in.
- **Measured (M2 step 03, arm64, Docker):** on a worker of each runtime, `unconfigure` with the validator requiring `speculaire` (containerd: the `config.toml` key; CRI-O: a `crio.conf.d` drop-in and `systemctl restart crio`) exited non-zero, naming the key, and changed no file; with the socket of the runtime moved aside (neither), and with a stand-in socket where the other runtime's would be (both), all three commands refused naming both paths (CI run 43182634661, 14 legs).
- **Revisit when:** a node runs both runtimes.

## D87: The runtime's sockets and containerd's config file are restart keys, and the agent's tests run against a fake containerd (amends D60; amended by D176)

- **Decision:**
  - **Keys:** `[runtime]` has `containerd_socket` (`/run/containerd/containerd.sock`), `containerd_config` (`/etc/containerd/config.toml`) and `crio_socket` (`/var/run/crio/crio.sock`), absolute paths, restart keys (D47). The agent, `configure`, `unconfigure` and `check-config` all read them, through `speculaire_agent::node::Node`, so a node whose runtime lives elsewhere is set up and checked the same way. The mirror's content service reads `runtime.containerd_socket` too.
  - **No `state.directory`:** the plan's third key has nothing to move: `mirror.directory` (D85) is where the agent keeps files under `/var/lib/speculaire`, and `/run/speculaire` (D31) is not used yet. The key arrives with the first file that needs it.
  - **The fake:** `crates/fake-runtime` answers on a Unix socket what preflight and the registry config ask of a runtime; its crate doc names the calls. `apps/speculaire/tests/agent.rs` starts one per test in a temporary directory with a `[runtime]` table naming it, so the agent starts on the CI runner and on macOS, where no runtime socket exists, and a fake that reports containerd 2.2 makes preflight stop it. The `runtime` crate's own tests use it too, and its binary `fake-runtime <socket>` stands in for containerd in `just conformance` (D85), where no runtime runs. `.cargo/mutants.toml` leaves the crate out: it is test support.
  - **No bypass:** no flag and no key skips preflight (D86); the tests change what the node is.
  - **The agent's order:** preflight, then the status listener, then the mirror (D86's readiness).
- **Because:**
  - The CI runner has no containerd, and a test that needs one would not run for the contributor on macOS, which is where `just check` runs first.
  - A skip switch is a way around the gate, however well named.
  - Reading the same keys everywhere keeps `check-config` honest: it checks the node the agent would run on.
- **Revisit when:** a second thing needs a directory, such as the blob cache (D67) or the verdict cache (D31).

## D90: A `Node` hands out four traits, and everything that differs between containerd and CRI-O sits behind them (amends D64, D84, D86; amended by D99, D121, D188, D231, D286)

- **Decision:**
  - **Traits** (`speculaire-runtime`): `Wiring` (`configure`, `unconfigure`, `check`: containerd's `hosts.toml` files; CRI-O's drop-in, `certs.d` and `systemctl reload crio`), `Settings` (`required_plugins`, which `unconfigure` reads (D84), and `preflight` (D86)), `Registries` (the sources of an image name, D89) and `Content` (a blob by digest). `Containerd` and `CriO` implement them and hold their socket and paths. `detect` still returns the `Runtime` enum; a `Node` is built from it once at startup, or by a command after `--runtime`, and hands out each trait. Nothing outside `speculaire-runtime` and the parsing of `--runtime` matches on `Runtime`.
  - **CRI first:** what the CRI can say, the common `cri` module asks (`Version`, `ListImages`). Only what it cannot say goes to a runtime's own API: containerd's introspection and content services, CRI-O's `GET /config`. A new call to a runtime asks first whether the CRI has it.
  - **`Fallback` is visible:** `Node::fallback()` is `PerBlob` (serve what the runtime holds, containerd) or `Relay` (pull upstream through the blob cache, CRI-O). No trait hides it: it changes what the mirror does, which metrics it emits and what it trusts (D66, D67), and the agent starts a different component for each. CRI-O's `Content` holds nothing, `open` answers `None`: its blobs are the mirror's cache, which stays in `speculaire-mirror`.
  - **`speculaire-configure` is the orchestration:** thin functions over `&dyn Wiring` and `&dyn Settings`: `configure`, `unconfigure` (the `--force` refusal), `check`, `preflight`, `check_all`, each adding the certificates' problems. It names no runtime. What was its `Settings` is `Target` (address, registries, directory), in `speculaire-runtime` with `Report`, `Problem` and the file edits.
  - **Later:** the `Images` trait of the image store (D15, D65) joins at M5 as a fifth, with the same `Node`.
- **Because:**
  - A second runtime, or a third, was a `match` in each of five crates; now it is one module and four `impl`s, and the compiler lists what is missing.
  - The two differences that are not plumbing, who holds the blobs and so who verifies what is served, have to stay where a reader and a reviewer see them.
- **Cost:** a `Node` carries both runtimes' paths whichever it is; `Required` names its runtime so that the refusal's text is unchanged.
- **Revisit when:** a third runtime comes, or `Fallback` has a third value.

## D91: The registry config is read into a snapshot that a reload swaps, and the request path never reads it from disk (amends D47, D89; amended by D92, D93, D325, D354)

- **Decision:**
  - **Snapshots:** `Registries::reload` (D89) parses everything a source needs into one value held in an `arc_swap::ArcSwap`: containerd's `config.toml`, its imports and every `hosts.toml` under `config_path`; CRI-O's `registries.conf`, drop-ins, `certs.d` list and credential files, with `global_auth_file` read from `crio.sock`. `sources` loads the snapshot, takes no lock and reads no file, certificate files included (D92).
  - **When:** at startup and on SIGHUP, unconditionally, so a file replaced by an older one is read (D30); on each poll of `config.poll_interval`, when a watched path differs from its stamp taken before the previous read (D93). A watched path is a file, a directory and what is below it down to four levels, each with its own stamp.
  - **A bad file keeps the previous snapshot:** the agent logs one `error` that names the file and the line and column (`invalid …/hosts.toml: line 1, column 25: …`), counts `speculaire_config_reload_failures_total` and goes on; `/readyz` does not change. The next poll finds the same file unchanged and says nothing more. Until a first read works, `sources` answers an error and the relay answers 404, so CRI-O pulls upstream.
  - **A missing containerd `config.toml` is the defaults** (no `config_path`: the registry itself), as containerd runs. The deprecated `mirrors` table stays an error (D89).
  - **Live keys:** a reload of the agent's config calls `Cache::set_max_size`, an atomic; the eviction task wakes when a blob is kept and the cache is over its bound, so a lowered `blob_cache.max_size` evicts at the next fill, least recently served first (D67).
  - **No `watch` channel:** nothing waits for a change; every reader asks the snapshot. A task that must wake on one gets a `tokio::sync::watch` then.
- **Because:**
  - A request that parses TOML is slow and races with an editor; a snapshot is whole or it is the old one.
  - `arc-swap` is a reader without a lock and a writer that never waits for readers, which `docs/research/checkers.md` names as the way for live keys.
  - Polling `stat` is D30's rule; watching the whole tree is needed because an admin edits `hosts.toml` or an auth file, not the main file.
- **Cost:**
  - A credential file that does not parse fails the whole CRI-O snapshot, where D89 treated it as anonymous (D92 restores that).
  - A certificate file edited while a pull runs is read in the middle of the edit: the connection fails for that request and the next one succeeds (D92 reads them at reload).
  - A change in a directory more than four levels below a watched root is read on SIGHUP only.
- **Measured (M2 step 07, arm64, Docker, local runs):** on CRI-O 1.37 a login written to `/run/containers/0/auth.json` after an anonymous pull had failed was used by the next pull 15 s later (`config.poll_interval` is 10 s), with no signal, and the relay moved the blobs; `systemctl reload speculaire` with `blob_cache.max_size` lowered to 12 MiB evicted nothing until the next blob was kept, then the cache fell to the bound and the older blobs were gone (relay suite 11 of 11 on CRI-O 1.37 and containerd 2.4). The agent's own tests, with a fake containerd and `poll_interval = "1s"`, saw an invalid `hosts.toml` keep the previous config (`/readyz` 200, `speculaire_config_reload_failures_total 1`, one error naming the file, line 1 and column 25, no second error over three more polls), the corrected file read by the next poll, and a file replaced with a modification time of 2001 read on SIGHUP.
- **Revisit when:** a key that cannot be an atomic or a snapshot is live, or a node has so many `hosts.toml` files that a poll costs measurable CPU.

## D92: A credential, certificate or key file that cannot be used leaves its hosts without it, and certificate files are read at reload (amends D89, D91; amended by D93)

- **Decision:**
  - **Credentials:** a file that holds credentials and cannot be used does not fail the snapshot. On CRI-O that is a credential file that cannot be read or parsed, or an entry whose `auth` is not Base64. On containerd it is a `registry.configs.<host>.auth` that is no `user:password`. The registries that would have taken a login from it are asked anonymously, as D89 did with an unreadable file, and the rest of the snapshot is built. On CRI-O the registries that reach a bad file in the search order are anonymous, including those a later file would serve, as `go.podman.io/image` stops at the file. Routing files (`registries.conf`, `hosts.toml`, `config.toml`, `crio.sock`) still fail the snapshot (D91): a wrong route is no anonymous pull.
  - **Certificates:** a host's `ca` files and its first client certificate with its key are read into the snapshot at reload and parsed as PEM there; a request reads no file. A CA file that holds no certificate is left out, the others stay; a client certificate or key that cannot be used leaves the host without a client certificate; a `certs.d` directory that cannot be listed leaves its host with no extra trust. The key is held as a `SecretString` and `Debug` never prints it.
  - **Reported:** one `error` per file that was left out, naming the file, the line and column where there are any, and what the registries get (`registry config reloaded with a file left out`). `speculaire_config_reload_failures_total` counts reloads that left something out, once each however many files. `Registries::reload` returns these problems; the agent logs and counts them. A poll that finds the same files unchanged reads nothing and says nothing more (D91, D93). A fixed file is read by the next poll.
  - **Watched:** on CRI-O the `certs.d` directories were watched (D91). On containerd every `ca`, `client` certificate and key path of every `hosts.toml` is a watched path as well, whether or not it is below `config_path`. A rotation is read by the next poll or by SIGHUP.
  - **No scope beyond that:** a bad CRI-O or containerd *route* is not softened.
- **Because:**
  - A pull of a public image should not stop because an unrelated login file is damaged; the hosts that need it fail upstream, with the error naming the file, and the others keep working (D89).
  - A request that reads a certificate reads it mid-edit and fails; a snapshot holds the pair that was whole, or none (D91).
  - Reporting at reload says it once, where a request reports it at every pull.
- **Cost:**
  - A certificate file edited at the moment of a poll may be read half-written: it is reported once, and the end of the edit changes its stamp, so the next poll reads it again (D93).
  - A certificate file named by an absolute path outside `config_path` that is missing at reload is watched as that path; one that appears later is read by the next poll (D93).
  - A bad credential file hides the logins of the files after it, for the registries that reach it.
  - Private keys stay in the agent's memory for the life of its snapshot; D91's request-time reads kept them for a request. The copy the PEM parser makes to check a key is not wiped (`docs/security.md`).
- **Measured (M2 step 08, arm64, Docker, local runs):** `just e2e crio 1.37` and `just e2e containerd 2.4` pass (relay suite 11 of 11 on containerd 2.4), the request path no longer reads a certificate file. Unit tests in `speculaire-runtime` and the agent's own test with a fake containerd, `poll_interval = "1s"`: a `configs.'quay.io'.auth` of `***` gave one error naming quay.io, `speculaire_config_reload_failures_total 1`, `/readyz` 200 and no second error over three more polls.
- **Revisit when:** a bad routing file should degrade too, or a node has client certificates for more than the first pair of a host.

## D93: A poll compares each watched path's `stat` with the one taken before the previous read (amends D30, D91, D92; amended by D96, D108)

- **Decision:**
  - **Stamp:** for each watched path, `stat` through symlinks gives its modification time, change time (D96), length, device and inode; a directory has its own and one for each entry down to four levels below (D91); a path that cannot be looked at has none. `speculaire_runtime::watch::Watch` holds them, for the agent's config and the registry config alike.
  - **Taken before each read:** at startup, on SIGHUP and before a poll's read. A poll reads again when a stamp differs, or a path appeared or went; SIGHUP reads unconditionally (D30). A write during a read differs from the stamp taken before it, so the next poll reads again. A registry config read that names a path without a stamp, as the first read names all of them, is read again once it has one.
  - **A read that fails** keeps the stamps taken before it, and the registry config watches the paths it reached with those of the snapshot held: the same bad file is no change and is reported once, a fix to either is one (D91, D92).
- **Because:**
  - Linux dates a write with its coarse clock (`ktime_get_coarse_real_ts64`), which can be behind the agent's `SystemTime::now()`: D30's `mtime >= last_check` missed a write made just after a poll began, and the agent's tests needed a sleep for it (#90). A stamp compared with a stamp has no clock to race.
  - Length and inode see a file replaced with its modification time kept (`cp -p`, `rsync -t`, a rename over it), which D30 left to SIGHUP.
- **Cost:**
  - A write in place that keeps the length and the modification time changes the change time (D96), which catches `touch -r` and a time restored after writing. Two writes within one tick of the coarse clock still look the same, as both times come from it: the second is read at the next change or on SIGHUP.
  - The registry config is read twice at startup, and whenever a read names a new path.
  - A poll holds a stamp per path below each root, where D91 kept the newest time; a node with very many `hosts.toml` files pays it in memory.
- **Measured (arm64, local runs):** both agent tests that write a file after a read, with the file's modification time set back to before the write as a coarse clock dates it, failed on the previous code (timeout after 10 s) and pass now, without a sleep. Linux, `just dev`: `cargo nextest run --stress-count 200` of those two tests passed 200 of 200.
- **Revisit when:** a filesystem keeps length, inode and modification time across edits the agent must see.

## D96: A stamp also holds the change time (amends D93)

- **Decision:** each D93 stamp also holds the path's change time with its nanoseconds (`std::os::unix::fs::MetadataExt::ctime`, `ctime_nsec`). `speculaire_runtime::watch` is the one stamp, so the agent's config, the registry config and the node identity (D95) all get it.
- **Because:**
  - The kernel sets a file's change time on every write and metadata change, and no syscall sets it back: a write in place that keeps the length and restores the modification time (`touch -r`, a tool that restores the time after writing) is a change, which D93 left to the next change or SIGHUP.
  - The user chose the default of the question.
- **Cost:**
  - A `chmod` or `chown` is a change too: it triggers a read that changes nothing.
  - Two writes within one tick of the coarse clock still look the same, since the change time comes from that clock (D93).
- **Measured (arm64, local runs):** `speculaire-runtime`'s test of a write in place of the same length with the old modification time put back failed on the previous code, on macOS (APFS) and on Linux (`just dev`, kernel 7.0.14-linuxkit), and passes now; `cargo nextest run --stress-count 200` of it passed 200 of 200 on both.
- **Revisit when:** a watched filesystem moves the change time without a change, so polls read for nothing.


## D99: What a node serves to peers is a fifth trait, `Inventory` (amends D90; amended by D121, D123, D124)

- **Decision:**
  - **Trait:** `Inventory::follow` sends a listing, then each blob added or removed, until its receiver closes; a later listing replaces the earlier one. A `Node` hands it out, and the agent turns it into what it announces (D98). The M5 `Images` trait becomes the sixth.
  - **containerd:** `List` of the content service, then `Subscribe` filtered to `/content/create` and `/content/delete` in the `k8s.io` namespace. The content is listed again every 60 s, and whenever the subscription ends or containerd comes back. Content of other namespaces is never announced.
  - **CRI-O:** an empty listing: its blobs are the mirror's cache (D67). Where the node relays, the agent follows the blob cache instead, which announces each blob it keeps and each one it evicts or forgets.
- **Because:**
  - containerd's garbage collector deletes content without an event: `core/metadata/db.go:348-365` at v2.4.2 publishes only `/images/delete` and `/snapshot/remove`. The 60 s listing bounds how long a deleted blob stays announced; until then the node answers a peer's fetch of it with a 404, as for any blob it lacks.
  - `Subscribe` sends nothing until the first event, so a subscription cannot be known to be live before a listing; listing on each new subscription closes the gap.
  - kubelet pulls into `k8s.io`; content of other namespaces is not what pods use, and serving it would leak it to every node.
  - Content events are per blob, so no image walk is needed, unlike Spegel's (`docs/research/spegel.md`).
- **Revisit when:** containerd publishes deletions by its garbage collector, or the 60 s listing costs containerd measurably on a node with many blobs.

## D101: `configure` keeps the mirror's table where containerd reads it first, or refuses the file (amends D82)

- **Decision:**
  - The mirror's table that `configure` keeps is the one containerd reads first: the first `[host."<name>"…]` header not named `""`. It is renamed in place to the current address and its keys are set, as before. Every other table whose `ca` lies in the mirror directory is removed, and when no mirror's table is read first, a new one goes first in the file.
  - A rename onto a table of the admin's with the new name is refused, as adding is.
  - Adding refuses, naming the file, a `hosts.toml` whose first host header names `""`; `check-config` reports it. A `[host.""]` after another host is edited as before.
- **Because:**
  - containerd lists a host when its header names another than the last one listed, which starts as `""` (`getSortedHosts`, `core/remotes/docker/config/hosts.go:576`, v2.3.7 and v2.4.2): a `[host.""]` before every other host table is never listed, so neither checked (`parseHostConfig`, `hosts.go:453-466`) nor tried. With the mirror's table first, containerd lists the `[host.""]` table after it, and fails every pull of the registry on a bad key in that table, or tries an endpoint with no host.
  - D82 renamed the first table with a `ca` in the mirror directory wherever it stood: after another host it stayed second, and a rename onto the admin's table of that name replaced it.
  - The `hosts_edit` fuzz target found both: scheduled run 43582227237, then a local run.
  - Putting the mirror after a leading `[host.""]` keeps the file's meaning but breaks "first in the file", and a table that containerd ignores is the admin's mistake to remove.
- **Revisit when:** containerd lists a `[host.""]` that opens the file, or refuses it.

## D135: Durations and timestamps are printed and read by our own code (amends D60; amended by D138, D365)

- **Decision:**
  - **Durations:** one or more groups of a whole number in ASCII digits and a unit, with nothing between or around them. The units are `d` (24 h), `h`, `m`, `s`, `ms`, `us` and `ns`, and decrease from group to group, so each comes at most once: `1h30m` and `90s` read; `1m1h`, `1s1s`, `1h 30m`, `1.5h`, `-1s`, `10`, `1min` and `1µs` do not. A total longer than `Duration::MAX` (`u64::MAX` s) is refused. Zero reads; the keys of type `Interval` (`config.poll_interval`, `peer.stall_timeout`) still refuse it.
  - **Printing:** a group for each unit that is not zero, largest first, each below the next unit, or `0s`: `90s` prints `1m30s` and `24h` prints `1d`. A duration written that way prints back as written (D60); any other prints in that form, which reads back to the same duration.
  - **Timestamps:** D52's `until` is RFC 3339 in UTC to the second (`2024-02-29T12:00:00Z`), from Howard Hinnant's `civil_from_days`. A time after 9999-12-31T23:59:59Z prints as that second, and one before 1970 as the epoch.
  - **Place:** the leaf crate `crates/time`, `speculaire-time`, for the agent's config, `speculaire-loadgen`'s flags and the mirror. The fuzz target `duration` checks that every text read prints as one that reads back to the same duration.
- **Because:**
  - `humantime` is unmaintained (RUSTSEC-2026-0542, no patched version), which fails `deps (deny)` under `unmaintained = "all"`; the tree used two of its functions, about 100 lines.
  - Units out of order or repeated read more like a typo than an intent. Refusing them and spaces leaves each duration one canonical text, the one it prints. Without spaces, signs or fractions, Go's `time.ParseDuration` reads every text this grammar reads that has no `d` and stays under Go's 292 years: the spelling admins already write in containerd's `hosts.toml`.
  - Months and years have no fixed length; `m` is the minute. No release has shipped, so refusing humantime's other spellings (`1 h`, `2days`, `1y`) breaks no installed config.
  - The agent, the mirror and `speculaire-loadgen` share no crate whose subject is time; a crate of its own adds no edge between the others.
  - A printer that cannot fail keeps a log line from panicking: humantime's returned `fmt::Error` after year 9999, which `DENY_MAX` (D52) had to avoid.
- **Revisit when:** an admin needs a unit or spelling the grammar refuses, or a timestamp needs a fraction of a second.

## D137: `log.filter` refuses whitespace around a directive (amends D60)

- **Decision:** a `log.filter` with whitespace, as `str::trim` strips it, at the start or end of a directive between its commas is refused, before `EnvFilter` reads it: `" warn"`, `"warn "` and `"info, speculaire=debug"` do not read. `check-config` and a reload report it as any other bad value.
- **Because:**
  - tracing-subscriber 0.3.23, the latest release, walks the trimmed directive but slices the untrimmed one at its indices (`src/filter/env/directive.rs:143-155`). Leading whitespace shifts every slice: a slice that ends inside a multi-byte character panics, and one that does not reads another target or level than written. The fix, tokio-rs/tracing#3297, is open and unreleased.
  - The `config_values` fuzz target found the panic, scheduled run 44074175851: `"\tq\u{feff}["`. A panic on a config value stops `check-config`, and the agent at startup or at a reload.
  - `EnvFilter` means to ignore that whitespace, as its `trim` shows, so refusing it loses no filter; catching the panic would still accept the misread ones.
- **Revisit when:** a tracing-subscriber release fixes the slicing; the check can then go.

## D138: Durations are numbers of seconds (amends D60, D135)

- **Decision:**
  - Every duration is a number of seconds: a TOML integer or float in the config (`verify.stale_max = 3600`, `gate.wait = 0.3`), and digits with an optional `.` and decimals in `speculaire-loadgen`'s flags (`--steady 60`, `--join 0.5`). A string, `"10s"` included, is refused with "expected a number of seconds" and the key.
  - **Resolution:** the millisecond. A value with more than 3 decimals is refused (`0.0001`, `0.0015`), as are a sign, `nan`, `inf` and more whole seconds than `i64::MAX`, TOML's largest integer. Zero reads; the keys of type `Interval` (`config.poll_interval`, `peer.stall_timeout`) still refuse it.
  - **Floats:** a TOML float is read through its shortest decimal, Rust's `f64` `Display`, by the digit parser the flags use: `0.3` is exactly 300 ms, `1e3` 1000 s and `2.5e-1` 250 ms.
  - **Printing:** whole seconds, then a `.` and the milliseconds without trailing zeros: `600`, `0.3`, `1.25`. `check-config` and the effective config write whole seconds as a TOML integer and the others as a float, so a value written that way prints back as written, and any other prints in that form: `1.50` prints `1.5` (D60). Logs and `speculaire-loadgen`'s reports keep Rust's `Debug` durations (`300ms`), because their measures go below the millisecond.
  - **Place:** `crates/time` keeps `parse` and `display` beside D135's timestamps: `speculaire-loadgen` reads its flags with them and does not depend on the agent. D135's unit grammar is deleted. The fuzz target `duration` checks that a text and a float read print back as the same value.
- **Because:**
  - The user chose one obvious way: a plain number has no units to learn, order or spell.
  - Only `gate.wait` needs less than a second, and containerd's NRI `plugin_request_timeout` of 2 s bounds it (D41): no key needs finer than a millisecond.
  - The shortest decimal of a float is the literal written, for any of up to 15 significant digits; multiplying by 1000 rounds in binary, as `1.005 * 1000` gives `1004.9999999999999`.
- **Cost:**
  - Every config written for D135 is refused. No release has shipped, so none is installed.
  - `speculaire-loadgen --lookup-p99` cannot be given D33's 500 µs; it stays the default.
- **Revisit when:** a key needs less than a millisecond, or admins ask for units.

## D161: A listener on `[::]` takes every address, IPv4 included (amends D45)

- **Decision:** `metrics.address` and `reflector.listen` set to `[::]:port` listen on every address: the socket clears `IPV6_V6ONLY`, so IPv4 reaches it whatever `net.ipv6.bindv6only` says, and a kernel without IPv6 (`ipv6.disable=1`), which refuses the socket, gets `0.0.0.0:port` instead. Any other address is bound as written. `crates/agent/src/listen.rs` holds the rule.
- **Because:**
  - With the default `[::]`, an IPv6-disabled node could not start: the status listener opens first (D45), and its socket failed. A node with `bindv6only = 1` served IPv4 neither metrics nor reflectors.
  - Go's `net.Listen("tcp", ":port")`, which node-exporter uses (D45), does the same (go1.26.1 `src/net/ipsock_posix.go:142-150`, `src/net/sockopt_linux.go:17`).
- **Revisit when:** an admin needs `[::]` to mean IPv6 only; an IPv6 address such as `[fe80::1]` still listens on IPv6 alone.


## D173: Audit fields take D37's words in snake_case, and the `gate` event gives the reason `enforce` would (amends D37; amended by D179)

- **Decision:**
  - **Names:** each field of an audit event is D37's words for it in snake_case: `gate` has `namespace`, `pod`, `container`, `image_name`, `image_identity`, `identity_path`, `matched_policies`, `mode`, `result`, `reason`, `stale` and `exemption`; `verdict` has `image_identity`, `matched_policies`, `trust_root_hash`, `result`, `reason` and `signer_identities`. Each event also has `event`, its name. The table of `docs/operations.md` § Audit events is the one list, and the unit tests of `crates/agent/src/gate/decision/tests.rs` and `crates/verify/src/engine.rs` read it.
  - **Every field, every time:** a field with nothing to name is empty, such as `image_identity` when an exempt namespace allowed the container before its identity was read, or `exemption` when none applied.
  - **Values:** `reason` is the rejection reason `enforce` gives, under either mode, and empty when it allows; `result` takes the labels of `speculaire_gate_total`; `exemption` is `namespace` or `image`. A creation the NRI plugin answers at once because 256 are in flight is a `gate` event with `result` `overloaded`.
  - **Image name:** chosen in `speculaire-runtime` (D90). On containerd, the pod-spec string of `io.kubernetes.cri.image-name`, which it sets on every path (v2.4.2 `internal/cri/server/container_create.go:263-266`). CRI-O passes no pod-spec name: its `io.kubernetes.cri-o.Image` is the image ID kubelet resolved (D65; measured on CRI-O 1.37), so the event names the repositories policies match, those of `Identified::names`. D179 makes it, on every path, the names the policies were matched on.
  - **Cost:** the gate builds the fields only when an audit event would be written (`tracing::enabled!`), so the default, audit off, costs one check per creation (D107).
  - **journald:** a field is stored in capitals behind `F_`, the prefix `tracing-journald` gives by default (0.3.2 `src/lib.rs:109`).
- **Because:**
  - D37 names the fields in prose; a `journalctl` query and a test need exact keys, and D37's own words keep one vocabulary.
  - The `verdict` event's `image`, `policies`, `trust_root` and `signers` become the `gate` event's words, so `F_IMAGE_IDENTITY=<digest>` finds both.
  - `audit` mode is there to show what `enforce` would reject; a reason left empty in `audit` would hide it.
  - The `F_` prefix keeps the events' fields apart from journald's own, such as `MESSAGE` and `PRIORITY`, and from `CONTAINER_NAME`, which Docker's journald driver writes.
- **Revisit when:** a log pipeline needs another schema, such as Elastic Common Schema; map these fields to it rather than renaming them.


## D177: A stopping agent answers new connections until its own have closed, and the gate leaves NRI after the save (amends D39, D100, D103)

- **Decision:**
  - **Mirror (D39 step 2):** from SIGTERM, the mirror answers every request `404`, `/v2/` included, and counts none in `speculaire_mirror_*`: they are neither hits nor misses.
  - **Listeners (D39 step 4):** the mirror's and the peer API's listeners stay open through the drain, so that a connection opened while the agent stops gets the mirror's `404` or the peer API's `503` (D100), not a refusal. The drain waits only for the connections open at SIGTERM; a listener closes once they have closed, or with the process when `shutdown.drain_timeout` cuts them. D103 closed the listeners at the start of the drain.
  - **Order (D39 steps 5 and 6):** the agent stops the gate, and so its NRI connection, only once the drain and the last save (D176) are done, and the gate decides from memory until then.
  - **Test:** `crates/agent/tests/oracle.rs` creates containers on `speculaire-oracle nri-runtime` while the gate's stop is held; the gate suite's e2e stops the agent with a mirror transfer in flight, `shutdown.drain_timeout = 15`, and creates pods while it stops, from images pulled before.
- **Because:**
  - D39 asks for the `404`. With the listener closed, a pull during the drain met a refused connection: containerd still tries the next host on any error (v2.3.7 `core/remotes/docker/resolver.go:320-330`, `core/remotes/docker/fetcher.go:341-355`), but logs it as a failure, where a `404` is an ordinary miss (`resolver.go:334-341`).
  - D100's `503` reached only the connections already open.
  - A connection opened while the agent stops is not waited for, so a busy runtime cannot hold the stop past `shutdown.drain_timeout`.
  - Measured on kind (arm64), a 32 MiB mirror transfer held at 1 MiB/s and `shutdown.drain_timeout = 15`: `systemctl stop` took 15.18 s on containerd 2.4 and 15.17 s on CRI-O 1.37, within `TimeoutStopSec=20s`. Pods created meanwhile got their verdicts from memory, and the mirror answered `404` where `main` before this change refused the connection. The gate suite took 88 s and 96 s.
- **Revisit when:** a runtime stops falling through on a `404` from its mirror.


## D187: `prewarm.images` holds at most 64 references, and the wave's timers are live keys (amends D47, D60)

- **Decision:**
  - `prewarm.images` parses into at most 64 (`push::LIST_CAP`) image references, each parsed as containerd's CRI plugin parses a `PullImage` image (D184). A longer list or a bad reference fails the load or reload, which keeps the previous list (D30), and the error names the key and the entry. The reflector keeps each entry as written for the seeds' rank (D181).
  - Keys, both live and read only with `role = "reflector"`: `prewarm.seed_timeout = 300` (D185) and `prewarm.refresh = 3600` (D186), durations in seconds (D138).
  - A reload hands the plan to the running reflector.
- **Because:**
  - One `PrewarmList` and an outbox's 64 waiting images bound what a member pushes (D183). A reference that does not parse would only fail at each agent's pull.
- **Revisit when:** an operator needs more than 64 images prewarmed.

## D204: The agent raises its open-file limit and makes its run directory private itself (amends D31, D53, D69; amended by D364)

- **Decision:**
  - **Open files:** at start, right after its logs install, the agent raises its soft `RLIMIT_NOFILE` to its hard limit and logs both values once, at `info`. A failure warns and the agent starts. The unit keeps `LimitNOFILE=524288` (D53).
  - **Run directory:** before it loads `cache.bin` (D176), the agent creates the directory of `verify.cache` with mode 0700 when it is missing, and sets it to 0700 when group or others have any access or a special bit is set; a narrower mode stays. Each change logs at `info`. A failure warns and the agent starts, and the next save meets the same error (D176).
  - **Outside systemd:** liveness comes from a kubelet probe on `/livez` (D45), which a stalled runtime stops answering, in place of `WatchdogSec=30s`. Without `NOTIFY_SOCKET`, `sd_notify` stays a no-op (D69).
  - **Tests:** unit tests raise a lowered soft limit, and narrow a 0755 directory whose file then loads. e2e on both runtimes: the unit suite starts the agent under a drop-in `LimitNOFILE=1024:524288` and reads 524288 for both limits in `/proc/<pid>/limits`; the gate suite's restart case (D176) restarts the agent under a drop-in without `RuntimeDirectory=`, as in a pod, after `chmod 0755 /run/speculaire`, and finds 0700 and the verdicts loaded.
- **Because:**
  - In a pod the limits are the runtime's. containerd's unit sets no `LimitNOFILE` (v2.4.2 `containerd.service:30-33`), so a pod gets systemd's soft 1024 under a hard 524288, not D53's 524288. kind sets `LimitNOFILE=infinity` (v0.33.0 `images/base/files/etc/systemd/system/containerd.service:23`), which hides the gap there.
  - A `hostPath` of type `DirectoryOrCreate` makes the directory 0755 (kubernetes v1.37.0 `pkg/volume/hostpath/host_path.go:509-510`), and no `RuntimeDirectoryMode` narrows it. systemd sets the mode of an existing runtime directory at every start (v259.10 `src/core/exec-invoke.c:3192-3196`), so under the unit the agent's check finds 0700 and changes nothing.
  - Raising within the hard limit needs no capability, and both syscalls are in `@system-service` (D53). Refusing to start on either failure would take the gate down for a limit or a mode the agent can live with.
- **Revisit when:** the agent needs more open files than a node's hard limit allows.

## D210: The chart reads the config, policy and trust root from its ConfigMap by default, and a change rolls no pod (amends D26, D30, D47)

- **Decision:**
  - **Source:** the chart's `config.source` defaults to `configMap`: the release's ConfigMap holds `config.toml`, the reflectors' `reflector.toml`, `policy.yaml` and an optional `trusted_root.json`, mounted as the directory `/etc/speculaire`, with no `subPath`. `host` mounts the node's `/etc/speculaire` read-only, the files of D26 that the node's config management writes. The e2e suites run `host`; the `configmap` suite switches the release to `configMap` and back.
  - **Propagation:** the kubelet writes a changed ConfigMap into a pod at its next sync of that pod, and D30's poll then reads it. A sync comes every `SyncFrequency` (1 min) plus up to half of it, so the agents read a change within 100 s; any change of the pod syncs it at once. Measured on kind, from `kubectl patch` of `policy.yaml` to the pod the old policy refused being ready: 66 s and 84 s on containerd 2.4, 75 s and 98 s on CRI-O 1.37, kubernetes 1.37.
  - **No roll:** the chart puts no checksum of the ConfigMap on the pods, so a change of the config restarts no agent. A live key takes effect at the reload; a restart key keeps its running value and warns (D30, D47) until `kubectl rollout restart` of the agents' or the reflectors' DaemonSet.
  - **Who:** whoever can update ConfigMaps in the release's namespace, or upgrade the release, sets every node's policy and trust root (`docs/security.md`).
  - **Tests:** the e2e `configmap` suite, in DaemonSet mode on both runtimes: a pod the policy refuses in `enforce` starts once `kubectl patch` changes `policy.yaml` alone, within 150 s, with no chart pod's UID or restart count changed; a `helm upgrade` that moves `verify.cache` rolls no pod, the agent warns naming the key and makes no directory there, and after `kubectl rollout restart` it has made it.
- **Because:**
  - The user chose no checksum roll: it would restart the gate on every node for an edit that the poll takes live, and a restart key changes rarely.
  - The kubelet swaps the ConfigMap's `..data` symlink at once (kubernetes v1.37.0 `pkg/volume/util/atomic_writer.go:50-57`), which D30's `stat` follows; a `subPath` mount is never updated. It syncs a pod every `wait.Jitter(resyncInterval, 0.5)` (`pkg/kubelet/pod_workers.go:1531`), reads ConfigMaps from a watch (`pkg/kubelet/apis/config/v1beta1/defaults.go:268-269`), and remounts a pod's volumes at each sync (`pkg/kubelet/volumemanager/volume_manager.go:440`).
  - D26 keeps reflectors and peers from relaxing the policy. A control plane already controls a DaemonSet's nodes, as it can change the pod spec, so the ConfigMap moves the right to relax the gate from the nodes' files to the namespace's ConfigMaps, and `host` keeps D26's nodes-only model.
- **Revisit when:** the kubelet's sync of a ConfigMap volume changes, or operators need a restart key applied by `helm upgrade` alone.

## D211: Each check of the unit has a twin on the chart's pods, in `e2e/tests/pod.rs` (amends D31, D37, D53, D69)

- **Decision:**
  - **The chart's test file:** `e2e/tests/pod.rs` checks the chart's pods on the clusters of D208 and returns at once on the unit's. Its module doc is the one table of each check the suites `unit`, `unit_restart`, `unit_reload`, `preflight` and `gate`'s stop cases make of the unit, with its pod twin, or `none` and why. A new check of the unit adds its row.
  - **Hardening (D53):** in the pod the agent runs as `Uid` 0 with every capability set empty, `NoNewPrivs` 1 and `Seccomp` 2, on a read-only root; each read-only mount is read-only below too, as the chart sets `recursiveReadOnly: IfPossible` on its read-only `hostPath`s. e2e reads these in `/proc/<pid>/status` and `/proc/<pid>/mountinfo` on every node. `docs/security.md` names the settings of D53 a pod lacks.
  - **Watchdog and restart (D69):** the liveness probe asks `/livez` every 10 s, 3 times, and kills with its own grace of 5 s, so a hung agent runs again within 40 s; the kubelet restarts a dead one. The pod's `terminationGracePeriodSeconds` is 20, as `TimeoutStopSec`, and its deletion drains as D39 says.
  - **Run directory (D31):** a `hostPath` keeps `/run/speculaire` across the pod's deletion; the agent narrows it to 0700 (D204).
  - **Reload:** `pkill -HUP -x speculaire` on the node stands in for `systemctl reload`; a changed config reloads at the next poll.
  - **Logs (D37):** the container's log holds the JSON lines; the audit events are those of target `speculaire::audit`. A failing `speculaire configure` holds the pod at `Init:Error`, with the reason in the init container's log and termination message.
- **Because:**
  - The chart's pod replaces the unit's settings with the kubelet's and the runtime's. Read where the kernel applies them, the same properties hold or their gap is known, on both runtimes.
  - containerd mounts each container's rootfs and `/dev/shm` below `/run/containerd`, so the chart's read-only mount of it left them writable to the agent: a write to every other container's files. `IfPossible` keeps the agent running on a kernel before 5.12, where only the top is read-only.
  - The kubelet sends a hung process `SIGTERM` and waits the pod's grace before `SIGKILL`: the agent ran again 49.5 s after `kill -STOP`, then 34.9 s with the probe's 5 s. A hung agent cannot drain, and `shutdown.drain_timeout` is 10 s, so the probe's 5 s grace costs a live agent that the probe misjudged its drain, and at most the last second of its cache, which it saves once a second (D31).
- **Revisit when:** the chart's default seccomp profile is the agent's own, or a runtime mounts nothing of other containers below its socket's directory.

## D212: The chart's uninstall runs `unconfigure` on every node first, and a protocol upgrade takes two `helm upgrade` (amends D32, D40, D55, D84; amended by D223, D260, D262, D276, D304)

- **Decision:**
  - **Uninstall:** a `pre-delete` hook. A `DaemonSet` per component, `<component>-unconfigure`, on the nodes of that component, with the agent's image, mounts, tolerations and tolerate annotation, runs `unconfigure` in its init container, then `speculaire sleep`. A pod runs `speculaire wait-daemonset` on both, as a hook ServiceAccount whose Role may `get` them and `list` the namespace's pods. Both subcommands are hidden. Hook weights: the account, its Role and RoleBinding -1, the `DaemonSet`s 0, the pod 1; delete policy `before-hook-creation,hook-succeeded`.
  - **The wait** (`speculaire_agent::hook`) asks the API server every second, through `speculaire-registry`'s client with the pod's token and CA, and prints each change. It lists each `DaemonSet`'s pods alone, by its `matchLabels`, 500 a page: a namespace's in one answer could pass the 16 MiB the agent reads. It exits 1 at the first init container that exited non-zero, as `<DaemonSet>: <node>: <container> failed: <its message>`, or after `--timeout` (240 s) naming each pod not ready and why. The pod's `helm.sh/hook-output-log-policy: hook-failed` makes Helm 4 print that log. The parser of the API's answers has a fuzz target, `kube_status`.
  - **`required_plugins` (D84):** `unconfigure` refuses on that node, the wait fails at once naming the node and the key, and Helm stops before deleting anything: the release stays `deployed` and the agents run on. The nodes whose `unconfigure` succeeded pull without the mirror until the key is gone and the uninstall runs again, or until the agents restart and their `configure` puts the mirror back (`docs/install.md` § Removal).
  - **Upgrade (D40):** the chart does not order its two `DaemonSet`s, each `RollingUpdate` with `maxUnavailable: 1` and `maxSurge: 0`. A protocol change takes two commands: `reflector.image.tag=<new>` rolls the reflectors alone, then `image.tag=<new>` with `reflector.image.tag=null` rolls the agents.
  - **Admin's commands (D55):** with the chart, the init container runs `configure` and the hook `unconfigure`; the admin runs neither.
  - **e2e:** `e2e/tests/lifecycle.rs`, `DaemonSet` mode on both runtimes, checks the upgrade, the refused uninstall and the uninstall in order, then installs again, from `SPECULAIRE_E2E_CHART` (D208), with the release's values. `e2e::validator::Required` holds the validator section it shares with `reboot.rs`.
- **Because:**
  - `pre-delete`, not Spegel v0.8.0's `post-delete` (`charts/spegel/templates/post-delete-hook.yaml:11-13`): a refusal must stop the uninstall while the agents still run. Once they are gone, a runtime that requires `speculaire` starts no container, the hook's included.
  - Helm waits on Jobs and Pods only; any other hook kind is ready once created (Helm v4.3.2 `pkg/kube/statuswait.go:78-99`). A `DaemonSet` alone would let the uninstall go on before any node ran `unconfigure`.
  - Naming the node needs the pods' statuses. Spegel's wait pod probes each pod's `/readyz` through a headless Service (`post-delete-hook.yaml:71-73,97-99`) and can only time out. The init container's message, its log by `FallbackToLogsOnError`, is `unconfigure`'s error, which names the key (D84).
  - A subcommand rather than a `kubectl` image: the image is `scratch`, with no shell, and a second image would need its own pin, signature and policy under `enforce`. The registry client already speaks HTTPS with a bearer token, and no Kubernetes client crate comes in.
  - Two upgrade commands keep the chart simple: ordering the `DaemonSet`s would take a hook that waits on the reflectors' rollout, for an upgrade a minor release does once.
- **Measured (M8 step 08, arm64, Docker, kind):** on containerd 2.4 the suite took 22 s (the upgrade 5 s, the refused uninstall 7 s, the uninstall 7 s, the install 2 s), on CRI-O 1.37 37 s; the whole `DaemonSet`-mode leg took 15.8 and 17 min. On the chart before the hook, the uninstall succeeded under `required_plugins` and left the mirror in every node's `hosts.toml` and `/var/lib/speculaire/mirror`.
- **Revisit when:** Helm waits on a hook `DaemonSet`, or the reflectors must upgrade before the agents within one `helm upgrade`.


## D231: `speculaire-configure` holds only what adds to the `Wiring` (amends D90; amended by D286)

- **Decision:** `speculaire-configure` keeps `unconfigure`, `preflight` and `check_all`. `configure` calls `Wiring::configure` directly, and no `check` stands beside `check_all`.
- **Because:** `configure` only forwarded to the `Wiring`, and `check` had no caller outside its tests.
- **Revisit when:** a command needs a node's problems without the preflight's.

## D241: A key the agent does not know is warned about and ignored; `check-config` refuses it (amends D30, D60; amended by D248, D259, D261)

- **Decision:**
  - Every command that reads the config, the agent at startup and at each reload included, drops a key or table this version does not know and runs on the rest. The agent logs one warning per key, `config key unknown to this version, ignored`, with the dotted key in `key` (`reflector.members.0.zone` inside a member). A bad value of a known key still stops startup or fails the reload (D30).
  - `speculaire check-config` exits 1 on an unknown key, naming each: `invalid config <file>: unknown keys: gate.unmached`, with no line and column, which D60 gives every other error.
  - `serde_ignored` collects the keys; the config's structs have no `deny_unknown_fields`.
  - It helps from the release after the one that ships it: until every node runs a release with D241, add a setting only once every node runs a release that knows it. From v0.1.3, D239's previous release, `Cluster::previous` gives its agent the node's config whole, plus a table no release knows.
- **Because:**
  - A rolling upgrade mixes versions (D40), and the chart feeds one ConfigMap to every node (D210). A strict agent refused a newer release's table, v0.1.1 `[debug]` (D237), so a new setting waited for the last node.
  - containerd does the same: it decodes strictly, warns `Ignoring unknown key in TOML` with each key's row and column, then decodes again (v2.4.2 `cmd/containerd/server/config/config.go:528-537`).
  - A misspelt key now takes its default: `mod = "enforce"` under `[gate]` leaves the gate in `audit`. `check-config` before a deploy, and the warning on the node, catch it (`docs/security.md`).
  - The chart runs no `check-config`. Its init container runs `configure` and its uninstall hook `unconfigure` (spnngl/charts 235b8e50 `charts/speculaire/templates/_daemonset.tpl:127-131`), which take a newer key like the agent.
  - `serde_ignored` gives the path, not the span; finding the key again in the document costs code for a name the dotted key already locates.
- **Revisit when:** a release adds a value to a known key that older agents must skip, or a key's typo must stop the agent.


## D248: The guides explain the reference without repeating it; `check-config --no-node` checks the files alone (amends D30, D47, D142, D241)

- **Decision:**
  - `packaging/config.toml` stays the only list of keys with their defaults and reload classes (D30, D47). `docs/configuration.md` explains them by task and names every key; a default it writes in prose, as `key = value` in backticks, must be the reference's. Values to set go in fenced blocks, three of which are complete configs: a containerd agent, a CRI-O agent, a reflector. A test of `crates/agent/src/config.rs` holds both rules.
  - `docs/policy.md` holds the policy format D142 describes, its globs, one example per kind of authority (keyless, key, attestation, SBOM) and what `check-config` says of each mistake, each a `yaml` block followed by a `text` block of the message. `packaging/policy.yaml` keeps its example and points there.
  - `speculaire check-config --no-node [path]` checks the config file, its unknown keys, its policy file and its pinned trust root, then exits; it skips the runtime, its config and the mirror's certificates. `--runtime` conflicts with it. `apps/speculaire/tests/docs.rs` runs it on every config of `docs/configuration.md` and every policy of `docs/policy.md`.
  - The chart (spnngl/charts) runs `check-config --no-node`, from the image its `appVersion` pins, on the config and the policy each of its render tests gives.
- **Because:**
  - Two lists of defaults drift; a guide that names the keys and leaves their defaults to the reference cannot, and the test catches a key the guide forgets.
  - Without `--no-node`, `check-config` stops on a host with no runtime: no socket, no `hosts.toml`, no certificates. CI, a chart's tests and a GitOps repository have none, and CRI-O's drop-in path is fixed, so no test can fake its node.
  - A message the docs quote is checked by running it, so a parser change that rewords it fails the docs test.
- **Revisit when:** the config grows a second file, or the chart needs the node checks before it installs.


## D259: `docs/compatibility.md` lists the public surfaces; a renamed key, flag or metric keeps an alias, and a key set under both names is refused (amends D30, D34, D241; amended by D262)

- **Decision:**
  - **Surfaces:** [`docs/compatibility.md`](../compatibility.md) names each surface an operator writes, reads or runs beside other versions: config keys, policy fields, metrics, audit events, rejection reasons, the CLI, the reflector protocol, the peer API, node state, ports, paths and names, chart values. Each section links its source of truth and says what a minor may add and what is breaking under D251. It holds the only CLI table and peer API table; `apps/speculaire/tests/docs.rs` reads the CLI table against the help `speculaire <subcommand> -h` prints, which clap writes from its command tree.
  - **Not public:** log text, spans, `/debug/pprof`, the hidden subcommands and the Rust crates' APIs change without `!`.
  - **Config key alias:** one `old → new` table in the config parser. The agent warns once per load, `config key deprecated, use its new name` with `key` and `replacement`; `check-config` prints `deprecated: <old> is now <new>` and exits 0. A key set under both its old and its new name is refused at load, as a bad value is (D30), and `check-config` exits 1 naming both.
  - **Flag alias:** a clap alias, and a `warning:` line on stderr naming the new flag.
  - **Metric alias:** one table beside the metric names; the agent emits the metric under both names, and `docs/metrics.md` lists the old name with its replacement (D34).
  - **Release notes:** a `Deprecated` heading lists each old name, its replacement and the minor that may remove it, 0.N+2 (D251).
  - Each mechanism lands with its first rename.
- **Because:**
  - D251 says what breaks but not where: one document per surface, linking the files that define each, gives every later change one place to check, without a second copy of a key or metric list.
  - A key under both names has two values for one setting. Picking one silently hides the other; D241's warning would not fire, since both names are known.
  - An alias in one table per surface is one place to add, one to remove at 0.N+2, and one to read for `check-config`'s lines.
  - The CLI is the one surface no file listed; a table a test holds against clap cannot drift. The test reads clap's help rather than its types: a library target beside the binary breaks `cargo rustc -p speculaire`, which `just musl` and spnngl/images run.
- **Revisit when:** a surface gets its own reference file, or a rename needs an alias on a surface D251 changes outright.

## D261: The previous release's config and policy are test fixtures (amends D219, D241)

- **Decision:**
  - **Fixtures:** `crates/agent/tests/fixtures/previous-config.toml` and `crates/verify/tests/fixtures/previous-policy.yaml` are the previous release's `packaging/config.toml` and `packaging/policy.yaml`, byte for byte, as D219 keeps the previous `reflect.proto`. The release task replaces both with the new release's files once its tag is pushed.
  - **Tests:** a test of `crates/agent/src/config.rs` uncomments the previous config's keys, as the reference file's tests do, and parses it with no unknown key; a test of `crates/verify/src/policy.rs` parses the previous policy. A changed default passes; a changed type or a refused value fails.
  - **A key leaves** through an alias (D259), which the parser knows, or in a change marked `!` that edits the fixture and gives the reason in its commit body. A policy field leaves the same way; it has no alias (D251).
- **Because:**
  - D241 ignores a key the version does not know: a key renamed or removed without an alias takes its default on every node, with one warning in each agent's log. The fixture fails a test before that reaches a cluster.
  - The other surfaces show their changes in the diff through the tests that read their docs (D259); a parser change could drop a config key or a policy field with no doc changing.
  - Users upgrade from the previous release; a file of an older one would fail on each removal D251 allows from 0.N+2.
- **Revisit when:** the first alias lands (D259), or a release must load the config of a release before the previous one.

## D262: Every later release reads the node state an earlier one left, from 0.1.3 on, or discards it with a metric; `unconfigure` removes what any wrote (amends D31, D55, D121, D212, D259; amended by D276)

- **Decision:**
  - **Formats:** each file speculaire keeps on a node has a format version, its own or its standard's: the verdict cache's header (D165), the artifact store's `VERSION` file, the TUF specification's, X.509's for the mirror's certificates; the blob cache is bytes named by their digest. [`docs/compatibility.md` § Node state](../compatibility.md#node-state) lists each path, its writer, format and version, and what a later release does with an earlier file.
  - **Unknown version:** a start that finds a format it does not know discards the file, warns and counts it, and starts without it; never a refusal to start. The verdict cache counts `speculaire_cache_loads_total{result="discarded"}` (D176). The artifact store counts `speculaire_artifact_store_loads_total{result="discarded"}`, deletes `blobs/`, `roots/` and `fetched/`, and writes `VERSION` last, so that a start stopped midway discards again; discovery fetches the artifacts again. A store found in the current format counts `result="loaded"`; a new one counts nothing.
  - **Artifact store `VERSION`:** the text `1` and a newline at the store's root, read once at open. A store without the file is 0.1's, the same format: it is read, and the file written. A change that a reader of the format before cannot read gets the next number.
  - **Registry files:** [`fixtures/node/<release>/<node>/`](../../fixtures/node/README.md) holds the registry files and the mirror's directory of a node image of `just e2e-up` before and after a release's `configure` on the default config, made by that release's binary (`just node-fixtures`). `configure` of this version over each `after` changes nothing; `unconfigure` leaves each `before`, byte for byte and mode for mode. Each release adds its directory; none is recorded again.
  - **Downgrade:** not promised. A release reading a later one's file meets an unknown format and discards it as above.
- **Because:**
  - A file kept across an upgrade is read by code that did not write it. A version field turns a misread into a deliberate, counted discard; a refusal to start would take the node's gate and mirror down for a cache.
  - Every node-state file is a cache of something the node fetches again: verdicts verify again, artifacts are discovered again. Discarding costs time, never correctness.
  - Deleting, rather than setting the old store aside, bounds the disk: an unknown format only comes from a later release, and a set-aside copy would wait for nobody.
  - 0.1.3 wrote no `VERSION`, and its records are those of format `1`: reading them keeps an upgrade from refetching every artifact.
  - `configure` edits files the admin owns (D55). Files the released binary wrote, kept in the tree, test the next version's `configure` and `unconfigure` against what nodes hold, not against what the current code writes.
- **Revisit when:** a node-state file is not something the node can fetch again, or a downgrade must keep the state.

## D276: The agent removes its state when it stops after `unconfigure` (amends D39, D212, D262; amended by D308)

- **Decision:** once a stop has ended every task (D39), the agent removes `verify.tuf_cache`, `verify.cache`, `artifacts.directory` and `blob_cache.directory`, files and directories, when `mirror.directory` holds none of the mirror's certificates. A path already gone is no error; any other failure warns, and the rest is still removed. It logs `unconfigured: removed the agent's state` for each path removed. The directories that hold them, `/var/lib/speculaire` and `/run/speculaire` by default, stay, as do the admin's files. `e2e/tests/lifecycle.rs` checks the four default paths gone from every node within 60 s of `helm uninstall`.
- **Because:**
  - `helm uninstall` left every node's caches, the blob cache on CRI-O included, though the chart's removal promised the node as before the install (#479). The hook runs `unconfigure` while the agents still run (D212); only the agent knows when it wrote its last file, which the hook's pod cannot.
  - Only `unconfigure` takes the certificates out, and the agent refuses to start without them (D55). A restart, a rolling upgrade or a reboot keeps them, and so the caches D262 reads.
  - The paths come from the config, each already the agent's alone: the stores empty their own directories (D262). The removal deletes nothing else the config does not name.
  - The unit's removal also runs `unconfigure` before it stops the agent (`docs/install.md` § Removal), so one rule serves both.
- **Cost:** the empty mount points stay on the node: the kubelet creates `hostPath` directories and never removes them (`docs/support.md` § Known limits).
- **Revisit when:** the agent keeps state the node cannot fetch again, or the chart removes node directories itself.

## D286: `unconfigure`, preflight and `check_all` are methods of the runtime's `Node` (amends D90, D231)

- **Decision:** `speculaire-configure` is gone. `speculaire_runtime::Node` has `unconfigure` (the `--force` refusal, on `speculaire_nri::NAME`), `preflight` and `check_all`. The runtime's tests run them on the node fixture.
- **Because:** the crate held 50 lines over the `Node`'s traits, and the fixture in `speculaire-runtime`, upstream of it, copied two of them. Its tests needed fakes of the traits that the fixture already gives for real.
- **Revisit when:** the code shared by the two runtimes grows past what fits beside `Node`.


## D296: A panic is logged at error and counted in `speculaire_panics_total`

- **Decision:** once its logs are set up, the agent installs a panic hook. It counts the panic in `speculaire_panics_total`, which has no label and exists at 0 from startup, logs `a thread panicked: the task it ran is gone` at error with the `thread`, the `location` and the `panic` message, then runs the default hook, which prints the panic and the backtrace `RUST_BACKTRACE` asks for. The process does not abort: the task that panicked ends alone, as tokio catches its panic. `increase(speculaire_panics_total[10m]) > 0` is an alert of `docs/operations.md`.
- **Because:**
  - The agent joins its long-lived tasks, such as the mirror, the peer API and the gate, only at stop: a panic in one ended it with the default hook's line on stderr, outside the JSON or journald log, while `/readyz` stayed 200.
  - `panic = "abort"` would turn a bug in one request into a restart of the node's mirror and gate, and lose D39's drain.
- **Revisit when:** a task's death must turn `/readyz` to 503 or restart the agent, which needs the tasks supervised.

## D297: Once the peer address is fixed, `/readyz` waits for the peer API, which tries the address again every 10 s (amends D45, D100)

- **Decision:** once the client fixes the peer address (D36), `/readyz` answers 503 until the peer API listens on it. An address the agent cannot listen on is logged at error, `cannot listen on the peer address; trying again`, and tried again every 10 s until it listens or the agent stops. Only a failure turns `/readyz` to 503: a ready agent whose first stream fixes the address, and which listens at once, never blinks. Before the address is fixed, the peer API adds no condition: without `peer.address` the address waits for the first reflector stream, which readiness does not (D45).
- **Because:**
  - Each stream's `Hello` announces the address whether the peer API listens or not: the reflectors sent fetchers to a port nobody listened on, while the node stayed ready and one log line said so.
  - A port another process holds for a while frees itself; trying again takes it then, as the reflector does with `reflector.listen`.
- **Revisit when:** the client holds the node's announcements back until the peer API listens.


## D304: An upgrade pins the image's digest, and the chart warns of an image without one (amends D212)

- **Decision:**
  - The upgrade commands of `docs/install.md` and the chart README set `image.digest=<digest>` with `image.tag=<new>`, and `reflector.image.digest=<digest>` with `reflector.image.tag=<new>`, and clear the two of the reflectors with `null`.
  - spnngl/charts' chart 0.10.0: the install notes print a warning naming each image of the agents and reflectors that has no digest: a `image.tag` without `image.digest`, or a `image.repository` other than the chart's, which drops the chart's digest.
- **Because:**
  - D212's commands set a tag alone, which `--reuse-values` kept: the nodes ran whatever the tag named at each pull, an image the user never checked, in pods that hold every node's key.
  - A warning, not a failure: a user may pin by tag on purpose, as with a registry of their own that does not move tags, and a failure would break their next upgrade.
- **Cost:** a user who ignores the notes still runs an unpinned tag.
- **Revisit when:** Helm can refuse a value combination without breaking existing releases, or the chart's values become breaking anyway.

## D307: Unauthenticated clients are bounded: the status listener times request heads and serves 64 connections, and TLS listeners run 1024 handshakes at once (amends D42, D97)

- **Decision:**
  - **Status listener:** `metrics.address` is served by hyper with a timer, not `axum::serve`: a connection that sends no request's head within 10 s, from its start or from its previous request's end, is closed, and 64 connections are served at once (`speculaire_agent::status::serve`).
  - **TLS listeners:** the peer API, the mirror and a reflector run at most 1024 handshakes at once (`speculaire_mirror::serve::HANDSHAKES`, the reflector's `Limits::handshakes`); their 10 s and 5 s handshake limits stand.
  - **Past a cap,** the listener accepts nothing until a slot frees: the next connection waits in the kernel's backlog, and none is refused or reset. A reflector still sheds no load (D275).
- **Because:**
  - `axum::serve` builds hyper without a timer, so hyper's header read timeout never fires (axum 0.8.9 `src/serve/mod.rs:391`): a connection that sent half a request was answered 40 s later, and idle connections held a file descriptor each until `LimitNOFILE`, after which the agent could open no blob, store or runtime connection (security review, M3).
  - A connection that never finishes its handshake held a task and about 14 KB for 10 s on the peer API and 5 s on a reflector, without a cap: 4000 such connections took 55 MB (security review, L1).
  - Waiting rather than refusing keeps a burst of agents, such as a reflector's restart, from being turned away, and costs no file descriptor until accepted. Probes and scrapers are few, and Prometheus scrapes every 15 s or more: 64 connections is ample.
- **Cost:** a client that holds every slot delays new connections, the kubelet's probes on the status listener included, by up to 10 s per round; it no longer exhausts the agent.
- **Revisit when:** a cluster's agents need more than 1024 handshakes in flight on one reflector, or the probes time out behind held connections.

## D308: The caches are private, and a path the agent removes lies deep enough (amends D53, D88, D276; amended by D364)

- **Decision:**
  - **Modes:** the blob cache and the artifact store make their directory, and its missing parents, 0700, and narrow it to 0700 when it exists (`speculaire_runtime::files::make_private`); the blob cache writes its blobs 0600. The unit sets `StateDirectoryMode=0700` beside `RuntimeDirectoryMode=0700` (D31).
  - **Paths:** `verify.tuf_cache`, `verify.cache`, `artifacts.directory` and `blob_cache.directory`, which D276 removes, are absolute, without `..`, and at least two directories below `/`, three below `/etc`, `/usr` and `/var` (`StatePath`). The agent, `check-config` and a reload refuse another path, as any invalid value (D30, D60).
- **Because:**
  - The blob cache holds the layers of private images, which CRI-O keeps 0700; with the default modes, 0755 and 0644, and systemd's default `StateDirectoryMode=0755`, any user of a CRI-O node read them (security review, L3). The chart's `hostPath` of type `DirectoryOrCreate` is 0755 too (D204), so the agent narrows the directory itself.
  - D276 runs `remove_dir_all` on each of the four: a mistake such as `blob_cache.directory = "/"` or `"/var/lib"` would delete the node's system, and `ProtectSystem=strict` guards only the unit, not the chart (security review, L4). The rule is the smallest that refuses `/` and the system directories one level below it, and keeps every default and every path below `/var/lib`, `/opt` or `/srv`.
- **Cost:** a cache configured directly below `/`, `/var` or `/etc`, such as `/var/blobs`, is refused: move it one level down. A home directory, two levels below `/`, is still accepted.
- **Revisit when:** a node needs a cache readable by another user, or a mistake on an accepted path is reported.

## D325: Without a `config.toml`, containerd's `config_path` is its default list (amends D91)

- **Decision:** when containerd's `config.toml` is missing, the registry config's snapshot, `configure` and the preflight take `config_path` to be containerd's default, `/etc/containerd/certs.d:/etc/docker/certs.d`, from one function (`containerd::default_roots`). The snapshot reads the `hosts.toml` of both directories, the first one's before the second's, and watches both. D91's "no `config_path`: the registry itself" no longer holds.
- **Because:** containerd sets that default whenever neither `config_path` nor `mirrors` is set, a missing file included (v2.4.2 `plugins/cri/images/plugin.go:71`). `configure` already wrote the mirror entry there, while `sources` ignored the admin's mirrors, `ca`, client certificates, `header`, `skip_verify` and capabilities, and a poll watched neither directory (runtime audit).
- **Revisit when:** containerd changes that default.

## D354: CRI-O's socket is a watched path of the registry config (amends D91)

- **Decision:** on CRI-O, `runtime.crio_socket` is among the paths whose stamps a poll compares (D91, D93). CRI-O removes and binds its socket at each start (v1.37.5 `pkg/config/config.go:1428`, `cmd/crio/main.go:369`), so its return is a change, and the next poll reads the registry config again.
- **Because:** the snapshot needs `global_auth_file` from that socket (D89). A file changed while CRI-O was down, as in a package upgrade, failed the read with its stamps already taken: the agent kept the old mirrors, logins and CAs until another file changed or SIGHUP. A CRI-O restarted with another `global_auth_file` changed no watched path either.
- **Cost:**
  - A restart of CRI-O costs a read, and a poll that falls while it is down logs one error and counts one `speculaire_config_reload_failures_total`.
  - CRI-O listens before it restores its containers and answers after (v1.37.5 `cmd/crio/main.go:369,402`): a poll that falls between, more than the read's 5 s limit before the answer, fails, and the next change or SIGHUP reads again.
- **Revisit when:** a node's CRI-O takes long enough to start that the second cost is met.

## D364: One rule makes the agent's directories private (amends D204, D308)

- **Decision:** the directory of `verify.cache`, the blob cache and the artifact store go through one function, `speculaire_runtime::files::make_private`. It makes a missing directory and its missing parents 0700, and sets an existing one to 0700 when group or others have any access or a special bit is set. A narrower mode stays, also for the caches, which D308 set back to 0700. Anything other than a directory at the path is an error, and keeps its mode.
- **Because:**
  - A narrower mode is the admin's choice, and opens the directory to no one else (the user, 2026-12-24).
  - The agent's own version made one level only: a `verify.cache` two missing levels deep kept its directory missing, so no verdict was ever saved.
- **Revisit when:** one of the directories needs a mode of its own.

## D365: Timestamps are printed by jiff (amends D135)

- **Decision:** the mirror prints D52's `until` as a `jiff::Timestamp` of whole seconds, RFC 3339 in UTC as before. An end past jiff's last instant, 9999-12-30T22:00:00.999999999Z, prints as that instant. `crates/time` keeps the durations only (D138); D135's `civil_from_days` is deleted.
- **Because:** jiff entered the workspace with sigstore-rust, after D135, and the agent, `speculaire-verify` and the e2e suites already use it: a calendar of our own saved no crate and cost about 120 lines (the user, 2026-12-24).
- **Revisit when:** sigstore-rust leaves jiff.
