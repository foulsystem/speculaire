// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The agent's settings (D30, D47): one TOML file, parsed into these types or refused.
//!
//! `packaging/config.toml` lists every key at its default; the tests below hold it equal to [`Config::default`].

mod value;

use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use speculaire_reflect::prewarm::Plan;
use speculaire_verify::Glob;
pub use value::{
    Absolute, ByteSize, CollectorUrl, Interval, InvalidValue, LogFilter, Loopback, MaxUploads,
    NodeName, PeerAddress, PeerZone, Percent, PrewarmImages, ReflectorUrl, RegistryName, Span,
    StatePath, TrustedRoot, TufUrl,
};

/// Where the agent reads its settings when `--config` names no other file (D30).
pub const DEFAULT_PATH: &str = "/etc/speculaire/config.toml";

/// Every setting of the agent.
///
/// Each field is a TOML table named like it, except `role`. Every key is optional, and missing keys take their default.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    /// What this agent runs as (D2).
    pub role: Restart<Role>,
    /// `[config]`: how the agent watches its files (D30).
    pub config: Files,
    /// `[identity]`: the node's mTLS identity (D16).
    pub identity: Identity,
    /// `[gate]`: the NRI admission gate.
    pub gate: Gate,
    /// `[runtime]`: where the agent finds containerd and CRI-O (D64, D87).
    pub runtime: Runtime,
    /// `[nri]`: the connection to the runtime's NRI (D9, D64).
    pub nri: Nri,
    /// `[verify]`: signature verification (D26, D21).
    pub verify: Verify,
    /// `[sbom]`: SBOM attestations (D12).
    pub sbom: Sbom,
    /// `[artifacts]`: the *artifact store* of signatures and attestations found upstream (D121).
    pub artifacts: Artifacts,
    /// `[mirror]`: the local registry mirror the runtime pulls through (D14, D66).
    pub mirror: Mirror,
    /// `[peer]`: the peer API other nodes fetch from (D3).
    pub peer: Peer,
    /// `[blob_cache]`: the blobs the mirror keeps on CRI-O, which keeps none itself (D67).
    pub blob_cache: BlobCache,
    /// `[metrics]`: the `/metrics`, `/readyz` and `/livez` listener (D42).
    pub metrics: Metrics,
    /// `[reflector]`: where agents find reflectors, and how a reflector serves them (D2).
    pub reflector: Reflector,
    /// `[prewarm]`: images a reflector has every node pull ahead of use (D51).
    pub prewarm: Prewarm,
    /// `[log]`: diagnostic logs (D37).
    pub log: Log,
    /// `[audit]`: the audit log (D37).
    pub audit: Audit,
    /// `[trace]`: spans sent to an OpenTelemetry collector (D233).
    pub trace: Trace,
    /// `[debug]`: the profile the metrics listener serves (D237).
    pub debug: Debugging,
    /// `[shutdown]`: how the agent stops (D39).
    pub shutdown: Shutdown,
}

impl Config {
    /// Puts back the running value of every restart key (D47) that `self` changes, and returns their names.
    ///
    /// The destructuring names every key, so a new key does not compile until it is classed here.
    #[expect(
        clippy::too_many_lines,
        reason = "one destructured line per key, so that a new key is classed"
    )]
    pub fn keep_restart_keys(&mut self, running: &Self) -> Vec<&'static str> {
        fn keep<T: Clone + PartialEq>(
            kept: &mut Vec<&'static str>,
            key: &'static str,
            new: &mut Restart<T>,
            old: &Restart<T>,
        ) {
            if new != old {
                new.clone_from(old);
                kept.push(key);
            }
        }
        let Self {
            role,
            config: Files { poll_interval: _ },
            identity: Identity { certificate, ca },
            gate:
                Gate {
                    mode: _,
                    wait: _,
                    unmatched: _,
                    exempt: _,
                },
            runtime:
                Runtime {
                    containerd_socket,
                    containerd_config,
                    crio_socket,
                },
            nri: Nri { socket },
            verify:
                Verify {
                    policy: _,
                    trusted_root,
                    tuf_url,
                    tuf_cache,
                    tuf_refresh,
                    stale_max: _,
                    cache,
                },
            sbom: Sbom { max_size },
            artifacts:
                Artifacts {
                    directory: artifact_directory,
                    grace,
                },
            mirror:
                Mirror {
                    address: mirror,
                    registries,
                    directory,
                    resolve_tags: _,
                    check_access: _,
                },
            peer:
                Peer {
                    address: peer,
                    max_uploads: _,
                    stall_timeout: _,
                    deny_ttl: _,
                    zone: _,
                    zones: _,
                },
            blob_cache:
                BlobCache {
                    max_size: _,
                    directory: blob_directory,
                },
            metrics: Metrics { address: metrics },
            reflector:
                Reflector {
                    url,
                    members,
                    listen,
                },
            prewarm:
                Prewarm {
                    images: _,
                    seeds: _,
                    seed_timeout: _,
                    refresh: _,
                    max_disk_percent: _,
                },
            log: Log {
                filter: _,
                timings: _,
            },
            audit: Audit { enabled: _ },
            trace: Trace {
                endpoint,
                sample_percent,
            },
            debug: Debugging { pprof: _ },
            shutdown: Shutdown { drain_timeout: _ },
        } = self;
        let mut kept = Vec::new();
        keep(&mut kept, "role", role, &running.role);
        macro_rules! keep_keys {
            ($($new:ident => $table:ident.$key:ident,)*) => {$(
                keep(
                    &mut kept,
                    concat!(stringify!($table), ".", stringify!($key)),
                    $new,
                    &running.$table.$key,
                );
            )*};
        }
        keep_keys! {
            certificate => identity.certificate,
            ca => identity.ca,
            containerd_socket => runtime.containerd_socket,
            containerd_config => runtime.containerd_config,
            crio_socket => runtime.crio_socket,
            socket => nri.socket,
            trusted_root => verify.trusted_root,
            tuf_url => verify.tuf_url,
            tuf_cache => verify.tuf_cache,
            tuf_refresh => verify.tuf_refresh,
            cache => verify.cache,
            max_size => sbom.max_size,
            mirror => mirror.address,
            registries => mirror.registries,
            directory => mirror.directory,
            blob_directory => blob_cache.directory,
            artifact_directory => artifacts.directory,
            grace => artifacts.grace,
            peer => peer.address,
            metrics => metrics.address,
            url => reflector.url,
            members => reflector.members,
            listen => reflector.listen,
            endpoint => trace.endpoint,
            sample_percent => trace.sample_percent,
        }
        kept
    }
}

/// A key that only a restart applies (D47): a reload keeps the running value and logs a warning.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Restart<T>(T);

impl<T> Restart<T> {
    /// The value.
    pub const fn get(&self) -> &T {
        &self.0
    }
}

/// What an agent runs as (D2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// An agent on a worker node.
    #[default]
    Agent,
    /// An agent on a control-plane node that also serves the reflector API.
    Reflector,
}

/// `[config]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Files {
    /// How often the agent checks its files for changes (D30).
    pub poll_interval: Interval,
}

impl Default for Files {
    fn default() -> Self {
        Self {
            poll_interval: Interval::from_secs(10),
        }
    }
}

/// `[identity]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Identity {
    /// The kubelet client certificate and its key, in one PEM file (D16).
    pub certificate: Restart<Absolute>,
    /// The cluster CA (D16).
    pub ca: Restart<Absolute>,
}

impl Default for Identity {
    fn default() -> Self {
        Self {
            certificate: Restart(Absolute::new(
                "/var/lib/kubelet/pki/kubelet-client-current.pem",
            )),
            ca: Restart(Absolute::new("/etc/kubernetes/pki/ca.crt")),
        }
    }
}

/// `[gate]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Gate {
    /// Whether a failed check only logs or also rejects (ARCHITECTURE.md § Gate, D54).
    pub mode: Mode,
    /// How long `CreateContainer` waits for a pending verdict (D41).
    pub wait: Span,
    /// What happens to an image that no policy matches (D23).
    pub unmatched: Unmatched,
    /// `[gate.exempt]`: containers the gate allows without a check (D18).
    pub exempt: Exempt,
}

impl Default for Gate {
    fn default() -> Self {
        Self {
            mode: Mode::Audit,
            wait: Span::from_millis(300),
            unmatched: Unmatched::Deny,
            exempt: Exempt::default(),
        }
    }
}

/// `gate.mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Allow every container; log and count what `Enforce` would reject.
    #[default]
    Audit,
    /// Reject containers whose image fails its policies.
    Enforce,
}

impl Mode {
    /// The mode as `gate.mode` names it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Audit => "audit",
            Self::Enforce => "enforce",
        }
    }
}

/// `gate.unmatched` (D23).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Unmatched {
    /// Reject the image.
    #[default]
    Deny,
    /// Start the image without any signature check.
    Allow,
}

/// `[gate.exempt]` (D18).
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Exempt {
    /// Namespaces, by exact name.
    pub namespaces: Vec<String>,
    /// Globs on the normalised pod-spec image name (D11).
    pub images: Vec<Glob>,
}

/// `[runtime]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Runtime {
    /// containerd's socket (D64).
    pub containerd_socket: Restart<Absolute>,
    /// containerd's `config.toml`, which preflight and `configure` read (D17, D86, D87).
    pub containerd_config: Restart<Absolute>,
    /// CRI-O's socket, which also serves its inspect API (D64).
    pub crio_socket: Restart<Absolute>,
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            containerd_socket: Restart(Absolute::new("/run/containerd/containerd.sock")),
            containerd_config: Restart(Absolute::new("/etc/containerd/config.toml")),
            crio_socket: Restart(Absolute::new("/var/run/crio/crio.sock")),
        }
    }
}

/// `[nri]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Nri {
    /// The runtime's NRI socket (D9, D64).
    pub socket: Restart<Absolute>,
}

impl Default for Nri {
    fn default() -> Self {
        Self {
            socket: Restart(Absolute::new("/var/run/nri/nri.sock")),
        }
    }
}

/// `[verify]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Verify {
    /// The policy file (D26).
    pub policy: Absolute,
    /// The Sigstore trust root (D26).
    pub trusted_root: Restart<TrustedRoot>,
    /// The TUF repository the trust root comes from when none is pinned (D143).
    pub tuf_url: Restart<TufUrl>,
    /// Where the TUF metadata is kept, to serve when the repository cannot be reached (D143).
    pub tuf_cache: Restart<StatePath>,
    /// How often the TUF metadata is refreshed (D143).
    pub tuf_refresh: Restart<Interval>,
    /// How long a stale verdict keeps serving during re-verification (D21).
    pub stale_max: Span,
    /// Where the verdicts and the signature results are saved across a restart (D31, D176).
    pub cache: Restart<StatePath>,
}

impl Default for Verify {
    fn default() -> Self {
        Self {
            policy: Absolute::new("/etc/speculaire/policy.yaml"),
            trusted_root: Restart(TrustedRoot::PublicGood),
            tuf_url: Restart(TufUrl::default()),
            tuf_cache: Restart(StatePath::new("/var/lib/speculaire/tuf")),
            tuf_refresh: Restart(Interval::from_secs(21_600)),
            stale_max: Span::from_secs(3600),
            cache: Restart(StatePath::new("/run/speculaire/cache.bin")),
        }
    }
}

/// `[sbom]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Sbom {
    /// The largest SBOM the agent reads (D12).
    pub max_size: Restart<ByteSize>,
}

impl Default for Sbom {
    fn default() -> Self {
        Self {
            max_size: Restart(ByteSize::mebibytes(64)),
        }
    }
}

/// `[artifacts]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Artifacts {
    /// Where the *artifact store* keeps what discovery fetched (D121).
    pub directory: Restart<StatePath>,
    /// How long the store keeps what a manifest fetched through the mirror names, when no listed image does (D153).
    pub grace: Restart<Span>,
}

impl Default for Artifacts {
    fn default() -> Self {
        Self {
            directory: Restart(StatePath::new("/var/lib/speculaire/artifacts")),
            grace: Restart(Span::from_secs(600)),
        }
    }
}

/// `[blob_cache]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct BlobCache {
    /// The bound of the blobs kept and in flight, above which the least recently served are evicted (D67, D205).
    pub max_size: ByteSize,
    /// Where the cache keeps its blobs (D67, D88).
    pub directory: Restart<StatePath>,
}

impl Default for BlobCache {
    fn default() -> Self {
        Self {
            max_size: ByteSize::mebibytes(20 << 10),
            directory: Restart(StatePath::new("/var/lib/speculaire/blobs")),
        }
    }
}

/// `[mirror]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Mirror {
    /// Where the mirror listens, on loopback only (D56).
    pub address: Restart<Loopback>,
    /// The registries `configure` points CRI-O at the mirror for, besides the ones the admin's own `registries.conf`
    /// names (D83).
    pub registries: Restart<Vec<RegistryName>>,
    /// Where `configure` puts the mirror's CA and certificates, and the agent reads them (D14).
    pub directory: Restart<Absolute>,
    /// Whether a tag the node lacks is asked of the peers that hold it (D123).
    pub resolve_tags: bool,
    /// Whether a manifest from the node or from peers is served only when upstream gives it to the node (D298, D310).
    pub check_access: bool,
}

impl Default for Mirror {
    fn default() -> Self {
        Self {
            address: Restart(Loopback::MIRROR),
            registries: Restart(
                ["docker.io", "registry.k8s.io", "quay.io", "ghcr.io"]
                    .map(|name| RegistryName(name.to_owned()))
                    .to_vec(),
            ),
            directory: Restart(Absolute::new("/var/lib/speculaire/mirror")),
            resolve_tags: true,
            check_access: true,
        }
    }
}

/// `[peer]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Peer {
    /// The address other nodes fetch from (D36, D56).
    pub address: Restart<PeerAddress>,
    /// How many blob bodies the peer API serves at once (D24).
    pub max_uploads: MaxUploads,
    /// How long a peer fetch may receive nothing before it moves to the next peer (D73).
    pub stall_timeout: Interval,
    /// How long a peer that sent a wrong digest is skipped (D52).
    pub deny_ttl: Span,
    /// The node's zone (D196, D219).
    pub zone: PeerZone,
    /// Which holders a reflector's lookup answers (D196, D221).
    pub zones: Zones,
}

impl Default for Peer {
    fn default() -> Self {
        Self {
            address: Restart(PeerAddress::Auto),
            max_uploads: MaxUploads::Auto,
            stall_timeout: Interval::from_secs(5),
            deny_ttl: Span::from_secs(600),
            zone: PeerZone::Auto,
            zones: Zones::Prefer,
        }
    }
}

/// `peer.zones` (D221).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Zones {
    /// The holders in the asking node's zone, then the others.
    #[default]
    Prefer,
    /// The holders in the asking node's zone alone.
    Only,
}

impl From<Zones> for speculaire_reflect::Zones {
    fn from(zones: Zones) -> Self {
        match zones {
            Zones::Prefer => Self::Prefer,
            Zones::Only => Self::Only,
        }
    }
}

/// `[metrics]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Metrics {
    /// Where `/metrics`, `/readyz` and `/livez` listen (D42, D45).
    pub address: Restart<SocketAddr>,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            address: Restart(SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 7482))),
        }
    }
}

/// `[reflector]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Reflector {
    /// The reflectors' load balancer; none turns peers off (D2).
    pub url: Restart<ReflectorUrl>,
    /// Every reflector; the same list on each of them (D2).
    pub members: Restart<Vec<Member>>,
    /// Where a reflector serves agents; read only with `role = "reflector"`.
    pub listen: Restart<SocketAddr>,
}

impl Default for Reflector {
    fn default() -> Self {
        Self {
            url: Restart(ReflectorUrl::default()),
            members: Restart(Vec::new()),
            listen: Restart(SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 7483))),
        }
    }
}

/// One entry of `reflector.members`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct Member {
    /// The member's node name, as its kubelet certificate names it (D16).
    pub node: NodeName,
    /// Where the member's reflector API listens.
    pub address: SocketAddr,
}

/// `[prewarm]`: every key but `max_disk_percent` is read only with `role = "reflector"`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Prewarm {
    /// Image references every node pulls ahead of use, checked when the agent pulls them (D26, D187).
    pub images: PrewarmImages,
    /// How many agents of each zone pull each image from upstream before the rest pull from peers (D51, D220).
    pub seeds: NonZeroU32,
    /// How long a round of a wave waits for its agents to announce the image before the next is sent it (D185).
    pub seed_timeout: Interval,
    /// How often a tag is resolved again, a new wave starting when its platform manifests changed (D186).
    pub refresh: Interval,
    /// The image filesystem's usage above which this agent pulls no pushed image (D188).
    pub max_disk_percent: Percent,
}

impl Prewarm {
    /// What the reflector runs its waves by.
    #[must_use]
    pub fn plan(&self) -> Plan {
        Plan {
            images: self.images.get().clone(),
            seeds: self.seeds,
            seed_timeout: self.seed_timeout.get(),
            refresh: self.refresh.get(),
        }
    }
}

impl Default for Prewarm {
    fn default() -> Self {
        Self {
            images: PrewarmImages::default(),
            seeds: NonZeroU32::new(2).expect("2 is not zero"),
            seed_timeout: Interval::from_secs(300),
            refresh: Interval::from_secs(3600),
            max_disk_percent: Percent::new(80).expect("80 is at most 100"),
        }
    }
}

/// `[log]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Log {
    /// Which diagnostic events reach the log (D37).
    pub filter: LogFilter,
    /// Whether each span `filter` lets through is logged as it closes, with its busy and idle times.
    pub timings: bool,
}

impl Default for Log {
    fn default() -> Self {
        Self {
            filter: LogFilter::new("warn"),
            timings: false,
        }
    }
}

/// `[audit]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Audit {
    /// Whether audit events are written (D37).
    pub enabled: bool,
}

/// `[debug]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Debugging {
    /// Whether `/debug/pprof/profile` serves a CPU profile (D237).
    pub pprof: bool,
}

/// `[trace]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Trace {
    /// The collector that spans are sent to over OTLP/gRPC; none sends no span (D233).
    pub endpoint: Restart<CollectorUrl>,
    /// The share of traces sent.
    pub sample_percent: Restart<Percent>,
}

impl Default for Trace {
    fn default() -> Self {
        Self {
            endpoint: Restart(CollectorUrl::default()),
            sample_percent: Restart(Percent::new(100).expect("100 is a percent")),
        }
    }
}

/// `[shutdown]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default)]
pub struct Shutdown {
    /// How long in-flight transfers may finish after SIGTERM (D39).
    pub drain_timeout: Span,
}

impl Default for Shutdown {
    fn default() -> Self {
        Self {
            drain_timeout: Span::from_secs(10),
        }
    }
}

/// A config file that could not be read or parsed.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// The file could not be read.
    #[error("cannot read {}", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The file is not a valid config.
    #[error("invalid config {}", path.display())]
    Parse {
        /// The file.
        path: PathBuf,
        /// What is wrong, and where.
        source: ParseError,
    },
}

/// Text that is not a valid config: the key, and the line and column when TOML knows them.
#[derive(Debug)]
pub struct ParseError {
    key: String,
    position: Option<(usize, usize)>,
    message: String,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some((line, column)) = self.position {
            write!(f, "line {line}, column {column}: ")?;
        }
        if !self.key.is_empty() {
            write!(f, "{}: ", self.key)?;
        }
        f.write_str(&self.message)
    }
}

impl std::error::Error for ParseError {}

/// Parses config text, and returns the dotted keys it holds that this version does not know (D241).
///
/// # Errors
///
/// When the text is not TOML, or holds a value that its key refuses.
pub fn parse(text: &str) -> Result<(Config, Vec<String>), ParseError> {
    let position = |span: Option<std::ops::Range<usize>>| {
        span.map(|span| {
            let before = text.get(..span.start).unwrap_or(text);
            let line = before.lines().count().max(1) + usize::from(before.ends_with('\n'));
            let column = before.rsplit('\n').next().unwrap_or(before).chars().count() + 1;
            (line, column)
        })
    };
    let document = toml::de::DeTable::parse(text).map_err(|e| ParseError {
        key: String::new(),
        position: position(e.span()),
        message: e.message().to_owned(),
    })?;
    let mut unknown = Vec::new();
    let mut ignored = |path: serde_ignored::Path<'_>| unknown.push(path.to_string());
    let deserializer =
        serde_ignored::Deserializer::new(toml::de::Deserializer::from(document), &mut ignored);
    let config = serde_path_to_error::deserialize(deserializer).map_err(|e| {
        let key = e.path().to_string();
        let e = e.into_inner();
        ParseError {
            key,
            position: position(e.span()),
            message: e.message().to_owned(),
        }
    })?;
    Ok((config, unknown))
}

/// Reads and parses a config file, as [`parse`] does.
///
/// # Errors
///
/// When the file cannot be read, or [`parse`] refuses it.
pub fn load(path: &Path) -> Result<(Config, Vec<String>), LoadError> {
    let text = std::fs::read_to_string(path).map_err(|source| LoadError::Read {
        path: path.to_owned(),
        source,
    })?;
    parse(&text).map_err(|source| LoadError::Parse {
        path: path.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reference file, with each commented key uncommented as [`uncomment`] does.
    fn uncommented() -> String {
        uncomment(include_str!("../../../packaging/config.toml"))
    }

    /// `text` with each commented key (`#key = value`) uncommented; prose comments (`# text`) stay.
    fn uncomment(text: &str) -> String {
        text.lines()
            .map(|line| match line.strip_prefix('#') {
                Some(key) if key.starts_with(|c: char| c.is_ascii_lowercase()) => key,
                _ => line,
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn the_reference_file_parses_to_the_defaults() {
        assert_eq!(
            parse(&uncommented()).unwrap(),
            (Config::default(), Vec::new())
        );
    }

    /// The previous release's reference file, replaced at each release (D261). No key has an alias yet (D259): once
    /// one does, its old name parses through the alias table and is not unknown.
    #[test]
    fn the_previous_reference_file_parses_with_no_unknown_key() {
        let previous = uncomment(include_str!("../tests/fixtures/previous-config.toml"));
        let (_, unknown) = parse(&previous).unwrap();
        assert!(
            unknown.is_empty(),
            "keys of the previous release this version drops: {unknown:?}"
        );
    }

    #[test]
    fn the_reference_file_lists_every_key_as_the_defaults_print() {
        let file: toml::Table = uncommented().parse().unwrap();
        let defaults = toml::Table::try_from(Config::default()).unwrap();
        assert_eq!(
            file, defaults,
            "packaging/config.toml differs from Config::default()"
        );
    }

    /// Dotted names the docs write in backticks that are not keys: the files' names, D30's typo example, the switch
    /// D54 refuses to add, and the chart's values (D210).
    const NOT_KEYS: [&str; 6] = [
        "config.toml",
        "reflector.toml",
        "gate.unmached",
        "gate.enabled",
        "config.source",
        "config.policy",
    ];

    /// The dotted name of every table and key in `table`, each under `prefix`.
    fn paths(table: &toml::Table, prefix: &str, out: &mut Vec<String>) {
        for (key, value) in table {
            let path = format!("{prefix}{key}");
            if let toml::Value::Table(inner) = value {
                paths(inner, &format!("{path}."), out);
            }
            out.push(path);
        }
    }

    /// The value of the dotted `name` in `table`.
    fn value_at<'a>(table: &'a toml::Table, name: &str) -> Option<&'a toml::Value> {
        let (tables, key) = name.rsplit_once('.').unwrap_or(("", name));
        let mut inner = table;
        for part in tables.split('.').filter(|part| !part.is_empty()) {
            inner = inner.get(part)?.as_table()?;
        }
        inner.get(key)
    }

    /// The repository's root.
    fn root() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn every_key_the_docs_name_is_in_the_reference_file() {
        let file: toml::Table = uncommented().parse().unwrap();
        let mut known = Vec::new();
        paths(&file, "", &mut known);

        let root = root();
        let mut docs = vec![root.join("ARCHITECTURE.md")];
        for dir in ["docs", "docs/decisions"] {
            for entry in std::fs::read_dir(root.join(dir)).unwrap() {
                let path = entry.unwrap().path();
                // TODECIDE.md holds open questions, whose keys do not exist yet.
                if path.extension().is_some_and(|e| e == "md") && !path.ends_with("TODECIDE.md") {
                    docs.push(path);
                }
            }
        }
        let mut missing = Vec::new();
        for doc in &docs {
            let text = std::fs::read_to_string(doc).unwrap();
            for span in text.split('`').skip(1).step_by(2) {
                let name = span.split_whitespace().next().unwrap_or_default();
                let Some((table, _)) = name.split_once('.') else {
                    continue;
                };
                let named = file.contains_key(table)
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'_' || b == b'.');
                if named && !NOT_KEYS.contains(&name) && !known.iter().any(|k| k == name) {
                    missing.push(format!(
                        "{}: {name}",
                        doc.strip_prefix(&root).unwrap_or(doc).display()
                    ));
                }
            }
        }
        assert!(
            missing.is_empty(),
            "keys missing from packaging/config.toml: {missing:#?}"
        );
    }

    /// The guide's prose names every key in backticks, and states a default only as `key = value` in backticks, which
    /// must be the reference file's: settings to write are in its fenced blocks, which this skips.
    #[test]
    fn the_configuration_guide_names_every_key_and_only_the_reference_files_defaults() {
        let file: toml::Table = uncommented().parse().unwrap();
        let mut keys = Vec::new();
        paths(&file, "", &mut keys);
        keys.retain(|key| value_at(&file, key).is_some_and(|value| !value.is_table()));

        let guide = std::fs::read_to_string(root().join("docs/configuration.md")).unwrap();
        let mut fenced = false;
        let prose: String = guide
            .lines()
            .filter(|line| {
                if line.starts_with("```") {
                    fenced = !fenced;
                }
                !fenced && !line.starts_with("```")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let spans: Vec<&str> = prose.split('`').skip(1).step_by(2).collect();

        let unnamed: Vec<&String> = keys
            .iter()
            .filter(|key| {
                !spans
                    .iter()
                    .any(|span| span.split_whitespace().next() == Some(key.as_str()))
            })
            .collect();
        assert!(
            unnamed.is_empty(),
            "keys docs/configuration.md does not name: {unnamed:#?}"
        );

        let mut wrong = Vec::new();
        for span in &spans {
            let Some((name, value)) = span.split_once(" = ") else {
                continue;
            };
            let Some(default) = value_at(&file, name).filter(|_| keys.iter().any(|k| k == name))
            else {
                continue;
            };
            let written = format!("value = {value}")
                .parse::<toml::Table>()
                .ok()
                .and_then(|table| table.get("value").cloned());
            if written.as_ref() != Some(default) {
                wrong.push(format!("`{span}`: packaging/config.toml has {default}"));
            }
        }
        assert!(
            wrong.is_empty(),
            "defaults in docs/configuration.md that are not packaging/config.toml's: {wrong:#?}"
        );
    }

    #[test]
    fn a_reload_keeps_restart_keys_and_takes_live_ones() {
        let running = Config::default();
        let mut new =
            parse("[metrics]\naddress = \"127.0.0.1:9000\"\n[log]\nfilter = \"debug\"\n[debug]\npprof = true\n")
                .unwrap()
                .0;
        assert_eq!(new.keep_restart_keys(&running), ["metrics.address"]);
        assert_eq!(new.metrics, running.metrics);
        assert_eq!(new.log.filter.as_str(), "debug");
        assert!(new.debug.pprof);
        // Discovery and the signatures reader read it once, as they start.
        let mut new = parse("[sbom]\nmax_size = \"1MiB\"\n").unwrap().0;
        assert_eq!(new.keep_restart_keys(&running), ["sbom.max_size"]);
        assert_eq!(new.sbom, running.sbom);
    }

    /// D47: each restart key is named as the config writes it.
    #[test]
    fn a_reload_names_every_restart_key() {
        let running = Config::default();
        let mut new = parse(
            r#"
            role = "reflector"
            [identity]
            certificate = "/a"
            ca = "/a"
            [runtime]
            containerd_socket = "/a"
            containerd_config = "/a"
            crio_socket = "/a"
            [nri]
            socket = "/a"
            [verify]
            trusted_root = "/a"
            tuf_url = "https://tuf.example"
            tuf_cache = "/srv/a/b"
            tuf_refresh = 1
            cache = "/srv/a/b"
            [sbom]
            max_size = "1MiB"
            [mirror]
            address = "127.0.0.1:1"
            registries = ["registry.example"]
            directory = "/srv/a/b"
            [blob_cache]
            directory = "/srv/a/b"
            [artifacts]
            directory = "/srv/a/b"
            grace = 1
            [peer]
            address = "127.0.0.1:1"
            [metrics]
            address = "127.0.0.1:1"
            [reflector]
            url = "https://reflector.example"
            listen = "127.0.0.1:1"
            [[reflector.members]]
            node = "cp-1"
            address = "10.0.0.1:1"
            [trace]
            endpoint = "http://127.0.0.1:1"
            sample_percent = 1
            "#,
        )
        .unwrap()
        .0;
        let kept = new.keep_restart_keys(&running);
        assert_eq!(
            kept,
            [
                "role",
                "identity.certificate",
                "identity.ca",
                "runtime.containerd_socket",
                "runtime.containerd_config",
                "runtime.crio_socket",
                "nri.socket",
                "verify.trusted_root",
                "verify.tuf_url",
                "verify.tuf_cache",
                "verify.tuf_refresh",
                "verify.cache",
                "sbom.max_size",
                "mirror.address",
                "mirror.registries",
                "mirror.directory",
                "blob_cache.directory",
                "artifacts.directory",
                "artifacts.grace",
                "peer.address",
                "metrics.address",
                "reflector.url",
                "reflector.members",
                "reflector.listen",
                "trace.endpoint",
                "trace.sample_percent",
            ]
        );
        assert_eq!(new, running);
    }

    #[test]
    fn peer_zone_is_auto_none_or_a_zone_and_says_only_a_zone() {
        let zone =
            |value: &str| parse(&format!("[peer]\nzone = \"{value}\"\n")).map(|(c, _)| c.peer.zone);
        assert_eq!(zone("auto").unwrap(), PeerZone::Auto);
        assert_eq!(zone("").unwrap(), PeerZone::None);
        let named = zone("eu-west-1a").unwrap();
        assert_eq!(named, PeerZone::Named("eu-west-1a".parse().unwrap()));
        assert!(zone("AUTO ").is_err());
        // Until the agent reads its `Node`, `auto` says no zone (D219).
        assert_eq!(
            [PeerZone::Auto.zone(), PeerZone::None.zone(), named.zone()],
            [None, None, Some("eu-west-1a".parse().unwrap())]
        );
        // Each writes back as the text it parses from.
        assert_eq!(
            [PeerZone::Auto, PeerZone::None, named].map(|zone| zone.to_string()),
            ["auto", "", "eu-west-1a"]
        );
    }

    #[test]
    fn peer_zones_is_prefer_or_only() {
        let zones = |value: &str| {
            parse(&format!("[peer]\nzones = \"{value}\"\n")).map(|(c, _)| c.peer.zones)
        };
        assert_eq!(parse("").unwrap().0.peer.zones, Zones::Prefer);
        assert_eq!(
            [zones("prefer").unwrap(), zones("only").unwrap()].map(speculaire_reflect::Zones::from),
            [
                speculaire_reflect::Zones::Prefer,
                speculaire_reflect::Zones::Only
            ]
        );
        assert!(zones("Only").is_err());
    }

    #[test]
    fn unknown_keys_are_named_and_the_rest_still_applies() {
        let text = "rol = \"agent\"\n[gate]\nmode = \"enforce\"\nunmached = \"deny\"\n[later]\nkey = 1\n\
                    [[reflector.members]]\nnode = \"cp-1\"\naddress = \"10.0.0.1:7483\"\nzone = \"a\"\n";
        let (config, unknown) = parse(text).unwrap();
        assert_eq!(config.gate.mode, Mode::Enforce);
        assert_eq!(config.reflector.members.get().len(), 1);
        assert_eq!(
            unknown,
            ["gate.unmached", "later", "reflector.members.0.zone", "rol"]
        );
    }

    #[test]
    fn errors_name_the_key_and_its_position() {
        let cases = [
            (
                "[gate]\nmode = \"strict\"\n",
                "gate.mode",
                "unknown variant",
            ),
            (
                "[mirror]\naddress = \"0.0.0.0:7480\"\n",
                "mirror.address",
                "loopback",
            ),
            (
                "[gate]\nwait = \"300ms\"\n",
                "gate.wait",
                "a number of seconds",
            ),
            (
                "[gate.exempt]\nimages = [\"reg.test/app:1\"]\n",
                "gate.exempt.images[0]",
                "names a tag or a digest",
            ),
            (
                "[config]\npoll_interval = 0\n",
                "config.poll_interval",
                "longer than zero",
            ),
            (
                "[peer]\nmax_uploads = 0\n",
                "peer.max_uploads",
                "integer from 1",
            ),
            ("[peer]\nzone = \"eu-west-\"\n", "peer.zone", "a zone"),
            (
                "[[reflector.members]]\nnode = \"cp-1\"\naddress = \"10.0.0.1\"\n",
                "reflector.members[0].address",
                "",
            ),
        ];
        for (text, key, message) in cases {
            let err = parse(text).unwrap_err();
            assert_eq!(err.key, key, "{text}");
            let shown = err.to_string();
            assert!(
                shown.starts_with("line ") && shown.contains(key) && shown.contains(message),
                "{text}: {shown}"
            );
        }
        let err = parse("[gate\n").unwrap_err();
        assert!(err.to_string().starts_with("line 1, column "), "{err}");
    }
}
