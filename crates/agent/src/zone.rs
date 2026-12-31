// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The node's zone (D196, D219, D223): `peer.zone` names it, or with `"auto"` the agent reads the
//! `topology.kubernetes.io/zone` label of its own `Node` from the API server, as the node.

use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use bytes::Bytes;
use http::{StatusCode, Uri};
use secrecy::SecretString;
use serde::Deserialize;
use speculaire_reflect::Zone;
use speculaire_registry::Client;
use speculaire_runtime::registries::{ClientCert, Endpoint, Tls};
use tokio::sync::watch;
use tracing::{debug, error, info, instrument, warn};

use crate::kube::{authority, endpoint, get, reason};
use crate::{config, telemetry};

/// The label of the node's zone (kubernetes v1.37.3 `staging/src/k8s.io/api/core/v1/well_known_labels.go:35-37`).
const LABEL: &str = "topology.kubernetes.io/zone";
/// The kubelet's kubeconfig on a kubeadm node, which names the API server.
pub(crate) const KUBELET_CONF: &str = "/etc/kubernetes/kubelet.conf";
/// The wait before the next read while the label is absent or the read failed, in milliseconds: 60 s ±10 %.
const RETRY: std::ops::RangeInclusive<u64> = 54_000..=66_000;

/// Where the zone comes from, as `peer.zone` and the identity say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    /// `peer.zone` names a zone, or none.
    Fixed(Option<Zone>),
    /// `peer.zone = "auto"`: the label of the node the identity names, once one is loaded.
    Node(Option<String>),
}

/// What a read of the `Node` answered.
#[derive(Debug)]
pub(crate) enum Reading {
    /// The label names this zone.
    Found(Zone),
    /// The node has no zone label, or an empty one.
    Absent,
    /// The API server refused the read, for this reason.
    Denied(String),
    /// No answer: no API server, a file missing, a network error, another status or a body that is not a `Node`.
    Failed(anyhow::Error),
}

/// A read of a node's zone label.
pub(crate) trait Read {
    /// Reads the zone label of `node`.
    fn read(&self, node: &str) -> impl Future<Output = Reading> + Send;
}

/// The API server as the node reaches it, with the node's credentials. Each read finds them again: kubelet rotates its
/// certificate, and kubeadm may write `kubelet.conf` after the agent starts.
#[derive(Debug)]
pub(crate) struct Api {
    /// `KUBERNETES_SERVICE_HOST:KUBERNETES_SERVICE_PORT`, when both are set: the agent runs in a pod.
    service: Option<String>,
    kubeconfig: PathBuf,
    certificate: PathBuf,
    ca: PathBuf,
}

impl Api {
    /// The API server `env` names, else the one of the kubeconfig `kubeconfig`, as the node of `identity`'s files.
    pub(crate) fn new(
        env: impl Fn(&str) -> Option<String>,
        kubeconfig: PathBuf,
        identity: &config::Identity,
    ) -> Self {
        let service = env("KUBERNETES_SERVICE_HOST")
            .zip(env("KUBERNETES_SERVICE_PORT"))
            .map(|(host, port)| authority(&host, &port));
        Self {
            service,
            kubeconfig,
            certificate: identity.certificate.get().get().to_owned(),
            ca: identity.ca.get().get().to_owned(),
        }
    }

    /// The authority and the root of the API server.
    fn server(&self) -> anyhow::Result<(String, String)> {
        if let Some(service) = &self.service {
            return Ok((service.clone(), String::new()));
        }
        let text = std::fs::read(&self.kubeconfig).with_context(|| {
            format!(
                "no API server: KUBERNETES_SERVICE_HOST is not set, and reading {}",
                self.kubeconfig.display()
            )
        })?;
        kubeconfig_server(&text).with_context(|| format!("in {}", self.kubeconfig.display()))
    }

    /// The status and the body of `GET /api/v1/nodes/<node>`, with the kubelet's certificate, trusting the cluster CA.
    async fn get(&self, node: &str) -> anyhow::Result<(StatusCode, Bytes)> {
        // A name kubelet's certificate gives is a DNS subdomain; anything else would change the path.
        anyhow::ensure!(
            !node.is_empty()
                && node
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b)),
            "{node:?} is not a node name"
        );
        let (authority, root) = self.server()?;
        let read = |path: &PathBuf| {
            std::fs::read(path).with_context(|| format!("reading {}", path.display()))
        };
        let pem = read(&self.certificate)?;
        let key = String::from_utf8(pem.clone()).context("the kubelet certificate is not PEM")?;
        let tls = Tls {
            roots: vec![Bytes::from(read(&self.ca)?)],
            client: Some(Arc::new(ClientCert {
                certificate: pem,
                key: SecretString::from(key),
            })),
            ..Tls::default()
        };
        let endpoint = Endpoint {
            root,
            ..endpoint(authority, tls)
        };
        // A client per read: a client keeps its connections per certificate, and kubelet rotates it.
        let path = format!("/api/v1/nodes/{node}?resourceVersion=0");
        get(&Client::new(), &endpoint, &path).await
    }
}

impl Read for Api {
    #[instrument(name = "zone read", level = "debug", skip_all, fields(node = node))]
    async fn read(&self, node: &str) -> Reading {
        match self.get(node).await {
            Ok((status, body)) => reading(status, &body),
            Err(e) => Reading::Failed(e),
        }
    }
}

/// What the API server's answer to a `GET` of a `Node` says.
fn reading(status: StatusCode, body: &[u8]) -> Reading {
    match status {
        StatusCode::OK => match node_zone(body) {
            Ok(Some(zone)) => Reading::Found(zone),
            Ok(None) => Reading::Absent,
            Err(e) => Reading::Failed(e),
        },
        StatusCode::FORBIDDEN => Reading::Denied(reason(body)),
        _ => Reading::Failed(anyhow::anyhow!("{status}: {}", reason(body))),
    }
}

/// The authority and the root of the first cluster's `server` in a kubeconfig, which must be `https`.
///
/// # Errors
///
/// When the text is not a kubeconfig with a cluster, or its server is not an `https` URL.
pub fn kubeconfig_server(text: &[u8]) -> anyhow::Result<(String, String)> {
    #[derive(Deserialize)]
    struct Kubeconfig {
        clusters: Vec<Named>,
    }
    #[derive(Deserialize)]
    struct Named {
        cluster: Cluster,
    }
    #[derive(Deserialize)]
    struct Cluster {
        server: String,
    }
    let kubeconfig: Kubeconfig = serde_saphyr::from_slice(text)
        .map_err(|e| anyhow::anyhow!("not a kubeconfig: {}", e.without_snippet()))?;
    let server = &kubeconfig
        .clusters
        .first()
        .context("the kubeconfig names no cluster")?
        .cluster
        .server;
    let uri: Uri = server
        .parse()
        .with_context(|| format!("the server {server:?} is not a URL"))?;
    let authority = match (uri.scheme_str(), uri.authority(), uri.query()) {
        (Some("https"), Some(authority), None) if !authority.as_str().contains('@') => authority,
        _ => anyhow::bail!("the server {server:?} is not an https URL to a host"),
    };
    let authority = match authority.port_u16() {
        Some(_) => authority.as_str().to_owned(),
        None => format!("{}:443", authority.as_str()),
    };
    Ok((authority, uri.path().trim_end_matches('/').to_owned()))
}

/// The zone a `Node`'s `topology.kubernetes.io/zone` label names; `None` without the label, or with an empty one.
///
/// # Errors
///
/// When the body is not a `Node` in JSON, or the label is not a zone.
pub fn node_zone(body: &[u8]) -> anyhow::Result<Option<Zone>> {
    #[derive(Deserialize)]
    struct Node {
        metadata: Metadata,
    }
    #[derive(Deserialize)]
    struct Metadata {
        labels: Option<HashMap<String, String>>,
    }
    let node: Node = serde_json::from_slice(body).context("not a Node")?;
    let label = node
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(LABEL));
    Ok(Zone::optional(label.map_or("", String::as_str))?)
}

/// Keeps `zone` to what `sources` says until it closes: a fixed zone at once; with `"auto"`, the label `api` reads
/// when the source changes, then again after [`RETRY`] while the label is absent or the read fails, and never once
/// found. A move from a name to `"auto"` keeps the old zone until a read answers.
pub(crate) async fn follow(
    mut sources: watch::Receiver<Source>,
    zone: watch::Sender<Option<Zone>>,
    api: impl Read,
) {
    let mut log = Log::default();
    loop {
        let source = sources.borrow_and_update().clone();
        match source {
            Source::Fixed(fixed) => set(&zone, fixed),
            Source::Node(None) => {}
            Source::Node(Some(node)) => tokio::select! {
                () = learn(&node, &zone, &api, &mut log) => {}
                changed = sources.changed() => {
                    if changed.is_ok() {
                        continue;
                    }
                    return;
                }
            },
        }
        if sources.changed().await.is_err() {
            return;
        }
    }
}

/// What the zone task said already, so that a retry every minute does not repeat it.
#[derive(Debug, Default)]
struct Log {
    denied: bool,
    failed: bool,
    absent: bool,
}

/// Reads the label of `node` until it names a zone.
async fn learn(node: &str, zone: &watch::Sender<Option<Zone>>, api: &impl Read, log: &mut Log) {
    loop {
        let result = match api.read(node).await {
            Reading::Found(found) => {
                info!(zone = %found, "the node's {LABEL} label names its zone");
                metrics::counter!(telemetry::ZONE_READS, "result" => "found").increment(1);
                set(zone, Some(found));
                *log = Log::default();
                return;
            }
            Reading::Absent => {
                if !log.absent {
                    info!(
                        node,
                        "the node has no {LABEL} label: no zone; reading it again every minute"
                    );
                }
                (log.absent, log.failed) = (true, false);
                set(zone, None);
                "absent"
            }
            Reading::Denied(reason) => {
                if !log.denied {
                    error!(
                        node,
                        reason,
                        "the API server refused to read the node's Node: its Node authorizer allows a node to read its own Node (D196, D223); reading it again every minute"
                    );
                }
                log.denied = true;
                "denied"
            }
            Reading::Failed(e) => {
                if log.failed {
                    debug!(
                        node,
                        error = format_args!("{e:#}"),
                        "the node's zone label cannot be read"
                    );
                } else {
                    warn!(
                        node,
                        error = format_args!("{e:#}"),
                        "the node's zone label cannot be read; reading it again every minute"
                    );
                }
                (log.absent, log.failed) = (false, true);
                "error"
            }
        };
        metrics::counter!(telemetry::ZONE_READS, "result" => result).increment(1);
        tokio::time::sleep(Duration::from_millis(fastrand::u64(RETRY))).await;
    }
}

/// Sets the agent's zone, which the client reads (D219).
fn set(zone: &watch::Sender<Option<Zone>>, new: Option<Zone>) {
    metrics::gauge!(telemetry::ZONE_KNOWN).set(f64::from(u8::from(new.is_some())));
    replace(zone, new);
}

/// Puts `new` in `sender`, waking its receivers only when it differs from what the channel held.
pub(crate) fn replace<T: PartialEq>(sender: &watch::Sender<T>, new: T) {
    sender.send_if_modified(|old| {
        let changed = *old != new;
        *old = new;
        changed
    });
}

#[cfg(test)]
mod tests;
