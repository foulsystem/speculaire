//! The three nodes `fetch.rs` and `outage.rs` drive: A, the second worker, B, the first worker, and C, the control
//! plane.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use e2e::balancer::PORT;
use e2e::node::PEER_PORT;
use e2e::reflector::Holder;
use e2e::upstream::{Digest, Image, Kind};
use e2e::{Cluster, Output, until};

/// The cluster and its three nodes.
pub(crate) struct Nodes {
    pub(crate) cluster: Cluster,
    pub(crate) a: String,
    pub(crate) b: String,
    pub(crate) c: String,
}

impl Nodes {
    /// The nodes, once every agent streams to every reflector: a suite before may have left a reflector stopped long
    /// enough that the agents' next dial to it is up to 10 s away (D275).
    pub(crate) fn new() -> Self {
        let cluster = Cluster::from_env();
        let (a, b, c) = (
            cluster.second_worker(),
            cluster.first_worker(),
            cluster.control_plane(),
        );
        for node in [&a, &b, &c] {
            cluster.wait_connected(node).unwrap();
        }
        Self { cluster, a, b, c }
    }

    pub(crate) fn sh(&self, node: &str, script: &str) -> String {
        self.cluster.sh(node, script).unwrap()
    }

    /// A new image of the upstream with a layer of `size` bytes: no node holds its blobs.
    pub(crate) fn image(&self, size: u64) -> Image {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        self.cluster
            .upstream(Kind::Plain)
            .push(&format!("peers/{nanos}"), size)
            .unwrap()
    }

    /// Pulls `image` on `node`; a failure leaves a capture of the node's state (D347).
    pub(crate) fn pull(&self, node: &str, image: &Image) -> Output {
        self.cluster
            .pull(node, &image.reference, &image.blobs)
            .unwrap()
    }

    pub(crate) fn pulled(&self, node: &str, image: &Image) {
        let pull = self.pull(node, image);
        assert!(pull.success, "{node}: {pull:?}");
    }

    /// Removes `image` from each of `nodes`, which may not hold it.
    pub(crate) fn rmi(&self, nodes: &[&str], image: &Image) {
        for node in nodes {
            self.sh(
                node,
                &format!("crictl rmi {} >/dev/null 2>&1; true", image.reference),
            );
        }
    }

    /// `node` as a holder with its peer API on `"auto"`: its IP on the reflectors' family, [`PEER_PORT`].
    pub(crate) fn holder(&self, node: &str) -> Holder {
        let address = SocketAddr::new(self.cluster.family_address(node).unwrap(), PEER_PORT);
        Holder {
            node: node.to_owned(),
            address: address.to_string(),
        }
    }

    /// The holders of `digest` that each reflector returns to `asker`, sorted: never `asker` itself.
    pub(crate) fn lookups(&self, asker: &str, digest: &Digest) -> Vec<Vec<Holder>> {
        self.cluster
            .reflectors()
            .iter()
            .map(|r| {
                let address = SocketAddr::new(self.cluster.family_address(r).unwrap(), PORT);
                self.cluster.lookup(asker, address, digest).unwrap()
            })
            .collect()
    }

    /// Waits up to 10 s until every reflector returns `expected` to `asker` for each blob of `image`; returns how long
    /// it waited.
    pub(crate) fn wait_holders(&self, asker: &str, image: &Image, expected: &[Holder]) -> Duration {
        let start = Instant::now();
        for digest in &image.blobs {
            until(
                Duration::from_secs(10).saturating_sub(start.elapsed()),
                || {
                    format!(
                        "{digest}: {:?}, not {expected:?}",
                        self.lookups(asker, digest)
                    )
                },
                || {
                    self.lookups(asker, digest)
                        .iter()
                        .all(|holders| holders == expected)
                },
            );
        }
        start.elapsed()
    }

    /// The value of `series` on `node`'s agent, 0 when it has not written it.
    pub(crate) fn metric(&self, node: &str, series: &str) -> f64 {
        self.cluster
            .metrics(node)
            .unwrap()
            .get(series)
            .unwrap_or(0.0)
    }

    /// The upstream's `GET`s of each blob of `image`.
    pub(crate) fn gets(&self, image: &Image) -> BTreeMap<Digest, usize> {
        self.cluster.upstream(Kind::Plain).blob_gets(image).unwrap()
    }
}
