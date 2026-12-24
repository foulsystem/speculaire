//! A pull by tag resolves from the peers whose runtime lists the tag, else upstream (D123).
//!
//! Each test pushes an image of its own: CRI-O merges the images that share a config, and lists each of their
//! repositories with each of their digests (D65), so a node that holds [`e2e::TEST_IMAGE`] lists `e2e/signed` with
//! busybox's digest too, which upstream does not name for the tag (D331). A, the first worker, holds the image; B, the
//! second worker, which runs no reflector, pulls it, then again with upstream unreachable, and restarts after; C, the
//! control plane, pulls it with `mirror.resolve_tags` off. The upstream's access log, read by client, is the oracle:
//! another node's discovery asks upstream for the image's artifacts whenever its image list changes (D121). The tests
//! reject upstream and reload agents, so they run one at a time.
#![expect(
    clippy::unwrap_used,
    reason = "the helpers of a test fail it by panicking"
)]

use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use e2e::balancer::PORT;
use e2e::node::{ConfigEdit, PEER_PORT, addresses};
use e2e::reflector::Holder;
use e2e::upstream::{Digest, Image, Kind, Upstream};
use e2e::{Cluster, LOGGED, until};

const PEER: &str = r#"speculaire_tag_lookups_total{result="peer"}"#;
const MISS: &str = r#"speculaire_tag_lookups_total{result="miss"}"#;

/// The cluster, its three nodes and the upstream the tests push to.
struct Nodes {
    cluster: Cluster,
    upstream: Upstream,
    a: String,
    b: String,
    c: String,
}

impl Nodes {
    fn new() -> Self {
        let cluster = Cluster::from_env();
        let (a, b, c) = (
            cluster.first_worker(),
            cluster.second_worker(),
            cluster.control_plane(),
        );
        let upstream = cluster.upstream(Kind::Plain);
        Self {
            cluster,
            upstream,
            a,
            b,
            c,
        }
    }

    fn sh(&self, node: &str, script: &str) -> String {
        self.cluster.sh(node, script).unwrap()
    }

    /// Pulls `image` by its tag on `node`; a failure leaves a capture of the node's state, with the lookups of the tag's
    /// key and of the image's blobs (D347).
    fn pulled(&self, node: &str, image: &Image) {
        let keys: Vec<Digest> = std::iter::once(self.key(&image.reference))
            .chain(image.blobs.iter().cloned())
            .collect();
        let pull = self.cluster.pull(node, &image.reference, &keys).unwrap();
        assert!(pull.success, "{node}: {pull:?}");
    }

    /// Removes `reference` from every node, which may not hold it.
    fn rmi(&self, reference: &str) {
        for node in [&self.a, &self.b, &self.c] {
            self.sh(
                node,
                &format!("crictl rmi {reference} >/dev/null 2>&1; true"),
            );
        }
    }

    /// The value of `series` on `node`'s agent, 0 when it has not written it.
    fn metric(&self, node: &str, series: &str) -> f64 {
        self.cluster
            .metrics(node)
            .unwrap()
            .get(series)
            .unwrap_or(0.0)
    }

    /// How many requests of `node` upstream has answered for the manifest `<repository>:<tag>` by its tag, or for a
    /// blob of `repository`.
    fn upstream_pulls(&self, node: &str, image: &str) -> usize {
        let (repository, tag) = image.split_once(':').unwrap();
        let manifest = format!("/v2/{repository}/manifests/{tag}");
        let blobs = format!("/v2/{repository}/blobs/");
        let clients = addresses(node).unwrap();
        self.upstream
            .requests()
            .unwrap()
            .iter()
            .filter(|r| clients.contains(&r.client))
            .filter(|r| r.path == manifest || r.path.starts_with(&blobs))
            .count()
    }

    /// The key a node announces for `reference`, as `speculaire_oci::tagged::Tagged::key` computes it.
    fn key(&self, reference: &str) -> Digest {
        let hex = self.sh(
            &self.b,
            &format!(r"printf 'speculaire tag\000%s' '{reference}' | sha256sum | cut -d' ' -f1"),
        );
        format!("sha256:{}", hex.trim()).parse().unwrap()
    }

    /// Waits until every reflector returns `expected` to B for the tag `reference`.
    fn wait_holders(&self, reference: &str, expected: &[&str]) {
        let key = self.key(reference);
        let expected: Vec<Holder> = expected
            .iter()
            .map(|node| Holder {
                node: (*node).to_owned(),
                address: SocketAddr::new(self.cluster.family_address(node).unwrap(), PEER_PORT)
                    .to_string(),
            })
            .collect();
        let reflectors: Vec<SocketAddr> = self
            .cluster
            .reflectors()
            .iter()
            .map(|r| SocketAddr::new(self.cluster.family_address(r).unwrap(), PORT))
            .collect();
        let lookups = || -> Vec<Vec<Holder>> {
            reflectors
                .iter()
                .map(|r| self.cluster.lookup(&self.b, *r, &key).unwrap())
                .collect()
        };
        until(
            Duration::from_secs(90),
            || format!("{reference}: {:?}, not {expected:?}", lookups()),
            || lookups().iter().all(|holders| *holders == expected),
        );
    }

    /// Pushes a new image, which no node holds, and returns it with its `<repository>:<tag>` upstream.
    fn push(&self) -> (Image, String) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let repository = format!("tags/{nanos}");
        let image = self.upstream.push(&repository, 1 << 10).unwrap();
        (image, format!("{repository}:1"))
    }

    /// Pushes a new image that A holds, and no other node does.
    fn only_a_holds(&self) -> (Image, String) {
        let (image, tagged) = self.push();
        self.pulled(&self.a, &image);
        self.wait_holders(&image.reference, &[&self.a]);
        (image, tagged)
    }
}

/// `mirror.resolve_tags = false` on a node, read live, and put back when this drops.
struct Off<'a> {
    nodes: &'a Nodes,
    node: String,
    config: Option<ConfigEdit>,
}

impl<'a> Off<'a> {
    fn new(nodes: &'a Nodes, node: &str) -> Self {
        let config = nodes.cluster.config_edit(node).unwrap();
        config
            .sed(&["s/^#resolve_tags = true$/resolve_tags = false/"])
            .unwrap();
        nodes.cluster.reload_agent(node).unwrap();
        Self {
            nodes,
            node: node.to_owned(),
            config: Some(config),
        }
    }
}

impl Drop for Off<'_> {
    fn drop(&mut self) {
        drop(self.config.take());
        let _ = self.nodes.cluster.reload_agent(&self.node);
    }
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn a_tag_pulled_on_a_resolves_on_b_from_a_while_b_cannot_reach_upstream() {
    let nodes = Nodes::new();
    let (image, tagged) = nodes.only_a_holds();
    let reference = &image.reference;
    // B serves only what upstream gave it within 5 minutes, and keeps it during an outage (D298): it pulls once first.
    nodes.pulled(&nodes.b, &image);
    nodes.sh(&nodes.b, &format!("crictl rmi {reference}"));
    nodes.wait_holders(reference, &[&nodes.a]);
    let (pulls, peer) = (
        nodes.upstream_pulls(&nodes.b, &tagged),
        nodes.metric(&nodes.b, PEER),
    );
    {
        let _rejected = nodes
            .cluster
            .reject(&nodes.b, nodes.upstream.address())
            .unwrap();
        let start = Instant::now();
        nodes.pulled(&nodes.b, &image);
        println!("B pulled {tagged} by tag from A in {:?}", start.elapsed());
        // Read before upstream is reachable again: then B's discovery may ask it for the image's artifacts (D121).
        assert_eq!(
            nodes.upstream_pulls(&nodes.b, &tagged),
            pulls,
            "upstream answered B"
        );
    }
    assert!(
        nodes.metric(&nodes.b, PEER) > peer,
        "B resolved no tag from peers"
    );
    nodes.rmi(reference);
    // Discovery warned that upstream did not answer for the image's artifacts (D121): `unit.rs` reads the journal.
    nodes.cluster.reset_agent(&nodes.b).unwrap();
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn with_resolve_tags_off_c_resolves_the_tag_a_holds_upstream() {
    let nodes = Nodes::new();
    let (image, tagged) = nodes.only_a_holds();
    let reference = &image.reference;
    let (pulls, peer, miss) = (
        nodes.upstream_pulls(&nodes.c, &tagged),
        nodes.metric(&nodes.c, PEER),
        nodes.metric(&nodes.c, MISS),
    );
    {
        let _off = Off::new(&nodes, &nodes.c);
        // The reload is read at once, but no readiness tells when: the first pull may still ask peers.
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            nodes.pulled(&nodes.c, &image);
            if nodes.upstream_pulls(&nodes.c, &tagged) > pulls {
                break;
            }
            assert!(Instant::now() < deadline, "C never asked upstream");
            nodes.sh(&nodes.c, &format!("crictl rmi {reference}"));
            std::thread::sleep(Duration::from_secs(1));
        }
        assert_eq!(nodes.metric(&nodes.c, MISS), miss, "C asked peers");
        let peer_after = nodes.metric(&nodes.c, PEER);
        assert!(
            peer_after - peer <= 1.0,
            "C resolved more than one pull from peers"
        );
    }
    nodes.rmi(reference);
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn a_tag_no_node_holds_resolves_upstream() {
    let nodes = Nodes::new();
    let (image, tagged) = nodes.push();
    let miss = nodes.metric(&nodes.b, MISS);
    nodes.pulled(&nodes.b, &image);
    until(
        LOGGED,
        || "B did not resolve the tag upstream".to_owned(),
        || nodes.upstream_pulls(&nodes.b, &tagged) > 0,
    );
    assert!(nodes.metric(&nodes.b, MISS) > miss, "B asked no peer");
    nodes.rmi(&image.reference);
}
