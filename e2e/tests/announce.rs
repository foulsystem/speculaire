//! Every agent announces what its node holds to every reflector, keeps it current, and a lookup on either reflector
//! finds it (D2, D36, D56, D98, D99).
//!
//! The tests pull on the second worker, a plain agent, and look up from the control plane: a reflector never returns
//! the node that asks. Some change the second worker's config and put it back, so they run one at a time.
#![expect(
    clippy::unwrap_used,
    reason = "the helpers of a test fail it by panicking"
)]

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use e2e::balancer::PORT;
use e2e::node::{ConfigEdit, PEER_PORT};
use e2e::reflector::Holder;
use e2e::upstream::{Digest, Image, Kind};
use e2e::{Cluster, IpFamily, Runtime};

/// How often containerd's content is listed again (D99), plus the time a listing and a lookup take.
const RECONCILE: Duration = Duration::from_secs(75);

/// The second worker, whose config the test may change: it is put back, and the agent restarted, when this drops.
struct Agent {
    cluster: Cluster,
    name: String,
    observer: String,
    reflectors: Vec<SocketAddr>,
    config: Option<ConfigEdit>,
}

impl Agent {
    fn new() -> Self {
        let cluster = Cluster::from_env();
        let name = cluster.second_worker();
        let reflectors = cluster
            .reflectors()
            .iter()
            .map(|reflector| SocketAddr::new(cluster.family_address(reflector).unwrap(), PORT))
            .collect();
        let [observer, _] = cluster.reflectors();
        let agent = Self {
            cluster,
            name,
            observer,
            reflectors,
            config: None,
        };
        agent.cluster.wait_connected(&agent.name).unwrap();
        agent
    }

    fn sh(&self, script: &str) -> String {
        self.cluster
            .exec(&self.name, &["sh", "-c", script])
            .unwrap()
    }

    /// Edits the agent's config with `sed` scripts, restarts it and waits for its streams.
    fn config(&mut self, scripts: &[&str]) {
        self.edit(scripts);
        self.restart();
    }

    /// Edits the agent's config with `sed` scripts; the next restart reads it.
    fn edit(&mut self, scripts: &[&str]) {
        self.config
            .get_or_insert_with(|| self.cluster.config_edit(&self.name).unwrap())
            .sed(scripts)
            .unwrap();
    }

    fn restart(&self) {
        self.cluster.restart_agent(&self.name).unwrap();
        self.cluster.wait_ready(&self.name).unwrap();
        self.cluster.wait_connected(&self.name).unwrap();
    }

    /// A new image of the upstream with a layer of `size` bytes: no node holds its blobs.
    fn image(&self, size: u64) -> Image {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        self.cluster
            .upstream(Kind::Plain)
            .push(&format!("announce/{nanos}"), size)
            .unwrap()
    }

    fn pull(&self, image: &Image) {
        self.sh(&format!("crictl pull {}", image.reference));
    }

    /// The holders each reflector returns for `digest`.
    fn lookups(&self, digest: &Digest) -> Vec<Vec<Holder>> {
        self.reflectors
            .iter()
            .map(|reflector| {
                self.cluster
                    .lookup(&self.observer, *reflector, digest)
                    .unwrap()
            })
            .collect()
    }

    /// Waits until every reflector returns `expected` for each of `digests`, and fails past `within`.
    fn wait_holders(&self, digests: &[Digest], expected: &[Holder], within: Duration) {
        let start = Instant::now();
        for digest in digests {
            loop {
                let lookups = self.lookups(digest);
                if lookups.iter().all(|holders| holders == expected) {
                    break;
                }
                assert!(
                    start.elapsed() < within,
                    "{digest} after {:?}: {lookups:?}, not {expected:?} on each reflector",
                    start.elapsed()
                );
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    /// This agent as a holder with `address`.
    fn holder(&self, address: SocketAddr) -> Holder {
        Holder {
            node: self.name.clone(),
            address: address.to_string(),
        }
    }

    /// The address the agent announces with `peer.address = "auto"`: its IP on the reflectors' family, port 7481.
    fn auto(&self) -> SocketAddr {
        SocketAddr::new(self.cluster.family_address(&self.name).unwrap(), PEER_PORT)
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        if let Some(config) = self.config.take() {
            drop(config);
            let _ = self.cluster.restart_agent(&self.name);
            let _ = self.cluster.wait_ready(&self.name);
        }
    }
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn every_agent_streams_to_each_reflector_and_both_find_a_pull_within_2_s() {
    let agent = Agent::new();
    for node in agent.cluster.nodes().unwrap() {
        agent.cluster.wait_connected(&node.name).unwrap();
    }
    let image = agent.image(1 << 20);
    agent.pull(&image);
    // On the reflectors' family: IPv6 on a dual-stack cluster.
    let auto = agent.auto();
    assert_eq!(
        auto.is_ipv6(),
        agent.cluster.ip_family() == IpFamily::Dual,
        "{auto}"
    );
    agent.wait_holders(&image.blobs, &[agent.holder(auto)], Duration::from_secs(2));
    agent.sh(&format!("crictl rmi {}", image.reference));
    // containerd's CRI deletes the last reference with a synchronous garbage collection, which publishes no content
    // event (`internal/cri/server/images/image_remove.go:64` at v2.4.2): the next listing withdraws the blobs. On
    // CRI-O the blob cache keeps them.
    if agent.cluster.runtime() == Runtime::Containerd {
        agent.wait_holders(&image.blobs, &[], RECONCILE);
    }
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn on_crio_a_blob_the_cache_evicts_is_withdrawn_within_2_s() {
    let mut agent = Agent::new();
    if agent.cluster.runtime() != Runtime::Crio {
        e2e::skip!("not CRI-O");
    }
    agent.config(&[r#"/^\[blob_cache\]/,/^\[/ s/^#max_size = .*/max_size = "4MiB"/"#]);
    let first = agent.image(2 << 20);
    agent.pull(&first);
    let auto = agent.auto();
    agent.wait_holders(&first.blobs, &[agent.holder(auto)], Duration::from_secs(2));
    // The blobs of an image CRI-O lists go last (D67).
    agent.sh(&format!("crictl rmi {}", first.reference));
    let second = agent.image(3 << 20);
    agent.pull(&second);
    let layer = &first.blobs[1];
    let deadline = Instant::now() + Duration::from_secs(60);
    let path = agent.cluster.blob_path(layer);
    while !agent
        .sh(&format!("test -e {path} && echo kept; true"))
        .is_empty()
    {
        assert!(Instant::now() < deadline, "{layer} is still cached");
        std::thread::sleep(Duration::from_millis(100));
    }
    agent.wait_holders(std::slice::from_ref(layer), &[], Duration::from_secs(2));
    agent.sh(&format!("crictl rmi {}", second.reference));
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn on_containerd_a_blob_of_another_namespace_is_never_announced() {
    let agent = Agent::new();
    if agent.cluster.runtime() != Runtime::Containerd {
        e2e::skip!("not containerd");
    }
    let pulled = agent.image(1 << 20);
    agent.pull(&pulled);
    let holder = agent.holder(agent.auto());
    agent.wait_holders(
        &pulled.blobs,
        std::slice::from_ref(&holder),
        Duration::from_secs(2),
    );
    let other = agent.image(1 << 20);
    agent.sh(&format!(
        "ctr -n default image pull --plain-http {} >/dev/null",
        other.reference
    ));
    // The agent handles containerd's events in order: once an image of `k8s.io` pulled after is announced, the other
    // would have been.
    let sentinel = agent.image(1 << 20);
    agent.pull(&sentinel);
    agent.wait_holders(
        &sentinel.blobs,
        std::slice::from_ref(&holder),
        Duration::from_secs(2),
    );
    for blob in &other.blobs {
        assert_eq!(agent.lookups(blob), [vec![], vec![]], "{blob}");
    }
    // A restarted agent announces from a listing: the image of `k8s.io` comes back, the other does not.
    agent.restart();
    agent.wait_holders(&pulled.blobs, &[holder], Duration::from_secs(10));
    for blob in &other.blobs {
        assert_eq!(agent.lookups(blob), [vec![], vec![]], "{blob}");
    }
    agent.sh(&format!(
        "ctr -n default image rm --sync {}; crictl rmi {} {}",
        other.reference, pulled.reference, sentinel.reference
    ));
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn peer_address_replaces_the_ip_and_the_port_announced() {
    let mut agent = Agent::new();
    // Documentation addresses: nothing checks that the node owns them.
    let fixed = match agent.cluster.ip_family() {
        IpFamily::Ipv4 => SocketAddr::new(IpAddr::from([192, 0, 2, 7]), 9000),
        IpFamily::Dual => SocketAddr::new(IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, 7]), 9000),
    };
    agent.edit(&[&format!(r#"s/^#address = "auto"$/address = "{fixed}"/"#)]);
    agent.cluster.restart_agent(&agent.name).unwrap();
    agent.cluster.wait_connected(&agent.name).unwrap();
    // The peer API cannot listen on an address the node does not own: the agent announces it but is not ready (D297).
    let readyz = agent.sh("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:7482/readyz");
    assert_eq!(readyz, "503");
    let image = agent.image(1 << 20);
    agent.pull(&image);
    agent.wait_holders(&image.blobs, &[agent.holder(fixed)], Duration::from_secs(2));
    agent.sh(&format!("crictl rmi {}", image.reference));
}
