//! The peer path degrades to falling through and never fails a pull: reflectors that stop or restart, an agent before
//! its certificate exists, an agent that stops while it serves (D1, D16, D39, D103).
//!
//! A, the second worker, runs an agent; B, the first worker, and C, the control plane, run the reflectors. The tests
//! stop agents and reflectors, so they run one at a time, and each ends with every node restarted with an empty
//! journal: an agent that has missed a reflector for 60 s writes warnings (D98) that `unit.rs` would find.
#![expect(
    clippy::unwrap_used,
    reason = "the helpers of a test fail it by panicking"
)]

mod peers;

use std::net::SocketAddr;
use std::time::{Duration, Instant, UNIX_EPOCH};

use e2e::balancer::PORT;
use e2e::node::{CONFIG, PEER_PORT};
use e2e::reflector::Holder;
use e2e::upstream::Digest;
use e2e::{Runtime, until};
use peers::Nodes;

const UPLOAD_BYTES: &str = "speculaire_peer_upload_bytes_total";
const P2P: &str = "speculaire_p2p_enabled";
/// Where test 4 points A's certificate: a file that exists only while the test links it to kubelet's, so kubelet
/// keeps its own.
const CERTIFICATE: &str = "/var/lib/kubelet/pki/speculaire-e2e.pem";

impl Nodes {
    /// The holders of a digest that each reflector returns to C, all at once, each with when its answer came on the
    /// nodes' clock.
    fn stamped_lookups(&self, digest: &Digest) -> Vec<(Vec<Holder>, u64)> {
        std::thread::scope(|scope| {
            let lookups: Vec<_> = self
                .cluster
                .reflectors()
                .iter()
                .map(|r| {
                    let address = SocketAddr::new(self.cluster.family_address(r).unwrap(), PORT);
                    scope.spawn(move || {
                        self.cluster
                            .lookup_stamped(&self.c, address, digest)
                            .unwrap()
                    })
                })
                .collect();
            lookups.into_iter().map(|l| l.join().unwrap()).collect()
        })
    }

    /// The lookups of `node`'s agent that found no reflector to ask (D103).
    fn no_reflector(&self, node: &str) -> u64 {
        self.cluster
            .histogram(
                node,
                "speculaire_lookup_seconds",
                ("result", "no_reflector"),
            )
            .unwrap()
            .count
    }

    /// What `node`'s mirror left to the upstream: the blob requests that fell through on containerd, the bytes it
    /// relayed from the upstream on CRI-O (D66).
    fn went_upstream(&self, node: &str) -> f64 {
        let series = match self.cluster.runtime() {
            Runtime::Containerd => {
                r#"speculaire_mirror_requests_total{kind="blob",result="fall_through"}"#
            }
            Runtime::Crio => r#"speculaire_mirror_bytes_total{source="upstream"}"#,
        };
        self.metric(node, series)
    }

    /// Whether anything on `node` listens on the peer API's port.
    fn listens(&self, node: &str) -> bool {
        !self
            .sh(node, &format!("ss -Hltn 'sport = :{PEER_PORT}'"))
            .trim()
            .is_empty()
    }

    /// Waits up to `within` until `node`'s peer API listens; returns how long it waited.
    fn wait_listens(&self, node: &str, within: Duration) -> Duration {
        let start = Instant::now();
        until(
            within,
            || format!("{node}'s peer API is closed"),
            || self.listens(node),
        ) - start
    }
}

/// Puts every node back when this drops: its config, if a test changed it, and its agent, restarted with an empty
/// journal, reflectors first.
struct Restore<'a>(&'a Nodes);

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        let nodes = self.0;
        let _ = nodes.cluster.exec(&nodes.a, &["rm", "-f", CERTIFICATE]);
        let order = [&nodes.c, &nodes.b, &nodes.a];
        for node in order {
            let _ = nodes.cluster.exec(
                node,
                &[
                    "sh",
                    "-c",
                    &format!("[ ! -f {CONFIG}.e2e ] || mv {CONFIG}.e2e {CONFIG}"),
                ],
            );
        }
        let restarted = order
            .iter()
            .all(|node| nodes.cluster.reset_agent(node).is_ok());
        if restarted && !std::thread::panicking() {
            for node in order {
                nodes.cluster.wait_connected(node).unwrap();
            }
        }
    }
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn with_one_reflector_stopped_lookups_still_find_peers_and_with_both_pulls_fall_through() {
    let nodes = Nodes::new();
    let _restore = Restore(&nodes);
    let held = nodes.image(1 << 20);
    nodes.pulled(&nodes.b, &held);
    nodes.wait_holders(&nodes.c, &held, &[nodes.holder(&nodes.b)]);

    nodes.cluster.stop_agent(&nodes.c).unwrap();
    let gets = nodes.gets(&held);
    nodes.pulled(&nodes.a, &held);
    assert_eq!(nodes.gets(&held), gets, "A got a blob from upstream");

    nodes.cluster.stop_agent(&nodes.b).unwrap();
    let image = nodes.image(1 << 20);
    let (missed, fell) = (nodes.no_reflector(&nodes.a), nodes.went_upstream(&nodes.a));
    nodes.pulled(&nodes.a, &image);
    assert!(nodes.no_reflector(&nodes.a) > missed, "no lookup counted");
    assert!(nodes.went_upstream(&nodes.a) > fell, "nothing fell through");
    nodes.rmi(&[&nodes.a, &nodes.b], &held);
    nodes.rmi(&[&nodes.a], &image);
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn an_agent_started_without_reflectors_opens_its_peer_api_once_one_starts() {
    let nodes = Nodes::new();
    let _restore = Restore(&nodes);
    nodes.cluster.stop_agent(&nodes.c).unwrap();
    nodes.cluster.stop_agent(&nodes.b).unwrap();
    nodes.cluster.reset_agent(&nodes.a).unwrap();
    let image = nodes.image(1 << 20);
    let fell = nodes.went_upstream(&nodes.a);
    nodes.pulled(&nodes.a, &image);
    assert!(nodes.went_upstream(&nodes.a) > fell, "nothing fell through");
    // The address comes from the first stream (D36): none has been up, so nothing listens.
    assert!(!nodes.listens(&nodes.a), "A's peer API listens");

    nodes.cluster.start_agent(&nodes.c).unwrap();
    // Asking the balancer again waits up to 10 s after failures (D275).
    let took = nodes.wait_listens(&nodes.a, Duration::from_secs(90));
    println!("A's peer API opened {took:?} after C's reflector was ready");
    nodes.rmi(&[&nodes.a], &image);
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn after_a_reflector_restarts_its_lookups_find_every_holder_within_10_s() {
    let nodes = Nodes::new();
    let _restore = Restore(&nodes);
    let image = nodes.image(1 << 20);
    nodes.pulled(&nodes.a, &image);
    nodes.pulled(&nodes.b, &image);
    let mut holders = vec![nodes.holder(&nodes.a), nodes.holder(&nodes.b)];
    holders.sort();
    nodes.wait_holders(&nodes.c, &image, &holders);

    // Its index starts empty: the agents' opening snapshots fill it again (D98).
    nodes.cluster.reset_agent(&nodes.c).unwrap();
    let took = nodes.wait_holders(&nodes.c, &image, &holders);
    println!("C's lookups found every holder {took:?} after it was ready");
    nodes.rmi(&[&nodes.a, &nodes.b], &image);
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn an_agent_without_its_certificate_falls_through_until_the_certificate_comes() {
    let nodes = Nodes::new();
    let _restore = Restore(&nodes);
    // A poll each second finds the certificate soon after it comes (D159).
    nodes.sh(
        &nodes.a,
        &format!(
            r#"cp {CONFIG} {CONFIG}.e2e && sed -i 's|^#certificate = .*|certificate = "{CERTIFICATE}"|; s|^#poll_interval = 10$|poll_interval = 1|' {CONFIG} && grep -q '^poll_interval = 1$' {CONFIG}"#
        ),
    );
    nodes.cluster.reset_agent(&nodes.a).unwrap();
    let pid = nodes.cluster.agent_pid(&nodes.a).unwrap();
    assert_eq!(nodes.metric(&nodes.a, P2P), 0.0);
    let image = nodes.image(1 << 20);
    nodes.pulled(&nodes.b, &image);
    nodes.wait_holders(&nodes.c, &image, &[nodes.holder(&nodes.b)]);
    let gets = nodes.gets(&image);
    nodes.pulled(&nodes.a, &image);
    assert_ne!(nodes.gets(&image), gets, "A got no blob from upstream");
    assert!(!nodes.listens(&nodes.a), "A's peer API listens");

    nodes.sh(
        &nodes.a,
        &format!("ln -s kubelet-client-current.pem {CERTIFICATE}"),
    );
    // The agent reads the certificate at its next poll (D95), then streams, and its peer API opens (D36).
    let took = nodes.wait_listens(&nodes.a, Duration::from_secs(30));
    println!("A's peer API opened {took:?} after its certificate came");
    assert_eq!(nodes.metric(&nodes.a, P2P), 1.0);
    nodes.cluster.wait_connected(&nodes.a).unwrap();
    nodes.rmi(&[&nodes.a], &image);
    let gets = nodes.gets(&image);
    nodes.pulled(&nodes.a, &image);
    assert_eq!(nodes.gets(&image), gets, "A got a blob from upstream");
    assert_eq!(
        nodes.cluster.agent_pid(&nodes.a).unwrap(),
        pid,
        "A's agent restarted"
    );
    nodes.rmi(&[&nodes.a, &nodes.b], &image);
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn an_agent_stopped_while_it_serves_leaves_lookups_within_1_s_and_finishes_the_upload() {
    let nodes = Nodes::new();
    let _restore = Restore(&nodes);
    let image = nodes.image(16 << 20);
    nodes.pulled(&nodes.a, &image);
    nodes.wait_holders(&nodes.c, &image, &[nodes.holder(&nodes.a)]);
    let layer = image.blobs.last().unwrap();
    let (gets, sent) = (nodes.gets(&image), nodes.metric(&nodes.a, UPLOAD_BYTES));
    // A sends 4 MB/s: B's pull of the layer lasts 4 s, and A stops in the middle of it.
    let slow = nodes.cluster.netem(&nodes.a, "rate 32mbit").unwrap();
    let nodes = &nodes;
    let (gone, stopped) = std::thread::scope(|scope| {
        let pull = scope.spawn(|| nodes.pull(&nodes.b, &image));
        until(
            Duration::from_secs(20),
            || "A sent B no layer".to_owned(),
            || nodes.metric(&nodes.a, UPLOAD_BYTES) >= sent + f64::from(1 << 20),
        );
        // Both ends are read on the nodes' clock: `docker exec` takes a loaded host hundreds of milliseconds to start
        // the stop and to return each lookup, which the bound is not about.
        let start = Instant::now();
        let stop = scope.spawn(move || {
            let began = nodes.cluster.stop_agent(&nodes.a).unwrap();
            (began, start.elapsed())
        });
        // Each reflector's first answer without A; A does not come back.
        let mut left: Vec<Option<u64>> = vec![None; nodes.cluster.reflectors().len()];
        while left.contains(&None) {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "A is still found"
            );
            for (left, (holders, at)) in left.iter_mut().zip(nodes.stamped_lookups(layer)) {
                if holders.is_empty() {
                    left.get_or_insert(at);
                }
            }
        }
        let pull = pull.join().unwrap();
        assert!(pull.success, "{pull:?}");
        let (began, stopped) = stop.join().unwrap();
        let last = UNIX_EPOCH + Duration::from_nanos(left.into_iter().flatten().max().unwrap());
        (last.duration_since(began).unwrap_or_default(), stopped)
    });
    drop(slow);
    println!("lookups left A {gone:?} after its stop began; the stop took {stopped:?}");
    assert!(gone < Duration::from_secs(1), "{gone:?}");
    // `TimeoutStopSec` (D39).
    assert!(stopped < Duration::from_secs(20), "{stopped:?}");
    nodes.cluster.wait_stopped(&nodes.a).unwrap();
    assert_eq!(nodes.gets(&image), gets, "B got a blob from upstream");
    nodes.rmi(&[&nodes.a, &nodes.b], &image);
}
