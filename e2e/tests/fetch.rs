// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A node's mirror fetches what its node lacks from the peers a lookup names before falling through (D7, D24, D52,
//! D73, D102).
//!
//! A, the second worker, holds what B, the first worker, pulls; C, the control plane, holds it too where a test needs a
//! second holder. The upstream's access log is the oracle: a blob B got from a peer is a blob nobody `GET` there again.
//! The tests break A and change agents' configs, so they run one at a time.
#![expect(
    clippy::unwrap_used,
    reason = "the helpers of a test fail it by panicking"
)]

mod peers;

use std::time::{Duration, Instant};

use e2e::logs::{Level, tail};
use e2e::node::ConfigEdit;
use e2e::reflector::Holder;
use e2e::upstream::{Digest, Image};
use e2e::{IpFamily, LOGGED, Runtime, poll, until};
use peers::Nodes;

/// `peer.stall_timeout` in the reference config (D73).
const STALL: Duration = Duration::from_secs(5);
const UPLOADED: &str = r#"speculaire_peer_uploads_total{result="served"}"#;
const UPLOAD_BYTES: &str = "speculaire_peer_upload_bytes_total";
/// Runs one of containerd's garbage collections and waits for it: deleting a lease with `--sync` does (D346).
const COLLECT: &str =
    r#"lease=$(ctr -n k8s.io leases create) && ctr -n k8s.io leases delete --sync "$lease""#;

/// A change to a node's config, put back when this drops; the agent restarts with an empty journal both times, so the
/// warnings a test causes do not reach `unit.rs`.
struct Changed<'a> {
    nodes: &'a Nodes,
    node: String,
    config: Option<ConfigEdit>,
}

impl<'a> Changed<'a> {
    fn new(nodes: &'a Nodes, node: &str, scripts: &[&str]) -> Self {
        let changed = Self::edited(nodes, node, scripts);
        nodes.cluster.reset_agent(node).unwrap();
        nodes.cluster.wait_connected(node).unwrap();
        changed
    }

    /// The change of [`Self::new`] to a `peer.address` the node does not own: the agent announces it, but its peer API
    /// cannot listen and it is never ready (D297). Its mirror listens before it streams.
    fn unowned_peer_address(nodes: &'a Nodes, node: &str, address: &str) -> Self {
        let changed = Self::edited(
            nodes,
            node,
            &[&format!(r#"s/^#address = "auto"$/address = "{address}"/"#)],
        );
        nodes.cluster.restart_with_empty_logs(node).unwrap();
        nodes.cluster.wait_connected(node).unwrap();
        changed
    }

    /// `node`'s config edited with `scripts`, the agent not restarted yet.
    fn edited(nodes: &'a Nodes, node: &str, scripts: &[&str]) -> Self {
        let config = nodes.cluster.config_edit(node).unwrap();
        config.sed(scripts).unwrap();
        Self {
            nodes,
            node: node.to_owned(),
            config: Some(config),
        }
    }
}

impl Drop for Changed<'_> {
    fn drop(&mut self) {
        drop(self.config.take());
        if self.nodes.cluster.reset_agent(&self.node).is_ok() {
            e2e::cleanup(&self.node, [self.nodes.cluster.wait_connected(&self.node)]);
        }
    }
}

/// A blob a node serves its peers, copied outside the store it lives in and put back when this drops, also when a test
/// panics: a file left among containerd's blobs fails each of its content collections (D346).
struct Saved<'a> {
    nodes: &'a Nodes,
    node: &'a str,
    path: String,
    copy: String,
}

impl<'a> Saved<'a> {
    fn new(nodes: &'a Nodes, node: &'a str, digest: &Digest) -> Self {
        let (path, copy) = (
            nodes.cluster.blob_path(digest),
            format!("/var/tmp/{}.e2e", digest.hex()),
        );
        nodes.sh(node, &format!("cp -p {path} {copy}"));
        Self {
            nodes,
            node,
            path,
            copy,
        }
    }
}

impl Drop for Saved<'_> {
    fn drop(&mut self) {
        let script = format!("mv {} {}", self.copy, self.path);
        e2e::cleanup(
            self.node,
            [self.nodes.cluster.sh(self.node, &script).map(drop)],
        );
    }
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn an_image_pulled_on_a_comes_to_b_from_a_and_none_of_its_blobs_from_upstream() {
    let nodes = Nodes::new();
    let image = nodes.image(1 << 20);
    nodes.pulled(&nodes.a, &image);
    let a = nodes.holder(&nodes.a);
    // On a dual-stack cluster, peers dial each other over IPv6.
    assert_eq!(
        a.address.starts_with('['),
        nodes.cluster.ip_family() == IpFamily::Dual,
        "{a:?}"
    );
    nodes.wait_holders(&nodes.b, &image, &[a]);
    let gets = nodes.gets(&image);
    let (served, bytes) = (
        nodes.metric(&nodes.a, UPLOADED),
        nodes.metric(&nodes.b, r#"speculaire_mirror_bytes_total{source="peer"}"#),
    );
    nodes.pulled(&nodes.b, &image);
    assert_eq!(nodes.gets(&image), gets, "B got a blob from upstream");
    assert!(nodes.metric(&nodes.a, UPLOADED) > served);
    assert!(
        nodes.metric(&nodes.b, r#"speculaire_mirror_bytes_total{source="peer"}"#)
            >= bytes + f64::from(1 << 20)
    );
    nodes.rmi(&[&nodes.a, &nodes.b], &image);
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn a_peer_whose_certificate_names_another_node_than_the_lookup_is_refused() {
    let nodes = Nodes::new();
    // A announces C's peer API as its own: B dials C and must find A's certificate there.
    let c = nodes.holder(&nodes.c).address;
    let _changed = Changed::unowned_peer_address(&nodes, &nodes.a, &c);
    let image = nodes.image(1 << 20);
    nodes.pulled(&nodes.a, &image);
    nodes.wait_holders(
        &nodes.b,
        &image,
        &[Holder {
            node: nodes.a.clone(),
            address: c,
        }],
    );
    // B's side: C's uploads also count the referrers lists other nodes' discovery asks for (D124, D126).
    let (errors, bytes) = (
        nodes.metric(
            &nodes.b,
            r#"speculaire_peer_fetches_total{result="error",zone="none"}"#,
        ),
        nodes.metric(&nodes.b, r#"speculaire_mirror_bytes_total{source="peer"}"#),
    );
    nodes.pulled(&nodes.b, &image);
    let gets = poll(
        LOGGED,
        || format!("B did not fall through: {:?}", nodes.gets(&image)),
        || Some(nodes.gets(&image)).filter(|gets| gets.values().all(|&n| n >= 2)),
    );
    assert!(gets.values().all(|&n| n == 2), "{gets:?}");
    assert!(
        nodes.metric(
            &nodes.b,
            r#"speculaire_peer_fetches_total{result="error",zone="none"}"#
        ) > errors
    );
    assert_eq!(
        nodes.metric(&nodes.b, r#"speculaire_mirror_bytes_total{source="peer"}"#),
        bytes,
        "C answered B"
    );
    nodes.rmi(&[&nodes.a, &nodes.b], &image);
}

/// Has A and C hold a new image of 16 MiB, has B pull it from A, and breaks A with `fault` once A has sent 1 MiB of
/// the layer: B completes the pull from C. Returns how long B's pull took.
fn interrupted(nodes: &Nodes, fault: impl FnOnce(&e2e::node::Netem<'_>)) -> Duration {
    let image = nodes.image(16 << 20);
    nodes.pulled(&nodes.a, &image);
    nodes.pulled(&nodes.c, &image);
    let mut holders = vec![nodes.holder(&nodes.a), nodes.holder(&nodes.c)];
    holders.sort();
    nodes.wait_holders(&nodes.b, &image, &holders);
    let gets = nodes.gets(&image);
    let (sent, from_c) = (
        nodes.metric(&nodes.a, UPLOAD_BYTES),
        nodes.metric(&nodes.c, UPLOAD_BYTES),
    );
    // A sends 2 MB/s; C answers 1 s late, so A wins the race.
    let slow = nodes.cluster.netem(&nodes.a, "rate 16mbit").unwrap();
    let late = nodes.cluster.netem(&nodes.c, "delay 1s").unwrap();
    let took = std::thread::scope(|scope| {
        let pull = scope.spawn(|| {
            let start = Instant::now();
            (nodes.pull(&nodes.b, &image), start.elapsed())
        });
        until(
            Duration::from_secs(20),
            || "A sent B no layer".to_owned(),
            || nodes.metric(&nodes.a, UPLOAD_BYTES) >= sent + f64::from(1 << 20),
        );
        drop(late);
        fault(&slow);
        let (pull, took) = pull.join().unwrap();
        assert!(pull.success, "{pull:?}");
        took
    });
    drop(slow);
    assert_eq!(nodes.gets(&image), gets, "B got a blob from upstream");
    assert!(
        nodes.metric(&nodes.c, UPLOAD_BYTES) > from_c,
        "C sent B nothing"
    );
    nodes.rmi(&[&nodes.a, &nodes.b, &nodes.c], &image);
    took
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn when_a_is_killed_mid_blob_b_completes_the_pull_from_c() {
    let nodes = Nodes::new();
    let took = interrupted(&nodes, |_| nodes.cluster.kill_agent(&nodes.a).unwrap());
    println!("a pull resumed from C after A was killed took {took:?}");
    nodes.cluster.reset_agent(&nodes.a).unwrap();
    nodes.cluster.wait_connected(&nodes.a).unwrap();
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn when_a_stalls_mid_blob_b_completes_from_c_after_the_stall_timeout_and_a_serves_again_once_it_recovers()
 {
    let nodes = Nodes::new();
    let took = interrupted(&nodes, |netem| netem.change("loss 100%").unwrap());
    println!("a pull resumed from C after A stalled took {took:?}");
    assert!(took >= STALL, "{took:?}");
    // A was not denied: it serves the next image B pulls.
    let image = nodes.image(1 << 20);
    nodes.pulled(&nodes.a, &image);
    nodes.wait_holders(&nodes.b, &image, &[nodes.holder(&nodes.a)]);
    let (gets, served) = (nodes.gets(&image), nodes.metric(&nodes.a, UPLOADED));
    nodes.pulled(&nodes.b, &image);
    assert_eq!(nodes.gets(&image), gets, "B got a blob from upstream");
    assert!(nodes.metric(&nodes.a, UPLOADED) > served);
    nodes.rmi(&[&nodes.a, &nodes.b], &image);
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn a_blob_a_sends_slower_than_containerd_waits_for_a_head_still_comes_to_b_from_a() {
    // containerd gives up on a response's head after 30 s (`core/remotes/docker/registry.go:267` at v2.4.2); the head
    // goes out as a peer answers, and the body streams (D244). Its 45 s run on the IPv4 pass only keeps the PR legs
    // short (D190).
    let nodes = Nodes::new();
    if nodes.cluster.runtime() != Runtime::Containerd || nodes.cluster.ip_family() == IpFamily::Dual
    {
        e2e::skip!("not containerd, or the dual-stack pass");
    }
    // 40 MiB at 1 MB/s: about 42 s.
    let image = nodes.image(40 << 20);
    nodes.pulled(&nodes.a, &image);
    nodes.wait_holders(&nodes.b, &image, &[nodes.holder(&nodes.a)]);
    let gets = nodes.gets(&image);
    let took = {
        let _slow = nodes.cluster.netem(&nodes.a, "rate 8mbit").unwrap();
        let start = Instant::now();
        nodes.pulled(&nodes.b, &image);
        start.elapsed()
    };
    println!("a pull of 40 MiB from A at 8 Mbit/s took {took:?}");
    assert!(took > Duration::from_secs(30), "{took:?}");
    assert_eq!(nodes.gets(&image), gets, "B got a blob from upstream");
    nodes.rmi(&[&nodes.a, &nodes.b], &image);
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn a_peer_that_serves_a_corrupted_blob_is_denied_with_a_warning_and_an_audit_event() {
    let nodes = Nodes::new();
    let _audit = Changed::new(
        &nodes,
        &nodes.b,
        &[r"/^\[audit\]/,/^\[/ s/^#enabled = false$/enabled = true/"],
    );
    let both = |image: &Image| {
        nodes.pulled(&nodes.a, image);
        nodes.pulled(&nodes.c, image);
        let mut holders = vec![nodes.holder(&nodes.a), nodes.holder(&nodes.c)];
        holders.sort();
        nodes.wait_holders(&nodes.b, image, &holders);
    };
    let image = nodes.image(1 << 20);
    both(&image);
    let layer = &image.blobs[1];
    let mismatches = nodes.metric(
        &nodes.b,
        r#"speculaire_peer_fetches_total{result="digest_mismatch",zone="none"}"#,
    );
    {
        // C answers 300 ms late, past any hedge delay on kind's network, so A wins the race (D159).
        let _late = nodes.cluster.netem(&nodes.c, "delay 300ms").unwrap();
        let saved = Saved::new(&nodes, &nodes.a, layer);
        nodes.cluster.corrupt_blob(&nodes.a, layer).unwrap();
        // The runtime gets all but the last chunk and refuses the blob: the pull fails, and the retry goes to C (D244).
        // A failure expected, which leaves no capture (D347).
        let pull = nodes
            .cluster
            .exec_output(&nodes.b, &["crictl", "pull", &image.reference])
            .unwrap();
        drop(saved);
        if !pull.success {
            println!("the first pull failed: {}", pull.stderr.trim());
            if nodes.cluster.runtime() == Runtime::Containerd {
                let waited = ingest_gone(&nodes, &nodes.b, layer);
                println!("containerd aborted the ingest after {waited:?}");
            }
            nodes.pulled(&nodes.b, &image);
        }
    }
    // What B keeps is the blob: containerd's content store, or the blob cache on CRI-O.
    let path = nodes.cluster.blob_path(layer);
    let kept = nodes.sh(&nodes.b, &format!("sha256sum < {path} | cut -d' ' -f1"));
    assert_eq!(kept.trim(), layer.hex());
    assert!(
        nodes.metric(
            &nodes.b,
            r#"speculaire_peer_fetches_total{result="digest_mismatch",zone="none"}"#
        ) > mismatches
    );
    let logs = nodes.cluster.agent_logs(&nodes.b, None).unwrap();
    assert!(
        logs.iter().any(|entry| {
            entry.level >= Some(Level::Warn)
                && entry
                    .message
                    .contains("a peer sent content that is not its digest")
                && entry.to_string().contains(&nodes.a)
        }),
        "{}",
        tail(&logs, 30)
    );
    let audit = nodes.cluster.audit(&nodes.b).unwrap();
    assert!(
        audit.iter().any(|event| {
            event.field("event") == Some("peer") && event.to_string().contains(&nodes.a)
        }),
        "{}",
        tail(&audit, 30)
    );

    // A is skipped: C serves the next image although it answers late.
    let next = nodes.image(1 << 20);
    both(&next);
    // A's blob bytes, below `next`'s layer: C's discovery asks A for referrers lists (D124), which count as served, and
    // fetches small artifact blobs from A whenever a root of its backlog is due, a retry included (D121, D240).
    let sent = nodes.metric(&nodes.a, UPLOAD_BYTES);
    {
        let _late = nodes.cluster.netem(&nodes.c, "delay 300ms").unwrap();
        nodes.pulled(&nodes.b, &next);
    }
    let from_a = nodes.metric(&nodes.a, UPLOAD_BYTES) - sent;
    assert!(
        from_a < f64::from(1 << 20),
        "A served a denied fetch: {from_a} bytes"
    );
    nodes.rmi(&[&nodes.a, &nodes.b, &nodes.c], &image);
    nodes.rmi(&[&nodes.a, &nodes.b, &nodes.c], &next);
}

/// Waits until containerd on `node` holds no ingest of `digest`; returns how long it waited. A pull of the blob before
/// then commits the failed ingest again without a request, until a garbage collection aborts it once the pull's lease
/// ends (D267). containerd's next collection can be more than kubelet's first back-off, 10 s, away on a loaded runner,
/// so each poll that still finds the ingest runs one (D346).
fn ingest_gone(nodes: &Nodes, node: &str, digest: &Digest) -> Duration {
    let start = Instant::now();
    let active = || nodes.sh(node, "ctr -n k8s.io content active");
    until(
        Duration::from_secs(10),
        || format!("{node} still holds the ingest of {digest}: {}", active()),
        || {
            let held = active().contains(digest.hex());
            if held {
                nodes.sh(node, COLLECT);
            }
            !held
        },
    ) - start
}
