// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The previous release's agent among the agents and reflectors under test (D197, D239): A, the second worker, runs
//! [`PREVIOUS`]'s. B fetches from A an image A announced, A fetches from B one B announced, a prewarm the reflectors
//! push reaches A, and A warns about a table it does not know. Then the agent under test starts on the state A's
//! left, and keeps the store and the verdicts (D262). On the IPv4 pass of the unit only: D197 asks for one pass, and the chart's pods run one
//! image.
//!
//! [`PREVIOUS`]: e2e::node::PREVIOUS
#![expect(
    clippy::unwrap_used,
    reason = "the helpers of a test fail it by panicking"
)]

mod peers;

use std::time::Duration;

use e2e::logs::{Level, tail};
use e2e::node::{NEWER_TABLE, STORE};
use e2e::prewarm::SEEDS;
use e2e::upstream::Kind;
use e2e::{Install, IpFamily, until};
use peers::Nodes;

const UPLOADED: &str = r#"speculaire_peer_uploads_total{result="served"}"#;
const PULLED: &str = r#"speculaire_prewarm_pulls_total{result="ok"}"#;
/// D241's warning.
const UNKNOWN: &str = "config key unknown to this version, ignored";
/// `prewarm.seed_timeout`, past the test.
const SEED_TIMEOUT: u64 = 300;
/// The loads of the store and of the verdicts a start counts.
const LOADS: [&str; 4] = [
    r#"speculaire_artifact_store_loads_total{result="loaded"}"#,
    r#"speculaire_artifact_store_loads_total{result="discarded"}"#,
    r#"speculaire_cache_loads_total{result="loaded"}"#,
    r#"speculaire_cache_loads_total{result="discarded"}"#,
];

/// The nodes; none on the dual-stack pass or the chart.
fn nodes() -> Option<Nodes> {
    let nodes = Nodes::new();
    if nodes.cluster.ip_family() == IpFamily::Dual || nodes.cluster.install() == Install::DaemonSet
    {
        e2e::skip!("the dual-stack pass, or the agent runs from the chart");
    }
    Some(nodes)
}

/// The nodes, A running the previous release's agent until `test` returns; nothing on the dual-stack pass or the chart.
fn with_previous(test: impl FnOnce(&Nodes)) {
    let Some(nodes) = nodes() else {
        return;
    };
    let _previous = nodes.cluster.previous(&nodes.a).unwrap();
    nodes.cluster.wait_connected(&nodes.a).unwrap();
    test(&nodes);
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn the_release_under_test_keeps_the_store_and_the_verdicts_the_previous_release_left() {
    let Some(nodes) = nodes() else {
        return;
    };
    let plain = nodes.cluster.upstream(Kind::Plain);
    let image = nodes.image(1 << 10);
    let tag = image.reference.strip_prefix(plain.address()).unwrap();
    let root = plain.digest(tag.trim_start_matches('/')).unwrap();
    let record = format!("{STORE}/roots/sha256/{}.json", root.hex());
    let previous = nodes.cluster.previous(&nodes.a).unwrap();
    // The store as 0.1 left it, which wrote no `VERSION`.
    nodes.sh(&nodes.a, &format!("rm -f {STORE}/VERSION"));
    nodes.pulled(&nodes.a, &image);
    let stat = format!("stat -c %i {record}");
    until(
        Duration::from_secs(30),
        || format!("{} has not recorded {root}", nodes.a),
        || {
            nodes
                .cluster
                .exec_output(&nodes.a, &["sh", "-c", &stat])
                .unwrap()
                .success
        },
    );
    let inode = nodes.sh(&nodes.a, &stat);

    drop(previous);

    let loads = LOADS.map(|series| nodes.metric(&nodes.a, series));
    assert_eq!(loads, [1.0, 0.0, 1.0, 0.0], "{LOADS:?} on {}", nodes.a);
    assert_eq!(
        nodes.sh(&nodes.a, &stat),
        inode,
        "{record} was written again"
    );
    assert_eq!(nodes.sh(&nodes.a, &format!("cat {STORE}/VERSION")), "1\n");
    nodes.rmi(&[&nodes.a], &image);
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn the_previous_release_and_the_one_under_test_fetch_from_each_other_what_the_other_announced() {
    with_previous(|nodes| {
        for (holder, fetcher) in [(&nodes.a, &nodes.b), (&nodes.b, &nodes.a)] {
            let image = nodes.image(1 << 20);
            nodes.pulled(holder, &image);
            nodes.wait_holders(fetcher, &image, &[nodes.holder(holder)]);
            let (gets, served) = (nodes.gets(&image), nodes.metric(holder, UPLOADED));
            nodes.pulled(fetcher, &image);
            assert_eq!(
                nodes.gets(&image),
                gets,
                "{fetcher} got a blob from upstream"
            );
            assert!(
                nodes.metric(holder, UPLOADED) > served,
                "{holder} served none"
            );
            nodes.rmi(&[holder, fetcher], &image);
        }
    });
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn the_previous_release_runs_with_a_table_it_does_not_know_and_warns_about_it() {
    with_previous(|nodes| {
        let logs = nodes.cluster.agent_logs(&nodes.a, None).unwrap();
        assert!(
            logs.iter().any(|entry| entry.level == Some(Level::Warn)
                && entry.message == UNKNOWN
                && entry.field("key") == Some(NEWER_TABLE)),
            "{}: {}",
            nodes.a,
            tail(&logs, 30)
        );
    });
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn a_prewarm_the_reflectors_push_reaches_the_previous_release() {
    with_previous(|nodes| {
        let prewarm = nodes.cluster.prewarm().unwrap();
        let image = nodes.image(1 << 20);
        let pulled = nodes.metric(&nodes.a, PULLED);
        prewarm
            .write(&[&image.reference], SEEDS, SEED_TIMEOUT)
            .unwrap();
        let what = || format!("{} does not hold {}", nodes.a, image.reference);
        until(Duration::from_secs(30), what, || {
            nodes.cluster.lists(&nodes.a, &image.reference).unwrap()
        });
        until(
            Duration::from_secs(5),
            || format!("{} counts no pull", nodes.a),
            || nodes.metric(&nodes.a, PULLED) > pulled,
        );
        drop(prewarm);
        nodes.rmi(&[&nodes.a, &nodes.b, &nodes.c], &image);
    });
}
