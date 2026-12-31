// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Reloading the unit (D30, D39). A test binary of its own, so that no other suite sees the unit in `reloading`.

use e2e::Cluster;
use e2e::node::CONFIG;

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn readyz_answers_another_node_and_stays_200_across_a_reload() {
    let cluster = Cluster::from_env();
    if !cluster.has_unit() {
        e2e::skip!("the agent runs from the chart, not as a unit");
    }
    let nodes = cluster.nodes().unwrap();
    let readyz = |from: &str, to: &str| {
        cluster
            .exec(
                from,
                &[
                    "curl",
                    "-s",
                    "-o",
                    "/dev/null",
                    "-w",
                    "%{http_code}",
                    &format!("http://{to}:7482/readyz"),
                ],
            )
            .unwrap()
    };
    for (i, node) in nodes.iter().enumerate() {
        let from = &nodes[(i + 1) % nodes.len()].name;
        assert_eq!(
            readyz(from, &node.address),
            "200",
            "{} from {from}",
            node.name
        );
        cluster
            .exec(&node.name, &["systemctl", "reload", "speculaire"])
            .unwrap();
        assert_eq!(
            readyz(from, &node.address),
            "200",
            "{} after reload",
            node.name
        );
        let active = cluster
            .exec(&node.name, &["systemctl", "is-active", "speculaire"])
            .unwrap();
        assert_eq!(active.trim(), "active", "{} after reload", node.name);
    }
}

/// `debug.pprof` is live: once reloaded on, the status listener serves a gzipped profile, and 404 once off (D237).
#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn debug_pprof_serves_a_profile_while_reloaded_on() {
    let cluster = Cluster::from_env();
    if !cluster.has_unit() {
        e2e::skip!("the agent runs from the chart, not as a unit");
    }
    let node = &cluster.nodes().unwrap()[0].name;
    let sh = |script: &str| cluster.exec(node, &["sh", "-c", script]).unwrap();
    // The status of a 1 s profile, asked again for up to 10 s while it is `was`: SIGHUP's reload is asynchronous.
    let profile = |was: &str| {
        sh(&format!(
            "for _ in $(seq 50); do code=$(curl -s -o /tmp/speculaire-profile.gz -w '%{{http_code}}' \
             'http://127.0.0.1:7482/debug/pprof/profile?seconds=1'); [ \"$code\" != {was} ] && break; sleep 0.2; \
             done; echo \"$code\""
        ))
    };
    let pprof = |from: &str, to: &str| {
        sh(&format!(
            "sed -i 's/^{from}$/{to}/' {CONFIG} && grep -q '^{to}$' {CONFIG}"
        ));
        cluster.reload_agent(node).unwrap();
    };
    assert_eq!(profile("200").trim(), "404", "{node} before");
    pprof("#pprof = false", "pprof = true");
    let served = profile("404");
    let unzipped =
        sh("gzip -dc /tmp/speculaire-profile.gz | wc -c; rm -f /tmp/speculaire-profile.gz");
    pprof("pprof = true", "#pprof = false");
    assert_eq!(served.trim(), "200", "{node}");
    assert_ne!(unzipped.trim(), "0", "{node}: an empty profile");
    assert_eq!(profile("200").trim(), "404", "{node} after");
}
