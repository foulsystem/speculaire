// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The peer harness itself (D94): the balancer, the upstream and the node helpers do what the peer suites rely on.
#![expect(
    clippy::unwrap_used,
    reason = "the helpers of a test fail it by panicking"
)]

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use e2e::balancer::PORT;
use e2e::logs::tail;
use e2e::node::Metrics;
use e2e::reflector::KUBELET;
use e2e::upstream::{Kind, fresh};
use e2e::{Cluster, IpFamily, LOGGED, poll, until};

/// The reflectors that answered 6 `Members` calls from `client` through the balancer.
fn answers(cluster: &Cluster, client: &str) -> BTreeSet<String> {
    let balancer = SocketAddr::new(cluster.balancer().address().unwrap(), PORT);
    (0..6)
        .filter_map(|_| cluster.members(client, balancer, KUBELET, None).ok())
        .map(|answer| answer.node)
        .collect()
}

/// Waits until the connections through the balancer reach `expected` only: it checks its backends every second.
fn wait_answers(cluster: &Cluster, client: &str, expected: &[&str]) {
    let expected: BTreeSet<String> = expected.iter().map(|&n| n.to_owned()).collect();
    until(
        Duration::from_secs(30),
        || {
            let answers = answers(cluster, client);
            format!(
                "{answers:?}, not {expected:?}\n{}",
                diagnostics(cluster, client)
            )
        },
        || answers(cluster, client) == expected,
    );
}

/// The reflectors' logs, a `Members` call from `client` to each reflector and to the balancer, and Envoy's log.
fn diagnostics(cluster: &Cluster, client: &str) -> String {
    let call = |address: IpAddr| {
        let answer = cluster.members(client, SocketAddr::new(address, PORT), KUBELET, None);
        format!("{address}: {answer:?}")
    };
    let nodes = cluster.nodes().unwrap();
    let mut out: Vec<String> = Vec::new();
    for reflector in cluster.reflectors() {
        out.push(
            cluster
                .agent_logs(&reflector, None)
                .map_or_else(|e| e.to_string(), |logs| tail(&logs, 20)),
        );
        out.push(
            cluster
                .sh(&reflector, &format!("ss -ltn | grep {PORT}; true"))
                .unwrap(),
        );
        let node = nodes.iter().find(|n| n.name == reflector).unwrap();
        out.push(call(node.address.parse().unwrap()));
    }
    out.push(call(cluster.balancer().address().unwrap()));
    out.push(cluster.balancer().logs().unwrap_or_else(|e| e.to_string()));
    out.join("\n")
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn the_balancer_reaches_each_reflector_and_skips_a_stopped_one() {
    let cluster = Cluster::from_env();
    let client = cluster.second_worker();
    let [first, second] = cluster.reflectors();
    wait_answers(&cluster, &client, &[&first, &second]);
    let balancer = cluster.balancer();
    {
        let _stopped = balancer.stop(&first).unwrap();
        wait_answers(&cluster, &client, &[&second]);
    }
    wait_answers(&cluster, &client, &[&first, &second]);
    let _stopped = balancer.stop(&second).unwrap();
    wait_answers(&cluster, &client, &[&first]);
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn every_agent_dials_the_balancer_and_knows_the_reflectors_on_the_family_addresses() {
    let cluster = Cluster::from_env();
    let balancer = cluster.balancer().address().unwrap();
    let nodes = cluster.nodes().unwrap();
    assert_eq!(nodes.len(), 3);
    let dual = cluster.ip_family() == IpFamily::Dual;
    assert_eq!(balancer.is_ipv6(), dual, "{balancer}");
    let url = match balancer {
        IpAddr::V4(a) => format!("\nurl = \"https://{a}:{PORT}\"\n"),
        IpAddr::V6(a) => format!("\nurl = \"https://[{a}]:{PORT}\"\n"),
    };
    let reflectors = cluster.reflectors();
    let members: Vec<String> = reflectors
        .iter()
        .map(|reflector| {
            let node = nodes.iter().find(|n| &n.name == reflector).unwrap();
            let address = match &node.ipv6 {
                Some(ipv6) if dual => format!("[{ipv6}]"),
                _ => node.address.clone(),
            };
            format!("{{ node = \"{reflector}\", address = \"{address}:{PORT}\" }}")
        })
        .collect();
    let members = format!("\nmembers = [{}]\n", members.join(", "));
    for node in &nodes {
        assert_eq!(node.ipv6.is_some(), dual, "{}", node.name);
        let config = cluster
            .sh(&node.name, "cat /etc/speculaire/config.toml")
            .unwrap();
        assert!(config.contains(&url), "{}: no {url}", node.name);
        assert!(config.contains(&members), "{}: no {members}", node.name);
        assert_eq!(
            config.contains("\nrole = \"reflector\"\n"),
            reflectors.contains(&node.name),
            "{}",
            node.name
        );
    }
}

/// The blob requests of the runtime to the node's mirror.
fn blob_requests(metrics: &Metrics) -> f64 {
    ["served", "fall_through"]
        .iter()
        .filter_map(|result| {
            metrics.get(&format!(
                r#"speculaire_mirror_requests_total{{kind="blob",result="{result}"}}"#
            ))
        })
        .sum()
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn a_pull_gets_each_blob_of_a_new_image_from_the_upstream_once() {
    let cluster = Cluster::from_env();
    let client = cluster.second_worker();
    let upstream = cluster.upstream(Kind::Plain);
    let image = upstream.push(&fresh("harness"), 1 << 20).unwrap();
    assert_eq!(image.blobs.len(), 2, "a config and a layer");
    let before = blob_requests(&cluster.metrics(&client).unwrap());
    cluster
        .sh(&client, &format!("crictl pull {}", image.reference))
        .unwrap();
    let gets = poll(
        LOGGED,
        || format!("a blob has no GET: {:?}", upstream.blob_gets(&image)),
        || {
            upstream
                .blob_gets(&image)
                .ok()
                .filter(|gets| gets.values().all(|&n| n >= 1))
        },
    );
    assert!(gets.values().all(|&n| n == 1), "{gets:?}");
    assert!(blob_requests(&cluster.metrics(&client).unwrap()) > before);
    // The layer, as the node would serve it to a peer, no longer matches its digest.
    let layer = &image.blobs[1];
    let sum = format!("sha256sum {} | cut -d' ' -f1", cluster.blob_path(layer));
    assert_eq!(cluster.sh(&client, &sum).unwrap().trim(), layer.hex());
    cluster.corrupt_blob(&client, layer).unwrap();
    assert_ne!(cluster.sh(&client, &sum).unwrap().trim(), layer.hex());
    cluster
        .sh(&client, &format!("crictl rmi {}", image.reference))
        .unwrap();
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn netem_delays_what_leaves_a_node() {
    let cluster = Cluster::from_env();
    let client = cluster.second_worker();
    let [reflector, _] = cluster.reflectors();
    let target = cluster
        .nodes()
        .unwrap()
        .into_iter()
        .find(|n| n.name == reflector)
        .unwrap()
        .address;
    // The TCP handshake with the kubelet, in seconds.
    let connect = || -> f64 {
        cluster
            .sh(
                &client,
                &format!("curl -sk -o /dev/null -w '%{{time_connect}}' https://{target}:10250/"),
            )
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    };
    // Netem holds the SYN 300 ms of CLOCK_MONOTONIC, but curl times by CLOCK_MONOTONIC_RAW, which the clock's NTP
    // correction does not speed up: curl may see less than 300 ms. Chrony slews by up to 83333 ppm.
    let delayed = 0.25;
    {
        let _netem = cluster.netem(&client, "delay 300ms").unwrap();
        let slow = connect();
        assert!(slow >= delayed, "{slow} s");
    }
    let fast = connect();
    assert!(fast < delayed, "{fast} s");
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn an_agent_stops_starts_and_comes_back_after_a_kill() {
    let cluster = Cluster::from_env();
    let client = cluster.second_worker();
    let ready = || {
        cluster
            .exec_output(
                &client,
                &[
                    "curl",
                    "-sf",
                    "-o",
                    "/dev/null",
                    "http://127.0.0.1:7482/readyz",
                ],
            )
            .unwrap()
            .success
    };
    cluster.stop_agent(&client).unwrap();
    assert!(!ready());
    cluster.start_agent(&client).unwrap();
    assert!(ready());
    let pid = || cluster.agent_pid(&client).unwrap();
    let killed = pid();
    cluster.kill_agent(&client).unwrap();
    until(
        Duration::from_secs(30),
        || "systemd did not restart the agent".to_owned(),
        || ![killed, None].contains(&pid()),
    );
    cluster.wait_ready(&client).unwrap();
    cluster.reset_agent(&client).unwrap();
}
