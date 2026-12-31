// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Zones end to end (D196, D219–D224): each agent whose `zone` is "auto" reads its own `Node` with the kubelet's
//! certificate and takes its `topology.kubernetes.io/zone` label; lookups, fetches and prewarm waves then keep to the
//! asker's zone.
//!
//! The tests label the nodes while the agents run, as `kubectl label` does on a cluster across zones: B and C, the
//! reflectors' nodes, in `west`, and A, the second worker, in `east` or in none. Each test removes the labels and
//! puts the configs back, pass or fail. On the IPv4 pass only: neither the reads nor the lookups depend on the family.
#![expect(
    clippy::unwrap_used,
    reason = "the helpers of a test fail it by panicking"
)]

mod peers;

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use e2e::node::{CONFIG, ConfigEdit};
use e2e::upstream::Kind;
use e2e::{IpFamily, LOGGED, poll, until};
use peers::Nodes;

const LABEL: &str = "topology.kubernetes.io/zone";
const WEST: &str = "west";
const EAST: &str = "east";
const KNOWN: &str = "speculaire_zone_known";
const ABSENT: &str = r#"speculaire_zone_reads_total{result="absent"}"#;
const DENIED: &str = r#"speculaire_zone_reads_total{result="denied"}"#;
const ZONES: &str = "speculaire_reflector_zones";
const SAME: &str = r#"speculaire_peer_fetch_bytes_total{zone="same"}"#;
const OTHER: &str = r#"speculaire_peer_fetch_bytes_total{zone="other"}"#;
const NONE: &str = r#"speculaire_peer_fetch_bytes_total{zone="none"}"#;
const UPLOADED: &str = "speculaire_peer_upload_bytes_total";
const SEEDED: &str = r#"speculaire_reflector_prewarm_sent_total{stage="seed"}"#;
/// `config.poll_interval` of the e2e config: the agent applies a reload at once, and its poll at the latest.
const POLL: Duration = Duration::from_secs(10);
/// The size of each image's one layer.
const SIZE: u32 = 1 << 20;
/// How long after the write every node holds a prewarmed image (D188).
const PREWARMED: Duration = Duration::from_secs(30);

/// The three nodes with their configs saved; dropping it removes every zone label, puts the configs back and has
/// each agent read its node again, so that it ends with no zone.
struct Zones {
    nodes: Nodes,
    /// The saved config of A, B and C.
    configs: [ConfigEdit; 3],
}

impl Zones {
    /// `None` on the dual-stack pass.
    fn new() -> Option<Self> {
        let nodes = Nodes::new();
        if nodes.cluster.ip_family() == IpFamily::Dual {
            e2e::skip!("the dual-stack pass");
        }
        let labels = nodes
            .cluster
            .kubectl(&[
                "get",
                "nodes",
                "-o",
                "jsonpath={.items[*].metadata.labels.topology\\.kubernetes\\.io/zone}",
            ])
            .unwrap();
        assert_eq!(labels.trim(), "", "a test before left a zone label");
        // Not `config_edit`: a prewarm saves the reflectors' configs at the same time.
        let configs = [&nodes.a, &nodes.b, &nodes.c]
            .map(|node| nodes.cluster.config_edit_as(node, "zones").unwrap());
        Some(Self { nodes, configs })
    }

    fn all(&self) -> [&String; 3] {
        [&self.nodes.a, &self.nodes.b, &self.nodes.c]
    }

    /// Sets `key` of `[peer]` on each of `nodes` and reloads their agents.
    fn set(&self, nodes: &[&String], key: &str, value: &str) {
        for node in nodes {
            self.nodes.sh(
                node,
                &format!(
                    "sed -i 's/^#\\{{0,1\\}}{key} = .*$/{key} = \"{value}\"/' {CONFIG} \
                     && grep -q '^{key} = \"{value}\"$' {CONFIG}"
                ),
            );
            self.nodes.cluster.reload_agent(node).unwrap();
        }
        // Two hangups in a row may reach an agent as one: each reload gets a second of its own.
        std::thread::sleep(Duration::from_secs(1));
    }

    /// Has the agents of `nodes` read their node again: a reload that makes `zone` "auto" reads it (D223).
    fn read_again(&self, nodes: &[&String]) {
        self.set(nodes, "zone", "");
        self.set(nodes, "zone", "auto");
    }

    /// The streams `node`'s agent opened again to each reflector, and whether each is up.
    fn streams(&self, node: &str) -> Vec<(f64, f64)> {
        let metrics = self.nodes.cluster.metrics(node).unwrap();
        self.nodes
            .cluster
            .reflectors()
            .iter()
            .map(|member| {
                let get = |name: &str| {
                    metrics
                        .get(&format!("{name}{{member=\"{member}\"}}"))
                        .unwrap_or(0.0)
                };
                (
                    get("speculaire_reflector_reconnects_total"),
                    get("speculaire_reflector_connected"),
                )
            })
            .collect()
    }

    /// Labels B and C `west` and A `east`, or gives A `zone = ""` and no label; waits until each labelled agent
    /// knows its zone and streams with it again (D219), and each reflector counts the zones. Returns how long the
    /// agents took to know their zones after the reload.
    fn place(&self, east: Option<&str>) -> Duration {
        let n = &self.nodes;
        let zoned: Vec<&String> = match east {
            Some(_) => self.all().to_vec(),
            None => vec![&n.b, &n.c],
        };
        let before: Vec<_> = zoned.iter().map(|node| self.streams(node)).collect();
        n.cluster
            .kubectl(&["label", "node", &n.b, &n.c, &format!("{LABEL}={WEST}")])
            .unwrap();
        if let Some(east) = east {
            n.cluster
                .kubectl(&["label", "node", &n.a, &format!("{LABEL}={east}")])
                .unwrap();
        } else {
            self.set(&[&n.a], "zone", "");
        }
        self.read_again(&zoned);
        let reloaded = Instant::now();
        for node in &zoned {
            until(
                POLL,
                || format!("{node} knows no zone"),
                || n.metric(node, KNOWN) >= 1.0,
            );
        }
        let known = reloaded.elapsed();
        // A new zone ends each stream at once, and the next `Hello` says it.
        for (node, before) in zoned.iter().zip(&before) {
            until(
                POLL,
                || format!("{node} streams {:?}, before {before:?}", self.streams(node)),
                || {
                    self.streams(node)
                        .iter()
                        .zip(before)
                        .all(|((opened, up), (was, _))| opened > was && *up >= 1.0)
                },
            );
        }
        let expected = if east.is_some() { 2.0 } else { 1.0 };
        for reflector in n.cluster.reflectors() {
            until(
                POLL,
                || format!("{reflector} counts {} zones", n.metric(&reflector, ZONES)),
                || (n.metric(&reflector, ZONES) - expected).abs() < f64::EPSILON,
            );
        }
        known
    }

    /// Sets `zones` on the reflectors, which read it alone (D221).
    fn only(&self) {
        self.set(&[&self.nodes.b, &self.nodes.c], "zones", "only");
    }
}

impl Drop for Zones {
    fn drop(&mut self) {
        let cluster = &self.nodes.cluster;
        let [a, b, c] = self.all();
        let _ = cluster.kubectl(&["label", "node", a, b, c, &format!("{LABEL}-")]);
        // From a zone to "auto" keeps the zone until a read answers (D223): `""` drops it first.
        for node in [a, b, c] {
            let _ = cluster.exec(
                node,
                &[
                    "sh",
                    "-c",
                    &format!("sed -i 's/^zone = .*$/zone = \"\"/' {CONFIG}"),
                ],
            );
            let _ = cluster.reload_agent(node);
        }
        std::thread::sleep(Duration::from_secs(1));
        for (node, config) in [a, b, c].into_iter().zip(&self.configs) {
            let _ = config.restore();
            let _ = cluster.reload_agent(node);
        }
        let deadline = Instant::now() + POLL;
        for node in [a, b, c] {
            while Instant::now() < deadline
                && cluster
                    .metrics(node)
                    .is_ok_and(|metrics| metrics.get(KNOWN).unwrap_or(0.0) >= 1.0)
            {
                std::thread::sleep(Duration::from_millis(250));
            }
            let _ = cluster.wait_connected(node);
        }
    }
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn agents_learn_their_zone_from_their_node() {
    let Some(zones) = Zones::new() else {
        return;
    };
    let n = &zones.nodes;
    // The agent read its node when it started, and found no label: kind sets labels when it creates the node only.
    until(
        POLL,
        || "no absent read".into(),
        || n.metric(&n.a, ABSENT) >= 1.0,
    );
    assert!(n.metric(&n.a, KNOWN) < 1.0);
    let absent = n.metric(&n.a, ABSENT);
    zones.read_again(&[&n.a]);
    until(
        POLL,
        || "no new absent read".into(),
        || n.metric(&n.a, ABSENT) > absent,
    );
    assert!(n.metric(&n.a, KNOWN) < 1.0);

    let known = zones.place(Some(EAST));
    eprintln!("zones known {known:?} after the reload");
    for node in zones.all() {
        assert!(
            n.metric(node, DENIED) < 1.0,
            "{node}: the Node authorizer lets a node read its own Node"
        );
    }
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn a_pull_stays_in_its_zone() {
    let Some(zones) = Zones::new() else {
        return;
    };
    zones.place(Some(EAST));
    let n = &zones.nodes;
    let image = n.image(SIZE.into());
    n.pulled(&n.c, &image);
    n.pulled(&n.a, &image);
    n.wait_holders(&n.b, &image, &[n.holder(&n.c), n.holder(&n.a)]);
    let gets = n.gets(&image);
    let (same, other, uploaded) = (
        n.metric(&n.b, SAME),
        n.metric(&n.b, OTHER),
        n.metric(&n.a, UPLOADED),
    );
    n.pulled(&n.b, &image);
    assert_eq!(n.gets(&image), gets, "B got a blob from upstream");
    assert!(n.metric(&n.b, SAME) >= same + f64::from(SIZE));
    assert!(n.metric(&n.b, OTHER) <= other, "B fetched across zones");
    assert!(n.metric(&n.a, UPLOADED) <= uploaded, "A sent B a blob");
    n.rmi(&[&n.a, &n.b, &n.c], &image);
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn prefer_crosses_when_the_zone_has_none() {
    let Some(zones) = Zones::new() else {
        return;
    };
    zones.place(Some(EAST));
    let n = &zones.nodes;
    let image = n.image(SIZE.into());
    n.pulled(&n.a, &image);
    n.wait_holders(&n.b, &image, &[n.holder(&n.a)]);
    let (gets, other) = (n.gets(&image), n.metric(&n.b, OTHER));
    n.pulled(&n.b, &image);
    assert_eq!(n.gets(&image), gets, "B got a blob from upstream");
    assert!(n.metric(&n.b, OTHER) >= other + f64::from(SIZE));
    n.rmi(&[&n.a, &n.b], &image);
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn only_never_crosses() {
    let Some(zones) = Zones::new() else {
        return;
    };
    zones.place(Some(EAST));
    let n = &zones.nodes;
    let image = n.image(SIZE.into());
    n.pulled(&n.a, &image);
    // A holds it for the reflectors before `"only"` hides it from B.
    n.wait_holders(&n.b, &image, &[n.holder(&n.a)]);
    zones.only();
    n.wait_holders(&n.b, &image, &[]);
    let upstream = n.cluster.upstream(Kind::Plain);
    let (since, other) = (upstream.requests().unwrap().len(), n.metric(&n.b, OTHER));
    n.pulled(&n.b, &image);
    let all = zones.all().map(String::clone);
    let gets = || upstream.blob_gets_by_node(&image, &all, since);
    poll(
        LOGGED,
        || format!("B did not get every blob from upstream: {:?}", gets()),
        || {
            gets().ok().filter(|gets| {
                gets.get(&n.b)
                    .map(|blobs| blobs.iter().collect::<BTreeSet<_>>())
                    == Some(image.blobs.iter().collect())
            })
        },
    );
    assert!(n.metric(&n.b, OTHER) <= other, "B fetched across zones");
    n.rmi(&[&n.a, &n.b], &image);
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn a_wave_seeds_each_zone() {
    let Some(zones) = Zones::new() else {
        return;
    };
    zones.place(Some(EAST));
    let n = &zones.nodes;
    let one = NonZeroU32::MIN;
    let image = n.image(SIZE.into());
    let west = [n.b.clone(), n.c.clone()];
    let seed: String =
        speculaire_reflect::seeds(&image.reference, west.iter().map(String::as_str), one)
            .map(str::to_owned)
            .next()
            .unwrap();
    let released = west.iter().find(|node| **node != seed).unwrap();
    let seeds = [&n.a, &seed];
    let prewarm = n.cluster.prewarm().unwrap();
    let upstream = n.cluster.upstream(Kind::Plain);
    let (since, same) = (upstream.requests().unwrap().len(), n.metric(released, SAME));
    // The reflectors run on the nodes of `west`; each streams with every agent (D2).
    let seeded = west.clone().map(|reflector| n.metric(&reflector, SEEDED));
    let crossed = seeds.map(|node| n.metric(node, OTHER));
    prewarm.write(&[&image.reference], one, 300).unwrap();
    for node in zones.all() {
        until(
            PREWARMED,
            || format!("{node} does not hold {}", image.reference),
            || n.cluster.lists(node, &image.reference).unwrap(),
        );
    }
    let all = zones.all().map(String::clone);
    // Each reflector sends the image to one seed per zone (D220).
    for (reflector, before) in west.iter().zip(seeded) {
        let sent = || n.metric(reflector, SEEDED) - before;
        until(
            PREWARMED,
            || format!("{reflector} sent {} seeds", sent()),
            || sent() >= 2.0,
        );
        let sent = sent();
        assert!(
            (sent - 2.0).abs() < f64::EPSILON,
            "{reflector} sent {sent} seeds"
        );
    }
    // The seeds pull at the same time, and under "prefer" a seed takes a blob from the other zone's seed when that one
    // announced it first (D226): each seed's layer comes from upstream or from across zones.
    let gets = poll(
        LOGGED,
        || {
            format!(
                "a seed of {seeds:?} took its layer neither from upstream nor across zones: bytes across {crossed:?} then \
                 {:?}, {:?}",
                seeds.map(|node| n.metric(node, OTHER)),
                upstream.blob_gets_by_node(&image, &all, since)
            )
        },
        || {
            upstream
                .blob_gets_by_node(&image, &all, since)
                .ok()
                .filter(|gets| {
                    seeds.iter().zip(crossed).all(|(node, before)| {
                        gets.contains_key(*node)
                            || n.metric(node, OTHER) - before >= f64::from(SIZE)
                    })
                })
        },
    );
    assert!(
        !gets.contains_key(released),
        "{released} pulled from upstream: {gets:?}"
    );
    assert!(n.metric(released, SAME) >= same + f64::from(SIZE));
    drop(prewarm);
    n.rmi(&[&n.a, &n.b, &n.c], &image);
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn agents_without_a_zone() {
    let Some(zones) = Zones::new() else {
        return;
    };
    zones.place(None);
    let n = &zones.nodes;
    let near = n.image(SIZE.into());
    n.pulled(&n.c, &near);
    n.wait_holders(&n.a, &near, &[n.holder(&n.c)]);
    let (gets, none) = (n.gets(&near), n.metric(&n.a, NONE));
    n.pulled(&n.a, &near);
    assert_eq!(n.gets(&near), gets, "A got a blob from upstream");
    assert!(n.metric(&n.a, NONE) >= none + f64::from(SIZE));

    // Under "only", agents without a zone are one more zone (D221).
    let far = n.image(SIZE.into());
    n.pulled(&n.c, &far);
    n.wait_holders(&n.a, &far, &[n.holder(&n.c)]);
    zones.only();
    n.wait_holders(&n.a, &far, &[]);
    let upstream = n.cluster.upstream(Kind::Plain);
    let since = upstream.requests().unwrap().len();
    n.pulled(&n.a, &far);
    let all = zones.all().map(String::clone);
    let gets = || upstream.blob_gets_by_node(&far, &all, since);
    poll(
        LOGGED,
        || format!("A got no blob from upstream: {:?}", gets()),
        || gets().ok().filter(|gets| gets.contains_key(&n.a)),
    );
    n.rmi(&[&n.a, &n.c], &near);
    n.rmi(&[&n.a, &n.c], &far);
}
