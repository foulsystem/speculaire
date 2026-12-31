// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The agent's reflector client against two reflectors over real TLS on loopback (D2, D33, D36, D98).
#![expect(
    clippy::unwrap_used,
    clippy::panic,
    reason = "the helpers of a test fail it by panicking"
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle, PrometheusRecorder};
use speculaire_oci::reference::{Digest, Reference};
use speculaire_pki::node::Credentials;
use speculaire_pki::testing::Cluster;
use speculaire_reflect::client::{
    Client, Config, Holdings, LookupError, PEER_PORT, Pushed, Source,
};
use speculaire_reflect::frame::{self, Reader, Writer};
use speculaire_reflect::proto::{self, agent_message, reflector_message};
use speculaire_reflect::push::Push;
use speculaire_reflect::{Member, PushError, Reflector, Settings, Zone, connect};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;

/// A cluster of two reflectors, the second behind the load balancer.
struct Test {
    cluster: Cluster,
    dir: TempDir,
    reflectors: Vec<Reflector>,
    members: Vec<Member>,
    metrics: PrometheusHandle,
    _recorder: ::metrics::LocalRecorderGuard<'static>,
}

impl Test {
    /// Reflectors `cp-1` and `cp-2`, each answering `Members` with `listed`, or with both when it is empty.
    async fn start(listed: &[&str]) -> Self {
        let recorder: &'static PrometheusRecorder =
            Box::leak(Box::new(PrometheusBuilder::new().build_recorder()));
        let metrics = recorder.handle();
        // Tests run on one thread each, client included: the others count into their own recorders.
        let guard = ::metrics::set_default_local_recorder(recorder);
        speculaire_reflect::metrics::describe_client();
        let cluster = Cluster::new("kubernetes");
        let dir = tempfile::tempdir().unwrap();
        let mut listeners = Vec::new();
        let mut members = Vec::new();
        for node in ["cp-1", "cp-2"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            members.push(Member {
                node: node.to_owned(),
                address: listener.local_addr().unwrap(),
            });
            listeners.push(listener);
        }
        let answered: Vec<Member> = members
            .iter()
            .filter(|member| listed.is_empty() || listed.contains(&member.node.as_str()))
            .cloned()
            .collect();
        let reflectors = listeners
            .into_iter()
            .zip(&members)
            .map(|(listener, member)| {
                let credentials = credentials(&cluster, &dir, &member.node);
                Reflector::spawn(listener, &credentials, Settings::new(answered.clone())).unwrap()
            })
            .collect();
        Self {
            cluster,
            dir,
            reflectors,
            members,
            metrics,
            _recorder: guard,
        }
    }

    /// The client of `node`, holding `holdings`, with `peer.address` set to `peer`, in no zone; it drops what members
    /// push.
    fn agent(&self, node: &str, holdings: &Arc<Holdings>, peer: Option<SocketAddr>) -> Client {
        self.client(node, holdings, peer, unzoned(), mpsc::channel(1).0)
    }

    /// The client of `node`, holding `holdings`, in the zone `zone` holds; it drops what members push.
    fn zoned(
        &self,
        node: &str,
        holdings: &Arc<Holdings>,
        zone: watch::Receiver<Option<Zone>>,
    ) -> Client {
        self.client(node, holdings, None, zone, mpsc::channel(1).0)
    }

    /// The client of `node`, as [`Self::agent`] and [`Self::zoned`] make it, handing what members push to `pushes`.
    fn client(
        &self,
        node: &str,
        holdings: &Arc<Holdings>,
        peer: Option<SocketAddr>,
        zone: watch::Receiver<Option<Zone>>,
        pushes: mpsc::Sender<Pushed>,
    ) -> Client {
        let balancer = self.members[1].address;
        let config = Config {
            host: balancer.ip().to_string(),
            port: balancer.port(),
            peer,
            zone,
        };
        Client::spawn(
            config,
            credentials(&self.cluster, &self.dir, node),
            Arc::clone(holdings),
            pushes,
        )
    }

    /// The nodes and addresses each reflector returns for `digest`, asked as node `observer`.
    async fn lookups(&self, digest: &Digest) -> Vec<Vec<(String, String)>> {
        self.answers(digest)
            .await
            .into_iter()
            .map(|answer| {
                let mut peers: Vec<(String, String)> = answer
                    .into_iter()
                    .map(|peer| (peer.node, peer.address))
                    .collect();
                peers.sort();
                peers
            })
            .collect()
    }

    /// The holders each reflector returns for `digest`, asked as node `observer`.
    async fn answers(&self, digest: &Digest) -> Vec<Vec<proto::Peer>> {
        let credentials = credentials(&self.cluster, &self.dir, "observer");
        let mut answers = Vec::new();
        for member in &self.members {
            let mut tls = connect(member.address, credentials.client(&member.node))
                .await
                .unwrap();
            let request = proto::AgentMessage {
                message: Some(agent_message::Message::Lookup(proto::LookupRequest {
                    digest: digest.to_string(),
                    id: 0,
                })),
            };
            Writer::new(frame::LIMIT)
                .write(&mut tls, &request)
                .await
                .unwrap();
            let answer = Reader::<proto::ReflectorMessage>::new(frame::LIMIT)
                .next(&mut tls)
                .await
                .unwrap();
            let Some(proto::ReflectorMessage {
                message: Some(reflector_message::Message::Lookup(response)),
            }) = answer
            else {
                panic!("{answer:?} answers a lookup");
            };
            answers.push(response.peers);
        }
        answers
    }

    /// Waits until each reflector returns `expected` for `digest`.
    async fn wait(&self, digest: &Digest, expected: &[(&str, SocketAddr)]) {
        let expected: Vec<(String, String)> = expected
            .iter()
            .map(|(node, address)| ((*node).to_owned(), address.to_string()))
            .collect();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let answers = self.lookups(digest).await;
            if answers.iter().all(|answer| *answer == expected) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{digest}: {answers:?}, expected {expected:?} from each"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn metric(&self, series: &str) -> Option<String> {
        let text = self.metrics.render();
        text.lines()
            .find_map(|line| line.strip_prefix(&format!("{series} ")))
            .map(ToOwned::to_owned)
    }
}

/// The credentials of `node` in `cluster`, from files as kubelet writes them.
fn credentials(cluster: &Cluster, dir: &TempDir, node: &str) -> Arc<Credentials> {
    let credentials = Arc::new(Credentials::default());
    let certificate = dir.path().join(format!("{node}.pem"));
    let ca = dir.path().join("ca.crt");
    std::fs::write(&certificate, cluster.kubelet(node)).unwrap();
    std::fs::write(&ca, cluster.ca()).unwrap();
    credentials.load_identity(&certificate).unwrap();
    credentials.load_authority(&ca).unwrap();
    credentials
}

/// No zone, from a sender gone at once: the zone never changes.
fn unzoned() -> watch::Receiver<Option<Zone>> {
    watch::channel(None).1
}

fn digest(n: u32) -> Digest {
    Digest::parse(&format!("sha256:{n:064x}")).unwrap()
}

#[tokio::test]
async fn an_agent_announces_to_every_member_and_keeps_both_maps_the_same() {
    let test = Test::start(&[]).await;
    let holdings = Arc::new(Holdings::default());
    holdings.add(Source::Content, &digest(1));
    let a = test.agent("node-a", &holdings, None);
    // The peer address is the local IP of the first stream, on 7481 (D36).
    let peer = SocketAddr::from(([127, 0, 0, 1], PEER_PORT));
    assert_eq!(a.fixed_peer_address().await, Some(peer));
    test.wait(&digest(1), &[("node-a", peer)]).await;
    for member in ["cp-1", "cp-2"] {
        let connected = format!("speculaire_reflector_connected{{member=\"{member}\"}}");
        assert_eq!(test.metric(&connected).as_deref(), Some("1"));
        let reconnects = format!("speculaire_reflector_reconnects_total{{member=\"{member}\"}}");
        assert_eq!(test.metric(&reconnects).as_deref(), Some("0"));
    }
    // Changes follow, on both.
    holdings.replace(Source::Content, &[digest(2), digest(3)]);
    test.wait(&digest(1), &[]).await;
    test.wait(&digest(2), &[("node-a", peer)]).await;
    holdings.remove(Source::Content, &digest(3));
    test.wait(&digest(3), &[]).await;
    // Another agent's lookup finds node-a, and node-a's own lookup does not.
    let b = test.agent("node-b", &Arc::new(Holdings::default()), None);
    // Once linked, a lookup asks a member.
    tokio::time::timeout(
        Duration::from_secs(5),
        b.last_up().wait_for(Option::is_some),
    )
    .await
    .unwrap()
    .unwrap();
    let found = b.lookups().lookup(&digest(2)).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].node.as_str(), found[0].address), ("node-a", peer));
    assert_eq!(a.lookups().lookup(&digest(2)).await.unwrap(), []);
    for result in ["hit", "miss"] {
        assert_eq!(
            test.metric(&format!(
                "speculaire_lookup_seconds_count{{result=\"{result}\"}}"
            ))
            .as_deref(),
            Some("1"),
            "{result}"
        );
    }
    // Stopping the client withdraws the node from both.
    a.stop().await;
    test.wait(&digest(2), &[]).await;
    b.stop().await;
}

/// The default `config.poll_interval`: a zone set in the config reaches the client within one (D30).
const POLL_INTERVAL: Duration = Duration::from_secs(10);

#[tokio::test]
async fn a_new_zone_reopens_each_stream_with_it() {
    let test = Test::start(&[]).await;
    let holdings = Arc::new(Holdings::default());
    holdings.add(Source::Content, &digest(1));
    let (zone, zones) = watch::channel(Some("a".parse::<Zone>().unwrap()));
    let a = test.zoned("node-a", &holdings, zones);
    let peer = SocketAddr::from(([127, 0, 0, 1], PEER_PORT));
    let in_zone = |name: &str| proto::Peer {
        node: "node-a".to_owned(),
        address: peer.to_string(),
        zone: name.to_owned(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while test.answers(&digest(1)).await != [[in_zone("a")], [in_zone("a")]] {
        assert!(
            Instant::now() < deadline,
            "node-a never announced in zone a"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    zone.send_replace(Some("b".parse().unwrap()));
    let deadline = Instant::now() + POLL_INTERVAL;
    loop {
        let answers = test.answers(&digest(1)).await;
        if answers == [[in_zone("b")], [in_zone("b")]] {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{answers:?} after the zone moved to b"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    a.stop().await;
}

#[tokio::test]
async fn a_lookup_names_the_holders_of_the_askers_zone_first_each_with_its_zone() {
    let test = Test::start(&[]).await;
    let holdings = Arc::new(Holdings::default());
    holdings.add(Source::Content, &digest(1));
    let zone = |name: &str| watch::channel(Some(name.parse::<Zone>().unwrap())).1;
    let mut agents = Vec::new();
    for node in [
        "node-a1", "node-b1", "node-a2", "node-b2", "node-a3", "node-b3",
    ] {
        agents.push(test.zoned(node, &holdings, zone(&node[5..6])));
    }
    let peer = SocketAddr::from(([127, 0, 0, 1], PEER_PORT));
    let held = [
        "node-a1", "node-a2", "node-a3", "node-b1", "node-b2", "node-b3",
    ]
    .map(|node| (node, peer));
    test.wait(&digest(1), &held).await;
    let asker = test.zoned("node-c", &Arc::new(Holdings::default()), zone("a"));
    tokio::time::timeout(
        Duration::from_secs(5),
        asker.last_up().wait_for(Option::is_some),
    )
    .await
    .unwrap()
    .unwrap();
    let found = asker.lookups().lookup(&digest(1)).await.unwrap();
    let zones: Vec<(&str, &str)> = found
        .iter()
        .map(|peer| {
            (
                &peer.node[5..6],
                peer.zone.as_ref().map_or("", Zone::as_str),
            )
        })
        .collect();
    let a = ("a", "a");
    let b = ("b", "b");
    assert_eq!(zones, [a, a, a, b, b, b], "{found:?}");
    for agent in agents.into_iter().chain([asker]) {
        agent.stop().await;
    }
}

#[tokio::test]
async fn peer_address_overrides_the_address_found() {
    let test = Test::start(&[]).await;
    let holdings = Arc::new(Holdings::default());
    holdings.add(Source::Content, &digest(1));
    let peer: SocketAddr = "[fd00::7]:9000".parse().unwrap();
    let a = test.agent("node-a", &holdings, Some(peer));
    assert_eq!(a.fixed_peer_address().await, Some(peer));
    test.wait(&digest(1), &[("node-a", peer)]).await;
    a.stop().await;
}

#[tokio::test]
async fn a_client_stopped_before_its_first_stream_fixes_no_peer_address() {
    let test = Test::start(&[]).await;
    // Nothing listens on port 1: no stream opens.
    let config = Config {
        host: "127.0.0.1".to_owned(),
        port: 1,
        peer: None,
        zone: unzoned(),
    };
    let a = Client::spawn(
        config,
        credentials(&test.cluster, &test.dir, "node-a"),
        Arc::new(Holdings::default()),
        mpsc::channel(1).0,
    );
    let fixed = a.fixed_peer_address();
    a.stop().await;
    let fixed = tokio::time::timeout(Duration::from_secs(5), fixed).await;
    assert_eq!(fixed.unwrap(), None);
}

#[tokio::test]
async fn a_load_balancer_answered_by_a_reflector_outside_the_members_is_not_trusted() {
    // The reflector behind the load balancer, cp-2, lists only cp-1.
    let test = Test::start(&["cp-1"]).await;
    let holdings = Arc::new(Holdings::default());
    holdings.add(Source::Content, &digest(1));
    let a = test.agent("node-a", &holdings, None);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(test.lookups(&digest(1)).await, [vec![], vec![]]);
    assert!(matches!(
        a.lookups().lookup(&digest(1)).await,
        Err(LookupError::NoMember)
    ));
    // A lookup that asks nobody is counted apart from the others (D103).
    assert_eq!(
        test.metric("speculaire_lookup_seconds_count{result=\"no_reflector\"}")
            .as_deref(),
        Some("1")
    );
    a.stop().await;
}

#[tokio::test]
async fn a_client_stops_at_once_while_the_load_balancer_hangs() {
    let test = Test::start(&[]).await;
    // A listener that never accepts: the connection opens, and the TLS handshake waits for the dial timeout.
    let hanging = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = hanging.local_addr().unwrap();
    let config = Config {
        host: address.ip().to_string(),
        port: address.port(),
        peer: None,
        zone: unzoned(),
    };
    let a = Client::spawn(
        config,
        credentials(&test.cluster, &test.dir, "node-a"),
        Arc::new(Holdings::default()),
        mpsc::channel(1).0,
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    let start = Instant::now();
    a.stop().await;
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
}

#[tokio::test]
async fn a_stopped_member_is_streamed_to_again_once_it_is_back() {
    let mut test = Test::start(&[]).await;
    let holdings = Arc::new(Holdings::default());
    holdings.add(Source::Content, &digest(1));
    let a = test.agent("node-a", &holdings, None);
    let peer = SocketAddr::from(([127, 0, 0, 1], PEER_PORT));
    test.wait(&digest(1), &[("node-a", peer)]).await;
    // cp-1 stops: lookups go to cp-2, and changes reach it.
    test.reflectors.remove(0).stop().await;
    let connected = "speculaire_reflector_connected{member=\"cp-1\"}";
    let deadline = Instant::now() + Duration::from_secs(5);
    while test.metric(connected).as_deref() != Some("0") {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    holdings.add(Source::Content, &digest(2));
    for _ in 0..10 {
        a.lookups().lookup(&digest(2)).await.unwrap();
    }
    let mut last_up = a.last_up();
    let before = *last_up.borrow_and_update();
    // cp-1 is back on its address: the stream opens again within D33's first window, with a snapshot.
    let listener = TcpListener::bind(test.members[0].address).await.unwrap();
    let credentials = credentials(&test.cluster, &test.dir, "cp-1");
    let back =
        Reflector::spawn(listener, &credentials, Settings::new(test.members.clone())).unwrap();
    test.reflectors.insert(0, back);
    let deadline = Instant::now() + Duration::from_secs(20);
    while test.metric(connected).as_deref() != Some("1") {
        assert!(Instant::now() < deadline, "cp-1 not streamed to again");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    test.wait(&digest(2), &[("node-a", peer)]).await;
    let reconnects = "speculaire_reflector_reconnects_total{member=\"cp-1\"}";
    assert_ne!(test.metric(reconnects).as_deref(), Some("0"));
    // The stream back is the latest up (D134).
    assert!(*last_up.borrow() > before);
    a.stop().await;
}

#[tokio::test]
async fn a_member_the_load_balancer_no_longer_lists_is_no_longer_streamed_to() {
    let mut test = Test::start(&[]).await;
    let holdings = Arc::new(Holdings::default());
    holdings.add(Source::Content, &digest(1));
    let a = test.agent("node-a", &holdings, None);
    let peer = SocketAddr::from(([127, 0, 0, 1], PEER_PORT));
    test.wait(&digest(1), &[("node-a", peer)]).await;
    // Past 5 s, the end of the stream to cp-2 is a drop, which asks `Members` again (D98).
    tokio::time::sleep(Duration::from_secs(6)).await;
    test.reflectors.remove(1).stop().await;
    let listener = TcpListener::bind(test.members[1].address).await.unwrap();
    let credentials = credentials(&test.cluster, &test.dir, "cp-2");
    let alone = Settings::new(vec![test.members[1].clone()]);
    test.reflectors
        .push(Reflector::spawn(listener, &credentials, alone).unwrap());
    let holder = vec![("node-a".to_owned(), peer.to_string())];
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let lookups = test.lookups(&digest(1)).await;
        if lookups == [vec![], holder.clone()] {
            break;
        }
        assert!(Instant::now() < deadline, "{lookups:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    a.stop().await;
}

#[tokio::test]
async fn a_refreshed_list_from_a_node_outside_the_last_list_is_not_taken() {
    let mut test = Test::start(&[]).await;
    let holdings = Arc::new(Holdings::default());
    holdings.add(Source::Content, &digest(1));
    let a = test.agent("node-a", &holdings, None);
    let peer = SocketAddr::from(([127, 0, 0, 1], PEER_PORT));
    test.wait(&digest(1), &[("node-a", peer)]).await;
    // Past 5 s, the end of the stream to cp-2 is a drop, which asks `Members` again (D98).
    tokio::time::sleep(Duration::from_secs(6)).await;
    // A worker's key now answers behind the load balancer, listing itself alone (D334).
    test.reflectors.remove(1).stop().await;
    let listener = TcpListener::bind(test.members[1].address).await.unwrap();
    let worker = Member {
        node: "node-x".to_owned(),
        address: test.members[1].address,
    };
    let credentials = credentials(&test.cluster, &test.dir, "node-x");
    let impostor = Reflector::spawn(listener, &credentials, Settings::new(vec![worker])).unwrap();
    let image = Reference::parse_docker_ref("registry.example/app:1").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        assert_eq!(
            impostor.pushes().prewarm("node-a", &image),
            Err(PushError::NoStream)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The agent still streams to cp-1, of the last list.
    assert_eq!(
        test.reflectors[0].pushes().prewarm("node-a", &image),
        Ok(())
    );
    impostor.stop().await;
    a.stop().await;
}

#[tokio::test]
async fn only_a_member_pushes_and_its_pushes_reach_the_channel() {
    // The load balancer lists cp-2 alone: the agent streams to cp-2, not to cp-1 (D184).
    let test = Test::start(&["cp-2"]).await;
    let (pushes, mut received) = mpsc::channel(4);
    let a = test.client(
        "node-a",
        &Arc::new(Holdings::default()),
        None,
        unzoned(),
        pushes,
    );
    let image = Reference::parse_docker_ref("registry.example/app:1").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while let Err(err) = test.reflectors[1].pushes().prewarm("node-a", &image) {
        assert_eq!(err, PushError::NoStream);
        assert!(Instant::now() < deadline, "no stream to cp-2");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let got = tokio::time::timeout(Duration::from_secs(5), received.recv()).await;
    assert_eq!(
        got.unwrap(),
        Some(Pushed::Push {
            member: "cp-2".to_owned(),
            push: Push::Prewarm(image.clone()),
        })
    );
    assert_eq!(
        test.reflectors[0].pushes().prewarm("node-a", &image),
        Err(PushError::NoStream)
    );
    a.stop().await;
}

/// Stops the reflector behind the load balancer and starts it again listing `members`: the end of its stream makes the
/// agent ask for them (D2).
async fn relist(test: &mut Test, members: Vec<Member>) {
    test.reflectors.remove(1).stop().await;
    let listener = TcpListener::bind(test.members[1].address).await.unwrap();
    let credentials = credentials(&test.cluster, &test.dir, "cp-2");
    let reflector = Reflector::spawn(listener, &credentials, Settings::new(members)).unwrap();
    test.reflectors.push(reflector);
}

#[tokio::test]
async fn a_member_that_leaves_is_handed_over_and_one_that_moves_is_not() {
    let mut test = Test::start(&[]).await;
    let holdings = Arc::new(Holdings::default());
    holdings.add(Source::Content, &digest(1));
    let (pushes, mut received) = mpsc::channel(4);
    let a = test.client("node-a", &holdings, None, unzoned(), pushes);
    let peer = SocketAddr::from(([127, 0, 0, 1], PEER_PORT));
    test.wait(&digest(1), &[("node-a", peer)]).await;
    // cp-1 moves to another address: its pushes go on from there, and nothing says it left.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let moved = Member {
        node: "cp-1".to_owned(),
        address: listener.local_addr().unwrap(),
    };
    test.members[0] = moved;
    let listed = test.members.clone();
    let credentials = credentials(&test.cluster, &test.dir, "cp-1");
    test.reflectors[0] =
        Reflector::spawn(listener, &credentials, Settings::new(listed.clone())).unwrap();
    relist(&mut test, listed).await;
    // Both streams are up again: only the end of one that was makes the agent ask for the members at once.
    test.wait(&digest(1), &[("node-a", peer)]).await;
    let image = Reference::parse_docker_ref("registry.example/app:1").unwrap();
    test.reflectors[0]
        .pushes()
        .prewarm("node-a", &image)
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), received.recv()).await;
    assert_eq!(
        got.unwrap(),
        Some(Pushed::Push {
            member: "cp-1".to_owned(),
            push: Push::Prewarm(image),
        })
    );
    // cp-1 leaves.
    let alone = vec![test.members[1].clone()];
    relist(&mut test, alone).await;
    let got = tokio::time::timeout(Duration::from_secs(15), received.recv()).await;
    assert_eq!(
        got.unwrap(),
        Some(Pushed::Left {
            member: "cp-1".to_owned(),
        })
    );
    a.stop().await;
}
