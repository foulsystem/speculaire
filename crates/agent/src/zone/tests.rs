// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use http::StatusCode;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde_json::{Value, json};
use speculaire_pki::testing::{Cluster, der};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::time::Instant;

use super::*;
use crate::capture::Capture;
use crate::identity::tests::Files;

/// A `Node` named `a` with `labels`, as the API server answers it.
fn node(labels: &Value) -> String {
    json!({"kind": "Node", "apiVersion": "v1", "metadata": {"name": "a", "labels": labels}})
        .to_string()
}

fn zone(text: &str) -> Zone {
    text.parse().unwrap()
}

/// The first line of a request the fake API server took, and the certificate its client presented.
#[derive(Debug)]
struct Seen {
    line: String,
    client: CertificateDer<'static>,
}

/// An API server at 127.0.0.1 with a certificate `issuer` gives, asking for a client certificate the CA of `cluster`
/// gives, answering `answers` in turn and the last one again once done; returns its authority and what it saw.
async fn server(
    issuer: &Cluster,
    cluster: &Cluster,
    answers: Vec<(u16, String)>,
) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(der(cluster.ca())).unwrap();
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let pem = issuer.issue(&params);
    let chain = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap();
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = listener.local_addr().unwrap().to_string();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let saw = Arc::clone(&seen);
    tokio::spawn(async move {
        let mut answered = 0;
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let client = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
            let mut head = Vec::new();
            let mut buf = [0; 1024];
            while !head.windows(4).any(|end| end == b"\r\n\r\n") {
                let n = tls.read(&mut buf).await.unwrap();
                assert_ne!(n, 0, "the request ended before its head");
                head.extend_from_slice(&buf[..n]);
            }
            let line = String::from_utf8_lossy(&head)
                .lines()
                .next()
                .unwrap()
                .to_owned();
            saw.lock().unwrap().push(Seen { line, client });
            let (status, body) = &answers[answered.min(answers.len() - 1)];
            answered += 1;
            let response = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            tls.write_all(response.as_bytes()).await.unwrap();
            let _ = tls.shutdown().await;
        }
    });
    (authority, seen)
}

/// The API server at `authority`, as the node of `files`.
fn api(files: &Files, authority: String) -> Api {
    Api {
        service: Some(authority),
        kubeconfig: PathBuf::new(),
        certificate: files.current(),
        ca: files.ca(),
    }
}

#[tokio::test]
async fn the_node_reads_its_own_node_with_the_kubelet_certificate_trusting_the_cluster_ca() {
    let mut files = Files::new();
    let pem = files.cluster.kubelet("a");
    files.rotate(&pem);
    let labels = json!({LABEL: "eu-west-1a"});
    let (authority, seen) =
        server(&files.cluster, &files.cluster, vec![(200, node(&labels))]).await;
    let Reading::Found(found) = api(&files, authority.clone()).read("a").await else {
        panic!("a zone");
    };
    assert_eq!(found, zone("eu-west-1a"));
    // On the host, the API server is the one of kubelet's kubeconfig, below its path.
    let dir = tempfile::tempdir().unwrap();
    let kubeconfig = dir.path().join("kubelet.conf");
    let text = format!("clusters:\n- cluster:\n    server: https://{authority}/k8s/\n");
    std::fs::write(&kubeconfig, text).unwrap();
    let host = Api {
        service: None,
        kubeconfig,
        ..api(&files, authority)
    };
    assert!(matches!(host.read("a").await, Reading::Found(_)));
    {
        let seen = seen.lock().unwrap();
        let lines: Vec<_> = seen.iter().map(|seen| seen.line.as_str()).collect();
        assert_eq!(
            lines,
            [
                "GET /api/v1/nodes/a?resourceVersion=0 HTTP/1.1",
                "GET /k8s/api/v1/nodes/a?resourceVersion=0 HTTP/1.1"
            ]
        );
        assert_eq!(seen[0].client, der(&pem));
    }
    // A server whose certificate another CA gave is not the API server.
    let other = Cluster::new("other");
    let (authority, _) = server(&other, &files.cluster, vec![(200, node(&labels))]).await;
    let reading = api(&files, authority).read("a").await;
    assert!(matches!(reading, Reading::Failed(_)), "{reading:?}");
}

#[tokio::test]
async fn an_ml_dsa_kubelet_certificate_reads_the_node_over_tls_1_3() {
    let mut files = Files::new();
    let pem = files.cluster.issue_with(
        &speculaire_pki::testing::kubelet("a"),
        &rcgen::PKCS_ML_DSA_65,
    );
    files.rotate(&pem);
    // The API server offers TLS 1.2 and 1.3, as Go's defaults do; ML-DSA is defined for TLS 1.3 only.
    let (authority, seen) = server(
        &files.cluster,
        &files.cluster,
        vec![(200, node(&json!({LABEL: "z"})))],
    )
    .await;
    let reading = api(&files, authority).read("a").await;
    assert!(matches!(reading, Reading::Found(_)), "{reading:?}");
    assert_eq!(seen.lock().unwrap()[0].client, der(&pem));
}

#[tokio::test]
async fn after_kubelet_rotates_its_certificate_the_next_read_presents_the_new_one() {
    let mut files = Files::new();
    let first = files.cluster.kubelet("a");
    files.rotate(&first);
    let (authority, seen) = server(
        &files.cluster,
        &files.cluster,
        vec![(200, node(&json!({})))],
    )
    .await;
    let api = api(&files, authority);
    assert!(matches!(api.read("a").await, Reading::Absent));
    let second = files.cluster.kubelet("a");
    files.rotate(&second);
    assert!(matches!(api.read("a").await, Reading::Absent));
    let clients: Vec<_> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|seen| seen.client.clone())
        .collect();
    assert_eq!(clients, [der(&first), der(&second)]);
}

#[tokio::test]
async fn a_name_that_is_not_a_node_s_is_never_asked() {
    let files = Files::new();
    let reading = api(&files, "127.0.0.1:9".to_owned()).read("a/b?c").await;
    let Reading::Failed(e) = reading else {
        panic!("{reading:?}");
    };
    assert_eq!(e.to_string(), "\"a/b?c\" is not a node name");
}

#[test]
fn the_answer_names_the_zone_none_or_why_not() {
    let read =
        |status: u16, body: &str| reading(StatusCode::from_u16(status).unwrap(), body.as_bytes());
    assert!(
        matches!(read(200, &node(&json!({LABEL: "z"}))), Reading::Found(found) if found == zone("z"))
    );
    assert!(matches!(
        read(200, &node(&json!({LABEL: ""}))),
        Reading::Absent
    ));
    assert!(matches!(
        read(200, &node(&json!({"other": "z"}))),
        Reading::Absent
    ));
    assert!(matches!(read(200, &node(&Value::Null)), Reading::Absent));
    assert!(matches!(
        read(200, &node(&json!({LABEL: "a b"}))),
        Reading::Failed(_)
    ));
    assert!(matches!(read(200, "[]"), Reading::Failed(_)));
    assert!(matches!(read(403, "forbidden"), Reading::Denied(reason) if reason == "forbidden"));
    assert!(matches!(read(404, "{}"), Reading::Failed(_)));
}

#[test]
fn kubeadm_s_kubelet_conf_names_the_api_server_and_a_pod_s_environment_wins() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kubelet.conf");
    // kubeadm v1.37.3 `cmd/kubeadm/app/util/kubeconfig/kubeconfig.go:34-62`, then `kubeletfinalize.go:86-110`.
    std::fs::write(&path, include_bytes!("kubelet.conf")).unwrap();
    let identity = config::parse("").unwrap().0.identity;
    let host = Api::new(|_| None, path.clone(), &identity);
    assert_eq!(
        host.server().unwrap(),
        ("speculaire-control-plane:6443".to_owned(), String::new())
    );
    let env = |name: &str| match name {
        "KUBERNETES_SERVICE_HOST" => Some("fd00::1".to_owned()),
        "KUBERNETES_SERVICE_PORT" => Some("443".to_owned()),
        _ => None,
    };
    let pod = Api::new(env, path, &identity);
    assert_eq!(
        pod.server().unwrap(),
        ("[fd00::1]:443".to_owned(), String::new())
    );
    let none = Api::new(|_| None, dir.path().join("absent"), &identity);
    assert!(
        none.server()
            .unwrap_err()
            .to_string()
            .starts_with("no API server")
    );
}

#[test]
fn a_kubeconfig_server_is_an_https_url_to_a_host() {
    let server = |url: &str| {
        kubeconfig_server(format!("clusters:\n- cluster:\n    server: {url}\n").as_bytes())
            .map_err(|e| e.to_string())
    };
    assert_eq!(server("https://a"), Ok(("a:443".to_owned(), String::new())));
    assert_eq!(
        server("https://[fd00::1]:6443/k8s/"),
        Ok(("[fd00::1]:6443".to_owned(), "/k8s".to_owned()))
    );
    for refused in ["http://a:1", "https://u@a:1", "https://a:1/?q", "a:1"] {
        assert!(server(refused).is_err(), "{refused}");
    }
    assert!(kubeconfig_server(b"clusters: []").is_err());
    assert!(kubeconfig_server(b"- not: a kubeconfig").is_err());
}

/// An API server in memory: it answers `answers` in turn, the last one again once done, and notes when each read
/// began.
struct Script {
    answers: Mutex<VecDeque<(u16, String)>>,
    reads: Mutex<Vec<Instant>>,
}

impl Script {
    fn new(answers: &[(u16, String)]) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.iter().cloned().collect()),
            reads: Mutex::new(Vec::new()),
        })
    }

    fn reads(&self) -> Vec<Instant> {
        self.reads.lock().unwrap().clone()
    }
}

impl Read for Arc<Script> {
    fn read(&self, node: &str) -> impl Future<Output = Reading> + Send {
        assert_eq!(node, "a");
        self.reads.lock().unwrap().push(Instant::now());
        let mut answers = self.answers.lock().unwrap();
        let (status, body) = if answers.len() > 1 {
            answers.pop_front().unwrap()
        } else {
            answers[0].clone()
        };
        std::future::ready(reading(
            StatusCode::from_u16(status).unwrap(),
            body.as_bytes(),
        ))
    }
}

#[tokio::test(start_paused = true)]
async fn a_node_without_the_label_is_read_again_a_minute_later_and_never_once_it_has_one() {
    let script = Script::new(&[(200, node(&json!({}))), (200, node(&json!({LABEL: "z"})))]);
    let (_source, sources) = watch::channel(Source::Node(Some("a".to_owned())));
    let (sender, mut zones) = watch::channel(None);
    tokio::spawn(follow(sources, sender, Arc::clone(&script)));
    // A zone that the receivers are not told of never ends the wait: paused, the clock jumps to the timeout.
    tokio::time::timeout(Duration::from_secs(600), zones.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(*zones.borrow(), Some(zone("z")));
    tokio::time::sleep(Duration::from_secs(600)).await;
    let reads = script.reads();
    assert_eq!(reads.len(), 2, "{reads:?}");
    let gap = reads[1] - reads[0];
    assert!(
        (Duration::from_secs(54)..=Duration::from_secs(66)).contains(&gap),
        "{gap:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn auto_waits_for_the_identity_and_keeps_a_named_zone_until_a_read_answers() {
    let answers = [
        (500, "down".to_owned()),
        (403, "forbidden".to_owned()),
        (200, node(&json!({}))),
    ];
    let script = Script::new(&answers);
    let (source, sources) = watch::channel(Source::Fixed(Some(zone("named"))));
    let (sender, zones) = watch::channel(None);
    tokio::spawn(follow(sources, sender, Arc::clone(&script)));
    let tick = |seconds| tokio::time::sleep(Duration::from_secs(seconds));
    tick(1).await;
    assert_eq!(*zones.borrow(), Some(zone("named")));
    source.send_replace(Source::Node(None));
    tick(1).await;
    assert_eq!(script.reads().len(), 0, "no identity, no read");
    source.send_replace(Source::Node(Some("a".to_owned())));
    tick(1).await;
    assert_eq!(script.reads().len(), 1);
    tick(66).await;
    assert_eq!(script.reads().len(), 2);
    assert_eq!(
        *zones.borrow(),
        Some(zone("named")),
        "an error and a refusal are no answer"
    );
    tick(66).await;
    assert_eq!(script.reads().len(), 3);
    assert_eq!(*zones.borrow(), None, "the node has no label");
    source.send_replace(Source::Fixed(None));
    tick(600).await;
    assert_eq!(script.reads().len(), 3, "a fixed zone stops the reads");
}

#[tokio::test(start_paused = true)]
async fn each_reason_for_no_zone_is_logged_once_until_it_changes() {
    let capture = Capture::default();
    let _guard = capture.install();
    let answers = [
        (200, node(&json!({}))),
        (200, node(&json!({}))),
        (200, node(&json!({}))),
        (403, "forbidden".to_owned()),
        (403, "forbidden".to_owned()),
        (403, "forbidden".to_owned()),
        (500, "down".to_owned()),
        (500, "down".to_owned()),
        (500, "down".to_owned()),
        (200, node(&json!({LABEL: "z"}))),
    ];
    let script = Script::new(&answers);
    let (_source, sources) = watch::channel(Source::Node(Some("a".to_owned())));
    let (sender, mut zones) = watch::channel(None);
    tokio::spawn(follow(sources, sender, Arc::clone(&script)));
    tokio::time::timeout(Duration::from_secs(600), zones.changed())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(script.reads().len(), 10);
    let messages = |level| -> Vec<String> {
        capture
            .at(level)
            .iter()
            .map(|fields| fields["message"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(
        messages("INFO"),
        [
            format!("the node has no {LABEL} label: no zone; reading it again every minute"),
            format!("the node's {LABEL} label names its zone"),
        ]
    );
    assert_eq!(messages("ERROR").len(), 1, "{:?}", messages("ERROR"));
    assert_eq!(messages("WARN").len(), 1, "{:?}", messages("WARN"));
}
