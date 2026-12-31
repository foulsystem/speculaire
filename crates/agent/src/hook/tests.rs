// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::RawQuery;
use axum::routing::get;
use bytes::Bytes;
use http::StatusCode;
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use speculaire_runtime::registries::Endpoint;

use super::{Api, DaemonSet, Pods, Progress};

const UID: &str = "ds-uid";

fn daemonset(generation: i64, observed: i64, desired: i64, ready: i64) -> Value {
    json!({
        "metadata": {"uid": UID, "generation": generation},
        "spec": {"selector": {"matchLabels": {"app.kubernetes.io/name": "speculaire", "component": "hook"}}},
        "status": {
            "observedGeneration": observed,
            "desiredNumberScheduled": desired,
            "numberReady": ready,
        },
    })
}

fn pod(node: &str, owner: &str, ready: bool, init: &Value) -> Value {
    json!({
        "metadata": {"ownerReferences": [{"uid": owner}]},
        "spec": {"nodeName": node},
        "status": {
            "phase": "Pending",
            "conditions": [{"type": "Ready", "status": if ready { "True" } else { "False" }}],
            "initContainerStatuses": [init],
        },
    })
}

fn progress(daemonset: &Value, pods: &[Value]) -> Progress {
    let daemonset = DaemonSet::parse(daemonset.to_string().as_bytes()).unwrap();
    let pods = Pods::parse(json!({"items": pods}).to_string().as_bytes()).unwrap();
    Progress::of(&daemonset, &pods)
}

fn failed(message: &str) -> Value {
    json!({
        "name": "unconfigure",
        "state": {"waiting": {"reason": "CrashLoopBackOff"}},
        "lastState": {"terminated": {"exitCode": 1, "reason": "Error", "message": message}},
    })
}

#[test]
fn every_pod_ready_is_done() {
    let ready = pod("a", UID, true, &json!({"name": "unconfigure"}));
    assert_eq!(progress(&daemonset(1, 1, 1, 1), &[ready]), Progress::Done);
}

#[test]
fn a_spec_the_controller_has_not_seen_is_not_done() {
    // The counts are those of the previous spec.
    assert!(matches!(
        progress(&daemonset(2, 1, 0, 0), &[]),
        Progress::Waiting { .. }
    ));
}

#[test]
fn a_failed_init_container_names_its_node_and_message() {
    let pods = [
        pod("b", UID, false, &failed("error: the key\nnames speculaire")),
        pod("a", UID, true, &json!({"name": "unconfigure"})),
        pod("c", "other", false, &failed("not ours")),
    ];
    let progress = progress(&daemonset(1, 1, 2, 1), &pods);
    assert_eq!(
        progress.to_string(),
        "b: unconfigure failed: error: the key names speculaire"
    );
}

#[test]
fn a_failure_without_message_gives_its_reason_and_exit_code() {
    let init = json!({
        "name": "unconfigure",
        "state": {"terminated": {"exitCode": 2, "reason": "Error"}},
    });
    let progress = progress(&daemonset(1, 1, 1, 0), &[pod("a", UID, false, &init)]);
    assert_eq!(
        progress,
        Progress::Failed(vec![
            "a: unconfigure failed: Error (exit code 2)".to_owned()
        ])
    );
}

#[test]
fn a_waiting_pod_names_what_it_waits_on() {
    let init = json!({"name": "unconfigure", "state": {"waiting": {"reason": "PodInitializing"}}});
    let mut unscheduled = pod("", UID, false, &json!({}));
    unscheduled["spec"] = json!({});
    let pods = [pod("a", UID, false, &init), unscheduled];
    assert_eq!(
        progress(&daemonset(1, 1, 2, 0), &pods).to_string(),
        "0 of 2 pods ready; waiting on (unscheduled): Pending; a: unconfigure PodInitializing"
    );
}

#[test]
fn a_ready_pod_is_not_waited_on_though_a_run_before_failed() {
    let pods = [
        pod("a", UID, true, &failed("refused, then fixed")),
        pod("b", UID, false, &json!({})),
    ];
    assert_eq!(
        progress(&daemonset(1, 1, 2, 1), &pods).to_string(),
        "1 of 2 pods ready; waiting on b: Pending"
    );
}

#[test]
fn an_init_container_that_failed_then_succeeded_is_waited_on() {
    let init = json!({
        "name": "unconfigure",
        "state": {"terminated": {"exitCode": 0, "reason": "Completed"}},
        "lastState": {"terminated": {"exitCode": 1, "reason": "Error", "message": "refused, then fixed"}},
    });
    assert!(matches!(
        progress(&daemonset(1, 1, 1, 0), &[pod("a", UID, false, &init)]),
        Progress::Waiting { .. }
    ));
}

#[test]
fn what_is_not_an_object_is_refused() {
    assert!(DaemonSet::parse(b"[]").is_err());
    assert!(Pods::parse(b"{}").is_err());
}

/// The query of the `DaemonSet`'s pods.
const PODS: &str =
    "limit=500&labelSelector=app%2Ekubernetes%2Eio%2Fname%3Dspeculaire%2Ccomponent%3Dhook";

/// An API server answering `daemonsets` in turn, the last one again once done, and `pods` to every list of the
/// `DaemonSet`'s pods, at an endpoint without TLS.
async fn server(daemonsets: &[Value], pods: Value) -> Api {
    paged(daemonsets, HashMap::from([(PODS.to_owned(), pods)])).await
}

/// [`server`], answering each list of pods with the page of `pages` its query names.
async fn paged(daemonsets: &[Value], pages: HashMap<String, Value>) -> Api {
    let daemonsets: Arc<[String]> = daemonsets.iter().map(Value::to_string).collect();
    let asked = Arc::new(AtomicUsize::new(0));
    let pages = Arc::new(pages);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route(
            "/apis/apps/v1/namespaces/speculaire/daemonsets/hook",
            get(move || async move {
                let n = asked.fetch_add(1, Ordering::Relaxed);
                daemonsets[n.min(daemonsets.len() - 1)].clone()
            }),
        )
        .route(
            "/api/v1/namespaces/speculaire/pods",
            get(move |RawQuery(query): RawQuery| async move {
                let page = query.and_then(|query| pages.get(&query));
                page.map(Value::to_string).ok_or(StatusCode::BAD_REQUEST)
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await });
    let endpoint = Endpoint {
        root: String::new(),
        ..Endpoint::new(false, address.to_string())
    };
    Api::new(
        endpoint,
        &SecretString::from("token"),
        "speculaire".to_owned(),
    )
}

#[tokio::test]
async fn the_wait_ends_when_every_pod_is_ready() {
    let api = server(&[daemonset(1, 1, 0, 0)], json!({"items": []})).await;
    let mut out = Vec::new();
    api.wait(&["hook".to_owned()], Duration::from_secs(5), &mut out)
        .await
        .unwrap();
    assert_eq!(out, b"hook: every pod is ready\n");
}

#[tokio::test]
async fn the_wait_follows_the_pods_until_every_one_is_ready() {
    let answers = [daemonset(1, 1, 1, 0), daemonset(1, 1, 1, 1)];
    let api = server(&answers, json!({"items": []})).await;
    let mut out = Vec::new();
    api.wait(&["hook".to_owned()], Duration::from_secs(5), &mut out)
        .await
        .unwrap();
    assert_eq!(out, b"hook: 0 of 1 pods ready\nhook: every pod is ready\n");
}

#[tokio::test]
async fn the_wait_fails_at_the_first_failure() {
    let pods = json!({"items": [pod("b", UID, false, &failed("refused"))]});
    let api = server(&[daemonset(1, 1, 1, 0)], pods).await;
    let mut out = Vec::new();
    let error = api
        .wait(&["hook".to_owned()], Duration::from_secs(5), &mut out)
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "hook: b: unconfigure failed: refused");
    assert_eq!(out, b"", "the failure is the error alone");
}

#[tokio::test]
async fn a_failure_on_a_later_page_is_named() {
    let ready = pod("a", UID, true, &json!({"name": "unconfigure"}));
    let pages = HashMap::from([
        (
            PODS.to_owned(),
            json!({"metadata": {"continue": "next="}, "items": [ready]}),
        ),
        (
            format!("{PODS}&continue=next%3D"),
            json!({"metadata": {}, "items": [pod("b", UID, false, &failed("refused"))]}),
        ),
    ]);
    let api = paged(&[daemonset(1, 1, 2, 1)], pages).await;
    let error = api
        .wait(&["hook".to_owned()], Duration::ZERO, &mut Vec::new())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "hook: b: unconfigure failed: refused");
}

#[tokio::test]
async fn the_wait_ends_at_the_timeout() {
    let api = server(&[daemonset(1, 1, 1, 0)], json!({"items": []})).await;
    let error = api
        .wait(&["hook".to_owned()], Duration::ZERO, &mut Vec::new())
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "not ready within 0 s: hook: 0 of 1 pods ready"
    );
}

#[tokio::test]
async fn an_unknown_daemonset_is_waited_on_with_the_server_s_reason() {
    let api = server(&[daemonset(1, 1, 1, 0)], json!({"items": []})).await;
    let error = api
        .wait(&["missing".to_owned()], Duration::ZERO, &mut Vec::new())
        .await
        .unwrap_err();
    assert!(error.to_string().contains("404 Not Found"), "{error}");
}

/// The API server is asked at its root over HTTPS, trusting the cluster CA alone.
#[test]
fn in_a_pod_the_api_is_asked_as_its_service_account_in_its_namespace() {
    let account = tempfile::tempdir().unwrap();
    for (file, content) in [
        ("token", "secret\n"),
        ("namespace", "speculaire\n"),
        ("ca.crt", "cluster CA"),
    ] {
        std::fs::write(account.path().join(file), content).unwrap();
    }
    let env = |name: &str| match name {
        "KUBERNETES_SERVICE_HOST" => Some("10.96.0.1".to_owned()),
        "KUBERNETES_SERVICE_PORT" => Some("443".to_owned()),
        _ => None,
    };
    let api = Api::in_pod(env, account.path()).unwrap();
    assert_eq!(api.namespace, "speculaire");
    assert!(api.endpoint.https);
    assert_eq!(api.endpoint.authority, "10.96.0.1:443");
    assert_eq!(api.endpoint.root, "");
    assert_eq!(api.endpoint.tls.roots, [Bytes::from_static(b"cluster CA")]);
    let [(name, value)] = &api.endpoint.headers[..] else {
        panic!("one header");
    };
    assert_eq!(
        (name.as_str(), value.expose_secret()),
        ("Authorization", "Bearer secret")
    );
}

#[test]
fn out_of_a_pod_the_api_names_what_is_missing() {
    let account = tempfile::tempdir().unwrap();
    let error = Api::in_pod(|_| None, account.path()).err().unwrap();
    assert_eq!(
        error.to_string(),
        "KUBERNETES_SERVICE_HOST is not set: not in a pod"
    );
    let error = Api::in_pod(|_| Some("1".to_owned()), account.path())
        .err()
        .unwrap();
    assert!(error.to_string().ends_with("/token"), "{error}");
}
