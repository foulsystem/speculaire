//! A pod without a pull secret cannot run, through the mirror, a private image another pod pulled with one (D298).
//!
//! The private registry wants a login that no node holds: only the pull secret of `team-a`'s pods. A, the first
//! worker, pulls its image for `team-a`. Then `team-b`'s pods, without a secret, ask for it by digest on A, where the
//! kubelet pulls again to check the pod's credentials (`KubeletEnsureSecretPulledImages`), and by tag on B, the second
//! worker, whose peers hold the tag (D123). Each fails; `team-a`'s pod on B still runs. `tags.rs` holds that peers still
//! resolve a tag the node could pull itself.
#![expect(
    clippy::unwrap_used,
    reason = "the helpers of a test fail it by panicking"
)]

use std::time::{Duration, Instant};

use e2e::registry::{self, Access, PASSWORD, Registry, USER};
use e2e::{Cluster, Runtime, TEST_IMAGE};

/// The private registry, on plain HTTP: its name is the pull secret's server.
const HOST: &str = "tenant.e2e.test";
/// The namespace whose pods have the pull secret, and the one whose pods have none.
const TEAM_A: &str = "speculaire-e2e-team-a";
const TEAM_B: &str = "speculaire-e2e-team-b";
const CLOSED: &str = r#"speculaire_mirror_clearances_total{result="closed"}"#;

/// The private registry and the namespaces, on the two workers; [`Drop`] removes them and the nodes' copies.
struct Tenants {
    cluster: Cluster,
    a: String,
    b: String,
    image: String,
    _seed: Registry,
    _registry: Registry,
}

impl Tenants {
    fn new() -> Self {
        let cluster = Cluster::from_env();
        let (a, b) = (cluster.first_worker(), cluster.second_worker());
        let seed = Registry::start("tenant-seed.e2e.test", &Access::Open, None).unwrap();
        seed.copy_in(TEST_IMAGE, "app/web:1").unwrap();
        // An image of its own, which no node holds before `team-a` pulls it: one that holds the test image would hold
        // its manifest, and A's mirror would check it, closed, during that pull.
        seed.regctl(&format!(
            "regctl image mod --replace --label dev.speculaire.e2e.image=private {}/app/web:1 >/dev/null",
            seed.address()
        ))
        .unwrap();
        let registry = Registry::start(
            HOST,
            &Access::Basic(&registry::htpasswd().unwrap()),
            Some(&seed),
        )
        .unwrap();
        let tenants = Self {
            cluster,
            a,
            b,
            image: format!("{HOST}/app/web:1"),
            _seed: seed,
            _registry: registry,
        };
        let (path, text) = tenants.registry_config();
        for node in [&tenants.a, &tenants.b] {
            tenants.sh(
                node,
                &format!("mkdir -p \"$(dirname {path})\" && printf '%s' '{text}' >{path}"),
            );
            tenants.cluster.configure(node).unwrap();
            tenants.cluster.reload_agent(node).unwrap();
            tenants.cluster.wait_ready(node).unwrap();
        }
        for namespace in [TEAM_A, TEAM_B] {
            // A run that failed may have left it.
            tenants.kubectl(&[
                "delete",
                "namespace",
                namespace,
                "--ignore-not-found",
                "--wait=true",
            ]);
            tenants.kubectl(&["create", "namespace", namespace]);
        }
        tenants.kubectl(&[
            "create",
            "secret",
            "docker-registry",
            "regcred",
            "--namespace",
            TEAM_A,
            &format!("--docker-server={HOST}"),
            &format!("--docker-username={USER}"),
            &format!("--docker-password={PASSWORD}"),
        ]);
        tenants
    }

    /// The file that names [`HOST`] in the runtime's config, and its text.
    fn registry_config(&self) -> (&'static str, String) {
        match self.cluster.runtime() {
            Runtime::Containerd => (
                "/etc/containerd/certs.d/tenant.e2e.test/hosts.toml",
                format!(
                    "server = \"http://{HOST}\"\n\n[host.\"http://{HOST}\"]\n  capabilities = [\"pull\", \"resolve\"]\n"
                ),
            ),
            Runtime::Crio => (
                "/etc/containers/registries.conf.d/50-e2e-tenant.conf",
                format!(
                    "[[registry]]\nprefix = \"{HOST}\"\nlocation = \"{HOST}\"\ninsecure = true\n"
                ),
            ),
        }
    }

    fn sh(&self, node: &str, script: &str) -> String {
        self.cluster.sh(node, script).unwrap()
    }

    fn kubectl(&self, args: &[&str]) -> String {
        self.cluster.kubectl(args).unwrap()
    }

    fn closed(&self, node: &str) -> f64 {
        self.cluster
            .metrics(node)
            .unwrap()
            .get(CLOSED)
            .unwrap_or(0.0)
    }

    /// Starts `pod` of `image` in `namespace` on `node`, with the pull secret in [`TEAM_A`].
    fn run(&self, namespace: &str, pod: &str, node: &str, image: &str) {
        let secrets = if namespace == TEAM_A {
            r#","imagePullSecrets":[{"name":"regcred"}]"#
        } else {
            ""
        };
        self.kubectl(&[
            "run",
            pod,
            "--namespace",
            namespace,
            "--image",
            image,
            "--image-pull-policy=IfNotPresent",
            "--restart=Never",
            &format!(
                r#"--overrides={{"spec":{{"nodeName":"{node}","terminationGracePeriodSeconds":0{secrets}}}}}"#
            ),
            "--command",
            "--",
            "sleep",
            "3600",
        ]);
    }

    fn ready(&self, namespace: &str, pod: &str) {
        self.kubectl(&[
            "wait",
            "--namespace",
            namespace,
            "--for=condition=Ready",
            &format!("pod/{pod}"),
            "--timeout=120s",
        ]);
    }

    /// Waits until `pod` fails to pull and `node`'s mirror has refused a manifest it holds or its peers do, more than
    /// `closed` times; the pod never runs.
    fn denied(&self, namespace: &str, pod: &str, node: &str, closed: f64) {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let state = self.kubectl(&[
                "get",
                "pod",
                "--namespace",
                namespace,
                pod,
                "--output",
                "jsonpath={.status.phase} {.status.containerStatuses[0].state.waiting.reason}",
            ]);
            assert!(!state.starts_with("Running"), "{pod} runs: {state}");
            let failed = state.ends_with(" ErrImagePull") || state.ends_with(" ImagePullBackOff");
            if failed && self.closed(node) > closed {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{pod}: {state}, {} refusals on {node}",
                self.closed(node) - closed
            );
            std::thread::sleep(Duration::from_secs(1));
        }
    }
}

impl Drop for Tenants {
    fn drop(&mut self) {
        for namespace in [TEAM_A, TEAM_B] {
            let _ = self.cluster.kubectl(&[
                "delete",
                "namespace",
                namespace,
                "--wait=true",
                "--timeout=120s",
            ]);
        }
        let (path, _) = self.registry_config();
        for node in [&self.a, &self.b] {
            // By name: `crictl images <name>` lists every image on containerd, which ignores the filter (v2.3.8
            // `internal/cri/server/images/image_list.go:26-28`), and removing them all strands the running
            // containers' image names, which the gate on containerd 2.3 then cannot identify.
            let _ = self.cluster.exec(
                node,
                &[
                    "sh",
                    "-c",
                    &format!("crictl rmi {} >/dev/null 2>&1; rm -f {path}", self.image),
                ],
            );
            let _ = self.cluster.configure(node);
            // Discovery fails on the registry just removed: `unit.rs` reads the journal.
            let _ = self.cluster.restart_with_empty_logs(node);
            if !std::thread::panicking() {
                self.cluster.wait_ready(node).unwrap();
            }
        }
    }
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn a_pod_without_the_pull_secret_runs_no_private_image_through_the_mirror() {
    let tenants = Tenants::new();
    let (a, b) = (tenants.a.clone(), tenants.b.clone());
    tenants.run(TEAM_A, "with-secret", &a, &tenants.image);
    tenants.ready(TEAM_A, "with-secret");
    let digest = tenants.sh(
        &a,
        &format!(
            "crictl inspecti --output go-template --template '{{{{index .status.repoDigests 0}}}}' {}",
            tenants.image
        ),
    );
    let digest = digest.trim();
    assert!(digest.starts_with(HOST), "{digest}");

    // On A, which holds it, by digest: the kubelet pulls again for a pod without credentials, and the mirror passes.
    // On B, by tag: A's tag resolves on B, and the mirror passes. On CRI-O, A's relay passed the pull with the secret
    // to upstream, so neither A's relay nor A's peer API holds the manifest: no mirror has one to refuse.
    let refusals = |node: &str| match tenants.cluster.runtime() {
        Runtime::Containerd => tenants.closed(node),
        Runtime::Crio => f64::NEG_INFINITY,
    };
    let before = refusals(&a);
    tenants.run(TEAM_B, "same-node", &a, digest);
    tenants.denied(TEAM_B, "same-node", &a, before);
    let before = refusals(&b);
    tenants.run(TEAM_B, "other-node", &b, &tenants.image);
    tenants.denied(TEAM_B, "other-node", &b, before);

    // With the secret, B pulls it from upstream.
    tenants.run(TEAM_A, "with-secret-b", &b, &tenants.image);
    tenants.ready(TEAM_A, "with-secret-b");
}
