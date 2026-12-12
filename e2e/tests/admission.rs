//! The chart's admission policy (D260): a pod setting the tolerate annotation outside the release namespace and
//! `kube-system` is refused, with the policy's message; in the release namespace it is admitted.
//!
//! In `DaemonSet` mode only: the unit install ships no policy. Each pod is created with `--dry-run=server`, which runs
//! admission and stores nothing.

use e2e::Cluster;
use e2e::daemonset::NAMESPACE;
use e2e::validator::TOLERATE;

/// The start of the policy's message, as the chart renders it for its default `admissionPolicy.namespaces`.
const MESSAGE: &str = "only pods in the namespaces speculaire, kube-system may set the annotation";

/// Creates, without storing it, a pod in `namespace` carrying [`TOLERATE`].
fn create_tolerating(cluster: &Cluster, namespace: &str) -> Result<String, e2e::Failure> {
    cluster.kubectl(&[
        "run",
        "speculaire-e2e-admission",
        "--namespace",
        namespace,
        "--restart=Never",
        "--image=registry.k8s.io/pause:3.10",
        &format!("--annotations={TOLERATE}=true"),
        "--dry-run=server",
        "--output=name",
    ])
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn the_tolerate_annotation_is_refused_outside_the_allowed_namespaces() {
    let cluster = Cluster::from_env();
    if cluster.has_unit() {
        e2e::skip!("the agent runs as a unit, not from the chart");
    }
    let refused = create_tolerating(&cluster, "default")
        .unwrap_err()
        .to_string();
    assert!(
        refused.contains(MESSAGE),
        "a pod in default with {TOLERATE} was refused, but not by the chart's policy: {refused}"
    );
    create_tolerating(&cluster, NAMESPACE).unwrap();
}
