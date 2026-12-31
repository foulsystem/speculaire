// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `docs/quickstart.md` as written (D269): its commands, run in order on the cluster of `just e2e-up` with the release
//! of `docs/examples/quickstart-values.yaml`, bring the outputs the page describes.
//!
//! A test binary of its own, in `DaemonSet` mode only: it replaces `just e2e-up`'s release, which no other suite may
//! see, and installs it again at the end. A test without a cluster holds the page's commands to [`STEPS`].
#![expect(
    clippy::unwrap_used,
    reason = "the helpers of a test fail it by panicking"
)]

use std::fmt::Write as _;
use std::process::Command;

use e2e::Cluster;
use e2e::daemonset::RELEASE;

/// The page under test.
const PAGE: &str = include_str!("../../docs/quickstart.md");
/// The values the page downloads.
const VALUES: &str = include_str!("../../docs/examples/quickstart-values.yaml");
/// The cluster name the page gives kind, which prefixes its node names.
const PAGE_CLUSTER: &str = "speculaire";
/// The chart the page installs, followed by `--version` and the chart's version.
const PAGE_CHART: &str = "oci://ghcr.io/spnngl/charts/speculaire --version ";
/// The image of the page's pods, which a node must not hold before the page runs.
const PAGE_IMAGE: &str = "busybox:1.37";
/// The line the script prints after each command block.
const MARK: &str = "@@@ quickstart block done";

/// What the test does with a block of the page.
enum Act {
    /// Nothing: `just e2e-up` made the cluster, from a node image that does what the block does.
    Skip,
    /// Writes [`VALUES`] where the block downloads it.
    Values,
    /// Runs the block.
    Run,
    /// Runs the block, then checks its output.
    Check(fn(&str)),
}

/// The page's command blocks, in order: each block's first line starts with the text, and the test does the act.
const STEPS: [(&str, Act); 16] = [
    ("kind create cluster", Act::Skip),
    ("for node in $(kind get nodes", Act::Skip),
    ("curl -fsSLO", Act::Values),
    ("reflector=$(kubectl get node", Act::Run),
    ("agent() {", Act::Check(ready)),
    ("connected() {", Act::Run),
    ("kubectl run first", Act::Run),
    (
        "status speculaire-worker2 /metrics",
        Act::Check(peer_fetched),
    ),
    ("kubectl logs", Act::Check(audited)),
    ("cat >policy.yaml", Act::Run),
    ("sed 's/mode = \"audit\"/mode = \"enforce\"/'", Act::Run),
    ("kubectl annotate pods", Act::Run),
    ("kubectl run third", Act::Run),
    ("for attempt in $(seq 24)", Act::Check(refused)),
    ("kubectl logs", Act::Check(rejected)),
    ("kind delete cluster", Act::Skip),
];

#[test]
fn the_steps_follow_the_page() {
    let blocks = blocks();
    assert_eq!(blocks.len(), STEPS.len(), "the page's command blocks");
    for (block, (start, _)) in blocks.iter().zip(STEPS) {
        assert!(
            block.starts_with(start),
            "{start:?} does not start:\n{block}"
        );
    }
    assert!(
        PAGE.contains(&format!("--image={PAGE_IMAGE} ")),
        "{PAGE_IMAGE}"
    );
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn the_quickstart_runs_as_written() {
    let cluster = Cluster::from_env();
    if cluster.has_unit() {
        e2e::skip!("the agent runs as a unit, not from the chart");
    }
    let page = Page::on(&cluster);
    let out = page.run();
    let outputs: Vec<&str> = out.split(MARK).collect();
    let ran = STEPS
        .iter()
        .filter(|(_, act)| !matches!(act, Act::Skip | Act::Values));
    assert!(
        outputs.len() > ran.clone().count(),
        "the page stopped:\n{out}"
    );
    for ((start, act), output) in ran.zip(outputs) {
        if let Act::Check(check) = act {
            eprintln!("{start}:{output}");
            check(output);
        }
    }
}

/// Step 3: `/readyz` prints nothing, `200`.
fn ready(output: &str) {
    assert_eq!(output.trim(), "", "readyz");
}

/// Step 4: the second worker received blobs whole from its peers, and served their bytes to its runtime.
fn peer_fetched(output: &str) {
    // The sum of the series whose name and first labels are `prefix`, over their other labels, such as `zone`.
    let count = |prefix: &str| -> f64 {
        output
            .lines()
            .filter(|line| line.starts_with(prefix))
            .map(|line| {
                line.rsplit(' ')
                    .next()
                    .unwrap_or_default()
                    .parse::<f64>()
                    .unwrap()
            })
            .sum()
    };
    assert!(
        count(r#"speculaire_peer_fetches_total{result="ok""#) > 0.0,
        "{output}"
    );
    assert!(
        count(r#"speculaire_mirror_bytes_total{source="peer"}"#) > 0.0,
        "{output}"
    );
}

/// Step 5: the gate let the unmatched busybox start and logged it.
fn audited(output: &str) {
    for field in [r#""mode":"audit""#, r#""result":"unmatched""#] {
        assert!(output.contains(field), "{field}:{output}");
    }
}

/// Step 7: the kubelet reports the gate's refusal.
fn refused(output: &str) {
    assert!(output.contains("rejected: "), "{output}");
}

/// Step 7: the audit event names the policy and the refusal.
fn rejected(output: &str) {
    for field in [
        r#""mode":"enforce""#,
        r#""result":"rejected""#,
        r#""matched_policies":"busybox""#,
    ] {
        assert!(output.contains(field), "{field}:{output}");
    }
}

/// The page's fenced `sh` blocks, in order.
fn blocks() -> Vec<String> {
    let mut blocks = Vec::new();
    let mut block: Option<String> = None;
    for line in PAGE.lines() {
        match (&mut block, line) {
            (None, "```sh") => block = Some(String::new()),
            (Some(_), "```") => blocks.extend(block.take()),
            (Some(text), line) => {
                text.push_str(line);
                text.push('\n');
            }
            (None, _) => {}
        }
    }
    blocks
}

/// The page's release on the cluster, with `just e2e-up`'s uninstalled, until dropped: then the page's pods and release
/// go, and `just e2e-up`'s release is installed again.
struct Page<'a> {
    cluster: &'a Cluster,
    chart: String,
    /// `just e2e-up`'s values, which the install at the end gives again.
    values: String,
    dir: tempfile::TempDir,
}

impl<'a> Page<'a> {
    /// Uninstalls `just e2e-up`'s release, and writes into a directory what the page's commands need on this cluster:
    /// its kubeconfig, and the values of `just e2e-up` that pick the agent's image and the runtime, `e2e.yaml`.
    fn on(cluster: &'a Cluster) -> Self {
        let chart = std::env::var("SPECULAIRE_E2E_CHART").expect(
            "SPECULAIRE_E2E_CHART is unset: run the suites with just e2e <runtime> <version>",
        );
        let values = cluster
            .helm(&["get", "values", RELEASE, "--output", "yaml"])
            .unwrap();
        let json = cluster
            .helm(&["get", "values", RELEASE, "--output", "json"])
            .unwrap();
        let mut image: serde_json::Value = serde_json::from_str(&json).unwrap();
        let fields = image.as_object_mut().expect("the release's values");
        // The page sets the config and the reflectors' nodes.
        fields.remove("config");
        fields.remove("reflector");
        let dir = tempfile::tempdir().unwrap();
        // JSON is YAML.
        std::fs::write(dir.path().join("e2e.yaml"), image.to_string()).unwrap();
        let kubeconfig = cluster
            .kubectl(&["config", "view", "--minify", "--flatten"])
            .unwrap();
        std::fs::write(dir.path().join("kubeconfig"), kubeconfig).unwrap();
        for node in cluster.nodes().unwrap() {
            cluster.scrape(&node.name).unwrap();
        }
        cluster
            .helm(&["uninstall", RELEASE, "--wait", "--timeout", "5m"])
            .unwrap();
        let page = Self {
            cluster,
            chart,
            values,
            dir,
        };
        page.forget_image();
        page
    }

    /// Removes [`PAGE_IMAGE`] from every node, which then pulls it again.
    fn forget_image(&self) {
        let image = format!("docker.io/library/{PAGE_IMAGE}");
        for node in self.cluster.nodes().unwrap() {
            // Absent on a node the page did not reach.
            let _ = self.cluster.exec(&node.name, &["crictl", "rmi", &image]);
        }
    }

    /// Runs the page's blocks in one shell, in order, as a reader would, each followed by [`MARK`], and returns the
    /// output, stderr included, up to the end or the block that failed.
    fn run(&self) -> String {
        let mut script = String::from("set -eo pipefail\nexec 2>&1\n");
        for (index, (block, (_, act))) in blocks().iter().zip(STEPS).enumerate() {
            match act {
                Act::Skip => {}
                Act::Values => {
                    self.write("quickstart-values.yaml", &self.local(VALUES));
                }
                Act::Run | Act::Check(_) => {
                    let name = format!("{index:02}.sh");
                    self.write(&name, &self.local(block));
                    writeln!(script, "source {name}\necho '{MARK}'").unwrap();
                }
            }
        }
        let out = Command::new("bash")
            .args(["-c", &script])
            .current_dir(self.dir.path())
            .env("KUBECONFIG", self.dir.path().join("kubeconfig"))
            .env("SPECULAIRE_E2E_CHART", &self.chart)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// `text` on this cluster: its node names, and the chart under test with `e2e.yaml` in place of the page's.
    fn local(&self, text: &str) -> String {
        let text = text
            .replace(
                &format!("{PAGE_CLUSTER}-control-plane"),
                &self.cluster.control_plane(),
            )
            .replace(
                &format!("{PAGE_CLUSTER}-worker"),
                &self.cluster.first_worker(),
            );
        let mut local = String::new();
        let mut rest = text.as_str();
        while let Some(at) = rest.find(PAGE_CHART) {
            local.push_str(&rest[..at]);
            local.push_str(r#""$SPECULAIRE_E2E_CHART" --values e2e.yaml"#);
            let version = &rest[at + PAGE_CHART.len()..];
            rest = version.trim_start_matches(|c: char| !c.is_whitespace());
        }
        local.push_str(rest);
        local
    }

    /// Writes `text` to the file `name` of the page's directory.
    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.dir.path().join(name), text).unwrap();
    }
}

impl Drop for Page<'_> {
    fn drop(&mut self) {
        let cluster = self.cluster;
        let pods = [
            "delete",
            "pod",
            "first",
            "second",
            "third",
            "--now",
            "--ignore-not-found",
        ];
        let _ = cluster.kubectl(&pods);
        self.forget_image();
        let nodes = cluster.nodes();
        let scraped: Vec<_> = nodes
            .iter()
            .flatten()
            .map(|node| cluster.scrape(&node.name))
            .collect();
        let uninstall = |hooks: &[&str]| {
            Command::new("helm")
                .args([
                    "uninstall",
                    "speculaire",
                    "--namespace",
                    "kube-system",
                    "--wait",
                    "--ignore-not-found",
                ])
                .args(hooks)
                .env("KUBECONFIG", self.dir.path().join("kubeconfig"))
                .status()
                .unwrap()
        };
        let status = uninstall(&[]);
        // After a failed page, whose agents may never have started, the `unconfigure` hook can fail too: the release
        // goes without it, so the next suites get `just e2e-up`'s, whose `configure` runs again.
        if !status.success() && std::thread::panicking() {
            eprintln!("helm uninstall: {status}; again without hooks");
            assert!(
                uninstall(&["--no-hooks"]).success(),
                "helm uninstall --no-hooks"
            );
        } else {
            assert!(status.success(), "helm uninstall: {status}");
        }
        let installed = cluster.install_release(&self.chart, &self.values);
        e2e::cleanup(
            "the release",
            [nodes.map(drop), installed].into_iter().chain(scraped),
        );
    }
}
