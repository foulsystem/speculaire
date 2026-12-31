// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The suites' own pods: one container that sleeps, on the node a test picks.

use crate::{Cluster, Failure};

impl Cluster {
    /// Creates `pod` in `namespace` on `node`, one container of `image` that sleeps an hour and ends at once when the
    /// pod is deleted. `extra` are further flags of `kubectl run`, where the last of a repeated flag holds.
    ///
    /// # Errors
    ///
    /// When `kubectl` fails, as when the pod exists.
    pub fn run_pod(
        &self,
        node: &str,
        namespace: &str,
        pod: &str,
        image: &str,
        extra: &[&str],
    ) -> Result<(), Failure> {
        let overrides = format!(
            r#"--overrides={{"spec":{{"nodeName":"{node}","terminationGracePeriodSeconds":0}}}}"#
        );
        let run = [
            "run",
            pod,
            "--namespace",
            namespace,
            "--image",
            image,
            "--image-pull-policy=IfNotPresent",
            "--restart=Never",
            &overrides,
        ];
        self.kubectl(&[&run, extra, &["--command", "--", "sleep", "3600"]].concat())
            .map(drop)
    }

    /// Waits until `pod` in `namespace` is ready, at most 120 s.
    ///
    /// # Errors
    ///
    /// When it is not by then, or `kubectl` fails.
    pub fn pod_ready(&self, namespace: &str, pod: &str) -> Result<(), Failure> {
        self.kubectl(&[
            "wait",
            "--namespace",
            namespace,
            "--for=condition=Ready",
            &format!("pod/{pod}"),
            "--timeout=120s",
        ])
        .map(drop)
    }
}
