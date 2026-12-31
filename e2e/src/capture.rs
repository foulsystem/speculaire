// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A pull the suites assert, and what a failed one leaves to find its cause (D347): the pulling node's state at the
//! failure, saved beside the leg's journals, which CI uploads when a leg fails.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::Path;

use crate::balancer::PORT;
use crate::upstream::{Digest, fresh};
use crate::{Cluster, Failure, Output, Runtime};

impl Cluster {
    /// Pulls `reference` on `node` with `crictl pull`; a failed pull leaves a [`capture`](Self::capture) holding the
    /// reflectors' holders of `keys`.
    ///
    /// # Errors
    ///
    /// When `docker` cannot start.
    pub fn pull(&self, node: &str, reference: &str, keys: &[Digest]) -> Result<Output, Failure> {
        let pull = self.exec_output(node, &["crictl", "pull", reference])?;
        if !pull.success {
            self.capture(node, &pull, keys);
        }
        Ok(pull)
    }

    /// Saves the state of `node` after its failed `pull`: the node's clock, the runtime's active ingests, the agent's
    /// metrics, and the holders each reflector returns to `node` for each of `keys`, the image's blobs and its tag's
    /// key, those the test knows. A part that cannot be read says why in its place.
    ///
    /// The file is `captures/<node>-<test>-<nanoseconds since the epoch>.txt` in the leg's journals, which
    /// `just e2e-test` names in `SPECULAIRE_E2E_JOURNALS`; without it the capture goes to stderr.
    pub fn capture(&self, node: &str, pull: &Output, keys: &[Digest]) {
        let name = test_name();
        let mut text = format!(
            "{node}, {name}: the pull failed\nstdout: {}\nstderr: {}\n",
            pull.stdout.trim(),
            pull.stderr.trim()
        );
        part(&mut text, "node clock", self.sh(node, "date -u +%FT%T.%NZ"));
        // Before the rest: containerd's next collection may abort an ingest left by the pull (D346).
        let ingests = match self.runtime {
            Runtime::Containerd => self.sh(node, "ctr -n k8s.io content active"),
            Runtime::Crio => Ok("none: CRI-O keeps no partial download between pulls".to_owned()),
        };
        part(&mut text, "active ingests", ingests);
        part(
            &mut text,
            "metrics",
            self.metrics(node).map(|metrics| metrics.0),
        );
        part(&mut text, "lookups", Ok(self.lookup_lines(node, keys)));
        let Some(dir) = &self.journals else {
            eprintln!("{text}");
            return;
        };
        let path = dir
            .join("captures")
            .join(fresh(&format!("{node}-{name}")) + ".txt");
        match save(&path, &text) {
            Ok(()) => eprintln!(
                "e2e: the failed pull on {node} is captured in {}",
                path.display()
            ),
            Err(e) => eprintln!("e2e: {}: {e}\n{text}", path.display()),
        }
    }

    /// One line per reflector and key: the holders the reflector returns to `node`, or why it did not answer.
    fn lookup_lines(&self, node: &str, keys: &[Digest]) -> String {
        let mut lines = String::new();
        for reflector in self.reflectors() {
            let address = match self.family_address(&reflector) {
                Ok(ip) => SocketAddr::new(ip, PORT),
                Err(e) => {
                    let _ = writeln!(lines, "{reflector}: {e}");
                    continue;
                }
            };
            for key in keys {
                let holders = self.lookup(node, address, key).map_or_else(
                    |e| e.to_string(),
                    |holders| {
                        let holders: Vec<String> = holders
                            .iter()
                            .map(|h| format!("{} at {}", h.node, h.address))
                            .collect();
                        format!("[{}]", holders.join(", "))
                    },
                );
                let _ = writeln!(lines, "{reflector} {key}: {holders}");
            }
        }
        lines
    }
}

/// Adds the part `title` to `text`: what was read, or why it was not.
fn part(text: &mut String, title: &str, read: Result<String, Failure>) {
    let read = read.unwrap_or_else(|e| format!("not read: {e}"));
    let _ = write!(text, "\n== {title} ==\n{}\n", read.trim_end());
}

fn save(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, text)
}

/// The running test's name, which libtest gives its thread, or, in a thread the test spawned, the suite's; in
/// characters an artifact's path takes.
fn test_name() -> String {
    let thread = std::thread::current();
    let name = match thread.name() {
        Some(name) if name != "main" => name.to_owned(),
        _ => std::env::current_exe()
            .ok()
            .and_then(|exe| {
                let stem = exe.file_stem()?.to_string_lossy().into_owned();
                // Cargo names a test binary `<suite>-<hash>`.
                Some(
                    stem.rsplit_once('-')
                        .map_or(stem.clone(), |(suite, _)| suite.to_owned()),
                )
            })
            .unwrap_or_else(|| "unnamed".to_owned()),
    };
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}
