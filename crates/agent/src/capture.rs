// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A tracing subscriber that the tests read back: what the agent logs and audits.

use tracing::Level;

use crate::log::AUDIT_TARGET;

/// What a test's subscriber writes.
#[derive(Clone, Default)]
pub(crate) struct Capture(speculaire_log_capture::Capture);

impl Capture {
    /// Makes a subscriber writing the audit events as JSON here this thread's default, until the guard drops.
    pub(crate) fn install(&self) -> tracing::subscriber::DefaultGuard {
        speculaire_log_capture::install(
            tracing_subscriber::fmt()
                .json()
                .with_max_level(Level::INFO)
                .with_writer(self.0.clone())
                .finish(),
        )
    }

    /// The fields of each audit event written.
    pub(crate) fn events(&self) -> Vec<serde_json::Map<String, serde_json::Value>> {
        self.written(|event| event["target"] == AUDIT_TARGET)
    }

    /// The fields of each warning written.
    pub(crate) fn warnings(&self) -> Vec<serde_json::Map<String, serde_json::Value>> {
        self.at("WARN")
    }

    /// The fields of each event written at `level`, such as `"ERROR"`.
    pub(crate) fn at(&self, level: &str) -> Vec<serde_json::Map<String, serde_json::Value>> {
        self.written(|event| event["level"] == level)
    }

    /// The fields of each event written that `kept` keeps.
    fn written(
        &self,
        kept: impl Fn(&serde_json::Value) -> bool,
    ) -> Vec<serde_json::Map<String, serde_json::Value>> {
        self.0
            .text()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("a JSON event"))
            .filter(|event| kept(event))
            .map(|mut event| match event["fields"].take() {
                serde_json::Value::Object(fields) => fields,
                other => panic!("the fields are no object: {other}"),
            })
            .collect()
    }
}
