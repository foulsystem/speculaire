// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! CRI-O's settings as the agent depends on them, from its inspect API (D54, D64, D86).

use std::time::Duration;

use super::{CriO, Nri, config};
use crate::detect::Runtime;
use crate::settings::{self, Required, Settings, check_version};
use crate::version::Release;
use crate::wiring::{Error, Problem};

/// The oldest CRI-O the agent supports: the oldest CRI-O minor of `docs/support.md` (D86, D266).
pub const MINIMUM: Release = Release::new(1, 36, 0);

/// The key of CRI-O's NRI config that `unconfigure` checks.
const REQUIRED: &str = "`nri_validator_required_plugins` of [crio.nri.default_validator]";

impl CriO {
    /// CRI-O's NRI settings, from its inspect API.
    fn nri(&self) -> Result<Nri, super::Error> {
        Ok(config(&self.socket)?.crio.nri)
    }

    /// The problem of CRI-O's drop-in not being there, if it is not (D66).
    pub(super) fn dropin_missing(&self) -> Option<Problem> {
        let path = self.dropin();
        (!path.exists()).then(|| Problem {
            path,
            message:
                "is missing: CRI-O does not pull through the mirror; run `speculaire configure`"
                    .to_owned(),
        })
    }
}

impl Settings for CriO {
    fn required_plugins(&self) -> Result<Required, Error> {
        Ok(Required {
            runtime: Runtime::CriO.name(),
            key: REQUIRED,
            plugins: self.nri()?.validator.required_plugins,
        })
    }

    fn preflight(&self, wait: Duration) -> Vec<Problem> {
        let (mut problems, _) = check_version(Runtime::CriO, &self.socket, "crio_socket", MINIMUM);
        match self.nri() {
            Ok(nri) => {
                let mut report = |message: &str| {
                    problems.push(Problem {
                        path: self.socket.clone(),
                        message: format!(
                            "{message}: the gate cannot run, and it cannot be turned off (D54, D64); restart CRI-O after the change"
                        ),
                    });
                };
                if !nri.enabled {
                    report("`enable_nri = false` in [crio.nri]: set it to true");
                }
                if nri.disable_connections {
                    report(
                        "`nri_disable_connections = true` in [crio.nri] closes NRI to plugins that start on their own: set it to false",
                    );
                }
                problems.extend(
                    settings::wait(
                        wait,
                        "CRI-O",
                        "nri_plugin_request_timeout",
                        "[crio.nri]",
                        nri.request_timeout,
                    )
                    .map(|message| Problem {
                        path: self.socket.clone(),
                        message,
                    }),
                );
            }
            Err(e) => problems.push(Problem {
                path: self.socket.clone(),
                message: e.to_string(),
            }),
        }
        problems.extend(self.dropin_missing());
        problems
    }
}

#[cfg(test)]
mod tests;
