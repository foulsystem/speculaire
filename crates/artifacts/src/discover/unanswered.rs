// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The registry hosts that did not answer, and when each was last warned of, shared by every discovery (D207).

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// The least time between two warnings of one host; the failures in between are `info` lines.
const EVERY: Duration = Duration::from_secs(3600);

/// When each host was last warned of, by authority. The lock is never held across an await.
#[derive(Default)]
pub(super) struct Unanswered {
    warned: Mutex<HashMap<String, Instant>>,
}

impl Unanswered {
    /// Whether `host` failing at `now` is a warning: its first failure is, then one an hour at most.
    pub(super) fn warns(&self, host: &str, now: Instant) -> bool {
        let mut warned = self.warned.lock().unwrap_or_else(PoisonError::into_inner);
        if warned
            .get(host)
            .is_some_and(|last| now.saturating_duration_since(*last) < EVERY)
        {
            return false;
        }
        warned.insert(host.to_owned(), now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_warns_first_then_once_an_hour() {
        let unanswered = Unanswered::default();
        let start = Instant::now();
        assert!(unanswered.warns("mirror.svc:5000", start));
        assert!(!unanswered.warns("mirror.svc:5000", start + EVERY - Duration::from_secs(1)));
        assert!(unanswered.warns("mirror.svc:5000", start + EVERY));
        assert!(!unanswered.warns("mirror.svc:5000", start + EVERY));
    }

    #[test]
    fn each_host_warns_on_its_own() {
        let unanswered = Unanswered::default();
        let now = Instant::now();
        assert!(unanswered.warns("mirror.svc:5000", now));
        assert!(unanswered.warns("ghcr.io", now));
    }
}
