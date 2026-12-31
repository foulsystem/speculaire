// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The queues' lock: std's, or Shuttle's in the tests of `--cfg shuttle`, which then explore the schedules (D163).

#[cfg(not(all(test, shuttle)))]
pub(crate) use std::sync::Mutex;

#[cfg(all(test, shuttle))]
pub(crate) use shuttle::sync::Mutex;
