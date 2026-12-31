// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The agent: its config, logs, metrics, status listener and systemd notifications; `apps/speculaire` parses arguments and calls [`run`].

mod cache;
#[cfg(test)]
mod capture;
pub mod config;
mod followed;
pub mod gate;
pub mod hook;
mod identity;
mod kube;
mod listen;
pub mod log;
pub mod node;
mod open_files;
mod panics;
mod prewarm;
pub mod profile;
mod pulls;
mod refetch;
mod serve;
mod state;
pub mod status;
mod systemd;
pub mod telemetry;
pub mod trust;
pub mod verify;
pub mod zone;

pub use serve::run;
