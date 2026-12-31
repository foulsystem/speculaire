// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The certificates the agent and the runtime use between themselves, and those of peer links (D14, D16).
//!
//! [`mirror`] is the mirror's local CA; [`node`] is the kubelet identity that nodes present to each other.

pub mod mirror;
pub mod node;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
