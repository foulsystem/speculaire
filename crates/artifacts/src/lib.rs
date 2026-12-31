// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The artifact store and discovery (D121): the agent finds the artifacts of each image the runtime lists upstream,
//! through the node's registry config, and keeps them in its own content-addressed store. The runtime never pulls
//! them. What is kept is untrusted until verification (M5) checks it.
//!
//! [`follow()`] turns the image list into roots, [`Discovery`] finds a root's artifacts, and [`Store`] keeps them.

pub mod discover;
pub mod follow;
pub mod metrics;
pub mod store;
#[cfg(any(test, feature = "testing"))]
pub mod testing;

pub use discover::{Discovery, Limits, Local};
pub use follow::follow;
pub use store::{Artifact, Kind, Store};
