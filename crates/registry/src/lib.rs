// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The upstream registry client (D17, D88): what the agent asks a registry on behalf of the runtime.
//!
//! An [`Endpoint`](speculaire_runtime::registries::Endpoint) says where a registry is and how to trust it, from the node's registry config (D89). [`Client::send`]
//! asks it for one thing and handles what a registry answers before the body: the Bearer token challenge, Basic
//! credentials and redirects. No header is ever logged, and every credential and token is a `SecretString` (D37).
//! [`Response::refusal`] reads a rate limit (D38).

mod body;
pub mod challenge;
mod client;
mod connect;
pub mod link;
pub mod retry_after;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod token;

pub use body::Body;
pub use client::{Client, Error, HEADER_TIMEOUT, Request, Response};
pub use connect::Stream;
pub use retry_after::Refusal;
