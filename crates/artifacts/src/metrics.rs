// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The artifact metrics of `docs/metrics.md`.

use metrics::{counter, describe_counter, describe_gauge, gauge};

/// `speculaire_artifact_fetches_total`: requests for artifacts, by `source`, `upstream` and `result` (D38, D50).
pub const FETCHES: &str = "speculaire_artifact_fetches_total";
/// `speculaire_artifact_store_bytes`: the size of the artifact store.
pub const STORE_BYTES: &str = "speculaire_artifact_store_bytes";
/// `speculaire_artifact_store_loads_total`: starts that found the artifact store, by `result` (D262).
pub const STORE_LOADS: &str = "speculaire_artifact_store_loads_total";

/// The `upstream` label of a registry the registry config has no entry of (D50).
pub const OTHER: &str = "other";

/// Describes the artifact metrics to the recorder.
pub fn describe() {
    describe_counter!(FETCHES, "Requests for artifacts, by source and result");
    describe_gauge!(STORE_BYTES, "The size of the artifact store");
    describe_counter!(
        STORE_LOADS,
        "Starts that found the artifact store, by whether its format was kept or discarded"
    );
}

/// What a start did with the artifact store it found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Load {
    /// The store is of this version's format, or of one it reads.
    Loaded,
    /// The store is of a format this version does not know, from a later one; it was emptied.
    Discarded,
}

/// Counts one start that found the store.
pub(crate) fn store_loaded(load: Load) {
    let result = match load {
        Load::Loaded => "loaded",
        Load::Discarded => "discarded",
    };
    counter!(STORE_LOADS, "result" => result).increment(1);
}

/// What one request for an artifact came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The registry, or a peer, gave what was asked.
    Ok,
    /// The registry has no such thing; no peer gave it.
    NotFound,
    /// The content is not what its digest says.
    DigestMismatch,
    /// The registry answered 429 (D38).
    RateLimited,
    /// Anything else: no answer, another status, a body too large.
    Error,
}

impl Outcome {
    fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::NotFound => "not_found",
            Self::DigestMismatch => "digest_mismatch",
            Self::RateLimited => "rate_limited",
            Self::Error => "error",
        }
    }
}

/// Counts one request to the upstream labelled `upstream`.
pub(crate) fn fetched(upstream: &str, result: Outcome) {
    counter!(
        FETCHES,
        "source" => "upstream",
        "upstream" => upstream.to_owned(),
        "result" => result.label(),
    )
    .increment(1);
}

/// Counts one manifest or blob asked of peers (D126).
pub(crate) fn fetched_from_peers(result: Outcome) {
    counter!(
        FETCHES,
        "source" => "peer",
        "upstream" => "",
        "result" => result.label(),
    )
    .increment(1);
}

pub(crate) fn store_bytes(bytes: u64) {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a gauge is a float; a store below 2^53 bytes is exact"
    )]
    gauge!(STORE_BYTES).set(bytes as f64);
}

#[cfg(test)]
mod tests;
