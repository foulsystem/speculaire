// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Hashing content as it arrives, against the digest that names it (D7), with aws-lc-rs (D88): the mirror and the
//! artifact store hash with it.

use aws_lc_rs::digest::{self, Context};

use crate::reference::{Algorithm, Digest};

/// What has arrived of the content of `expected`, hashed.
#[derive(Clone)]
pub struct Hash {
    context: Context,
    expected: Digest,
}

impl Hash {
    /// A hash of nothing yet.
    #[must_use]
    pub fn new(expected: &Digest) -> Self {
        Self {
            context: Context::new(algorithm(expected.algorithm)),
            expected: expected.clone(),
        }
    }

    /// The digest the content has to hash to.
    #[must_use]
    pub const fn expected(&self) -> &Digest {
        &self.expected
    }

    /// Adds `data` to what has arrived.
    pub fn update(&mut self, data: &[u8]) {
        self.context.update(data);
    }

    /// Whether what has arrived is the content of the digest.
    #[must_use]
    pub fn matches(&self) -> bool {
        Digest::from_hash(
            self.expected.algorithm,
            self.context.clone().finish().as_ref(),
        ) == self.expected
    }
}

fn algorithm(algorithm: Algorithm) -> &'static digest::Algorithm {
    match algorithm {
        Algorithm::Sha256 => &digest::SHA256,
        Algorithm::Sha384 => &digest::SHA384,
        Algorithm::Sha512 => &digest::SHA512,
    }
}

/// The digest of `bytes` under the algorithm `name`.
#[must_use]
pub fn of(name: &str, bytes: &[u8]) -> Option<Digest> {
    Some(of_parts(Algorithm::parse(name)?, &[bytes]))
}

/// The digest of `parts`, one after the other, under `algorithm`.
pub(crate) fn of_parts(algorithm: Algorithm, parts: &[&[u8]]) -> Digest {
    let mut context = Context::new(self::algorithm(algorithm));
    for part in parts {
        context.update(part);
    }
    Digest::from_hash(algorithm, context.finish().as_ref())
}

#[cfg(test)]
mod tests;
