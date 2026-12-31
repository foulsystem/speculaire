// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The index as `just bench-micro` measures it (D104), behind the `bench` feature: the index is private otherwise.

use std::net::{Ipv4Addr, SocketAddr};

use crate::LOOKUP_PEERS;
use crate::index::Index;
use crate::key::Key;
use crate::proto::LookupResponse;
use crate::server::Limits;
use crate::zone::{Zone, Zones};

/// An index holding a fleet's digests.
#[derive(Debug)]
pub struct Filled {
    index: Index,
    pool: Vec<Key>,
}

impl Filled {
    /// `agents` nodes holding up to `blobs` digests each, drawn with `seed` from a pool of `pool` digests, in turn in
    /// one of `zones` zones or in none when 0; `None` when a node would hold more than the reflector takes, or the pool
    /// is empty.
    #[must_use]
    pub fn new(agents: usize, blobs: usize, pool: usize, zones: usize, seed: u64) -> Option<Self> {
        if pool == 0 {
            return None;
        }
        let pool: Vec<Key> = (0..pool)
            .map(|number| Key::parse(&format!("sha256:{number:064x}")))
            .collect::<Option<_>>()?;
        let mut rng = fastrand::Rng::with_seed(seed);
        let index = Index::default();
        for agent in 0..agents {
            let zone: Option<Zone> = match agent.checked_rem(zones) {
                Some(zone) => Some(format!("zone-{zone}").parse().ok()?),
                None => None,
            };
            let stream = index.join(
                &format!("agent-{agent}"),
                SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
                zone,
            );
            let held: Vec<Key> = std::iter::repeat_with(|| pool[rng.usize(..pool.len())])
                .take(blobs)
                .collect();
            index
                .stage(&stream, &held, Limits::default().digests)
                .ok()?;
            index.commit(&stream).ok()?;
        }
        Some(Self { index, pool })
    }

    /// Looks up the `n`th digest of the pool, cycling, as the reflector answers the first agent per `zones`: how many
    /// holders it gives.
    #[must_use]
    pub fn lookup(&self, n: usize, zones: Zones) -> usize {
        let digest = &self.pool[n % self.pool.len()];
        self.index
            .lookup(digest, "agent-0", LOOKUP_PEERS, zones)
            .len()
    }

    /// The answer the reflector sends to the lookup [`Self::lookup`] makes under `Prefer`.
    #[must_use]
    pub fn answer(&self, n: usize) -> LookupResponse {
        let digest = &self.pool[n % self.pool.len()];
        let holders = self
            .index
            .lookup(digest, "agent-0", LOOKUP_PEERS, Zones::Prefer);
        LookupResponse::of(0, &holders)
    }
}

#[cfg(test)]
mod tests {
    use super::{Filled, Zones};

    #[test]
    fn a_filled_index_answers_its_digests() {
        // 500 draws from 4 digests: every agent holds them all, so every lookup answers its most.
        let filled = Filled::new(20, 500, 4, 0, 1).expect("4 digests are within the limit");
        assert!((0..8).all(|n| filled.lookup(n, Zones::Prefer) == crate::LOOKUP_PEERS));
    }

    #[test]
    fn an_empty_pool_fills_nothing() {
        assert!(Filled::new(1, 0, 0, 0, 1).is_none());
    }
}
