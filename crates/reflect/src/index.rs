// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which agents hold which digests: soft state, as the agents' streams announce it (D2).
//!
//! Each node and each digest gets a small integer, so that a digest's holders and a node's digests are roaring
//! bitmaps: D2 sizes 20 million pairs this way. A digest is a `Key`, parsed with its message, and a snapshot
//! not yet ended is a bitmap of digest numbers too (D104).

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher as _, RandomState};
use std::net::SocketAddr;
use std::sync::{Arc, PoisonError};

use hashbrown::HashTable;
use roaring::RoaringBitmap;

use crate::key::Key;
use crate::metrics::IndexSeries;
use crate::sync::{Mutex, MutexGuard};
use crate::zone::{Zone, Zones};

/// The index, shared by every stream and lookup.
#[derive(Debug, Default)]
pub(crate) struct Index {
    inner: Mutex<Inner>,
    series: IndexSeries,
}

/// One `Announce` stream's hold on its node's entry: a later stream for the node takes it over.
#[derive(Debug)]
pub(crate) struct Stream {
    node: Arc<str>,
    id: u64,
}

/// Why a change to the index was not made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// A later stream of the same node took the entry over.
    Superseded,
    /// The node would hold more digests than the limit.
    Limit,
}

/// An agent another may fetch from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Holder {
    pub(crate) node: Arc<str>,
    /// `ip:port`, as an answer writes it.
    pub(crate) peer: Arc<str>,
    pub(crate) zone: Option<Zone>,
}

#[derive(Debug, Default)]
struct Inner {
    /// The last stream number given.
    streams: u64,
    nodes: HashMap<Arc<str>, u32>,
    /// By node number; `None` is free for the next node.
    agents: Vec<Option<Agent>>,
    free_agents: Vec<u32>,
    /// The digest numbers, found by the key of their `holders` entry: the key is held once.
    digests: HashTable<u32>,
    hasher: RandomState,
    /// By digest number; `None` is free for the next digest.
    holders: Vec<Option<Holders>>,
    free_holders: Vec<u32>,
    pairs: u64,
    /// The zone numbers, the zone-less agents' included (D221).
    zones: HashMap<Option<Zone>, u32>,
    /// By zone number; `None` is free for the next zone.
    zoned: Vec<Option<Zoned>>,
    free_zones: Vec<u32>,
}

#[derive(Debug)]
struct Agent {
    node: Arc<str>,
    /// `ip:port` as text: written once per stream, not once per answer.
    peer: Arc<str>,
    /// The number of its zone, as the stream's `Hello` said (D219).
    zone: u32,
    stream: u64,
    digests: RoaringBitmap,
    /// The chunks of a snapshot not yet ended.
    staged: RoaringBitmap,
}

#[derive(Debug)]
struct Holders {
    key: Key,
    nodes: RoaringBitmap,
    /// How many nodes stage the digest: its number stays its own while one does.
    staging: u32,
}

/// A zone the index numbers.
#[derive(Debug)]
struct Zoned {
    zone: Option<Zone>,
    /// How many nodes are in it.
    nodes: u32,
}

impl Index {
    /// Opens a stream for `node` in `zone`, whose peer API is at `peer`: it takes over the node's entry and empties it.
    pub(crate) fn join(&self, node: &str, peer: SocketAddr, zone: Option<Zone>) -> Stream {
        let peer = Arc::from(peer.to_string());
        let mut inner = self.lock();
        inner.streams += 1;
        let id = inner.streams;
        let existing = inner.nodes.get(node).copied();
        if let Some(slot) = existing {
            inner.empty(slot);
            inner.exit(slot);
        }
        let zone = inner.enter(zone);
        let node = if let Some(slot) = existing {
            let agent = inner.agent(slot);
            agent.peer = peer;
            agent.zone = zone;
            agent.stream = id;
            Arc::clone(&agent.node)
        } else {
            let name: Arc<str> = Arc::from(node);
            let agent = Agent {
                node: Arc::clone(&name),
                peer,
                zone,
                stream: id,
                digests: RoaringBitmap::new(),
                staged: RoaringBitmap::new(),
            };
            let inner = &mut *inner;
            let slot = allocate(&mut inner.agents, &mut inner.free_agents, agent);
            inner.nodes.insert(Arc::clone(&name), slot);
            name
        };
        inner.publish(&self.series);
        Stream { node, id }
    }

    /// Adds a chunk of a snapshot to what the stream's node stages, if it then stages at most `limit` digests.
    pub(crate) fn stage(
        &self,
        stream: &Stream,
        digests: &[Key],
        limit: usize,
    ) -> Result<(), Refused> {
        let mut inner = self.lock();
        let slot = inner.owned(stream)?;
        for &key in digests {
            let number = inner.number(key);
            if inner.agent(slot).staged.insert(number) {
                inner.holders_of(number).staging += 1;
            }
        }
        if usize::try_from(inner.agent(slot).staged.len()).map_or(true, |staged| staged > limit) {
            return Err(Refused::Limit);
        }
        Ok(())
    }

    /// Replaces what the stream's node holds with what it staged, a whole snapshot.
    pub(crate) fn commit(&self, stream: &Stream) -> Result<(), Refused> {
        let mut inner = self.lock();
        let slot = inner.owned(stream)?;
        let agent = inner.agent(slot);
        let held = std::mem::take(&mut agent.staged);
        let was = std::mem::take(&mut agent.digests);
        let (gone, fresh) = (&was - &held, &held - &was);
        for number in &held {
            inner.holders_of(number).staging -= 1;
        }
        for number in &fresh {
            inner.holders_of(number).add(slot);
        }
        for number in &gone {
            inner.unhold(slot, number);
        }
        inner.pairs += fresh.len();
        inner.agent(slot).digests = fitted(&held);
        inner.publish(&self.series);
        Ok(())
    }

    /// Removes `removed`, then adds `added`, to what the stream's node holds, if it then holds at most `limit` digests.
    pub(crate) fn apply(
        &self,
        stream: &Stream,
        added: &[Key],
        removed: &[Key],
        limit: usize,
    ) -> Result<(), Refused> {
        let mut inner = self.lock();
        let slot = inner.owned(stream)?;
        // The limit is counted without a copy of the node's digests: the fit below is the one copy of a delta (D202).
        let gone: HashSet<u32> = removed.iter().filter_map(|key| inner.find(key)).collect();
        let added_numbers: HashSet<(&Key, Option<u32>)> =
            added.iter().map(|key| (key, inner.find(key))).collect();
        let digests = &inner.agent(slot).digests;
        let gone_held = gone
            .iter()
            .filter(|&&number| digests.contains(number))
            .count();
        let fresh = added_numbers
            .iter()
            .filter(|(_, number)| {
                number.is_none_or(|number| gone.contains(&number) || !digests.contains(number))
            })
            .count();
        if usize::try_from(digests.len()).map_or(true, |held| held - gone_held + fresh > limit) {
            return Err(Refused::Limit);
        }
        for key in removed {
            if let Some(number) = inner.find(key) {
                inner.release(slot, number);
            }
        }
        for &key in added {
            inner.hold(slot, key);
        }
        let agent = inner.agent(slot);
        agent.digests = fitted(&agent.digests);
        inner.publish(&self.series);
        Ok(())
    }

    /// Ends the stream: if it still holds its node's entry, the node and all it held leave the index.
    pub(crate) fn leave(&self, stream: &Stream) {
        let mut inner = self.lock();
        let Ok(slot) = inner.owned(stream) else {
            return;
        };
        inner.empty(slot);
        inner.exit(slot);
        inner.nodes.remove(&stream.node);
        inner.agents[at(slot)] = None;
        inner.free_agents.push(slot);
        inner.publish(&self.series);
    }

    /// Empties the index at once, for a stopping reflector: the streams' ends then find nothing to remove (D104).
    pub(crate) fn close(&self) {
        let closed = {
            let mut inner = self.lock();
            // Keeping the stream count keeps every later stream's number new.
            let streams = inner.streams;
            let closed = std::mem::take(&mut *inner);
            inner.streams = streams;
            inner.publish(&self.series);
            closed
        };
        // Freeing the entries takes a while: outside the lock.
        drop(closed);
    }

    /// Up to `limit` holders of `digest`, never `asking`: those in its zone from a random one on, then under `Prefer`
    /// the others from a random one on. Lookups spread over the holders of each zone (D97, D221).
    pub(crate) fn lookup(
        &self,
        digest: &Key,
        asking: &str,
        limit: usize,
        zones: Zones,
    ) -> Vec<Holder> {
        let inner = self.lock();
        let Some(holders) = inner
            .find(digest)
            .and_then(|number| inner.holders[at(number)].as_ref())
            // A digest only staged has none.
            .filter(|holders| !holders.nodes.is_empty())
        else {
            return Vec::new();
        };
        let asking = inner.nodes.get(asking).copied();
        // An asker without a stream is in no zone.
        let zone = match asking.and_then(|slot| inner.agents[at(slot)].as_ref()) {
            Some(agent) => Some(agent.zone),
            None => inner.zones.get(&None).copied(),
        };
        let mut found = Vec::with_capacity(limit);
        inner.walk(&holders.nodes, (zone, true), asking, limit, &mut found);
        if zones == Zones::Prefer {
            inner.walk(&holders.nodes, (zone, false), asking, limit, &mut found);
        }
        found
    }

    /// Whether `node`'s stream announced every digest of `keys` (D185).
    pub(crate) fn holds(&self, node: &str, keys: &[Key]) -> bool {
        let inner = self.lock();
        let Some(agent) = inner
            .nodes
            .get(node)
            .and_then(|&slot| inner.agents[at(slot)].as_ref())
        else {
            return false;
        };
        keys.iter().all(|key| {
            inner
                .find(key)
                .is_some_and(|number| agent.digests.contains(number))
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // The index holds no invariant a panic can break halfway that a later stream cannot repair.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Inner {
    /// The node number of the entry `stream` holds.
    fn owned(&self, stream: &Stream) -> Result<u32, Refused> {
        self.nodes
            .get(&stream.node)
            .copied()
            .filter(|&slot| {
                self.agents[at(slot)]
                    .as_ref()
                    .is_some_and(|agent| agent.stream == stream.id)
            })
            .ok_or(Refused::Superseded)
    }

    fn agent(&mut self, slot: u32) -> &mut Agent {
        self.agents[at(slot)]
            .as_mut()
            .expect("a node number of the map has an agent")
    }

    /// Marks `slot` as a holder of `digest`, numbering the digest if new.
    fn hold(&mut self, slot: u32, key: Key) {
        let number = self.number(key);
        if self.agent(slot).digests.insert(number) {
            self.holders_of(number).add(slot);
            self.pairs += 1;
        }
    }

    /// The number of the digest `key`, numbering it if new: a new digest has no holders until the caller adds or stages
    /// one.
    fn number(&mut self, key: Key) -> u32 {
        if let Some(number) = self.find(&key) {
            return number;
        }
        let holders = Holders {
            key,
            nodes: RoaringBitmap::new(),
            staging: 0,
        };
        let number = allocate(&mut self.holders, &mut self.free_holders, holders);
        let Self {
            digests,
            holders,
            hasher,
            ..
        } = self;
        digests.insert_unique(hasher.hash_one(key), number, |&n| {
            hasher.hash_one(key_of(holders, n))
        });
        number
    }

    /// The number of the digest `key`, if a node holds or stages it.
    fn find(&self, key: &Key) -> Option<u32> {
        self.digests
            .find(self.hasher.hash_one(key), |&n| {
                key_of(&self.holders, n) == key
            })
            .copied()
    }

    /// Removes digest `number` from what `slot` holds.
    fn release(&mut self, slot: u32, number: u32) {
        if self.agent(slot).digests.remove(number) {
            self.unhold(slot, number);
        }
    }

    /// Removes `slot` from the holders of digest `number`.
    fn unhold(&mut self, slot: u32, number: u32) {
        self.pairs -= 1;
        self.holders_of(number).nodes.remove(slot);
        self.forget_unused(number);
    }

    /// Forgets digest `number` when no node holds or stages it.
    fn forget_unused(&mut self, number: u32) {
        let holders = self.holders_of(number);
        if holders.nodes.is_empty()
            && holders.staging == 0
            && let Some(holders) = self.holders[at(number)].take()
        {
            let hash = self.hasher.hash_one(holders.key);
            if let Ok(entry) = self.digests.find_entry(hash, |&n| n == number) {
                entry.remove();
            }
            self.free_holders.push(number);
        }
    }

    /// Removes all `slot` holds and stages.
    fn empty(&mut self, slot: u32) {
        let agent = self.agent(slot);
        let (held, staged) = (
            std::mem::take(&mut agent.digests),
            std::mem::take(&mut agent.staged),
        );
        for number in &held {
            self.unhold(slot, number);
        }
        for number in &staged {
            self.holders_of(number).staging -= 1;
            self.forget_unused(number);
        }
    }

    fn holders_of(&mut self, number: u32) -> &mut Holders {
        self.holders[at(number)]
            .as_mut()
            .expect("a digest number an agent holds or stages has holders")
    }

    /// Adds to `found`, up to `limit`, the holders among `nodes` in zone number `zone` or, when not `inside`, out of
    /// it, from a random one on and never `asking`.
    fn walk(
        &self,
        nodes: &RoaringBitmap,
        (zone, inside): (Option<u32>, bool),
        asking: Option<u32>,
        limit: usize,
        found: &mut Vec<Holder>,
    ) {
        let wanted = limit.saturating_sub(found.len());
        if wanted == 0 {
            return;
        }
        // The agent's zone number, not a bitmap of the zone's nodes: one look instead of a search (D221).
        let on_side = |agent: &Agent| (Some(agent.zone) == zone) == inside;
        let Some(start) = start(nodes, |slot| {
            self.agents[at(slot)].as_ref().is_some_and(on_side)
        }) else {
            return;
        };
        let holders = nodes
            .range(start..)
            .chain(nodes.range(..start))
            .filter(|&slot| Some(slot) != asking)
            .filter_map(|slot| self.agents[at(slot)].as_ref())
            .filter(|agent| on_side(agent))
            .take(wanted)
            .map(|agent| Holder {
                node: Arc::clone(&agent.node),
                peer: Arc::clone(&agent.peer),
                zone: self.zoned[at(agent.zone)]
                    .as_ref()
                    .and_then(|zoned| zoned.zone.clone()),
            });
        found.extend(holders);
    }

    /// Counts one more node in `zone`, numbering the zone if new: its number.
    fn enter(&mut self, zone: Option<Zone>) -> u32 {
        let number = self.zones.get(&zone).copied().unwrap_or_else(|| {
            let zoned = Zoned {
                zone: zone.clone(),
                nodes: 0,
            };
            let number = allocate(&mut self.zoned, &mut self.free_zones, zoned);
            self.zones.insert(zone, number);
            number
        });
        self.zoned_of(number).nodes += 1;
        number
    }

    fn zoned_of(&mut self, number: u32) -> &mut Zoned {
        self.zoned[at(number)]
            .as_mut()
            .expect("an agent's zone number has its nodes")
    }

    /// Takes node `slot` out of its zone, and forgets the zone once it has no node.
    fn exit(&mut self, slot: u32) {
        let number = self.agent(slot).zone;
        let zoned = self.zoned_of(number);
        zoned.nodes -= 1;
        if zoned.nodes == 0
            && let Some(zoned) = self.zoned[at(number)].take()
        {
            self.zones.remove(&zoned.zone);
            self.free_zones.push(number);
        }
    }

    fn publish(&self, series: &IndexSeries) {
        // The zone-less agents are no zone.
        let zones = self.zones.len() - usize::from(self.zones.contains_key(&None));
        series.set(self.nodes.len(), self.digests.len(), self.pairs, zones);
    }
}

/// How many holders a walk's start draws among all, before it counts those on its side: with a side of a third of the
/// holders, 8 draws all miss once in 26 lookups.
const DRAWS: usize = 8;

/// A node among `nodes` on the walk's side, each as likely: where the walk starts.
fn start(nodes: &RoaringBitmap, on_side: impl Fn(u32) -> bool) -> Option<u32> {
    let len = u32::try_from(nodes.len()).ok()?;
    // A node drawn among all is on the side as often as any other on it.
    for _ in 0..DRAWS {
        let slot = nodes.select(fastrand::u32(..len))?;
        if on_side(slot) {
            return Some(slot);
        }
    }
    // A side of few nodes: count them and draw one.
    let side = nodes.iter().filter(|&slot| on_side(slot)).count();
    if side == 0 {
        return None;
    }
    nodes
        .iter()
        .filter(|&slot| on_side(slot))
        .nth(fastrand::usize(..side))
}

impl Holders {
    /// Adds node `slot`. A bitmap's first insert gives it room for four containers of 40 bytes, while one serves every
    /// node number below 65,536: building the first container from bytes sizes the room for one, 120 bytes less a digest.
    fn add(&mut self, slot: u32) {
        if self.nodes.is_empty() {
            self.nodes = RoaringBitmap::from_lsb0_bytes(slot & !7, &[1 << (slot & 7)]);
        } else {
            self.nodes.insert(slot);
        }
    }
}

/// A copy of `bitmap` sized to what it holds: a bitmap grows a container by doubling it, and a node keeps its digests
/// for as long as its stream lasts. At D33's 10k nodes of 2k digests, the slack was 23 MB (D202).
fn fitted(bitmap: &RoaringBitmap) -> RoaringBitmap {
    // Cloning a `Vec` allocates its length only.
    bitmap.clone()
}

/// The key of digest `number`, which the table of digest numbers holds.
fn key_of(holders: &[Option<Holders>], number: u32) -> &Key {
    &holders[at(number)]
        .as_ref()
        .expect("a digest number of the table has holders")
        .key
}

fn at(number: u32) -> usize {
    usize::try_from(number).expect("a u32 fits a usize")
}

/// Puts `value` in a free slot, or a new one; its number.
fn allocate<T>(slots: &mut Vec<Option<T>>, free: &mut Vec<u32>, value: T) -> u32 {
    let number = free.pop().unwrap_or_else(|| {
        slots.push(None);
        u32::try_from(slots.len() - 1).expect("fewer than 2^32 nodes and digests")
    });
    slots[at(number)] = Some(value);
    number
}

#[cfg(test)]
impl Index {
    /// Stages the digests `numbers` spell in two chunks, then commits them.
    fn snapshot(&self, stream: &Stream, numbers: &[u32]) -> Result<(), Refused> {
        let digests: Vec<Key> = numbers.iter().map(|&n| tests::digest(n)).collect();
        let (first, second) = digests.split_at(digests.len() / 2);
        self.stage(stream, first, usize::MAX)?;
        self.stage(stream, second, usize::MAX)?;
        self.commit(stream)
    }

    /// What each node holds, after checking that both directions of the index and its counts agree, and that it numbers
    /// only digests held or staged.
    fn held(&self) -> std::collections::BTreeMap<String, std::collections::BTreeSet<String>> {
        let inner = self.lock();
        let mut held = std::collections::BTreeMap::new();
        let mut pairs = 0;
        for (node, &slot) in &inner.nodes {
            let agent = inner.agents[at(slot)].as_ref().expect("an agent");
            assert_eq!(agent.node, *node);
            let zoned = inner.zoned[at(agent.zone)].as_ref().expect("a zone");
            assert_eq!(inner.zones.get(&zoned.zone), Some(&agent.zone));
            let digests = held
                .entry(node.to_string())
                .or_insert_with(std::collections::BTreeSet::new);
            for number in &agent.digests {
                let holders = inner.holders[at(number)].as_ref().expect("holders");
                assert!(holders.nodes.contains(slot));
                assert_eq!(inner.find(&holders.key), Some(number));
                digests.insert(holders.key.to_string());
                pairs += 1;
            }
        }
        let holding: u64 = inner
            .holders
            .iter()
            .flatten()
            .map(|holders| holders.nodes.len())
            .sum();
        assert_eq!(holding, pairs);
        assert_eq!(inner.pairs, pairs);
        for (number, holders) in inner.holders.iter().enumerate() {
            let Some(holders) = holders else { continue };
            let number = u32::try_from(number).expect("a digest number");
            let staging = inner
                .agents
                .iter()
                .flatten()
                .filter(|agent| agent.staged.contains(number))
                .count();
            assert_eq!(usize::try_from(holders.staging), Ok(staging));
            assert!(!holders.nodes.is_empty() || staging > 0, "{}", holders.key);
        }
        assert_eq!(inner.digests.len(), inner.holders.iter().flatten().count());
        assert_eq!(inner.nodes.len(), inner.agents.iter().flatten().count());
        for (number, zoned) in inner.zoned.iter().enumerate() {
            let Some(zoned) = zoned else { continue };
            let number = u32::try_from(number).expect("a zone number");
            let nodes = inner
                .agents
                .iter()
                .flatten()
                .filter(|agent| agent.zone == number)
                .count();
            assert!(nodes > 0, "{:?}", zoned.zone);
            assert_eq!(usize::try_from(zoned.nodes), Ok(nodes));
        }
        assert_eq!(inner.zones.len(), inner.zoned.iter().flatten().count());
        held
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    pub(super) fn digest(n: u32) -> Key {
        Key::parse(&format!("sha256:{n:064x}")).unwrap()
    }

    pub(super) fn peer(n: u8) -> SocketAddr {
        SocketAddr::from(([10, 0, 0, n], 7484))
    }

    fn zone(name: &str) -> Zone {
        name.parse().unwrap()
    }

    fn held(pairs: &[(&str, &[u32])]) -> BTreeMap<String, BTreeSet<String>> {
        pairs
            .iter()
            .map(|(node, numbers)| {
                let digests = numbers.iter().map(|&n| digest(n).to_string()).collect();
                ((*node).to_owned(), digests)
            })
            .collect()
    }

    #[test]
    fn a_digests_first_holder_may_have_any_node_number() {
        for first in [0, 3, 7, 8, 13, 65_535, 65_536, u32::MAX] {
            let mut holders = Holders {
                key: digest(1),
                nodes: RoaringBitmap::new(),
                staging: 0,
            };
            holders.add(first);
            holders.add(3);
            let expected = BTreeSet::from([first, 3]);
            assert!(holders.nodes.iter().eq(expected), "first holder {first}");
        }
    }

    #[test]
    fn a_snapshot_replaces_and_a_delta_changes_what_a_node_holds() {
        let index = Index::default();
        let a = index.join("a", peer(1), None);
        index.snapshot(&a, &[1, 2]).unwrap();
        let b = index.join("b", peer(2), None);
        index.snapshot(&b, &[2, 3]).unwrap();
        index.snapshot(&a, &[2, 4]).unwrap();
        assert_eq!(index.held(), held(&[("a", &[2, 4]), ("b", &[2, 3])]));
        index
            .apply(&b, &[digest(5), digest(3)], &[digest(3), digest(2)], 2)
            .unwrap();
        assert_eq!(index.held(), held(&[("a", &[2, 4]), ("b", &[3, 5])]));
        assert_eq!(index.apply(&b, &[digest(6)], &[], 2), Err(Refused::Limit));
        // A held digest removed and added again counts as added.
        assert_eq!(
            index.apply(&b, &[digest(3), digest(6)], &[digest(3)], 2),
            Err(Refused::Limit)
        );
        assert_eq!(index.held(), held(&[("a", &[2, 4]), ("b", &[3, 5])]));
        index.leave(&a);
        assert_eq!(index.held(), held(&[("b", &[3, 5])]));
    }

    #[test]
    fn a_later_stream_empties_the_entry_and_the_earlier_one_changes_nothing() {
        let index = Index::default();
        let first = index.join("a", peer(1), Some(zone("z1")));
        index.snapshot(&first, &[1]).unwrap();
        let second = index.join("a", peer(2), Some(zone("z2")));
        assert_eq!(index.held(), held(&[("a", &[])]));
        index.snapshot(&second, &[2]).unwrap();
        assert_eq!(index.snapshot(&first, &[3]), Err(Refused::Superseded));
        assert_eq!(
            index.apply(&first, &[digest(3)], &[], 9),
            Err(Refused::Superseded)
        );
        index.leave(&first);
        assert_eq!(index.held(), held(&[("a", &[2])]));
        let holders = index.lookup(&digest(2), "b", 8, Zones::Prefer);
        assert_eq!(
            holders,
            [Holder {
                node: Arc::from("a"),
                peer: Arc::from(peer(2).to_string()),
                zone: Some(zone("z2")),
            }]
        );
    }

    #[test]
    fn a_staged_digest_has_no_holder_and_keeps_its_number_until_unstaged() {
        let index = Index::default();
        let a = index.join("a", peer(1), None);
        index.snapshot(&a, &[1, 2]).unwrap();
        let b = index.join("b", peer(2), None);
        index.stage(&b, &[digest(2), digest(3)], 2).unwrap();
        assert_eq!(index.lookup(&digest(3), "c", 8, Zones::Prefer), []);
        // `a` gives digest 2 up while `b` stages it.
        index.snapshot(&a, &[1]).unwrap();
        assert_eq!(index.held(), held(&[("a", &[1]), ("b", &[])]));
        assert_eq!(index.stage(&b, &[digest(4)], 2), Err(Refused::Limit));
        index.leave(&b);
        assert_eq!(index.held(), held(&[("a", &[1])]));
        assert_eq!(index.lock().digests.len(), 1);
        let b = index.join("b", peer(2), None);
        index.stage(&b, &[digest(2)], 2).unwrap();
        index.commit(&b).unwrap();
        assert_eq!(index.held(), held(&[("a", &[1]), ("b", &[2])]));
    }

    #[test]
    fn a_closed_index_is_empty_and_the_earlier_streams_change_nothing() {
        let index = Index::default();
        let a = index.join("a", peer(1), None);
        index.snapshot(&a, &[1, 2]).unwrap();
        index.close();
        assert!(index.held().is_empty());
        let later = index.join("a", peer(2), None);
        index.snapshot(&later, &[3]).unwrap();
        assert_eq!(index.snapshot(&a, &[4]), Err(Refused::Superseded));
        index.leave(&a);
        assert_eq!(index.held(), held(&[("a", &[3])]));
    }

    #[test]
    fn freed_numbers_are_reused() {
        let index = Index::default();
        for round in 0..3 {
            let a = index.join("a", peer(1), None);
            index.snapshot(&a, &[round, round + 1]).unwrap();
            index.leave(&a);
        }
        let inner = index.lock();
        assert_eq!((inner.agents.len(), inner.holders.len()), (1, 2));
    }

    /// Streams of nodes `{prefix}0` to `{prefix}{count - 1}` in `zone`, each holding digest 1.
    fn holding(index: &Index, prefix: &str, count: u8, zone: Option<&str>) -> Vec<Stream> {
        (0..count)
            .map(|n| {
                let stream = index.join(&format!("{prefix}{n}"), peer(n), zone.map(self::zone));
                index.snapshot(&stream, &[1]).unwrap();
                stream
            })
            .collect()
    }

    fn nodes(holders: &[Holder]) -> BTreeSet<&str> {
        holders.iter().map(|holder| &*holder.node).collect()
    }

    #[test]
    fn a_lookup_answers_the_askers_zone_first_and_under_only_alone() {
        let index = Index::default();
        // `a0` asks, and holds the digest too.
        let _a = holding(&index, "a", 4, Some("a"));
        let _b = holding(&index, "b", 10, Some("b"));
        let _none = holding(&index, "n", 5, None);
        let _x = index.join("x", peer(99), None);
        for _ in 0..100 {
            let answer = index.lookup(&digest(1), "a0", 8, Zones::Prefer);
            let (first, rest) = answer.split_at(3);
            assert_eq!(nodes(first), BTreeSet::from(["a1", "a2", "a3"]));
            assert_eq!(rest.len(), 5);
            assert!(rest.iter().all(|holder| holder.zone != Some(zone("a"))));
            let only = index.lookup(&digest(1), "a0", 8, Zones::Only);
            assert_eq!(nodes(&only), BTreeSet::from(["a1", "a2", "a3"]));
            let zoneless = index.lookup(&digest(1), "x", 8, Zones::Only);
            assert_eq!(
                nodes(&zoneless),
                BTreeSet::from(["n0", "n1", "n2", "n3", "n4"])
            );
        }
    }

    #[test]
    fn a_walk_starts_on_its_side_even_when_draws_miss_it() {
        let nodes: RoaringBitmap = (0..1000).collect();
        for _ in 0..20 {
            assert_eq!(start(&nodes, |slot| slot == 500), Some(500));
            assert_eq!(start(&nodes, |_| false), None);
        }
    }

    #[test]
    fn a_lookup_starts_at_each_holder_of_the_askers_zone_as_often() {
        let index = Index::default();
        // The other zone's nodes have the lower numbers: a start drawn among every holder favours `a0`.
        let _b = holding(&index, "b", 200, Some("b"));
        let _a = holding(&index, "a", 100, Some("a"));
        let _asking = index.join("asking", peer(1), Some(zone("a")));
        let mut firsts: HashMap<Arc<str>, u32> = HashMap::new();
        for _ in 0..10_000 {
            let answer = index.lookup(&digest(1), "asking", 8, Zones::Prefer);
            *firsts.entry(Arc::clone(&answer[0].node)).or_default() += 1;
        }
        assert_eq!(firsts.len(), 100, "{firsts:?}");
        assert!(
            firsts.values().all(|n| (50..=150).contains(n)),
            "{firsts:?}"
        );
    }
}

/// Concurrent streams under Shuttle's schedules (D97): `just shuttle`.
#[cfg(all(test, shuttle))]
mod schedules {
    use std::collections::{BTreeMap, BTreeSet};

    use super::tests::{digest, peer};
    use super::*;

    #[test]
    fn concurrent_streams_never_leave_a_pair_of_a_closed_one() {
        shuttle::check_random(
            || {
                let index = Arc::new(Index::default());
                // Two streams of `a` race, one of them closing; `b` closes; `c` stays open.
                let streams = [
                    ("a", 1, false),
                    ("a", 2, true),
                    ("b", 3, false),
                    ("c", 4, true),
                ];
                let threads = streams.map(|(node, n, open)| {
                    let index = Arc::clone(&index);
                    shuttle::thread::spawn(move || {
                        let stream = index.join(node, peer(n), None);
                        let _ = index.snapshot(&stream, &[n.into(), 0]);
                        let _ =
                            index.apply(&stream, &[digest(u32::from(n) + 10)], &[digest(0)], 10);
                        if !open {
                            index.leave(&stream);
                        }
                        (stream, n, open)
                    })
                });
                let ended = threads.map(|thread| thread.join().expect("a stream thread"));
                // A node's entry is its last stream's, while that stream is open: the index numbers streams as
                // they join.
                let mut last: BTreeMap<&str, &(Stream, u8, bool)> = BTreeMap::new();
                for ended in &ended {
                    let node = &*ended.0.node;
                    if last.get(node).is_none_or(|other| other.0.id < ended.0.id) {
                        last.insert(node, ended);
                    }
                }
                let expected: BTreeMap<String, BTreeSet<String>> = last
                    .into_iter()
                    .filter(|(_, (_, _, open))| *open)
                    .map(|(node, (_, n, _))| {
                        let digests = [digest((*n).into()), digest(u32::from(*n) + 10)];
                        (
                            node.to_owned(),
                            digests.map(|digest| digest.to_string()).into(),
                        )
                    })
                    .collect();
                assert_eq!(index.held(), expected);
                for (stream, _, _) in &ended {
                    index.leave(stream);
                }
                assert!(index.held().is_empty());
            },
            2_000,
        );
    }
}
