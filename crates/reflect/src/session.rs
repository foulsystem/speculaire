// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One `Announce` stream, from its `Hello` to its end, which withdraws what it announced (D2).

use std::sync::Arc;

use crate::index::{Index, Refused, Stream};
use crate::message::{Announcement, Delta, Hello, Snapshot};
use crate::metrics::Reason;
use crate::outbox::{Outbox, Streams};
use crate::server::Settings;

/// Why a stream ends early.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Rejection {
    /// The agent broke a rule; the reflector counts it.
    Refused(Reason, String),
    /// A later stream of the same node took over.
    Superseded,
}

/// What a message led to, beyond being taken in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    /// The stream's first snapshot is in the index: the agent's holdings are, from now on, found by lookups.
    Synced,
    /// Send a new snapshot.
    Resync,
}

/// A stream's state: the TLS peer's node, and from its `Hello` on, its entry in the index.
#[derive(Debug)]
pub(crate) struct Session {
    index: Arc<Index>,
    settings: Arc<Settings>,
    streams: Arc<Streams>,
    /// The node of the TLS peer's certificate.
    peer: Arc<str>,
    open: Option<Open>,
}

#[derive(Debug)]
struct Open {
    stream: Stream,
    /// The sequence number of the next delta; `None` until a snapshot ends.
    next: Option<u64>,
    /// Whether a snapshot has ended.
    synced: bool,
    /// What the reflector sends unasked: every protocol version from the floor on takes it (D184, D263).
    outbox: Arc<Outbox>,
}

impl Session {
    pub(crate) const fn new(
        index: Arc<Index>,
        settings: Arc<Settings>,
        streams: Arc<Streams>,
        peer: Arc<str>,
    ) -> Self {
        Self {
            index,
            settings,
            streams,
            peer,
            open: None,
        }
    }

    /// The node of the TLS peer.
    pub(crate) fn node(&self) -> &str {
        &self.peer
    }

    /// What the reflector sends the agent unasked, from its `Hello` on.
    pub(crate) fn outbox(&self) -> Option<&Outbox> {
        self.open.as_ref().map(|open| &*open.outbox)
    }

    /// Takes in one message.
    pub(crate) fn handle(&mut self, message: Announcement) -> Result<Option<Reply>, Rejection> {
        let limit = self.settings.limits.digests;
        match (message, &mut self.open) {
            (Announcement::Hello(hello), None) => {
                self.open = Some(self.hello(&hello)?);
                Ok(None)
            }
            (Announcement::Hello(_), Some(_)) => Err(refused(Reason::Malformed, "a second Hello")),
            (_, None) => Err(refused(Reason::Malformed, "no Hello first")),
            (Announcement::Snapshot(snapshot), Some(open)) => {
                open.snapshot(&self.index, &snapshot, limit)
            }
            (Announcement::Delta(delta), Some(open)) => open.delta(&self.index, &delta, limit),
        }
    }

    fn hello(&self, hello: &Hello) -> Result<Open, Rejection> {
        if hello.node != *self.peer {
            return Err(refused(
                Reason::Identity,
                &format!(
                    "Hello for node {:?} on a link of node {:?}",
                    crate::clip(&hello.node),
                    self.peer
                ),
            ));
        }
        if !self.settings.versions.contains(&hello.version) {
            return Err(refused(
                Reason::Version,
                &format!(
                    "protocol version {} is not in {:?}",
                    hello.version, self.settings.versions
                ),
            ));
        }
        Ok(Open {
            stream: self.index.join(&self.peer, hello.peer, hello.zone.clone()),
            next: None,
            synced: false,
            outbox: self.streams.open(&self.peer, hello.zone.clone()),
        })
    }
}

impl Open {
    fn snapshot(
        &mut self,
        index: &Index,
        snapshot: &Snapshot,
        limit: usize,
    ) -> Result<Option<Reply>, Rejection> {
        index
            .stage(&self.stream, &snapshot.digests, limit)
            .map_err(|refused| rejection(refused, limit))?;
        if !snapshot.last {
            return Ok(None);
        }
        index
            .commit(&self.stream)
            .map_err(|refused| rejection(refused, limit))?;
        self.next = Some(snapshot.seq);
        let first = !std::mem::replace(&mut self.synced, true);
        Ok(first.then_some(Reply::Synced))
    }

    fn delta(
        &mut self,
        index: &Index,
        delta: &Delta,
        limit: usize,
    ) -> Result<Option<Reply>, Rejection> {
        match self.next {
            Some(next) if next == delta.seq => {
                index
                    .apply(&self.stream, &delta.added, &delta.removed, limit)
                    .map_err(|refused| rejection(refused, limit))?;
                self.next = Some(next.wrapping_add(1));
                Ok(None)
            }
            // Deltas after a gap are of no use until the next snapshot: one resync asks for it.
            Some(_) => {
                self.next = None;
                Ok(Some(Reply::Resync))
            }
            None => Ok(None),
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(open) = &self.open {
            self.index.leave(&open.stream);
            self.streams.close(&self.peer, &open.outbox);
        }
    }
}

fn refused(reason: Reason, why: &str) -> Rejection {
    Rejection::Refused(reason, why.to_owned())
}

fn rejection(why: Refused, limit: usize) -> Rejection {
    match why {
        Refused::Superseded => Rejection::Superseded,
        Refused::Limit => refused(Reason::Digests, &format!("more than {limit} digests")),
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;
    use crate::server::{PROTOCOL_VERSION, accepted};

    /// A `Hello` of `version` for `node`, on node `a`'s link to a reflector that speaks `speaks`.
    fn hello(node: &str, speaks: u32, version: u32) -> Result<Option<Reply>, Rejection> {
        let mut settings = Settings::new(Vec::new());
        settings.versions = accepted(speaks);
        let mut session = Session::new(
            Arc::default(),
            Arc::new(settings),
            Arc::default(),
            Arc::from("a"),
        );
        session.handle(Announcement::Hello(Hello {
            version,
            node: node.to_owned(),
            peer: SocketAddr::from(([10, 0, 0, 1], 7481)),
            zone: None,
        }))
    }

    #[test]
    fn a_reflector_of_a_later_protocol_version_accepts_version_2_and_refuses_1() {
        for speaks in PROTOCOL_VERSION..=PROTOCOL_VERSION + 2 {
            assert_eq!(hello("a", speaks, 2), Ok(None), "speaking {speaks}");
            assert!(
                matches!(
                    hello("a", speaks, 1),
                    Err(Rejection::Refused(Reason::Version, _))
                ),
                "speaking {speaks}"
            );
        }
    }

    #[test]
    fn a_hello_for_another_node_quotes_a_clip_of_its_name() {
        let refused = hello(&"b".repeat(1 << 20), PROTOCOL_VERSION, PROTOCOL_VERSION);
        let Err(Rejection::Refused(Reason::Identity, why)) = refused else {
            panic!("{refused:?}");
        };
        assert!(why.len() < 1024, "{} bytes", why.len());
    }
}
