// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What an agent sends, parsed from its protobuf at the boundary (D2, D97, D105).

use std::net::SocketAddr;

use crate::index::Holder;
use crate::key::Key;
use crate::metrics::Reason;
use crate::proto::{self, agent_message};
use crate::zone::{InvalidZone, Zone};

/// One message of an agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// What the agent holds.
    Announcement(Announcement),
    /// Who else holds a digest.
    Lookup(Lookup),
    /// The reflectors, as `reflector.members` lists them.
    Members,
    /// A sign of life, answered with one.
    Ping,
}

/// A digest to look up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    /// The number the answer carries back, chosen by the agent.
    pub id: u64,
    /// The digest.
    pub digest: Key,
}

/// What an agent announces on its connection to a member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Announcement {
    /// The first announcement: who the agent is and where its peers reach it.
    Hello(Hello),
    /// A chunk of every digest the agent holds.
    Snapshot(Snapshot),
    /// A change since the snapshot.
    Delta(Delta),
}

/// The first announcement of a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    /// The protocol version the agent speaks.
    pub version: u32,
    /// The node the agent says it runs on: the reflector refuses any but the TLS peer's.
    pub node: String,
    /// Where its peers reach the agent's peer API.
    pub peer: SocketAddr,
    /// The node's zone; `None` when it has none, or the agent predates zones (D219).
    pub zone: Option<Zone>,
}

/// A chunk of every digest the agent holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// The digests of the chunk.
    pub digests: Vec<Key>,
    /// Whether this chunk ends the snapshot, which then replaces what the reflector held for the agent.
    pub last: bool,
    /// The sequence number of the first [`Delta`] after the snapshot.
    pub seq: u64,
}

/// A change since the snapshot, numbered from its `seq` without gaps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delta {
    /// The sequence number.
    pub seq: u64,
    /// Digests the agent now holds; applied after `removed`.
    pub added: Vec<Key>,
    /// Digests the agent no longer holds.
    pub removed: Vec<Key>,
}

/// Why a message cannot be parsed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// The message holds none of its variants.
    #[error("an empty message")]
    Empty,
    /// The peer address is not `ip:port`.
    #[error("peer address {0:?} is not an IP address with a port")]
    Address(String),
    /// A string is not a digest.
    #[error("{0:?} is not a digest")]
    Digest(String),
    /// The zone is neither empty nor a zone.
    #[error(transparent)]
    Zone(#[from] InvalidZone),
}

impl Malformed {
    /// The reason the reflector counts.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        match self {
            Self::Address(_) => Reason::Address,
            Self::Empty | Self::Digest(_) | Self::Zone(_) => Reason::Malformed,
        }
    }
}

impl TryFrom<proto::AgentMessage> for Request {
    type Error = Malformed;

    fn try_from(message: proto::AgentMessage) -> Result<Self, Malformed> {
        Ok(match message.message.ok_or(Malformed::Empty)? {
            agent_message::Message::Hello(hello) => {
                Self::Announcement(Announcement::Hello(Hello {
                    version: hello.protocol_version,
                    peer: hello
                        .peer_address
                        .parse()
                        .map_err(|_| Malformed::Address(crate::clip(&hello.peer_address)))?,
                    zone: Zone::optional(&hello.zone)?,
                    node: hello.node,
                }))
            }
            agent_message::Message::Snapshot(snapshot) => {
                Self::Announcement(Announcement::Snapshot(Snapshot {
                    digests: digests(snapshot.digests)?,
                    last: snapshot.last,
                    seq: snapshot.seq,
                }))
            }
            agent_message::Message::Delta(delta) => {
                Self::Announcement(Announcement::Delta(Delta {
                    seq: delta.seq,
                    added: digests(delta.added)?,
                    removed: digests(delta.removed)?,
                }))
            }
            agent_message::Message::Lookup(lookup) => Self::Lookup(Lookup {
                id: lookup.id,
                digest: digest(&lookup.digest)?,
            }),
            agent_message::Message::Members(proto::MembersRequest {}) => Self::Members,
            agent_message::Message::Ping(proto::Ping {}) => Self::Ping,
        })
    }
}

impl From<Request> for proto::AgentMessage {
    fn from(request: Request) -> Self {
        let message = match request {
            Request::Announcement(Announcement::Hello(hello)) => {
                agent_message::Message::Hello(proto::Hello {
                    protocol_version: hello.version,
                    node: hello.node,
                    peer_address: hello.peer.to_string(),
                    zone: hello.zone.as_ref().map(Zone::to_string).unwrap_or_default(),
                })
            }
            Request::Announcement(Announcement::Snapshot(snapshot)) => {
                agent_message::Message::Snapshot(proto::Snapshot::of(
                    &snapshot.digests,
                    snapshot.last,
                    snapshot.seq,
                ))
            }
            Request::Announcement(Announcement::Delta(delta)) => agent_message::Message::Delta(
                proto::Delta::of(delta.seq, &delta.added, &delta.removed),
            ),
            Request::Lookup(lookup) => agent_message::Message::Lookup(proto::LookupRequest {
                digest: lookup.digest.text(),
                id: lookup.id,
            }),
            Request::Members => agent_message::Message::Members(proto::MembersRequest {}),
            Request::Ping => agent_message::Message::Ping(proto::Ping {}),
        };
        message.into()
    }
}

impl From<agent_message::Message> for proto::AgentMessage {
    fn from(message: agent_message::Message) -> Self {
        Self {
            message: Some(message),
        }
    }
}

impl proto::Snapshot {
    /// The [`Snapshot`] of `digests`, built from the agent's own slice rather than a copy of it (D107).
    pub(crate) fn of(digests: &[Key], last: bool, seq: u64) -> Self {
        Self {
            digests: texts(digests),
            last,
            seq,
        }
    }
}

impl proto::Delta {
    /// The [`Delta`] numbered `seq` of `added` and `removed`, built from the agent's own slices (D107).
    pub(crate) fn of(seq: u64, added: &[Key], removed: &[Key]) -> Self {
        Self {
            seq,
            added: texts(added),
            removed: texts(removed),
        }
    }
}

impl proto::LookupResponse {
    /// The answer to the lookup numbered `id`: `holders`.
    pub(crate) fn of(id: u64, holders: &[Holder]) -> Self {
        let peers = holders
            .iter()
            .map(|holder| proto::Peer {
                node: holder.node.to_string(),
                address: String::from(&*holder.peer),
                zone: holder
                    .zone
                    .as_ref()
                    .map(Zone::to_string)
                    .unwrap_or_default(),
            })
            .collect();
        Self { peers, id }
    }
}

fn texts(digests: &[Key]) -> Vec<String> {
    digests.iter().map(Key::text).collect()
}

/// A digest an agent sent: `<algorithm>:<encoded>`, with an algorithm the OCI image spec registers.
fn digest(text: &str) -> Result<Key, Malformed> {
    Key::parse(text).ok_or_else(|| Malformed::Digest(crate::clip(text)))
}

/// The digests of a chunk, collected into one allocation: collecting a `Result` would grow the `Vec` as it goes.
fn digests(texts: Vec<String>) -> Result<Vec<Key>, Malformed> {
    let mut keys = Vec::with_capacity(texts.len());
    for text in texts {
        keys.push(digest(&text)?);
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use prost::Message as _;

    use super::*;

    /// The messages of the latest release's `reflect.proto`, as its agents and reflectors read them (D219, D263).
    #[expect(
        dead_code,
        unreachable_pub,
        unnameable_types,
        clippy::pedantic,
        reason = "generated for the whole file, of which the tests read two messages"
    )]
    mod previous {
        include!(concat!(
            env!("OUT_DIR"),
            "/previous/speculaire.reflect.v1.rs"
        ));
    }

    /// A frame an agent sent before zones: `Hello { protocol_version: 2, node: "a", peer_address: "10.0.0.1:7481" }`.
    const RECORDED_HELLO: &[u8] = b"\x00\x00\x00\x16\x0a\x14\x08\x02\x12\x01a\x1a\x0d10.0.0.1:7481";

    const DIGEST: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn message(message: agent_message::Message) -> proto::AgentMessage {
        proto::AgentMessage {
            message: Some(message),
        }
    }

    fn hello(address: &str, zone: &str) -> proto::AgentMessage {
        message(agent_message::Message::Hello(proto::Hello {
            protocol_version: 1,
            node: "a".to_owned(),
            peer_address: address.to_owned(),
            zone: zone.to_owned(),
        }))
    }

    #[test]
    fn a_peer_address_is_an_ip_literal_with_a_port() {
        for address in ["10.0.0.1:7484", "[fd00::1]:7484"] {
            let parsed = Request::try_from(hello(address, "")).unwrap();
            assert_eq!(proto::AgentMessage::from(parsed), hello(address, ""));
        }
        for address in ["10.0.0.1", "node-a:7484", "fd00::1:7484", ""] {
            let refused = Request::try_from(hello(address, "")).unwrap_err();
            assert_eq!(refused.reason(), Reason::Address, "{address}");
        }
    }

    #[test]
    fn a_refusal_quotes_a_clip_of_the_node_s_text() {
        let long = "\u{1}".repeat(1 << 20);
        let lookup = message(agent_message::Message::Lookup(proto::LookupRequest {
            digest: long.clone(),
            id: 0,
        }));
        for message in [hello(&long, ""), hello("10.0.0.1:7484", &long), lookup] {
            let refused = Request::try_from(message).unwrap_err().to_string();
            assert!(refused.len() < 1024, "{} bytes", refused.len());
        }
    }

    #[test]
    fn a_hello_from_before_zones_has_no_zone() {
        let (length, body) = RECORDED_HELLO.split_at(4);
        assert_eq!(length, u32::try_from(body.len()).unwrap().to_be_bytes());
        let parsed = Request::try_from(proto::AgentMessage::decode(body).unwrap()).unwrap();
        assert_eq!(
            parsed,
            Request::Announcement(Announcement::Hello(Hello {
                version: 2,
                node: "a".to_owned(),
                peer: SocketAddr::from(([10, 0, 0, 1], 7481)),
                zone: None,
            }))
        );
    }

    #[test]
    fn a_hello_zone_is_a_zone_or_empty_for_none() {
        let parsed = Request::try_from(hello("10.0.0.1:7484", "eu-west-1a")).unwrap();
        let Request::Announcement(Announcement::Hello(Hello { zone, .. })) = &parsed else {
            panic!("{parsed:?} parsed from a Hello");
        };
        assert_eq!(zone.as_ref().map(Zone::as_str), Some("eu-west-1a"));
        assert_eq!(
            proto::AgentMessage::from(parsed),
            hello("10.0.0.1:7484", "eu-west-1a")
        );
        let refused = Request::try_from(hello("10.0.0.1:7484", "-a")).unwrap_err();
        assert!(matches!(refused, Malformed::Zone(_)), "{refused:?}");
        assert_eq!(refused.reason(), Reason::Malformed);
    }

    /// Each message an agent and a reflector send, built from module `$m`: every field the latest release knows is
    /// set, and a field added since keeps its default.
    macro_rules! sent {
        ($m:ident) => {{
            use $m::agent_message::Message as A;
            use $m::reflector_message::Message as R;
            let digests = || vec![DIGEST.to_owned()];
            let agent = [
                A::Hello($m::Hello {
                    protocol_version: 2,
                    node: "a".to_owned(),
                    peer_address: "10.0.0.1:7481".to_owned(),
                    zone: "eu-west-1a".to_owned(),
                    ..Default::default()
                }),
                A::Snapshot($m::Snapshot {
                    digests: digests(),
                    last: true,
                    seq: 3,
                    ..Default::default()
                }),
                A::Delta($m::Delta {
                    seq: 3,
                    added: digests(),
                    removed: digests(),
                    ..Default::default()
                }),
                A::Lookup($m::LookupRequest {
                    digest: DIGEST.to_owned(),
                    id: 7,
                    ..Default::default()
                }),
                A::Members($m::MembersRequest::default()),
                A::Ping($m::Ping::default()),
            ]
            .map(|message| $m::AgentMessage {
                message: Some(message),
            });
            let reflector = [
                R::Resync($m::Resync::default()),
                R::Prewarm($m::Prewarm {
                    image: "registry.example/image:1".to_owned(),
                    ..Default::default()
                }),
                R::Lookup($m::LookupResponse {
                    peers: vec![$m::Peer {
                        node: "b".to_owned(),
                        address: "10.0.0.2:7481".to_owned(),
                        zone: "eu-west-1b".to_owned(),
                        ..Default::default()
                    }],
                    id: 7,
                    ..Default::default()
                }),
                R::Members($m::MembersResponse {
                    members: vec![$m::Member {
                        node: "control-plane".to_owned(),
                        address: "10.0.0.3:7483".to_owned(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                R::Pong($m::Pong::default()),
                R::Refused($m::Refused {
                    reason: $m::Reason::Version.into(),
                    message: "protocol version 1 is not in 2..=2".to_owned(),
                    ..Default::default()
                }),
                R::PrewarmList($m::PrewarmList {
                    images: vec!["registry.example/image:1".to_owned()],
                    ..Default::default()
                }),
            ]
            .map(|message| $m::ReflectorMessage {
                message: Some(message),
            });
            (agent, reflector)
        }};
    }

    /// `sent` encoded, as `R` decodes it.
    fn read<R: prost::Message + Default>(sent: &impl prost::Message) -> R {
        R::decode(sent.encode_to_vec().as_slice()).unwrap()
    }

    #[test]
    #[expect(
        clippy::needless_update,
        reason = "`sent!` builds both versions' messages with one literal, which leaves a field added since at its default"
    )]
    fn the_latest_release_and_this_one_read_each_others_messages() {
        let (previous_agent, previous_reflector) = sent!(previous);
        let (agent, reflector) = sent!(proto);
        for (previous, current) in previous_agent.iter().zip(&agent) {
            assert_eq!(&read::<proto::AgentMessage>(previous), current);
            assert_eq!(&read::<previous::AgentMessage>(current), previous);
        }
        for (previous, current) in previous_reflector.iter().zip(&reflector) {
            assert_eq!(&read::<proto::ReflectorMessage>(previous), current);
            assert_eq!(&read::<previous::ReflectorMessage>(current), previous);
        }
    }

    #[test]
    fn every_string_of_a_delta_and_a_lookup_is_a_digest() {
        let delta = |removed: &str| {
            message(agent_message::Message::Delta(proto::Delta {
                seq: 3,
                added: vec![DIGEST.to_owned()],
                removed: vec![removed.to_owned()],
            }))
        };
        let digest = Key::parse(DIGEST).unwrap();
        let parsed = Request::try_from(delta(DIGEST)).unwrap();
        assert_eq!(
            parsed,
            Request::Announcement(Announcement::Delta(Delta {
                seq: 3,
                added: vec![digest],
                removed: vec![digest],
            }))
        );
        assert_eq!(proto::AgentMessage::from(parsed), delta(DIGEST));
        let refused = Request::try_from(delta("sha256:short")).unwrap_err();
        assert_eq!(refused, Malformed::Digest("sha256:short".to_owned()));
        assert_eq!(refused.reason(), Reason::Malformed);
        let lookup = |digest: &str| {
            message(agent_message::Message::Lookup(proto::LookupRequest {
                digest: digest.to_owned(),
                id: 9,
            }))
        };
        let parsed = Request::try_from(lookup(DIGEST)).unwrap();
        assert_eq!(parsed, Request::Lookup(Lookup { id: 9, digest }));
        assert_eq!(proto::AgentMessage::from(parsed), lookup(DIGEST));
        let refused = Request::try_from(lookup("latest")).unwrap_err();
        assert_eq!(refused.reason(), Reason::Malformed);
    }

    #[test]
    fn a_message_without_a_variant_is_malformed() {
        let empty = proto::AgentMessage { message: None };
        assert_eq!(Request::try_from(empty), Err(Malformed::Empty));
    }
}
