// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The reflector API's frames (D105): a 4-byte big-endian length, then that many bytes of one protobuf message.

use std::io;
use std::marker::PhantomData;
use std::time::Duration;

use prost::Message;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use zerocopy::IntoBytes as _;
use zerocopy::big_endian::U32;

/// The ALPN protocol of a connection to a reflector: this framing, with the messages of `proto/`.
pub const ALPN: &[u8] = b"speculaire-reflect/1";

/// The size of a frame's message at most (D97).
pub const LIMIT: usize = 4 << 20;

/// The size of a message a reflector reads from an agent at most, 19 times the largest an agent sends (D372).
pub const AGENT_LIMIT: usize = 64 << 10;

/// How often an agent pings each reflector it is connected to.
pub const PING: Duration = Duration::from_secs(30);

/// How long either side reads nothing before it closes the connection: a ping's period, and 10 s for its answer.
pub const SILENCE: Duration = Duration::from_secs(40);

/// The largest buffer a [`Reader`] or a [`Writer`] keeps between frames: a lookup, its answer and a small delta fit,
/// while a `Snapshot` chunk of 25 digests (D104), 1.8 KB, goes through a buffer dropped after it.
const KEEP: usize = 1 << 10;

/// Why a frame could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// The connection failed, or ended inside a frame.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The message is larger than the limit.
    #[error("a message of {size} bytes, over the limit of {limit}")]
    Size {
        /// The message's size.
        size: usize,
        /// The limit it is over.
        limit: usize,
    },
    /// The message does not decode.
    #[error("a message that does not decode: {0}")]
    Decode(#[from] prost::DecodeError),
}

/// Reads the frames of `M` off a connection into one buffer, reused from frame to frame (D107). Its state survives a
/// dropped [`Reader::next`]: it is cancel-safe.
#[derive(Debug)]
pub struct Reader<M> {
    limit: usize,
    state: State,
    /// The current frame's body read so far; kept for the next frame unless it grew over [`KEEP`].
    buffer: Vec<u8>,
    message: PhantomData<fn() -> M>,
}

#[derive(Debug)]
enum State {
    /// The length, `filled` bytes of it read.
    Head { length: U32, filled: usize },
    /// The message, `size` bytes, as many of it read into the buffer as it holds.
    Body { size: usize },
}

impl State {
    const START: Self = Self::Head {
        length: U32::ZERO,
        filled: 0,
    };
}

impl<M: Message + Default> Reader<M> {
    /// A reader that refuses a message of more than `limit` bytes from its length alone.
    #[must_use]
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            state: State::START,
            buffer: Vec::new(),
            message: PhantomData,
        }
    }

    /// The next message; `None` when the connection ends between two frames.
    ///
    /// # Errors
    ///
    /// When reading fails, the connection ends inside a frame, or the message is over the limit or does not decode.
    /// The reader is then of no further use.
    pub async fn next<R: AsyncRead + Unpin>(
        &mut self,
        io: &mut R,
    ) -> Result<Option<M>, FrameError> {
        loop {
            match &mut self.state {
                State::Head { length, filled } => {
                    let bytes = length.as_mut_bytes();
                    let unread = bytes.get_mut(*filled..).unwrap_or_default();
                    let read = io.read(unread).await?;
                    if read == 0 {
                        return if *filled == 0 {
                            Ok(None)
                        } else {
                            Err(io::Error::from(io::ErrorKind::UnexpectedEof).into())
                        };
                    }
                    *filled += read;
                    if *filled == bytes.len() {
                        let size = message_size(*length, self.limit)?;
                        self.buffer.clear();
                        // Exact: the buffer stays the largest frame's size, not the next power of two. Past KEEP it
                        // grows as the body arrives, so a length alone allocates no more than KEEP (D328).
                        self.buffer.reserve_exact(size.min(KEEP));
                        self.state = State::Body { size };
                    }
                }
                State::Body { size } if self.buffer.len() < *size => {
                    let unread = *size - self.buffer.len();
                    if self.buffer.len() == self.buffer.capacity() {
                        // At most doubles what arrived, and ends at the body's size.
                        self.buffer
                            .reserve_exact(unread.min(self.buffer.capacity()));
                    }
                    let limit = u64::try_from(unread).unwrap_or(u64::MAX);
                    let read = (&mut *io).take(limit).read_buf(&mut self.buffer).await?;
                    if read == 0 {
                        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
                    }
                }
                State::Body { .. } => {
                    let message = M::decode(self.buffer.as_slice());
                    self.state = State::START;
                    if self.buffer.capacity() > KEEP {
                        // One outsized frame does not pin its size for the connection's life.
                        self.buffer = Vec::new();
                    }
                    return Ok(Some(message?));
                }
            }
        }
    }
}

/// The size of the message a frame's `length` announces, refused over `limit`.
fn message_size(length: U32, limit: usize) -> Result<usize, FrameError> {
    let size = usize::try_from(length.get()).unwrap_or(usize::MAX);
    if size > limit {
        return Err(FrameError::Size { size, limit });
    }
    Ok(size)
}

/// Writes frames onto a connection from one buffer, reused from frame to frame as [`Reader`]'s is (D107, D330).
#[derive(Debug)]
pub struct Writer {
    limit: usize,
    /// The last frame written; kept for the next unless it grew over [`KEEP`].
    buffer: Vec<u8>,
}

impl Writer {
    /// A writer that refuses a message of more than `limit` bytes.
    #[must_use]
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            buffer: Vec::new(),
        }
    }

    /// Writes `message` as one frame and flushes it.
    ///
    /// # Errors
    ///
    /// When the message is over the limit, or writing fails.
    pub async fn write<M: Message, W: AsyncWrite + Unpin>(
        &mut self,
        io: &mut W,
        message: &M,
    ) -> Result<(), FrameError> {
        let (size, limit) = (message.encoded_len(), self.limit);
        let length = u32::try_from(size)
            .ok()
            .filter(|_| size <= limit)
            .map(U32::new)
            .ok_or(FrameError::Size { size, limit })?;
        self.buffer.clear();
        // Exact, as the reader's: the buffer stays the largest frame's size.
        self.buffer
            .reserve_exact(size.saturating_add(size_of::<U32>()));
        self.buffer.extend_from_slice(length.as_bytes());
        message.encode_raw(&mut self.buffer);
        let written = io.write_all(&self.buffer).await;
        if self.buffer.capacity() > KEEP {
            self.buffer = Vec::new();
        }
        written?;
        io.flush().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::*;
    use crate::proto::{self, agent_message};

    fn ping() -> proto::AgentMessage {
        proto::AgentMessage {
            message: Some(agent_message::Message::Ping(proto::Ping {})),
        }
    }

    /// The frames of `bytes`, read with a limit of `limit`, and how the reading ended.
    fn read(bytes: &[u8], limit: usize) -> (Vec<proto::AgentMessage>, Result<(), FrameError>) {
        read_with(&mut Reader::new(limit), bytes)
    }

    /// The frames of `bytes`, read by `reader`, and how the reading ended.
    fn read_with(
        reader: &mut Reader<proto::AgentMessage>,
        bytes: &[u8],
    ) -> (Vec<proto::AgentMessage>, Result<(), FrameError>) {
        let mut io = bytes;
        let mut messages = Vec::new();
        loop {
            // A slice never waits.
            let Poll::Ready(next) =
                pin!(reader.next(&mut io)).poll(&mut Context::from_waker(Waker::noop()))
            else {
                unreachable!("a slice is always ready");
            };
            match next {
                Ok(Some(message)) => messages.push(message),
                Ok(None) => return (messages, Ok(())),
                Err(err) => return (messages, Err(err)),
            }
        }
    }

    async fn written(message: &proto::AgentMessage, limit: usize) -> Result<Vec<u8>, FrameError> {
        let mut bytes = Vec::new();
        Writer::new(limit).write(&mut bytes, message).await?;
        Ok(bytes)
    }

    #[tokio::test]
    async fn the_write_buffer_is_kept_up_to_keep() {
        let mut writer = Writer::new(LIMIT);
        let mut bytes = Vec::new();
        writer.write(&mut bytes, &lookup_of(500)).await.unwrap();
        writer.write(&mut bytes, &ping()).await.unwrap();
        assert_eq!(writer.buffer.capacity(), 504);
        // With its length, a frame of exactly KEEP bytes.
        writer
            .write(&mut bytes, &lookup_of(KEEP - 4))
            .await
            .unwrap();
        assert_eq!(writer.buffer.capacity(), KEEP);
        writer.write(&mut bytes, &lookup_of(KEEP)).await.unwrap();
        assert_eq!(writer.buffer.capacity(), 0);
        let (messages, end) = read(&bytes, LIMIT);
        end.unwrap();
        assert_eq!(
            messages,
            [lookup_of(500), ping(), lookup_of(KEEP - 4), lookup_of(KEEP)]
        );
    }

    #[tokio::test]
    async fn frames_read_back_as_written_and_the_end_between_frames_is_clean() {
        let lookup = proto::AgentMessage {
            message: Some(agent_message::Message::Lookup(proto::LookupRequest {
                digest: "sha256:00".to_owned(),
                id: 7,
            })),
        };
        let mut bytes = written(&ping(), LIMIT).await.unwrap();
        assert_eq!(bytes, [0, 0, 0, 2, 0x32, 0]);
        bytes.extend(written(&lookup, LIMIT).await.unwrap());
        let (messages, end) = read(&bytes, LIMIT);
        assert_eq!(messages, [ping(), lookup]);
        end.unwrap();
    }

    /// A lookup whose frame's body is `size` bytes.
    fn lookup_of(size: usize) -> proto::AgentMessage {
        // The digest's 2-byte length, and 4 bytes of tags and lengths around it, at the sizes used here.
        let lookup = proto::AgentMessage {
            message: Some(agent_message::Message::Lookup(proto::LookupRequest {
                digest: "0".repeat(size - 6),
                id: 0,
            })),
        };
        assert_eq!(lookup.encoded_len(), size);
        lookup
    }

    #[tokio::test]
    async fn the_buffer_grows_to_the_largest_frame_and_is_dropped_past_keep() {
        let mut reader = Reader::new(LIMIT);
        let mut frames = written(&lookup_of(500), LIMIT).await.unwrap();
        frames.extend(written(&lookup_of(700), LIMIT).await.unwrap());
        frames.extend(written(&ping(), LIMIT).await.unwrap());
        let (messages, end) = read_with(&mut reader, &frames);
        end.unwrap();
        assert_eq!(messages.len(), 3);
        assert_eq!(reader.buffer.capacity(), 700);

        let (_, end) = read_with(
            &mut reader,
            &written(&lookup_of(KEEP), LIMIT).await.unwrap(),
        );
        end.unwrap();
        assert_eq!(reader.buffer.capacity(), KEEP);

        let (messages, end) = read_with(
            &mut reader,
            &written(&lookup_of(KEEP + 1), LIMIT).await.unwrap(),
        );
        end.unwrap();
        assert_eq!(messages, [lookup_of(KEEP + 1)]);
        assert_eq!(reader.buffer.capacity(), 0);
    }

    #[test]
    fn a_frame_cut_short_is_an_unexpected_end() {
        for bytes in [&[0, 0][..], &[0, 0, 0, 2, 0x32]] {
            let (messages, end) = read(bytes, LIMIT);
            assert_eq!(messages, []);
            assert!(
                matches!(end, Err(FrameError::Io(err)) if err.kind() == io::ErrorKind::UnexpectedEof),
                "{bytes:?}"
            );
        }
    }

    #[test]
    fn a_length_alone_allocates_no_more_than_keep() {
        let mut reader = Reader::new(LIMIT);
        let mut bytes = u32::try_from(LIMIT).unwrap().to_be_bytes().to_vec();
        bytes.extend([0; 3]);
        let (_, end) = read_with(&mut reader, &bytes);
        assert!(
            matches!(&end, Err(FrameError::Io(err)) if err.kind() == io::ErrorKind::UnexpectedEof),
            "{end:?}"
        );
        assert!(
            reader.buffer.capacity() <= KEEP,
            "{}",
            reader.buffer.capacity()
        );
    }

    #[tokio::test]
    async fn a_message_over_the_limit_is_refused_by_its_length_alone() {
        // A length of 4 GiB - 1 and no body: refused before any allocation for it.
        let (_, end) = read(&[0xff, 0xff, 0xff, 0xff], LIMIT);
        assert!(
            matches!(
                end,
                Err(FrameError::Size {
                    size: 0xffff_ffff,
                    limit: LIMIT
                })
            ),
            "{end:?}"
        );
        let (messages, end) = read(&[0, 0, 0, 2, 0x32, 0, 0, 0, 0, 3], 2);
        assert_eq!(messages, [ping()]);
        assert!(
            matches!(end, Err(FrameError::Size { size: 3, limit: 2 })),
            "{end:?}"
        );
        assert!(matches!(
            written(&ping(), 1).await,
            Err(FrameError::Size { size: 2, limit: 1 })
        ));
    }

    #[test]
    fn a_body_that_does_not_decode_is_an_error() {
        let (_, end) = read(&[0, 0, 0, 1, 0xff], LIMIT);
        assert!(matches!(end, Err(FrameError::Decode(_))), "{end:?}");
    }
}

/// Kani's proof of the length's decoder (D105, D163): `just kani`.
#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every 4 bytes and every limit, the length reads them big-endian, and a size it yields is within the limit.
    #[kani::proof]
    fn every_length_decodes_within_the_limit() {
        let bytes: [u8; 4] = kani::any();
        let limit: usize = kani::any();
        let claimed = usize::try_from(u32::from_be_bytes(bytes)).expect("a u32 fits in usize");
        match message_size(U32::from_bytes(bytes), limit) {
            Ok(size) => {
                assert!(size <= limit);
                assert_eq!(size, claimed);
            }
            Err(FrameError::Size {
                size,
                limit: refused,
            }) => {
                assert!(size > limit);
                assert_eq!((size, refused), (claimed, limit));
            }
            Err(_) => unreachable!("a length fails only as Size"),
        }
    }
}
