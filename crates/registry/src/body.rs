// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A registry's body, which fails when the registry goes silent.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use hyper::body::{Frame, Incoming};
use tokio::time::{Instant, Sleep};

/// How long a registry may send nothing of a body its reader waits for (D356).
const SILENCE: Duration = Duration::from_secs(30);

/// The body of a [`Response`](crate::Response). It fails with [`io::ErrorKind::TimedOut`] once its reader has waited
/// 30 s for a frame; the time the reader takes between frames does not count.
#[derive(Debug)]
pub struct Body {
    incoming: Incoming,
    /// Made at the first wait and kept for the next ones.
    timer: Option<Pin<Box<Sleep>>>,
    /// Whether the timer runs for the frame waited for now.
    waiting: bool,
}

impl Body {
    pub(crate) const fn new(incoming: Incoming) -> Self {
        Self {
            incoming,
            timer: None,
            waiting: false,
        }
    }
}

impl hyper::body::Body for Body {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let this = self.get_mut();
        // The body before the timer: a frame that came while the reader was away is no silence.
        if let Poll::Ready(frame) = Pin::new(&mut this.incoming).poll_frame(cx) {
            this.waiting = false;
            return Poll::Ready(frame.map(|frame| frame.map_err(io::Error::other)));
        }
        let timer = this
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(SILENCE)));
        if !this.waiting {
            timer.as_mut().reset(Instant::now() + SILENCE);
            this.waiting = true;
        }
        ready!(timer.as_mut().poll(cx));
        Poll::Ready(Some(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("the registry sent nothing for {} s", SILENCE.as_secs()),
        ))))
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::{BodyExt as _, Empty};
    use hyper_util::rt::TokioIo;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

    use super::*;

    /// A body of 4 bytes whose server is the returned stream, in memory: the paused clock moves only once both ends
    /// are idle.
    async fn body() -> (Body, DuplexStream) {
        let (client, mut server) = tokio::io::duplex(1024);
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .unwrap();
        tokio::spawn(connection);
        let request = http::Request::new(Empty::<Bytes>::new());
        let (response, ()) = tokio::join!(sender.send_request(request), async {
            server.read_u8().await.unwrap();
            server
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\n")
                .await
                .unwrap();
        });
        (Body::new(response.unwrap().into_body()), server)
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_fails_after_30_s_of_silence() {
        let (mut body, mut server) = body().await;
        server.write_all(b"a").await.unwrap();
        body.frame().await.unwrap().unwrap();
        let start = Instant::now();
        let error = tokio::time::timeout(Duration::from_secs(600), body.frame())
            .await
            .expect("the body ends")
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(start.elapsed().as_secs(), 30);
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_that_keeps_coming_may_take_longer_than_30_s() {
        let (body, mut server) = body().await;
        tokio::spawn(async move {
            for byte in b"slow" {
                tokio::time::sleep(Duration::from_secs(20)).await;
                server.write_all(&[*byte]).await.unwrap();
            }
        });
        assert_eq!(body.collect().await.unwrap().to_bytes(), "slow");
    }

    #[tokio::test(start_paused = true)]
    async fn the_time_its_reader_takes_is_no_silence() {
        let (mut body, mut server) = body().await;
        let waited = tokio::time::timeout(Duration::from_secs(20), body.frame()).await;
        assert!(waited.is_err(), "a frame came before the server sent one");
        server.write_all(b"slow").await.unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(body.collect().await.unwrap().to_bytes(), "slow");
    }
}
