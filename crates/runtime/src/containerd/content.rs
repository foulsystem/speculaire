// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! containerd's content: its directory, then its content service.

use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

use containerd_client::services::v1::content_client::ContentClient;
use containerd_client::services::v1::{
    AbortRequest, InfoRequest, WriteAction, WriteContentRequest,
};
use containerd_client::tonic::transport::Channel;
use containerd_client::tonic::{Code, Request, Status};
use futures_util::StreamExt as _;
use speculaire_oci::reference::Digest;

use super::{Containerd, with_namespace};
use crate::content::{Blob, Chunks, Content, Error};

/// The most a write message carries: containerd takes 16 MiB a message.
const WRITE: usize = 1 << 20;
/// [`WRITE`] as an offset.
const WRITE_I64: i64 = 1 << 20;

impl Containerd {
    fn blob_path(&self, digest: &Digest) -> PathBuf {
        self.content_directory
            .join("blobs")
            .join(digest.algorithm())
            .join(digest.encoded())
    }

    /// The size of the blob if containerd's content service has it.
    async fn info(&self, digest: &Digest) -> Result<Option<(Channel, u64)>, Error> {
        let Some(channel) = self.channel().await else {
            return Ok(None);
        };
        let mut request = Request::new(InfoRequest {
            digest: digest.to_string(),
        });
        with_namespace(&mut request);
        match ContentClient::new(channel.clone()).info(request).await {
            Ok(response) => Ok(response
                .into_inner()
                .info
                .and_then(|info| u64::try_from(info.size).ok())
                .map(|size| (channel, size))),
            // Absent, or containerd went away or restarted: the channel connects again for the next request.
            Err(status) if matches!(status.code(), Code::NotFound | Code::Unavailable) => Ok(None),
            Err(status) => Err(Error::Grpc(status)),
        }
    }

    /// Writes the blob `digest` from `chunks` through containerd's content service, which checks the digest as it
    /// commits, and leaves a blob it holds as it is (D195). The manifest that names the blob keeps it from containerd's
    /// garbage collector.
    ///
    /// # Errors
    ///
    /// When containerd is out of reach or refuses the blob, or `chunks` fails: the write is then aborted.
    pub async fn write(&self, digest: &Digest, mut chunks: Chunks) -> Result<(), Error> {
        let Some(channel) = self.channel().await else {
            return Err(Error::Grpc(Status::unavailable(
                "containerd is out of reach",
            )));
        };
        let (requests, taken) = tokio::sync::mpsc::channel(1);
        let mut request = Request::new(futures_util::stream::unfold(taken, |mut taken| async {
            taken.recv().await.map(|message| (message, taken))
        }));
        with_namespace(&mut request);
        let r#ref = format!("speculaire-{digest}");
        let message = |action: WriteAction, offset: i64, data: Vec<u8>| WriteContentRequest {
            action: action.into(),
            r#ref: r#ref.clone(),
            // containerd looks the blob up at each message that names it (v2.4.2
            // `plugins/services/content/contentserver/contentserver.go:347-363`): the first finds one it holds.
            expected: if offset == 0 || action == WriteAction::Commit {
                digest.to_string()
            } else {
                String::new()
            },
            offset,
            data,
            ..WriteContentRequest::default()
        };
        // Sends `chunks` in messages of `WRITE` bytes, then the rest in the one that commits; it stops once containerd
        // does.
        let feed = async move {
            let mut offset = 0_i64;
            let mut data = Vec::with_capacity(WRITE);
            while let Some(mut chunk) = chunks.next().await.transpose()? {
                while data.len() + chunk.len() >= WRITE {
                    data.extend_from_slice(&chunk.split_to(WRITE - data.len()));
                    let sent = std::mem::replace(&mut data, Vec::with_capacity(WRITE));
                    if requests
                        .send(message(WriteAction::Write, offset, sent))
                        .await
                        .is_err()
                    {
                        return Ok(());
                    }
                    offset = offset.saturating_add(WRITE_I64);
                }
                data.extend_from_slice(&chunk);
            }
            // An error means containerd ended the write, which `answers` tells.
            let _ = requests
                .send(message(WriteAction::Commit, offset, data))
                .await;
            Ok::<_, Error>(())
        };
        let answers = async {
            let mut answers = ContentClient::new(channel.clone())
                .write(request)
                .await?
                .into_inner();
            while answers.message().await?.is_some() {}
            Ok::<_, Status>(())
        };
        let (outcome, chunks_read) = tokio::join!(answers, feed);
        let left = match &outcome {
            Ok(()) => chunks_read.is_err(),
            // containerd aborts the write of a blob it holds. Unavailable may mean that another writer holds the
            // reference: the write is that writer's.
            Err(status) => !matches!(status.code(), Code::AlreadyExists | Code::Unavailable),
        };
        if left {
            // containerd keeps an uncommitted write for a day (v2.4.2 `core/metadata/content.go:458`), and aborts it
            // neither when the stream ends (`plugins/services/content/contentserver/contentserver.go:437`) nor when the
            // commit fails (`plugins/content/local/writer.go:134-136`). An abort that fails leaves it to that expiry.
            let mut abort = Request::new(AbortRequest { r#ref });
            with_namespace(&mut abort);
            let _ = ContentClient::new(channel).abort(abort).await;
        }
        chunks_read?;
        match outcome {
            Err(status) if status.code() != Code::AlreadyExists => Err(Error::Grpc(status)),
            _ => Ok(()),
        }
    }
}

impl Content for Containerd {
    async fn open(&self, digest: &Digest) -> Result<Option<Blob>, Error> {
        // The blob streams from the handle that gave its size: containerd's garbage collector may delete the file
        // meanwhile. Opened and measured in one blocking task.
        let path = self.blob_path(digest);
        let opened = tokio::task::spawn_blocking(move || open_file(&path))
            .await
            .expect("opening a file does not panic")?;
        if let Some((file, size)) = opened {
            return Ok(Some(Blob::from_open(file, size)));
        }
        Ok(self
            .info(digest)
            .await?
            .map(|(channel, size)| Blob::from_grpc(channel, digest.to_string(), size)))
    }
}

/// The file at `path` and its size, or `None` when no file is there.
fn open_file(path: &Path) -> io::Result<Option<(File, u64)>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    Ok(meta.is_file().then_some((file, meta.len())))
}

#[cfg(test)]
mod tests;
