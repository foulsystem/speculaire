// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The links to peers (D238): one HTTP/1.1 link per holder, kept while idle for [`IDLE`] at most, and never reused once
//! the identity or the CA is loaded again. A link checks both certificates once, at its handshake, which resumes no
//! session (D215).

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::Uri;
use http_body_util::Empty;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use speculaire_pki::node::Credentials;
use speculaire_registry::Stream;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::{Holder, READ_MAX, lock};

/// How long a link stays open unused. Below the peer API's 10 s, after which the peer closes it, so that a request does
/// not meet a link the peer is closing.
const IDLE: Duration = Duration::from_secs(5);

/// What a fetch asks a peer with.
pub(super) type Client = hyper_util::client::legacy::Client<Connector, Empty<Bytes>>;

/// The links of a node's fetches, opened with its credentials.
pub(super) struct Links {
    credentials: Arc<Credentials>,
    /// The client, and the [`Credentials::generation`] its links were opened under.
    pool: Mutex<(u64, Client)>,
}

impl Links {
    pub(super) fn new(credentials: Arc<Credentials>) -> Self {
        let pool = (credentials.generation(), client(&credentials));
        Self {
            credentials,
            pool: Mutex::new(pool),
        }
    }

    /// The client whose idle links were opened under the identity and CA in use: once either is loaded again, a new
    /// client replaces it, and the old one's idle links close as it goes.
    pub(super) fn client(&self) -> Client {
        let mut pool = lock(&self.pool);
        let generation = self.credentials.generation();
        if pool.0 != generation {
            *pool = (generation, client(&self.credentials));
        }
        pool.1.clone()
    }
}

/// The URI of `path` on `holder`. A link is kept per authority, so the node is its user part: the link is the one
/// opened to that address requiring that node's certificate (D16).
pub(super) fn uri(holder: &Holder, path: &str) -> String {
    format!("https://{}@{}{path}", holder.node, holder.address)
}

fn client(credentials: &Arc<Credentials>) -> Client {
    hyper_util::client::legacy::Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(IDLE)
        .pool_max_idle_per_host(1)
        .http1_max_buf_size(READ_MAX)
        .build(Connector(Arc::clone(credentials)))
}

/// Opens a link to the node and address a [`uri`] names.
#[derive(Clone)]
pub(super) struct Connector(Arc<Credentials>);

impl tower::Service<Uri> for Connector {
    type Response = TokioIo<Stream>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<TokioIo<Stream>>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let credentials = Arc::clone(&self.0);
        Box::pin(async move { open(&credentials, &uri).await })
    }
}

async fn open(credentials: &Arc<Credentials>, uri: &Uri) -> io::Result<TokioIo<Stream>> {
    let (node, address) = uri
        .authority()
        .and_then(|authority| authority.as_str().split_once('@'))
        .ok_or_else(|| io::Error::other("a peer URI without a node"))?;
    let address: SocketAddr = address.parse().map_err(io::Error::other)?;
    let mut config = credentials.client(node);
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(address).await?;
    tcp.set_nodelay(true)?;
    // The server name is not checked: the node name is (D16).
    let tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::IpAddress(address.ip().into()), tcp)
        .await?;
    Ok(TokioIo::new(Stream::Tls(Box::new(tls))))
}
