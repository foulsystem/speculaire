// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::time::Duration;

use speculaire_registry::Client;
use speculaire_runtime::registries::Endpoint;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::authority;

#[tokio::test]
async fn a_server_that_stalls_mid_body_fails_the_get_at_the_timeout() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Endpoint {
        root: String::new(),
        ..Endpoint::new(false, listener.local_addr().unwrap().to_string())
    };
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 1024];
        let n = stream.read(&mut request).await.unwrap();
        assert!(request[..n].starts_with(b"GET /stall "));
        // The body has a limit of 30 s too, from its headers on: they come later, for the get's to end first.
        tokio::time::sleep(Duration::from_millis(20)).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\npart")
            .await
            .unwrap();
        // The headers are sent on the real clock; from here time jumps whenever the runtime is idle.
        tokio::time::pause();
        std::future::pending::<()>().await;
    });
    let error = tokio::time::timeout(
        Duration::from_secs(600),
        super::get(&Client::new(), &endpoint, "/stall"),
    )
    .await
    .expect("the get ends")
    .unwrap_err();
    assert_eq!(error.to_string(), "GET /stall: no answer within 30 s");
}

#[test]
fn an_ipv6_api_server_is_bracketed() {
    assert_eq!(authority("fd00::1", "443"), "[fd00::1]:443");
}
