// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The few Kubernetes API calls the agent makes, shared by the uninstall hook (D212) and the zone reader (D219):
//! anonymous GETs to the API server, bounded in size and time, the token in the client's headers.

use bytes::Bytes;
use http::{Method, StatusCode};
use http_body_util::{BodyExt as _, Limited};
use speculaire_registry::{Client, HEADER_TIMEOUT, Request};
use speculaire_runtime::registries::{Credentials, Endpoint, Tls};

/// The largest answer read: a page of the uninstall's pods.
const MAX_BODY: usize = 16 << 20;

/// The status and the body of `GET path` on the API server at `endpoint`, both within [`HEADER_TIMEOUT`]. Nothing logs
/// the request's headers (D37).
pub(crate) async fn get(
    client: &Client,
    endpoint: &Endpoint,
    path: &str,
) -> anyhow::Result<(StatusCode, Bytes)> {
    let request = Request {
        method: Method::GET,
        path: path.to_owned(),
        repository: String::new(),
        headers: Vec::new(),
    };
    let answer = async {
        let response = client
            .send(endpoint, &Credentials::Anonymous, &request)
            .await?;
        let body = Limited::new(response.body, MAX_BODY)
            .collect()
            .await
            .map_err(|e| anyhow::anyhow!("GET {path}: {e}"))?
            .to_bytes();
        Ok((response.status, body))
    };
    // A server that sends its headers and then stalls would otherwise hold the read forever.
    tokio::time::timeout(HEADER_TIMEOUT, answer)
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "GET {path}: no answer within {} s",
                HEADER_TIMEOUT.as_secs()
            )
        })?
}

/// The start of an error's body: the API server's `Status` names the missing object or permission, and holds no secret.
pub(crate) fn reason(body: &[u8]) -> String {
    String::from_utf8_lossy(&body[..body.len().min(512)]).into_owned()
}

/// The authority of `host` and `port`, as the kubelet names the API server to a pod.
pub(crate) fn authority(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// The API server at `authority`, over HTTPS with `tls`. Its paths start at the root, not at the distribution API's
/// `/v2`.
pub(crate) fn endpoint(authority: String, tls: Tls) -> Endpoint {
    Endpoint {
        root: String::new(),
        tls,
        ..Endpoint::new(true, authority)
    }
}

#[cfg(test)]
mod tests;
