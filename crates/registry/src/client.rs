//! Sending a request to an endpoint, with the authentication a registry asks for.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION, USER_AGENT, WWW_AUTHENTICATE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper_util::client::legacy::Client as Hyper;
use hyper_util::rt::TokioExecutor;
use secrecy::zeroize::Zeroizing;
use secrecy::{ExposeSecret, SecretString};
use speculaire_runtime::registries::{Credentials, Endpoint};
use tracing::debug;

use crate::challenge::{self, Challenge};
use crate::connect::{self, Connector};
use crate::retry_after::Refusal;
use crate::token::{self, Key, Tokens};

/// How many redirects a request follows.
const MAX_REDIRECTS: usize = 5;

/// How long a registry may take to answer a request with its headers.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// The largest answer of a token endpoint that is read.
const MAX_TOKEN_ANSWER: usize = 1 << 20;

/// The `User-Agent` of every request, which tells a registry's access log the agent's requests from the runtime's
/// (D111).
const AGENT: &str = concat!("speculaire/", env!("CARGO_PKG_VERSION"));

/// `client_id` of the token requests that carry an identity token.
const CLIENT_ID: &str = "speculaire";

/// What a query value keeps unescaped: Go's `url.QueryEscape` leaves these (and alphanumerics) alone.
const QUERY_VALUE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

type HyperClient = Hyper<Connector, Full<Bytes>>;

/// How long a hyper client no request used is kept once a client for another key is made. Longer than the pools'
/// idle timeout, so the client dropped holds no idle connection.
const UNUSED: Duration = Duration::from_secs(600);

/// What to ask: `GET` or `HEAD` of a path of the registry's API.
#[derive(Clone, Debug)]
pub struct Request {
    /// `GET` or `HEAD`.
    pub method: Method,
    /// The path and query below the endpoint's API root, such as `/library/busybox/manifests/1.37`.
    pub path: String,
    /// The repository the request is about, for the scope of a token: `library/busybox`.
    pub repository: String,
    /// Headers to send, such as `Accept` and `Range`.
    pub headers: Vec<(HeaderName, HeaderValue)>,
}

/// What a registry answered: the status and headers, and the body still to be read.
#[derive(Debug)]
pub struct Response {
    /// The status.
    pub status: StatusCode,
    /// The headers.
    pub headers: HeaderMap,
    /// The body.
    pub body: Incoming,
}

impl Response {
    /// The registry's refusal to serve more for now, a `429` or a `503` with `Retry-After` (D38); `None` otherwise.
    #[must_use]
    pub fn refusal(&self) -> Option<Refusal> {
        Refusal::of(self.status, &self.headers, SystemTime::now())
    }
}

/// Why a request could not be answered.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The trust of the endpoint cannot be built.
    #[error("cannot set up TLS for {authority}: {source}")]
    Tls {
        /// The endpoint.
        authority: String,
        /// Why.
        source: std::io::Error,
    },
    /// The request could not be made or answered.
    #[error("{authority}: {message}")]
    Request {
        /// The endpoint.
        authority: String,
        /// Why.
        message: String,
    },
    /// The registry asked for a token and the token endpoint did not give one.
    #[error("{authority}: no token: {message}")]
    Token {
        /// The endpoint.
        authority: String,
        /// Why.
        message: String,
    },
}

/// What tells two hyper clients apart: the fingerprint of a trust, and a dial timeout (D119).
type ClientKey = ([u8; 32], Option<Duration>);

/// The client: connections kept by trust and dial timeout, each with its last use, and the tokens in use.
#[derive(Default)]
pub struct Client {
    clients: Mutex<HashMap<ClientKey, (HyperClient, Instant)>>,
    tokens: Tokens,
}

impl Client {
    /// A client with no connection and no token.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Asks the endpoint. A 401 with a Bearer challenge is answered with a token, a 401 with a Basic challenge with
    /// the credentials, and the request is repeated once; other statuses, 401 included when nothing can answer it,
    /// are the answer. Redirects are followed, and the credentials go only to the endpoint's own host.
    ///
    /// # Errors
    ///
    /// When the endpoint cannot be reached or trusted, does not answer in time, or refuses to give a token.
    pub async fn send(
        &self,
        endpoint: &Endpoint,
        credentials: &Credentials,
        request: &Request,
    ) -> Result<Response, Error> {
        let now = Instant::now();
        let client = self.hyper(endpoint, now)?;
        let key = Key {
            authority: endpoint.authority.clone(),
            scope: format!("repository:{}:pull", request.repository),
        };
        let mut authorization = self.tokens.get(&key, now).map(|token| bearer(&token));
        let mut retried = false;
        loop {
            let response = follow(&client, endpoint, request, authorization.as_ref()).await?;
            if response.status != StatusCode::UNAUTHORIZED || retried {
                return Ok(response);
            }
            retried = true;
            if authorization.is_some() {
                // The registry stopped accepting a token we thought good: ask for another.
                self.tokens.forget(&key);
            }
            let challenges = challenges_of(&response.headers);
            let Some(answer) = self
                .answer(&client, endpoint, credentials, &challenges, &key)
                .await?
            else {
                // Nothing to answer with: the 401 is the answer.
                return Ok(response);
            };
            authorization = Some(answer);
        }
    }

    /// The `Authorization` that answers the challenges, if the credentials or a token endpoint can.
    async fn answer(
        &self,
        client: &HyperClient,
        endpoint: &Endpoint,
        credentials: &Credentials,
        challenges: &[Challenge],
        key: &Key,
    ) -> Result<Option<HeaderValue>, Error> {
        if let Some(challenge) = challenges.iter().find(|c| c.scheme == "bearer") {
            return self
                .fetch_token(client, endpoint, credentials, challenge, key)
                .await;
        }
        if challenges.iter().any(|c| c.scheme == "basic")
            && let Credentials::Login {
                username, password, ..
            } = credentials
        {
            return Ok(Some(basic(username, password)));
        }
        Ok(None)
    }

    /// The token the challenge's realm gives; `None` when the realm denies the credentials, a 401 or a 403, as
    /// `docker_auth` does where Docker Hub gives a token that grants nothing (D298).
    async fn fetch_token(
        &self,
        client: &HyperClient,
        endpoint: &Endpoint,
        credentials: &Credentials,
        challenge: &Challenge,
        key: &Key,
    ) -> Result<Option<HeaderValue>, Error> {
        let failed = |message: String| Error::Token {
            authority: endpoint.authority.clone(),
            message,
        };
        let realm = challenge
            .param("realm")
            .ok_or_else(|| failed("the challenge names no realm".to_owned()))?;
        let realm: Uri = realm
            .parse()
            .map_err(|_| failed("the realm is no URL".to_owned()))?;
        let (Some(scheme), Some(realm_authority)) = (realm.scheme_str(), realm.authority()) else {
            return Err(failed("the realm is no absolute URL".to_owned()));
        };
        if scheme != "https" && scheme != "http" {
            return Err(failed(format!("the realm has the scheme {scheme}")));
        }
        // A login goes to a realm in clear only for an endpoint in clear (D309).
        let anonymous = Credentials::Anonymous;
        let credentials = if endpoint.https && scheme == "http" {
            &anonymous
        } else {
            credentials
        };
        let service = challenge.param("service").unwrap_or_default();
        let scope = challenge.param("scope").unwrap_or(&key.scope);
        let query = token::query(service, scope);
        // The password goes as the authorization, which a redirect to another host does not get.
        let (method, body, headers, authorization) = match credentials {
            Credentials::Login {
                identity_token: Some(identity),
                ..
            } => {
                let body = format!(
                    "grant_type=refresh_token&service={}&scope={}&client_id={CLIENT_ID}&refresh_token={}",
                    form(service),
                    form(scope),
                    form(identity.expose_secret())
                );
                (
                    Method::POST,
                    Bytes::from(body),
                    vec![(
                        CONTENT_TYPE,
                        HeaderValue::from_static("application/x-www-form-urlencoded"),
                    )],
                    None,
                )
            }
            Credentials::Login {
                username, password, ..
            } => (
                Method::GET,
                Bytes::new(),
                Vec::new(),
                Some(basic(username, password)),
            ),
            Credentials::Anonymous => (Method::GET, Bytes::new(), Vec::new(), None),
        };
        // A form carries the query's fields in its body.
        let ours = if method == Method::GET {
            query.as_str()
        } else {
            ""
        };
        let uri =
            with_query(&realm, ours).ok_or_else(|| failed("the realm is no URL".to_owned()))?;
        // The realm is reached through `client`, the connector of the endpoint's TLS (`hosts.toml` CA, client
        // certificate, `skip_verify`), as containerd asks it.
        let realm_endpoint = Endpoint::new(scheme == "https", realm_authority.to_string());
        let response = follow_uri(
            client,
            &realm_endpoint,
            &method,
            uri,
            &headers,
            body,
            authorization.as_ref(),
        )
        .await?;
        let status = response.status;
        let body = Limited::new(response.body, MAX_TOKEN_ANSWER)
            .collect()
            .await
            .map_err(|e| failed(format!("reading the token: {e}")))?
            .to_bytes();
        if matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN) {
            debug!(%status, "the token endpoint denies the credentials");
            return Ok(None);
        }
        if status != StatusCode::OK {
            return Err(failed(format!("the token endpoint answered {status}")));
        }
        let (token, lifetime) = token::parse_answer(&body)
            .ok_or_else(|| failed("the token endpoint's answer holds no token".to_owned()))?;
        let authorization = bearer(&token);
        self.tokens
            .put(key.clone(), token, lifetime, Instant::now());
        Ok(Some(authorization))
    }

    /// The hyper client for the trust and dial timeout of `endpoint`, made on first use.
    fn hyper(&self, endpoint: &Endpoint, now: Instant) -> Result<HyperClient, Error> {
        let key = (connect::fingerprint(&endpoint.tls), endpoint.dial_timeout);
        let lock = || {
            self.clients
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        if let Some((client, used)) = lock().get_mut(&key) {
            *used = now;
            return Ok(client.clone());
        }
        // Built outside the lock, which every request takes.
        let config = connect::config(&endpoint.tls).map_err(|source| Error::Tls {
            authority: endpoint.authority.clone(),
            source,
        })?;
        let client = Hyper::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(30))
            .build(Connector::new(config, endpoint.dial_timeout));
        let mut clients = lock();
        // A reload that changes a trust or a dial timeout leaves the old key unused: without this, a rotated client
        // certificate would add a client for the agent's life. A request in flight holds its own clone.
        clients.retain(|_, (_, used)| now.saturating_duration_since(*used) < UNUSED);
        // A request that raced this one may have made the client first.
        let (client, used) = clients.entry(key).or_insert((client, now));
        *used = now;
        Ok(client.clone())
    }
}

/// `uri` with `query` appended to the query it has.
fn with_query(uri: &Uri, query: &str) -> Option<Uri> {
    let joined = [uri.query().unwrap_or_default(), query]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("&");
    let path = uri.path();
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(if joined.is_empty() {
        path.parse().ok()?
    } else {
        format!("{path}?{joined}").parse().ok()?
    });
    Uri::from_parts(parts).ok()
}

fn challenges_of(headers: &HeaderMap) -> Vec<Challenge> {
    let joined = headers
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect::<Vec<_>>()
        .join(", ");
    challenge::parse(&joined)
}

/// `text` as a field of an `application/x-www-form-urlencoded` body.
fn form(text: &str) -> String {
    percent_encoding::utf8_percent_encode(text, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// An `Authorization: Bearer` value, marked sensitive so that no debug output of it prints.
fn bearer(token: &SecretString) -> HeaderValue {
    sensitive(&format!("Bearer {}", token.expose_secret()))
}

fn basic(username: &str, password: &SecretString) -> HeaderValue {
    let login = Zeroizing::new(format!("{username}:{}", password.expose_secret()));
    // Sized for the whole value, so that it never moves and leaves a copy.
    let mut value = Zeroizing::new(String::with_capacity(
        "Basic ".len() + login.len().div_ceil(3) * 4,
    ));
    value.push_str("Basic ");
    STANDARD.encode_string(login.as_bytes(), &mut value);
    sensitive(&value)
}

fn sensitive(text: &str) -> HeaderValue {
    // A token or password with a byte a header cannot hold gives a value that the registry refuses, and a 401.
    let mut value = HeaderValue::from_str(text).unwrap_or_else(|_| HeaderValue::from_static(""));
    value.set_sensitive(true);
    value
}

async fn follow(
    client: &HyperClient,
    endpoint: &Endpoint,
    request: &Request,
    authorization: Option<&HeaderValue>,
) -> Result<Response, Error> {
    let scheme = if endpoint.https { "https" } else { "http" };
    let mut path = format!("{}{}", endpoint.root, request.path);
    if let Some(namespace) = &endpoint.namespace {
        let separator = if path.contains('?') { '&' } else { '?' };
        path = format!(
            "{path}{separator}ns={}",
            percent_encoding::utf8_percent_encode(namespace, QUERY_VALUE)
        );
    }
    let uri: Uri = format!("{scheme}://{}{path}", endpoint.authority)
        .parse()
        .map_err(|_| Error::Request {
            authority: endpoint.authority.clone(),
            message: format!("{:?} is no path", request.path),
        })?;
    follow_uri(
        client,
        endpoint,
        &request.method,
        uri,
        &request.headers,
        Bytes::new(),
        authorization,
    )
    .await
}

/// One request, and the redirects it gets. The `Authorization` goes to the endpoint's own host only, as [`owned`] says.
/// A `301`, `302` or `303` to a request other than `GET` or `HEAD` is followed as a `GET` without its body and headers,
/// as Go's client does (go1.27.4 `src/net/http/client.go:514-527,830-835`); a `307` or `308` that would carry the form
/// to another host fails, so a token endpoint's form goes nowhere else (D319).
async fn follow_uri(
    client: &HyperClient,
    endpoint: &Endpoint,
    method: &Method,
    mut uri: Uri,
    mut headers: &[(HeaderName, HeaderValue)],
    mut body: Bytes,
    authorization: Option<&HeaderValue>,
) -> Result<Response, Error> {
    let mut method = method.clone();
    let failed = |message: String| Error::Request {
        authority: endpoint.authority.clone(),
        message,
    };
    for _ in 0..=MAX_REDIRECTS {
        let mut builder = http::Request::builder()
            .method(&method)
            .uri(uri.clone())
            .header(USER_AGENT, HeaderValue::from_static(AGENT));
        for (name, value) in headers {
            builder = builder.header(name, value);
        }
        if owned(endpoint, &uri) {
            if let Some(authorization) = authorization {
                builder = builder.header(AUTHORIZATION, authorization);
            }
            // The registry config's own headers go to its host and no other, redirects included.
            for (name, value) in &endpoint.headers {
                let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                    failed("a header of the registry config has no valid name".to_owned())
                })?;
                builder = builder.header(name, sensitive(value.expose_secret()));
            }
        }
        let request = builder
            .body(Full::new(body.clone()))
            .map_err(|e| failed(e.to_string()))?;
        debug!(method = %method, host = uri.authority().map(http::uri::Authority::as_str), path = uri.path(), "upstream request");
        let response = tokio::time::timeout(HEADER_TIMEOUT, client.request(request))
            .await
            .map_err(|_| failed(format!("no answer within {} s", HEADER_TIMEOUT.as_secs())))?
            .map_err(|e| failed(chain(&e)))?;
        let (parts, incoming) = response.into_parts();
        debug!(status = %parts.status, "upstream answer");
        let redirect = matches!(
            parts.status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        );
        let location = parts.headers.get(LOCATION).and_then(|v| v.to_str().ok());
        if let (true, Some(location)) = (redirect, location) {
            uri =
                resolve(&uri, location).ok_or_else(|| failed("a redirect to no URL".to_owned()))?;
            if parts.status.as_u16() <= 303 && method != Method::GET && method != Method::HEAD {
                (method, headers, body) = (Method::GET, &[], Bytes::new());
            }
            // A `307` or `308` keeps the form, which goes to no other host (D319).
            if !body.is_empty() && !owned(endpoint, &uri) {
                return Err(failed("a redirect of a form to another host".to_owned()));
            }
            continue;
        }
        return Ok(Response {
            status: parts.status,
            headers: parts.headers,
            body: incoming,
        });
    }
    Err(failed(format!("more than {MAX_REDIRECTS} redirects")))
}

/// An error and its sources on one line: hyper's client error names only the stage that failed.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(next) = source {
        text.push_str(": ");
        text.push_str(&next.to_string());
        source = next.source();
    }
    text
}

/// Whether `uri` is the endpoint's own, to which its `Authorization` and headers go: its authority, and plain HTTP
/// only when the endpoint is, so that a redirect from HTTPS to HTTP sends them nowhere in clear (D309).
fn owned(endpoint: &Endpoint, uri: &Uri) -> bool {
    let https = uri.scheme() == Some(&http::uri::Scheme::HTTPS);
    uri.authority().map(http::uri::Authority::as_str) == Some(endpoint.authority.as_str())
        && (https || !endpoint.https)
}

/// The URL a `Location` names, from the URL that was asked: absolute, or a path on the same host.
fn resolve(base: &Uri, location: &str) -> Option<Uri> {
    let target: Uri = location.parse().ok()?;
    if target.scheme().is_some() && target.authority().is_some() {
        return Some(target);
    }
    let path_and_query = target.path_and_query()?.as_str();
    if !path_and_query.starts_with('/') {
        return None;
    }
    Uri::builder()
        .scheme(base.scheme()?.clone())
        .authority(base.authority()?.clone())
        .path_and_query(path_and_query)
        .build()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_auth_is_the_login_in_padded_standard_base64_and_sensitive() {
        for (username, password, want) in [
            ("user", "pass", "Basic dXNlcjpwYXNz"),
            ("u", "", "Basic dTo="),
            ("", "p", "Basic OnA="),
            ("a?", ">>", "Basic YT86Pj4="),
            ("", "", "Basic Og=="),
        ] {
            let value = basic(username, &SecretString::from(password));
            assert_eq!(value, want, "{username:?} {password:?}");
            assert!(value.is_sensitive());
        }
    }

    #[test]
    fn a_location_is_absolute_or_a_path_on_the_same_host() {
        let base: Uri = "https://registry.example:5000/v2/a/blobs/x"
            .parse()
            .unwrap();
        assert_eq!(
            resolve(&base, "https://cdn.example/blob?sig=1").unwrap(),
            "https://cdn.example/blob?sig=1".parse::<Uri>().unwrap()
        );
        assert_eq!(
            resolve(&base, "/v2/other?x=1").unwrap(),
            "https://registry.example:5000/v2/other?x=1"
                .parse::<Uri>()
                .unwrap()
        );
        assert!(resolve(&base, "relative/path").is_none());
        assert!(resolve(&base, "http://[bad").is_none());
        // A bare authority has no scheme, and no path either.
        assert!(resolve(&base, "cdn.example").is_none());
    }

    #[test]
    fn an_error_is_rendered_with_every_source_it_has() {
        #[derive(Debug, thiserror::Error)]
        #[error("a")]
        struct Outer(#[source] Inner);
        #[derive(Debug, thiserror::Error)]
        #[error("b")]
        struct Inner(#[source] std::io::Error);
        let error = Outer(Inner(std::io::Error::other("c")));
        assert_eq!(chain(&error), "a: b: c");
    }

    #[test]
    fn the_endpoints_own_host_is_its_authority_never_downgraded_to_plain_http() {
        let uri = |s: &str| s.parse::<Uri>().unwrap();
        let https = Endpoint::new(true, "registry.example");
        assert!(owned(&https, &uri("https://registry.example/v2/x")));
        assert!(!owned(&https, &uri("http://registry.example/v2/x")));
        assert!(!owned(&https, &uri("https://cdn.example/v2/x")));
        assert!(!owned(&https, &uri("https://registry.example:5000/v2/x")));
        let http = Endpoint::new(false, "registry.example");
        assert!(owned(&http, &uri("http://registry.example/v2/x")));
        assert!(owned(&http, &uri("https://registry.example/v2/x")));
    }

    #[test]
    fn credentials_are_marked_sensitive() {
        let password = SecretString::from("hunter2".to_owned());
        let value = basic("alice", &password);
        assert!(value.is_sensitive());
        assert_eq!(format!("{value:?}"), "Sensitive");
        assert!(bearer(&password).is_sensitive());
    }

    #[test]
    fn a_client_no_request_used_goes_when_another_is_made() {
        let endpoint = |dial_timeout| Endpoint {
            tls: speculaire_runtime::registries::Tls {
                skip_verify: true,
                ..Default::default()
            },
            dial_timeout,
            ..Endpoint::new(true, "registry.example")
        };
        let client = Client::new();
        let start = Instant::now();
        // Each reload changes one host's key, as a rotated certificate does; another host is asked all along.
        for reload in 1..=10 {
            let now = start + UNUSED * reload;
            client.hyper(&endpoint(None), now).unwrap();
            client
                .hyper(&endpoint(Some(Duration::from_secs(reload.into()))), now)
                .unwrap();
            let clients = client.clients.lock().unwrap();
            assert_eq!(clients.len(), 2, "after reload {reload}");
        }
    }
}
