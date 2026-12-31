// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! How a reflector resolves `prewarm.images`: through the node's registry config (D17), its own mirror left out, to
//! the platform manifests of each image and their layers, which agents announce once they pulled it (D185). A refetch
//! fetches a layer upstream the same way (D195).

use std::sync::Arc;

use axum::body::Bytes;
use http::header::ACCEPT;
use http::{HeaderValue, Method, StatusCode};
use http_body_util::{BodyExt as _, Limited};
use speculaire_oci::index::Index;
use speculaire_oci::manifest::{self, Children, Descriptor};
use speculaire_oci::reference::{Digest, Reference};
use speculaire_reflect::Key;
use speculaire_reflect::prewarm::{Failure, Platform, Resolution, Resolve, Resolving};
use speculaire_registry::{Client, Request, Response};
use speculaire_runtime::registries::{self, Endpoint, Registries, Source};
use tracing::debug;

/// The most platform manifests of one image fetched: the rest are not waited for.
const MAX_PLATFORMS: usize = 32;
/// The header a registry names a manifest's digest in.
const CONTENT_DIGEST: &str = "docker-content-digest";

/// Resolves images upstream.
pub(crate) struct Resolver {
    registries: Arc<dyn Registries>,
    client: Arc<Client>,
    /// The authority of the node's own mirror, which the registry config may list first.
    mirror: String,
}

impl Resolver {
    /// Resolves with `client` through `registries`, leaving out the endpoint `mirror`.
    pub(crate) fn new(
        registries: Arc<dyn Registries>,
        client: Arc<Client>,
        mirror: String,
    ) -> Self {
        Self {
            registries,
            client,
            mirror,
        }
    }

    async fn run(
        &self,
        image: &Reference,
        known: Option<&Resolution>,
    ) -> Result<Resolution, Failure> {
        let by = image.digest().map_or_else(
            || image.tag().unwrap_or("latest").to_owned(),
            ToString::to_string,
        );
        let asked = if image.digest().is_some() {
            registries::Reference::Digest(&by)
        } else {
            registries::Reference::Tag(&by)
        };
        let mut last: Failure = format!("no source of {} besides the mirror", image.name()).into();
        for mut source in self.registries.sources(image.name(), asked)? {
            source
                .candidates
                .retain(|endpoint| endpoint.authority != self.mirror);
            for endpoint in &source.candidates {
                let at = At {
                    endpoint,
                    source: &source,
                };
                match self.from(at, &by, image.digest(), known).await {
                    Ok(resolution) => return Ok(resolution),
                    Err(err) => last = err,
                }
            }
        }
        Err(last)
    }

    /// Resolves the manifest `by` at `at`; a tag whose digest `HEAD` finds unchanged keeps `known`, as a `HEAD` does
    /// not count against Docker Hub's pull limit.
    async fn from(
        &self,
        at: At<'_>,
        by: &str,
        digest: Option<&Digest>,
        known: Option<&Resolution>,
    ) -> Result<Resolution, Failure> {
        if digest.is_none()
            && let Some(known) = known
        {
            let head = self.send(at, Method::HEAD, by).await?;
            let unchanged = head.status == StatusCode::OK
                && head
                    .headers
                    .get(CONTENT_DIGEST)
                    .and_then(|value| value.to_str().ok())
                    .and_then(Key::parse)
                    .is_some_and(|root| root == known.root);
            if unchanged {
                return Ok(known.clone());
            }
        }
        let (root, bytes) = self.manifest(at, by, digest).await?;
        let platforms = match manifest::children(&bytes)? {
            Children::Image { layers, .. } => vec![platform(&root, &layers)],
            Children::Index { .. } => {
                let index = Index::parse(&bytes)?;
                let mut platforms = Vec::new();
                for digest in index.images().take(MAX_PLATFORMS) {
                    let (_, bytes) = self.manifest(at, &digest.to_string(), Some(digest)).await?;
                    let Children::Image { layers, .. } = manifest::children(&bytes)? else {
                        return Err(format!("the image manifest {digest} is an index").into());
                    };
                    platforms.push(platform(digest, &layers));
                }
                platforms
            }
        };
        Ok(Resolution {
            root: Key::from(&root),
            platforms,
        })
    }

    /// The manifest `by` and its digest, which is `digest` when given.
    async fn manifest(
        &self,
        at: At<'_>,
        by: &str,
        digest: Option<&Digest>,
    ) -> Result<(Digest, Bytes), Failure> {
        let response = self.send(at, Method::GET, by).await?;
        if response.status != StatusCode::OK {
            return Err(format!(
                "{} answered {} for the manifest {by}",
                at.endpoint.authority, response.status
            )
            .into());
        }
        let bytes = Limited::new(
            response.body,
            usize::try_from(manifest::MAX_SIZE).unwrap_or(usize::MAX),
        )
        .collect()
        .await?
        .to_bytes();
        let algorithm = digest.map_or("sha256", Digest::algorithm);
        let got = speculaire_oci::hash::of(algorithm, &bytes)
            .ok_or_else(|| format!("no hash {algorithm}"))?;
        if let Some(digest) = digest
            && got != *digest
        {
            return Err(format!("{} served {got} as {digest}", at.endpoint.authority).into());
        }
        Ok((got, bytes))
    }

    async fn send(&self, at: At<'_>, method: Method, by: &str) -> Result<Response, Failure> {
        let request = Request {
            method,
            path: format!("/{}/manifests/{by}", at.source.repository),
            repository: at.source.repository.clone(),
            headers: vec![(ACCEPT, HeaderValue::from_static(manifest::ACCEPT))],
        };
        Ok(self
            .client
            .send(at.endpoint, &at.source.credentials, &request)
            .await?)
    }

    /// The answer with the blob `digest` of the repository `name`, from the first source besides the mirror that has
    /// it; `None` when none has.
    pub(crate) async fn blob(
        &self,
        name: &str,
        digest: &Digest,
    ) -> Result<Option<Response>, registries::Error> {
        let text = digest.to_string();
        for source in self
            .registries
            .sources(name, registries::Reference::Digest(&text))?
        {
            let request = Request {
                method: Method::GET,
                path: format!("/{}/blobs/{text}", source.repository),
                repository: source.repository.clone(),
                headers: Vec::new(),
            };
            let candidates = source
                .candidates
                .iter()
                .filter(|endpoint| endpoint.authority != self.mirror);
            for endpoint in candidates {
                match self
                    .client
                    .send(endpoint, &source.credentials, &request)
                    .await
                {
                    Ok(response) if response.status == StatusCode::OK => return Ok(Some(response)),
                    Ok(response) => {
                        debug!(host = endpoint.authority, status = %response.status, "a source has no blob to refetch");
                    }
                    Err(err) => {
                        debug!(host = endpoint.authority, error = %err, "a source does not answer");
                    }
                }
            }
        }
        Ok(None)
    }
}

impl Resolve for Resolver {
    fn resolve<'a>(&'a self, image: &'a Reference, known: Option<&'a Resolution>) -> Resolving<'a> {
        Box::pin(self.run(image, known))
    }
}

/// The endpoint of a source asked.
#[derive(Clone, Copy)]
struct At<'a> {
    endpoint: &'a Endpoint,
    source: &'a Source,
}

fn platform(manifest: &Digest, layers: &[Descriptor]) -> Platform {
    Platform {
        manifest: Key::from(manifest),
        layers: layers
            .iter()
            .map(|layer| Key::from(&layer.digest))
            .collect(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use axum::Router;
    use axum::extract::{Request as Asked, State};
    use axum::response::{IntoResponse as _, Response as Answer};
    use speculaire_runtime::registries::{Credentials, Error, Reloaded};
    use tokio::net::TcpListener;

    use super::*;

    const INDEX: &str = "application/vnd.oci.image.index.v1+json";
    const MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

    /// A fake registry: each path below `/v2` answers its body, and every request is logged.
    #[derive(Clone, Default)]
    pub(crate) struct Registry {
        bodies: Arc<Mutex<HashMap<String, Vec<u8>>>>,
        log: Arc<Mutex<Vec<String>>>,
    }

    impl Registry {
        pub(crate) async fn start(&self) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap().to_string();
            let app = Router::new().fallback(answer).with_state(self.clone());
            tokio::spawn(async move { axum::serve(listener, app).await });
            address
        }

        /// Serves `bytes` at `/app/manifests/{by}`, and by digest; returns the digest.
        fn put(&self, by: &str, bytes: &str) -> Digest {
            let digest = speculaire_oci::hash::of("sha256", bytes.as_bytes()).unwrap();
            let mut bodies = self.bodies.lock().unwrap();
            for at in [by.to_owned(), digest.to_string()] {
                bodies.insert(format!("/v2/app/manifests/{at}"), bytes.as_bytes().to_vec());
            }
            digest
        }

        /// Serves `bytes` at `/app/blobs/{digest}`.
        pub(crate) fn blob(&self, digest: &Digest, bytes: &str) {
            let path = format!("/v2/app/blobs/{digest}");
            let mut bodies = self.bodies.lock().unwrap();
            bodies.insert(path, bytes.as_bytes().to_vec());
        }

        /// Each request since the last call, as `METHOD path`.
        pub(crate) fn requests(&self) -> Vec<String> {
            std::mem::take(&mut self.log.lock().unwrap())
        }
    }

    async fn answer(State(registry): State<Registry>, asked: Asked) -> Answer {
        let path = asked.uri().path().to_owned();
        registry
            .log
            .lock()
            .unwrap()
            .push(format!("{} {path}", asked.method()));
        let Some(body) = registry.bodies.lock().unwrap().get(&path).cloned() else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let digest = speculaire_oci::hash::of("sha256", &body)
            .unwrap()
            .to_string();
        ([(CONTENT_DIGEST, digest)], body).into_response()
    }

    /// Registry config with one source for every name: `candidates`, anonymous.
    pub(crate) struct Fixed(pub(crate) Vec<String>);

    impl Registries for Fixed {
        fn sources(&self, _: &str, _: registries::Reference<'_>) -> Result<Vec<Source>, Error> {
            Ok(vec![Source {
                candidates: self.0.iter().map(|at| Endpoint::new(false, at)).collect(),
                repository: "app".to_owned(),
                credentials: Credentials::Anonymous,
            }])
        }

        fn configured(&self, _: &str) -> bool {
            false
        }

        fn poll(&self) -> Option<Result<Reloaded, Error>> {
            None
        }

        fn reload(&self) -> Result<Reloaded, Error> {
            Ok(Reloaded::default())
        }
    }

    fn image(layers: &[u8]) -> String {
        let layers: Vec<String> = layers
            .iter()
            .map(|n| {
                format!(
                    r#"{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:{}","size":1}}"#,
                    format!("{n:02x}").repeat(32)
                )
            })
            .collect();
        format!(
            r#"{{"schemaVersion":2,"mediaType":"{MANIFEST}","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:{}","size":1}},"layers":[{}]}}"#,
            "ff".repeat(32),
            layers.join(",")
        )
    }

    fn index(entries: &[(&str, &Digest)]) -> String {
        let entries: Vec<String> = entries
            .iter()
            .map(|(media_type, digest)| {
                format!(
                    r#"{{"mediaType":"{media_type}","digest":"{digest}","size":1,"platform":{{"os":"linux","architecture":"amd64"}}}}"#
                )
            })
            .collect();
        format!(
            r#"{{"schemaVersion":2,"mediaType":"{INDEX}","manifests":[{}]}}"#,
            entries.join(",")
        )
    }

    fn keys(layers: &[u8]) -> Vec<Key> {
        layers.iter().map(|&n| Key::Sha256([n; 32])).collect()
    }

    fn reference(text: &str) -> Reference {
        Reference::parse_docker_ref(text).unwrap()
    }

    #[tokio::test]
    async fn an_index_resolves_to_its_image_manifests_and_the_mirror_is_left_out() {
        let (upstream, mirror) = (Registry::default(), Registry::default());
        let amd = upstream.put("amd", &image(&[1, 2]));
        let arm = upstream.put("arm", &image(&[3]));
        let nested = upstream.put("nested", &index(&[]));
        let root = upstream.put(
            "1",
            &index(&[(MANIFEST, &amd), (INDEX, &nested), (MANIFEST, &arm)]),
        );
        mirror.put("1", &image(&[9]));
        let at = mirror.start().await;
        let resolver = Resolver::new(
            Arc::new(Fixed(vec![at.clone(), upstream.start().await])),
            Arc::default(),
            at,
        );
        let found = resolver
            .resolve(&reference("registry.example/app:1"), None)
            .await
            .unwrap();
        assert_eq!(found.root, Key::from(&root));
        let platforms: Vec<_> = found
            .platforms
            .iter()
            .map(|platform| (platform.manifest, platform.layers.clone()))
            .collect();
        assert_eq!(
            platforms,
            [
                (Key::from(&amd), keys(&[1, 2])),
                (Key::from(&arm), keys(&[3]))
            ]
        );
        assert_eq!(mirror.requests(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_tag_unchanged_is_kept_after_a_head_and_a_changed_one_fetched() {
        let upstream = Registry::default();
        upstream.put("1", &image(&[1]));
        let resolver = Resolver::new(
            Arc::new(Fixed(vec![upstream.start().await])),
            Arc::default(),
            String::new(),
        );
        let tag = reference("registry.example/app:1");
        let known = resolver.resolve(&tag, None).await.unwrap();
        assert_eq!(known.platforms[0].layers, keys(&[1]));
        upstream.requests();
        let again = resolver.resolve(&tag, Some(&known)).await.unwrap();
        assert_eq!(again, known);
        assert_eq!(upstream.requests(), ["HEAD /v2/app/manifests/1"]);
        upstream.put("1", &image(&[2]));
        let changed = resolver.resolve(&tag, Some(&known)).await.unwrap();
        assert_eq!(changed.platforms[0].layers, keys(&[2]));
    }

    #[tokio::test]
    async fn a_digest_is_fetched_by_digest_and_must_match_it() {
        let upstream = Registry::default();
        let digest = upstream.put("1", &image(&[1]));
        let resolver = Resolver::new(
            Arc::new(Fixed(vec![upstream.start().await])),
            Arc::default(),
            String::new(),
        );
        let pinned = reference(&format!("registry.example/app@{digest}"));
        let found = resolver.resolve(&pinned, None).await.unwrap();
        assert_eq!(found.root, Key::from(&digest));
        assert_eq!(
            upstream.requests(),
            [format!("GET /v2/app/manifests/{digest}")]
        );
        // Served under another digest's name.
        let other = Digest::parse(&format!("sha256:{}", "ab".repeat(32))).unwrap();
        upstream.bodies.lock().unwrap().insert(
            format!("/v2/app/manifests/{other}"),
            image(&[1]).into_bytes(),
        );
        let wrong = reference(&format!("registry.example/app@{other}"));
        let err = resolver.resolve(&wrong, None).await.unwrap_err();
        assert!(err.to_string().contains("as sha256:abab"), "{err}");
        let missing = reference("registry.example/app:2");
        let err = resolver.resolve(&missing, None).await.unwrap_err();
        assert!(err.to_string().contains("404"), "{err}");
    }

    #[tokio::test]
    async fn an_image_with_no_source_besides_the_mirror_fails() {
        let resolver = Resolver::new(
            Arc::new(Fixed(vec!["mirror:1".to_owned()])),
            Arc::default(),
            "mirror:1".to_owned(),
        );
        let err = resolver
            .resolve(&reference("registry.example/app:1"), None)
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "no source of registry.example/app besides the mirror"
        );
    }

    #[tokio::test]
    async fn a_blob_comes_from_the_first_source_besides_the_mirror_that_serves_it() {
        let (mirror, without, with) = (
            Registry::default(),
            Registry::default(),
            Registry::default(),
        );
        let layer = Digest::parse(&format!("sha256:{}", "01".repeat(32))).unwrap();
        mirror.blob(&layer, "from the mirror");
        with.blob(&layer, "the layer");
        let at = [
            mirror.start().await,
            without.start().await,
            with.start().await,
        ];
        let resolver = Resolver::new(Arc::new(Fixed(at.to_vec())), Arc::default(), at[0].clone());
        let response = resolver.blob("docker.io/library/app", &layer).await;
        let body = response.unwrap().unwrap().body.collect().await.unwrap();
        assert_eq!(body.to_bytes(), "the layer");
        let asked = format!("GET /v2/app/blobs/{layer}");
        assert_eq!(mirror.requests(), Vec::<String>::new());
        assert_eq!(without.requests(), std::slice::from_ref(&asked));
        assert_eq!(with.requests(), [asked]);
        let other = Digest::parse(&format!("sha256:{}", "02".repeat(32))).unwrap();
        let response = resolver.blob("docker.io/library/app", &other).await;
        assert!(response.unwrap().is_none(), "no source serves it");
    }
}
