//! What a manifest points to: the blobs of an image, or the manifests of an index (D67, D88).
//!
//! The relay reads a manifest it serves to know which digests it may serve below it, and how large each is (D306). Only
//! the descriptors' digests and sizes are read, from the OCI and the Docker v2 forms, which agree on the fields it
//! needs.

use serde::Deserialize;

use crate::reference::{Digest, ReferenceError};

/// The largest manifest read, as containerd limits one (`core/remotes/docker/resolver.go`).
pub const MAX_SIZE: u64 = 4 << 20;

/// The `Accept` of a manifest request: the OCI and Docker v2 indexes and image manifests.
pub const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json";

/// The most descriptors a manifest may list, counted once the parse has read them all: within [`MAX_SIZE`], the
/// shortest descriptor, `{"digest":"sha256:…"}` and its comma in 85 bytes, fits about 49 000 times.
pub(crate) const MAX_DESCRIPTORS: usize = 20_000;

/// The digests a manifest points to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Children {
    /// An image manifest: its config and its layers, in order.
    Image {
        /// The config blob.
        config: Digest,
        /// The layer blobs.
        layers: Vec<Digest>,
    },
    /// An image index or Docker manifest list: the manifests of its platforms.
    Index {
        /// The manifests.
        manifests: Vec<Digest>,
    },
}

impl Children {
    /// Every digest, the config first.
    pub fn digests(&self) -> impl Iterator<Item = &Digest> {
        let (config, rest) = match self {
            Self::Image { config, layers } => (Some(config), layers),
            Self::Index { manifests } => (None, manifests),
        };
        config.into_iter().chain(rest)
    }
}

/// A manifest that cannot be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bytes are no JSON of the shape of a manifest.
    #[error("not a manifest: {0}")]
    Json(#[from] serde_json::Error),
    /// It lists no `manifests`, and no `config` with `layers`: a Docker v1 manifest, or no manifest.
    #[error("neither an image manifest nor an index")]
    Unsupported,
    /// It lists too many descriptors.
    #[error("more than {MAX_DESCRIPTORS} descriptors")]
    TooMany,
    /// A descriptor's digest is not one.
    #[error("a descriptor has a bad digest: {0}")]
    Digest(#[from] ReferenceError),
}

/// What a manifest says of content it points to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Descriptor {
    /// The digest.
    pub digest: Digest,
    /// The size in bytes, when the descriptor gives one, as OCI and Docker v2 require.
    pub size: Option<u64>,
}

#[derive(Deserialize)]
struct Raw {
    digest: String,
    size: Option<u64>,
}

impl TryFrom<Raw> for Descriptor {
    type Error = Error;

    fn try_from(raw: Raw) -> Result<Self, Error> {
        Ok(Self {
            digest: Digest::parse(&raw.digest)?,
            size: raw.size,
        })
    }
}

#[derive(Deserialize)]
struct Document {
    manifests: Option<Vec<Raw>>,
    config: Option<Raw>,
    layers: Option<Vec<Raw>>,
}

/// The descriptors of a manifest, by kind.
enum Listed {
    Image(Descriptor, Vec<Descriptor>),
    Index(Vec<Descriptor>),
}

/// Reads `bytes`, a manifest. A document with `manifests` is an index, whatever else it has; one with `config` and
/// `layers` is an image manifest.
fn list(bytes: &[u8]) -> Result<Listed, Error> {
    let document: Document = serde_json::from_slice(bytes)?;
    let descriptors = |list: Vec<Raw>| -> Result<Vec<Descriptor>, Error> {
        if list.len() > MAX_DESCRIPTORS {
            return Err(Error::TooMany);
        }
        list.into_iter().map(Descriptor::try_from).collect()
    };
    match document {
        Document {
            manifests: Some(manifests),
            ..
        } => Ok(Listed::Index(descriptors(manifests)?)),
        Document {
            config: Some(config),
            layers: Some(layers),
            ..
        } => Ok(Listed::Image(config.try_into()?, descriptors(layers)?)),
        _ => Err(Error::Unsupported),
    }
}

/// The digests that `bytes`, a manifest, points to.
///
/// A document with `manifests` is an index, whatever else it has; one with `config` and `layers` is an image manifest.
///
/// # Errors
///
/// When the bytes are no manifest of either kind, or a digest or a size in it is malformed.
pub fn children(bytes: &[u8]) -> Result<Children, Error> {
    let digests = |list: Vec<Descriptor>| list.into_iter().map(|d| d.digest).collect();
    Ok(match list(bytes)? {
        Listed::Index(manifests) => Children::Index {
            manifests: digests(manifests),
        },
        Listed::Image(config, layers) => Children::Image {
            config: config.digest,
            layers: digests(layers),
        },
    })
}

/// The descriptors of what `bytes`, a manifest, points to, the config first, as [`children`] reads them.
///
/// # Errors
///
/// As [`children`].
pub fn descriptors(bytes: &[u8]) -> Result<Vec<Descriptor>, Error> {
    Ok(match list(bytes)? {
        Listed::Index(manifests) => manifests,
        Listed::Image(config, layers) => std::iter::once(config).chain(layers).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(n: u8) -> String {
        format!("sha256:{}", format!("{n:02x}").repeat(32))
    }

    /// A check of a tag names the digest of what upstream answers this `Accept`, which must be what the runtime gets
    /// (D331): an index when upstream holds one, as both runtimes accept the OCI and Docker v2 indexes. containerd
    /// v2.4.3 asks for these four and `*/*` (`core/remotes/docker/resolver.go:173-177`); CRI-O v1.37.5 for these four
    /// and Docker schema 1, which containerd refuses and no manifest the mirror serves is
    /// (`vendor/go.podman.io/image/v5/manifest/manifest.go:56-63`).
    #[test]
    fn the_accept_of_a_check_takes_every_index_and_image_manifest_both_runtimes_take() {
        let runtimes = [
            "application/vnd.docker.distribution.manifest.v2+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.oci.image.index.v1+json",
        ];
        let mut accepted: Vec<&str> = ACCEPT.split(", ").collect();
        let mut wanted = runtimes.to_vec();
        accepted.sort_unstable();
        wanted.sort_unstable();
        assert_eq!(accepted, wanted);
    }

    #[test]
    fn an_image_manifest_points_to_its_config_and_layers_in_order() {
        let text = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"x","digest":"{}","size":1}},"layers":[{{"digest":"{}","size":1}},{{"digest":"{}"}}]}}"#,
            digest(1),
            digest(2),
            digest(3)
        );
        let parsed = children(text.as_bytes()).unwrap();
        assert_eq!(
            parsed,
            Children::Image {
                config: Digest::parse(&digest(1)).unwrap(),
                layers: vec![
                    Digest::parse(&digest(2)).unwrap(),
                    Digest::parse(&digest(3)).unwrap()
                ],
            }
        );
        assert_eq!(
            parsed
                .digests()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [digest(1), digest(2), digest(3)]
        );
    }

    #[test]
    fn an_index_and_a_docker_manifest_list_point_to_their_manifests() {
        for media_type in [
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json",
        ] {
            let text = format!(
                r#"{{"schemaVersion":2,"mediaType":"{media_type}","manifests":[{{"digest":"{}","platform":{{"os":"linux","architecture":"arm64"}}}},{{"digest":"{}"}}]}}"#,
                digest(4),
                digest(5)
            );
            assert_eq!(
                children(text.as_bytes()).unwrap(),
                Children::Index {
                    manifests: vec![
                        Digest::parse(&digest(4)).unwrap(),
                        Digest::parse(&digest(5)).unwrap()
                    ],
                }
            );
        }
        let empty = children(br#"{"manifests":[]}"#).unwrap();
        assert_eq!(
            empty,
            Children::Index {
                manifests: Vec::new()
            }
        );
        assert_eq!(empty.digests().count(), 0);
    }

    #[test]
    fn what_is_no_manifest_is_refused() {
        for text in [
            "",
            "[]",
            "{}",
            r#"{"schemaVersion":1,"fsLayers":[{"blobSum":"sha256:x"}]}"#,
            r#"{"config":{"digest":"sha256:00"}}"#,
            r#"{"layers":[]}"#,
            r#"{"manifests":[{"digest":"md5:00"}]}"#,
            r#"{"manifests":[{}]}"#,
            r#"{"config":{"digest":"nope"},"layers":[]}"#,
            r#"{"config":{"digest":"sha256:00"},"layers":[{"digest":""}]}"#,
        ] {
            assert!(children(text.as_bytes()).is_err(), "{text:?}");
        }
        assert!(matches!(children(b"{}"), Err(Error::Unsupported)));
        assert!(matches!(
            children(br#"{"manifests":[{"digest":"x"}]}"#),
            Err(Error::Digest(_))
        ));
    }

    #[test]
    fn a_manifest_with_too_many_descriptors_is_refused() {
        let item = format!(r#"{{"digest":"{}"}}"#, digest(7));
        let list = vec![item; MAX_DESCRIPTORS + 1].join(",");
        let text = format!(r#"{{"manifests":[{list}]}}"#);
        assert!(matches!(children(text.as_bytes()), Err(Error::TooMany)));
        let list = vec![format!(r#"{{"digest":"{}"}}"#, digest(7)); MAX_DESCRIPTORS].join(",");
        assert!(children(format!(r#"{{"manifests":[{list}]}}"#).as_bytes()).is_ok());
        assert!(matches!(
            children(
                format!(
                    r#"{{"config":{{"digest":"{}"}},"layers":[{}]}}"#,
                    digest(1),
                    vec![format!(r#"{{"digest":"{}"}}"#, digest(7)); MAX_DESCRIPTORS + 1].join(",")
                )
                .as_bytes()
            ),
            Err(Error::TooMany)
        ));
    }

    #[test]
    fn descriptors_give_their_sizes_the_config_first() {
        let text = format!(
            r#"{{"config":{{"digest":"{}","size":7}},"layers":[{{"digest":"{}","size":300000}},{{"digest":"{}"}}]}}"#,
            digest(1),
            digest(2),
            digest(3)
        );
        let sizes: Vec<_> = descriptors(text.as_bytes())
            .unwrap()
            .into_iter()
            .map(|d| (d.digest.to_string(), d.size))
            .collect();
        assert_eq!(
            sizes,
            [
                (digest(1), Some(7)),
                (digest(2), Some(300_000)),
                (digest(3), None)
            ]
        );
        let index = format!(r#"{{"manifests":[{{"digest":"{}","size":9}}]}}"#, digest(4));
        assert_eq!(descriptors(index.as_bytes()).unwrap()[0].size, Some(9));
        // A size that is no byte count is a malformed manifest.
        let negative = format!(
            r#"{{"manifests":[{{"digest":"{}","size":-1}}]}}"#,
            digest(4)
        );
        assert!(children(negative.as_bytes()).is_err());
    }

    #[test]
    fn an_index_wins_over_a_config() {
        let text = format!(
            r#"{{"config":{{"digest":"{}"}},"layers":[],"manifests":[{{"digest":"{}"}}]}}"#,
            digest(1),
            digest(2)
        );
        assert!(matches!(
            children(text.as_bytes()),
            Ok(Children::Index { .. })
        ));
    }
}
