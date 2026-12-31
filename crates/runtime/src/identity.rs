// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The image identity of a container the runtime creates, and the names policies match, read from NRI's
//! `CreateContainer` (D15, D65, D169, D170).
//!
//! The gate holds the [`NodeIdentity`] of the node's runtime, which its `Configure` names, and asks it for each
//! container. On containerd 2.4 the request names the digest the image was listed with; on containerd 2.3 it names the
//! image by the name the pod asked for, which containerd's image store resolves; on CRI-O it names the image ID, which
//! the agent's copy of the image list maps to the image's listed manifests and names.
//!
//! Policies and exemptions match the name the pod asked for when the runtime gives it and names the image by it; else
//! every name the runtime has for the image, so that another name of it never chooses a laxer policy (D179).

pub mod annotation;
pub mod volume;

use std::collections::HashMap;
use std::future::pending;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arc_swap::ArcSwap;
use speculaire_nri::create::{Container, Mount, Pod};
use speculaire_oci::reference::{Digest, Repository};
use speculaire_oci::tagged::Tagged;
use tokio::sync::Notify;
use tracing::debug;

use self::annotation::Annotation;
use self::volume::{UNIDENTIFIED, Volume};
use crate::crio::CriO;
use crate::images::{Image, List, RepoDigest, image_id};
use crate::version::Release;

/// The annotation CRI-O puts its image ID in, after the pod's own (v1.37.2 `internal/annotations/annotations.go`).
pub const IMAGE_REF: &str = "io.kubernetes.cri-o.ImageRef";

/// Why no identity is read when the request carries none: an `Unverifiable` reason.
pub const MISSING: &str = "no image identity in the request";

/// Why a CRI-O image ID has no identity: it is no digest, or no manifest listed for its image has it as config digest
/// (D65, D172); an `Unverifiable` reason.
pub const NOT_CONFIG: &str = "image ID is not a config digest";

/// Why a container is rejected whose snapshot is not its image's: a `Rejected` reason (D15).
pub const MISMATCH: &str = "image identity mismatch";

/// The containerd release from which NRI's `Container.image` names the image (v2.4.0 `internal/nri/container.go:91`,
/// D242).
const IMAGE_FIELD: Release = Release::new(2, 4, 0);

/// What a request says about the image of the container it creates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Identified<'a> {
    /// containerd's: the digest the image was listed with, and the name the pod asked for, which names the image (D15,
    /// D179).
    Listed {
        /// The image's target digest, which the engine keys verdicts by: the index of a multi-platform image.
        digest: Digest,
        /// The pod's image: a tag, a repository digest, or a short name of either.
        name: &'a str,
    },
    /// containerd 2.4's when the name the pod asked for is missing or not yet among the image's listed names: the
    /// digest it was listed with, and every repository the request and the list name it by (D179).
    Unconfirmed {
        /// The image's target digest, as `Listed`'s.
        digest: Digest,
        /// The repositories, each once.
        names: Vec<String>,
    },
    /// CRI-O's: the image of the ID, as last listed; its repository digests are its listed manifests (D65).
    Image(Arc<Image>),
    /// CRI-O's: an image ID the agent's copy of the image list lacks, until a list names it (D172).
    Unlisted,
    /// containerd 2.3's: the container's snapshot does not rest on the image its name resolves to; [`MISMATCH`].
    Mismatched,
    /// No identity, and why, as an `Unverifiable` reason.
    Unknown(&'static str),
}

impl Identified<'_> {
    /// The image identity: containerd's listed digest, or CRI-O's image ID; none when no listed image is read (D15).
    #[must_use]
    pub fn identity(&self) -> Option<&Digest> {
        match self {
            Self::Listed { digest, .. } | Self::Unconfirmed { digest, .. } => Some(digest),
            Self::Image(image) => Some(&image.id),
            Self::Unlisted | Self::Mismatched | Self::Unknown(_) => None,
        }
    }

    /// The digests the engine keys the image's verdicts by: its listed manifests, each once.
    pub fn digests(&self) -> impl Iterator<Item = &Digest> {
        let (listed, repo_digests): (_, &[RepoDigest]) = match self {
            Self::Listed { digest, .. } | Self::Unconfirmed { digest, .. } => (Some(digest), &[]),
            Self::Image(image) => (None, &image.repo_digests),
            Self::Unlisted | Self::Mismatched | Self::Unknown(_) => (None, &[]),
        };
        let unique = repo_digests
            .iter()
            .enumerate()
            .filter(|&(i, repo)| {
                repo_digests[..i]
                    .iter()
                    .all(|seen| seen.digest != repo.digest)
            })
            .map(|(_, repo)| &repo.digest);
        listed.into_iter().chain(unique)
    }

    /// The names policies and exemptions match: the one the pod asked for when it is known to name the image; else
    /// every repository the image has, each once, and each must pass and be exempt (D65, D179).
    pub fn names(&self) -> impl Iterator<Item = &str> {
        let (listed, unconfirmed, image): (_, &[String], _) = match self {
            Self::Listed { name, .. } => (Some(*name), &[], None),
            Self::Unconfirmed { names, .. } => (None, names, None),
            Self::Image(image) => (None, &[], Some(image.as_ref())),
            Self::Unlisted | Self::Mismatched | Self::Unknown(_) => (None, &[], None),
        };
        let repositories = image.into_iter().flat_map(repositories);
        let unconfirmed = unconfirmed.iter().map(String::as_str);
        listed.into_iter().chain(unconfirmed).chain(repositories)
    }
}

/// Every repository of `image`, by a repository digest or a tag, in list order, each once.
fn repositories(image: &Image) -> impl Iterator<Item = &str> {
    let all = || {
        let digests = image
            .repo_digests
            .iter()
            .map(|repo| repo.repository.as_str());
        digests.chain(image.tags.iter().map(Tagged::name))
    };
    all()
        .enumerate()
        .filter(move |&(i, name)| all().take(i).all(|seen| seen != name))
        .map(|(_, name)| name)
}

/// A copy of the runtime's image list, by image ID.
#[derive(Debug, Default)]
struct ById(ArcSwap<HashMap<Digest, Arc<Image>>>);

impl ById {
    fn keep(&self, list: &List) {
        self.0.store(Arc::clone(&list.images));
    }

    fn get(&self, id: &Digest) -> Option<Arc<Image>> {
        self.0.load().get(id).cloned()
    }
}

/// containerd 2.4's path, `nri`: `Container.image`, which containerd fills from 2.4 (D15, D242), and the name the pod
/// asked for, which containerd annotates; the image's listed names confirm the pod's (D179).
///
/// `Container.image.name` is the first of the image's names in containerd's order, whichever the pod asked for
/// (v2.4.2 `internal/cri/server/container_create.go:331`), so no policy is chosen by it alone.
#[derive(Debug, Default)]
pub struct Nri {
    images: ById,
}

impl Nri {
    /// Replaces the images whose names confirm the pod's with `list`'s.
    pub fn keep(&self, list: &List) {
        self.images.keep(list);
    }

    /// The image identity of `container`.
    #[must_use]
    pub fn read<'a>(&self, container: &Container<'a>) -> Identified<'a> {
        let Some(image) = container.image else {
            return Identified::Unknown(MISSING);
        };
        let digest = match Digest::parse(image.digest) {
            Ok(digest) if !image.name.is_empty() => digest,
            _ => return Identified::Unknown(MISSING),
        };
        let asked = container.annotations.get(annotation::IMAGE_NAME);
        let repository = asked.and_then(|asked| Repository::parse(asked).ok());
        let listed = image_id(image.config_digest).and_then(|id| self.images.get(&id));
        if let (Some(asked), Some(repository), Some(listed)) = (asked, &repository, &listed)
            && repositories(listed).any(|name| name == repository.as_str())
        {
            // containerd's digest is its first name's: of the pod's repository, a manifest the list gives it stands in.
            let mut pulled = listed
                .repo_digests
                .iter()
                .filter(|pulled| pulled.repository == repository.as_str())
                .map(|pulled| &pulled.digest);
            let digest = if pulled.clone().any(|pulled| *pulled == digest) {
                digest
            } else {
                pulled.next().cloned().unwrap_or(digest)
            };
            return Identified::Listed {
                digest,
                name: asked,
            };
        }
        let first = Repository::parse(image.name).ok();
        let mut names: Vec<String> = Vec::new();
        let all = repository.iter().chain(&first).map(Repository::as_str);
        for name in all.chain(listed.iter().flat_map(|listed| repositories(listed))) {
            if !names.iter().any(|seen| seen == name) {
                names.push(name.to_owned());
            }
        }
        Identified::Unconfirmed { digest, names }
    }

    /// The image of `volume`, by every repository of the images listed with its target digest: containerd says none the
    /// pod asked for (D390). Unlisted until a list has that digest.
    fn volume(&self, volume: Volume<'_>) -> Identified<'static> {
        let Volume::Target(hex) = volume else {
            return Identified::Unknown(UNIDENTIFIED);
        };
        let Some(digest) = image_id(hex) else {
            return Identified::Unknown(UNIDENTIFIED);
        };
        let mut names: Vec<String> = Vec::new();
        for image in self.images.0.load().values() {
            if image.repo_digests.iter().all(|repo| repo.digest != digest) {
                continue;
            }
            for name in repositories(image) {
                if !names.iter().any(|seen| seen == name) {
                    names.push(name.to_owned());
                }
            }
        }
        if names.is_empty() {
            return Identified::Unlisted;
        }
        Identified::Unconfirmed { digest, names }
    }
}

/// CRI-O's path, `image_id`: the image ID of [`IMAGE_REF`], looked up in a copy of the image list (D65).
#[derive(Debug, Default)]
pub struct ImageId {
    images: ById,
    /// The CRI-O whose store says which image a volume mounts; without it, no volume has an identity.
    crio: Option<CriO>,
}

impl ImageId {
    /// Replaces the images looked up with `list`'s.
    pub fn keep(&self, list: &List) {
        self.images.keep(list);
    }

    /// The image identity of `container`.
    #[must_use]
    pub fn read(&self, container: &Container<'_>) -> Identified<'static> {
        let Some(id) = container.annotations.get(IMAGE_REF) else {
            return Identified::Unknown(MISSING);
        };
        let Some(id) = image_id(id) else {
            return Identified::Unknown(NOT_CONFIG);
        };
        match self.images.get(&id) {
            Some(image) => Identified::Image(image),
            None => Identified::Unlisted,
        }
    }

    /// The images `volume` may be of: every one on the layer it mounts, as nothing tells them apart (D390).
    async fn volume(&self, volume: Volume<'_>) -> Vec<Identified<'static>> {
        let unknown = || vec![Identified::Unknown(UNIDENTIFIED)];
        let (bound, at) = match volume {
            Volume::Layer(layer) => (false, layer.to_owned()),
            Volume::Bound(path) => (true, path.to_owned()),
            Volume::Target(_) | Volume::Unknown => return unknown(),
        };
        let Some(crio) = self.crio.clone() else {
            return unknown();
        };
        let read = tokio::task::spawn_blocking(move || {
            crio.mounted(if bound {
                Volume::Bound(&at)
            } else {
                Volume::Layer(&at)
            })
        });
        let ids = match read.await.expect("reading CRI-O's store does not panic") {
            Ok(ids) => ids,
            Err(err) => {
                debug!(%err, "the image of a volume cannot be looked up");
                return unknown();
            }
        };
        if ids.is_empty() {
            return unknown();
        }
        let identified = ids.iter().map(|id| match image_id(id) {
            Some(id) => self
                .images
                .get(&id)
                .map_or(Identified::Unlisted, Identified::Image),
            None => Identified::Unknown(NOT_CONFIG),
        });
        identified.collect()
    }
}

/// How the node's runtime reads a container's image identity.
///
/// The runtime's name chooses between containerd's paths and CRI-O's (D169): CRI-O announces NRI v0.12.2 from 1.37 yet
/// fills no `Container.image`, and 1.35 and 1.36 announce none NRI reads. containerd's version chooses between its two
/// at each `Configure` (D170, D242).
#[derive(Debug)]
pub enum NodeIdentity {
    /// containerd's: `nri` until a `Configure` names a containerd below 2.4, `annotation` from then on.
    Containerd {
        /// The `annotation` path, boxed as it is the larger by far.
        annotation: Box<Annotation>,
        /// The `nri` path.
        nri: Nri,
        /// Whether the last `Configure` chose it.
        annotated: AtomicBool,
        /// Told when a `Configure` chooses it: [`NodeIdentity::follow`] waits for the first.
        chosen: Notify,
    },
    /// CRI-O's.
    ImageId(ImageId),
}

impl NodeIdentity {
    /// containerd's paths, `annotation` reading its image store and snapshots through `annotation`.
    #[must_use]
    pub fn containerd(annotation: Annotation) -> Self {
        Self::Containerd {
            annotation: Box::new(annotation),
            nri: Nri::default(),
            annotated: AtomicBool::new(false),
            chosen: Notify::new(),
        }
    }

    /// CRI-O's path, without a store to find the images of volumes in: each is unidentified.
    #[must_use]
    pub fn crio() -> Self {
        Self::ImageId(ImageId::default())
    }

    /// CRI-O's path, finding the images of volumes in the store of `crio` (D390).
    #[must_use]
    pub fn crio_at(crio: CriO) -> Self {
        Self::ImageId(ImageId {
            crio: Some(crio),
            ..ImageId::default()
        })
    }

    /// What `mount` says as an image volume; none when it is another mount.
    fn volume<'a>(&self, mount: &Mount<'a>) -> Option<Volume<'a>> {
        match self {
            Self::Containerd { .. } => volume::of_containerd(mount),
            Self::ImageId(_) => volume::of_crio(mount),
        }
    }

    /// Whether `container` mounts an image volume, whose image [`Self::volumes`] reads (D390). Allocates nothing.
    #[must_use]
    pub fn has_volumes(&self, container: &Container<'_>) -> bool {
        container
            .mounts
            .iter()
            .any(|mount| self.volume(&mount).is_some())
    }

    /// The identity of each image `container` mounts as a volume, each mount once: a container may start only when
    /// every one of them may (D390).
    pub async fn volumes(&self, container: &Container<'_>) -> Vec<Identified<'static>> {
        let mut volumes: Vec<Volume<'_>> = Vec::new();
        for mount in container.mounts.iter() {
            if let Some(volume) = self.volume(&mount)
                && !volumes.contains(&volume)
            {
                volumes.push(volume);
            }
        }
        let mut images = Vec::with_capacity(volumes.len());
        for volume in volumes {
            match self {
                Self::Containerd { nri, .. } => images.push(nri.volume(volume)),
                Self::ImageId(image_id) => images.extend(image_id.volume(volume).await),
            }
        }
        images
    }

    /// Chooses containerd's path by the runtime version `Configure` names: `nri` from v2.4.0, `annotation` below it or
    /// when the version does not parse, since containerd annotates every version's containers (D170, D242). Returns the
    /// path.
    pub fn configure(&self, runtime_version: &str) -> &'static str {
        if let Self::Containerd {
            annotation,
            annotated,
            chosen,
            ..
        } = self
        {
            let annotate =
                Release::parse(runtime_version).is_none_or(|version| version < IMAGE_FIELD);
            if annotate {
                annotation.configure();
                chosen.notify_one();
            }
            annotated.store(annotate, Ordering::Relaxed);
        }
        self.path()
    }

    /// The path, as `speculaire_identity_path` labels it.
    #[must_use]
    pub fn path(&self) -> &'static str {
        match self {
            Self::Containerd { annotated, .. } if annotated.load(Ordering::Relaxed) => "annotation",
            Self::Containerd { .. } => "nri",
            Self::ImageId(_) => "image_id",
        }
    }

    /// The identity of `container`, created in `pod`, when it needs no call to the runtime: always on `nri` and
    /// `image_id`, on `annotation` when the image's chain ID is kept and the snapshot's prepare event read. On a listed
    /// image, it allocates nothing on `nri` and `image_id` (D189).
    #[must_use]
    pub fn identify_now<'a>(
        &'a self,
        pod: &Pod<'_>,
        container: &Container<'a>,
    ) -> Option<Identified<'a>> {
        match self.read(container) {
            Ok(identified) => Some(identified),
            Err(annotation) => annotation.identify_now(pod, container),
        }
    }

    /// The identity of `container` read from memory, or the `annotation` path that asks for it.
    fn read<'a>(&'a self, container: &Container<'a>) -> Result<Identified<'a>, &'a Annotation> {
        match self {
            Self::Containerd {
                annotation,
                annotated,
                ..
            } if annotated.load(Ordering::Relaxed) => Err(annotation),
            Self::Containerd { nri, .. } => Ok(nri.read(container)),
            Self::ImageId(image_id) => Ok(image_id.read(container)),
        }
    }

    /// The image name of `container` for the `gate` audit event (D173, D179): the names policies and exemptions matched
    /// in `identified`, comma-separated; on containerd, its pod-spec string when `identified` has none.
    #[must_use]
    pub fn image_name(
        &self,
        container: &Container<'_>,
        identified: Option<&Identified<'_>>,
    ) -> String {
        let names = identified
            .map(|identified| identified.names().collect::<Vec<_>>().join(", "))
            .unwrap_or_default();
        match self {
            Self::Containerd { .. } if names.is_empty() => container
                .annotations
                .get(annotation::IMAGE_NAME)
                .unwrap_or_default()
                .to_owned(),
            Self::Containerd { .. } | Self::ImageId(_) => names,
        }
    }

    /// Gives the path the runtime's image list, at each change: CRI-O's maps image IDs with it, containerd 2.4's
    /// confirms the pod's image name with it.
    pub fn keep(&self, list: &List) {
        match self {
            Self::Containerd { nri, .. } => nri.keep(list),
            Self::ImageId(image_id) => image_id.keep(list),
        }
    }

    /// Follows what `annotation` reads besides the image list, containerd's image store and snapshots, from the first
    /// `Configure` that chooses it until the agent stops: `nri` reads neither (D368). Never returns.
    pub async fn follow(&self) {
        if let Self::Containerd {
            annotation, chosen, ..
        } = self
        {
            chosen.notified().await;
            annotation.follow().await;
        }
        pending::<()>().await;
    }

    /// The image identity of `container`, created in `pod`, and its names.
    pub async fn identify<'a>(
        &'a self,
        pod: &Pod<'_>,
        container: &Container<'a>,
    ) -> Identified<'a> {
        match self.read(container) {
            Ok(identified) => identified,
            Err(annotation) => annotation.identify(pod, container).await,
        }
    }
}

#[cfg(test)]
mod tests;
