// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A `CreateContainerRequest` read in place: the fields the gate reads, borrowed from the message (D189).
//!
//! The runtime sends the container whole, a few KiB of environment, hooks and Linux settings the gate never reads.
//! Read here, it costs one pass that skips them by wire type and allocates nothing. The fields are those of NRI
//! v0.12.3's `pkg/api/api.proto`: `CreateContainerRequest` (`:243-248`), `PodSandbox` (`:392-403`), `Container`
//! (`:416-439`), `Image` (`:442-452`) and `Mount` (`:464-469`). A message written twice merges as protobuf merges it: a
//! string is the last one written, mounts and annotations are all of them, a later key replacing an earlier one. Fields
//! left unread are skipped without a look, where prost refuses one of the wrong wire type or a string that is not UTF-8.
//!
//! The same types view what prost decoded, such as `Synchronize`'s containers.

use std::collections::HashMap;
use std::fmt;

use crate::api;
pub use crate::wire::Error;
use crate::wire::{Value, fields};

/// `CreateContainerRequest.pod`.
const POD: u32 = 1;
/// `CreateContainerRequest.container`.
const CONTAINER: u32 = 2;
/// `annotations`, in `PodSandbox` and `Container` both.
const ANNOTATIONS: u32 = 6;
/// `Container.mounts`.
const MOUNTS: u32 = 9;
/// `Mount.options`.
const OPTIONS: u32 = 4;

/// A container about to be created, and its pod.
#[derive(Debug, Clone, Copy, Default)]
pub struct Request<'a> {
    /// The pod, which NRI always sends.
    pub pod: Option<Pod<'a>>,
    /// The container.
    pub container: Option<Container<'a>>,
}

/// The fields of `PodSandbox` the gate reads.
#[derive(Debug, Clone, Copy, Default)]
pub struct Pod<'a> {
    /// `name`, 2.
    pub name: &'a str,
    /// `namespace`, 4.
    pub namespace: &'a str,
    /// `annotations`, 6.
    pub annotations: Annotations<'a>,
    /// `runtime_handler`, 7.
    pub runtime_handler: &'a str,
}

/// The fields of `Container` the gate reads.
#[derive(Debug, Clone, Copy, Default)]
pub struct Container<'a> {
    /// `id`, 1.
    pub id: &'a str,
    /// `name`, 3.
    pub name: &'a str,
    /// `annotations`, 6.
    pub annotations: Annotations<'a>,
    /// `mounts`, 9.
    pub mounts: Mounts<'a>,
    /// `image`, 22, which NRI v0.12.2 added.
    pub image: Option<Image<'a>>,
}

/// `Mount`.
#[derive(Debug, Clone, Copy, Default)]
pub struct Mount<'a> {
    /// `destination`, 1.
    pub destination: &'a str,
    /// `type`, 2.
    pub kind: &'a str,
    /// `source`, 3.
    pub source: &'a str,
    /// `options`, 4.
    pub options: Options<'a>,
}

/// A container's mounts, read where they are on each pass.
#[derive(Clone, Copy)]
pub struct Mounts<'a>(Listed<'a, api::Mount>);

/// A mount's options, read where they are on each pass.
#[derive(Clone, Copy)]
pub struct Options<'a>(Listed<'a, String>);

/// Where a repeated field is read from.
enum Listed<'a, T> {
    /// The bytes it is written in: the request for mounts, the mount for options.
    Wire(&'a [u8]),
    /// What prost decoded.
    Decoded(&'a [T]),
}

// Derived, both would ask `T: Copy`, which only its slice needs to be.
impl<T> Clone for Listed<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Listed<'_, T> {}

impl<'a, T> Listed<'a, T> {
    /// The bytes and what prost decoded, one of them empty.
    fn split(self) -> (&'a [u8], &'a [T]) {
        match self {
            Self::Wire(bytes) => (bytes, &[]),
            Self::Decoded(decoded) => (&[], decoded),
        }
    }
}

/// `Image`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Image<'a> {
    /// `name`, 1.
    pub name: &'a str,
    /// `digest`, 2.
    pub digest: &'a str,
    /// `config_digest`, 3.
    pub config_digest: &'a str,
}

/// A pod's or container's annotations.
#[derive(Clone, Copy)]
pub struct Annotations<'a>(Source<'a>);

/// Where annotations are read from.
#[derive(Clone, Copy)]
enum Source<'a> {
    /// Where they are written, on each lookup.
    Wire {
        /// The request, whose every annotation [`Request::read`] read.
        request: &'a [u8],
        /// The request's field they are in: [`POD`] or [`CONTAINER`].
        holder: u32,
    },
    /// What prost decoded.
    Decoded(&'a HashMap<String, String>),
}

impl<'a> Request<'a> {
    /// Reads `message`, a `CreateContainerRequest`.
    ///
    /// # Errors
    ///
    /// When a field read is not protobuf, or not of its type.
    pub fn read(message: &'a [u8]) -> Result<Self, Error> {
        let mut request = Self::default();
        let annotations = |holder| {
            Annotations(Source::Wire {
                request: message,
                holder,
            })
        };
        for field in fields(message) {
            match field? {
                (POD, value) => {
                    let pod = request.pod.get_or_insert_with(|| Pod {
                        annotations: annotations(POD),
                        ..Pod::default()
                    });
                    pod.read(value.bytes(POD)?)?;
                }
                (CONTAINER, value) => {
                    let container = request.container.get_or_insert_with(|| Container {
                        annotations: annotations(CONTAINER),
                        mounts: Mounts(Listed::Wire(message)),
                        ..Container::default()
                    });
                    container.read(value.bytes(CONTAINER)?)?;
                }
                _ => {}
            }
        }
        Ok(request)
    }
}

impl<'a> Pod<'a> {
    fn read(&mut self, message: &'a [u8]) -> Result<(), Error> {
        for field in fields(message) {
            match field? {
                (field @ 2, value) => self.name = value.string(field)?,
                (field @ 4, value) => self.namespace = value.string(field)?,
                (ANNOTATIONS, value) => {
                    entry(value)?;
                }
                (field @ 7, value) => self.runtime_handler = value.string(field)?,
                _ => {}
            }
        }
        Ok(())
    }
}

impl<'a> Container<'a> {
    fn read(&mut self, message: &'a [u8]) -> Result<(), Error> {
        for field in fields(message) {
            match field? {
                (field @ 1, value) => self.id = value.string(field)?,
                (field @ 3, value) => self.name = value.string(field)?,
                (ANNOTATIONS, value) => {
                    entry(value)?;
                }
                (MOUNTS, value) => {
                    Mount::read(value)?;
                }
                (field @ 22, value) => self
                    .image
                    .get_or_insert_default()
                    .read(value.bytes(field)?)?,
                _ => {}
            }
        }
        Ok(())
    }
}

impl<'a> Mount<'a> {
    fn read(value: Value<'a>) -> Result<Self, Error> {
        let message = value.bytes(MOUNTS)?;
        let mut mount = Self {
            options: Options(Listed::Wire(message)),
            ..Self::default()
        };
        for field in fields(message) {
            match field? {
                (field @ 1, value) => mount.destination = value.string(field)?,
                (field @ 2, value) => mount.kind = value.string(field)?,
                (field @ 3, value) => mount.source = value.string(field)?,
                (OPTIONS, value) => {
                    value.string(OPTIONS)?;
                }
                _ => {}
            }
        }
        Ok(mount)
    }
}

impl<'a> Mounts<'a> {
    /// Each mount, in the order written.
    pub fn iter(&self) -> impl Iterator<Item = Mount<'a>> + use<'a> {
        let (request, decoded) = self.0.split();
        // `Request::read` read every field on this way: none fails.
        let wire = fields(request)
            .filter_map(Result::ok)
            .filter(|&(field, _)| field == CONTAINER)
            .filter_map(|(field, value)| value.bytes(field).ok())
            .flat_map(|container| fields(container).filter_map(Result::ok))
            .filter(|&(field, _)| field == MOUNTS)
            .filter_map(|(_, value)| Mount::read(value).ok());
        wire.chain(decoded.iter().map(Mount::from))
    }
}

impl Default for Mounts<'_> {
    fn default() -> Self {
        Self(Listed::Wire(&[]))
    }
}

impl fmt::Debug for Mounts<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> Options<'a> {
    /// Each option, in the order written.
    pub fn iter(&self) -> impl Iterator<Item = &'a str> + use<'a> {
        let (mount, decoded) = self.0.split();
        // `Mount::read` read each of them: none fails.
        let wire = fields(mount)
            .filter_map(Result::ok)
            .filter(|&(field, _)| field == OPTIONS)
            .filter_map(|(field, value)| value.string(field).ok());
        wire.chain(decoded.iter().map(String::as_str))
    }
}

impl Default for Options<'_> {
    fn default() -> Self {
        Self(Listed::Wire(&[]))
    }
}

impl fmt::Debug for Options<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> Image<'a> {
    fn read(&mut self, message: &'a [u8]) -> Result<(), Error> {
        for field in fields(message) {
            match field? {
                (field @ 1, value) => self.name = value.string(field)?,
                (field @ 2, value) => self.digest = value.string(field)?,
                (field @ 3, value) => self.config_digest = value.string(field)?,
                _ => {}
            }
        }
        Ok(())
    }
}

impl<'a> Annotations<'a> {
    /// The value of annotation `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&'a str> {
        match self.0 {
            Source::Wire { .. } => self
                .iter()
                .filter(|&(written, _)| written == key)
                .last()
                .map(|(_, value)| value),
            Source::Decoded(map) => map.get(key).map(String::as_str),
        }
    }

    /// Each annotation as written: of two with one key, [`Self::get`] reads the later.
    pub fn iter(&self) -> impl Iterator<Item = (&'a str, &'a str)> + use<'a> {
        let (wire, decoded) = match self.0 {
            Source::Wire { request, holder } => (Some((request, holder)), None),
            Source::Decoded(map) => (None, Some(map)),
        };
        // `Request::read` read every field on this way: none fails.
        let wire = wire.into_iter().flat_map(|(request, holder)| {
            fields(request)
                .filter_map(Result::ok)
                .filter_map(move |(field, value)| (field == holder).then_some(value))
                .filter_map(move |value| value.bytes(holder).ok())
                .flat_map(|message| fields(message).filter_map(Result::ok))
                .filter_map(|(field, value)| {
                    (field == ANNOTATIONS).then(|| entry(value).ok()).flatten()
                })
        });
        let decoded = decoded
            .into_iter()
            .flatten()
            .map(|(key, value)| (key.as_str(), value.as_str()));
        wire.chain(decoded)
    }
}

impl Default for Annotations<'_> {
    fn default() -> Self {
        Self(Source::Wire {
            request: &[],
            holder: POD,
        })
    }
}

impl fmt::Debug for Annotations<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

impl<'a> From<&'a api::CreateContainerRequest> for Request<'a> {
    fn from(request: &'a api::CreateContainerRequest) -> Self {
        Self {
            pod: request.pod.as_ref().map(Pod::from),
            container: request.container.as_ref().map(Container::from),
        }
    }
}

impl<'a> From<&'a api::PodSandbox> for Pod<'a> {
    fn from(pod: &'a api::PodSandbox) -> Self {
        Self {
            name: &pod.name,
            namespace: &pod.namespace,
            annotations: Annotations(Source::Decoded(&pod.annotations)),
            runtime_handler: &pod.runtime_handler,
        }
    }
}

impl<'a> From<&'a api::Container> for Container<'a> {
    fn from(container: &'a api::Container) -> Self {
        Self {
            id: &container.id,
            name: &container.name,
            annotations: Annotations(Source::Decoded(&container.annotations)),
            mounts: Mounts(Listed::Decoded(&container.mounts)),
            image: container.image.as_ref().map(|image| Image {
                name: &image.name,
                digest: &image.digest,
                config_digest: &image.config_digest,
            }),
        }
    }
}

impl<'a> From<&'a api::Mount> for Mount<'a> {
    fn from(mount: &'a api::Mount) -> Self {
        Self {
            destination: &mount.destination,
            kind: &mount.r#type,
            source: &mount.source,
            options: Options(Listed::Decoded(&mount.options)),
        }
    }
}

/// A map entry's key and value, each empty when unwritten.
fn entry(value: Value<'_>) -> Result<(&str, &str), Error> {
    let mut entry = ("", "");
    for field in fields(value.bytes(ANNOTATIONS)?) {
        match field? {
            (field @ 1, value) => entry.0 = value.string(field)?,
            (field @ 2, value) => entry.1 = value.string(field)?,
            _ => {}
        }
    }
    Ok(entry)
}

#[cfg(test)]
mod tests;
