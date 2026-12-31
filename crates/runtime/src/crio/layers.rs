// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which of CRI-O's images a layer of its store is the top of (D390).
//!
//! `images.json` holds each image's ID and its top layer, and in `mapped-layers` the copies made for user namespaces
//! (go.podman.io/storage v1.63.0 `images.go`). The mount of an image volume names that layer alone.

use std::io;

use serde::Deserialize;

use super::{CriO, config};
use crate::identity::volume::{Volume, bound_layer};

/// An image of `images.json`.
#[derive(Debug, Deserialize)]
struct Stored {
    id: String,
    #[serde(default)]
    layer: String,
    #[serde(default, rename = "mapped-layers")]
    mapped: Option<Vec<String>>,
}

/// Why the image of a volume could not be looked up.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    #[error(transparent)]
    Config(#[from] super::Error),
    #[error("{path}: {source}")]
    Read { path: String, source: io::Error },
    #[error("images.json: {0}")]
    Json(#[from] serde_json::Error),
}

impl CriO {
    /// The IDs of the images `volume` may be of: every one whose top layer it mounts, none when it leads to no layer.
    /// Blocks on CRI-O's socket and its store's files.
    pub(crate) fn mounted(&self, volume: Volume<'_>) -> Result<Vec<String>, Error> {
        let read = |path: &str| {
            std::fs::read_to_string(self.paths.at(path)).map_err(|source| Error::Read {
                path: path.to_owned(),
                source,
            })
        };
        let mountinfo;
        let layer = match volume {
            Volume::Layer(layer) => layer,
            Volume::Bound(path) => {
                mountinfo = read("/proc/self/mountinfo")?;
                match bound_layer(&mountinfo, path) {
                    Some(layer) => layer,
                    None => return Ok(Vec::new()),
                }
            }
            Volume::Target(_) | Volume::Unknown => return Ok(Vec::new()),
        };
        let directory = config(&self.socket)?.images_directory()?;
        images_of(&read(&format!("{directory}/images.json"))?, layer)
    }
}

/// The IDs of the images of `json`, an `images.json`, whose top layer is `layer`.
fn images_of(json: &str, layer: &str) -> Result<Vec<String>, Error> {
    let stored: Vec<Stored> = serde_json::from_str(json)?;
    Ok(stored
        .into_iter()
        .filter(|image| {
            image.layer == layer || image.mapped.iter().flatten().any(|mapped| mapped == layer)
        })
        .map(|image| image.id)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_image_on_the_layer_is_found_a_mapped_copy_included() {
        let json = r#"[
            {"id": "a", "layer": "one", "names": ["reg.test/a:1"], "mapped-layers": null},
            {"id": "b", "layer": "one", "mapped-layers": ["two"]},
            {"id": "c", "layer": "three"},
            {"id": "d"}
        ]"#;
        for (layer, ids) in [
            ("one", vec!["a", "b"]),
            ("two", vec!["b"]),
            ("three", vec!["c"]),
            ("four", vec![]),
        ] {
            assert_eq!(images_of(json, layer).unwrap(), ids, "{layer}");
        }
        assert!(images_of("{", "one").is_err());
    }
}
