// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The agent's state on the node, removed as it stops once `unconfigure` has run (D276): the chart's `pre-delete` hook
//! runs it while the agents run (D212), and the unit's removal before the agent stops (`docs/install.md` § Removal).

use std::io;
use std::path::{Path, PathBuf};

use speculaire_pki::mirror::Part;
use tracing::{info, warn};

use crate::config::Config;

/// Where the agent keeps its state, from the config read at start: every key is restart-only, so a reload moves none.
pub(crate) struct State {
    /// `mirror.directory`, which `unconfigure` empties of the mirror's certificates.
    mirror: PathBuf,
    /// `verify.tuf_cache`, `verify.cache`, `artifacts.directory` and `blob_cache.directory`.
    kept: [PathBuf; 4],
}

impl State {
    pub(crate) fn new(config: &Config) -> Self {
        Self {
            mirror: config.mirror.directory.get().get().to_owned(),
            kept: [
                config.verify.tuf_cache.get().get().to_owned(),
                config.verify.cache.get().get().to_owned(),
                config.artifacts.directory.get().get().to_owned(),
                config.blob_cache.directory.get().get().to_owned(),
            ],
        }
    }

    /// Removes the state when the mirror's directory holds none of its certificates, which only `unconfigure` takes
    /// out: the preflight refuses to start without them. Called once the agent wrote its last file, at the end of its
    /// stop. A path already gone is no error; any other failure warns, and the rest is still removed.
    pub(crate) fn remove_if_unconfigured(&self) {
        let configured = Part::ALL
            .iter()
            .any(|part| !matches!(self.mirror.join(part.file_name()).try_exists(), Ok(false)));
        if configured {
            return;
        }
        for path in &self.kept {
            match remove(path) {
                Ok(true) => {
                    info!(path = %path.display(), "unconfigured: removed the agent's state");
                }
                Ok(false) => {}
                Err(error) => {
                    warn!(path = %path.display(), %error, "unconfigured: the agent's state cannot be removed");
                }
            }
        }
    }
}

/// Removes the file or directory at `path`; false when there was none.
fn remove(path: &Path) -> io::Result<bool> {
    let removed = match path.symlink_metadata() {
        Ok(metadata) if metadata.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(error) => Err(error),
    };
    match removed {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    /// A node's paths below `root`, with the mirror's certificates when `configured`, and some state in each.
    fn node(root: &Path, configured: bool) -> State {
        let at = |name: &str| root.join(name).display().to_string();
        let text = format!(
            "[verify]\ntuf_cache = {:?}\ncache = {:?}\n[artifacts]\ndirectory = {:?}\n[blob_cache]\ndirectory = {:?}\n\
             [mirror]\ndirectory = {:?}\n",
            at("tuf"),
            at("cache.bin"),
            at("artifacts"),
            at("blobs"),
            at("mirror"),
        );
        let state = State::new(&config::parse(&text).expect("a valid config").0);
        for dir in ["tuf", "artifacts/roots", "blobs/blobs", "mirror"] {
            std::fs::create_dir_all(root.join(dir)).expect("created");
        }
        for file in [
            "tuf/root.json",
            "artifacts/roots/a.json",
            "blobs/blobs/b",
            "cache.bin",
        ] {
            std::fs::write(root.join(file), b"state").expect("written");
        }
        if configured {
            for part in Part::ALL {
                std::fs::write(root.join("mirror").join(part.file_name()), b"pem")
                    .expect("written");
            }
        }
        state
    }

    fn names(root: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(root)
            .expect("read")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_configured_node_keeps_the_state() {
        let root = tempfile::tempdir().expect("a temporary directory");
        node(root.path(), true).remove_if_unconfigured();
        assert_eq!(
            names(root.path()),
            ["artifacts", "blobs", "cache.bin", "mirror", "tuf"]
        );
    }

    #[test]
    fn one_certificate_left_keeps_the_state() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let state = node(root.path(), false);
        std::fs::write(root.path().join("mirror/ca.crt"), b"pem").expect("written");
        state.remove_if_unconfigured();
        assert_eq!(
            names(root.path()),
            ["artifacts", "blobs", "cache.bin", "mirror", "tuf"]
        );
    }

    #[test]
    fn an_unconfigured_node_loses_the_state_and_keeps_the_rest() {
        let root = tempfile::tempdir().expect("a temporary directory");
        let state = node(root.path(), false);
        std::fs::write(root.path().join("admin"), b"not ours").expect("written");
        state.remove_if_unconfigured();
        assert_eq!(names(root.path()), ["admin", "mirror"]);
        // Once more, with nothing left to remove.
        state.remove_if_unconfigured();
        assert_eq!(names(root.path()), ["admin", "mirror"]);
    }

    #[test]
    fn a_path_gone_is_no_removal_and_any_other_failure_is_an_error() {
        let root = tempfile::tempdir().expect("a temporary directory");
        std::fs::write(root.path().join("file"), b"state").expect("written");
        assert!(matches!(remove(&root.path().join("gone")), Ok(false)));
        // Below a file, as root too: `ENOTDIR`, not `ENOENT`.
        assert!(remove(&root.path().join("file/below")).is_err());
        assert!(matches!(remove(&root.path().join("file")), Ok(true)));
    }
}
