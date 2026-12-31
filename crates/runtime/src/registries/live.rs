// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A registry config read once and handed to every request without a lock, read again when a file of it changes (D91).

use std::path::PathBuf;
use std::sync::Arc;

use arc_swap::ArcSwap;

use super::{Error, Reloaded};
use crate::watch::Watch;

struct Loaded<T> {
    /// What the value was read from, stamped before the read (D93).
    watch: Watch,
    /// The text of why the last read failed, when no read has worked since.
    value: Result<Arc<T>, String>,
}

/// A value read from files: every reader gets the last one that was valid, and a reader never waits.
pub(crate) struct Live<T> {
    state: ArcSwap<Loaded<T>>,
}

impl<T> Live<T> {
    /// Nothing read yet: [`Live::get`] fails until [`Live::reload`] works.
    pub(crate) fn new() -> Self {
        Self {
            state: ArcSwap::from_pointee(Loaded {
                watch: Watch::default(),
                value: Err("not read yet".to_owned()),
            }),
        }
    }

    /// The value as last read.
    ///
    /// # Errors
    ///
    /// When no read has worked yet.
    pub(crate) fn get(&self) -> Result<Arc<T>, Error> {
        match &self.state.load().value {
            Ok(value) => Ok(Arc::clone(value)),
            Err(why) => Err(Error::Config(why.clone())),
        }
    }

    /// Reads again by `read`, as [`Live::reload`] does, when a watched path changed since the last read began: `None`
    /// when none did.
    pub(crate) fn poll(
        &self,
        read: impl FnMut(&mut Vec<String>) -> (Vec<PathBuf>, Result<T, Error>),
    ) -> Option<Result<Reloaded, Error>> {
        let current = self.state.load();
        let before = current.watch.changed()?;
        Some(self.read(&current, before, read))
    }

    /// Reads again by `read`, which returns the paths its result depends on, and the result, and adds the problems it
    /// found to the list it is given; returns the problems. A read that names a path not stamped before it is read
    /// again once it is, so that a write to the path during the read is a change (D93). A read that fails keeps the
    /// value held, if there is one, and watches the paths it returns with those already watched: a fix to either is a
    /// change, the same failure is not.
    ///
    /// # Errors
    ///
    /// When the read fails.
    pub(crate) fn reload(
        &self,
        read: impl FnMut(&mut Vec<String>) -> (Vec<PathBuf>, Result<T, Error>),
    ) -> Result<Reloaded, Error> {
        let current = self.state.load();
        let before = current.watch.again();
        self.read(&current, before, read)
    }

    /// [`Live::reload`] from `current`, its paths stamped `before` the read.
    #[tracing::instrument(name = "registry config read", level = "debug", skip_all)]
    fn read(
        &self,
        current: &Loaded<T>,
        mut before: Watch,
        mut read: impl FnMut(&mut Vec<String>) -> (Vec<PathBuf>, Result<T, Error>),
    ) -> Result<Reloaded, Error> {
        // Each turn watches more paths, and a read names only the paths its files name: the turns end once those stop
        // naming new ones.
        let (mut paths, value, problems) = loop {
            let mut problems = Vec::new();
            let (paths, value) = read(&mut problems);
            if paths.iter().all(|path| before.stamped(path)) {
                break (paths, value, problems);
            }
            let mut roots = before.roots().to_vec();
            roots.extend(paths);
            before = Watch::new(roots);
        };
        match value {
            Ok(value) => {
                self.state.store(Arc::new(Loaded {
                    watch: before.follow(paths),
                    value: Ok(Arc::new(value)),
                }));
                Ok(Reloaded { problems })
            }
            Err(error) => {
                paths.extend_from_slice(before.roots());
                self.state.store(Arc::new(Loaded {
                    watch: before.follow(paths),
                    value: match &current.value {
                        Ok(held) => Ok(Arc::clone(held)),
                        Err(_) => Err(error.to_string()),
                    },
                }));
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(value: u32) -> (Vec<PathBuf>, Result<u32, Error>) {
        (Vec::new(), Ok(value))
    }

    fn broken(paths: Vec<PathBuf>) -> (Vec<PathBuf>, Result<u32, Error>) {
        (paths, Err(Error::Config("bad".to_owned())))
    }

    #[test]
    fn nothing_is_read_until_a_read_works() {
        let live = Live::<u32>::new();
        assert!(matches!(live.get(), Err(Error::Config(_))));
        assert!(live.reload(|_| broken(Vec::new())).is_err());
        assert!(matches!(live.get(), Err(Error::Config(why)) if why == "registry config: bad"));
        live.reload(|_| ok(1)).expect("a read");
        assert_eq!(*live.get().expect("a value"), 1);
    }

    #[test]
    fn a_read_that_fails_keeps_the_value_held() {
        let live = Live::new();
        live.reload(|_| ok(1)).expect("a read");
        assert!(live.reload(|_| broken(Vec::new())).is_err());
        assert_eq!(*live.get().expect("a value"), 1);
        live.reload(|_| ok(2)).expect("a read");
        assert_eq!(*live.get().expect("a value"), 2);
    }

    /// Whether a path `live` watches changed since its last read began.
    fn changed<T>(live: &Live<T>) -> bool {
        live.state.load().watch.changed().is_some()
    }

    #[test]
    fn a_poll_reads_again_when_a_watched_path_differs_from_before_the_read() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let file = dir.path().join("file");
        std::fs::write(&file, "a").expect("a file");
        let read = |value| (vec![dir.path().to_owned()], Ok(value));
        let live = Live::new();
        live.reload(|_| read(0)).expect("a read");
        assert!(live.poll(|_| read(1)).is_none());
        // A write during the read: the read saw the old file, so the next poll finds a change.
        live.reload(|_| {
            std::fs::write(&file, "ab").expect("a write");
            read(1)
        })
        .expect("a read");
        live.poll(|_| read(2)).expect("a change").expect("a read");
        assert!(live.poll(|_| read(3)).is_none());
        assert_eq!(*live.get().expect("a value"), 2);
    }

    #[test]
    fn a_write_during_the_read_that_first_names_a_path_is_read() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let file = dir.path().join("file");
        std::fs::write(&file, "a").expect("a file");
        let live = Live::new();
        let mut reads = 0;
        let reloaded = live
            .reload(|problems| {
                let text = std::fs::read_to_string(&file).expect("the file");
                problems.push(text.clone());
                // Written once the first read has the file, before it ends.
                if reads == 0 {
                    std::fs::write(&file, "ab").expect("a write");
                }
                reads += 1;
                (vec![file.clone()], Ok(text))
            })
            .expect("a read");
        // Read again once stamped: the value is the file as written, and the problems are those of that read.
        assert_eq!(reads, 2);
        assert_eq!(*live.get().expect("a value"), "ab");
        assert_eq!(reloaded.problems, ["ab"]);
        assert!(!changed(&live));
    }

    #[test]
    fn the_paths_of_a_failed_read_are_watched_with_those_of_the_value_held() {
        let held = tempfile::tempdir().expect("a temporary directory");
        let new = tempfile::tempdir().expect("a temporary directory");
        for written in [&held, &new] {
            let live = Live::new();
            live.reload(|_| (vec![held.path().to_owned()], Ok(1)))
                .expect("a read");
            assert!(
                live.reload(|_| broken(vec![new.path().to_owned()]))
                    .is_err()
            );
            // The failure is not a change: the next poll says nothing more.
            assert!(!changed(&live));
            let file = written.path().join("file");
            std::fs::write(&file, "a").expect("a file");
            assert!(changed(&live));
            std::fs::remove_file(&file).expect("removed");
        }
    }
}
