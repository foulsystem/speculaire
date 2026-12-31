// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! This version's `configure` and `unconfigure` over the files each earlier release's `configure` wrote, as
//! `just node-fixtures` keeps them in `fixtures/node/<release>/<node>/` (D262).

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use crate::detect::Runtime;
use crate::fixture::Tree;

/// A directory per release, a directory per node in each.
const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/node");

/// `mirror.registries` as the releases of the fixtures default it: `just node-fixtures` runs on the default config.
const REGISTRIES: [&str; 4] = ["docker.io", "registry.k8s.io", "quay.io", "ghcr.io"];

/// Every file below the root of the node, its path relative to the root, with its contents and mode.
type Files = BTreeMap<PathBuf, (Vec<u8>, u32)>;

/// Each node of each release, sorted, with the runtime its name starts with.
fn fixtures() -> Vec<(PathBuf, Runtime)> {
    let mut found = Vec::new();
    for release in std::fs::read_dir(FIXTURES).unwrap() {
        let release = release.unwrap().path();
        // The README.
        if !release.is_dir() {
            continue;
        }
        for node in std::fs::read_dir(release).unwrap() {
            let dir = node.unwrap().path();
            let name = dir.file_name().unwrap().to_str().unwrap();
            let runtime = if name.starts_with("containerd-") {
                Runtime::Containerd
            } else if name.starts_with("cri-o-") {
                Runtime::CriO
            } else {
                panic!("{}: names no runtime", dir.display());
            };
            found.push((dir, runtime));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    assert!(!found.is_empty(), "no fixture in {FIXTURES}");
    found
}

/// A node of `runtime` on the default config, as the fixtures were made.
fn node(runtime: Runtime) -> Tree {
    let mut tree = Tree::new(runtime);
    tree.target.registries = REGISTRIES.map(str::to_owned).to_vec();
    tree
}

/// Replaces the node's files with the fixture's `part`, `before` or `after` its release's `configure`, with their
/// modes, and the absolute paths in them below the root of the node; returns them.
fn lay(tree: &Tree, fixture: &Path, part: &str) -> Files {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }
    let root = tree.dir.path();
    for entry in std::fs::read_dir(root).unwrap() {
        std::fs::remove_dir_all(entry.unwrap().path()).unwrap();
    }
    let from = fixture.join(part);
    let mut files = Vec::new();
    walk(&from, &mut files);
    let shown = root.to_str().unwrap();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        // `/var/` first: the root itself may be below `/var/`, as on macOS.
        let text = text
            .replace("\"/var/", &format!("\"{shown}/var/"))
            .replace("\"/etc/", &format!("\"{shown}/etc/"));
        let to = root.join(file.strip_prefix(&from).unwrap());
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::write(&to, text).unwrap();
    }
    let modes = std::fs::read_to_string(fixture.join("modes")).unwrap();
    for line in modes.lines() {
        let (mode, path) = line.split_once(' ').unwrap();
        if let Some(path) = path.strip_prefix(&format!("{part}/")) {
            let mode = u32::from_str_radix(mode, 8).unwrap();
            std::fs::set_permissions(root.join(path), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
    }
    files_of(tree)
}

fn files_of(tree: &Tree) -> Files {
    let root = tree.dir.path();
    tree.tree()
        .into_iter()
        .map(|(path, file)| (path.strip_prefix(root).unwrap().to_owned(), file))
        .collect()
}

/// The paths whose contents or mode differ between `a` and `b`, or that only one has.
fn differ(a: &Files, b: &Files) -> Vec<PathBuf> {
    let paths: BTreeSet<&PathBuf> = a
        .keys()
        .chain(b.keys())
        .filter(|path| a.get(*path) != b.get(*path))
        .collect();
    paths.into_iter().cloned().collect()
}

#[test]
fn configure_over_the_files_of_each_earlier_release_changes_nothing() {
    for (fixture, runtime) in fixtures() {
        let tree = node(runtime);
        let after = lay(&tree, &fixture, "after");
        let report = tree.configure().unwrap();
        assert_eq!(report.changes, [], "{}", fixture.display());
        assert_eq!(
            differ(&after, &files_of(&tree)),
            Vec::<PathBuf>::new(),
            "{}",
            fixture.display()
        );
    }
}

#[test]
fn unconfigure_leaves_the_files_of_each_earlier_release_as_before_its_configure() {
    for (fixture, runtime) in fixtures() {
        let tree = node(runtime);
        let before = lay(&tree, &fixture, "before");
        lay(&tree, &fixture, "after");
        tree.unconfigure().unwrap();
        assert_eq!(
            differ(&before, &files_of(&tree)),
            Vec::<PathBuf>::new(),
            "{}",
            fixture.display()
        );
    }
}
