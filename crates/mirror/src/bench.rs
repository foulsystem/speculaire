// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What `just bench-micro` measures of the mirror, behind the `bench` feature, since it is private otherwise: blob
//! hashing (D7, D104) and the relay's known digests (D66).

use speculaire_oci::hash::{self, Hash};
use speculaire_oci::manifest::Descriptor;
use speculaire_oci::reference::Digest;

use crate::relay::Known;

/// The relay's known digests, empty, and a manifest to learn.
pub struct Lesson {
    known: Known,
    manifest: Digest,
    children: Vec<Descriptor>,
}

impl Lesson {
    /// A manifest with `children` children, `None` without SHA-256.
    #[must_use]
    pub fn new(children: usize) -> Option<Self> {
        let digest = |i: usize| hash::of("sha256", &i.to_le_bytes());
        Some(Self {
            known: Known::new(),
            manifest: digest(0)?,
            children: (1..=children)
                .map(|i| {
                    Some(Descriptor {
                        digest: digest(i)?,
                        size: Some(1),
                    })
                })
                .collect::<Option<_>>()?,
        })
    }

    /// Learns the manifest, as the relay does before it serves one.
    pub fn learn(&self) {
        self.known
            .learn("library/app", &self.manifest, &self.children);
    }
}

/// The digest of `content` under `algorithm`, `None` for one the mirror does not hash.
#[must_use]
pub fn digest(algorithm: &str, content: &[u8]) -> Option<Digest> {
    hash::of(algorithm, content)
}

/// Hashes `content` in pieces of `piece` bytes, as a blob arrives, against `expected`: whether it matches.
#[must_use]
pub fn arrive(expected: &Digest, content: &[u8], piece: usize) -> bool {
    let mut hash = Hash::new(expected);
    for data in content.chunks(piece.max(1)) {
        hash.update(data);
    }
    hash.matches()
}

#[cfg(test)]
mod tests {
    use super::{Lesson, arrive, digest};

    #[test]
    fn a_lesson_teaches_the_manifest_and_its_children() {
        let lesson = Lesson::new(2).expect("the mirror hashes sha256");
        let knows = |digest| lesson.known.has(digest, "library/app");
        assert!(!knows(&lesson.manifest));
        lesson.learn();
        assert!(knows(&lesson.manifest));
        assert!(lesson.children.iter().all(|child| knows(&child.digest)));
    }

    #[test]
    fn content_arriving_in_pieces_matches_its_digest() {
        let content = b"a blob".repeat(100);
        let expected = digest("sha512", &content).expect("the mirror hashes sha512");
        assert!(arrive(&expected, &content, 7));
        assert!(!arrive(&expected, &content[1..], 7));
        assert_eq!(digest("md5", &content), None);
    }
}
