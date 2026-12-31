// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The zone of a node, which the reflector keeps per agent and names in each lookup answer (D196, D219).

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

/// A zone: a Kubernetes label value, as `topology.kubernetes.io/zone` holds one, that is not empty.
///
/// No zone is `Option::None`: each boundary parses `""` to it, never to a `Zone`. Clones share one allocation, so
/// a lookup answer copies zones without allocating.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Zone(Arc<str>);

/// A string that is not a [`Zone`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "{0:?} is not a zone: 1 to 63 ASCII letters, digits, '-', '_' and '.', with a letter or digit at each end"
)]
pub struct InvalidZone(String);

/// Which holders a lookup answers, by the asker's zone (D196, D221). An agent without a zone is in the zone-less one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Zones {
    /// The holders in the asker's zone, then the others.
    #[default]
    Prefer,
    /// The holders in the asker's zone alone.
    Only,
}

impl Zone {
    /// The longest zone, as the longest label value.
    const MAX: usize = 63;

    /// The zone `text` spells, or `None` when `text` is empty.
    ///
    /// # Errors
    ///
    /// When `text` is neither empty nor a zone.
    pub fn optional(text: &str) -> Result<Option<Self>, InvalidZone> {
        if text.is_empty() {
            Ok(None)
        } else {
            text.parse().map(Some)
        }
    }

    /// The zone as its label value.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for Zone {
    type Err = InvalidZone;

    fn from_str(text: &str) -> Result<Self, InvalidZone> {
        let bytes = text.as_bytes();
        let ends = [bytes.first(), bytes.last()];
        let valid = bytes.len() <= Self::MAX
            && ends
                .iter()
                .all(|end| end.is_some_and(u8::is_ascii_alphanumeric))
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b));
        if valid {
            Ok(Self(Arc::from(text)))
        } else {
            Err(InvalidZone(crate::clip(text)))
        }
    }
}

impl fmt::Display for Zone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_zone_is_a_label_value_that_is_not_empty() {
        let longest = "a".repeat(Zone::MAX);
        for text in ["a", "9", "eu-west-1a", "A.b_c-9", &longest] {
            assert_eq!(text.parse::<Zone>().unwrap().as_str(), text);
        }
        let over = "a".repeat(Zone::MAX + 1);
        for text in ["", "-a", "a-", ".a", "a_", "eu west", "a/b", "zoné", &over] {
            assert_eq!(
                text.parse::<Zone>(),
                Err(InvalidZone(text.to_owned())),
                "{text:?}"
            );
        }
    }

    #[test]
    fn an_empty_string_is_no_zone() {
        assert_eq!(Zone::optional(""), Ok(None));
        assert_eq!(Zone::optional("a"), Ok(Some(Zone(Arc::from("a")))));
        assert!(Zone::optional(" ").is_err());
    }
}
