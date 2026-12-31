// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::ops::Range;

use serde::de::DeserializeOwned;
use toml::de::DeTable;

/// Text that is not a valid file: the key, and the line and column when TOML knows them.
///
/// A [`LoadError`](crate::containerd::config::LoadError) or a
/// [`HostsError`](crate::containerd::hosts::HostsError) adds the file.
#[derive(Debug)]
pub struct ParseError {
    key: String,
    position: Option<(usize, usize)>,
    message: String,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some((line, column)) = self.position {
            write!(f, "line {line}, column {column}: ")?;
        }
        if !self.key.is_empty() {
            write!(f, "{}: ", self.key)?;
        }
        f.write_str(&self.message)
    }
}

impl std::error::Error for ParseError {}

impl ParseError {
    pub(crate) fn new(key: impl AsRef<str>, message: impl Into<String>) -> Self {
        Self {
            key: without_userinfo(key.as_ref()),
            position: None,
            message: message.into(),
        }
    }

    /// The same error at a line and column (both from 1).
    pub(crate) fn at(mut self, line: usize, column: usize) -> Self {
        self.position = Some((line, column));
        self
    }

    /// The dotted key that holds the error, such as `host."a.io".ca`; empty for a syntax error outside any key.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// The line and column (both from 1) of the error, when TOML knows them.
    #[must_use]
    pub fn position(&self) -> Option<(usize, usize)> {
        self.position
    }
}

/// A serde message without the value it quotes: a password where a table belongs gives `invalid type: string "…",
/// expected struct Auth`, of which only `invalid type, expected struct Auth` is kept (D37).
pub(crate) fn unquoted(message: &str) -> String {
    let Some(kind) = ["invalid type", "invalid value", "unknown variant"]
        .into_iter()
        .find(|kind| message.starts_with(kind))
    else {
        return message.to_owned();
    };
    match message.rsplit_once(", expected ") {
        Some((_, expected)) => format!("{kind}, expected {expected}"),
        None => kind.to_owned(),
    }
}

/// A URL, or a key that holds one, with `…` for its user and password (D37): for all from its scheme to its last `@`,
/// as a password not escaped may hold any character.
pub(crate) fn without_userinfo(text: &str) -> String {
    let Some((userinfo, host)) = text.rsplit_once('@') else {
        return text.to_owned();
    };
    let scheme = userinfo.find("://").map_or("", |i| &userinfo[..i + 3]);
    format!("{scheme}…@{host}")
}

/// The line and column of a byte span's start in `text`.
fn position(text: &str, span: Option<Range<usize>>) -> Option<(usize, usize)> {
    span.map(|span| {
        let before = text.get(..span.start).unwrap_or(text);
        let line = before.lines().count().max(1) + usize::from(before.ends_with('\n'));
        let column = before.rsplit('\n').next().unwrap_or(before).chars().count() + 1;
        (line, column)
    })
}

/// Parses TOML text into `T`, after `fold` renamed the keys that name a field in another case (go-toml matches them
/// so). Keys `T` does not name are ignored, as containerd ignores them. go-toml refuses a byte order mark.
pub(crate) fn from_toml<T: DeserializeOwned>(
    text: &str,
    fold: impl FnOnce(&mut DeTable<'_>),
) -> Result<T, ParseError> {
    if text.starts_with('\u{feff}') {
        return Err(ParseError {
            key: String::new(),
            position: Some((1, 1)),
            message: "unexpected byte order mark".to_owned(),
        });
    }
    let mut document = DeTable::parse(text).map_err(|e| ParseError {
        key: String::new(),
        position: position(text, e.span()),
        message: e.message().to_owned(),
    })?;
    fold(document.as_mut());
    let deserializer = toml::de::Deserializer::from(document);
    serde_path_to_error::deserialize(deserializer).map_err(|e| {
        let key = e.path().to_string();
        let e = e.into_inner();
        ParseError {
            position: position(text, e.span()),
            ..ParseError::new(key, unquoted(e.message()))
        }
    })
}

/// Reads a TOML value, which no longer has a position, into `T`.
pub(crate) fn from_value<T: DeserializeOwned>(value: toml::Value) -> Result<T, ParseError> {
    serde_path_to_error::deserialize(value).map_err(|e| {
        let key = e.path().to_string();
        ParseError::new(key, unquoted(&e.into_inner().to_string()))
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn an_error_shows_the_position_and_the_key_it_has() {
        assert_eq!(ParseError::new("", "bad").to_string(), "bad");
        assert_eq!(
            ParseError::new("host.\"a.io\".ca", "bad")
                .at(2, 1)
                .to_string(),
            "line 2, column 1: host.\"a.io\".ca: bad"
        );
    }

    #[test]
    fn a_type_error_shows_its_position_and_its_key_without_userinfo() {
        type Tables = BTreeMap<String, BTreeMap<String, u32>>;
        let text = "[\"https://user:hunter2@a.io\"]\nca = \"x\"\n";
        assert_eq!(
            from_toml::<Tables>(text, |_| ())
                .expect_err("a type error")
                .to_string(),
            "line 2, column 6: https://…@a.io.ca: invalid type, expected u32"
        );
    }

    #[test]
    fn a_position_just_after_a_newline_is_the_first_column_of_the_next_line() {
        let text = "a = 1\nb = 2\n";
        assert_eq!(position(text, Some(0..1)), Some((1, 1)));
        assert_eq!(position(text, Some(6..7)), Some((2, 1)));
        assert_eq!(position(text, Some(8..9)), Some((2, 3)));
        assert_eq!(position(text, None), None);
    }
}
