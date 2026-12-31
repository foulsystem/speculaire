// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Platforms, normalized and matched as containerd does (D15, D81).
//!
//! Ported from `github.com/containerd/platforms` v1.0.0-rc.5, as containerd v2.4.2 vendors it (`platforms.go`,
//! `database.go`, `compare.go`): `Normalize`, and `Only` of a Linux node's platform. (D25)
//!
//! Matching for a Windows node needs the library's OS version logic, which a Linux node never uses: [`Matcher::only`]
//! has none. Candidates of any OS are matched.

/// The node's platform, and the OS of a platform that names none (`runtime.GOOS`, `runtime.GOARCH`, and the ARM
/// variant of `cpuVariant`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    /// The OS in Go's names, such as `linux`.
    pub os: String,
    /// The architecture in Go's names, such as `amd64` or `arm64`.
    pub arch: String,
    /// The CPU variant of a 32-bit ARM host, such as `v7`; empty otherwise.
    pub variant: String,
}

impl Host {
    /// The platform this binary runs on, in Go's names. Only the architectures the agent ships for have one.
    #[must_use]
    pub fn current() -> Self {
        let arch = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            "x86" => "386",
            other => other,
        };
        Self {
            os: std::env::consts::OS.replace("macos", "darwin"),
            arch: arch.to_owned(),
            variant: String::new(),
        }
    }
}

/// A platform as `Normalize` makes it, but an absent OS left empty: a matcher takes the node's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Platform {
    os: String,
    architecture: String,
    variant: String,
    /// Whether it lists OS features. A node lists none, so it runs no platform that does.
    os_features: bool,
}

impl Platform {
    /// The platform of these fields, empty when absent.
    #[must_use]
    pub fn new(os: &str, architecture: &str, variant: &str, os_features: bool) -> Self {
        let (architecture, variant) = normalize_arch(architecture, variant);
        let os = crate::go_lower(os);
        Self {
            os: if os == "macos" {
                "darwin".to_owned()
            } else {
                os
            },
            architecture,
            variant,
            os_features,
        }
    }
}

/// `normalizeArch`.
fn normalize_arch(arch: &str, variant: &str) -> (String, String) {
    let (arch, variant) = (crate::go_lower(arch), crate::go_lower(variant));
    let (arch, variant) = match arch.as_str() {
        "i386" => ("386", String::new()),
        "x86_64" | "x86-64" | "amd64" => (
            "amd64",
            if variant == "v1" {
                String::new()
            } else {
                variant
            },
        ),
        "aarch64" | "arm64" => (
            "arm64",
            match variant.as_str() {
                "8" | "v8" | "v8.0" => String::new(),
                "9" | "9.0" | "v9.0" => "v9".to_owned(),
                _ => variant,
            },
        ),
        "armhf" => ("arm", "v7".to_owned()),
        "armel" => ("arm", "v6".to_owned()),
        "arm" => (
            "arm",
            match variant.as_str() {
                "" | "7" => "v7".to_owned(),
                "5" | "6" | "8" => format!("v{variant}"),
                _ => variant,
            },
        ),
        _ => return (arch, variant),
    };
    (arch.to_owned(), variant)
}

/// `platformVector`: the architecture and variant, and the ones its hardware also runs, best first.
fn platform_vector(architecture: &str, variant: &str) -> Vec<(String, String)> {
    let level = |variant: &str| {
        variant
            .strip_prefix('v')
            .unwrap_or(variant)
            .parse::<i64>()
            .ok()
    };
    let with = |architecture: &str, variant: String| (architecture.to_owned(), variant);
    let mut vector = vec![with(architecture, variant.to_owned())];
    match architecture {
        "amd64" => {
            // Below v2, the range is empty.
            if let Some(version) = level(variant) {
                vector.extend(
                    (1..version)
                        .rev()
                        .map(|lower| with("amd64", format!("v{lower}"))),
                );
            }
            vector.push(with("386", String::new()));
        }
        "arm" => {
            // Below v6, the range is empty.
            if let Some(version) = level(variant) {
                vector.extend(
                    (5..version)
                        .rev()
                        .map(|lower| with("arm", format!("v{lower}"))),
                );
            }
        }
        "arm64" => {
            vector.clear();
            // `arm64variantToVersion`: the newest v9 minor, if any, and the newest v8 one that the variant implies.
            let (v9, v8) = match variant.as_bytes() {
                b"" | b"v8" => (None, 0),
                b"v9" => (Some(0), 5),
                [b'v', b'8', b'.', minor @ b'0'..=b'9'] => (None, minor - b'0'),
                [b'v', b'9', b'.', minor @ b'0'..=b'7'] => {
                    let minor = minor - b'0';
                    (Some(minor), (minor + 5).min(9))
                }
                _ => return vector,
            };
            for (major, top) in [(9, v9), (8, Some(v8))] {
                for minor in top.into_iter().flat_map(|top| (0..=top).rev()) {
                    let name = if minor == 0 {
                        format!("v{major}")
                    } else {
                        format!("v{major}.{minor}")
                    };
                    vector.push(with("arm64", name));
                }
            }
            vector.extend(platform_vector("arm", "v8"));
        }
        _ => {}
    }
    vector
}

/// `Only` of a node's platform: the platforms it runs, best first.
#[derive(Clone, Debug)]
pub struct Matcher {
    os: String,
    /// The architectures and variants, normalized.
    platforms: Vec<(String, String)>,
}

impl Matcher {
    /// The node's platform and the compatible ones below it: `amd64/v3` also runs `v2`, `v1` and `386`; `arm64`
    /// runs `arm/v8` and the 32-bit ARM variants down to `v5`. `None` for a Windows node.
    #[must_use]
    pub fn only(node: &Host) -> Option<Self> {
        let node = Platform::new(&node.os, &node.arch, &node.variant, false);
        if node.os == "windows" {
            return None;
        }
        let platforms = platform_vector(&node.architecture, &node.variant)
            .iter()
            .map(|(architecture, variant)| normalize_arch(architecture, variant))
            .collect();
        Some(Self {
            os: node.os,
            platforms,
        })
    }

    /// The matcher of the node this agent runs on.
    ///
    /// # Panics
    ///
    /// On Windows, which no agent runs on (D13).
    #[must_use]
    pub fn current() -> Self {
        Self::only(&Host::current()).expect("the agent's node is no Windows node")
    }

    /// `Match`: whether the node runs `candidate`.
    #[must_use]
    pub fn matches(&self, candidate: &Platform) -> bool {
        self.rank(candidate, false).is_some()
    }

    /// `Less`: whether `a` is a better match than `b`. Of two the node runs neither of, the one it would run without
    /// its OS features is.
    #[must_use]
    pub fn less(&self, a: &Platform, b: &Platform) -> bool {
        let (mut a_rank, mut b_rank) = (self.rank(a, false), self.rank(b, false));
        if a_rank.is_none() && b_rank.is_none() {
            (a_rank, b_rank) = (self.rank(a, true), self.rank(b, true));
        }
        a_rank.is_some_and(|a| b_rank.is_none_or(|b| a < b))
    }

    /// The best first place of `candidate` among the platforms, its OS features ignored or none listed.
    fn rank(&self, candidate: &Platform, ignore_features: bool) -> Option<usize> {
        if candidate.os_features && !ignore_features
            || !(candidate.os.is_empty() || candidate.os == self.os)
        {
            return None;
        }
        self.platforms.iter().position(|(architecture, variant)| {
            *architecture == candidate.architecture && *variant == candidate.variant
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(arch: &str, variant: &str) -> Matcher {
        let host = Host {
            os: "linux".to_owned(),
            arch: arch.to_owned(),
            variant: variant.to_owned(),
        };
        Matcher::only(&host).expect("a matcher")
    }

    fn platform(os: &str, arch: &str, variant: &str) -> Platform {
        Platform::new(os, arch, variant, false)
    }

    #[test]
    fn names_are_lowered_one_character_at_a_time_as_go_lowers_them() {
        for ((os, arch), want) in [
            (("L\u{130}NUX", "AMD64"), ("linux", "amd64")),
            (("linux", "\u{130}386"), ("linux", "386")),
            (("LINUX\u{3a3}", "ARM64"), ("linux\u{3c3}", "arm64")),
            (("macOS", "aarch64"), ("darwin", "arm64")),
        ] {
            assert_eq!(
                platform(os, arch, ""),
                platform(want.0, want.1, ""),
                "{os}/{arch}"
            );
        }
    }

    /// Each case of `normalizeArch`, `database.go:76-111` at v1.0.0-rc.5.
    #[test]
    fn every_architecture_and_variant_is_normalized_as_containerd_does() {
        for ((arch, variant), want) in [
            (("i386", "x"), ("386", "")),
            (("x86-64", "v1"), ("amd64", "")),
            (("x86_64", "v2"), ("amd64", "v2")),
            (("aarch64", "8"), ("arm64", "")),
            (("arm64", "v8.0"), ("arm64", "")),
            (("arm64", "9.0"), ("arm64", "v9")),
            (("arm64", "v8.2"), ("arm64", "v8.2")),
            (("armhf", ""), ("arm", "v7")),
            (("armel", ""), ("arm", "v6")),
            (("arm", ""), ("arm", "v7")),
            (("arm", "7"), ("arm", "v7")),
            (("arm", "5"), ("arm", "v5")),
            (("arm", "6"), ("arm", "v6")),
            (("arm", "8"), ("arm", "v8")),
            (("arm", "v6"), ("arm", "v6")),
            (("S390X", "X"), ("s390x", "x")),
        ] {
            assert_eq!(
                normalize_arch(arch, variant),
                (want.0.to_owned(), want.1.to_owned()),
                "{arch}/{variant}"
            );
        }
    }

    #[test]
    fn only_runs_the_compatible_variants() {
        let only = node("amd64", "v3");
        for (arch, variant, matched) in [
            ("amd64", "v3", true),
            ("amd64", "v2", true),
            ("amd64", "", true),
            ("x86_64", "v1", true),
            ("amd64", "v4", false),
            ("386", "", true),
            ("arm64", "", false),
        ] {
            assert_eq!(
                only.matches(&platform("linux", arch, variant)),
                matched,
                "{arch}/{variant}"
            );
        }
        assert!(only.matches(&platform("", "amd64", "")));
        assert!(!only.matches(&platform("windows", "amd64", "")));
        let arm = node("arm64", "");
        for (arch, variant, matched) in [
            ("arm64", "", true),
            ("arm64", "v8", true),
            ("arm", "v8", true),
            ("arm", "v7", true),
            ("arm", "v5", true),
            ("arm", "v4", false),
            ("arm64", "v8.1", false),
            ("amd64", "", false),
        ] {
            assert_eq!(
                arm.matches(&platform("linux", arch, variant)),
                matched,
                "{arch}/{variant}"
            );
        }
        let newer = node("arm64", "v9.2");
        assert!(newer.matches(&platform("linux", "arm64", "v8.7")));
        assert!(newer.matches(&platform("linux", "arm64", "v9.1")));
        assert!(!newer.matches(&platform("linux", "arm64", "v8.8")));
        let unknown = node("arm64", "v8.10");
        assert!(!unknown.matches(&platform("linux", "arm64", "v8.10")));
        // One `v` is a prefix, as `strings.TrimPrefix` removes it: `vv3` is no level, and runs nothing older.
        for (arch, variant) in [("amd64", "vv3"), ("arm", "vv7")] {
            let doubled = node(arch, variant);
            assert!(doubled.matches(&platform("linux", arch, variant)));
            assert!(
                !doubled.matches(&platform("linux", arch, "v2")),
                "{arch}/{variant}"
            );
            assert!(
                !doubled.matches(&platform("linux", arch, "v6")),
                "{arch}/{variant}"
            );
        }
        let windows = Host {
            os: "Windows".to_owned(),
            arch: "amd64".to_owned(),
            variant: String::new(),
        };
        assert!(Matcher::only(&windows).is_none());
    }

    #[test]
    fn better_matches_sort_first() {
        let only = node("arm64", "");
        let (arm64, arm, other) = (
            platform("linux", "arm64", "v8"),
            platform("linux", "arm", "v7"),
            platform("linux", "amd64", ""),
        );
        assert!(only.less(&arm64, &arm));
        assert!(!only.less(&arm, &arm64));
        assert!(only.less(&arm, &other));
        assert!(!only.less(&other, &arm));
        assert!(!only.less(&other, &other));
    }

    #[test]
    fn a_platform_with_os_features_is_never_run_but_sorts_as_without_them() {
        let only = node("amd64", "");
        let featured = |arch: &str| Platform::new("linux", arch, "", true);
        assert!(!only.matches(&featured("amd64")));
        assert!(only.less(&featured("amd64"), &featured("386")));
        assert!(only.less(&featured("386"), &featured("arm64")));
        assert!(only.less(&platform("linux", "386", ""), &featured("amd64")));
        assert!(!only.less(&featured("amd64"), &platform("linux", "386", "")));
    }
}
