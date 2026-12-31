// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Config files written from the config's own keys, for `config_values`.
//!
//! Raw bytes rarely spell a value the value parsers accept, such as a pinned trusted root or a reflector URL, so what
//! the `config` target finds stops at the parse's first refusal. Here each key has the literals that reach its
//! parser, those it accepts and those it refuses, and a draw picks a few keys with a literal or a string of raw bytes
//! for each. It lives in `fuzz/`, so `speculaire-agent` takes no `arbitrary` dependency.

use libfuzzer_sys::arbitrary::{Result, Unstructured};

/// Numbers of seconds (D138); the zero, strings, signs, finer than a millisecond and the overflow are among the
/// refusals.
const SPANS: &[&str] = &[
    "10",
    "0.3",
    "0.001",
    "3600",
    "1e3",
    "2.5e-1",
    "9223372036854775807",
    "9.2e18",
    "0",
    "0.0",
    "-1",
    "-0.0",
    "0.0001",
    "0.0015",
    "1e19",
    "nan",
    "inf",
    r#""10s""#,
    r#""10""#,
];

/// Sizes, as `ByteSize` reads them.
const SIZES: &[&str] = &[
    r#""64MiB""#,
    r#""20GiB""#,
    r#""1B""#,
    r#""0B""#,
    r#""1TiB""#,
    r#""18446744073709551615B""#,
    r#""17179869184GiB""#,
    r#""1.5GiB""#,
    r#""64mib""#,
    r#""64""#,
    r#""""#,
];

/// Absolute paths, and what is not one; state paths refuse the shallow ones (D308).
const PATHS: &[&str] = &[
    r#""/etc/speculaire/policy.yaml""#,
    r#""/var/lib/speculaire/blobs""#,
    r#""/var/lib""#,
    r#""/""#,
    r#""/a/../b""#,
    r#""/ünï""#,
    r#""relative/path""#,
    r#""""#,
    "1",
];

/// Socket addresses.
const ADDRESSES: &[&str] = &[
    r#""[::]:7482""#,
    r#""0.0.0.0:7482""#,
    r#""127.0.0.1:0""#,
    r#""[::1]:7482""#,
    r#""10.0.0.1:65535""#,
    r#""10.0.0.1:65536""#,
    r#""10.0.0.1""#,
    r#""localhost:7482""#,
    r#""""#,
];

/// Loopback addresses: the ones in `ADDRESSES` that are not loopback are the refusals.
const LOOPBACKS: &[&str] = &[
    r#""127.0.0.1:7480""#,
    r#""[::1]:7480""#,
    r#""127.255.255.255:1""#,
    r#""0.0.0.0:7480""#,
    r#""[::]:7480""#,
    r#""10.0.0.1:7480""#,
    r#""localhost:7480""#,
    r#""127.0.0.1""#,
];

/// Lists of strings.
const STRINGS: &[&str] = &[
    "[]",
    r#"["kube-system"]"#,
    r#"["registry.k8s.io/*", "docker.io/library/*"]"#,
    r#"["a", "a"]"#,
    r#"["["]"#,
    r#"[""]"#,
    "[1]",
    r#""kube-system""#,
];

/// Every key with the literals worth drawing for it: valid ones first, then those the key refuses.
pub(crate) const KEYS: &[(&str, &[&str])] = &[
    (
        "role",
        &[r#""agent""#, r#""reflector""#, r#""relay""#, r#""""#, "1"],
    ),
    ("config.poll_interval", SPANS),
    ("identity.certificate", PATHS),
    ("identity.ca", PATHS),
    (
        "gate.mode",
        &[r#""audit""#, r#""enforce""#, r#""block""#, r#""Audit""#],
    ),
    ("gate.wait", SPANS),
    ("gate.unmatched", &[r#""deny""#, r#""allow""#, r#""skip""#]),
    ("gate.exempt.namespaces", STRINGS),
    ("gate.exempt.images", STRINGS),
    ("runtime.containerd_socket", PATHS),
    ("runtime.containerd_config", PATHS),
    ("runtime.crio_socket", PATHS),
    ("nri.socket", PATHS),
    ("blob_cache.directory", PATHS),
    ("artifacts.directory", PATHS),
    ("artifacts.grace", SPANS),
    ("verify.policy", PATHS),
    (
        "verify.trusted_root",
        &[
            r#""""#,
            r#""/etc/speculaire/trusted_root.json""#,
            r#""trusted_root.json""#,
            "true",
        ],
    ),
    (
        "verify.tuf_url",
        &[
            r#""https://tuf-repo-cdn.sigstore.dev""#,
            r#""https://tuf.example/sigstore/""#,
            r#""https://[::1]:8443""#,
            r#""http://tuf.example""#,
            r#""https://tuf.example/?v=1""#,
            r#""https://user@tuf.example""#,
            r#""tuf.example""#,
            r#""""#,
        ],
    ),
    ("verify.tuf_cache", PATHS),
    ("verify.tuf_refresh", SPANS),
    ("verify.stale_max", SPANS),
    ("verify.cache", PATHS),
    ("sbom.max_size", SIZES),
    ("mirror.address", LOOPBACKS),
    ("mirror.directory", PATHS),
    ("mirror.resolve_tags", &["false", "true", r#""false""#, "0"]),
    ("mirror.check_access", &["false", "true", r#""false""#, "0"]),
    (
        "mirror.registries",
        &[
            r#"["docker.io", "registry.k8s.io"]"#,
            "[]",
            r#"["localhost:5000", "[::1]:5000"]"#,
            r#"["https://docker.io"]"#,
            r#"["docker.io/library"]"#,
            r#"["*.example.com"]"#,
            r#"[""]"#,
            r#""docker.io""#,
            "[1]",
        ],
    ),
    (
        "peer.address",
        &[
            r#""auto""#,
            r#""10.0.0.1:7481""#,
            r#""[fe80::1]:7481""#,
            r#""10.0.0.1""#,
            r#""AUTO""#,
            r#""""#,
        ],
    ),
    (
        "peer.max_uploads",
        &[
            r#""auto""#,
            "8",
            "1",
            "4294967295",
            "4294967296",
            "0",
            "-1",
            r#""8""#,
            "1.5",
            r#""many""#,
        ],
    ),
    ("peer.stall_timeout", SPANS),
    ("peer.deny_ttl", SPANS),
    (
        "peer.zone",
        &[
            r#""auto""#,
            r#""""#,
            r#""eu-west-1a""#,
            r#""A.b_c-9""#,
            r#""AUTO ""#,
            r#""-a""#,
            r#""eu west""#,
            r#""aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa""#,
            "1",
        ],
    ),
    (
        "peer.zones",
        &[r#""prefer""#, r#""only""#, r#""Only""#, r#""""#, "1"],
    ),
    ("blob_cache.max_size", SIZES),
    ("metrics.address", ADDRESSES),
    (
        "reflector.url",
        &[
            r#""""#,
            r#""https://reflector.example:7483""#,
            r#""https://10.0.0.1""#,
            r#""https://[::1]:7483""#,
            r#""http://reflector.example""#,
            r#""https://reflector.example/path""#,
            r#""https://user@reflector.example""#,
            r#""reflector.example""#,
            r#""https://""#,
        ],
    ),
    (
        "reflector.members",
        &[
            "[]",
            r#"[{ node = "cp-1", address = "10.0.0.1:7483" }]"#,
            r#"[{ node = "cp-1", address = "10.0.0.1:7483" }, { node = "cp-2", address = "[::1]:7483" }]"#,
            r#"[{ node = "a.b-c.d0", address = "10.0.0.1:7483" }]"#,
            r#"[{ node = "CP_1", address = "10.0.0.1:7483" }]"#,
            r#"[{ node = "cp-1" }]"#,
            r#"[{ node = "cp-1", address = "10.0.0.1:7483", extra = 1 }]"#,
            r#"[{ node = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", address = "10.0.0.1:7483" }]"#,
        ],
    ),
    ("reflector.listen", ADDRESSES),
    (
        "prewarm.images",
        &[
            "[]",
            r#"["registry.k8s.io/pause:3.10"]"#,
            r#"["registry.k8s.io/pause@sha256:00"]"#,
            r#"["nginx", "docker.io/library/nginx:latest"]"#,
            r#"["Registry.example/App"]"#,
            r#"[""]"#,
            "[1]",
        ],
    ),
    (
        "prewarm.seeds",
        &[
            "2",
            "1",
            "10",
            "4294967295",
            "4294967296",
            "0",
            "-1",
            r#""2""#,
        ],
    ),
    ("prewarm.seed_timeout", SPANS),
    ("prewarm.refresh", SPANS),
    (
        "prewarm.max_disk_percent",
        &["80", "0", "100", "101", "255", "256", "-1", r#""80""#],
    ),
    (
        "log.filter",
        &[
            r#""warn""#,
            r#""info,speculaire=debug""#,
            r#""off""#,
            r#""speculaire_agent::serve=trace""#,
            r#""info,[""#,
            r#""==""#,
            r#""""#,
        ],
    ),
    ("log.timings", &["false", "true", r#""true""#, "1"]),
    ("audit.enabled", &["false", "true", r#""true""#, "1"]),
    (
        "trace.endpoint",
        &[
            r#""""#,
            r#""http://localhost:4317""#,
            r#""https://collector:4317""#,
            r#""http://collector:4317/v1""#,
            r#""http://user@collector:4317""#,
        ],
    ),
    (
        "trace.sample_percent",
        &["1", "0", "100", "101", "-1", r#""1""#],
    ),
    ("debug.pprof", &["false", "true", r#""true""#, "1"]),
    ("shutdown.drain_timeout", SPANS),
];

/// A string of raw bytes as a TOML basic string: any text, whatever its characters.
fn quoted(raw: &str) -> String {
    let body: String = raw
        .chars()
        .map(|c| match c {
            '"' => "\\\"".to_owned(),
            '\\' => "\\\\".to_owned(),
            c if c.is_control() => format!("\\u{:04X}", u32::from(c)),
            c => c.to_string(),
        })
        .collect();
    format!("\"{body}\"")
}

/// A config file of about four keys, each with a literal of its own list or a string of raw bytes.
///
/// A key shows up at most once, as a dotted key of the root table: TOML refuses repeats.
///
/// # Errors
///
/// When `data` cannot give the bytes of a string.
pub(crate) fn document(data: &[u8]) -> Result<String> {
    let mut u = Unstructured::new(data);
    let mut text = String::new();
    for (key, literals) in KEYS {
        if !u.ratio(1, 8)? {
            continue;
        }
        // One past the list: a string of raw bytes.
        let value = match literals.get(u.int_in_range(0..=literals.len())?) {
            Some(literal) => (*literal).to_owned(),
            None => quoted(u.arbitrary()?),
        };
        text.extend([*key, " = ", &value, "\n"]);
    }
    Ok(text)
}
