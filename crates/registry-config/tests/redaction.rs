// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Tracing a config at `trace` level, or the error of a malformed one, prints no secret (D37).
//!
//! A test binary of its own: tracing caches whether a callsite is enabled, so a test that installs a subscriber must run
//! in a process where no other test has already hit the callsites without one.

use std::path::Path;

use speculaire_log_capture::Capture;
use speculaire_registry_config::containerd::{config, hosts};
use speculaire_registry_config::crio::{auth, registries};

fn load(text: &str) -> Result<config::Registry, config::LoadError> {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path: &Path = &dir.path().join("config.toml");
    std::fs::write(path, text).expect("a file");
    config::load(path)
}

fn registry_of(text: &str) -> config::Registry {
    load(text).expect("a config")
}

/// An error and its sources, as the agent logs them.
fn chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(next) = source {
        text.push_str(": ");
        text.push_str(&next.to_string());
        source = next.source();
    }
    text
}

#[test]
fn trace_logging_a_config_prints_no_secret() {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(capture.clone())
        .finish();
    let registry = tracing::subscriber::with_default(subscriber, || {
        registry_of(
            r#"version = 3
[plugins."io.containerd.cri.v1.images".registry.configs."a.io".auth]
username = "someone"
password = "hunter2-password"
auth = "aHVudGVyMi1hdXRo"
identitytoken = "hunter2-token"
[plugins."io.containerd.cri.v1.images".registry.headers]
Authorization = ["Bearer hunter2-header"]
[plugins."io.containerd.cri.v1.images".registry.mirrors."b.io"]
endpoint = ["https://user:hunter2-endpoint@b.io"]
"#,
        )
    });
    let printed = capture.text();
    assert!(
        printed.contains("read the containerd registry config"),
        "the read is not traced"
    );
    // The messages leave the secret out: a failing run would otherwise log it.
    assert!(
        !printed.contains("hunter2-endpoint"),
        "an endpoint's password is traced"
    );
    for secret in [
        "hunter2-password",
        "aHVudGVyMi1hdXRo",
        "hunter2-token",
        "hunter2-header",
    ] {
        assert!(!printed.contains(secret), "a secret is traced");
        assert!(!format!("{registry:?}").contains(secret));
    }
}

/// An error about a URL, or below a key that is one, names its host and never its user and password.
#[test]
fn an_error_about_a_url_prints_no_userinfo() {
    let hosts =
        |text: &str| chain(&hosts::parse_hosts_file(Path::new("/b"), text).expect_err("a refusal"));
    let errors = [
        hosts(r#"server = "https://user:hunter2@a.io:x""#),
        // Go ends the host at the first slash: the password's start is then the port it refuses.
        hosts(r#"server = "https://user:hunter2/x@a.io""#),
        hosts(r#"server = "https://user:%hunter2@a.io""#),
        hosts("[host.\"https://user:hunter2@a.io\"]\nca = 1\n"),
        hosts("[host.\"https://user:hunter2@a.io\"]\ncapabilities = [\"fly\"]\n"),
        hosts("[host.\"user:hunter2@a.io\"]\ncapabilities = [\"fly\"]\n"),
        chain(
            &load(
                r#"version = 3
[plugins."io.containerd.cri.v1.images".registry.auths."https://user:hunter2@a.io:x"]
username = "someone"
"#,
            )
            .expect_err("a refusal"),
        ),
        chain(
            &registries::parse_file("[[registry]]\nlocation = \"https://user:hunter2@a.io\"\n")
                .expect_err("a refusal"),
        ),
    ];
    for (case, error) in errors.iter().enumerate() {
        // The messages leave the error out: a failing run would otherwise log the secret.
        assert!(!error.contains("hu"), "case {case} prints a secret");
        assert!(!error.contains("user"), "case {case} prints a user");
        assert!(error.contains("a.io"), "case {case} names no host");
    }
}

/// A secret where a table belongs, a common slip, fails the parse with the key and the position, never the value.
#[test]
fn a_malformed_file_names_no_secret_in_its_error() {
    let containerd = load(
        r#"version = 3
[plugins."io.containerd.cri.v1.images".registry.configs."a.io"]
auth = "aHVudGVyMi1hdXRo"
"#,
    )
    .expect_err("a type error");
    let containerd = chain(&containerd);
    assert!(
        containerd.contains("a.io"),
        "the key is named: {containerd}"
    );
    let errors = [
        containerd,
        chain(
            &auth::parse_auth_file(r#"{"auths":{"a.io":"aHVudGVyMi1hdXRo"}}"#, false)
                .expect_err("a type error"),
        ),
        chain(
            &auth::parse_auth_file(r#"{"a.io":"aHVudGVyMi1hdXRo"}"#, true)
                .expect_err("a type error"),
        ),
    ];
    for error in errors {
        assert!(
            !error.contains("aHVudGVyMi1hdXRo"),
            "a secret is printed: {error}"
        );
    }
}
