// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What preflight and the required plugins say of a containerd on a temporary tree.

use std::time::Duration;

use crate::detect::Runtime;
use crate::fixture::{Tree, has, put};
use crate::wiring::Error;

fn configured() -> Tree {
    Tree::configured(Runtime::Containerd)
}

fn exports(tree: &Tree, discard: bool, path: &str) {
    tree.update(|answers| {
        answers.image_exports = Some((discard, path.to_owned()));
    });
}

#[test]
fn the_nri_validator_names_the_plugins_it_requires() {
    let node = Tree::new(Runtime::Containerd);
    node.containerd();
    let config = node.containerd_config();
    let text = std::fs::read_to_string(&config).unwrap();
    let nri = "\n[plugins.\"io.containerd.nri.v1.nri\".default_validator]\n  enable = true\n  required_plugins = [\"speculaire\"]\n";
    std::fs::write(&config, format!("{text}{nri}")).unwrap();
    let required = node.node.settings().required_plugins().unwrap();
    assert_eq!(required.runtime, "containerd");
    assert!(required.key.contains("required_plugins"), "{required:?}");
    assert_eq!(required.plugins, ["speculaire"]);
    // Another plugin is another plugin.
    std::fs::write(&config, text + &nri.replace("speculaire", "other")).unwrap();
    assert_eq!(
        node.node.settings().required_plugins().unwrap().plugins,
        ["other"]
    );
}

#[test]
fn containerd_without_a_config_file_has_no_required_plugin_but_a_bad_config_is_an_error() {
    let node = Tree::new(Runtime::Containerd);
    // No `config.toml`: containerd's defaults, and so no NRI validator.
    assert_eq!(
        node.node.settings().required_plugins().unwrap().plugins,
        Vec::<String>::new()
    );
    // A `config.toml` that cannot be read is not the same as none.
    std::fs::create_dir_all(node.containerd_config()).unwrap();
    let err = node.node.settings().required_plugins().unwrap_err();
    assert!(matches!(err, Error::Containerd { .. }), "{err}");
}

#[test]
fn a_missing_import_is_an_error_as_containerd_refuses_to_load_it() {
    let node = Tree::new(Runtime::Containerd);
    node.containerd();
    let config = node.containerd_config();
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, format!("imports = [\"gone.toml\"]\n{text}")).unwrap();
    let err = node.node.settings().required_plugins().unwrap_err();
    assert!(err.to_string().contains("gone.toml"), "{err}");
}

#[test]
fn containerd_2_4_is_asked_for_what_its_image_service_runs_with() {
    let node = configured();
    exports(&node, true, "/etc/containerd/certs.d");
    let problems = node.preflight();
    assert!(
        has(
            &problems,
            &[
                "/etc/containerd/config.toml",
                "`discard_unpacked_layers = true`",
                "set it to false"
            ]
        ),
        "{problems:?}"
    );
    exports(&node, false, "");
    let problems = node.preflight();
    assert!(
        has(
            &problems,
            &[
                "/etc/containerd/config.toml",
                "`config_path` is not set",
                "\"/etc/containerd/certs.d\""
            ]
        ),
        "{problems:?}"
    );
    node.update(|answers| answers.image_exports = None);
    assert!(has(
        &node.preflight(),
        &["/run/containerd.sock", "`io.containerd.cri.v1.images`"]
    ));
    node.update(|answers| {
        answers.image_exports = Some((false, "/etc/containerd/certs.d".to_owned()));
        answers.plugins_unavailable = true;
    });
    assert!(has(
        &node.preflight(),
        &["/run/containerd.sock", "Unavailable"]
    ));
    node.update(|answers| answers.plugins_unavailable = false);
    // The config file says false, the running image service true: the running one counts.
    put(
        &node.containerd_config(),
        "version = 3\n[plugins.'io.containerd.cri.v1.images']\ndiscard_unpacked_layers = false\n",
    );
    exports(&node, true, "/x");
    assert!(has(
        &node.preflight(),
        &["`discard_unpacked_layers = true`"]
    ));
}

#[test]
fn containerd_2_3_has_its_image_settings_read_from_the_config_file() {
    let node = configured();
    node.version("containerd", "v2.3.7");
    // The running image service is not asked: these exports would be refused.
    node.update(|answers| answers.plugins_unavailable = true);
    assert_eq!(node.preflight(), Vec::<String>::new());
    for (text, key) in [
        (
            "version = 3\n[plugins.'io.containerd.cri.v1.images']\ndiscard_unpacked_layers = true\n",
            "`discard_unpacked_layers = true`",
        ),
        (
            "version = 2\n[plugins.'io.containerd.grpc.v1.cri'.containerd]\ndiscard_unpacked_layers = true\n[plugins.'io.containerd.grpc.v1.cri'.containerd.runtimes.runc]\nruntime_type = 'x'\n",
            "`discard_unpacked_layers = true`",
        ),
        (
            "version = 2\n[plugins.'io.containerd.grpc.v1.cri'.registry.mirrors.'docker.io']\nendpoint = ['https://m.io']\n",
            "`config_path` is not set",
        ),
    ] {
        put(&node.containerd_config(), text);
        let problems = node.preflight();
        assert!(
            has(&problems, &["/etc/containerd/config.toml", key]),
            "{text}: {problems:?}"
        );
    }
    // An invalid registry section is named; so is a config that is no TOML.
    put(
        &node.containerd_config(),
        "version = 3\n[plugins.'io.containerd.cri.v1.images'.registry]\nconfig_path = '/x'\n[plugins.'io.containerd.cri.v1.images'.registry.mirrors.'a.io']\nendpoint = ['https://m.io']\n",
    );
    assert!(has(
        &node.preflight(),
        &[
            "the registry section is invalid",
            "`mirrors` cannot be set when `config_path` is provided"
        ]
    ));
    put(&node.containerd_config(), "version = ");
    assert!(has(
        &node.preflight(),
        &[
            "/etc/containerd/config.toml",
            "cannot read containerd's config"
        ]
    ));
}

/// The problem of a `config_path` list under the transfer service, which reads it as one directory (D270).
const LIST: &[&str] = &[
    "/etc/containerd/config.toml",
    "`config_path`",
    "transfer service",
    "set it to \"/etc/containerd/certs.d\"",
];

#[test]
fn a_config_path_list_is_refused_where_cri_pulls_through_the_transfer_service() {
    let node = configured();
    let list = "/etc/containerd/certs.d:/etc/docker/certs.d";
    // 2.4 exports the list; the config file says how CRI pulls.
    exports(&node, false, list);
    let problems = node.preflight();
    assert!(has(&problems, LIST), "{problems:?}");
    assert!(has(&problems, &[list]), "{problems:?}");
    let local =
        "version = 3\n[plugins.'io.containerd.cri.v1.images']\nuse_local_image_pull = true\n";
    put(&node.containerd_config(), local);
    assert_eq!(node.preflight(), Vec::<String>::new());
    // A setting the transfer service lacks falls back to the local pull, which splits the list.
    put(
        &node.containerd_config(),
        "version = 2\n[plugins.'io.containerd.grpc.v1.cri']\nmax_concurrent_downloads = 5\n",
    );
    assert_eq!(node.preflight(), Vec::<String>::new());
    exports(&node, false, "/etc/containerd/certs.d");
    std::fs::remove_file(node.containerd_config()).unwrap();
    assert_eq!(node.preflight(), Vec::<String>::new());

    // 2.3: without a config file, or without `config_path` in it, containerd defaults to the list.
    node.version("containerd", "v2.3.7");
    assert!(has(&node.preflight(), LIST));
    put(&node.containerd_config(), "version = 2\n");
    assert!(has(&node.preflight(), LIST));
    put(
        &node.containerd_config(),
        "version = 3\n[plugins.'io.containerd.cri.v1.images'.registry]\nconfig_path = '/a:/b'\n",
    );
    assert!(has(&node.preflight(), &["\"/a:/b\""]));
    put(&node.containerd_config(), local);
    assert_eq!(node.preflight(), Vec::<String>::new());
}

#[test]
fn nri_that_is_off_or_closed_is_refused_naming_each_key() {
    let node = configured();
    for (text, parts) in [
        (
            "version = 3\n[plugins.'io.containerd.nri.v1.nri']\ndisable = true\n",
            &[
                "`disable = true` in [plugins.'io.containerd.nri.v1.nri']",
                "set it to false",
            ][..],
        ),
        (
            "version = 3\n[plugins.'io.containerd.nri.v1.nri']\ndisable_connections = true\n",
            &[
                "`disable_connections = true` in [plugins.'io.containerd.nri.v1.nri']",
                "restart containerd",
            ],
        ),
        (
            "version = 3\ndisabled_plugins = ['io.containerd.nri.v1.nri']\n",
            &[
                "`io.containerd.nri.v1.nri` is in `disabled_plugins`",
                "remove it",
            ],
        ),
    ] {
        put(&node.containerd_config(), text);
        let problems = node.preflight();
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            has(&problems, &["/etc/containerd/config.toml", "(D54)"]),
            "{problems:?}"
        );
        assert!(has(&problems, parts), "{problems:?}");
    }
    put(
        &node.containerd_config(),
        "version = 3\ndisabled_plugins = ['io.containerd.nri.v1.nri']\n[plugins.'io.containerd.nri.v1.nri']\ndisable = true\ndisable_connections = true\n",
    );
    assert_eq!(node.preflight().len(), 3);
}

#[test]
fn gate_wait_must_be_below_half_of_containerds_request_timeout() {
    let node = configured();
    let config = node.containerd_config();
    let text = std::fs::read_to_string(&config).unwrap();
    let wait = |millis| node.preflight_waiting(Duration::from_millis(millis));
    // Unset, the timeout is NRI's default of 2 s.
    assert_eq!(wait(300), Vec::<String>::new());
    let problems = wait(1000);
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(
        has(
            &problems,
            &[
                "/etc/containerd/config.toml: `gate.wait = 1 s` is not below half of `plugin_request_timeout = 2s`, NRI's default when unset, in [plugins.'io.containerd.nri.v1.nri']",
                "(D41, D64)",
                "lower `gate.wait`",
                "raise `plugin_request_timeout` and restart containerd"
            ]
        ),
        "{problems:?}"
    );
    let set = |timeout: &str| {
        put(
            &config,
            &format!(
                "{text}\n[plugins.'io.containerd.nri.v1.nri']\nplugin_request_timeout = {timeout}\n"
            ),
        );
    };
    set("\"500ms\"");
    assert!(has(
        &wait(300),
        &[
            "`gate.wait = 0.3 s` is not below half of `plugin_request_timeout = 500ms` in [plugins.'io.containerd.nri.v1.nri']"
        ]
    ));
    assert_eq!(wait(200), Vec::<String>::new());
    // Zero keeps NRI's default; a negative timeout fails every request.
    set("\"0s\"");
    assert_eq!(wait(300), Vec::<String>::new());
    set("\"-1s\"");
    assert!(has(
        &wait(1),
        &["`plugin_request_timeout = a negative duration`"]
    ));
    set("\"2\"");
    assert!(has(
        &wait(300),
        &["cannot read containerd's config", "missing unit"]
    ));
    // A timeout set in an imported file counts.
    let import = node.at("/etc/containerd/nri.toml");
    let imported = |timeout: &str| {
        put(
            &import,
            &format!(
                "version = 3\n[plugins.'io.containerd.nri.v1.nri']\nplugin_request_timeout = {timeout}\n"
            ),
        );
    };
    put(&config, &format!("imports = [\"nri.toml\"]\n{text}"));
    imported("\"500ms\"");
    assert!(has(&wait(300), &["`plugin_request_timeout = 500ms`"]));
    imported("\"5s\"");
    assert_eq!(wait(1000), Vec::<String>::new());
}
