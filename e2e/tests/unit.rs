// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The agent as `packaging/speculaire.service` on every node (D39, D53, D69): the unit, its endpoints, metrics and logs.
//! Each test leaves the unit running and unchanged; `unit_reload.rs` and `unit_restart.rs`, test binaries of their
//! own, reload and stop it.

use e2e::{Cluster, Failure, Runtime};
use serde_json::Value;

/// `systemd-analyze security` entries of D53's settings that stay unset by design: `@system-service` includes
/// `@resources`, and the agent needs local and IP sockets.
const UNSET_BY_DESIGN: [&str; 4] = [
    // `read-only`, not `yes`: the relay reads the registry credentials below `/root` (D88).
    "ProtectHome=",
    "SystemCallFilter=~@resources",
    "RestrictAddressFamilies=~AF_UNIX",
    "RestrictAddressFamilies=~AF_(INET|INET6)",
];

/// The settings of D53 that `systemd-analyze security` reports, by the prefix of its entries' names.
const ANALYZED: [&str; 21] = [
    "NoNewPrivileges=",
    "CapabilityBoundingSet=",
    "AmbientCapabilities=",
    "ProtectSystem=",
    "ProtectHome=",
    "PrivateTmp=",
    "PrivateDevices=",
    "ProtectKernelTunables=",
    "ProtectKernelModules=",
    "ProtectKernelLogs=",
    "ProtectControlGroups=",
    "ProtectClock=",
    "ProtectHostname=",
    "RestrictAddressFamilies=",
    "RestrictNamespaces=",
    "RestrictRealtime=",
    "RestrictSUIDSGID=",
    "LockPersonality=",
    "MemoryDenyWriteExecute=",
    "SystemCallArchitectures=",
    "SystemCallFilter=",
];

/// The unit's properties that `systemd-analyze security` does not report, as `systemctl show` prints them.
const SHOWN: [&str; 12] = [
    "Type=notify",
    // D69.
    "WatchdogUSec=30s",
    // Reported unset by `systemd-analyze security` (`UNSET_BY_DESIGN`), so checked here.
    "ProtectHome=read-only",
    "User=root",
    "TimeoutStopUSec=20s",
    "Restart=on-failure",
    "StateDirectory=speculaire",
    "RuntimeDirectory=speculaire",
    "RuntimeDirectoryMode=0700",
    "RuntimeDirectoryPreserve=yes",
    "LimitNOFILE=524288",
    // EPERM.
    "SystemCallErrorNumber=1",
];

fn show(cluster: &Cluster, node: &str, property: &str) -> Result<String, Failure> {
    let out = cluster.exec(node, &["systemctl", "show", "speculaire", "-p", property])?;
    Ok(out.trim().to_owned())
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn the_unit_is_active_with_its_settings_and_a_watchdog() {
    let cluster = Cluster::from_env();
    if !cluster.has_unit() {
        e2e::skip!("the agent runs from the chart, not as a unit");
    }
    for node in cluster.nodes().unwrap() {
        let node = node.name;
        let active = cluster
            .exec(&node, &["systemctl", "is-active", "speculaire"])
            .unwrap();
        assert_eq!(active.trim(), "active", "{node}");
        for want in SHOWN {
            let (property, _) = want.split_once('=').unwrap();
            assert_eq!(show(&cluster, &node, property).unwrap(), want, "{node}");
        }
    }
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn the_unit_has_every_hardening_setting() {
    let cluster = Cluster::from_env();
    if !cluster.has_unit() {
        e2e::skip!("the agent runs from the chart, not as a unit");
    }
    for node in cluster.nodes().unwrap() {
        let node = node.name;
        let out = cluster
            .exec(
                &node,
                &[
                    "systemd-analyze",
                    "security",
                    "speculaire.service",
                    "--no-pager",
                    "--json=short",
                ],
            )
            .unwrap();
        let entries: Vec<Value> = serde_json::from_str(&out).unwrap();
        for prefix in ANALYZED {
            let mine: Vec<&Value> = entries
                .iter()
                .filter(|e| e["name"].as_str().is_some_and(|n| n.starts_with(prefix)))
                .collect();
            assert!(!mine.is_empty(), "{node}: no {prefix} entry");
            for entry in mine {
                let name = entry["name"].as_str().unwrap();
                let set = entry["set"].as_bool() == Some(true);
                assert_eq!(
                    set,
                    !UNSET_BY_DESIGN.contains(&name),
                    "{node}: {name} set is {set}"
                );
            }
        }
        // `@system-service` includes `@aio`, and so io_uring, which D4 denies by name.
        let filter = show(&cluster, &node, "SystemCallFilter").unwrap();
        assert!(
            filter.contains(" read ") && !filter.contains("io_uring"),
            "{node}: {filter}"
        );
    }
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn every_scraped_metric_is_in_the_catalog() {
    let cluster = Cluster::from_env();
    let runtime = cluster.runtime();
    let catalog = e2e::catalog::rows().unwrap();
    for node in cluster.nodes().unwrap() {
        let node = node.name;
        // `speculaire_build_info` exists from NRI's first `Configure` (D168).
        cluster.wait_ready(&node).unwrap();
        // The protobuf exposition, the only one with native histograms (D34).
        let exposition = cluster.exposition(&node).unwrap().unwrap();
        let names = speculaire_load::exposition::families(&exposition).unwrap();
        assert!(
            names.iter().any(|name| name == "speculaire_build_info"),
            "{node}: {names:?}"
        );
        for name in names {
            assert!(
                catalog
                    .iter()
                    .any(|row| row.name == name && row.on(runtime)),
                "{node}: {name} is not in docs/metrics.md for {runtime:?} (D34)"
            );
        }
    }
}

#[test]
#[ignore = "needs a kind cluster: just e2e <runtime> <version>"]
fn the_journal_holds_structured_entries_and_nothing_at_warning() {
    let cluster = Cluster::from_env();
    if !cluster.has_unit() {
        e2e::skip!("the agent runs from the chart, not as a unit");
    }
    // containerd 2.3's NRI names no image: the gate warns of the identity gap at each registration (D15, D170). A host's
    // first failure to answer discovery warns (D277): `artifacts.rs` cuts a node off from upstream, and a runner's
    // resolver fails for a moment (D207).
    let expected = |entry: &[&str]| {
        entry.iter().any(|l| {
            let l = l.trim_start();
            l == "MESSAGE=upstream does not answer for artifacts"
                || (cluster.runtime() == Runtime::Containerd
                    && cluster.release().starts_with("2.3.")
                    && l.starts_with("MESSAGE=")
                    && l.ends_with("(identity gap, D15)"))
        })
    };
    for node in cluster.nodes().unwrap() {
        let node = node.name;
        let journal = |args: &[&str]| {
            let mut command = vec!["journalctl", "-u", "speculaire", "--no-pager", "-q"];
            command.extend_from_slice(args);
            cluster.exec(&node, &command).unwrap()
        };
        // Each entry's time, then its message, target and the agent's fields, such as `F_ERROR`.
        let verbose = journal(&["-p", "warning", "-o", "verbose"]);
        let mut entries: Vec<Vec<&str>> = Vec::new();
        for line in verbose.lines() {
            match line.strip_prefix("    ") {
                Some(field) => {
                    if ["MESSAGE=", "TARGET=", "F_"]
                        .iter()
                        .any(|p| field.starts_with(p))
                        && let Some(entry) = entries.last_mut()
                    {
                        entry.push(line);
                    }
                }
                None if !line.trim().is_empty() => entries.push(vec![line]),
                None => {}
            }
        }
        let warnings: Vec<&str> = entries
            .iter()
            .filter(|entry| !expected(entry))
            .flatten()
            .copied()
            .collect();
        assert!(warnings.is_empty(), "{node}:\n{}", warnings.join("\n"));
        // The agent's own entries, from tracing-journald: its fields carry the `F_` prefix.
        let opened = journal(&["-o", "json"])
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find(|e| e["MESSAGE"] == "status listener open")
            .unwrap_or_else(|| panic!("{node}: no `status listener open` entry"));
        assert_eq!(opened["F_ADDRESS"], "[::]:7482", "{node}: {opened}");
        assert_eq!(
            opened["TARGET"], "speculaire_agent::serve",
            "{node}: {opened}"
        );
        assert_eq!(
            opened["SYSLOG_IDENTIFIER"], "speculaire",
            "{node}: {opened}"
        );
    }
}
