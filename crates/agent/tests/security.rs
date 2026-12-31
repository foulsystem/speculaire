// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `docs/security.md` holds what the code does (AGENTS.md): each boundary names the decision behind it, the threat
//! model links each asset, entry point and actor to a boundary that exists, and its listeners are the defaults.

use speculaire_agent::config::Config;
use speculaire_reflect::client::PEER_PORT;

const DOC: &str = include_str!("../../../docs/security.md");

/// How the threat model links a boundary: its bold lead as the text, § Boundaries as the target.
const LINK: &str = "](#boundaries)";

/// The threat model, then § Boundaries.
fn sections() -> (&'static str, &'static str) {
    DOC.split_once("\n## Boundaries\n")
        .expect("docs/security.md has § Boundaries")
}

/// The list items of `text`, at any depth.
fn items(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim_start)
        .filter(|line| line.starts_with("- "))
}

/// Whether `text` names a decision: `D` then a digit.
fn cites(text: &str) -> bool {
    text.match_indices('D')
        .any(|(at, _)| text[at + 1..].starts_with(|c: char| c.is_ascii_digit()))
}

#[test]
fn every_boundary_cites_a_decision() {
    let uncited: Vec<_> = items(sections().1).filter(|item| !cites(item)).collect();
    assert!(
        uncited.is_empty(),
        "boundaries of docs/security.md that cite no decision: {uncited:#?}"
    );
}

#[test]
fn the_threat_model_links_each_of_its_items_to_a_boundary_that_exists() {
    let (model, boundaries) = sections();
    let leads: Vec<_> = items(boundaries)
        .filter_map(|item| item.strip_prefix("- **")?.split_once("**"))
        .map(|(lead, _)| lead.trim_end_matches('.'))
        .collect();
    let mut pieces: Vec<_> = model.split(LINK).collect();
    pieces.pop();
    let unknown: Vec<_> = pieces
        .iter()
        .map(|piece| piece.rsplit_once('[').map_or(*piece, |(_, text)| text))
        .filter(|text| !leads.contains(text))
        .collect();
    assert!(!pieces.is_empty(), "the threat model links no boundary");
    assert!(
        unknown.is_empty(),
        "links of the threat model that name no boundary: {unknown:#?}"
    );
    let unlinked: Vec<_> = items(model).filter(|item| !item.contains(LINK)).collect();
    assert!(
        unlinked.is_empty(),
        "items of the threat model that link no boundary: {unlinked:#?}"
    );
}

#[test]
fn the_entry_points_are_the_default_listeners() {
    let config = Config::default();
    for listener in [
        config.mirror.address.get().to_string(),
        format!("node-ip:{PEER_PORT}"),
        config.metrics.address.get().to_string(),
        format!(":{}", config.reflector.listen.get().port()),
        config.nri.socket.get().to_string(),
    ] {
        assert!(
            DOC.contains(&format!("`{listener}`")),
            "docs/security.md names no entry point at `{listener}`"
        );
    }
}
