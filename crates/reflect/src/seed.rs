// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The seeds of a prewarm image: the agents that pull it from upstream before the others (D51, D181).

use std::cmp::Reverse;
use std::num::NonZeroU32;

use aws_lc_rs::digest::{Context, SHA256};

/// The `count` seeds of `image` among the node identities `nodes`, best first; all of them when `nodes` names fewer.
///
/// Every member streaming with the same nodes picks the same seeds, whatever their order (D51). `image` is the
/// reference as `prewarm.images` writes it. A node ranks by the first 8 bytes, big-endian, of SHA-256 over
/// `image ‖ 0x00 ‖ node`, highest first, a tie going to the smaller node name: the protocol fixes this, so changing it
/// is a breaking change (D181). A node named twice counts once. It allocates one rank per node, and keeps them.
pub fn seeds<'a, I>(
    image: &str,
    nodes: I,
    count: NonZeroU32,
) -> impl ExactSizeIterator<Item = &'a str> + use<'a, I>
where
    I: IntoIterator<Item = &'a str>,
{
    let count = usize::try_from(count.get()).unwrap_or(usize::MAX);
    // Best first: sorted on the rank, which `Reverse` makes ascending.
    let mut ranked: Vec<(Reverse<u64>, &str)> = nodes
        .into_iter()
        .map(|node| (Reverse(score(image, node)), node))
        .collect();
    // The best `count` in linear time, then sorted; all of them only when a node repeats among those.
    let best = if count < ranked.len() {
        ranked.select_nth_unstable(count).0
    } else {
        ranked.as_mut_slice()
    };
    best.sort_unstable();
    if best.iter().zip(best.iter().skip(1)).any(|(a, b)| a == b) {
        ranked.sort_unstable();
        ranked.dedup();
    }
    ranked.truncate(count);
    ranked.into_iter().map(|(_, node)| node)
}

/// The first 8 bytes, big-endian, of SHA-256 over `image ‖ 0x00 ‖ node`.
fn score(image: &str, node: &str) -> u64 {
    let mut context = Context::new(&SHA256);
    context.update(image.as_bytes());
    context.update(&[0]);
    context.update(node.as_bytes());
    let digest = context.finish();
    u64::from_be_bytes(
        *digest
            .as_ref()
            .first_chunk()
            .expect("a SHA-256 digest is 32 bytes"),
    )
}

#[cfg(test)]
mod tests {
    use std::cmp::Reverse;
    use std::num::NonZeroU32;

    use super::{score, seeds};

    fn chosen<'a>(image: &str, nodes: &[&'a str], count: u32) -> Vec<&'a str> {
        let count = NonZeroU32::new(count).expect("a test asks for at least one seed");
        seeds(image, nodes.iter().copied(), count).collect()
    }

    /// Scores are the first 8 bytes of `printf '%s\0%s' <image> <node> | shasum -a 256`, computed outside the crate: a
    /// change of hash fails here, and D181 forbids one.
    #[test]
    fn the_hash_is_the_protocols() {
        let image = "registry.example/app:1.0";
        assert_eq!(score(image, "kind-worker2"), 0xd6f9_c4eb_48d2_8578);
        assert_eq!(score(image, "kind-control-plane"), 0x7681_26e0_ba56_0efc);
        assert_eq!(score(image, "kind-worker"), 0x22e6_3aad_2f7a_811e);
        let kind = ["kind-control-plane", "kind-worker", "kind-worker2"];
        assert_eq!(
            chosen("registry.example/app:1.0", &kind, 2),
            ["kind-worker2", "kind-control-plane"]
        );
        // Scores: node-3 0xfb42…, node-1 0xf448…, node-6 0xe591…, node-7 0xb55f…
        let ten: Vec<String> = (0..10).map(|n| format!("node-{n}")).collect();
        let ten: Vec<&str> = ten.iter().map(String::as_str).collect();
        assert_eq!(
            chosen("mirror.gcr.io/library/busybox:1.37", &ten, 3),
            ["node-3", "node-1", "node-6"]
        );
        // Scores: b 0xc430…, a 0x519b…: fewer nodes than seeds makes every node a seed, still ranked.
        assert_eq!(
            chosen("ghcr.io/spnngl/speculaire:0.1.0", &["a", "b"], 5),
            ["b", "a"]
        );
    }

    proptest::proptest! {
        /// The seeds are the distinct nodes sorted on their rank, first `count`, whatever the nodes' order and
        /// repeats. Rendezvous hashing follows: a node leaving moves no seed but its own.
        #[test]
        fn the_seeds_are_the_best_ranked_distinct_nodes(
            image in "\\PC{0,24}",
            // Short names out of few letters, so that a node is often named twice.
            nodes in proptest::collection::vec("[a-d]{0,2}", 0..32),
            count in 1..8_u32,
        ) {
            let nodes: Vec<&str> = nodes.iter().map(String::as_str).collect();
            let mut ranked = nodes.clone();
            ranked.sort_unstable();
            ranked.dedup();
            ranked.sort_by_key(|&node| (Reverse(score(&image, node)), node));
            ranked.truncate(usize::try_from(count).expect("a u32 fits a usize"));
            proptest::prop_assert_eq!(chosen(&image, &nodes, count), ranked);
        }
    }
}
