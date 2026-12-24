# To decide

Open questions, each with a proposed default. Once a question is answered, record the answer as a decision (`docs/decisions/README.md`) and delete the question.

## Send Basic auth first, per host, without waiting for the 401 challenge

The upstream client keeps Bearer tokens per host and scope, but sends a login only in answer to a `Basic` challenge: each manifest and blob request to a Basic registry goes out anonymously, gets a 401, and is sent again with the login (`crates/registry/src/client.rs` `send`). containerd's authorizer keeps a handler per host once it saw a challenge, `Basic` included, and sets its `Authorization` on every later request to that host (v2.4.3 `core/remotes/docker/authorizer.go:121-144`, `:195-209`).

- **Default:** no, keep the challenge. Registries that challenge with `Basic` are few and self-hosted, the round trip is one per request, and the password then goes only where a 401 asked for it.
- **To do it:** remember per host, beside the tokens, that its challenge was `Basic`, send the login on the first try, and forget it on a 401.
- **Amends:** D88.

## Fetch a tag's digest from peers when a peer names another

On CRI-O, a peer may answer a tag with a digest upstream does not name for it although it holds upstream's too: CRI-O keeps the images that share a config as one, and lists each of their repositories with each of their digests (D65, `crates/runtime/src/images.rs` `Image::repo_digests`). `Peer::tag` (`crates/mirror/src/peer.rs`) then serves the first index among them. The e2e tags suite met it in the dual-stack pass, where A also held busybox, whose config `e2e/signed:1` shares (nightly runs 51290459894, 51549709473). The mirror counts `other_digest` and the runtime resolves the tag upstream (D331), so the pull fails while upstream does not answer.

- **Default:** no, keep D331's fall-through. The case needs two images of one config on a peer, and costs only the tag's manifest from upstream while it answers.
- **To do it:** on `other_digest`, ask the peers for the digest upstream's `HEAD` named, by digest, whose bytes prove it, and serve that.
- **Amends:** D331.
