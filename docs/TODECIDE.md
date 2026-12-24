# To decide

Open questions, each with a proposed default. Once a question is answered, record the answer as a decision (`docs/decisions/README.md`) and delete the question.

## Send Basic auth first, per host, without waiting for the 401 challenge

The upstream client keeps Bearer tokens per host and scope, but sends a login only in answer to a `Basic` challenge: each manifest and blob request to a Basic registry goes out anonymously, gets a 401, and is sent again with the login (`crates/registry/src/client.rs` `send`). containerd's authorizer keeps a handler per host once it saw a challenge, `Basic` included, and sets its `Authorization` on every later request to that host (v2.4.3 `core/remotes/docker/authorizer.go:121-144`, `:195-209`).

- **Default:** no, keep the challenge. Registries that challenge with `Basic` are few and self-hosted, the round trip is one per request, and the password then goes only where a 401 asked for it.
- **To do it:** remember per host, beside the tokens, that its challenge was `Basic`, send the login on the first try, and forget it on a 401.
- **Amends:** D88.
