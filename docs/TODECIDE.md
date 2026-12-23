# To decide

Open questions, each with a proposed default. Once a question is answered, record the answer as a decision (`docs/decisions/README.md`) and delete the question.

## gungraun on every pull request that touches a hot path

Run instruction counts and allocations, base against head, on pull requests that change the relay, the reflector's lookup or the NRI frame decoder, and show the difference in the step summary. It gates nothing: `just bench` against Spegel stays the gate before a minor (D35).

- **Default:** yes, in a workflow outside `required`, with Valgrind from `ghcr.io/spnngl/images/valgrind`, as foulwaf's D112 does.
- **Prerequisite:** gungraun benches. The Divan benches of D104 do not run under it, so each hot path needs a second bench file.
- **Amends:** D33, D35.

## Send Basic auth first, per host, without waiting for the 401 challenge

The upstream client keeps Bearer tokens per host and scope, but sends a login only in answer to a `Basic` challenge: each manifest and blob request to a Basic registry goes out anonymously, gets a 401, and is sent again with the login (`crates/registry/src/client.rs` `send`). containerd's authorizer keeps a handler per host once it saw a challenge, `Basic` included, and sets its `Authorization` on every later request to that host (v2.4.3 `core/remotes/docker/authorizer.go:121-144`, `:195-209`).

- **Default:** no, keep the challenge. Registries that challenge with `Basic` are few and self-hosted, the round trip is one per request, and the password then goes only where a 401 asked for it.
- **To do it:** remember per host, beside the tokens, that its challenge was `Basic`, send the login on the first try, and forget it on a 401.
- **Amends:** D88.
