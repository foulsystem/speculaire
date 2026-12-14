# To decide

Open questions, each with a proposed default. Once a question is answered, record the answer as a decision (`docs/decisions/README.md`) and delete the question.

- **D298 checks:** the check of a tag from peers costs the gain of the tag on its first pull per node (D298 Measured), which misses D35's release bar on update p50. Win it back by a verdict per repository, checked in the background when the runtime first asks for a name, which a registry granting pulls per tag (Artifactory, Nexus) defeats; by verdicts peers send with the tag, which trusts each node's credentials for every node; or by a switch that turns the checks off on a single-tenant cluster? Default: none, and the release notes explain the miss.
