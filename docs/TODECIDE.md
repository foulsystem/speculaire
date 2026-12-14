# To decide

Open questions, each with a proposed default. Once a question is answered, record the answer as a decision (`docs/decisions/README.md`) and delete the question.

- **Should the chart's opt-out node label move under `node-restriction.kubernetes.io/`?** A node's kubelet may set `speculaire.spnngl.github.io/disabled` on its own `Node`, and so take that node out of the gate (`docs/security.md` § Boundaries); NodeRestriction refuses kubelets labels under `node-restriction.kubernetes.io/`. Moving is breaking for every node labelled today. Proposed default: keep the label, documented, with the alert of `docs/operations.md`.
