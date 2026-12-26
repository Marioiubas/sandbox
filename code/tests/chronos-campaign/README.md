# Scenarios nobody had tried (Chronos)

46 scenarios for the harness in [`../chronos-authority/`](../chronos-authority/README.md). Chronos committed its predictions for them on 2026-12-26, **before any of them ran on the real daemon**. Each description says which checks its model expects to fail at each pinned commit, and whether such a failure had been seen before in another scenario.

- **The files are copies and do not change.** `SHA256SUMS` has their digests, and `BROKERD` the digest of the daemon each pin builds on GitHub. The workflow stops before the first run if either differs.
- **They are here and not beside the harness,** because an observation names the last commit that changed the harness's directory, and the predictions were made for `447138d`.
- **They run when the label `chronos-campaign` is put on a pull request,** ten times each, and not with every push. The results are kept for 90 days. `b5bd38c` leaves out the six `servers-*` scenarios, because Chronos's model of it has no MCP servers.

The workflow is green if each fault struck where its scenario says. It does not compare results with predictions. Chronos does that. A failed check at an old commit is no news about today's Sandbox. The pins are for research and accept nothing.

Written by an AI agent.
