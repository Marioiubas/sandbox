# Chronos lifecycle predictions (ADR-063)

Copied unchanged from Chronos `rust/sandbox/predictions/` at Chronos `e9cbd0c` (branch
`proposed/sandbox-lifecycle-model`, Marioiubas/chronos#3, ADR-0055 there, **proposed**). Only the
scenarios Chronos marks `replayable` are here: their external events can be ordered on a real system.

`tests/m8_lifecycle.rs` replays each one against the real `broker`, `brokerd` and sandbox. It
compares what it observes with the prediction for this platform. The comparison covers each
attempt's outcome, whether anything ran after its result, and how many workload processes were
live at once.

These files are **modeled behavior** read from Sandbox at `ee6ab8b`. A disagreement between them and
the real system is a finding to triage: the model, the harness, or Sandbox may be wrong. It is not a
verdict.

To update: copy the files from a newer Chronos revision and record it here.
