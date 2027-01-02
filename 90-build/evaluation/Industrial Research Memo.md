---
title: "Industrial Research Memo"
aliases: ["Industrial Research Proposal Answer", "Planted Defect Trial"]
type: eval
section: build
tags: [sandbox/build, eval, topic/evaluation, topic/policy, milestone/m4]
status: proposal
confidence: medium
created: 2027-01-02
updated: 2027-01-02
summary: "Critical answer (2027-01-02, main 97c51bc) to an outside AI-written research proposal: most of its programme is built or already published; qualify before building more. Measured: of 64 defects planted in the authority code the unit tests caught 59, and 3 of the other 5 are real test gaps; 546 of 1,482 target-merge pairs lost their fuzzing evidence, only 26 of them for tests or comments alone. Written by an AI that wrote much of the code; not an independent review."
related: ["[[M4 Release-Gate Evidence Matrix]]", "[[ADR-073 Fuzzing Hours Attributed to the Code They Exercised]]", "[[SymCC CI Gates]]", "[[Policy Learning Loop]]", "[[Trace-Mined Least Privilege]]", "[[Measurement Gaps]]", "[[Revocable Sub-Agent Delegation]]", "[[Chronos Lifecycle Model]]", "[[Isolation Tier Measurements]]", "[[Accelerator Isolation Research]]", "[[External Security Review Package]]", "[[Threat Model Non-Goals]]", "[[Open Questions and Unverified Claims]]", "[[MOC Build]]"]
sources: [https://arxiv.org/abs/2608.15888, https://arxiv.org/abs/2610.16005, https://arxiv.org/abs/2611.40914, https://arxiv.org/abs/2611.25599, https://arxiv.org/abs/2610.18457, https://arxiv.org/abs/2610.40753, https://arxiv.org/abs/2610.14488, https://arxiv.org/abs/2612.20339, https://arxiv.org/abs/2611.29546, https://arxiv.org/abs/2611.31541, https://arxiv.org/abs/2612.08592, https://arxiv.org/abs/2602.03117]
---

# Industrial Research Memo

> Answer to the "Independent third-party industrial research proposal" of 2027-01-02, written by another AI (ChatGPT). The proposal asked for a critical memo and authorised nothing. This note changes no decision.

2027-01-02. Code read at `main` `97c51bc`. Written by an AI agent (Claude) that also wrote much of the code it judges, so this is not an independent assessment. Nothing in the repository was changed.

Each claim is marked where it matters:

- **[measured]**: run or counted for this memo.
- **[recorded]**: in the vault or CI, not rerun.
- **[read]**: from the source code or a paper.
- **[inference]**: my conclusion.
- **[commercial]**: an untested business assumption.

## 1. The answer in short

1. **The proposal's facts are right, but much of its programme already exists.** Large parts of R2, R4, R5, R6, R9 and R11 were built in phases 9 to 23.
2. **Its main advice is right: qualify what exists before building more.** Twenty new phases would be a mistake.
3. **R1 to R3 are no longer new ideas.** Several 2026 papers cover each one. What Sandbox can still add is measurement on a real broker with real protocols and real OS sandboxes.
4. **A small trial of the R1/R12 idea paid off.** I planted 64 defects in the authority code. The tests caught 59. Three of the five survivors are real gaps in the tests. The product code is correct in all three places.
5. **A trial of SB-H9 gave a mostly negative result.** Finer tracking of tests and comments would have saved 4.8% of cancelled fuzzing evidence. Moving three small parsers out of the daemon crate would save more.
6. **The biggest unknowns need the owner, not research:** an outside security review, paid runs with real agents, and outside users.

## 2. What the proposal gets right, and what is out of date

| Proposal | State at `97c51bc` |
|---|---|
| 126 qualifying fuzz hours; 3 of 38 targets complete | Correct for 2026-12-28. Since then `97c51bc` was frozen and a new run started. On 2027-01-02 at 12:19, 16 of its 35 targets had their 24 hours, with no crash and no rejected slice. [measured] |
| R1: study attenuation | Partly built. Delegated capabilities have property tests ("a child covers nothing its parent does not"). Cedar's solver proves the ceiling, credential confinement and repository narrowing. **Missing:** one model of all layers together. [read] |
| R2: leases, fencing, revocation | Built, within one host. Exactly-once effects at an outside service are not claimed. [recorded] |
| R3: propose/commit split | Partly built. Merging a pull request and publishing a package already need approval. An approval is bound to the exact action and, for writes with a body, to that body's digest. **Missing:** rules about the order of steps in a workflow. [read] |
| R4: a hard isolation tier | Built as a jailed Firecracker backend on a copied workspace. gVisor is kept as an experiment. **Missing:** escape testing and outside review. [recorded] |
| R5: tenants | Separation by workspace and directory is built. Resistance to a hostile co-tenant is not claimed. [recorded] |
| R6: evidence | Hash chain, receipts and a witness exist. **Signing does not**, and stays closed until G-CRYPTO. [recorded] |
| R8: data flow | Session labels only go up and can block public writes after untrusted input. They are per session, not per value. [read] |
| R9: accelerators | Deliberately out of reach of workloads. [recorded] |
| R10: policy learning | Built, but only proven with a scripted agent repeating the **same** task. [read] |
| R11: lifecycle | A model with 26 fault budgets found five races. Its authors say the second harness is not independent evidence. [recorded] |

**Measured limits already on record:** a workload can still leak about 80 KB/s through query strings to one allowed host, 90 B/s through the choice of path and 1 B/s through timing. No item in the proposal removes this.

See [[M4 Release-Gate Evidence Matrix]], [[SymCC CI Gates]], [[Revocable Sub-Agent Delegation]], [[Chronos Lifecycle Model]], [[Isolation Tier Measurements]] and [[Accelerator Isolation Research]].

## 3. Prior art: what is still new

I read the abstracts of all the papers below. I read further only in those marked \*.

| Idea | Already published | What that leaves |
|---|---|---|
| Authority only shrinks through delegation (R1) | Bounded Agents\* ([2608.15888](https://arxiv.org/abs/2608.15888)); DelegateGuard\* ([2610.16005](https://arxiv.org/abs/2610.16005)), which itself calls attenuation classical; AGAC\* ([2611.40914](https://arxiv.org/abs/2611.40914)), which maps 55 systems | Checking it on a working broker |
| Stateful rules over effects (R2, R3) | Tether ([2611.25599](https://arxiv.org/abs/2611.25599), proved in Lean); Kairos ([2610.18457](https://arxiv.org/abs/2610.18457)); Caper ([2610.40753](https://arxiv.org/abs/2610.40753)) | Real upstreams that cannot roll back |
| Broker plus OS sandbox | ZTAC ([2610.14488](https://arxiv.org/abs/2610.14488)) and SBX ([2612.20339](https://arxiv.org/abs/2612.20339)), both close to this design | Sandbox is **not** unique here |
| Checker and interpreter disagree | ParseGap ([2611.29546](https://arxiv.org/abs/2611.29546)) | More protocols: git, GraphQL, HTTP/2 |
| Mediation reopens leaks | "Where Agent Defenses Fail"\* ([2611.31541](https://arxiv.org/abs/2611.31541)) | Agrees with our leak figures |
| Agents need less than they are given | "Evaluating Permission Control" ([2612.08592](https://arxiv.org/abs/2612.08592)) | A method to borrow for R10 |
| Defences that are secure but unusable | AgentDyn ([2602.03117](https://arxiv.org/abs/2602.03117)): almost all of ten defences failed one way or the other | A benchmark to face, with budget |

Two warnings for our own design:

- **Bounded Agents** limits its composition guarantee to a *complete* list of forbidden combinations and *serialized* admission. Any claim we make about sequences needs the same two conditions.
- **DelegateGuard** proves that a monitor blind to content and volume cannot stop a leak to a destination that is both allowed and visible from outside. This is our stated non-goal ([[Threat Model Non-Goals]]), now with a proof behind it.

**Engineering practice, not science:** Firecracker, Landlock, Seatbelt, Cedar, hash chains, leases, fuzzing. **Possible contribution [inference]:** published, reproducible numbers on how often a credential broker's *integration* fails while its policy engine is correct.

## 4. Two small experiments

### 4.1 Do the tests notice when the authority code is wrong? (R1, R12, SB-H1)

**Method.** In a scratch copy I planted 64 one-line defects, each switched on alone. Examples: skip a subset check, accept an expired approval, ignore a tenant floor. They cover capabilities, governance, tenants, fleet revocation, restrictions, approvals and the decision engine. I then ran the unit tests of `execspec` and `policy`, and repeated the survivors at full test strength.

**Result [measured]:**

| Outcome | Count |
|---|---|
| Caught | 59 |
| Changes nothing (a later check refuses anyway) | 1 |
| Removes a second check that cannot fire today | 1 |
| **Real gap in the tests** | **3** |

The three gaps:

| Behaviour that is correct but untested | Where | What a future mistake would do |
|---|---|---|
| A credential is attached only if its grant allowed **every** action in the request | `policy/src/egress/authorize.rs:168` | One push to two branches could carry a credential meant for only one of them |
| A repository rule that fails to evaluate refuses the request | `policy/src/cedar/mod.rs:235` | An approved repository's "forbid" could be skipped silently |
| The same for the base rules | `policy/src/cedar/mod.rs:228` | Nothing today, since users cannot write raw Cedar there; it is a backstop |

I wrote one short test for each. All three pass on the real code and fail with the defect.

**Limits.**

- I chose the defects, and I know the code. Someone else should choose the next set.
- I searched the other crates and the conformance suite for tests of these behaviours and found none. I did not run those suites against the defects.
- The solver's own tests were not run, because the solver is not installed on this Mac. They do check statically for rules that can fail to evaluate, but only when someone runs `broker policy check`.
- My first round was invalid. One planted defect was faulty and made almost every `policy` case look caught. Two control runs without defects now guard against that.

The owner agreed on 2027-01-02 to add the three tests once the fuzzing run has ended ([[Open Questions and Unverified Claims]]).

**Verdict:** the method works and is cheap. It found gaps that 24-hour fuzzing would not, because fuzzing looks for crashes and broken assertions, not missing ones.

### 4.2 Does finer evidence tracking save work? (SB-H9)

**Method.** For each of the last 43 merges I recomputed the code fingerprint ([[ADR-073 Fuzzing Hours Attributed to the Code They Exercised]]) of every fuzz target and noted which ones changed. A changed fingerprint cancels that target's hours.

**Result [measured]:**

- 1,482 target-and-merge pairs, of which **546 (37%) were cancelled**.
- Only **26 of those 546 (4.8%)** came from merges that touched nothing but tests or comments in the code concerned.
- Three targets (`fetch_url`, `jsonrpc`, `kernel_report`) account for **102 (19%)**. They test small parsers that live inside the large daemon crate, so almost any daemon change cancels them.
- 11 of the 43 merges cancelled only these three and the launcher's `shim_spec`.

**Verdict:** cleverer tracking is rejected. It risks keeping evidence that should be dropped, for under 5%. Moving the three parsers into a small crate of their own is accepted for later. The move cancels their hours once.

**Limit:** this counts cancellations, not hours lost. Many targets had few hours at the time.

## 5. The ten hypotheses

| ID | Decision | Reason | What would prove it wrong |
|---|---|---|---|
| SB-H1 authority model | **Accept, narrowed** | One small reference model of how the layers combine, compared with the real engine. Not a proof of the product. | It finds no disagreement and catches no planted defect the unit tests miss |
| SB-H2 temporal authority | **Revise** | The mechanism exists. The open question is how long an outside service keeps accepting a token after revocation. | Measured delay equals the token's remaining life, so revocation adds nothing |
| SB-H3 one hard tier | **Defer** | It runs. Qualification needs hardware, escape testing and reviewers. | Large workspaces start too slowly: 5,000 small files already add 1.2 s [recorded] |
| SB-H4 signed receipts | **Defer** | Blocked by G-CRYPTO. A signature proves who wrote a receipt, not that it is true. | No outside party would check one |
| SB-H5 data policy per value | **Reject for now** | Covert channels stay open and published defences of this kind often block legitimate work. | A narrow workflow where session labels block real work and finer labels do not |
| SB-H6 accelerators | **Defer** | No hardware and no demand shown. | Not applicable yet |
| SB-H7 policy learning | **Accept, in two steps** | First test it on unseen tasks and with poisoned recordings, without a model. Then with real agents. | Learned policies fail on unseen tasks, or a poisoned run gets a rule proposed without a warning |
| SB-H8 lifecycle models | **Accept as done; no expansion** | It paid off, and the easy races are found. | Not applicable |
| SB-H9 evidence tracking | **Reject as stated** | See 4.2. | More merges that change only tests |
| SB-H10 economics | **Defer** | No users, so no data. [commercial] | A disposable VM with a scoped token does the same job more cheaply |

**On poisoned recordings (H7, [[Policy Learning Loop]], [[Trace-Mined Least Privilege]]):** by default a rule is proposed once it appears in **two** recorded sessions, and three sibling paths become a wildcard. Someone who influences two recordings could therefore get a rule proposed. The human approval is then the main barrier. [inference from the code; not tested]

**R14, Windows: reject.** It adds a third enforcement backend before the first two have been reviewed.

## 6. What to do

### Possible now, with no new money, hardware or product changes

1. **Finish the fuzzing run on `97c51bc`.** No product code should merge until it ends.
2. **Then measure latency and run the full test suites** on macOS and Linux at the same commit.
3. **Keep the three new tests ready.** Adding them changes the `policy` crate's fingerprint, so they should wait for the run to end.
4. **Build the small reference model** outside the product, and have a different agent plant the defects.
5. **Test policy learning on unseen tasks and poisoned recordings** with the scripted agent.

### Needs the owner

| Item | Needs |
|---|---|
| Outside security review of proxy, launcher and the microVM jail | Money and a firm; the package is ready ([[External Security Review Package]]) |
| Real agents on 3 repositories × 3 agents, and AgentDyn | AI budget |
| Escape tests | Dedicated machines |
| Signed receipts | The G-CRYPTO decision |
| Signed macOS release | Apple credentials |
| Economics | Outside users |

## 7. The strongest simpler alternatives

Sandbox should be compared with these, not with having no protection:

1. **A disposable VM per task with a short-lived token for one repository.** Much less code to trust. It loses per-branch push rules, per-request audit and approval of single actions. For many teams that may be enough.
2. **The agent vendor's own sandbox** plus a domain allowlist. Free and already installed. The agent's own credentials usually stay within its reach. [inference; not checked per vendor]
3. **A ZTAC- or SBX-style tool.** Close to this design and smaller.

Sandbox is worth its roughly 52,000 lines only where someone needs **per-action limits, no secrets inside, and a record of who did what**, together. Whether enough people do is unknown. [commercial]

## 8. Where I disagree with the proposal

- **It rates R1 as the highest research value.** I rate it as the best *cheap test method*. As science it is crowded.
- **It treats qualification and exploration as parallel tracks.** They compete here: a merge cancels about a third of the fuzz targets on average. Exploration has to stay out of `main` until the candidate is done.
- **It asks for independent validation but offers mostly work an AI would do for itself.** This memo has the same weakness.

## Relationships
- part-of:: [[MOC Build]]
- depends-on:: [[M4 Release-Gate Evidence Matrix]]
- depends-on:: [[ADR-073 Fuzzing Hours Attributed to the Code They Exercised]]
- contrasts-with:: [[Measurement Gaps]]
