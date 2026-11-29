# Engines

One CLI, `skills/flagsmith-blackbox/scripts/ops.mjs` (`ops.mjs help`, `ops.mjs <command> --help`), over `scripts/engine/*.mjs`. The core has no dependencies; flag-reference parsing uses `@babel/parser` (without it, results are labelled text evidence) and SDK instrumentation uses `@flagsmith/nodejs`. Every command prints one JSON envelope: `{ok, status, summary, evidence_ref, warnings, unknowns, next_actions}`, plus `truncated` when anything was cut and `metrics` with `--metrics`.

Live evidence predates the current containment path and used a CLI shim, see [LIVE_VERIFICATION.md](LIVE_VERIFICATION.md) ; everything else is tested locally against doubles. Status values follow the project specification; `IOO` below means `IMPLEMENTED_OFFLINE_ONLY`.

| # | Engine | Code | Input -> output | Fails closed when | Status |
|---|---|---|---|---|---|
| 01 | Router | `ops.mjs route` | text -> workflow, files to load, missing inputs | intent unclear: `UNKNOWN` | IMPLEMENTED_AND_TESTED |
| 02 | Gateway | `gateway.mjs` | argv arrays -> validated JSON or a classified error | path or write not on the allowlist, malformed response; writes are tried once | IOO |
| 03 | State model | `model.mjs normalize` | environment document -> canonical state + redacted raw | shape unsupported; unknowns are listed | IOO |
| 04 | Reconstruction | `analysis.mjs timeline, rankSuspects` | audit, deploys, commits -> timeline, suspects | pages missing: `INVESTIGATION_INCOMPLETE`, `UNDETERMINED` | IOO |
| 05 | Evaluation trace | `model.mjs trace, diagnose` | state, identity, observed result -> one of 4 results, 24 codes | any result but a match blocks mutation | IOO |
| 06 | Cohorts | `analysis.mjs generateCohort` | state, flag -> identities, `uncovered` | gaps are listed, never assumed covered | IMPLEMENTED_AND_TESTED |
| 07 | Planner | `analysis.mjs candidates` | cohort, wanted result -> ranked fixes or a refusal | regression, no fix, not reversible, no cohort | IMPLEMENTED_AND_TESTED |
| 08 | Rehearsal | `change.mjs rehearse` | operation, cohort -> pass/fail per group, rollback, cleanup | any error, orphan clone, rollback mismatch | twin: tested locally. Real clones (`disposable.mjs`, `environment rehearse-plan/run/cleanup`): tested against the CLI double; live run NOT VERIFIED |
| 09 | Approval, policy | `change.mjs makePlan, approve, policy` | plan -> one-use token bound to its hash | not a terminal, altered, expired, replayed, any policy block | IMPLEMENTED_AND_TESTED |
| 10 | Executor | `change.mjs execute, rollback` | approved plan -> one of the specified outcomes | drift, ambiguity (re-reads first), conflict with a later hotfix | IOO |
| 11 | State machine | `change.mjs moveCase, moveAttempt` | ledger -> validated transitions | an earlier attempt is not in a safe state | IMPLEMENTED_AND_TESTED |
| 12 | Verification | `change.mjs verifyLayers` (library) | plan, health, telemetry -> 5 layers + overall | unreachable or unknown is never a pass | IOO; `ops.mjs incident verify`; telemetry values are supplied by the caller |
| 13 | Evidence | `blackbox.mjs addEvent`, `ops.mjs export, verify-export` | ledger -> package + Ed25519 manifest | any byte changed; a key inside the package is not trusted | IMPLEMENTED_AND_TESTED; external anchor NOT_IMPLEMENTED |
| 14 | Promotion | `change.mjs promotionManifest` | two environments -> included/excluded fields, operations | experiments, missing flags; identity overrides never copied | IOO; `environment promote-plan`, `environment rehearse`; approval and execution are one flag at a time |
| 15 | Experiments | `experiment.mjs` | pre-registration, counts -> calculations, decision | not pre-registered, SRM, guardrail breach, unknown instrumentation | IOO; `experiment-live.mjs` (registration, lifecycle, SDK instrumentation, PostgreSQL reader) LOCALLY TESTED; full live run NOT VERIFIED |
| 16 | Flag debt | `debt.mjs classifyDebt, cleanupPatch` | state, code -> classes, local diff | coverage incomplete; archiving is never allowed | PARTIALLY_IMPLEMENTED: no change-request source; dead branches are left for a person; `flags cleanup-verify` tests the patch on a copy |
| 17 | Graph | `debt.mjs buildGraph, blastRadius` | state, code -> nodes, edges, impact | dynamic references stay unresolved | LOCALLY TESTED: `ast.mjs` (JavaScript, TypeScript, JSX, inline HTML); other languages stay text evidence |
| 18 | Digital twin | `model.mjs applyOp, simulate` | state, operation -> `SIMULATED_PREDICTION` | unsupported operation; disagreement with the CLI blocks | IMPLEMENTED_AND_TESTED |
| 19 | Memory | `analysis.mjs similar` | fingerprint -> suggestions | never asserts a cause | IMPLEMENTED_AND_TESTED |
| 20 | Readiness | `change.mjs readiness` | gates -> status | a gate failing or unknown; the score is for reporting only | IMPLEMENTED_AND_TESTED; inputs are supplied by the caller |
| 21 | Efficiency | `gateway.mjs envelope, Meter, ReadCache` | output, calls -> compact envelope, counters | cache is bypassed for writes; tokens are `UNAVAILABLE`, never estimated | PARTIALLY_IMPLEMENTED: the cache is not used by `ops.mjs` (each run is one process) |
| 22 | Flag Multiverse | `multiverse.mjs explain, explore, verifyCertificate`; `contain --flag a,b` | good and current state, user, oracle command -> minimal causes, fixes, responsibility, certificate; latent failures | oracle unknown or flaky, not reproduced, not a flag cause, budget reached, undecidable flag | IMPLEMENTED_AND_TESTED; live use needs an oracle that can read injected flags |

Shared contracts, policy and telemetry: `engine/core.mjs`. Integrated workflow and simulator: `engine/workflow.mjs`. Tests: `tests/engine.test.js` (named by engine number) and `tests/integration.test.js`. Results and gaps: [ACCEPTANCE.md](ACCEPTANCE.md).

## Configuration
Every tunable is read when it is used: built-in default, then `.flagsmith/config.json` (or `BLACKBOX_CONFIG`), then `BLACKBOX_<SECTION>_<KEY>`. `ops.mjs config` prints all of them. Values outside their bounds are errors. `router.routes` and `environments.production` add to the built-in lists. Safety gates are code and cannot be configured away; `.flagsmith/policy.json` can only add rules. The demo page is configured from `demo/config.js` or the environment (`FLAGSMITH_CLIENT_ENVIRONMENT_KEY`, `FLAG`, `EVENT`, `DEMO_*`).

## Limits that matter
- **`contain` uses engines 08-12 (`containment.mjs`).** The first call saves a full snapshot, rehearses, checks policy and prints an exact plan; nothing changes until a person approves that plan. No environment variable removes this; `BLACKBOX_REQUIRE_APPROVAL=1` only refuses the emergency path altogether. `--yes` is ignored.
- **Live writes** compile for enabling or disabling, values (text, whole numbers, booleans), identity overrides and segment priorities. Other operations are planned and simulated, then refused live (`UNSUPPORTED_LIVE_MUTATION`).
- **A rehearsal runs on the twin**, with the same evaluator as the planner. Live, the affected identity is first compared with the real CLI evaluation; other identities are not.
- **Experiment state** is read from the server. If it cannot be read, execution is refused unless the signed plan contains `--experiment-waiver`.
- **Approval**: enrol people with `ops.mjs approver enroll` (at a terminal). From then on plans and `contain` need an Ed25519 signature made with a passphrase-protected key, and `BLACKBOX_APPROVERS_SHA256` pins the list. Without enrolment, live production changes are refused.
- **Splits and variants** depend on environment ids, so a clone is compared with itself. Without `--identity-key` such traces are `TRACE_UNSUPPORTED`. `REGEX` and semver rules are SDK-dependent and not evaluated.
- The sequential test is asymptotic and needs at least 200 per arm; the tests simulate its false-positive rate.

## Ledger
`addEvent` records (`phase: "EVENT"`, a `type`, and the `parent` hash of the same case) share the existing hash chain and lock, and never move the original phase machine.
