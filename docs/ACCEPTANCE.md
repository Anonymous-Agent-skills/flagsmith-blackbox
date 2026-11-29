# Acceptance report

> **Historical.** This predates the current working tree (approval-bound containment, disposable clones, live-experiment pipeline, parser analysis) and has not been regenerated. Statements about `contain` without approval no longer apply. See README and ENGINES.md for the current state.

Local working tree only, on top of commit `6743744`. No commit, push or remote change. **No live Flagsmith, model or external service was used**: everything below is offline, against test doubles. This is not a claim of production readiness.

## Run it
```bash
npm test                 # unit, integration, B01-B14, security
npm run mutate           # weakens one guard at a time in a throwaway copy (several minutes)
npm run bench            # scenarios, 5 trials -> bench/results.json
npm run demo:incident
node skills/flagsmith-blackbox/scripts/ops.mjs help | self-test | doctor
node skills/flagsmith-blackbox/scripts/ops.mjs simulate --system pricing --human
```

## Baseline and result
Starting point (commit `6743744`, Windows, Node 24): 39 tests, 8 failing for platform reasons. Current numbers are generated, never typed: [RESULTS.md](RESULTS.md), refreshed by `npm run results` (add `-- --mutate` for the guard check).

Existing commands, ledger format and checkpoints still work; checkpoints written before this change still verify.

## Known defects
| # | Fix | Implementation | Test (`tests/integration.test.js` unless noted) |
|---|---|---|---|
| 1 | failed containment is restored and verified; case and attempt states are separate | `blackbox.mjs` contain, `change.mjs` moveAttempt | `engine.test.js` "11 ..." (both), B02 |
| 2 | "off" needs a successful evaluation returning `enabled: false`, then a second sanity check; otherwise `EVALUATION_INCONCLUSIVE` | `blackbox.mjs` prove | "defect 2" |
| 3 | HMAC over every field, Ed25519, "present but not authenticated", stripped signatures reported | `blackbox.mjs` checkpoint, verifyCheckpoints | "defect 3", B08 |
| 4 | pagination, deduplication, date window, time limit, completeness status | `gateway.mjs` auditPages | "defect 4", `engine.test.js` "02" |
| 5 | coverage of 8 field groups; incomplete blocks planning and policy; rollback compares real state | `model.mjs` snapshotCoverage | "defect 5", "lying CLI" |
| 6 | locks name a live owner; only dead owners are removed, one remover at a time; one change in flight | `blackbox.mjs` withLock, `change.mjs` moveAttempt, `workflow.mjs` executeTracked | "defect 6", "in flight", B10 |
| 7 | Fisher for sparse data, Newcombe interval, SRM for any split, always-valid sequence, Holm | `experiment.mjs` | "defect 7", `engine.test.js` "15" (checked against reference values and simulation) |

Stress runs also exposed two new races (a live lock could be moved by a late waiter; two prepared attempts could both start writing). Both are fixed under defect 6.

`verdict.mjs` takes `--alpha`, `--power` and `--srm-alpha`, and refuses to give a p-value with too few events. It is a fixed-sample test: for repeated looks use `experiment.mjs`.

## Contracts, policy, workflows
- 23 versioned entities and content-addressed evidence references: `engine/core.mjs`, test "contracts".
- Policy-as-code: built-in rules plus `.flagsmith/policy.json` (added to, never replacing, the built-in rules): test "policy".
- Workflows 1-4: tests "workflow 1" to "workflow 4". Workflow 1 runs all six simulated systems from incident to export.
- Learning, regression-test generation, telemetry parsers (Prometheus, OpenTelemetry, Grafana, Sentry, HTTP), service tracing: `engine/core.mjs` with tests of the same name. Learning stays `PENDING_VALIDATION` until a named person accepts it.

## Flag Multiverse
Implementation `engine/multiverse.mjs`, `blackbox.mjs` containSet, `ops.mjs multiverse`, `incident run`; tests `tests/multiverse.test.js`; scenarios B13 and B14; demo `npm run demo:multiverse`. Building it exposed two faults in earlier work: the incident demo on Windows printed a wrong result yet exited 0 (fixed, it now checks itself), and a first version of the sweep counted combinations masked by another failure as covered (fixed and tested).

## Benchmark
Method: `bench/benchmark.mjs`; order randomised (seed from configuration), fresh temporary workspaces, no exclusions, every result stored in `bench/results.json`. B01, B02, B08 and B09 run both versions as processes against the same fake CLI with the same grading. The other scenarios need commands the base commit does not have, so the base is `NOT_RUN` there, not scored zero.

Numbers: [RESULTS.md](RESULTS.md). The base is the last commit by default (`--base <revision>` to change it); a base identical to the working tree is not compared. The current version is slower on the shared scenarios because it makes extra verification reads.

Read this with care: the scenarios and checks come from the specification this work implemented, so a full score is expected. Trials of deterministic code show reproducibility, not statistical significance. General-agent conditions and competitor skills are `NOT_RUN`. Tokens, cost and tool efficiency are `UNAVAILABLE` because no model was called. No "20x" or "30x" claim is supported.

## Independent audit
Seven rounds over the whole tree: 560 malformed environment documents, 312 hostile CLI calls, ESLint and TypeScript as outside checkers, 300 random tables against SciPy, a real browser at three widths, mutation testing, Node 20, 22 and 24. Regressions are the tests named "audit: ...".

| Severity | Found | Root cause | Fix |
|---|---|---|---|
| High | 10 of 11 credential formats were written to the evidence ledger | narrow pattern | `blackbox.mjs` redact: structured patterns, secret field names, property test |
| High | a CLI failure right after `disable` left the flag off with only an error | no guard after the write | `salvage`: restore and read back, or print the exact command; `status` shows `unresolved` |
| High | good restores would be reported as failed on live data | server timestamps and ids were compared | `stateHash`, `fingerprint` ignore server-managed fields (ids still count where they decide variant buckets) |
| High | a plan of one case could run under another | case not checked | `assertCase` |
| Medium | a failed rehearsal was offered for approval | status not checked | `ops.mjs plan` |
| Medium | the affected user's traits were applied to healthy users | shared option | `--healthy-traits` |
| Medium | a deleted ledger was reported as valid | empty chain is valid | `NO_LEDGER`, `NO_CHECKPOINT` |
| Medium | malformed documents crashed or could be misread | no shape checks | `normalize` refuses them; malformed rules are undecidable |
| Medium | an undecided test was reported as a blind spot; no time limit | status order | `multiverse.mjs` |
| Medium | appends re-verified the whole chain each time | quadratic | prefix cache used only for identical bytes (1500 appends: about 17 s to about 5 s) |
| Low | crashes on bad settings, null rows, missing files; unhelpful messages | missing validation | clean errors with exit codes |
| Low | demo: contrast, dead button, double submit, `undefined` error, listened on every interface | | `demo/` |

Not applicable here, so not claimed: database and migrations, sign-in and sessions, server API, production bundle, type checking (plain JavaScript; TypeScript was used only as an outside checker and its inference noise was reviewed, not eliminated), formatter (none configured). `HawkScan` is blocked: no key and no deployed web application.

## Contract audit (Part 1)
Earlier passes tested against doubles built on assumptions. This one read the authoritative contracts: the Flagsmith CLI v2.0.0 source (github.com/Flagsmith/flagsmith-cli) and the official engine in `@flagsmith/nodejs`, installed as a dependency. The double now follows the CLI source.

| ID | Severity | Finding | Root cause | Fix and regression |
|---|---|---|---|---|
| C1 | P0 | every live write would have been refused (exit 2) | the CLI needs `--yes` without a terminal | `contain --yes` forwards and records a person's consent; plans contain it and are hashed; "contract: without consent" |
| C2 | P0 | 476 of 8000 random evaluations differed from the official engine | nested rules, `$.` properties, operators, casts, ties, variant order | `model.mjs` follows the engine, the rest is undecided; `differential.test.js`: 0 differences |
| C3 | P1 | the environment document could not be read live | SDK endpoint called with management credentials | `flagsmith environment document`; "contract: environment document" |
| C4 | P1 | evaluations ignored the user's traits | `--trait` never sent | typed `--trait` arguments, ambiguous text refused; "contract: traits" |
| C5 | P1 | changes in other environments could be ranked as suspects | audit log not limited | `--environment`; same test |
| C6 | P2 | `NOT_CONTAINED` did not say which override served the flag | not read | `overrides` in the result; "contract: NOT_CONTAINED" |
| C7 | P2 | fixes other than on/off could not run live | commands unknown | value, identity override and priority changes compile to documented commands with exact inverses; others stay refused |
| C8 | P2 | usage errors were unclassified | exit 2 unknown | `VALIDATION_ERROR` |
| C9 | P2 | a refused set asked for a manual restore although nothing had changed | restore without effect | only touched flags are restored |
| C10 | P1 | an approved identity-override command put the raw identity in the ledger (introduced by C7, caught before hand-over) | argv recorded as is | pseudonymised; "security" |

### Part 2: independent re-audit

| ID | Severity | Finding | How it was found | Fix and regression |
|---|---|---|---|---|
| D1 | P0 | splits and variants were bucketed with the environment id instead of the environment key | tracing callers of the fixed evaluator; the Part 1 differential test supplied the right key by hand | `keyFor`: key kept in memory only, unknown key means undecided; differential test now uses it |
| D2 | P1 | after a kill, a disabled flag could stop being shown as unresolved (12 of 70 kills) | chaos test of the real process | an outcome is proven recovery or a verified rollback, nothing less; `recover`; "killing contain" |
| D3 | P1 | verification accepted any health command and an altered cohort file | cross-module review | both bound to the approved plan; mutants "health bound", "cohort bound" |
| D4 | P1 | a ledger failure after a write hid the real result | failure injection | `evidence_error` beside the true status; a failure before the write still prevents it |
| D5 | P2 | an interrupted write made the ledger unusable; a lost newline would have glued two records | fault injection | `INCOMPLETE_LAST_RECORD`, `repair` |
| D6 | P2 | a CRLF checkout broke an exported package | real git clone in a temporary repository | `.gitattributes` inside the package |
| D7 | P2 | a new attempt could start on top of an unfinished one | chaos test | `assertFinished` |
| D8 | P2 | causes could be computed across projects; waived health could never be confirmed | contract review | refused; `RECOVERY_CONFIRMED_HEALTH_WAIVED` |
| D9 | P2 | the experiment skill's write commands lacked the CLI's confirmation | comparing the skill with the CLI source | `--yes` after the user confirms |

### Live verification
A real self-hosted Flagsmith server (2.295.2, free plan) was run in Docker with made-up data. Results: [LIVE_VERIFICATION.md](LIVE_VERIFICATION.md); repeat with `npm run verify:live`. `flagsmith` was a shim over the HTTP calls the CLI source makes; the CLI binary was not run (not permitted in this session).

| ID | Severity | Found live | Fix |
|---|---|---|---|
| E1 | P0 | a plan without audit visibility returns an empty, successful audit log, which was read as proof that nothing changed | never complete unless it reaches back past the window; last-update times of feature states are used and labelled |
| E2 | P1 | `api/v1/audit/` answers 500 to Master API keys (a server bug) | project endpoint first |
| E3 | P1 | environments that hide disabled flags made a correct containment inconclusive, and planning impossible | `NOT_SERVED`: the flag exists, the evaluation succeeds without it |
| E4 | P1 | evaluations lag behind writes, so "still on" was judged too early | `contain` waits (retries, interval) before judging |
| E5 | P1 | rolling back a verified change restored it but reported an error | transitions allowed; bookkeeping problems never hide the result |
| E6 | P2 | a dead lock could not be moved on Windows after the host name was added to its owner; the demo bound only IPv6 on Linux | fixed |

Answered live: identity overrides **are** applied in transient evaluations. One of the live runs reported 8 of 1800 evaluations as different; three later runs with a re-check reported none. Server workers cache separately, which is the likely but unproven explanation.

| Open issue before | Now |
|---|---|
| live responses unverified | verified on a real server as above; the CLI binary and Flagsmith Cloud/Edge are not |
| `contain` restored only on/off | it still changes only on/off; the snapshot and the restore check cover the whole flag (value, variants, weights, segment and identity overrides) |
| approval optional, terminal can be imitated | `approver enroll` makes Ed25519 signatures with a passphrase-protected key mandatory for plans and for `contain`; one use, exact scope, expiry; list can be pinned |
| caller-supplied experiment state | refused live; read from the server; a waiver is part of the signed plan |
| locks on one machine | `BLACKBOX_LOCK_DIR` on a shared directory, host-aware leases; without it, drift checks only |

Still true: whoever can edit this code or the pinned hash can bypass it, and until somebody is enrolled consent is unauthenticated (`doctor` says so).

Blocked: running the official CLI binary (execution not permitted). A Linux run, blocked at first, was done later in containers (Node 20, 22, 24). Running the official CLI binary end to end against a local API double (execution of the downloaded binary was not permitted in this session; its checksum matched the release). Unverified: live instances, including how transient CLI evaluations treat identity overrides.

## Not done or not verified
- Flagsmith Cloud and Edge, live cloning, live experiment and telemetry endpoints: `BLOCKED_BY_MISSING_CREDENTIALS`. CLI output shapes follow the CLI source; they have not been seen from a live instance.
- `contain` remains the fast path without plan approval unless `BLACKBOX_REQUIRE_APPROVAL=1`. It shares the mutation lock, not the gateway or policy engine.
- `contain` snapshots and restores only `enabled`, and says so in the ledger. Full coverage applies to planned changes.
- Locks work between processes on one machine, not across machines. Plans hold raw identities, so `.flagsmith/plans` ignores itself in git.
- No AST analysis; no external trust anchor; the read cache is not used by the CLI; dead branches and merges are left to a person; `experiment status` returns the raw response.
- Agent, competitor and token benchmarks were not run. CI on Linux was not run; HawkScan was not run (no key, no web application).
- Per-engine status: [ENGINES.md](ENGINES.md).
