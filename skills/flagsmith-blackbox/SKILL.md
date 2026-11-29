---
name: flagsmith-blackbox
description: Incident-to-evidence workflow for Flagsmith. When production breaks, find which flag change caused it, contain it with the Flagsmith CLI in one safe step (state saved first, flag disabled, proven off for the affected user, app recovery checked, flag auto-restored if it was not the cause), and leave a tamper-evident, checkpointed case file with a generated postmortem and a verifiable export. Use for "something broke", "a flag is causing errors", "kill it and leave a trail", root cause when several flags interact or hide each other, latent flag-combination failures, or post-incident evidence.
---

# Flagsmith Black Box: from incident to evidence

`S=skills/flagsmith-blackbox/scripts/blackbox.mjs` (zero-dependency Node). One hash-chained case file, `.flagsmith/blackbox.jsonl`, is committed. The script sequences and **enforces** the safety steps, so you make few calls and cannot skip one. CLI login and project binding: same as `flagsmith-prove-it` step 4.

## Rules
- Stop on any error and show it. A refusal is a guardrail, not an obstacle.
- Never print or log keys. Real user ids go only to `--identity` flags; they are stored pseudonymised. Never put one in `--note`.
- Disabling a flag in production is outward-facing: ask in step 0 whether you may disable the top suspect, then touch only that flag.

## 0. Ask, then wait
1. What is broken, and **when did it start (UTC)**? 2. One **affected user id** to probe. 3. Environment. 4. A **health check**: a command that exits 0 only when the app works (e.g. `curl -fsS https://app/health`; a plain command, no pipes or quotes: put anything complex in a script file). No health check exists? Say so; it will be recorded as waived. 5. May I prepare a plan to disable the top suspect? (The person approves the exact plan themselves.)

## 1. Open and investigate (2 calls)
```bash
node $S open --case INC-<n> --title "<symptom>" --incident-at <ISO> --identity <user>
node $S investigate --case INC-<n> --incident-at <ISO> --environment <environment name>
```
`investigate` lists the flags, reads the audit log through the CLI, counts code references, ranks the suspects (recency before the incident, change type, blast surface; changes *after* the incident are ignored) and logs SUSPECT. It prints each suspect with its reasons. On an error about the flag list or audit shape, show it and rerun with `--flags a,b,c`. Audit pages are followed (10 at most); `audit_complete: false` means tell the user the evidence is partial.

## 2. Contain (1 call per attempt)
```bash
node $S contain --case INC-<n> --flag <top suspect> --identity <user> --health "<health command>"   # or --waive-health "<reason>"; the FIRST call changes nothing and returns exit 8 with a plan id
# add --segment <id> to disable only for a segment (preferred when only a segment is hit)
```
In one atomic, ledgered step it: reads and **saves the full original state**, disables the flag, **proves the flag is off for that user** (`eval --test` must fail, with a sanity check so a logged-out CLI cannot pass), then runs your health check (retried while the change propagates). Exit codes:

| exit | outcome | what to do |
|---|---|---|
| 8 | `APPROVAL_REQUIRED` | **nothing changed.** Show the plan; the person runs `ops.mjs approve --plan <id> --approver <name>` in their own terminal, then run the same command again. Production needs an enrolled approver (`ops.mjs approver enroll`) |
| 9 | `BLOCKED` | policy, drift, harm in rehearsal or an approval that does not match; nothing changed |
| 0 | `CONTAINED_AND_HEALTHY` / `CONTAINED_HEALTH_WAIVED` | go to step 3 |
| 3 | `NOT_CONTAINED` | an override serves the flag; usually found before any change, otherwise restored and verified. The output names it and proposes a narrower step (`--segment` or `--scope identity`), which needs its own approval |
| 4 | `REFUTED_RESTORED` | app still broken with the flag off, so **it was not the cause and was restored**; contain the next suspect |
| 6 | `EVALUATION_INCONCLUSIVE` | the CLI could not evaluate, so nothing is proven; the flag was restored. Fix the CLI, then retry |
| 5 | `ROLLBACK_FAILED` | **tell the user now** and run the printed rollback command by hand |

Old `--yes` is not an approval. `evidence_source: FEATURE_STATE_TIMESTAMPS` means the audit log was hidden and only last changes are known; say so.

If a run was interrupted, `status` shows `unresolved`: run `node $S recover --case INC-<n>`; exit 8 means the restore needs its own approval (`recover --plan <id>`). A ledger that ends in `INCOMPLETE_LAST_RECORD` needs `node $S repair`.

Any other failure happens before production changes (reading state, flag already off, no health decision) and says "Nothing was changed".

## 3. Follow up, close, publish (4 calls)
```bash
gh issue create --title "INC-<n>: <flag> caused <symptom>" --body-file <(node $S report --case INC-<n>)
node $S log --case INC-<n> --phase FOLLOWUP --note "issue opened; re-introduce via flagsmith-prove-it" --data '{"url":"<issue url>"}'
node $S log --case INC-<n> --phase CLOSE --note closed      # refused unless flag proof, health proof (or waiver) and follow-up exist
node $S checkpoint && node $S verify                         # verify must print {"ok":true,...}
node $S export --case INC-<n> --dir .flagsmith/cases/INC-<n> # postmortem.md + the chain + its own verifier
git add .flagsmith && git commit -m "evidence: INC-<n>"
```
Re-introduce the fixed change with **`flagsmith-prove-it`** (small rollout, failure event as the metric) and watch `verdict.mjs guard`; `RESTORE` means run the case's rollback command. Keep the checkpoint file in a different commit or PR from the ledger when you can. Tell the user: the suspect and why, time to contain, both proofs, any restored false suspect, the ledger head hash and the issue link. `status --case INC-<n>` shows what is missing (use it to resume).

For diagnosis, narrow fixes, approved plans, promotion, flag debt and exports use `ops.mjs` in the same folder (start with `ops.mjs route --text "..."`, options with `ops.mjs <command> --help`; read `docs/ENGINES.md` only for the engine you need). Never run `approve` yourself: a person does, in their terminal.

**Every suspect was refuted, or the app is still broken?** One flag at a time cannot heal redundant causes. Ask for a last-known-good environment document and a command that runs the app once using the flags in `$BLACKBOX_UNIVERSE`, then run `ops.mjs multiverse explain --good <file> --identity <user> --oracle "<command>" --out certificate.json --case INC-<n>` (no production writes). If it returns `EXPLAINED`, show the causes and the smallest fix, ask, then `contain --flag a,b`. Exit 7 `SET_NOT_APPLIED`: everything was restored. Report `complete`, `mode` and any `unknowns` as they are.

Manual building blocks exist (`log`, `prove`) for cases `contain` does not fit; they enforce the same rules.
