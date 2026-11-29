---
name: flagsmith-blackbox
description: Incident-to-evidence workflow for Flagsmith. When production breaks, find which flag change caused it, contain it with the Flagsmith CLI in one safe step (state saved first, flag disabled, proven off for the affected user, app recovery checked, flag auto-restored if it was not the cause), and leave a tamper-evident, checkpointed case file with a generated postmortem and a verifiable export. Use for "something broke", "a flag is causing errors", "kill it and leave a trail", or post-incident evidence.
---

# Flagsmith Black Box: from incident to evidence

`S=skills/flagsmith-blackbox/scripts/blackbox.mjs` (zero-dependency Node). One hash-chained case file, `.flagsmith/blackbox.jsonl`, is committed. The script sequences and **enforces** the safety steps, so you make few calls and cannot skip one. CLI login and project binding: same as `flagsmith-prove-it` step 4.

## Rules
- Stop on any error and show it. A refusal is a guardrail, not an obstacle.
- Never print or log keys. Real user ids go only to `--identity` flags; they are stored pseudonymised. Never put one in `--note`.
- Disabling a flag in production is outward-facing: ask in step 0 whether you may disable the top suspect, then touch only that flag.

## 0. Ask, then wait
1. What is broken, and **when did it start (UTC)**? 2. One **affected user id** to probe. 3. Environment. 4. A **health check**: a command that exits 0 only when the app works (e.g. `curl -fsS https://app/health`; a plain command, no pipes or quotes: put anything complex in a script file). No health check exists? Say so; it will be recorded as waived. 5. May I disable the top suspect?

## 1. Open and investigate (2 calls)
```bash
node $S open --case INC-<n> --title "<symptom>" --incident-at <ISO> --identity <user>
node $S investigate --case INC-<n> --incident-at <ISO>
```
`investigate` lists the flags, reads the audit log through the CLI, counts code references, ranks the suspects (recency before the incident, change type, blast surface; changes *after* the incident are ignored) and logs SUSPECT. It prints each suspect with its reasons. On an error about the flag list or audit shape, show it and rerun with `--flags a,b,c`. Only the first audit page is read.

## 2. Contain (1 call per attempt)
```bash
node $S contain --case INC-<n> --flag <top suspect> --identity <user> --health "<health command>"   # or --waive-health "<reason>"
# add --segment <id> to disable only for a segment (preferred when only a segment is hit)
```
In one atomic, ledgered step it: reads and **saves the full original state**, disables the flag, **proves the flag is off for that user** (`eval --test` must fail, with a sanity check so a logged-out CLI cannot pass), then runs your health check (retried while the change propagates). Exit codes:

| exit | outcome | what to do |
|---|---|---|
| 0 | `CONTAINED_AND_HEALTHY` / `CONTAINED_HEALTH_WAIVED` | go to step 3 |
| 3 | `NOT_CONTAINED` | an override still serves the flag; find the segment or identity override, rerun with `--segment` |
| 4 | `REFUTED_RESTORED` | app still broken with the flag off, so **it was not the cause and was restored**; contain the next suspect |
| 5 | `ROLLBACK_FAILED` | **tell the user now** and run the printed rollback command by hand |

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

Manual building blocks exist (`log`, `prove`) for cases `contain` does not fit; they enforce the same rules.
