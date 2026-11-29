---
name: flagsmith-prove-it
description: Run a complete A/B experiment with Flagsmith Experimentation and the Flagsmith CLI, from hypothesis to shipped winner. Instruments the code, creates the multivariate flag, metric and experiment, sends test traffic, applies a statistical guard (sample size, sample-ratio mismatch, significance), rolls the winner out to everyone, deletes the losing code path, opens the PR and archives the flag. Use when asked to A/B test, experiment on, or "prove" a change with Flagsmith.
---

# Flagsmith: prove it works, then ship the winner and delete the loser

One job, end to end: **hypothesis -> instrumented code -> running experiment -> verdict -> 100% rollout -> no dead code left behind.**
An experiment you never clean up is flag debt, so cleanup is part of this skill.

## Rules (read first)

- **Stop on any error.** Show the exact error. Don't guess or work around it.
- **Confirm before editing code** (step 6) and **before shipping or archiving** (steps 9-10). Starting the experiment locks the flag and turns on the rollout, so do it last.
- Never print, copy or commit an API key. Keep keys out of source control the way the app already does.
- Don't use the Flagsmith MCP server. It can't start experiments. Use `flagsmith` and `flagsmith api`.
- Keep output small: always `--json --jq '<expr>'`, never dump whole payloads. Never paste the full results payload; read only the four numbers in step 8.

## 1. Ask, then wait

Ask all three and wait for answers:
1. **What are we testing?** Find the component or file that renders it.
2. **What is success?** Find where it happens in code. The conversion event goes there.
3. **Flagsmith Cloud or local?** Local means API and events URL `http://localhost:8000`; ask for the path to the `flagsmith.env` the local setup wrote. `source` it, never copy it into the repo.

No app to change? Offer the demo in this repo (`demo/`), a one-page storefront plus a traffic simulator.

## 2. Check the stack

Read https://docs.flagsmith.com/experimentation/run-an-experiment and use the tab for this app's language. It has install, init, exposure and conversion code per SDK.
Event-capable SDKs: JS/React `@flagsmith/flagsmith` >=12.4.0, Python `flagsmith` >=6.3.0, Java `flagsmith-java-client` >=8.2.0, Node `@flagsmith/nodejs` >=9.1.0 (not old `flagsmith-nodejs`), Go `flagsmith-go-client/v5` >=5.3.0, Flutter `flagsmith` >=6.2.0. None of them -> tell the user and stop.
Find how the app identifies users. Exposures and conversions join per identity, so **flags and events must use the same identifier.**

## 3. Plan the statistics before touching Flagsmith

Declare these now; they stop you peeking and shipping noise.
```bash
node skills/flagsmith-prove-it/scripts/verdict.mjs plan --baseline <current conversion rate> --mde <smallest lift worth shipping, absolute>
```
Record `perArm` as the **minimum sample size**, and the planned split (default 50/50).

## 4. Connect the CLI

`flagsmith --version` must be v2+. Else `curl -fsSL https://get.flagsmith.com | sh` or `brew install Flagsmith/tap/flagsmith` (npm `@flagsmith/cli` only as fallback).
- Cloud: ask the user to run `flagsmith login`. Local: `source <flagsmith.env>`.
- Ask which project/environment: `flagsmith project list`, `flagsmith environment list --project <p>`.
- Bind: `flagsmith init --project <p> --environment <env key>`. API calls: `flagsmith api <path>` (`--input -` reads a JSON body on stdin).
- **Warehouse gate:** `flagsmith api api/v1/environments/<env>/warehouse-connections/ --json`. Empty means send the user to https://docs.flagsmith.com/experimentation/connect-a-warehouse and **stop**.

## 5. Flag, metric, experiment (not started)

```bash
flagsmith feature create <flag> --value control --enabled
flagsmith feature variant add <flag> --value <value> --key <key> --weight 0   # one per variation
flagsmith feature get <flag> --json --jq '.id'     # flag id for the experiment body
flagsmith feature variant list <flag> --json       # confirm every variation has a key; note each variation id
```
Every variation needs a `--key`, otherwise it records **no exposures**. `control` is reserved for the flag's own value; `--variants` on `create` can't set keys.

Metric and experiment bodies are in `references/api.md`. Event names are case-sensitive and must equal what the code sends. Create the experiment with `experiment_rollout.enabled: true`, each variant's `percentage_allocation` set and control taking the rest. **Don't start it yet.**

## 6. Plan the code, show it, wait for a yes

Show the diff plan; edit nothing until confirmed. Then:
- Install/upgrade the SDK and init with **events enabled**, using the environment key the app already uses. Local instance: API `http://localhost:8000/api/v1/`, events URL `http://localhost:8000/api/`.
- Identify the user, then `getExperimentFlag` (React: `useExperiment`) **where the user actually sees the variation**, and render by its value. Evaluate in one place and display in another? Use the normal flag call plus `trackExposureEvent` at the point of display, only when `experiment.inExperiment`.
- Fire the conversion event where success happens (`trackEvent('<event>')`).
- Flush buffered events before exit (per-SDK call in `references/sdks.md`).
- Keep the **fallback render equal to control**, so Flagsmith being unreachable shows the old behaviour.

Then start: `flagsmith api api/v1/environments/<env>/experiments/<id>/start/ -X POST` and verify `status` is `running`.

## 7. Traffic (optional but recommended)

Offer a script of a few hundred identities, each with its own id, that gets the experiment flag for each and tracks the event for some. Flush before exit. `demo/simulate.mjs` is a working Node template. About a minute later:
```bash
flagsmith api api/v1/environments/<env>/experiments/<id>/results/refresh/ -X POST   # once per 5 min
flagsmith api api/v1/environments/<env>/experiments/<id>/results/ --json
```
Exposures empty? Walk the troubleshooting list in the docs: warehouse, identity, variation keys, rollout, flush, event-name case.

## 8. Verdict (the guard)

Extract only exposures and conversions per arm from the results, then:
```bash
node skills/flagsmith-prove-it/scripts/verdict.mjs verdict --control-n N --control-c C --variant-n N --variant-c C --split <variant share> --min-n <perArm from step 3>
```
| verdict | action |
|---|---|
| `INVALID` | Sample-ratio mismatch. **Fix exposure recording; discard the result.** |
| `KEEP_RUNNING` | Below the planned sample. Don't stop early. |
| `SHIP_VARIANT` | Go to step 9. |
| `KEEP_CONTROL` / `INCONCLUSIVE` | Ship nothing. Go to step 9 with control as the winner. |

## 9. Ship the winner to everyone (confirm first)

Stop the experiment from the dashboard link below (the CLI can't; don't guess an endpoint), then:
```bash
flagsmith flag update <flag> --value <winner> --type string --yes   # without a terminal the CLI needs --yes; add it only after the user confirmed
flagsmith eval <flag> --jq .value                  # verify what an SDK now resolves
```
Keep the flag live at 100% until the cleanup PR is **deployed**, so old clients aren't broken.
Rollback at any point (same rule for `--yes`): `flagsmith flag update <flag> --value control --yes`, or `flagsmith flag disable <flag> --yes`.

## 10. Delete the dead code, then archive

1. `grep -rn "<flag>" .` and `getExperimentFlag|useExperiment|trackEvent('<event>')` for the flag. Keep only the winning branch; delete the loser, the flag read, the SDK `enableEvents` plumbing if nothing else uses it, and the simulator/test hooks.
2. Run tests, commit on a branch, `gh pr create` with the verdict JSON in the body.
3. After the PR is deployed: `flagsmith feature update <flag> --archive`.

## From an incident (Black Box handoff)

If this run re-introduces a flag that a `flagsmith-blackbox` case contained: the hypothesis is "the fix removes the failure without regressing conversion", the metric is the **failure event** (check the docs for the allowed `direction` values; the goal is a decrease, `expected_direction: "decrease"`), and start with a small `rollout_percentage`. Put the verdict JSON in the case's FOLLOWUP entry. While it runs, watch the failure rate with `verdict.mjs guard --control-n N --control-f F --variant-n N --variant-f F`; `RESTORE` means run the case's `rollback_cmd` now.

## 11. Finish

Report: hypothesis, verdict JSON, what was shipped/deleted, PR link, and the experiment link
`<dashboard>/project/<project id>/environment/<env key>/experiments/<id>` (dashboard: `https://app.flagsmith.com` on Cloud, `http://localhost:8000` locally).
