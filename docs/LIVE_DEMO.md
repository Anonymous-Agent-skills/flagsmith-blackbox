# Recording the live demo (about 3 minutes)

Use a disposable Flagsmith project and environment with a connected warehouse. Never show keys on screen.

1. **Break something on purpose.** Create two flags, e.g. `new_pricing` and `dark_mode`. Wire both into a tiny app route with a `/health` endpoint that fails while the culprit flag is on. Change the *innocent* flag most recently, so the top suspect is wrong.
2. **Run the agent:** "Checkout is returning 500s since about <time>. The test user is `user-123`. The health check is `curl -fsS http://localhost:3000/health`. You may disable the top suspect."
3. **Show:** `investigate` ranking with its reasons; `contain` on the wrong flag ending in `REFUTED_RESTORED` and the flag back on; `contain` on the right flag ending healthy; the issue the agent opened.
4. **Show the evidence:** `blackbox.mjs report --case INC-1`, then `verify` (ok), edit one byte of the ledger, `verify` again (fails at that entry).
5. **Record the cost:** the agent's total tokens for the run and its number of tool calls. Put both in the README status section.
6. **Then the second skill:** re-introduce the fix with `flagsmith-prove-it` at a small rollout and show `verdict.mjs guard`.
7. **Show the blind spot:** `npm run demo:multiverse`. Say that the CLI is a test double. Pause on step 1 (both culprits cleared), then step 2 (proven in 16 universes, no production writes), step 3 (a forged certificate is caught) and step 5 (the next incident, found early).

Anything not run live must be labelled as a replay on screen.
