# Flagsmith Black Box

[![test](https://github.com/victrvondoom/kane/actions/workflows/test.yml/badge.svg)](https://github.com/victrvondoom/kane/actions/workflows/test.yml)

![Toggle Wars: a feature flag hackathon by WeMakeDevs, powered by Flagsmith — 26–29 Nov 2026, online, $5,000 in prizes](docs/img/toggle-wars-banner.png)

![TOGGLE WARS, powered by Flagsmith](docs/img/toggle-wars-title.png)

## Toggle Wars Hackathon

This project is being built for **Toggle Wars** — a feature flag hackathon by WeMakeDevs, powered by Flagsmith: live and online, **26–29 Nov 2026**, with **$5,000 in prizes**. Control vs Challenger: ship feature flags, A/B test them, and never break production.

**Every flag action leaves evidence.** Toggle Wars, Track 04: Flagsmith Agent Skills.

Two Agent Skills for the Flagsmith CLI. When production breaks, **Black Box** finds which flag change caused it, contains it safely, proves both that the flag is off and that the app recovered, and leaves a tamper-evident case file, a generated postmortem and a package anyone can verify offline. **Prove It** then re-introduces the fix with a measured rollout and, when the flag is permanently on or off, deletes the dead code and archives the flag.

![A whole incident, captured from npm run demo:incident](docs/img/replay-terminal.svg)

<sub>The image is a real capture of `npm run demo:incident` (regenerate with `npm run figures`). The `flagsmith` CLI and the health check in it are **test doubles**; see [Status](#status-verified-vs-not).</sub>

## Contents

[How it works](#how-it-works) · [What the code refuses to do](#what-the-code-refuses-to-do) · [Finding the cause](#finding-the-cause) · [Containing it](#containing-it-contain) · [Evidence you can trust](#evidence-you-can-trust) · [Measured recovery](#measured-recovery-flagsmith-prove-it) · [Commands](#commands) · [Token cost](#token-cost) · [Try it](#try-it-no-account-needed) · [Repo layout](#repo-layout) · [Status](#status-verified-vs-not)

---

## How it works

```mermaid
flowchart TD
  A["Incident<br/>what broke, since when"] --> B["open<br/>pseudonymised user id"]
  B --> C["investigate<br/>audit log + code references<br/>ranked suspects with reasons"]
  C --> D{"contain<br/>top suspect"}
  D -->|"flag off for the user<br/>and the app is healthy"| E["FOLLOWUP<br/>issue or PR"]
  D -->|"app still broken:<br/>not the cause"| F["flag restored<br/>(verified, ledgered)"]
  F --> G["next suspect"]
  G --> D
  D -->|"an override still<br/>serves the flag"| H["find the override<br/>rerun with --segment"]
  H --> D
  E --> I["CLOSE<br/>refused if anything is missing"]
  I --> J["checkpoint + verify"]
  J --> K["export<br/>postmortem + chain + verifier"]
  K --> L["flagsmith-prove-it<br/>measured re-introduction"]
```

A standard incident is about **8 tool calls**: `open`, `investigate`, `contain`, the issue, `log FOLLOWUP`, `log CLOSE`, `checkpoint` + `verify`, `export`.

### Components

Blue: agent skills. Purple: zero-dependency Node scripts. Grey: outside the repo. Green: committed evidence.

```mermaid
flowchart TB
  S1["flagsmith-blackbox<br/>incident to evidence"]:::skill
  S2["flagsmith-prove-it<br/>experiment to cleanup"]:::skill
  BB["blackbox.mjs<br/>ledger, contain, investigate,<br/>prove, checkpoint, export"]:::script
  VE["verdict.mjs<br/>plan, verdict, guard"]:::script
  SU["suspects.mjs<br/>audit-log ranking"]:::script
  CLI["flagsmith CLI v2<br/>flags, eval --test, audit log"]:::outside
  HC["your app's<br/>health check"]:::outside
  GH["git and gh"]:::outside
  DISK[("Committed evidence<br/>blackbox.jsonl, hash-chained<br/>checkpoints.jsonl<br/>cases/INC-n/ package")]:::evidence
  S1 --> BB
  S2 --> VE
  S1 -.->|"hands off to"| S2
  BB --> SU
  BB --> CLI
  BB --> HC
  BB --> GH
  BB --> DISK
  classDef skill fill:#dbeafe,stroke:#2563eb,color:#111
  classDef script fill:#ede9fe,stroke:#7c3aed,color:#111
  classDef outside fill:#f1f5f9,stroke:#64748b,color:#111
  classDef evidence fill:#dcfce7,stroke:#16a34a,color:#111
```

### Case lifecycle

The order is a state machine the scripts enforce. A refuted containment ends in a verified rollback and starts a **new attempt**, so only the latest attempt counts toward closing.

```mermaid
stateDiagram-v2
  [*] --> DETECT: open
  DETECT --> SUSPECT: investigate
  SUSPECT --> SNAPSHOT: full state saved
  SNAPSHOT --> CONTAIN: needs the snapshot
  CONTAIN --> PROVE: needs the containment
  PROVE --> PROVE: flag proof + health proof
  PROVE --> SUSPECT: app still broken, flag restored, next attempt
  PROVE --> FOLLOWUP: both proofs verified
  FOLLOWUP --> CLOSE: needs proofs and follow-up
  CLOSE --> [*]
```

---

## What the code refuses to do

The order is enforced by the scripts, not by prose an agent can skip.

| Claim an agent might make | What stops a false one |
|---|---|
| "I saved a rollback" | `CONTAIN` is refused until a `SNAPSHOT` holds the **full original flag state**; the script hashes that state itself, so a forged hash is ignored. |
| "The flag is off, verified" | Nobody types `verified:true`. `prove` **runs the check and records its real exit code**. A must-fail check also needs a `--sanity-cmd` that must succeed, so a logged-out CLI or a network error can't pass as "the flag is off". A command that never ran is never proof. |
| "We recovered" | A second, separate proof: a health check or synthetic transaction. "Flag disabled", "affected user no longer served it" and "errors stopped" are different claims. The health proof can be waived only with a written reason, and the postmortem prints **WAIVED**. |
| "I disabled the right flag" | `contain` checks the app, not just the flag. If the app is **still unhealthy with the flag off, the flag was not the cause**: it is restored automatically (the rollback is itself verified and ledgered), so an innocent flag is never left disabled in production. A failed restore exits 5 with the exact command to run by hand. |
| "The CLI said it worked" | `contain` reads the flag first, so a logged-out or offline CLI stops the run before anything changes. A flag that is already off, or a missing recovery-check decision, is refused with "Nothing was changed". |
| "Nothing was changed after the fact" | Every entry is SHA-256 chained, and a checkpoint anchors the head. See [Evidence you can trust](#evidence-you-can-trust). |
| Two agents write at once | Every append holds a lock. Before the lock, 12 parallel writers produced 5 entries and a broken chain; now 12 produce 12 and a valid chain (a test fails if the lock is removed). |
| "It's closed" | `CLOSE` is refused without a verified flag proof, a verified or waived health proof, and a follow-up. |
| "Nothing sensitive was committed" | Keys and bearer tokens are redacted before writing. User identifiers become pseudonyms (`id_3258fdf5ad`), including inside commands and captured output. The local path of the CLI binary is never recorded. |

---

## Finding the cause

`investigate` reads the Flagsmith **audit log** through the CLI and ranks flags. For each flag $f$ with audit entries $C_f$ that occurred **before** the incident and within the window (48 h by default):

$$
\text{score}(f)=\sum_{i\in C_f} w_{\tau(i)}\cdot 2^{-\Delta h_i/3}\;+\;0.1\cdot\log_2\!\left(1+r_f\right),
\qquad
\text{share}(f)=\frac{\text{score}(f)}{\sum_{g}\text{score}(g)}
$$

- $\Delta h_i$: hours between change $i$ and the incident start. Changes made **after** the incident are ignored: that is remediation, not cause.
- $2^{-\Delta h/3}$: a **3-hour half-life**, so a change 6 minutes before the incident outweighs one yesterday.
- $w_\tau$: `FEATURE_STATE` 1.0 · `CHANGE_REQUEST` 0.8 · `FEATURE` 0.4 · anything else 0.2.
- $r_f$: how many files reference the flag (blast surface). Flag names match whole words only, so `checkout_v2` does not match `checkout_v2_legacy`.

![Recency weight decays by half every 3 hours](docs/img/suspect-decay.svg)

**Worked example** (the replay's audit log; the incident is the reference time):

| Flag | Terms | Score | Share |
|---|---|---|---|
| `new_pricing` | changed 6 min before: $1.0\cdot2^{-0.1/3}=0.977$ · created 42 min before: $0.4\cdot2^{-0.7/3}=0.340$ · 1 referencing file: $0.1\log_2 2=0.100$ | **1.417** | **64.1%** |
| `dark_mode` | changed 95 min before: $1.0\cdot2^{-1.583/3}=0.694$ · 1 referencing file: $0.100$ | **0.794** | **35.9%** |

Each suspect carries its reasons in words, for example *"last changed 6 min before the incident by raj@…; flag was created 42 min before (brand new, no track record); referenced by 1 file"*. The ranking is a list of suspects, **not proof**: `contain` is what tests the hypothesis, and in this example it refutes it (`dark_mode` is the real culprit).

---

## Containing it (`contain`)

One atomic, ledgered step. Every argument is validated **before** anything in production changes.

```mermaid
sequenceDiagram
  autonumber
  participant Ag as Agent
  participant BB as blackbox.mjs
  participant CLI as flagsmith CLI
  participant L as Ledger
  participant App as Health check
  Ag->>BB: contain --flag --identity --health
  BB->>BB: recovery check decided? else stop, nothing changed
  BB->>CLI: flag get --json (also the sanity check)
  CLI-->>BB: full state, or error: stop, nothing changed
  BB->>L: SNAPSHOT (full state, hash computed here)
  BB->>CLI: flag disable
  BB->>L: CONTAIN
  BB->>CLI: eval --identity --test (must exit non-zero)
  alt user still gets the flag
    BB->>L: PROVE flag, not verified
    BB-->>Ag: exit 3 NOT_CONTAINED (an override serves it)
  else flag proven off
    BB->>L: PROVE flag, verified
    BB->>App: health command (retried while the change propagates)
    alt app healthy
      BB->>L: PROVE health, verified
      BB-->>Ag: exit 0 CONTAINED_AND_HEALTHY
    else app still broken
      BB->>CLI: rollback (flag enable)
      BB->>L: PROVE rollback, verified
      BB-->>Ag: exit 4 REFUTED_RESTORED (try the next suspect)
    end
  end
```

| Exit | Outcome | Meaning |
|---|---|---|
| 0 | `CONTAINED_AND_HEALTHY` / `CONTAINED_HEALTH_WAIVED` | flag proven off for the user and the app recovered (or the waiver is on record) |
| 3 | `NOT_CONTAINED` | the flag is disabled but an override still serves the affected user; the flag is left disabled |
| 4 | `REFUTED_RESTORED` | the app is still broken with the flag off, so it was not the cause; flag restored and verified |
| 5 | `ROLLBACK_FAILED` | restore failed; the exact command to run by hand is printed |

---

## Evidence you can trust

Entries form a hash chain. With $h_0 = 0^{64}$ and $\text{canon}$ a key-sorted canonical JSON encoding:

$$
h_i=\mathrm{SHA256}\left(\text{canon}(\text{entry}_i\ \text{with}\ \text{prev}=h_{i-1},\ \text{without}\ h_i)\right)
$$

A **checkpoint** records the head so that rewriting the whole file cannot go unnoticed, and can be signed with a key $K$ you hold:

$$
\text{checkpoint}=(\text{seq},\ h_{\text{seq}},\ \text{git commit}),\qquad
\sigma=\mathrm{HMAC}_K\left(\text{seq:head:git}\right)
$$

Other derived values: the state hash is `SHA-256(canon(state))`; a pseudonym is `id_` followed by the first 10 hex characters of `SHA-256("case:identity")`; and the postmortem's headline metric is $T_{\text{contain}}=t_{\text{CONTAIN}}-t_{\text{incident}}$.

![Honest chain, one edited entry, and a fully recomputed forgery](docs/img/hash-chain.svg)

| Attack | Detected by | Result |
|---|---|---|
| Edit one entry | recomputed $h_i$ differs from the stored one | `verify` fails at that entry (`firstBad`) |
| Delete or reorder entries | `seq` / `prev` no longer line up | `verify` fails; appends are refused |
| Rewrite history and **recompute every hash** | the chain is consistent, but the checkpoint's $h_{\text{seq}}$ no longer matches | `verify` fails (`badCheckpoint`) |
| Forge a checkpoint | HMAC $\sigma$ fails (when `BLACKBOX_SIGNING_KEY` is set) | `verify` fails |
| Two writers at once | lock around every append | one chain, no lost entries |

A checkpoint is only as strong as where it is stored: **keep it in a separate commit or PR from the ledger.** The chain is tamper-evident, not immutable.

`export` writes a package a second developer can check without trusting the agent that produced it:

```
.flagsmith/cases/INC-1/
  postmortem.md      generated from the ledger only
  suspects.json  rollback.json  verification.json
  blackbox.jsonl     the whole chain
  checkpoints.jsonl
  blackbox.mjs       a copy of the verifier
  VERIFY.txt         one command; change one byte of the chain and it fails
```

An excerpt of a real generated postmortem (from the replay):

```markdown
- **Status:** CLOSED
- **Time to contain:** 20 min (incident start to CONTAIN entry)
- **Affected identity probed:** `id_3258fdf5ad` (pseudonymised)

| Flag | Share | Why |
| `new_pricing` | 64% | last changed 6 min before the incident by raj@shop.example; 2 changes inside the 48h window; flag was created 42 min before the incident (brand new, no track record); referenced by 1 file (blast surface) |
| `dark_mode` | 36% | last changed 95 min before the incident by ana@shop.example; referenced by 1 file (blast surface) |

- **flag**: VERIFIED, expected non-zero exit, got exit 1 (`flagsmith eval new_pricing --identity id_3258fdf5ad --test`)
- **health**: NOT verified, expected exit 0, got exit 1
- **rollback**: VERIFIED, ROLLED BACK: new_pricing was not the cause: the app is still unhealthy with it disabled
- **flag**: VERIFIED, expected non-zero exit, got exit 1 (`flagsmith eval dark_mode --identity id_3258fdf5ad --test`)
- **health**: VERIFIED, expected exit 0, got exit 0
```
<sub>The replay sets the incident 20 minutes before it runs, so "20 min" is a property of the replay, not a measurement.</sub>

---

## Measured recovery (`flagsmith-prove-it`)

After containment, the fix is re-introduced as an experiment: a small rollout, the incident's **failure event as the metric**, a sample size declared up front, and a guard that stops early on a regression.

```mermaid
flowchart LR
  P["plan<br/>declare n per arm"] --> Q["flag + metric + experiment<br/>(not started)"]
  Q --> R["instrument code<br/>fallback = control"]
  R --> S["start<br/>small rollout"]
  S --> T{"guard<br/>failure rate"}
  T -->|"RESTORE"| U["run the case<br/>rollback command"]
  T -->|"CONTINUE until n reached"| V{"verdict"}
  V -->|"SHIP_VARIANT"| W["flag to 100%<br/>delete losing code, PR"]
  V -->|"KEEP_CONTROL or INCONCLUSIVE"| X["keep control<br/>remove the experiment"]
  V -->|"INVALID"| Y["fix exposure recording<br/>discard the result"]
  W --> Z["archive the flag<br/>after the PR is deployed"]
  X --> Z
```

**1. Declare the sample size before looking.** For baseline $p_0$ and the smallest absolute lift worth shipping $\delta$ (two-sided $\alpha=0.05$, power $0.80$, $\bar p=p_0+\delta/2$):

$$
n=\left\lceil \frac{2\,(z_{1-\alpha/2}+z_{1-\beta})^{2}\,\bar p\,(1-\bar p)}{\delta^{2}} \right\rceil,
\qquad z_{1-\alpha/2}=1.96,\ z_{1-\beta}=0.8416
$$

For $p_0=10\%$, $\delta=2$ points: $n = 3843$ per arm (`verdict.mjs plan --baseline 0.10 --mde 0.02`).

![Users per arm versus the lift you want to detect](docs/img/sample-size.svg)

**2. Reject a broken split (sample-ratio mismatch).** With $N$ total exposures, configured variant share $s$, observed counts $O_j$ and expected $E_{\text{control}}=N(1-s)$, $E_{\text{variant}}=Ns$:

$$
\chi^{2}=\sum_j\frac{(O_j-E_j)^2}{E_j},\qquad p_{\text{SRM}}=2\left(1-\Phi(\sqrt{\chi^{2}})\right),\qquad p_{\text{SRM}}<0.001\Rightarrow\text{INVALID}
$$

A 3000 / 1000 split when 50 / 50 was configured is `INVALID` even if the variant looks great: the exposure recording is broken, so the result is discarded.

**3. Test the difference** (only after both arms reach $n$). With pooled rate $\hat p=\frac{c_0+c_1}{n_0+n_1}$:

$$
z=\frac{\hat p_1-\hat p_0}{\sqrt{\hat p(1-\hat p)\left(\frac1{n_0}+\frac1{n_1}\right)}},\quad
p=2\left(1-\Phi(|z|)\right),\quad
\text{CI}_{95}=\Delta\pm1.96\sqrt{\frac{\hat p_0(1-\hat p_0)}{n_0}+\frac{\hat p_1(1-\hat p_1)}{n_1}}
$$

Here $\Delta=\hat p_1-\hat p_0$. `SHIP_VARIANT` needs $p<0.05$ and $\Delta>0$; $p<0.05$ with $\Delta<0$ is `KEEP_CONTROL`; anything else is `INCONCLUSIVE`. Worked example, 400/4000 vs 520/4000 conversions: $\hat p=0.115$, $z=4.21$, $p=0.00003$, lift $+3.0$ points (95% CI $[1.6,\,4.4]$) → `SHIP_VARIANT`.

**4. Watch the failure rate while rolling out.** With failure rates $q_0,q_1$ and the same pooled form of $z$ on failures, a one-sided test for "worse than control":

$$
p_{\text{one}}=1-\Phi(z),\qquad p_{\text{one}}<0.05\ \text{and}\ q_1>q_0\Rightarrow\text{RESTORE}
$$

Fewer than 100 exposures per arm never restores. Example, 4/400 vs 19/400 failures: $q_0=1.0\%$, $q_1=4.75\%$, $p_{\text{one}}=0.00075$ → `RESTORE` (run the case's rollback command).

---

## Commands

| Command | Purpose |
|---|---|
| `blackbox.mjs open` | open a case; the user id is stored pseudonymised |
| `blackbox.mjs investigate` | flags + audit log + code references → ranked suspects, logged |
| `blackbox.mjs contain` | the atomic containment above |
| `blackbox.mjs prove` | run one check yourself and record its real exit code (`--kind flag\|health`, `--waive` for health only) |
| `blackbox.mjs log` | manual entries for cases `contain` does not fit (not for PROVE) |
| `blackbox.mjs status` | what is missing before the case can close |
| `blackbox.mjs checkpoint` / `verify` | anchor the head (HMAC if `BLACKBOX_SIGNING_KEY` is set) / check chain and checkpoints |
| `blackbox.mjs report` / `export` | postmortem from the ledger / self-verifying package |
| `verdict.mjs plan` / `verdict` / `guard` | sample size / experiment decision / regression watch |

Install the skills: `mkdir -p ~/.claude/skills && cp -r skills/* ~/.claude/skills/`. Each skill is a plain `SKILL.md` plus zero-dependency Node scripts, so any agent that can read a skill file and run shell commands can use it. Needs the [Flagsmith CLI](https://github.com/Flagsmith/flagsmith-cli) v2+ (`brew install Flagsmith/tap/flagsmith` or `curl -fsSL https://get.flagsmith.com | sh`), Node 20+, and `gh`.

---

## Token cost

CLI reads use `--json --jq`, sequencing and arithmetic live in scripts that print one line of JSON, and `contain` replaces about six hand-ordered calls. `npm run demo:budget` prints an **estimate** (characters ÷ 4): the incident skill is about 1.2k tokens of instructions, a third fewer than the step-by-step version it replaced, and a whole incident including the wrong-suspect detour produces about 1.3k tokens of script output. It excludes real `flagsmith` output and the agent's own reasoning, so it is a floor, not a benchmark.

---

## Try it (no account needed)

```bash
npm install
npm test                  # 39 tests, including real child-process end-to-end runs
npm run demo:incident     # a whole case with a WRONG top suspect, a restore, guardrails, an export, two tamper attempts
npm run demo:budget       # the same, plus an estimated context cost
npm run figures           # regenerate every image in docs/img from the code and a real run
```

The replay and the end-to-end tests run the real scripts as child processes. The `flagsmith` CLI and the app's health check are **test doubles** in `tests/fixtures/` that reproduce only documented behaviour (for example `eval --test` exits non-zero when a flag is disabled, and every command fails when logged out); their JSON output shapes are assumptions, which is why the scripts search for keys instead of depending on an exact layout. The audit log is a hand-written fixture.

`demo/index.html` and `demo/simulate.mjs` are a Flagsmith-instrumented storefront and a traffic simulator for the experiment lane (`npm run demo`, `npm run simulate`). [`docs/LIVE_DEMO.md`](docs/LIVE_DEMO.md) is the script for recording a live run.

## Repo layout

```
skills/
  flagsmith-blackbox/        SKILL.md + scripts/{blackbox,suspects}.mjs
  flagsmith-prove-it/        SKILL.md + scripts/verdict.mjs + references/{api,sdks}.md
demo/
  incident/                  replay.mjs + audit-log fixture
  index.html  simulate.mjs   experiment-lane storefront and traffic simulator
tests/                       unit, end-to-end, and the CLI / health test doubles in fixtures/
docs/
  LIVE_DEMO.md               script for recording a live run
  img/                       generated figures (npm run figures)
scripts/make-figures.mjs     regenerates docs/img from the code
.github/workflows/test.yml   Node 20 and 22: tests + replay
```

---

## Status: verified vs not

**Verified (39 tests plus the replay):** the enforced order; proof-by-execution including a command that never ran and a failing sanity check; full-state snapshots; auto-restore of a refuted suspect; the override-still-serving case; the logged-out CLI; the already-off flag; the health decision required up front; pseudonymisation and secret redaction; no local binary paths in evidence; tamper detection, the recompute-everything forgery and signed checkpoints; the lock under 12 concurrent processes; offline export verification; suspect reasons; the statistics and regression guards. Three behaviours were mutation-tested (no auto-restore, no auth guard, no lock): each is caught by the test written for it. The CLI commands and flags used are checked against the [CLI docs](https://flagsmith.github.io/flagsmith-cli/); the audit-log fields against the Flagsmith audit-log docs. Every number and image above comes from running the code.

**Not verified:** a **live run** against Flagsmith, so no real recorded token count and no demo video yet. Specifically unconfirmed: the real output shape of `flag get --json` and `feature list --json` (the scripts search for `enabled` and `name`, say so clearly if they are absent, and offer `--rollback-cmd` and `--flags`), and whether `api/v1/audit/` needs query parameters. `investigate` reads only the first audit page. Tested on Node 22 locally; CI runs 20 and 22.

## License

MIT, see [LICENSE](LICENSE).
