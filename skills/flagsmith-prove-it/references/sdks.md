# Per-SDK notes

Authoritative snippets: https://docs.flagsmith.com/experimentation/run-an-experiment (one tab per SDK). Only the parts that bite:

| SDK | Enable events | Experiment flag (records exposure) | Flush before exit |
|---|---|---|---|
| JS / React | `enableEvents: true` in `init` | `getExperimentFlag('f')` / `useExperiment('f')` | `await flagsmith.flushEvents()` |
| Python | `enable_events=True` | `get_experiment_flag('f', identifier=id)` | `EventProcessorConfig(max_buffer_items=1)` in scripts |
| Node | `enableEvents: true` | `await getExperimentFlag('f', id)` | `await flagsmith.close()` |
| Java | `.withEnableEvents(true)` | `getExperimentFlag("f", id)` | `flagsmith.close()` |
| Go | `flagsmith.WithEvents(ctx)` | `client.GetExperimentFlag(ctx, "f", ec)` | `client.FlushEvents(ctx)` |
| Flutter | `FlagsmithConfig(enableEvents: true)` | `await getExperimentFlag('f', user: u)` | `await flagsmith.flushEvents()` |

Self-hosted local instance: API URL `http://localhost:8000/api/v1/`; events URL `http://localhost:8000/api/`.

Gotchas (the SDKs skip silently rather than throw):
- Same identifier for the flag and for `trackEvent`.
- Every variation needs a key; unkeyed variations record no exposure.
- Events older than 10 days or >24h in the future are rejected; a batch over 2 MiB is rejected whole.
- Conversions only count **after** an identity's first exposure.
- `eventProcessorConfig` (JS) requires `enableEvents: true` or `init` throws.
