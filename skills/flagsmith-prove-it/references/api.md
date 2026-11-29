# Experiment API bodies

All via `flagsmith api <path> --input -` (JSON on stdin). `<env>` is the environment key.

## Metric
`POST api/v1/environments/<env>/experiment-metrics/`
```json
{"name": "<name>", "aggregation": "occurrence", "direction": "up",
 "definition": {"version": 1, "event": "<event>"}}
```
The event name is case-sensitive and must equal what the code sends.

## Experiment (created, not started)
`POST api/v1/environments/<env>/experiments/`
```json
{"feature": <flag id>, "name": "<name>", "hypothesis": "<hypothesis>",
 "metrics": [{"metric": <metric id>, "expected_direction": "increase"}],
 "experiment_rollout": {
   "enabled": true, "rollout_percentage": 100,
   "feature_state_value": {"type": "string", "value": "control"},
   "multivariate_feature_state_values": [
     {"multivariate_feature_option": <variation id>, "percentage_allocation": 50}
   ]}}
```
Each variation gets its `percentage_allocation`; control gets the rest.

## Lifecycle
| Action | Call |
|---|---|
| Start (locks the flag, turns on rollout) | `POST api/v1/environments/<env>/experiments/<id>/start/` |
| Refresh results (once per 5 min) | `POST .../experiments/<id>/results/refresh/` |
| Read results | `GET .../experiments/<id>/results/` |
| Warehouse gate | `GET api/v1/environments/<env>/warehouse-connections/` |

Stopping an experiment is done from the dashboard; no endpoint is documented here, so don't guess one.
