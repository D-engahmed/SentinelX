# SentinelX GRC integration

## Dependency

SentinelX pins the external security package to commit
`651307ff4ab83c03854bebfd47836e6bb633ed8c` through the optional
`grc` extra:

```powershell
python -m pip install -e ".[app,grc]"
```

The Streamlit UI extra is intentionally not installed. SentinelX keeps its
existing FastAPI + Jinja2 + Vanilla JavaScript interface.

## Data contract and provenance

The integration builds one hand-off row per SentinelX incident:

- `incident_id`: SentinelX incident identifier.
- `src_ip`: incident source address (masked in GRC exports).
- `window_start`: incident start timestamp.
- `n_flows`: alert-flow count in the incident.
- `noisy_or`: aggregation of the assigned alert-flow binary model scores.
- `predicted_family`: predicted incident family, never a ground-truth label.
- `family_probs`: incident-level family distribution aggregated from predicted
  family probabilities when available.

Known aliases are explicit: `Brute Force` → `BruteForce`; `Web Attack` →
`WebAttack`. `Unclassified` remains `Unclassified` and uses the GRC
package's generic unmapped fallback; it is not relabelled as an unsupervised
anomaly.

The package adapter is called with `predicted_family_col="predicted_family"`.
The serving path does not use dataset truth labels.

## Important scientific limitation

The current app's binary score_binary values are raw predict_proba
outputs. A fitted calibration artifact has not been verified in the current
runtime path. The incident builder also assigns only thresholded alert flows to
incidents, so the adapter aggregates that selected subset rather than every flow
in a full time window. Therefore:

- noisy-OR is recorded as an aggregation of raw, alert-filtered model scores,
  not a calibrated full-window probability;
- selection on the alert threshold can bias the aggregate upward relative to a
  full-window probability;
- the package's likelihood bands and 5×5 levels are **provisional**;
- flow dependence violates an unverified independence assumption in noisy-OR;
- the family impact values are declared package metadata, not values calculated
  from asset criticality or business impact;
- the result is not a validated organizational cyber-risk score.

The package's family-level ATT&CK references are advisory. SentinelX's existing
incident-specific, evidence-gated ATT&CK candidates remain a separate output.

## Per-run outputs

When the GRC extra is installed and incidents exist, each run can include:

- `grc_assessment.json`: package pin, mapping version, calibration status,
  limitations, and the highest provisional estimates;
- `grc_register.csv` and `grc_register.json`: sanitized register with masked
  source addresses and package review metadata;
- `grc_report.pdf`: the external package's GRC report.

The artifacts are included in the run SHA-256 manifest. If the optional package
is unavailable or the GRC calculation fails, the NIDS run remains available
and records an explicit GRC status in `grc_assessment.json`.

The package's recorded mapping-review state is displayed as metadata; SentinelX
does not independently certify that review.
