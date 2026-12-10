# SentinelX

Explainable flow-based Network Intrusion Detection and analyst-triage application using frozen supervised models, evidence-based incident analytics, and governance references.
First dataset: CIC-IDS2017. Planned secondary dataset: UNSW-NB15.

The engineering baseline (phases, quality gates, definition of done) is in
[`docs/SentinelX_Project_Engineering_Baseline.md`](docs/SentinelX_Project_Engineering_Baseline.md).
Method: sample-first, evidence-driven, then full-scale generalization.

## Setup

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[notebooks,dev,explain,app,grc]"
```

The FastAPI/Jinja2 application uses the pinned external `sentinelx-grc` engine for provisional family-level ATT&CK, NIST CSF and ISO/IEC 27001 references, 5x5 estimates, and CSV/JSON/PDF reports. SentinelX does not embed the package's Streamlit UI. The current model scores are not calibrated, so GRC likelihood bands and levels are explicitly provisional; they are not validated organizational cyber-risk scores or proof that a technique occurred.

## Data

Place the raw dataset as described in [`data/README.md`](data/README.md). Raw data is never committed.
Paths can be overridden with `SENTINELX_ROOT`, `SENTINELX_RAW_DIR`, `SENTINELX_REPORT_DIR`
(see `configs/paths.example.env`).

## Run order

Run from the `notebooks/` folder. Each notebook verifies the SHA-256 of the previous notebook's outputs before it starts.

| Notebook | Phase | Output |
|---|---|---|
| `00_dataset_understanding` | 1 | `reports/phase1_dataset_understanding/` |
| `01_sampling_and_validation` | 2 | `data/samples/cic_ids2017/`, `reports/phase2_sampling/` |
| `02_exploratory_data_analysis` | 3 | `reports/eda_cic_ids2017/` (`proposals_for_notebook_03.json`) |
| `03_feature_engineering` | 3 | `data/processed/cic_ids2017/engineered_features_<view>.parquet`, `reports/features_cic_ids2017/` (`feature_sets.json`) |
| `04_preprocessing_and_selection` | 3 | `models/preprocessing_<set>.joblib`, `data/processed/cic_ids2017/X_<set>.parquet` + `meta_representative.parquet`, `reports/preprocessing_cic_ids2017/` (feature contracts) |
| `05_baseline_models` | 4 | `reports/baselines_cic_ids2017/`, `models/baselines/`, `data/processed/cic_ids2017/baseline_validation_scores.parquet` (validation partition only; test untouched) |
| `06_advanced_models` | 4 | `reports/advanced_models_cic_ids2017/` (`frozen_selection.json`), `models/advanced/frozen_*.joblib`; tuned on validation, test untouched |
| `07_explainability_and_evaluation` | 4 | `reports/evaluation_cic_ids2017/` (incl. `test_access_ledger.json`), `data/processed/cic_ids2017/test_predictions.parquet`; the only notebook that reads the test partition, once |
| `08_incident_analysis` | 5 | `reports/incidents_cic_ids2017/` (`incident_reports.json`, `incident_reports.md`), `data/processed/cic_ids2017/incidents.parquet` |

Reusable, tested logic lives in `sentinelx_core/` (run `python -m pytest tests`). Each notebook ends with a human sign-off list; do not start the next notebook before it is ticked and the decisions are recorded in `docs/decisions.md`.

## Phase 6 analyst application

`app/` is a FastAPI + Jinja2 inference client for the frozen Phase 4 models. It does not fit, tune, or select a model at request time; startup verifies the SHA-256 of the feature contract, preprocessing artifact, and both model files before accepting uploads.

```bash
# optional: regenerate the demo CSV and global-importance asset
python scripts/build_app_assets.py --force

# start the local console (model and reports must already exist)
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
# open http://127.0.0.1:8000
```

### Deployment

The repository includes a runtime `Dockerfile` and `docker-compose.yml`. Build after notebooks 04-06 have produced `models/` and the two contract reports:

```bash
docker compose up --build
# open http://127.0.0.1:8000
docker compose cp sentinelx:/data/runs ./exported-runs
```

The image runs as a non-root user, contains only the inference runtime and frozen artifacts, and stores runs/logs in the named volumes `sentinelx-runs` and `sentinelx-logs`. For a local non-container deployment, use [`configs/app.env.example`](configs/app.env.example) as the environment-variable reference. The app reads the process environment directly; it does not parse `.env` files. Docker Compose reads `.env` for the `${...}` substitutions in `docker-compose.yml`.

What a run does:

1. Validates the uploaded CSV against the frozen 51-raw-column contract, parses CIC-IDS2017 timestamps (including mixed minute/second formats), and applies the documented 12-hour repair only when the file looks coherent.
2. Scores every accepted row with the frozen binary and multiclass models on a float32 matrix, so application results reproduce notebook 07 exactly.
3. Adds exact tree SHAP for the highest-score alert in the top incidents (optional; scoring and reports still complete if `shap` is unavailable).
4. Groups alerts into incidents by source IP and predicted family, computes the transparent priority ranking, applies evidence-gated ATT&CK candidates, and lists supported NIST CSF outcomes.
5. Writes `flows.csv`, `incidents.csv`, `rejected.csv`, `quality.json`, `report.json`, `report.md`, `run.json`, `processing.log`, and a SHA-256 `manifest.json` under `app/runs/<run_id>/`. `run.json` records the upload's SHA-256 alongside the model, preprocessing, and feature-contract hashes.

The app defaults to a 1,500-row attack-dense demo generated from the representative sample. The demo is illustrative, not an operational traffic sample. See `app/templates/about.html` (or `/about` when running) for the method and explicit limits: priority is a ranking aid, ATT&CK candidates are evidence-gated hypotheses, and CSF statements are not compliance claims.

Environment overrides include `SENTINELX_ROOT`, `SENTINELX_APP_RUNS_DIR`, `SENTINELX_APP_ASSETS_DIR`, `SENTINELX_APP_MAX_ROWS`, `SENTINELX_APP_MAX_UPLOAD_MB`, and `SENTINELX_APP_SESSION_GAP_MIN`. The HTTP API is documented at `/api/docs`; `POST /api/analyze` accepts the same multipart upload and returns a run id plus summary.
