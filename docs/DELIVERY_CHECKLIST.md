# SentinelX delivery checklist

Use this checklist for the December 11, 2026 delivery. It distinguishes a working local demonstration from a fully production-deployed service.

## 1. Verify the checkout

Run from PowerShell:

    Set-Location "D:\collage\SentinelX"
    git status --short --branch
    git fetch origin
    git switch main
    git pull --ff-only origin main
    git log -5 --oneline --decorate

Do not discard local modifications. If the GRC integration PR has not yet been merged, switch to the PR branch that contains it rather than assuming main already has the integration.

## 2. Install the application

Use Python 3.12 and ensure Git is installed because the optional GRC dependency is pinned to a Git repository.

    py -3.12 -m venv .venv
    .\.venv\Scripts\Activate.ps1
    python -m pip install --upgrade pip
    git --version
    python -m pip install -e ".[app,dev,explain,notebooks,grc]"
    python -m pip install ruff
    python -m pip check

The GRC integration does not require the Streamlit UI extra. The application uses FastAPI/Jinja2.

## 3. Run automated checks

    python -m ruff check app sentinelx_core tests scripts
    python -m pytest tests/test_core.py tests/test_grc_integration.py -q
    python -m pytest tests/test_app.py -q

The app tests may skip artifact-dependent cases on a clean checkout. Record those skips as skips, not passes. A real-model acceptance test requires the frozen artifacts listed below.

## 4. Verify frozen model artifacts

The current app is an inference client. It does not train models during upload requests.

The local checkout needs the frozen model bundle and generated contracts produced by the documented notebooks. Check for:

    Test-Path "reports/advanced_models_cic_ids2017/frozen_selection.json"
    Test-Path "reports/preprocessing_cic_ids2017/feature_contract_C_no_session_dependent.json"
    Get-ChildItem "models" -Recurse -File

The expected paths are controlled by app/config.py and the selected feature set. Verify the actual filenames against frozen_selection.json; do not rename artifacts to make a startup check pass.

If the required files are missing, the app should report degraded readiness and reject analysis with HTTP 503. Do not present a degraded container as a working detector.

## 5. Run the local application

With the frozen model artifacts available:

    python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

Open:

- http://127.0.0.1:8000/ — analyst interface
- http://127.0.0.1:8000/health — model/application health
- http://127.0.0.1:8000/api/docs — API documentation

A healthy response must show the frozen model loaded. If it reports degraded or returns HTTP 503, stop the live inference demonstration and explain that the required model artifacts were not provisioned.

## 6. Run Docker

First validate the Compose configuration and build:

    docker info
    docker compose config
    docker compose build

The Compose file defaults to localhost-only port binding. The model bundle and generated contract reports are not baked into the clean-checkout image. Provision them through the documented read-only bind mounts in docker-compose.yml before expecting model readiness.

Then:

    docker compose up -d
    docker compose ps
    docker compose logs --tail 100 sentinelx
    Invoke-WebRequest http://127.0.0.1:8000/health -UseBasicParsing

A clean image build proves packaging only. A model-loaded health response and a successful real CSV analysis are separate acceptance gates.

## 7. Five-minute analyst demonstration

1. Open the Analyze page and identify the frozen model status.
2. Upload the generated CIC-IDS2017 demonstration CSV only after health reports the model loaded.
3. Review accepted/rejected row accounting and timestamp/data-quality notes.
4. Open the incident table and inspect one incident's predicted family, flow evidence, priority components, and evidence-gated ATT&CK result.
5. Open GRC & Governance. Explain that the family-level package mapping is advisory and the 5x5 estimate is provisional because the current scores have not been calibrated.
6. Open a local SHAP explanation and state that it explains model behavior, not attack causation.
7. Download the Markdown report, JSON report, run manifest, and GRC exports where available.

The repository's built-in demo CSV is illustrative and attack-dense. It is not a representative live traffic sample or a benchmark test set. Never quote its counts as real-world detection performance.

## 8. Final evidence to capture

Before submission, capture:

- Git commit SHA and branch.
- GitHub Actions run showing all required checks green.
- Local pytest summary with pass/skip counts.
- /health response with model readiness.
- One successful real upload/run page.
- One incident detail page.
- The GRC status and its calibration disclaimer.
- One downloaded report and its manifest entry.
- Docker build and runtime status, if Docker is part of the demonstration.

## 9. Known release limitations

Do not claim the following unless separate evidence has since been added and verified:

- Validated zero-day detection.
- A supervised + unsupervised hybrid detector.
- Cross-dataset generalization to UNSW-NB15.
- Calibrated attack probabilities or validated 5x5 risk.
- Organizational cyber-risk calculation based on asset criticality.
- NIST or ISO compliance/certification.
- Production SOC deployment, multi-tenant access control, or internet-facing security.
- Successful real-model Docker inference if only the clean-checkout build/smoke test ran.

A successful unit test, package installation, or Docker build is not a substitute for the real-model end-to-end acceptance test.
