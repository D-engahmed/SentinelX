# SentinelX Phase 6 runtime image.
#
# The image is an inference client, not a training environment: it contains the
# FastAPI application and the sentinelx_core library, but NOT the frozen model
# artifacts or the generated contract reports. Those are produced by notebooks
# 04-06 and are generated data, not source, so they must not be required by a
# clean-checkout Docker build.
#
# Artifact provisioning (required before the image can score traffic):
#   1. Build this image:  docker compose build
#   2. Run notebooks 04-06 locally (or in a build image) to produce models/ and
#      reports/{advanced_models_cic_ids2017,preprocessing_cic_ids2017}.
#   3. Provision them into the running container, for example:
#        docker cp models sentinelx:/opt/sentinelx/models
#        docker cp reports/advanced_models_cic_ids2017 \
#            sentinelx:/opt/sentinelx/reports/advanced_models_cic_ids2017
#        docker cp reports/preprocessing_cic_ids2017 \
#            sentinelx:/opt/sentinelx/reports/preprocessing_cic_ids2017
#        docker compose restart
#     or bind-mount them as volumes in docker-compose.yml.
#
# Without the artifacts the container starts, /health reports "degraded", and
# /analyze returns 503 until the artifacts are in place. Nothing is trained in
# this image; datasets and training dependencies stay out of the runtime image.
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SENTINELX_ROOT=/opt/sentinelx \
    SENTINELX_APP_RUNS_DIR=/data/runs \
    SENTINELX_APP_LOGS_DIR=/data/logs

WORKDIR /opt/sentinelx

RUN groupadd --system sentinelx \
    && useradd --system --gid sentinelx --home-dir /opt/sentinelx sentinelx

COPY pyproject.toml README.md ./
COPY app ./app
COPY sentinelx_core ./sentinelx_core

# Frozen models and contract reports are intentionally NOT copied here: they do
# not exist on a clean checkout. Provision them at runtime (see comments above).
RUN mkdir -p models reports/advanced_models_cic_ids2017 \
    reports/preprocessing_cic_ids2017 /data/runs /data/logs \
    && chown -R sentinelx:sentinelx /opt/sentinelx /data

RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && pip install --no-cache-dir ".[app,grc]" \
    && apt-get purge -y --auto-remove git \
    && rm -rf /var/lib/apt/lists/*

USER sentinelx
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
