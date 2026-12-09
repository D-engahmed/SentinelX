# SentinelX Phase 6 runtime image.
#
# The image is an inference client, not a training environment: it contains the
# frozen model artifacts and the two reports needed to verify their contract.
# Build only after notebooks 04-06 have produced models/ and reports/. The
# application verifies the recorded SHA-256 values again at startup.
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
COPY models ./models
COPY reports/advanced_models_cic_ids2017 ./reports/advanced_models_cic_ids2017
COPY reports/preprocessing_cic_ids2017 ./reports/preprocessing_cic_ids2017

RUN pip install --no-cache-dir ".[app]" \
    && mkdir -p /data/runs /data/logs \
    && chown -R sentinelx:sentinelx /opt/sentinelx /data

USER sentinelx
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"

CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
