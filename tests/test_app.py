"""Phase 6 application tests.

These tests exercise the inference client end to end against the frozen
artifacts.  They are skipped with a clear message when the Phase 2-7 outputs
are not present, so a fresh checkout can still run the core tests.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from app.analysis import attach_explanations, build_incidents
from app.config import Settings
from app.inference import score_flows
from app.main import create_app
from app.model_registry import load_bundle
from app.reporting import DOWNLOAD_WHITELIST, GRC_DOWNLOAD_WHITELIST
from app.service import execute_run
from app.validation import (
    UploadError,
    apply_clock_rule,
    normalize_columns,
    parse_timestamps,
    prepare_upload,
)

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_PATH = ROOT / "data" / "samples" / "cic_ids2017" / "cic_ids2017_representative.parquet"
PREDICTIONS_PATH = ROOT / "data" / "processed" / "cic_ids2017" / "test_predictions.parquet"
DEMO_PATH = ROOT / "app" / "assets" / "demo_cic_ids2017_flows.csv"
META_COLUMNS = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Timestamp"]


@pytest.fixture(scope="session")
def base_settings() -> Settings:
    settings = Settings.from_env(ROOT)
    if not settings.frozen_selection_path.is_file():
        pytest.skip("Frozen model artifacts are not present; run notebooks 04-06 first.")
    return settings


@pytest.fixture(scope="session")
def bundle(base_settings: Settings):
    return load_bundle(base_settings)


@pytest.fixture()
def app_settings(tmp_path: Path, base_settings: Settings) -> Settings:
    settings = replace(
        base_settings,
        runs_dir=tmp_path / "runs",
        assets_dir=tmp_path / "assets",
        logs_dir=tmp_path / "logs",
        explain_top_incidents=0,
    )
    settings.ensure_directories()
    return settings


@pytest.fixture(scope="session")
def demo_bytes() -> bytes:
    if not DEMO_PATH.is_file():
        pytest.skip("The demo CSV is not present; run python scripts/build_app_assets.py.")
    return DEMO_PATH.read_bytes()


def _sample_frame(bundle, n: int = 2, partition: str | None = None) -> pd.DataFrame:
    if not SAMPLE_PATH.is_file():
        pytest.skip("The representative sample is not present; run notebook 01.")
    sample = pd.read_parquet(SAMPLE_PATH)
    if partition is not None:
        sample = sample[sample["partition"] == partition]
    frame = sample.head(n).copy()
    columns = [c for c in list(bundle.raw_columns) + META_COLUMNS if c in frame.columns]
    return frame[columns].copy()


def _upload_bytes(frame: pd.DataFrame) -> bytes:
    return frame.to_csv(index=False).encode("utf-8")


def _low_score_frame(bundle, n: int = 12) -> pd.DataFrame:
    """Rows the frozen model scores below the alert threshold (for the empty-state test)."""
    if not SAMPLE_PATH.is_file() or not PREDICTIONS_PATH.is_file():
        pytest.skip("The representative sample and frozen predictions are required.")
    sample = pd.read_parquet(SAMPLE_PATH)
    predictions = pd.read_parquet(PREDICTIONS_PATH)
    test = sample.loc[sample["partition"] == "test"].merge(
        predictions, on=["source_file", "source_row"], suffixes=("", "_pred")
    )
    selected = test.loc[(~test["alert"]) & (test["score_binary"] < 0.01)].sort_values(
        "score_binary", kind="stable"
    ).head(n)
    if selected.empty:
        pytest.skip("No low-score benign rows were found in the frozen test predictions.")
    columns = [c for c in list(bundle.raw_columns) + META_COLUMNS if c in selected.columns]
    return selected[columns].copy()


# --------------------------------------------------------------------- validation
def test_mixed_cic_timestamp_conventions_parse_and_clock_repair_is_guarded():
    mixed = pd.Series(["03/07/2017 08:56:38", "4/7/2017 5:04", "07/07/2017 12:59:00"])
    parsed, method, count = parse_timestamps(mixed)
    assert count == 3 and method == "mixed dayfirst"
    assert [str(value)[11:16] for value in parsed] == ["08:56", "05:04", "12:59"]

    shifted, info = apply_clock_rule(parsed, requested=True)
    assert info["applied"] is True
    assert [str(value)[11:16] for value in shifted] == ["08:56", "17:04", "12:59"]

    guarded = pd.Series(pd.to_datetime(["2017-07-05 01:00", "2017-07-05 13:00"]))
    unchanged, skipped = apply_clock_rule(guarded, requested=True)
    assert skipped["applied"] is False and skipped["detected_24h_values"] is True
    assert list(unchanged) == list(guarded)


def test_header_normalisation_repairs_bom_whitespace_and_duplicate_names():
    frame = pd.DataFrame(columns=[" Source IP", "\ufeffDestination IP", "Fwd Header Length", "Fwd Header Length"])
    cleaned, renamed = normalize_columns(frame)
    assert list(cleaned.columns) == ["Source IP", "Destination IP", "Fwd Header Length", "Fwd Header Length__dup1"]
    assert len(renamed) == 3


def test_blank_and_featureless_rows_are_counted_not_silently_deleted(bundle):
    sample = _sample_frame(bundle, n=2)
    columns = list(sample.columns)
    normal_a = sample.iloc[0].to_dict()
    normal_b = sample.iloc[1].to_dict()
    blank = {column: np.nan for column in columns}
    metadata_only = {column: np.nan for column in columns}
    metadata_only["Source IP"] = "192.0.2.10"
    metadata_only["Timestamp"] = "03/07/2017 08:56:38"
    frame = pd.DataFrame([normal_a, blank, metadata_only, normal_b], columns=columns)
    prepared = prepare_upload(
        _upload_bytes(frame),
        "accounting.csv",
        bundle,
        max_rows=100,
        max_upload_bytes=10_000_000,
        clock_repair=True,
    )
    quality = prepared.quality
    assert quality["input_rows"] == 4
    assert quality["accepted_rows"] == 2
    assert quality["rejected_rows"] == 2
    assert quality["row_accounting_ok"] is True
    assert quality["rejected"] == {"blank_record": 1, "no_feature_values": 1}
    assert prepared.rejected["csv_row"].tolist() == [3, 4]


def test_missing_schema_and_empty_uploads_are_rejected(bundle):
    with pytest.raises(UploadError) as excinfo:
        prepare_upload(
            b"a,b\n1,2\n", "bad.csv", bundle, max_rows=100, max_upload_bytes=10_000, clock_repair=True
        )
    assert excinfo.value.code == "schema_missing_columns"

    with pytest.raises(UploadError) as excinfo:
        prepare_upload(b"", "empty.csv", bundle, max_rows=100, max_upload_bytes=10_000, clock_repair=True)
    assert excinfo.value.code == "empty_file"


def test_upload_limits_are_enforced_before_scoring(bundle):
    frame = _sample_frame(bundle, n=3)
    payload = _upload_bytes(frame)

    with pytest.raises(UploadError) as excinfo:
        prepare_upload(
            payload, "too_many.csv", bundle, max_rows=2, max_upload_bytes=100_000_000, clock_repair=False
        )
    assert excinfo.value.code == "too_many_rows"
    assert excinfo.value.details["rows"] == 3

    with pytest.raises(UploadError) as excinfo:
        prepare_upload(
            payload, "too_large.csv", bundle, max_rows=100, max_upload_bytes=len(payload) - 1, clock_repair=False
        )
    assert excinfo.value.code == "file_too_large"


# ---------------------------------------------------------------------- inference
def test_application_scores_reproduce_the_frozen_test_predictions(bundle):
    if not PREDICTIONS_PATH.is_file():
        pytest.skip("test_predictions.parquet is not present; run notebook 07.")
    sample = pd.read_parquet(SAMPLE_PATH)
    predictions = pd.read_parquet(PREDICTIONS_PATH)
    test = sample.loc[sample["partition"] == "test"].merge(
        predictions, on=["source_file", "source_row"], suffixes=("", "_pred")
    )
    if test.empty:
        pytest.skip("No joinable frozen predictions were found.")
    test = test.sample(n=min(400, len(test)), random_state=7).reset_index(drop=True)
    columns = [c for c in list(bundle.raw_columns) + META_COLUMNS if c in test.columns]
    frame = test[columns].rename(columns={"Fwd Header Length__dup1": "Fwd Header Length.1"})
    prepared = prepare_upload(
        _upload_bytes(frame),
        "frozen_check.csv",
        bundle,
        max_rows=100_000,
        max_upload_bytes=100_000_000,
        clock_repair=True,
    )
    scored = score_flows(prepared.flows, bundle)
    assert scored.Z.dtype == np.float32
    assert scored.Z.shape[1] == bundle.n_model_features
    np.testing.assert_allclose(scored.scores["score_binary"].to_numpy(), test["score_binary"].to_numpy(), atol=1e-12)
    assert scored.scores["alert"].to_numpy().tolist() == test["alert"].to_numpy().tolist()
    assert scored.scores["pred_label"].to_numpy().tolist() == test["pred_label"].to_numpy().tolist()


def test_local_shap_explanation_is_available_for_an_alert(bundle, demo_bytes):
    prepared = prepare_upload(
        demo_bytes, "demo.csv", bundle, max_rows=10_000, max_upload_bytes=100_000_000, clock_repair=True
    )
    scored = score_flows(prepared.flows, bundle)
    result = build_incidents(scored.scores, gap_minutes=10.0)
    assert not result.incidents.empty
    explanations = attach_explanations(result, scored, bundle, top_n=1)
    explanation = next(iter(explanations.values()))
    if not explanation.get("available"):
        pytest.skip("SHAP is not installed; the alert/report path deliberately still works without it.")
    assert explanation["top_contributions"]
    assert all(np.isfinite(item["contribution"]) for item in explanation["top_contributions"])
    assert explanation["output_space"] == "log_odds"
    assert explanation["additivity_error"] < 1e-5


# ------------------------------------------------------------------------ service
def test_service_writes_a_complete_traceable_run(app_settings, bundle, demo_bytes):
    result = execute_run(demo_bytes, "demo.csv", bundle, app_settings, clock_repair=True, gap_minutes=10.0)
    assert result.summary["rows"] == 1500
    assert result.summary["alerts"] > 0
    assert result.summary["incidents"] > 0
    assert result.prepared.quality["row_accounting_ok"] is True
    for filename in DOWNLOAD_WHITELIST:
        assert (result.artifacts.run_dir / filename).is_file(), filename

    run_meta = json.loads((result.artifacts.run_dir / "run.json").read_text(encoding="utf-8"))
    assert run_meta["run_id"] == result.artifacts.run_id
    assert run_meta["input"]["sha256"] == hashlib.sha256(demo_bytes).hexdigest()
    assert run_meta["model"]["frozen_selection_sha256"] == bundle.frozen_sha
    assert run_meta["settings"]["clock_repair_applied"] is True

    report = json.loads((result.artifacts.run_dir / "report.json").read_text(encoding="utf-8"))
    assert report["reports"]
    assert report["reports"][0]["traceability"]["flow_row_ids"]
    assert report["reports"][0]["priority_score"] is not None

    manifest = json.loads((result.artifacts.run_dir / "manifest.json").read_text(encoding="utf-8"))
    artifact_names = set(manifest["artifacts"])
    assert DOWNLOAD_WHITELIST - {"manifest.json"} <= artifact_names
    assert artifact_names <= (DOWNLOAD_WHITELIST | GRC_DOWNLOAD_WHITELIST) - {"manifest.json"}
    assert "grc_assessment.json" in artifact_names


def test_no_alert_upload_writes_and_renders_a_clean_empty_state(app_settings, bundle):
    frame = _low_score_frame(bundle)
    payload = _upload_bytes(frame)
    result = execute_run(
        payload, "low-score.csv", bundle, app_settings, clock_repair=False, gap_minutes=10.0
    )

    assert result.summary["rows"] == len(frame)
    assert result.summary["alerts"] == 0
    assert result.summary["incidents"] == 0
    assert result.summary["top_incident"] is None
    assert result.artifacts.reports["reports"] == []

    run_meta = json.loads((result.artifacts.run_dir / "run.json").read_text(encoding="utf-8"))
    assert run_meta["input"]["sha256"] == hashlib.sha256(payload).hexdigest()
    incident_lines = (result.artifacts.run_dir / "incidents.csv").read_text(encoding="utf-8").strip().splitlines()
    assert len(incident_lines) == 1  # header only, no fabricated incidents
    report_md = (result.artifacts.run_dir / "report.md").read_text(encoding="utf-8")
    assert "No alerts were produced at the frozen threshold." in report_md

    application = create_app(settings=app_settings, bundle=bundle)
    with TestClient(application) as client:
        page = client.get(f"/runs/{result.artifacts.run_id}")
        assert page.status_code == 200
        assert b"No alerts at the frozen threshold." in page.content
        assert b"No incidents were produced." in page.content
        assert b"Input SHA-256" in page.content


# ------------------------------------------------------------------------- routes
def test_pages_uploads_downloads_and_error_pages(app_settings, bundle, demo_bytes):
    application = create_app(settings=app_settings, bundle=bundle)
    with TestClient(application) as client:
        assert client.get("/").status_code == 200
        health = client.get("/health")
        assert health.status_code == 200 and health.json()["model_loaded"] is True

        bad_schema = client.post(
            "/analyze",
            files={"file": ("bad.csv", b"a,b\n1,2\n", "text/csv")},
            data={"clock_repair": "on", "gap_minutes": "10"},
        )
        assert bad_schema.status_code == 400 and b"Upload could not be analyzed" in bad_schema.content

        missing_file = client.post("/analyze", data={"clock_repair": "on", "gap_minutes": "10"})
        assert missing_file.status_code == 422 and b"Invalid request" in missing_file.content

        invalid_gap = client.post(
            "/api/analyze",
            files={"file": ("demo.csv", demo_bytes, "text/csv")},
            data={"gap_minutes": "not-a-number"},
        )
        assert invalid_gap.status_code == 422 and invalid_gap.json()["error"] == "invalid_request"

        upload = client.post(
            "/analyze",
            files={"file": ("demo.csv", demo_bytes, "text/csv")},
            data={"clock_repair": "on", "gap_minutes": "10"},
            follow_redirects=False,
        )
        assert upload.status_code == 303
        location = upload.headers["location"]
        run_id = location.rsplit("/", 1)[-1]

        page = client.get(location)
        assert page.status_code == 200
        assert b"Analysis result" in page.content
        assert b"score-chart" in page.content
        assert b"explanation-data" in page.content

        report = json.loads(client.get(f"/runs/{run_id}/download/report.json").content)
        incident_id = report["reports"][0]["incident_id"]
        incident_page = client.get(f"/runs/{run_id}/incidents/{incident_id}")
        assert incident_page.status_code == 200
        assert b"Incident report" in incident_page.content

        assert client.get(f"/runs/{run_id}/download/report.md").status_code == 200
        assert client.get(f"/runs/{run_id}/download/unknown.txt").status_code == 404
        assert client.get("/runs/not-a-valid-run").status_code == 404
        assert client.get("/api/analyze").status_code == 405

        api = client.post(
            "/api/analyze",
            files={"file": ("demo.csv", demo_bytes, "text/csv")},
            data={"clock_repair": "on", "gap_minutes": "10"},
        )
        assert api.status_code == 200
        payload = api.json()
        assert payload["summary"]["rows"] == 1500
        assert payload["model"]["input_dtype"] == "float32"
        assert payload["top_incidents"][0]["incident_id"] is not None


def test_grc_governance_tab_renders_items_as_list(app_settings, bundle, demo_bytes):
    """Regression test: the GRC governance panel must iterate grc["items"] (a list),
    not grc.items (the dict method). Iterating the method raised TypeError and 500ed
    the result page whenever GRC produced a provisional assessment."""
    application = create_app(settings=app_settings, bundle=bundle)
    with TestClient(application) as client:
        upload = client.post(
            "/analyze",
            files={"file": ("demo.csv", demo_bytes, "text/csv")},
            data={"clock_repair": "on", "gap_minutes": "10"},
            follow_redirects=False,
        )
        assert upload.status_code == 303
        location = upload.headers["location"]
        run_id = location.rsplit("/", 1)[-1]

        page = client.get(location)
        assert page.status_code == 200, page.content.decode("utf-8", "replace")[-500:]
        assert b"Governance and security references" in page.content
        # The provisional GRC table (items as a list) renders without a TypeError.
        assert b"Highest provisional GRC estimates" in page.content
        assert b"Open GRC assessment" in page.content
        assert b'id="grc-register"' in page.content

        # Run history must expose the real artifact state, not imply that every
        # run has an assessment.
        runs_page = client.get("/runs")
        assert runs_page.status_code == 200
        assert b'data-grc="provisional"' in runs_page.content
        assert f'data-search="{run_id.lower()}'.encode() in runs_page.content


def test_api_enforces_upload_size_and_row_limits(app_settings, bundle):
    limits = replace(app_settings, max_upload_mb=1, max_rows=2)
    application = create_app(settings=limits, bundle=bundle)
    with TestClient(application) as client:
        too_large = client.post(
            "/api/analyze",
            files={"file": ("large.csv", b"x" * (limits.max_upload_bytes + 1), "text/csv")},
        )
        assert too_large.status_code == 400
        assert too_large.json()["error"] == "file_too_large"

        too_many = client.post(
            "/api/analyze",
            files={"file": ("rows.csv", _upload_bytes(_sample_frame(bundle, n=3)), "text/csv")},
            data={"gap_minutes": "10"},
        )
        assert too_many.status_code == 400
        assert too_many.json()["error"] == "too_many_rows"
