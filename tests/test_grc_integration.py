from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment

import numpy as np
import pandas as pd
import pytest

from app.grc_integration import (
    build_incident_table,
    canonical_grc_family,
    noisy_or_probability,
    write_grc_artifacts,
)


def _incident_inputs():
    incidents = pd.DataFrame(
        [
            {
                "incident_id": 7,
                "src_ip": "192.0.2.10",
                "pred_family": "Brute Force",
                "start": pd.Timestamp("2017-07-05 10:00:00"),
                "n_flows": 2,
                # This deliberately conflicts with the model prediction. The
                # serving adapter must use pred_family, never this truth field.
                "true_majority_label": "BENIGN",
            }
        ]
    )
    flow_scores = pd.DataFrame(
        {
            "incident_id": [7, 7, -1],
            "alert": [True, True, False],
            "score_binary": [0.8, 0.5, 0.99],
            "proba_Brute Force": [0.9, 0.8, 0.1],
            "proba_Web Attack": [0.1, 0.2, 0.9],
            "proba_Benign": [0.0, 0.0, 0.0],
        }
    )
    return incidents, flow_scores


def test_noisy_or_is_stable_and_handles_probability_boundaries():
    assert noisy_or_probability([0.8, 0.5]) == pytest.approx(0.9)
    assert noisy_or_probability([0.0, 0.0]) == 0.0
    assert noisy_or_probability([0.2, 1.0]) == 1.0
    assert noisy_or_probability([]) == 0.0


@pytest.mark.parametrize("values", [[-0.1], [1.01], [np.nan], [np.inf]])
def test_noisy_or_rejects_invalid_model_scores(values):
    with pytest.raises(ValueError):
        noisy_or_probability(values)


def test_family_aliases_are_explicit_and_unclassified_is_not_relabelled():
    assert canonical_grc_family("Brute Force") == "BruteForce"
    assert canonical_grc_family("Web Attack") == "WebAttack"
    assert canonical_grc_family("Unclassified") == "Unclassified"


def test_incident_handoff_uses_predicted_family_and_only_assigned_alert_flows():
    incidents, flow_scores = _incident_inputs()
    handoff = build_incident_table(incidents, flow_scores)

    assert len(handoff) == 1
    row = handoff.iloc[0]
    assert row["incident_id"] == 7
    assert row["predicted_family"] == "BruteForce"
    assert row["noisy_or"] == pytest.approx(0.9)
    assert row["n_flows"] == 2
    assert "BENIGN" not in handoff["predicted_family"].tolist()
    assert row["family_probs"]["BruteForce"] > row["family_probs"]["WebAttack"]


def test_grc_outputs_are_provisional_and_export_masked_registers(tmp_path):
    incidents, flow_scores = _incident_inputs()
    metadata, files = write_grc_artifacts(incidents, flow_scores, tmp_path)

    assert metadata["available"] is True
    assert metadata["status"] == "provisional"
    assert metadata["probability_status"] == "uncalibrated_raw_model_scores"
    assert metadata["calibration"]["status"] == "not_calibrated"
    assert metadata["items_total"] == 1
    assert metadata["items"][0]["family_source"] == "predicted"
    assert metadata["items"][0]["grc_family"] == "BruteForce"
    assert metadata["items"][0]["src_ip"] != "192.0.2.10"

    assert {"grc_assessment.json", "grc_register.csv", "grc_register.json", "grc_report.pdf"} <= set(files)
    assert files["grc_report.pdf"].read_bytes().startswith(b"%PDF")
    register_csv = files["grc_register.csv"].read_text(encoding="utf-8")
    assert "BruteForce" in register_csv
    register_json = json.loads(files["grc_register.json"].read_text(encoding="utf-8"))
    assert register_json["_meta"]["mapping_version"]
    assessment_json = json.loads(files["grc_assessment.json"].read_text(encoding="utf-8"))
    assert assessment_json["method_limitations"]


def test_result_template_parses_and_exposes_the_native_grc_panel():
    root = Path(__file__).resolve().parents[1]
    source = (root / "app" / "templates" / "result.html").read_text(encoding="utf-8")

    Environment().parse(source)

    assert 'data-tab="governance"' in source
    assert 'id="panel-governance"' in source
    assert "GRC PDF report" in source
    assert "not a calibrated cyber-risk score" in source
