"""Read-only GRC presentation helpers.

The UI may group and label values from ``grc_assessment.json``, but it must not
re-score, re-aggregate, or invent them. These tests pin that boundary.
"""
from __future__ import annotations

import json
from pathlib import Path

from app.grc_view import build_grc_view, load_grc_status, risk_level


def _assessment(items: list[dict], **overrides) -> dict:
    data = {
        "available": True,
        "status": "provisional",
        "items_total": len(items),
        "risk_level_counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
        "items": items,
    }
    data.update(overrides)
    return data


def _item(
    incident_id: int,
    likelihood: int,
    impact: int,
    *,
    level: str = "Critical",
    family: str = "DoS",
    nist: list[str] | None = None,
    iso: list[str] | None = None,
    mitre: list[dict] | None = None,
) -> dict:
    return {
        "incident_id": incident_id,
        "grc_family": family,
        "predicted_family": family,
        "likelihood": likelihood,
        "impact": impact,
        "grc_score": likelihood * impact,
        "grc_level": level,
        "nist_csf": nist or [],
        "iso27001": iso or [],
        "mitre": mitre or [],
        "tactic": "Impact",
        "rationale": "Test rationale.",
        "flow_evidence_limit": "Flow evidence limit.",
        "mapped": True,
    }


def test_risk_bands_match_the_pinned_grc_package():
    assert risk_level(25) == "Critical"
    assert risk_level(20) == "Critical"
    assert risk_level(19) == "High"
    assert risk_level(12) == "High"
    assert risk_level(11) == "Medium"
    assert risk_level(5) == "Medium"
    assert risk_level(4) == "Low"


def test_missing_artifact_is_not_reported_as_available(tmp_path: Path):
    status = load_grc_status(tmp_path)
    assert status["key"] == "not_generated"
    assert status["available"] is False
    assert status["items"] == 0
    assert status["label"] == "Not generated"


def test_artifact_status_summarises_real_counts(tmp_path: Path):
    items = [
        _item(0, 5, 4, level="Critical"),
        _item(1, 5, 4, level="Critical"),
        _item(2, 3, 2, level="Medium"),
    ]
    (tmp_path / "grc_assessment.json").write_text(
        json.dumps(_assessment(items, risk_level_counts={"Critical": 2, "High": 0, "Medium": 1, "Low": 0})),
        encoding="utf-8",
    )
    status = load_grc_status(tmp_path)
    assert status["key"] == "provisional"
    assert status["label"] == "Assessment available"
    assert status["available"] is True
    assert status["items"] == 3
    assert status["critical"] == 2
    assert status["detail"] == "3 items · 2 Critical · provisional"


def test_unreadable_and_unexpected_artifacts_are_failures(tmp_path: Path):
    (tmp_path / "grc_assessment.json").write_text("{not-json", encoding="utf-8")
    status = load_grc_status(tmp_path)
    assert status["key"] == "failed"
    assert status["label"] == "Failed"
    assert status["tone"] == "danger"
    assert status["available"] is False

    (tmp_path / "grc_assessment.json").write_text("[]", encoding="utf-8")
    status = load_grc_status(tmp_path)
    assert status["key"] == "failed"
    assert status["detail"] == "Unexpected assessment shape"


def test_view_reads_items_without_mutating_or_inventing_values():
    items = [
        _item(
            0,
            5,
            4,
            level="Critical",
            nist=["PR.IR-01"],
            iso=["A.8.16"],
            mitre=[{"id": "T1498", "name": "Network Denial of Service"}],
        ),
        _item(
            1,
            2,
            2,
            level="Low",
            family="Botnet",
            nist=["DE.CM-01"],
            iso=["A.8.16", "A.5.7"],
            mitre=[{"id": "T1071", "name": "Application Layer Protocol"}],
        ),
    ]
    assessment = _assessment(
        items,
        risk_level_counts={"Critical": 1, "High": 0, "Medium": 0, "Low": 1},
    )
    incidents = [
        {
            "incident_id": 0,
            "predicted_family": "DoS",
            "attack_technique_candidates": "T1498 (advisory family mapping)",
            "technique_evidence": "Multiple flows with elevated denial-of-service scores.",
        },
        {
            "incident_id": 1,
            "predicted_family": "Botnet",
            "attack_technique_candidates": "no evidence-supported mapping",
            "technique_evidence": "",
        },
    ]

    view = build_grc_view(assessment, incidents)

    assert view["available"] is True
    assert view["item_count"] == 2
    assert view["top_score"] == 20
    assert view["level_counts"] == {"Critical": 1, "High": 0, "Medium": 0, "Low": 1}
    assert view["matrix_occupied"] == 2
    assert len(view["matrix_cells"]) == 25
    # Rows are drawn impact 5 -> 1, columns likelihood 1 -> 5.
    critical_cell = next(cell for cell in view["matrix_cells"] if cell["likelihood"] == 5 and cell["impact"] == 4)
    assert critical_cell["count"] == 1
    assert critical_cell["level"] == "Critical"
    assert critical_cell["incident_ids"] == [0]
    assert critical_cell["families"] == ["DoS"]

    assert view["nist_refs"] == [
        {"id": "DE.CM-01", "count": 1, "families": ["Botnet"]},
        {"id": "PR.IR-01", "count": 1, "families": ["DoS"]},
    ]
    assert view["iso_refs"] == [
        {"id": "A.5.7", "count": 1, "families": ["Botnet"]},
        {"id": "A.8.16", "count": 2, "families": ["Botnet", "DoS"]},
    ]
    advisory = {(row["family"], row["technique_id"]) for row in view["advisory_attack"]}
    assert advisory == {("DoS", "T1498"), ("Botnet", "T1071")}
    assert view["evidence_gated"] == [
        {
            "incident_id": 0,
            "family": "DoS",
            "candidates": "T1498 (advisory family mapping)",
            "evidence": "Multiple flows with elevated denial-of-service scores.",
        }
    ]
    # The helper must not rewrite the generated values it was given.
    assert [item["grc_score"] for item in assessment["items"]] == [20, 4]


def test_empty_and_missing_assessments_render_as_unavailable():
    view = build_grc_view(None, [])
    assert view["available"] is False
    assert view["status"] == "unavailable"
    assert view["item_count"] == 0
    assert view["top_score"] is None
    assert view["matrix_occupied"] == 0
    assert all(cell["count"] == 0 for cell in view["matrix_cells"])
