"""Read-only presentation helpers for real GRC artifacts.

This module never re-scores, re-aggregates, or invents a GRC value. It reads the
``grc_assessment.json`` written by :func:`app.grc_integration.write_grc_artifacts`
and groups the values that are already in that file for the UI.

The 5x5 band thresholds mirror ``sentinelx_grc.risk.LEVELS`` (Critical >= 20,
High >= 12, Medium >= 5). They are used only to colour matrix cells; the item
level displayed in the register still comes from the generated assessment.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

STATUS_LABELS = {
    "provisional": "Assessment available",
    "no_incidents": "No incidents",
    "unavailable": "Unavailable",
    "error": "Failed",
    "failed": "Failed",
    "not_generated": "Not generated",
}

STATUS_TONES = {
    "provisional": "ok",
    "no_incidents": "neutral",
    "unavailable": "warn",
    "error": "danger",
    "failed": "danger",
    "not_generated": "neutral",
}


def risk_level(score: int) -> str:
    """Map a 5x5 score to the band used by the sentinelx-grc package."""
    if score >= 20:
        return "Critical"
    if score >= 12:
        return "High"
    if score >= 5:
        return "Medium"
    return "Low"


def load_grc_status(run_dir: Path) -> dict[str, Any]:
    """Summarise the GRC artifact state for one run directory.

    Missing artifacts, unreadable files, and generated statuses are kept
    distinct so the run history never claims that an assessment exists when it
    does not.
    """
    path = Path(run_dir) / "grc_assessment.json"
    if not path.is_file():
        return {
            "key": "not_generated",
            "label": STATUS_LABELS["not_generated"],
            "tone": STATUS_TONES["not_generated"],
            "available": False,
            "items": 0,
            "critical": 0,
            "detail": "No assessment artifact",
        }
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {
            "key": "failed",
            "label": STATUS_LABELS["failed"],
            "tone": STATUS_TONES["failed"],
            "available": False,
            "items": 0,
            "critical": 0,
            "detail": f"Unreadable: {type(exc).__name__}",
        }
    if not isinstance(data, dict):
        return {
            "key": "failed",
            "label": STATUS_LABELS["failed"],
            "tone": STATUS_TONES["failed"],
            "available": False,
            "items": 0,
            "critical": 0,
            "detail": "Unexpected assessment shape",
        }

    status = str(data.get("status") or "unavailable").strip().lower()
    if status not in STATUS_LABELS:
        status = "unavailable" if not data.get("available") else "provisional"
    counts = data.get("risk_level_counts") or {}
    critical = int(counts.get("Critical", 0) or 0)
    items = int(data.get("items_total", 0) or 0)
    detail_parts = []
    if items:
        detail_parts.append(f"{items} item{'s' if items != 1 else ''}")
    if critical:
        detail_parts.append(f"{critical} Critical")
    if status == "provisional":
        detail_parts.append("provisional")
    return {
        "key": status,
        "label": STATUS_LABELS[status],
        "tone": STATUS_TONES[status],
        "available": bool(data.get("available")),
        "items": items,
        "critical": critical,
        "detail": " · ".join(detail_parts) or str(data.get("reason") or ""),
    }


def _ref_rows(items: list[dict], field: str) -> list[dict]:
    rows: dict[str, dict] = {}
    for item in items:
        family = str(item.get("grc_family") or item.get("predicted_family") or "Unclassified")
        for ref in item.get(field) or []:
            name = str(ref).strip()
            if not name:
                continue
            row = rows.setdefault(name, {"id": name, "count": 0, "families": set()})
            row["count"] += 1
            row["families"].add(family)
    return [
        {"id": row["id"], "count": row["count"], "families": sorted(row["families"])}
        for row in sorted(rows.values(), key=lambda value: value["id"])
    ]


def _advisory_attack_rows(items: list[dict]) -> list[dict]:
    rows: dict[tuple[str, str], dict] = {}
    for item in items:
        family = str(item.get("grc_family") or item.get("predicted_family") or "Unclassified")
        tactic = str(item.get("tactic") or "")
        for technique in item.get("mitre") or []:
            technique_id = str(technique.get("id") or "").strip()
            if not technique_id:
                continue
            key = (family, technique_id)
            row = rows.setdefault(
                key,
                {
                    "family": family,
                    "technique_id": technique_id,
                    "technique_name": str(technique.get("name") or ""),
                    "tactic": tactic,
                    "rationale": str(item.get("rationale") or ""),
                    "evidence_limit": str(item.get("flow_evidence_limit") or ""),
                    "mapped": bool(item.get("mapped")),
                    "incident_ids": [],
                },
            )
            incident_id = item.get("incident_id")
            if incident_id is not None:
                row["incident_ids"].append(int(incident_id))
    result = list(rows.values())
    for row in result:
        row["incident_ids"] = sorted(set(row["incident_ids"]))
    return sorted(result, key=lambda value: (value["family"], value["technique_id"]))


def _evidence_gated_rows(incidents: list[dict]) -> list[dict]:
    rows = []
    for incident in incidents:
        candidates = str(incident.get("attack_technique_candidates") or "").strip()
        if not candidates or candidates == "no evidence-supported mapping":
            continue
        rows.append(
            {
                "incident_id": incident.get("incident_id"),
                "family": incident.get("predicted_family") or "Unclassified",
                "candidates": candidates,
                "evidence": str(incident.get("technique_evidence") or ""),
            }
        )
    return rows


def build_grc_view(grc: dict | None, incidents: list[dict] | None = None) -> dict[str, Any]:
    """Group real assessment values for the GRC workspace and incident pages."""
    assessment = grc if isinstance(grc, dict) else {}
    items = [item for item in assessment.get("items") or [] if isinstance(item, dict)]
    incidents = incidents or []

    matrix: dict[tuple[int, int], list[dict]] = {}
    levels = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for item in items:
        likelihood = int(item.get("likelihood") or 0)
        impact = int(item.get("impact") or 0)
        if 1 <= likelihood <= 5 and 1 <= impact <= 5:
            matrix.setdefault((likelihood, impact), []).append(item)
        level = str(item.get("grc_level") or "")
        if level in levels:
            levels[level] += 1

    cells = []
    for impact in range(5, 0, -1):
        for likelihood in range(1, 6):
            score = likelihood * impact
            members = matrix.get((likelihood, impact), [])
            cells.append(
                {
                    "likelihood": likelihood,
                    "impact": impact,
                    "score": score,
                    "level": risk_level(score),
                    "count": len(members),
                    "families": sorted(
                        {
                            str(member.get("grc_family") or member.get("predicted_family") or "")
                            for member in members
                            if member.get("grc_family") or member.get("predicted_family")
                        }
                    ),
                    "incident_ids": sorted(
                        int(member["incident_id"])
                        for member in members
                        if member.get("incident_id") is not None
                    ),
                }
            )

    scores = [int(item.get("grc_score") or 0) for item in items]
    counts = assessment.get("risk_level_counts")
    if not isinstance(counts, dict):
        counts = levels
    else:
        counts = {name: int(counts.get(name, 0) or 0) for name in levels}

    return {
        "available": bool(assessment.get("available")),
        "status": str(assessment.get("status") or "unavailable"),
        "items": items,
        "item_count": len(items),
        "top_score": max(scores) if scores else None,
        "level_counts": counts,
        "nist_refs": _ref_rows(items, "nist_csf"),
        "iso_refs": _ref_rows(items, "iso27001"),
        "advisory_attack": _advisory_attack_rows(items),
        "evidence_gated": _evidence_gated_rows(incidents),
        "matrix_cells": cells,
        "matrix_occupied": sum(1 for cell in cells if cell["count"]),
    }
