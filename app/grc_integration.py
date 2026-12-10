"""Integration adapter for the external SentinelX GRC package.

The adapter deliberately sends predicted incident families only. It never uses
benchmark ground-truth labels. Scores are currently raw model predict_proba
outputs, so the GRC likelihood/risk estimate is explicitly marked provisional
until a fitted calibration artifact is available and validated.
"""
from __future__ import annotations

import importlib.metadata
import json
import logging
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

GRC_PACKAGE_COMMIT = "651307ff4ab83c03854bebfd47836e6bb633ed8c"
FAMILY_ALIASES = {
    "Brute Force": "BruteForce",
    "Web Attack": "WebAttack",
}
ASSESSMENT_LIMIT = 200
LOGGER = logging.getLogger("sentinelx.grc")

ASSESSMENT_COLUMNS = [
    "incident_id",
    "src_ip",
    "window_start",
    "n_flows",
    "noisy_or",
    "predicted_family",
    "family_probs",
]


def canonical_grc_family(value: object) -> str:
    """Normalize known SentinelX family names without inventing evidence."""
    name = str(value).strip()
    return FAMILY_ALIASES.get(name, name)


def noisy_or_probability(probabilities: object) -> float:
    """Stable noisy-OR aggregation for per-flow attack scores in one incident.

    The input values are model scores, not calibrated probabilities. This
    function performs the aggregation only; callers must retain that caveat.
    """
    values = np.asarray(list(probabilities), dtype=np.float64)
    if values.size == 0:
        return 0.0
    if not np.isfinite(values).all() or (values < 0.0).any() or (values > 1.0).any():
        raise ValueError("per-flow attack scores must be finite values in [0, 1]")
    if np.any(values >= 1.0):
        return 1.0
    log_survival = np.log1p(-values).sum(dtype=np.float64)
    return float(np.clip(-np.expm1(log_survival), 0.0, 1.0))


def _family_distribution(members: pd.DataFrame) -> dict[str, float]:
    """Aggregate predicted family probabilities, weighted by attack score."""
    probability_columns = [
        column
        for column in members.columns
        if column.startswith("proba_")
        and column.removeprefix("proba_").strip().lower() != "benign"
    ]
    if not probability_columns:
        return {}

    weights = pd.to_numeric(members["score_binary"], errors="raise").to_numpy(dtype=np.float64)
    matrix = members[probability_columns].apply(pd.to_numeric, errors="raise").to_numpy(dtype=np.float64)
    if not np.isfinite(weights).all() or not np.isfinite(matrix).all():
        raise ValueError("family probability aggregation received non-finite model outputs")
    weighted = (matrix * weights[:, None]).sum(axis=0, dtype=np.float64)
    total = float(weighted.sum())
    if total <= 0.0:
        return {}

    result: dict[str, float] = {}
    for column, value in zip(probability_columns, weighted, strict=True):
        family = canonical_grc_family(column.removeprefix("proba_"))
        result[family] = result.get(family, 0.0) + float(value / total)
    normalizer = sum(result.values())
    return {name: value / normalizer for name, value in result.items()} if normalizer > 0 else {}


def build_incident_table(incidents: pd.DataFrame, flow_scores: pd.DataFrame) -> pd.DataFrame:
    """Build the GRC contract from detected incidents and their assigned flows.

    Required GRC family values are taken from pred_family on the predicted
    incident table. No label, true_family or other ground-truth field is read.
    Flow rows are limited to the incident's assigned alert members.
    """
    if incidents.empty:
        return pd.DataFrame(columns=ASSESSMENT_COLUMNS)

    required_incident = {"incident_id", "src_ip", "pred_family", "start", "n_flows"}
    required_flow = {"incident_id", "alert", "score_binary"}
    missing_incident = sorted(required_incident - set(incidents.columns))
    missing_flow = sorted(required_flow - set(flow_scores.columns))
    if missing_incident or missing_flow:
        raise ValueError(
            f"cannot build GRC hand-off; missing incident columns={missing_incident}, "
            f"flow columns={missing_flow}"
        )

    records: list[dict[str, Any]] = []
    for row in incidents.to_dict(orient="records"):
        incident_id = int(row["incident_id"])
        members = flow_scores.loc[
            (flow_scores["incident_id"] == incident_id) & flow_scores["alert"].astype(bool)
        ]
        if members.empty:
            raise ValueError(f"incident {incident_id} has no assigned alert-flow evidence")

        timestamp = pd.Timestamp(row["start"])
        if pd.isna(timestamp):
            raise ValueError(f"incident {incident_id} has no valid start timestamp")

        records.append(
            {
                "incident_id": incident_id,
                "src_ip": str(row["src_ip"]),
                "window_start": timestamp,
                "n_flows": int(row["n_flows"]),
                "noisy_or": noisy_or_probability(members["score_binary"].to_numpy()),
                "predicted_family": canonical_grc_family(row["pred_family"]),
                "family_probs": _family_distribution(members),
            }
        )

    return pd.DataFrame.from_records(records, columns=ASSESSMENT_COLUMNS)


def _write_json(path: Path, payload: dict) -> None:
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False),
        encoding="utf-8",
    )


def _timestamp_text(value: object) -> str:
    timestamp = pd.Timestamp(value)
    return timestamp.isoformat(sep=" ") if not pd.isna(timestamp) else ""


def write_grc_artifacts(
    incidents: pd.DataFrame,
    flow_scores: pd.DataFrame,
    output_dir: Path,
) -> tuple[dict, dict[str, Path]]:
    """Write provisional GRC register/report artifacts for one completed run.

    Core NIDS analysis remains usable when the optional package is unavailable.
    GRC failures are recorded as an explicit status instead of fabricating an
    assessment or silently presenting the core incident priority as GRC risk.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    assessment_path = output_dir / "grc_assessment.json"
    files: dict[str, Path] = {}

    base = {
        "available": False,
        "status": "unavailable",
        "package": "sentinelx-grc",
        "package_commit": GRC_PACKAGE_COMMIT,
        "probability_status": "uncalibrated_raw_model_scores",
        "probability_method": "noisy-OR over raw binary predict_proba scores for thresholded alert flows assigned to each incident",
        "calibration": {
            "status": "not_calibrated",
            "note": (
                "The current SentinelX inference path uses raw predict_proba outputs. "
                "GRC likelihood bands are provisional and must not be interpreted as calibrated probabilities."
            ),
        },
        "method_limitations": [
            "Noisy-OR assumes independent flow events; dependence between flows has not been validated.",
            "Only flows already above the binary alert threshold and assigned to the incident are aggregated; this selected subset is not a full time-window probability and may be upward-biased.",
            "Family-level ATT&CK references are advisory mappings, not evidence that a technique occurred.",
            "Impact is declared per family and is not calculated from asset criticality or business impact.",
            "The 5x5 result is not a validated organizational cyber-risk score.",
        ],
        "items_total": 0,
        "items": [],
    }

    try:
        from sentinelx_grc import adapter, export, report, risk
        from sentinelx_grc.sanitize import mask_ip
    except ImportError as exc:
        base["reason"] = f"Optional GRC dependency is not installed: {type(exc).__name__}"
        _write_json(assessment_path, base)
        files["grc_assessment.json"] = assessment_path
        return base, files

    try:
        handoff = build_incident_table(incidents, flow_scores)
        if handoff.empty:
            base.update(
                {
                    "available": True,
                    "status": "no_incidents",
                    "package_version": importlib.metadata.version("sentinelx-grc"),
                    "items_total": 0,
                }
            )
            _write_json(assessment_path, base)
            files["grc_assessment.json"] = assessment_path
            return base, files

        # This guard makes the serving path explicitly consume predicted_family.
        # It rejects a table that supplies only a ground-truth family column.
        prepared = adapter.prepare(handoff, predicted_family_col="predicted_family")
        mapping = risk.load_mapping()
        scored = risk.score_incidents(
            prepared,
            family_col="family",
            prob_col="noisy_or",
            mapping=mapping,
        )

        try:
            scored = adapter.attach_risk_range(
                scored,
                family_probs_col="family_probs",
                top_n=min(ASSESSMENT_LIMIT, len(scored)),
            )
        except (KeyError, TypeError, ValueError) as exc:
            LOGGER.warning("GRC family uncertainty range unavailable: %s", exc)

        meta = risk.load_meta()
        review = risk.review_status(meta)
        items: list[dict] = []
        for row in scored.to_dict(orient="records"):
            family = str(row["family"])
            probability = float(row["noisy_or"])
            detail = risk.assess(family, probability, mapping=mapping)
            if detail is None:
                continue

            item = {
                "incident_id": int(row["incident_id"]),
                "src_ip": mask_ip(str(row["src_ip"])),
                "window_start": _timestamp_text(row["window_start"]),
                "n_flows": int(row["n_flows"]),
                "predicted_family": str(row["predicted_family"]),
                "grc_family": family,
                "family_source": "predicted",
                "noisy_or": probability,
                "probability_status": "uncalibrated_raw_model_scores",
                "mapping_key": detail["mapping_key"],
                "mapped": bool(detail["mapped"]),
                "likelihood": int(detail["likelihood"]),
                "impact": int(detail["impact"]),
                "grc_score": int(detail["risk_score"]),
                "grc_level": str(detail["risk_level"]),
                "mitre": detail["mitre"],
                "tactic": detail["tactic"],
                "nist_csf": detail["nist_csf"],
                "iso27001": detail["iso27001"],
                "rationale": detail["rationale"],
                "flow_evidence_limit": detail["flow_evidence_limit"],
                "recommended_actions": detail["recommended_actions"],
            }
            if row.get("risk_low") is not None and pd.notna(row.get("risk_low")):
                item["risk_low"] = int(row["risk_low"])
            if row.get("risk_high") is not None and pd.notna(row.get("risk_high")):
                item["risk_high"] = int(row["risk_high"])
            if row.get("worst_case_family"):
                item["worst_case_family"] = str(row["worst_case_family"])
            items.append(item)

        register = export.build_register(
            prepared,
            family_col="family",
            prob_col="noisy_or",
            min_probability=0.0,
            mask_ips=True,
            mapping=mapping,
        )
        csv_path = output_dir / "grc_register.csv"
        json_path = output_dir / "grc_register.json"
        export.export_register(register, csv_path)
        export.export_register(register, json_path)
        files.update({"grc_register.csv": csv_path, "grc_register.json": json_path})

        pdf_path = output_dir / "grc_report.pdf"
        report.build_report(
            prepared,
            pdf_path,
            family_col="family",
            prob_col="noisy_or",
            host_col="src_ip",
            time_col="window_start",
            min_probability=0.0,
            top_n=15,
            mask_ips=True,
            title="SentinelX provisional GRC assessment",
            source_note=(
                "Predicted incident families from SentinelX. Raw, uncalibrated scores from thresholded "
                "alert flows assigned to each incident are aggregated with noisy-OR; this is not a full-window probability, and likelihood bands and 5x5 levels are provisional."
            ),
            calibration_ece=None,
            mapping=mapping,
        )
        files["grc_report.pdf"] = pdf_path

        level_counts = {
            level: int((scored["risk_level"] == level).sum())
            for level in ("Critical", "High", "Medium", "Low")
        }
        sorted_items = sorted(items, key=lambda item: item["grc_score"], reverse=True)
        base.update(
            {
                "available": True,
                "status": "provisional",
                "package_version": importlib.metadata.version("sentinelx-grc"),
                "mapping_version": str(meta.get("version", "unknown")),
                "mapping_review": {
                    "recorded_state": review.get("state", "unknown"),
                    "reviewer": review.get("reviewer", ""),
                    "date": review.get("date", ""),
                    "note": "Review state is read from the external package metadata; SentinelX has not independently audited it.",
                },
                "items_total": len(items),
                "risk_level_counts": level_counts,
                "items_limit": ASSESSMENT_LIMIT,
                "items": sorted_items[:ASSESSMENT_LIMIT],
                "exports": ["grc_register.csv", "grc_register.json", "grc_report.pdf"],
            }
        )
    except Exception as exc:  # GRC is supplemental; do not discard a valid NIDS run.
        LOGGER.exception("GRC assessment failed for a completed NIDS run")
        base.update(
            {
                "available": False,
                "status": "error",
                "reason": f"{type(exc).__name__}: {str(exc)[:500]}",
            }
        )

    _write_json(assessment_path, base)
    files["grc_assessment.json"] = assessment_path
    return base, files
