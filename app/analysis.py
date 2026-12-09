"""Incident analysis over the app's scored flows.

Reuses the tested notebook-08 helpers so the application and the research
notebooks group, score, and map incidents identically.  The only difference is
that an uploaded file has no sampling weights and no benchmark ground truth:
volumes are raw flow counts and there is no purity/recall evaluation.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from app.config import Settings
from app.inference import ScoredFlows, explain_rows
from app.model_registry import ModelBundle
from sentinelx_core.incidents.mapping import CSF_DISCLAIMER, CSF_OUTCOMES, attack_mapping_table
from sentinelx_core.incidents.scoring import priority_scores
from sentinelx_core.incidents.sessionize import sessionize, summarise_incidents


@dataclass
class IncidentResult:
    alerts: pd.DataFrame
    incidents: pd.DataFrame
    scores: pd.DataFrame
    unassigned_alerts: int
    gap_minutes: float
    explanations: dict[int, dict]


def priority_band(score: float) -> str:
    """A display band for the ranking aid; not a validated risk category."""
    if score >= 80:
        return "Critical"
    if score >= 65:
        return "High"
    if score >= 45:
        return "Medium"
    return "Low"


def _empty_incidents() -> pd.DataFrame:
    return pd.DataFrame(
        columns=[
            "incident_id",
            "src_ip",
            "pred_family",
            "start",
            "end",
            "n_flows",
            "n_dst_ips",
            "n_dst_ports",
            "mean_score",
            "max_score",
            "median_fwd_packets",
            "top_dst_port",
            "top_dst_port_share",
            "duration_min",
            "weighted_flows",
            "flows_per_min",
            "priority_score",
            "c_confidence",
            "c_severity",
            "c_volume",
            "c_persistence",
            "c_breadth",
            "mapped",
            "techniques",
            "evidence",
        ]
    )


def build_incidents(scores: pd.DataFrame, gap_minutes: float = 10.0) -> IncidentResult:
    empty_scores = scores.copy()
    empty_scores["incident_id"] = -1
    alerts = scores[scores["alert"]].copy()
    if alerts.empty:
        return IncidentResult(
            alerts=alerts,
            incidents=_empty_incidents(),
            scores=empty_scores,
            unassigned_alerts=0,
            gap_minutes=float(gap_minutes),
            explanations={},
        )

    alerts = alerts.reset_index(drop=True)
    # Notebook 08 groups on "pred_family"; for the app that is the alert family,
    # where a binary alert whose multiclass label is BENIGN becomes Unclassified.
    alerts["pred_family"] = alerts["alert_family"]
    # summarise_incidents uses the notebook-08 column name "score".
    alerts["score"] = alerts["score_binary"]
    sessionized = sessionize(
        alerts,
        key_cols=("Source IP", "pred_family"),
        ts_col="timestamp",
        gap_minutes=float(gap_minutes),
    )
    incidents = summarise_incidents(sessionized, ts_col="timestamp", truth_col=None, weight_col=None)
    if incidents.empty:
        empty_scores = scores.copy()
        empty_scores["incident_id"] = -1
        return IncidentResult(
            alerts=alerts,
            incidents=_empty_incidents(),
            scores=empty_scores,
            unassigned_alerts=int((sessionized["incident_id"] < 0).sum()),
            gap_minutes=float(gap_minutes),
            explanations={},
        )

    priority = priority_scores(incidents)
    incidents = pd.concat([incidents, priority], axis=1)
    mapping = attack_mapping_table(incidents)
    incidents = incidents.merge(mapping, on="incident_id", how="left")
    incidents = incidents.sort_values("priority_score", ascending=False, kind="stable").reset_index(drop=True)
    incidents["rank"] = np.arange(1, len(incidents) + 1, dtype="int64")
    incidents["priority_band"] = incidents["priority_score"].map(priority_band)
    incidents["top_dst_port"] = incidents["top_dst_port"].fillna(-1).astype("int64")
    incidents["n_dst_ips"] = incidents["n_dst_ips"].astype("int64")
    incidents["n_dst_ports"] = incidents["n_dst_ports"].astype("int64")
    incidents["n_flows"] = incidents["n_flows"].astype("int64")

    # Attach the incident id back to every scored flow for traceability.
    scores_out = scores.copy()
    scores_out["incident_id"] = -1
    mapping_ids = sessionized[["_row_id", "incident_id"]].drop_duplicates("_row_id")
    scores_out = scores_out.merge(mapping_ids, on="_row_id", how="left", suffixes=("", "_session"))
    scores_out["incident_id"] = scores_out["incident_id_session"].fillna(-1).astype("int64")
    scores_out = scores_out.drop(columns=["incident_id_session"])

    return IncidentResult(
        alerts=sessionized,
        incidents=incidents,
        scores=scores_out,
        unassigned_alerts=int((sessionized["incident_id"] < 0).sum()),
        gap_minutes=float(gap_minutes),
        explanations={},
    )


def attach_explanations(
    result: IncidentResult,
    scored: ScoredFlows,
    bundle: ModelBundle,
    top_n: int = 10,
) -> dict[int, dict]:
    if result.incidents.empty:
        return {}
    selected: dict[int, int] = {}
    for row in result.incidents.head(int(top_n)).itertuples():
        members = result.scores[(result.scores["incident_id"] == row.incident_id) & result.scores["alert"]]
        if members.empty:
            continue
        best = members.sort_values("score_binary", ascending=False).iloc[0]
        selected[int(row.incident_id)] = int(best["_row_id"])
    if not selected:
        return {}
    explanations = explain_rows(bundle, scored, list(dict.fromkeys(selected.values())), top_k=8)
    return {incident_id: explanations.get(row_id, {"available": False, "reason": "No explanation returned."})
            for incident_id, row_id in selected.items()}


def _json_default(value):
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating,)):
        return None if np.isnan(value) else float(value)
    if isinstance(value, (pd.Timestamp,)):
        return None if pd.isna(value) else value.isoformat(sep=" ")
    if value is pd.NaT:
        return None
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def _as_float(value) -> float | None:
    try:
        if value is None or pd.isna(value):
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def _as_int(value) -> int | None:
    try:
        if value is None or pd.isna(value):
            return None
        return int(value)
    except (TypeError, ValueError):
        return None


def _flow_rows(frame: pd.DataFrame, limit: int = 100) -> list[dict]:
    ordered = frame.sort_values(["timestamp", "csv_row"], kind="stable").head(int(limit))
    rows: list[dict] = []
    for _, row in ordered.iterrows():
        rows.append(
            {
                "row_id": int(row["_row_id"]),
                "csv_row": int(row["csv_row"]),
                "timestamp": None if pd.isna(row["timestamp"]) else pd.Timestamp(row["timestamp"]).isoformat(sep=" "),
                "src_ip": str(row["Source IP"]),
                "dst_ip": str(row["Destination IP"]),
                "dst_port": int(row["Destination Port"]) if not pd.isna(row["Destination Port"]) else -1,
                "score": round(float(row["score_binary"]), 4),
                "pred_label": str(row["pred_label"]),
                "pred_family": str(row["pred_family"]),
                "alert": bool(row["alert"]),
            }
        )
    return rows


def incident_report_dict(
    incident: pd.Series,
    result: IncidentResult,
    bundle: ModelBundle,
    settings: Settings,
    explanation: dict | None,
    clock_info: dict | None = None,
) -> dict:
    incident_id = int(incident["incident_id"])
    members = result.scores[result.scores["incident_id"] == incident_id]
    alert_members = members[members["alert"]]
    provenance = {
        "binary_model": bundle.frozen["binary"]["model"],
        "multiclass_model": bundle.frozen["multiclass"]["model"],
        "feature_set": bundle.feature_set,
        "alert_threshold": bundle.threshold,
        "operating_rule": bundle.operating_rule,
        "frozen_selection_sha256": bundle.frozen_sha,
        "binary_model_sha256": bundle.model_sha["binary"],
        "multiclass_model_sha256": bundle.model_sha["multiclass"],
        "preprocessing_sha256": bundle.model_sha["preprocessing"],
        "input_dtype": "float32",
    }
    components = {
        "confidence": _as_float(incident.get("c_confidence")),
        "severity": _as_float(incident.get("c_severity")),
        "volume": _as_float(incident.get("c_volume")),
        "persistence": _as_float(incident.get("c_persistence")),
        "breadth": _as_float(incident.get("c_breadth")),
    }
    report = {
        "incident_id": incident_id,
        "rank": _as_int(incident.get("rank")),
        "priority_score": _as_float(incident.get("priority_score")),
        "priority_band": str(incident.get("priority_band", "")),
        "priority_components": components,
        "predicted_family": str(incident.get("pred_family", "Unclassified")),
        "source_ip": str(incident.get("src_ip", "unknown")),
        "window": {
            "start": None if pd.isna(incident.get("start")) else pd.Timestamp(incident["start"]).isoformat(sep=" "),
            "end": None if pd.isna(incident.get("end")) else pd.Timestamp(incident["end"]).isoformat(sep=" "),
            "duration_min": _as_float(incident.get("duration_min")),
            "clock": "CIC-IDS2017 12-hour repair applied (assumption)"
            if (clock_info or {}).get("applied")
            else "recorded clock (no repair applied)",
            "clock_note": (clock_info or {}).get("note"),
        },
        "evidence": {
            "alerted_flows_in_upload": _as_int(incident.get("n_flows")),
            "distinct_destination_ips": _as_int(incident.get("n_dst_ips")),
            "distinct_destination_ports": _as_int(incident.get("n_dst_ports")),
            "top_destination_port": _as_int(incident.get("top_dst_port")),
            "top_destination_port_share": _as_float(incident.get("top_dst_port_share")),
            "median_forward_packets_per_flow": _as_float(incident.get("median_fwd_packets")),
            "mean_model_score": _as_float(incident.get("mean_score")),
            "max_model_score": _as_float(incident.get("max_score")),
            "flows_per_min": _as_float(incident.get("flows_per_min")),
        },
        "attack_technique_candidates": str(incident.get("techniques", "no evidence-supported mapping")),
        "technique_evidence": str(incident.get("evidence", "no evidence-supported mapping")),
        "csf_outcomes_supported": [
            {"outcome_id": row.outcome_id, "outcome_wording": row.outcome_wording, "how_sentinelx_supports_it": row.how_sentinelx_supports_it}
            for row in CSF_OUTCOMES.itertuples()
        ],
        "csf_disclaimer": CSF_DISCLAIMER,
        "model_provenance": provenance,
        "traceability": {
            "alerted_flows": int(len(alert_members)),
            "flow_row_ids": [int(v) for v in alert_members["_row_id"].head(100).tolist()],
            "csv_rows": [int(v) for v in alert_members["csv_row"].head(100).tolist()],
            "first_flows": _flow_rows(alert_members, limit=50),
        },
        "local_explanation": explanation or {"available": False, "reason": "No local explanation available."},
        "disclaimer": (
            "Priority is a ranking aid built from observable flow evidence, not a validated "
            "organizational cyber-risk score. ATT&CK technique candidates are hypotheses supported by "
            "the listed evidence, not proof of an attack. The upload is not a benchmark evaluation."
        ),
    }
    return report


def build_reports(
    result: IncidentResult,
    scored: ScoredFlows,
    bundle: ModelBundle,
    settings: Settings,
    explanations: dict[int, dict],
    quality: dict | None = None,
    report_limit: int = 25,
) -> dict:
    incidents = result.incidents.head(int(report_limit)) if not result.incidents.empty else result.incidents
    clock_info = (quality or {}).get("timestamp", {})
    reports = [
        incident_report_dict(
            row, result, bundle, settings, explanations.get(int(row["incident_id"])), clock_info=clock_info
        )
        for _, row in incidents.iterrows()
    ]
    return {
        "generated_utc": pd.Timestamp.now(tz="UTC").isoformat(timespec="seconds"),
        "run_gap_minutes": result.gap_minutes,
        "reports": reports,
        "csf_outcomes": [
            {"outcome_id": row.outcome_id, "outcome_wording": row.outcome_wording, "how_sentinelx_supports_it": row.how_sentinelx_supports_it}
            for row in CSF_OUTCOMES.itertuples()
        ],
        "csf_disclaimer": CSF_DISCLAIMER,
        "definitions": {
            "priority_score": (
                "Heuristic 0-100 ranking aid: weighted confidence (mean model score), family severity, "
                "log-scaled flow volume, incident duration, and target breadth. Not a validated cyber-risk score."
            ),
            "incident": "Alerted flows with the same source IP and predicted family separated by no more than the session gap.",
            "unclassified": "The binary model alerted but the multiclass model predicted BENIGN; severity falls back to the default.",
        },
    }


def build_summary(scores: pd.DataFrame, result: IncidentResult, quality: dict) -> dict:
    n = int(len(scores))
    alerts = scores[scores["alert"]]
    n_alerts = int(len(alerts))
    incidents = result.incidents
    score_values = scores["score_binary"].to_numpy(dtype=float)

    edges = np.linspace(0, 1, 21)
    bins = np.digitize(score_values, edges) - 1
    bins = np.clip(bins, 0, 19)
    score_hist = []
    for b in range(20):
        mask = bins == b
        score_hist.append(
            {
                "bin": f"{edges[b]:.2f}–{edges[b + 1]:.2f}",
                "total": int(mask.sum()),
                "alerts": int((mask & scores["alert"].to_numpy()).sum()),
            }
        )

    priority_hist = []
    if not incidents.empty:
        prio_edges = np.linspace(0, 100, 11)
        prio_bins = np.clip(np.digitize(incidents["priority_score"].to_numpy(), prio_edges) - 1, 0, 9)
        for b in range(10):
            priority_hist.append(
                {"bin": f"{prio_edges[b]:.0f}–{prio_edges[b + 1]:.0f}", "count": int((prio_bins == b).sum())}
            )

    family_counts = {
        str(k): int(v) for k, v in scores["pred_family"].value_counts().sort_values(ascending=False).items()
    }
    alert_family_counts = {
        str(k): int(v) for k, v in alerts["alert_family"].value_counts().sort_values(ascending=False).items()
    } if n_alerts else {}

    timestamps = scores["timestamp"].dropna()
    return {
        "rows": n,
        "alerts": n_alerts,
        "alert_rate": float(n_alerts / n) if n else 0.0,
        "incidents": int(len(incidents)),
        "unassigned_alerts": int(result.unassigned_alerts),
        "alerts_in_incidents": int(n_alerts - result.unassigned_alerts),
        "unclassified_alerts": int((alerts["alert_family"] == "Unclassified").sum()) if n_alerts else 0,
        "unclassified_alert_share": float((alerts["alert_family"] == "Unclassified").mean()) if n_alerts else 0.0,
        "duplicate_rows": int(scores["is_duplicate"].sum()),
        "score_quantiles": {
            "p50": float(np.quantile(score_values, 0.5)) if n else None,
            "p90": float(np.quantile(score_values, 0.9)) if n else None,
            "p99": float(np.quantile(score_values, 0.99)) if n else None,
        },
        "score_hist": score_hist,
        "priority_hist": priority_hist,
        "family_counts": family_counts,
        "alert_family_counts": alert_family_counts,
        "time_min": None if timestamps.empty else pd.Timestamp(timestamps.min()).isoformat(sep=" "),
        "time_max": None if timestamps.empty else pd.Timestamp(timestamps.max()).isoformat(sep=" "),
        "top_incident": None
        if incidents.empty
        else {
            "incident_id": int(incidents.iloc[0]["incident_id"]),
            "priority_score": float(incidents.iloc[0]["priority_score"]),
            "pred_family": str(incidents.iloc[0]["pred_family"]),
            "source_ip": str(incidents.iloc[0]["src_ip"]),
        },
        "quality": quality,
    }


def load_global_importance(settings: Settings) -> list[dict]:
    path: Path = settings.global_importance_path
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return []
    rows = data.get("features", data) if isinstance(data, dict) else data
    return rows if isinstance(rows, list) else []
