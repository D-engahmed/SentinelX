"""Run artifacts: per-flow CSV, incident CSV, structured JSON, Markdown report, manifest."""
from __future__ import annotations

import hashlib
import json
import math
import platform
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from app.analysis import IncidentResult, build_reports
from app.config import Settings
from app.inference import FAMILY_COLUMN_PREFIX, ScoredFlows
from app.model_registry import ModelBundle
from app.validation import PreparedUpload

FLOW_ARTIFACT_COLUMNS = [
    "row_id",
    "csv_row",
    "timestamp",
    "src_ip",
    "dst_ip",
    "dst_port",
    "score",
    "pred_label",
    "pred_family",
    "alert_family",
    "alert",
    "incident_id",
]

INCIDENT_ARTIFACT_COLUMNS = [
    "rank",
    "incident_id",
    "priority_score",
    "priority_band",
    "pred_family",
    "src_ip",
    "start",
    "end",
    "duration_min",
    "n_flows",
    "n_dst_ips",
    "n_dst_ports",
    "top_dst_port",
    "top_dst_port_share",
    "mean_score",
    "max_score",
    "flows_per_min",
    "c_confidence",
    "c_severity",
    "c_volume",
    "c_persistence",
    "c_breadth",
    "mapped",
    "techniques",
    "evidence",
]

DOWNLOAD_WHITELIST = {
    "flows.csv",
    "incidents.csv",
    "rejected.csv",
    "quality.json",
    "run.json",
    "report.json",
    "report.md",
    "manifest.json",
    "processing.log",
    "flows_preview.json",
    "grc_assessment.json",
}

GRC_DOWNLOAD_WHITELIST = {"grc_register.csv", "grc_register.json", "grc_report.pdf"}


@dataclass(frozen=True)
class RunArtifacts:
    run_id: str
    run_dir: Path
    files: dict[str, Path]
    summary: dict
    reports: dict


def sha256_file(path: Path, block: int = 1 << 23) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(block):
            digest.update(chunk)
    return digest.hexdigest()


def _clean(value: Any) -> Any:
    """Recursively make a structure safe for strict JSON (no NaN/Inf, no numpy types)."""
    if isinstance(value, dict):
        return {str(k): _clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value]
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating, float)):
        number = float(value)
        return None if not math.isfinite(number) else number
    if isinstance(value, (np.bool_, bool)):
        return bool(value)
    if isinstance(value, (pd.Timestamp, datetime)):
        if pd.isna(value):
            return None
        return value.isoformat(sep=" ")
    if value is pd.NaT:
        return None
    if isinstance(value, Path):
        return str(value)
    return value


def write_json(path: Path, payload: Any) -> None:
    path.write_text(json.dumps(_clean(payload), indent=2, ensure_ascii=False, allow_nan=False), encoding="utf-8")


def _flow_frame(scores: pd.DataFrame) -> pd.DataFrame:
    frame = pd.DataFrame(
        {
            "row_id": scores["_row_id"],
            "csv_row": scores["csv_row"],
            "timestamp": scores["timestamp"],
            "src_ip": scores["Source IP"],
            "dst_ip": scores["Destination IP"],
            "dst_port": scores["Destination Port"],
            "score": scores["score_binary"].round(6),
            "pred_label": scores["pred_label"],
            "pred_family": scores["pred_family"],
            "alert_family": scores["alert_family"],
            "alert": scores["alert"],
            "incident_id": scores["incident_id"],
        }
    )
    for column in [c for c in scores.columns if c.startswith(FAMILY_COLUMN_PREFIX)]:
        frame[column] = scores[column].round(6)
    return frame


def _incident_frame(incidents: pd.DataFrame) -> pd.DataFrame:
    if incidents.empty:
        return pd.DataFrame(columns=INCIDENT_ARTIFACT_COLUMNS)
    present = [c for c in INCIDENT_ARTIFACT_COLUMNS if c in incidents.columns]
    return incidents[present].copy()


def _flow_preview(scores: pd.DataFrame, limit: int = 1_000) -> list[dict]:
    alerts = scores[scores["alert"]].sort_values("score_binary", ascending=False)
    others = scores[~scores["alert"]].sort_values("score_binary", ascending=False)
    take_alerts = alerts.head(max(int(limit * 0.8), 1))
    remaining = max(int(limit) - len(take_alerts), 0)
    take_others = others.head(remaining)
    # Select by index rather than concatenating: concatenating an empty alert
    # frame with a populated one converts datetime columns through a generic
    # NumPy timedelta path (and is unnecessary here).
    selected = take_alerts.index.union(take_others.index)
    frame = scores.loc[selected].sort_values(["timestamp", "csv_row"], kind="stable")
    rows: list[dict] = []
    for _, row in frame.iterrows():
        family_probabilities = {
            column.removeprefix(FAMILY_COLUMN_PREFIX): round(float(row[column]), 4)
            for column in frame.columns
            if column.startswith(FAMILY_COLUMN_PREFIX)
        }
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
                "alert_family": str(row["alert_family"]),
                "alert": bool(row["alert"]),
                "incident_id": int(row["incident_id"]),
                "is_duplicate": bool(row["is_duplicate"]),
                "family_probabilities": family_probabilities,
            }
        )
    return rows


def _format_number(value, digits: int = 2) -> str:
    if value is None or (isinstance(value, float) and not math.isfinite(value)):
        return "—"
    try:
        return f"{float(value):,.{digits}f}"
    except (TypeError, ValueError):
        return str(value)


def _md_report(
    run_meta: dict,
    summary: dict,
    quality: dict,
    reports: dict,
    model_info: dict,
) -> str:
    top = reports.get("reports", [])
    lines = [
        "# SentinelX analyst report",
        "",
        f"Generated {run_meta['generated_utc']} · run `{run_meta['run_id']}` · file `{run_meta['input']['filename']}`",
        "",
        "> Priority is a ranking aid built from observable flow evidence, not a validated organizational cyber-risk score. "
        "ATT&CK technique candidates are hypotheses supported by the listed evidence. NIST CSF outcomes are capability "
        "statements, not compliance claims. This is an analysis of an uploaded file, not a benchmark evaluation.",
        "",
        "## Run summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Rows analyzed | {summary['rows']:,} |",
        f"| Alerts at frozen threshold | {summary['alerts']:,} ({summary['alert_rate']:.2%}) |",
        f"| Incidents | {summary['incidents']:,} |",
        f"| Alerts without a timestamp (ungrouped) | {summary['unassigned_alerts']:,} |",
        f"| Binary/label disagreement (Unclassified alerts) | {summary['unclassified_alerts']:,} ({summary['unclassified_alert_share']:.1%}) |",
        f"| Time range | {summary.get('time_min') or '—'} to {summary.get('time_max') or '—'} |",
        "",
        "## Model card",
        "",
        "| Item | Value |",
        "|---|---|",
        f"| Input SHA-256 | `{run_meta['input']['sha256']}` |",
        f"| Binary model | `{model_info['binary_model']}` |",
        f"| Multiclass model | `{model_info['multiclass_model']}` |",
        f"| Feature set | `{model_info['feature_set']}` |",
        f"| Alert threshold | {model_info['threshold']:.6f} ({model_info['operating_rule']}, chosen on validation) |",
        f"| Frozen selection SHA-256 | `{model_info['frozen_selection_sha256']}` |",
        f"| Binary model SHA-256 | `{model_info['binary_model_sha256']}` |",
        f"| Preprocessing SHA-256 | `{model_info['preprocessing_sha256']}` |",
        f"| Session gap | {reports['run_gap_minutes']:.1f} min |",
        "",
        "## Data quality",
        "",
        f"- Input rows: **{quality['input_rows']:,}**; accepted: **{quality['accepted_rows']:,}**; rejected: **{quality['rejected_rows']:,}** "
        f"(blank records {quality['rejected']['blank_record']:,}, no feature values {quality['rejected']['no_feature_values']:,}).",
        f"- Duplicate feature rows kept and flagged: **{quality['duplicate_feature_rows']:,}**.",
        f"- Missing feature cells imputed by the frozen pipeline: **{quality['missing_value_cells']:,}**.",
        f"- Timestamp parsing: **{quality['timestamp']['parsed']:,}** parsed via `{quality['timestamp']['method']}`, "
        f"**{quality['timestamp']['failed']:,}** failed. Clock repair: {'applied' if quality['timestamp']['applied'] else 'not applied'} "
        f"({quality['timestamp']['note']}).",
        "",
    ]
    if quality.get("warnings"):
        lines += ["### Warnings", ""] + [f"- {warning}" for warning in quality["warnings"]] + [""]

    lines += ["## Top incidents", ""]
    if not top:
        lines += ["No alerts were produced at the frozen threshold. There are no incidents to report.", ""]
    for report in top:
        lines += [
            f"### Incident {report['incident_id']} — {report['predicted_family']} from {report['source_ip']}",
            "",
            f"- **Priority:** {report['priority_score']:.1f} ({report['priority_band']})",
            f"- **Window:** {report['window']['start']} to {report['window']['end']} ({_format_number(report['window']['duration_min'], 1)} min)",
            f"- **Evidence:** {report['evidence']['alerted_flows_in_upload']:,} alerted flows; "
            f"{report['evidence']['distinct_destination_ips']:,} destination IPs; "
            f"{report['evidence']['distinct_destination_ports']:,} destination ports; "
            f"top port {report['evidence']['top_destination_port']} "
            f"({_format_number(report['evidence']['top_destination_port_share'] * 100 if report['evidence']['top_destination_port_share'] is not None else None, 1)}%); "
            f"mean score {_format_number(report['evidence']['mean_model_score'], 4)}.",
            f"- **Priority components:** confidence {_format_number(report['priority_components']['confidence'], 3)}, "
            f"severity {_format_number(report['priority_components']['severity'], 3)}, "
            f"volume {_format_number(report['priority_components']['volume'], 3)}, "
            f"persistence {_format_number(report['priority_components']['persistence'], 3)}, "
            f"breadth {_format_number(report['priority_components']['breadth'], 3)}.",
            f"- **ATT&CK candidates:** {report['attack_technique_candidates']}",
            f"- **Technique evidence:** {report['technique_evidence']}",
            f"- **Traceability:** flow row ids `{', '.join(str(v) for v in report['traceability']['flow_row_ids'][:12])}`"
            + ("…" if len(report['traceability']['flow_row_ids']) > 12 else "")
            + f" (CSV rows `{', '.join(str(v) for v in report['traceability']['csv_rows'][:12])}`"
            + ("…" if len(report['traceability']['csv_rows']) > 12 else "")
            + ").",
            "",
        ]
        explanation = report.get("local_explanation", {})
        if explanation.get("available"):
            top_features = explanation["top_contributions"][:5]
            lines += [
                "**Local model explanation (SHAP, top 5):** "
                + "; ".join(
                    f"`{item['feature']}` {item['contribution']:+.4f}" for item in top_features
                ),
                "",
                "_SHAP contributions are additive in the model's log-odds (margin) space; the score is the "
                "predicted probability. This describes the model's arithmetic, not malicious intent._",
                "",
            ]

    lines += [
        "## NIST CSF 2.0 supported outcomes",
        "",
        "These are capability statements for a flow-based detection component. They do not imply compliance, certification, or complete control coverage.",
        "",
        "| Outcome | Wording | How SentinelX supports it |",
        "|---|---|---|",
    ]
    for outcome in reports.get("csf_outcomes", []):
        lines.append(
            f"| {outcome['outcome_id']} | {outcome['outcome_wording']} | {outcome['how_sentinelx_supports_it']} |"
        )
    lines += [
        "",
        "## Artifacts",
        "",
        "- `flows.csv` — per-flow scores, labels, family probabilities, and incident ids.",
        "- `incidents.csv` — the ranked incident table with priority components and evidence.",
        "- `rejected.csv` — rejected rows and reasons (no silent deletion).",
        "- `quality.json` — full data-quality report.",
        "- `report.json` — structured incident reports, including local explanations and traceability.",
        "- `manifest.json` — SHA-256 hashes of every artifact and the model version used.",
        "",
        "## Limits",
        "",
        "- The upload is not a benchmark: there is no ground truth, so purity, recall, and calibration are not evaluated here.",
        "- Incident volume and rates are raw counts in the uploaded rows. If the file is a sample, they are not operational volumes.",
        "- The priority score, severity table, ATT&CK predicates, and session gap are heuristics. They are not validated constants and do not include asset criticality, exposure, or business impact.",
        "- The CIC-IDS2017 12-hour clock repair is an evidence-supported assumption, not a verified capture schedule.",
        "",
    ]
    return "\n".join(lines)


def write_artifacts(
    settings: Settings,
    run_id: str,
    prepared: PreparedUpload,
    scored: ScoredFlows,
    result: IncidentResult,
    summary: dict,
    model_info: dict,
    bundle: ModelBundle,
    timings: dict,
    gap_minutes: float,
    clock_requested: bool,
) -> RunArtifacts:
    run_dir = settings.runs_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    files: dict[str, Path] = {}

    flows = _flow_frame(result.scores)
    flows_path = run_dir / "flows.csv"
    flows.to_csv(flows_path, index=False, na_rep="")
    files["flows.csv"] = flows_path

    incidents = _incident_frame(result.incidents)
    incidents_path = run_dir / "incidents.csv"
    incidents.to_csv(incidents_path, index=False, na_rep="")
    files["incidents.csv"] = incidents_path

    rejected_path = run_dir / "rejected.csv"
    prepared.rejected.to_csv(rejected_path, index=False)
    files["rejected.csv"] = rejected_path

    quality_path = run_dir / "quality.json"
    write_json(quality_path, prepared.quality)
    files["quality.json"] = quality_path

    preview_path = run_dir / "flows_preview.json"
    write_json(preview_path, _flow_preview(result.scores, settings.max_flow_preview))
    files["flows_preview.json"] = preview_path

    from app.grc_integration import write_grc_artifacts

    grc_assessment, grc_files = write_grc_artifacts(result.incidents, result.scores, run_dir)
    files.update(grc_files)

    generated = datetime.now(timezone.utc).isoformat(timespec="seconds")
    run_meta = {
        "run_id": run_id,
        "generated_utc": generated,
        "app_version": settings.app_version,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "input": {
            "filename": prepared.filename,
            "bytes": prepared.n_bytes,
            "sha256": prepared.input_sha256,
            "label_columns_ignored": prepared.label_present,
        },
        "settings": {
            "session_gap_minutes": gap_minutes,
            "clock_repair_requested": clock_requested,
            "clock_repair_applied": prepared.quality["timestamp"]["applied"],
            "max_rows": settings.max_rows,
            "max_upload_mb": settings.max_upload_mb,
        },
        "model": model_info,
        "summary": summary,
        "quality": prepared.quality,
        "timings": timings,
        "grc": grc_assessment,
        "row_accounting": {
            "input_rows": prepared.quality["input_rows"],
            "accepted_rows": prepared.quality["accepted_rows"],
            "rejected_rows": prepared.quality["rejected_rows"],
            "alerts": summary["alerts"],
            "incidents": summary["incidents"],
            "unassigned_alerts": summary["unassigned_alerts"],
            "accounting_ok": prepared.quality["row_accounting_ok"],
        },
    }
    run_path = run_dir / "run.json"
    write_json(run_path, run_meta)
    files["run.json"] = run_path

    explanations = attach_explanations_for_reports(result, scored, bundle, settings)
    reports = build_reports(
        result,
        scored,
        bundle,
        settings,
        explanations,
        quality=prepared.quality,
        report_limit=settings.max_incident_reports,
    )
    reports["run"] = run_meta
    reports["summary"] = summary
    reports["model_info"] = model_info
    reports["quality"] = prepared.quality
    reports["grc"] = grc_assessment
    report_path = run_dir / "report.json"
    write_json(report_path, reports)
    files["report.json"] = report_path

    report_md = _md_report(run_meta, summary, prepared.quality, reports, model_info)
    md_path = run_dir / "report.md"
    md_path.write_text(report_md, encoding="utf-8")
    files["report.md"] = md_path

    log_lines = [
        f"run_id={run_id}",
        f"generated_utc={generated}",
        f"filename={prepared.filename}",
        f"bytes={prepared.n_bytes}",
        f"input_sha256={prepared.input_sha256}",
        f"input_rows={prepared.quality['input_rows']}",
        f"accepted_rows={prepared.quality['accepted_rows']}",
        f"rejected_rows={prepared.quality['rejected_rows']}",
        f"alerts={summary['alerts']}",
        f"incidents={summary['incidents']}",
        f"unassigned_alerts={summary['unassigned_alerts']}",
        f"session_gap_minutes={gap_minutes}",
        f"clock_repair_requested={clock_requested}",
        f"clock_repair_applied={prepared.quality['timestamp']['applied']}",
        f"model_feature_set={model_info['feature_set']}",
        f"alert_threshold={model_info['threshold']}",
        "timings=" + json.dumps(_clean(timings), sort_keys=True),
        "warnings=" + json.dumps(_clean(prepared.quality.get("warnings", [])), ensure_ascii=False),
    ]
    log_path = run_dir / "processing.log"
    log_path.write_text("\n".join(log_lines) + "\n", encoding="utf-8")
    files["processing.log"] = log_path

    manifest = {
        "run_id": run_id,
        "generated_utc": generated,
        "model": model_info,
        "artifacts": {
            name: {"sha256": sha256_file(path), "bytes": path.stat().st_size}
            for name, path in files.items()
            if name != "manifest.json"
        },
    }
    manifest_path = run_dir / "manifest.json"
    write_json(manifest_path, manifest)
    files["manifest.json"] = manifest_path

    return RunArtifacts(run_id=run_id, run_dir=run_dir, files=files, summary=summary, reports=reports)


def attach_explanations_for_reports(
    result: IncidentResult,
    scored: ScoredFlows,
    bundle: ModelBundle,
    settings: Settings,
) -> dict[int, dict]:
    from app.analysis import attach_explanations

    return attach_explanations(result, scored, bundle, top_n=settings.explain_top_incidents)
