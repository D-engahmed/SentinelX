"""Application service layer: one function per analysis run."""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from app.analysis import build_incidents, build_summary
from app.config import Settings
from app.grc_view import load_grc_status
from app.inference import score_flows
from app.model_registry import ModelBundle
from app.reporting import RunArtifacts, write_artifacts
from app.validation import PreparedUpload, prepare_upload


@dataclass(frozen=True)
class RunResult:
    artifacts: RunArtifacts
    prepared: PreparedUpload
    summary: dict
    timings: dict


def new_run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)


def execute_run(
    data: bytes,
    filename: str,
    bundle: ModelBundle,
    settings: Settings,
    *,
    clock_repair: bool = True,
    gap_minutes: float = 10.0,
) -> RunResult:
    started = time.perf_counter()
    prepared = prepare_upload(
        data,
        filename,
        bundle,
        max_rows=settings.max_rows,
        max_upload_bytes=settings.max_upload_bytes,
        clock_repair=clock_repair,
    )
    t_validation = time.perf_counter()

    scored = score_flows(prepared.flows, bundle)
    t_scoring = time.perf_counter()

    result = build_incidents(scored.scores, gap_minutes=float(gap_minutes))
    summary = build_summary(result.scores, result, prepared.quality)
    t_incidents = time.perf_counter()

    timings = {
        "validation_seconds": round(t_validation - started, 3),
        "scoring_seconds": round(t_scoring - t_validation, 3),
        "incident_seconds": round(t_incidents - t_scoring, 3),
    }
    run_id = new_run_id()
    artifacts = write_artifacts(
        settings=settings,
        run_id=run_id,
        prepared=prepared,
        scored=scored,
        result=result,
        summary=summary,
        model_info=bundle.info(),
        bundle=bundle,
        timings=timings,
        gap_minutes=float(gap_minutes),
        clock_requested=bool(clock_repair),
    )
    timings["total_seconds"] = round(time.perf_counter() - started, 3)
    return RunResult(artifacts=artifacts, prepared=prepared, summary=summary, timings=timings)


def list_runs(settings: Settings, limit: int = 25) -> list[dict]:
    if not settings.runs_dir.is_dir():
        return []
    runs: list[dict] = []
    for run_dir in settings.runs_dir.iterdir():
        if not run_dir.is_dir():
            continue
        run_json = run_dir / "run.json"
        if not run_json.is_file():
            continue
        try:
            import json

            meta = json.loads(run_json.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        summary = meta.get("summary", {})
        runs.append(
            {
                "run_id": meta.get("run_id", run_dir.name),
                "generated_utc": meta.get("generated_utc"),
                "filename": meta.get("input", {}).get("filename", "—"),
                "rows": summary.get("rows", 0),
                "alerts": summary.get("alerts", 0),
                "incidents": summary.get("incidents", 0),
                "top_priority": (summary.get("top_incident") or {}).get("priority_score"),
                "top_family": (summary.get("top_incident") or {}).get("pred_family"),
                "gap_minutes": meta.get("settings", {}).get("session_gap_minutes"),
                "grc": load_grc_status(run_dir),
                "path": run_dir,
            }
        )
    runs.sort(key=lambda item: item.get("generated_utc") or "", reverse=True)
    return runs[: int(limit)]


def read_run(settings: Settings, run_id: str) -> dict | None:
    import json

    run_dir = (settings.runs_dir / run_id).resolve()
    if run_dir.parent != settings.runs_dir.resolve() or not run_dir.is_dir():
        return None
    run_json = run_dir / "run.json"
    if not run_json.is_file():
        return None
    try:
        meta = json.loads(run_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    meta["_run_dir"] = str(run_dir)
    return meta


def read_report(settings: Settings, run_id: str) -> dict | None:
    import json

    path = settings.runs_dir / run_id / "report.json"
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def read_preview(settings: Settings, run_id: str) -> list[dict]:
    import json

    path = settings.runs_dir / run_id / "flows_preview.json"
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def artifact_path(settings: Settings, run_id: str, filename: str) -> Path | None:
    from app.reporting import DOWNLOAD_WHITELIST, GRC_DOWNLOAD_WHITELIST

    if filename not in DOWNLOAD_WHITELIST | GRC_DOWNLOAD_WHITELIST:
        return None
    run_dir = (settings.runs_dir / run_id).resolve()
    if run_dir.parent != settings.runs_dir.resolve():
        return None
    path = run_dir / filename
    return path if path.is_file() else None
