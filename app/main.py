"""FastAPI application entry point.

Run locally:
    python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000

Or:
    python -m app.main
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import re
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app import __version__
from app.analysis import load_global_importance
from app.config import Settings, get_settings
from app.grc_view import build_grc_view
from app.model_registry import ModelBundle, ModelIntegrityError, load_bundle
from app.service import artifact_path, execute_run, list_runs, read_preview, read_report, read_run
from app.validation import UploadError

RUN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,80}$")
LOG = logging.getLogger("sentinelx.app")
MEDIA_TYPES = {
    ".csv": "text/csv; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".log": "text/plain; charset=utf-8",
    ".pdf": "application/pdf",
}


def configure_logging(settings: Settings) -> None:
    settings.logs_dir.mkdir(parents=True, exist_ok=True)
    if LOG.handlers:
        return
    LOG.setLevel(logging.INFO)
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    file_handler = logging.handlers.RotatingFileHandler(
        settings.logs_dir / "app.log", maxBytes=5_000_000, backupCount=3, encoding="utf-8"
    )
    file_handler.setFormatter(formatter)
    LOG.addHandler(file_handler)
    console = logging.StreamHandler()
    console.setFormatter(formatter)
    LOG.addHandler(console)


def _fmt_int(value) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return "—"


def _fmt_num(value, digits: int = 2) -> str:
    try:
        return f"{float(value):,.{digits}f}"
    except (TypeError, ValueError):
        return "—"


def _fmt_pct(value, digits: int = 1) -> str:
    try:
        return f"{float(value):.{digits}%}"
    except (TypeError, ValueError):
        return "—"


def _priority_class(value) -> str:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return "low"
    if score >= 80:
        return "critical"
    if score >= 65:
        return "high"
    if score >= 45:
        return "medium"
    return "low"


def _family_class(value) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(value or "unclassified").lower()).strip("-") or "unclassified"


def _jsonable(value):
    """Make FastAPI validation errors safe for JSON and HTML debug output.

    Pydantic v2 errors can carry a ``ctx`` object containing an exception
    instance (for example a ValueError from float coercion), which is not
    JSON-serializable. Preserve useful text instead of failing inside the
    error handler itself.
    """
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return repr(value)


def create_app(settings: Settings | None = None, bundle: ModelBundle | None = None) -> FastAPI:
    settings = settings or get_settings()
    settings.ensure_directories()
    configure_logging(settings)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.settings = settings
        app.state.bundle = bundle
        app.state.model_error = None
        if app.state.bundle is None:
            try:
                app.state.bundle = load_bundle(settings)
                LOG.info("Loaded frozen model bundle %s", app.state.bundle.model_sha)
            except Exception as exc:  # noqa: BLE001 - surface the error in the UI and /health
                app.state.model_error = str(exc)
                LOG.exception("Frozen model bundle could not be loaded")
        else:
            LOG.info("Using the supplied model bundle")
        LOG.info("SentinelX app %s started; runs in %s", __version__, settings.runs_dir)
        yield
        LOG.info("SentinelX app stopped")

    app = FastAPI(
        title="SentinelX",
        description="Explainable flow-based intrusion detection with incident prioritisation.",
        version=__version__,
        lifespan=lifespan,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.state.settings = settings
    app.state.bundle = bundle
    app.state.model_error = None

    templates = Jinja2Templates(directory=str(settings.templates_dir))
    templates.env.filters.update(
        {
            "fmt_int": _fmt_int,
            "fmt_num": _fmt_num,
            "fmt_pct": _fmt_pct,
            "priority_class": _priority_class,
            "family_class": _family_class,
        }
    )

    if settings.static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(settings.static_dir)), name="static")

    # ------------------------------------------------------------------ helpers
    def model_bundle(request: Request) -> ModelBundle:
        if request.app.state.bundle is None:
            detail = request.app.state.model_error or "The frozen model bundle is not available."
            raise HTTPException(status_code=503, detail=f"Model unavailable: {detail}")
        return request.app.state.bundle

    def model_info(request: Request) -> dict | None:
        if request.app.state.bundle is None:
            return None
        return request.app.state.bundle.info()

    def render_error(request: Request, status_code: int, title: str, message: str, detail: str | None = None):
        return templates.TemplateResponse(
            request,
            "error.html",
            {
                "status_code": status_code,
                "title": title,
                "message": message,
                "detail": detail,
                "model_info": model_info(request),
            },
            status_code=status_code,
        )

    # -------------------------------------------------------------------- pages
    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request):
        return templates.TemplateResponse(
            request,
            "index.html",
            {
                "model_info": model_info(request),
                "model_error": request.app.state.model_error,
                "recent_runs": list_runs(settings, limit=6),
                "demo_available": settings.demo_csv_path.is_file(),
                "max_upload_mb": settings.max_upload_mb,
                "max_rows": settings.max_rows,
                "gap_default": settings.session_gap_default,
                "app_version": __version__,
            },
        )

    @app.get("/runs", response_class=HTMLResponse)
    async def runs_page(request: Request):
        return templates.TemplateResponse(
            request,
            "runs.html",
            {
                "model_info": model_info(request),
                "runs": list_runs(settings, limit=50),
                "app_version": __version__,
            },
        )

    @app.get("/runs/{run_id}", response_class=HTMLResponse)
    async def result_page(request: Request, run_id: str):
        if not RUN_ID_RE.match(run_id):
            raise HTTPException(status_code=404, detail="Unknown run.")
        run = read_run(settings, run_id)
        report = read_report(settings, run_id)
        if run is None or report is None:
            raise HTTPException(status_code=404, detail="Run not found or its artifacts are incomplete.")
        summary = run.get("summary", {})
        preview = read_preview(settings, run_id)
        incidents = report.get("reports", [])
        explanations = {
            str(item.get("incident_id")): item.get("local_explanation") for item in incidents
        }
        charts = {
            "score_hist": summary.get("score_hist", []),
            "priority_hist": summary.get("priority_hist", []),
            "family_counts": summary.get("family_counts", {}),
            "alert_family_counts": summary.get("alert_family_counts", {}),
        }
        grc = report.get("grc") or {"status": "unavailable", "available": False}
        return templates.TemplateResponse(
            request,
            "result.html",
            {
                "model_info": model_info(request),
                "run": run,
                "summary": summary,
                "quality": run.get("quality", {}),
                "incidents": incidents,
                "preview": preview,
                "explanations": explanations,
                "charts": charts,
                "grc": grc,
                "grc_view": build_grc_view(grc, incidents),
                "global_importance": load_global_importance(settings),
                "app_version": __version__,
            },
        )

    @app.get("/runs/{run_id}/incidents/{incident_id}", response_class=HTMLResponse)
    async def incident_page(request: Request, run_id: str, incident_id: int):
        if not RUN_ID_RE.match(run_id):
            raise HTTPException(status_code=404, detail="Unknown run.")
        run = read_run(settings, run_id)
        report = read_report(settings, run_id)
        if run is None or report is None:
            raise HTTPException(status_code=404, detail="Run not found.")
        incident = next(
            (item for item in report.get("reports", []) if int(item.get("incident_id", -1)) == int(incident_id)),
            None,
        )
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found in this run's report.")
        grc = report.get("grc") or {"status": "unavailable", "available": False}
        grc_item = next(
            (
                item
                for item in grc.get("items") or []
                if int(item.get("incident_id", -1)) == int(incident_id)
            ),
            None,
        )
        return templates.TemplateResponse(
            request,
            "incident.html",
            {
                "model_info": model_info(request),
                "run": run,
                "summary": run.get("summary", {}),
                "incident": incident,
                "grc": grc,
                "grc_item": grc_item,
                "global_importance": load_global_importance(settings),
                "app_version": __version__,
            },
        )

    @app.get("/about", response_class=HTMLResponse)
    async def about_page(request: Request):
        return templates.TemplateResponse(
            request,
            "about.html",
            {"model_info": model_info(request), "app_version": __version__},
        )

    # ------------------------------------------------------------------- actions
    @app.post("/analyze")
    async def analyze(
        request: Request,
        file: UploadFile = File(...),
        clock_repair: str = Form("on"),
        gap_minutes: float = Form(10.0),
    ):
        bundle = model_bundle(request)
        if not file.filename:
            raise UploadError("missing_filename", "Choose a CSV file to analyze.")
        suffix = Path(file.filename).suffix.lower()
        if suffix not in {".csv", ".txt"}:
            raise UploadError(
                "unsupported_type",
                "Only CSV files are supported. Export the flow table as CSV (comma-separated) and try again.",
                {"filename": file.filename},
            )
        gap = float(gap_minutes)
        if gap < settings.session_gap_min or gap > settings.session_gap_max:
            raise UploadError(
                "invalid_gap",
                f"The session gap must be between {settings.session_gap_min:g} and {settings.session_gap_max:g} minutes.",
                {"gap_minutes": gap},
            )
        repair = str(clock_repair).lower() in {"on", "true", "1", "yes"}
        data = bytearray()
        while chunk := await file.read(1 << 20):
            data.extend(chunk)
            if len(data) > settings.max_upload_bytes:
                raise UploadError(
                    "file_too_large",
                    f"The file exceeds the {settings.max_upload_mb} MB limit.",
                    {"max_upload_mb": settings.max_upload_mb},
                )
        LOG.info("Analyze request: file=%s bytes=%d clock_repair=%s gap=%s", file.filename, len(data), repair, gap)
        result = execute_run(
            bytes(data),
            file.filename,
            bundle,
            settings,
            clock_repair=repair,
            gap_minutes=gap,
        )
        LOG.info(
            "Run %s finished: rows=%s alerts=%s incidents=%s total=%.2fs",
            result.artifacts.run_id,
            result.summary.get("rows"),
            result.summary.get("alerts"),
            result.summary.get("incidents"),
            result.timings.get("total_seconds", 0.0),
        )
        return RedirectResponse(url=f"/runs/{result.artifacts.run_id}", status_code=303)

    @app.get("/api/analyze", include_in_schema=False)
    async def api_analyze_get():
        raise HTTPException(status_code=405, detail="Use POST with a multipart CSV upload.")

    @app.post("/api/analyze")
    async def api_analyze(
        request: Request,
        file: UploadFile = File(...),
        clock_repair: str = Form("on"),
        gap_minutes: float = Form(10.0),
    ):
        bundle = model_bundle(request)
        if not file.filename:
            raise UploadError("missing_filename", "Choose a CSV file to analyze.")
        if Path(file.filename).suffix.lower() not in {".csv", ".txt"}:
            raise UploadError(
                "unsupported_type",
                "Only CSV files are supported. Export the flow table as CSV (comma-separated) and try again.",
                {"filename": file.filename},
            )
        gap = float(gap_minutes)
        if gap < settings.session_gap_min or gap > settings.session_gap_max:
            raise UploadError(
                "invalid_gap",
                f"The session gap must be between {settings.session_gap_min:g} and {settings.session_gap_max:g} minutes.",
            )
        repair = str(clock_repair).lower() in {"on", "true", "1", "yes"}
        data = bytearray()
        while chunk := await file.read(1 << 20):
            data.extend(chunk)
            if len(data) > settings.max_upload_bytes:
                raise UploadError("file_too_large", f"The file exceeds the {settings.max_upload_mb} MB limit.")
        result = execute_run(
            bytes(data), file.filename, bundle, settings, clock_repair=repair, gap_minutes=gap
        )
        return JSONResponse(
            {
                "run_id": result.artifacts.run_id,
                "run_url": f"/runs/{result.artifacts.run_id}",
                "summary": result.summary,
                "quality": result.prepared.quality,
                "timings": result.timings,
                "model": bundle.info(),
                "top_incidents": result.artifacts.reports.get("reports", []),
                "grc": result.artifacts.reports.get("grc", {"status": "unavailable", "available": False}),
            }
        )

    # ----------------------------------------------------------------- downloads
    @app.get("/runs/{run_id}/download/{filename}")
    async def download(request: Request, run_id: str, filename: str):
        if not RUN_ID_RE.match(run_id):
            raise HTTPException(status_code=404, detail="Unknown run.")
        if "/" in filename or "\\" in filename or ".." in filename:
            raise HTTPException(status_code=404, detail="Unknown artifact.")
        path = artifact_path(settings, run_id, filename)
        if path is None:
            raise HTTPException(status_code=404, detail="Artifact not found.")
        media_type = MEDIA_TYPES.get(path.suffix.lower(), "application/octet-stream")
        return FileResponse(path, media_type=media_type, filename=filename)

    @app.get("/demo.csv")
    async def demo(request: Request):
        if not settings.demo_csv_path.is_file():
            raise HTTPException(status_code=404, detail="Demo file not available.")
        return FileResponse(settings.demo_csv_path, media_type="text/csv; charset=utf-8", filename=settings.demo_csv_path.name)

    @app.get("/health")
    async def health(request: Request):
        loaded = request.app.state.bundle is not None
        return JSONResponse(
            {
                "status": "ok" if loaded else "degraded",
                "app_version": __version__,
                "model_loaded": loaded,
                "model_error": request.app.state.model_error,
                "model": model_info(request),
                "runs_dir": str(settings.runs_dir),
                "run_count": len(list_runs(settings, limit=1_000)),
            },
            status_code=200 if loaded else 503,
        )

    @app.get("/favicon.svg")
    async def favicon():
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
            '<rect width="32" height="32" rx="8" fill="#0b1220"/>'
            '<path d="M16 5l9 3v7c0 6-3.8 9.8-9 12-5.2-2.2-9-6-9-12V8z" fill="none" stroke="#22d3ee" stroke-width="2"/>'
            '<path d="M11 16l3 3 7-7" fill="none" stroke="#34d399" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>'
            "</svg>"
        )
        return Response(content=svg, media_type="image/svg+xml")

    # ------------------------------------------------------------------- errors
    @app.exception_handler(UploadError)
    async def upload_error_handler(request: Request, exc: UploadError):
        LOG.warning("Upload rejected (%s): %s", exc.code, exc.message)
        if request.url.path.startswith("/api/"):
            return JSONResponse(
                {"error": exc.code, "message": exc.message, "details": exc.details}, status_code=400
            )
        return render_error(
            request,
            400,
            "Upload could not be analyzed",
            exc.message,
            json.dumps(exc.details, indent=2, ensure_ascii=False) if exc.details else None,
        )

    @app.exception_handler(ModelIntegrityError)
    async def model_error_handler(request: Request, exc: ModelIntegrityError):
        LOG.exception("Model integrity error")
        return render_error(
            request,
            503,
            "Frozen model unavailable",
            "The frozen model artifacts are missing or do not match their recorded hashes.",
            str(exc),
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError):
        errors = _jsonable(exc.errors())
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": "invalid_request", "details": errors}, status_code=422)
        return render_error(
            request,
            422,
            "Invalid request",
            "A form field is missing or has an invalid value. Check the file, gap, and clock option.",
            json.dumps(errors, indent=2, ensure_ascii=False)[:2000],
        )

    @app.exception_handler(HTTPException)
    async def http_error_handler(request: Request, exc: HTTPException):
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": "http_error", "message": exc.detail}, status_code=exc.status_code)
        return render_error(request, exc.status_code, "Request failed", str(exc.detail))

    @app.exception_handler(Exception)
    async def unexpected_error_handler(request: Request, exc: Exception):
        LOG.exception("Unhandled application error")
        return render_error(
            request,
            500,
            "Unexpected error",
            "The analysis stopped before it produced a complete result. The server log has the traceback.",
            str(exc)[:1000],
        )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        if request.url.path.startswith("/static/"):
            # Revalidate local CSS/JS so a redesigned asset is never served stale
            # after a restart. The ETag still allows an inexpensive 304.
            response.headers.setdefault("Cache-Control", "no-cache")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self'; connect-src 'self'",
        )
        return response

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    current = get_settings()
    uvicorn.run("app.main:app", host=current.host, port=current.port, reload=False)
