"""Application configuration.

Every path can be overridden with an environment variable so that the app can
run from the repository, from a packaged deployment, or under test without
hard-coding this machine's layout.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path


def _env_path(name: str, default: Path) -> Path:
    return Path(os.environ.get(name, default)).resolve()


def _env_int(name: str, default: int) -> int:
    value = os.environ.get(name)
    return default if value is None or value == "" else int(value)


def _env_float(name: str, default: float) -> float:
    value = os.environ.get(name)
    return default if value is None or value == "" else float(value)


@dataclass(frozen=True)
class Settings:
    """Immutable runtime settings."""

    root: Path
    app_dir: Path
    runs_dir: Path
    assets_dir: Path
    templates_dir: Path
    static_dir: Path
    logs_dir: Path
    models_dir: Path
    advanced_reports_dir: Path
    preprocessing_reports_dir: Path
    max_upload_mb: int = 100
    max_rows: int = 100_000
    session_gap_default: float = 10.0
    session_gap_min: float = 1.0
    session_gap_max: float = 120.0
    max_flow_preview: int = 1_000
    max_incident_reports: int = 25
    explain_top_incidents: int = 10
    host: str = "127.0.0.1"
    port: int = 8000
    app_version: str = "0.1.0"
    model_feature_set: str = "C_no_session_dependent"
    extra: dict = field(default_factory=dict)

    # ------------------------------------------------------------------ paths
    @property
    def frozen_selection_path(self) -> Path:
        return self.advanced_reports_dir / "frozen_selection.json"

    @property
    def feature_contract_path(self) -> Path:
        return self.preprocessing_reports_dir / f"feature_contract_{self.model_feature_set}.json"

    @property
    def binary_model_path(self) -> Path:
        return self.models_dir / "advanced" / f"frozen_binary_{self.model_feature_set}_hist_gradient_boosting.joblib"

    @property
    def multiclass_model_path(self) -> Path:
        return self.models_dir / "advanced" / f"frozen_multiclass_{self.model_feature_set}_hist_gradient_boosting.joblib"

    @property
    def preprocessing_path(self) -> Path:
        return self.models_dir / f"preprocessing_{self.model_feature_set}.joblib"

    @property
    def demo_csv_path(self) -> Path:
        return self.assets_dir / "demo_cic_ids2017_flows.csv"

    @property
    def global_importance_path(self) -> Path:
        return self.assets_dir / "global_importance.json"

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024

    # ----------------------------------------------------------------- factory
    @classmethod
    def from_env(cls, root: Path | None = None) -> "Settings":
        root = _env_path("SENTINELX_ROOT", root or Path(__file__).resolve().parents[1])
        app_dir = _env_path("SENTINELX_APP_DIR", root / "app")
        return cls(
            root=root,
            app_dir=app_dir,
            runs_dir=_env_path("SENTINELX_APP_RUNS_DIR", app_dir / "runs"),
            assets_dir=_env_path("SENTINELX_APP_ASSETS_DIR", app_dir / "assets"),
            templates_dir=_env_path("SENTINELX_APP_TEMPLATES_DIR", app_dir / "templates"),
            static_dir=_env_path("SENTINELX_APP_STATIC_DIR", app_dir / "static"),
            logs_dir=_env_path("SENTINELX_APP_LOGS_DIR", app_dir / "logs"),
            models_dir=_env_path("SENTINELX_MODELS_DIR", root / "models"),
            advanced_reports_dir=_env_path(
                "SENTINELX_ADVANCED_REPORT_DIR", root / "reports" / "advanced_models_cic_ids2017"
            ),
            preprocessing_reports_dir=_env_path(
                "SENTINELX_PREPROCESSING_REPORT_DIR", root / "reports" / "preprocessing_cic_ids2017"
            ),
            max_upload_mb=_env_int("SENTINELX_APP_MAX_UPLOAD_MB", 100),
            max_rows=_env_int("SENTINELX_APP_MAX_ROWS", 100_000),
            session_gap_default=_env_float("SENTINELX_APP_SESSION_GAP_MIN", 10.0),
            session_gap_min=_env_float("SENTINELX_APP_SESSION_GAP_MIN_ALLOWED", 1.0),
            session_gap_max=_env_float("SENTINELX_APP_SESSION_GAP_MAX_ALLOWED", 120.0),
            max_flow_preview=_env_int("SENTINELX_APP_FLOW_PREVIEW_ROWS", 1_000),
            explain_top_incidents=_env_int("SENTINELX_APP_EXPLAIN_TOP_N", 10),
            host=os.environ.get("SENTINELX_APP_HOST", "127.0.0.1"),
            port=_env_int("SENTINELX_APP_PORT", 8000),
        )

    def ensure_directories(self) -> None:
        for directory in (self.runs_dir, self.assets_dir, self.logs_dir):
            directory.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    settings = Settings.from_env()
    settings.ensure_directories()
    return settings
