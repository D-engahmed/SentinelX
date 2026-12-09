"""Frozen-model registry.

The application is an *inference client* of the artifacts frozen by notebooks
04-06.  On startup it verifies the SHA-256 values recorded in
``frozen_selection.json``; a model or preprocessing file that differs from the
recorded artifact is refused rather than silently used.
"""
from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import joblib

from app.config import Settings

# Fine-grained label -> incident family.  This is the mapping used by notebook 08
# and the frozen model's class list; it is fixed with the model version.
FAMILY_OF: dict[str, str] = {
    "BENIGN": "Benign",
    "Bot": "Botnet",
    "DDoS": "DDoS",
    "DoS GoldenEye": "DoS",
    "DoS Hulk": "DoS",
    "DoS Slowhttptest": "DoS",
    "DoS slowloris": "DoS",
    "FTP-Patator": "Brute Force",
    "Heartbleed": "Heartbleed",
    "Infiltration": "Infiltration",
    "PortScan": "Reconnaissance",
    "SSH-Patator": "Brute Force",
    "Web Attack - Brute Force": "Web Attack",
    "Web Attack - Sql Injection": "Web Attack",
    "Web Attack - XSS": "Web Attack",
}

FAMILY_ORDER = [
    "Benign",
    "DDoS",
    "DoS",
    "Reconnaissance",
    "Brute Force",
    "Web Attack",
    "Botnet",
    "Infiltration",
    "Heartbleed",
    "Unclassified",
]

# The five engineered features that belong to the frozen C feature set.  They
# are recomputed from the raw sources on every request; an uploaded column with
# the same name is overwritten (and the fact is reported).
ENGINEERED_FEATURES = [
    "total_packets",
    "fwd_packet_share",
    "fwd_byte_share",
    "packet_asymmetry",
    "byte_asymmetry",
]

# The model matrix was stored as float32 (notebook 04's feature contract).  The
# frozen HistGradientBoosting bins were fitted on float32 values; feeding
# float64 values changes bin assignment for tied/rounded rows, so inference
# must cast the transformed matrix to float32 before predict_proba.  This was
# verified against test_predictions.parquet (max abs diff 0.0).
MODEL_INPUT_DTYPE = "float32"


class ModelIntegrityError(RuntimeError):
    """The frozen artifacts are missing or do not match their recorded hashes."""


@dataclass(frozen=True)
class ModelBundle:
    settings: Settings
    frozen: dict
    contract: dict
    preprocessing: object
    binary: object
    multiclass: object
    threshold: float
    operating_rule: str
    family_of: dict[str, str]
    classes: tuple[str, ...]
    families: tuple[str, ...]
    binary_path: Path
    multiclass_path: Path
    preprocessing_path: Path
    model_sha: dict[str, str]
    frozen_sha: str
    loaded_utc: str

    # ------------------------------------------------------------------ views
    @property
    def input_columns(self) -> list[str]:
        return list(self.contract["input_columns"])

    @property
    def raw_columns(self) -> list[str]:
        return [c for c in self.input_columns if c not in ENGINEERED_FEATURES]

    @property
    def output_columns(self) -> list[str]:
        return list(self.contract["output_columns"])

    @property
    def feature_set(self) -> str:
        return str(self.contract["feature_set"])

    @property
    def n_model_features(self) -> int:
        return len(self.output_columns)

    def family_for_label(self, label: str) -> str:
        try:
            return self.family_of[str(label)]
        except KeyError as exc:
            raise ModelIntegrityError(f"The frozen model produced an unknown class {label!r}.") from exc

    def info(self) -> dict:
        fb, fm = self.frozen["binary"], self.frozen["multiclass"]
        return {
            "binary_model": fb["model"],
            "multiclass_model": fm["model"],
            "feature_set": self.feature_set,
            "threshold": self.threshold,
            "operating_rule": self.operating_rule,
            "n_input_features": len(self.input_columns),
            "n_model_features": self.n_model_features,
            "classes": list(self.classes),
            "families": list(self.families),
            "binary_model_sha256": self.model_sha["binary"],
            "multiclass_model_sha256": self.model_sha["multiclass"],
            "preprocessing_sha256": self.model_sha["preprocessing"],
            "feature_contract_sha256": self.model_sha["contract"],
            "frozen_selection_sha256": self.frozen_sha,
            "frozen_selection_timestamp": self.frozen.get("created_utc"),
            "loaded_utc": self.loaded_utc,
            "binary_model_path": self.binary_path.name,
            "multiclass_model_path": self.multiclass_path.name,
            "preprocessing_path": self.preprocessing_path.name,
            "input_dtype": MODEL_INPUT_DTYPE,
        }


def sha256_file(path: Path, block: int = 1 << 23) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(block):
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_model_path(recorded: str | None, preferred: Path, models_dir: Path, subdir: str) -> Path:
    candidates = [preferred]
    if recorded:
        candidates.append(Path(recorded))
        candidates.append(models_dir / subdir / Path(recorded).name)
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    raise ModelIntegrityError(
        "Frozen model file not found. Looked for:\n  " + "\n  ".join(str(c) for c in candidates)
    )


def _read_json(path: Path, label: str) -> dict:
    if not path.is_file():
        raise ModelIntegrityError(f"{label} not found at {path}.")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ModelIntegrityError(f"{label} is not valid JSON: {exc}") from exc


def load_bundle(settings: Settings | None = None) -> ModelBundle:
    settings = settings or Settings.from_env()
    root = str(settings.root)
    if root not in sys.path:
        sys.path.insert(0, root)

    frozen_path = settings.frozen_selection_path
    frozen = _read_json(frozen_path, "frozen_selection.json")
    contract_path = settings.feature_contract_path
    contract = _read_json(contract_path, "feature contract")

    if contract.get("feature_set") != frozen["binary"].get("feature_set"):
        raise ModelIntegrityError("The feature contract and the frozen binary model disagree on the feature set.")
    if contract.get("feature_set") != settings.model_feature_set:
        raise ModelIntegrityError(
            f"Expected feature set {settings.model_feature_set!r}, found {contract.get('feature_set')!r}."
        )

    binary_path = _resolve_model_path(
        frozen["binary"].get("model_path"), settings.binary_model_path, settings.models_dir, "advanced"
    )
    multiclass_path = _resolve_model_path(
        frozen["multiclass"].get("model_path"), settings.multiclass_model_path, settings.models_dir, "advanced"
    )
    preprocessing_path = _resolve_model_path(
        frozen["binary"].get("preprocessing_path"), settings.preprocessing_path, settings.models_dir, ""
    )

    model_sha = {
        "binary": sha256_file(binary_path),
        "multiclass": sha256_file(multiclass_path),
        "preprocessing": sha256_file(preprocessing_path),
        "contract": sha256_file(contract_path),
    }
    expected = {
        "binary": frozen["binary"]["model_sha256"],
        "multiclass": frozen["multiclass"]["model_sha256"],
        "preprocessing": frozen["binary"]["preprocessing_sha256"],
        "contract": frozen["binary"]["feature_contract_sha256"],
    }
    mismatches = {name: (expected[name], model_sha[name]) for name in expected if expected[name] != model_sha[name]}
    if mismatches:
        detail = "; ".join(f"{name}: recorded {a[:12]}…, found {b[:12]}…" for name, (a, b) in mismatches.items())
        raise ModelIntegrityError(f"Frozen artifacts do not match their recorded SHA-256 values ({detail}).")

    # The multiclass model records the same preprocessing and contract; check it too.
    if frozen["multiclass"]["preprocessing_sha256"] != model_sha["preprocessing"]:
        raise ModelIntegrityError("The multiclass model records a different preprocessing artifact.")
    if frozen["multiclass"]["feature_contract_sha256"] != model_sha["contract"]:
        raise ModelIntegrityError("The multiclass model records a different feature contract.")

    try:
        preprocessing = joblib.load(preprocessing_path)
        binary = joblib.load(binary_path)
        multiclass = joblib.load(multiclass_path)
    except Exception as exc:  # pragma: no cover - environment-specific unpickle failure
        raise ModelIntegrityError(f"Could not load a frozen artifact: {exc}") from exc

    output_columns = list(contract["output_columns"])
    if getattr(binary, "n_features_in_", None) != len(output_columns):
        raise ModelIntegrityError("The binary model's input width does not match the feature contract.")
    if getattr(multiclass, "n_features_in_", None) != len(output_columns):
        raise ModelIntegrityError("The multiclass model's input width does not match the feature contract.")
    if list(getattr(binary, "feature_names_in_", [])) != output_columns:
        raise ModelIntegrityError("The binary model's feature names do not match the feature contract.")
    if list(getattr(multiclass, "feature_names_in_", [])) != output_columns:
        raise ModelIntegrityError("The multiclass model's feature names do not match the feature contract.")

    classes = tuple(str(c) for c in multiclass.classes_)
    recorded_classes = tuple(str(c) for c in frozen["multiclass"].get("classes", []))
    if recorded_classes and set(classes) != set(recorded_classes):
        raise ModelIntegrityError("The multiclass model's classes differ from frozen_selection.json.")
    unknown = sorted(set(classes) - set(FAMILY_OF))
    if unknown:
        raise ModelIntegrityError(f"No incident-family mapping for model classes: {unknown}.")

    families = tuple(f for f in FAMILY_ORDER if f in set(FAMILY_OF.values()) or f == "Unclassified")
    if len(output_columns) != len(contract["output_columns"]):
        raise ModelIntegrityError("The feature contract has duplicate output columns.")

    loaded_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return ModelBundle(
        settings=settings,
        frozen=frozen,
        contract=contract,
        preprocessing=preprocessing,
        binary=binary,
        multiclass=multiclass,
        threshold=float(frozen["binary"]["operating_threshold"]),
        operating_rule=str(frozen["binary"].get("operating_rule", "val_max_f1")),
        family_of=dict(FAMILY_OF),
        classes=classes,
        families=families,
        binary_path=binary_path,
        multiclass_path=multiclass_path,
        preprocessing_path=preprocessing_path,
        model_sha=model_sha,
        frozen_sha=sha256_file(frozen_path),
        loaded_utc=loaded_utc,
    )


@lru_cache(maxsize=1)
def get_bundle(settings: Settings | None = None) -> ModelBundle:
    return load_bundle(settings)


def reset_bundle() -> None:
    """Drop the cached bundle (tests and explicit reloads)."""
    get_bundle.cache_clear()
