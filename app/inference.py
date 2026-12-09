"""Inference against the frozen artifacts.

Input contract, in order:
  uploaded raw columns (51) -> five engineered features -> feature-contract order
  -> frozen preprocessing pipeline -> float32 matrix -> frozen binary/multiclass models.

The float32 cast is not cosmetic: the frozen HistGradientBoosting bins were
fitted and evaluated on float32 matrices.  With float64 inputs the same rows can
land in adjacent bins, which changed 7% of test predictions; casting to float32
reproduces notebook 07 exactly.
"""
from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
import pandas as pd

from app.model_registry import ENGINEERED_FEATURES, MODEL_INPUT_DTYPE, ModelBundle
from sentinelx_core.features.flow_features import engineer_features

FAMILY_COLUMN_PREFIX = "proba_"


@dataclass
class ScoredFlows:
    scores: pd.DataFrame
    X_input: pd.DataFrame
    Z: np.ndarray
    feature_names: list[str]
    class_probabilities: pd.DataFrame
    binary_positive_index: int
    timings: dict = field(default_factory=dict)


def _positive_index(classes) -> int:
    for idx, label in enumerate(classes):
        if str(label) in {"1", "1.0", "True", "true"} or label is True or label == 1:
            return idx
    if len(classes) == 2:
        return 1
    raise RuntimeError(f"Cannot identify the attack class in binary model classes {list(classes)!r}.")


def score_flows(flows: pd.DataFrame, bundle: ModelBundle) -> ScoredFlows:
    """Score prepared flows and return per-flow evidence plus the matrix used for explanations."""
    import time

    started = time.perf_counter()
    raw = flows[bundle.raw_columns].astype("float64")
    engineered = engineer_features(raw)
    missing_engineered = [f for f in ENGINEERED_FEATURES if f not in engineered.values.columns]
    if missing_engineered:
        raise RuntimeError(
            "The frozen feature set needs engineered features that could not be built: " + ", ".join(missing_engineered)
        )

    x_input = raw.copy()
    for feature in ENGINEERED_FEATURES:
        x_input[feature] = engineered.values[feature].to_numpy(dtype="float64")
    x_input = x_input[bundle.input_columns]

    transformed = bundle.preprocessing.transform(x_input)
    transformed_columns = list(transformed.columns) if hasattr(transformed, "columns") else []
    if transformed_columns and transformed_columns != bundle.output_columns:
        raise RuntimeError(
            "The preprocessing output does not match the frozen feature contract; refusing to score. "
            f"Expected {len(bundle.output_columns)} columns, got {len(transformed_columns)}."
        )
    Z = np.asarray(transformed, dtype=MODEL_INPUT_DTYPE)
    if Z.shape[1] != bundle.n_model_features:
        raise RuntimeError(f"Model matrix has {Z.shape[1]} features; the frozen contract expects {bundle.n_model_features}.")

    # Preserve the frozen feature names to match how the artifacts were fitted
    # and evaluated; the matrix remains float32.
    model_input = pd.DataFrame(Z, columns=bundle.output_columns, copy=False)
    binary_proba = bundle.binary.predict_proba(model_input)
    positive = _positive_index(bundle.binary.classes_)
    score = binary_proba[:, positive].astype("float64")
    if not np.isfinite(score).all() or score.min() < 0 or score.max() > 1:
        raise RuntimeError("The binary model produced a score outside [0, 1].")

    class_proba = bundle.multiclass.predict_proba(model_input).astype("float64")
    classes = [str(c) for c in bundle.multiclass.classes_]
    predicted_label = np.asarray(classes, dtype=object)[class_proba.argmax(axis=1)]

    family_of = bundle.family_of
    family_columns = [f for f in bundle.families if f != "Unclassified"]
    family_probabilities: dict[str, np.ndarray] = {}
    for family in family_columns:
        indexes = [i for i, label in enumerate(classes) if family_of[label] == family]
        family_probabilities[family] = class_proba[:, indexes].sum(axis=1) if indexes else np.zeros(len(classes))
    family_frame = pd.DataFrame(
        {f"{FAMILY_COLUMN_PREFIX}{family}": values for family, values in family_probabilities.items()}, index=flows.index
    )
    predicted_family = np.array([family_of[label] for label in predicted_label], dtype=object)
    alert_family = np.where(predicted_family == "Benign", "Unclassified", predicted_family)
    alert = score >= float(bundle.threshold)

    scores = pd.DataFrame(
        {
            "_row_id": flows["_row_id"].to_numpy(),
            "csv_row": flows["csv_row"].to_numpy(),
            "timestamp": flows["timestamp"].to_numpy(),
            "Source IP": flows["Source IP"].to_numpy(),
            "Destination IP": flows["Destination IP"].to_numpy(),
            "Destination Port": flows["Destination Port"].to_numpy(),
            "Total Fwd Packets": flows["Total Fwd Packets"].to_numpy(),
            "score_binary": score,
            "pred_label": predicted_label,
            "pred_family": predicted_family,
            "alert_family": alert_family,
            "alert": alert,
            "top_family": family_frame.idxmax(axis=1).str.removeprefix(FAMILY_COLUMN_PREFIX).to_numpy(),
            "family_confidence": family_frame.max(axis=1).to_numpy(),
            "is_duplicate": flows["is_duplicate"].to_numpy(),
        },
        index=flows.index,
    )
    scores = pd.concat([scores, family_frame], axis=1)

    class_probability_frame = pd.DataFrame(class_proba, columns=classes, index=flows.index)
    timings = {
        "score_seconds": round(time.perf_counter() - started, 3),
        "rows": int(len(flows)),
        "model_input_dtype": MODEL_INPUT_DTYPE,
    }
    return ScoredFlows(
        scores=scores,
        X_input=x_input,
        Z=Z,
        feature_names=list(bundle.output_columns),
        class_probabilities=class_probability_frame,
        binary_positive_index=positive,
        timings=timings,
    )


# --------------------------------------------------------------------- explanations
def _normalise_shap_values(values, n_rows: int) -> np.ndarray:
    if isinstance(values, list):
        values = values[1] if len(values) == 2 else values[0]
    array = np.asarray(values)
    if array.ndim == 3:
        array = array[:, :, 1] if array.shape[2] == 2 else array[:, :, 0]
    if array.ndim == 1:
        array = array.reshape(n_rows, -1)
    if array.shape[0] != n_rows:
        raise RuntimeError(f"SHAP returned {array.shape[0]} rows for {n_rows} explained rows.")
    return array


def _base_value(explainer) -> float:
    base = explainer.expected_value
    if isinstance(base, (list, tuple, np.ndarray)):
        base = np.asarray(base).ravel()
        return float(base[-1]) if len(base) else 0.0
    return float(base)


def _sigmoid(value: float) -> float:
    clipped = float(np.clip(value, -60.0, 60.0))
    return float(1.0 / (1.0 + np.exp(-clipped)))


def explain_rows(
    bundle: ModelBundle,
    scored: ScoredFlows,
    rows: list[int],
    *,
    top_k: int = 8,
) -> dict[int, dict]:
    """Exact tree SHAP for selected row positions.

    Returns ``{row_position: explanation}``.  Explanations describe the model's
    arithmetic (which features pushed the score up or down); they are not
    evidence of intent or causation.
    """
    if not rows:
        return {}
    rows = [int(r) for r in rows]
    try:
        import shap
    except Exception as exc:  # pragma: no cover - optional dependency
        return {
            row: {"available": False, "reason": f"SHAP is not installed or could not be imported: {exc}"[:300]}
            for row in rows
        }

    try:
        explainer = shap.TreeExplainer(bundle.binary)
        values = explainer.shap_values(scored.Z[rows], check_additivity=False)
        matrix = _normalise_shap_values(values, len(rows))
        base = _base_value(explainer)
    except Exception as exc:  # noqa: BLE001 - explanation failure must not lose the alert table
        return {
            row: {"available": False, "reason": f"SHAP explanation failed: {exc}"[:300]} for row in rows
        }

    results: dict[int, dict] = {}
    for position, row in enumerate(rows):
        contributions = matrix[position]
        order = np.argsort(-np.abs(contributions))[:top_k]
        top = []
        for feature_index in order:
            feature = scored.feature_names[int(feature_index)]
            raw_value = scored.X_input.iloc[int(row)][feature]
            top.append(
                {
                    "feature": str(feature),
                    "contribution": float(contributions[int(feature_index)]),
                    "standardised_value": float(scored.Z[int(row), int(feature_index)]),
                    "raw_value": None if pd.isna(raw_value) else float(raw_value),
                }
            )
        output = float(scored.scores.loc[int(row), "score_binary"])
        reconstructed = base + float(np.sum(contributions))

        # TreeExplainer reports tree ensembles in margin (log-odds) space for a
        # classifier, while predict_proba is in probability space.  Comparing
        # the reconstruction to the probability would look like a large SHAP
        # error even though additivity is exact in the model's own space.
        try:
            margin_input = pd.DataFrame(scored.Z[[int(row)]], columns=scored.feature_names, copy=False)
            margin = float(bundle.binary.decision_function(margin_input)[0])
        except Exception:  # noqa: BLE001 - keep the explanation even if margin access fails
            margin = None
        if margin is not None and abs(reconstructed - margin) <= abs(reconstructed - output):
            space = "log_odds"
            additivity_error = abs(reconstructed - margin)
            reconstructed_output = _sigmoid(reconstructed)
            base_label = base
        else:
            space = "probability"
            additivity_error = abs(reconstructed - output)
            reconstructed_output = reconstructed
            base_label = base
        note = (
            "SHAP values are additive in the model's log-odds (margin) space; model_output is the "
            "predicted probability. Positive contributions push the score up. SHAP describes the model's "
            "arithmetic, not malicious intent."
            if space == "log_odds"
            else "SHAP values are additive in probability space. Positive contributions push the score up. "
            "SHAP describes the model's arithmetic, not malicious intent."
        )
        results[int(row)] = {
            "available": True,
            "top_contributions": top,
            "base_value": base_label,
            "model_output": output,
            "model_margin": margin,
            "output_space": space,
            "additivity_error": additivity_error,
            "reconstructed_margin": reconstructed if space == "log_odds" else None,
            "reconstructed_output": reconstructed_output,
            "max_abs_contribution": max(abs(item["contribution"]) for item in top) if top else 0.0,
            "note": note,
        }
    return results
