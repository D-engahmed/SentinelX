"""Explanation helpers. Explanations describe MODEL behaviour; they are not evidence of causation or of an attack."""
from __future__ import annotations
import numpy as np
import pandas as pd
from sklearn.inspection import permutation_importance


def permutation_table(model, X, y, scoring, n_repeats: int = 5, max_rows: int = 20_000, seed: int = 0) -> pd.DataFrame:
    if len(X) > max_rows:
        idx = np.random.default_rng(seed).choice(len(X), max_rows, replace=False); X, y = X.iloc[idx], np.asarray(y)[idx]
    r = permutation_importance(model, X, y, scoring=scoring, n_repeats=n_repeats, random_state=seed, n_jobs=1)
    return pd.DataFrame({"importance_mean": r.importances_mean, "importance_std": r.importances_std}, index=X.columns).sort_values("importance_mean", ascending=False)


def shap_values(model, X_background: pd.DataFrame, X_eval: pd.DataFrame, class_index: int = 1, max_eval: int = 400, seed: int = 0):
    """Returns (values [n, features] for one class, expected_value, X_used). Tree ensembles use TreeExplainer;
    everything else uses SHAP's permutation explainer (slower, model-agnostic)."""
    import shap
    rng = np.random.default_rng(seed)
    Xe = X_eval.iloc[rng.choice(len(X_eval), min(max_eval, len(X_eval)), replace=False)]
    if hasattr(model, "estimators_") and hasattr(model, "feature_importances_"):
        ex = shap.TreeExplainer(model); sv = ex(Xe, check_additivity=False)
    else:
        bg = X_background.iloc[rng.choice(len(X_background), min(100, len(X_background)), replace=False)]
        f = (lambda A: model.predict_proba(pd.DataFrame(A, columns=X_eval.columns))[:, class_index])
        ex = shap.Explainer(f, bg, algorithm="permutation"); sv = ex(Xe, max_evals=2 * X_eval.shape[1] + 1)
    vals = sv.values[:, :, class_index] if sv.values.ndim == 3 else sv.values
    base = np.atleast_1d(sv.base_values if sv.base_values.ndim == 1 else sv.base_values[:, class_index])
    return vals, float(np.mean(base)), Xe


def top_contributions(values_row: np.ndarray, feature_names, k: int = 8) -> pd.DataFrame:
    order = np.argsort(-np.abs(values_row))[:k]
    return pd.DataFrame({"feature": np.asarray(feature_names)[order], "contribution": values_row[order]})
