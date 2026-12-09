"""Explanation helpers. Explanations describe MODEL behaviour; they are not evidence of causation or of an attack."""
from __future__ import annotations
import numpy as np
import pandas as pd
from sklearn.inspection import permutation_importance


def permutation_table(model, X, y, scoring, n_repeats: int = 5, max_rows: int = 20_000, seed: int = 0, sample_weight=None) -> pd.DataFrame:
    """Drop in `scoring` when one feature is shuffled (larger = more relied upon). Weighted when `sample_weight` is given."""
    y = np.asarray(y); w = None if sample_weight is None else np.asarray(sample_weight)
    if len(X) > max_rows:
        idx = np.random.default_rng(seed).choice(len(X), max_rows, replace=False); X, y = X.iloc[idx], y[idx]; w = None if w is None else w[idx]
    r = permutation_importance(model, X, y, scoring=scoring, n_repeats=n_repeats, random_state=seed, n_jobs=1, sample_weight=w)
    return pd.DataFrame({"importance_mean": r.importances_mean, "importance_std": r.importances_std}, index=X.columns).sort_values("importance_mean", ascending=False)


def _predict_fn(model, class_index: int):
    if hasattr(model, "predict_proba"):
        return lambda A: model.predict_proba(A)[:, class_index]
    return lambda A: np.asarray(model.decision_function(A)).reshape(len(A), -1)[:, min(class_index, 0)]


def shap_values(model, X_background: pd.DataFrame, X_eval: pd.DataFrame, class_index: int = 1, max_eval: int = 400, seed: int = 0, rows=None):
    """Returns (values [n, features] for one class, expected value, rows used, additivity error or NaN).
    Tree ensembles use TreeExplainer (exact); everything else SHAP's permutation explainer (slower, model-agnostic).
    `rows` (positional indices into X_eval) explains specific rows instead of a random subsample."""
    import shap
    rng = np.random.default_rng(seed)
    Xe = X_eval.iloc[np.asarray(rows)] if rows is not None else X_eval.iloc[rng.choice(len(X_eval), min(max_eval, len(X_eval)), replace=False)]
    f = _predict_fn(model, class_index); err = float("nan")
    if hasattr(model, "estimators_") and hasattr(model, "feature_importances_"):
        sv = shap.TreeExplainer(model)(Xe, check_additivity=False)
    else:
        bg = X_background.iloc[rng.choice(len(X_background), min(100, len(X_background)), replace=False)]
        sv = shap.Explainer(lambda A: f(pd.DataFrame(A, columns=X_eval.columns)), bg, algorithm="permutation")(Xe, max_evals=2 * X_eval.shape[1] + 1)
    vals = sv.values[:, :, class_index] if sv.values.ndim == 3 else sv.values
    bv = sv.base_values if sv.base_values.ndim == 1 else sv.base_values[:, class_index]
    err = float(np.max(np.abs(bv + vals.sum(axis=1) - f(Xe))))
    return vals, float(np.mean(bv)), Xe, err


def top_contributions(values_row: np.ndarray, feature_names, k: int = 8) -> pd.DataFrame:
    order = np.argsort(-np.abs(values_row))[:k]
    return pd.DataFrame({"feature": np.asarray(feature_names)[order], "contribution": values_row[order]})
