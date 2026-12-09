"""Leakage-safe preprocessing: every learned statistic is fitted on the training partition only."""
from __future__ import annotations
import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.compose import ColumnTransformer
from sklearn.feature_selection import f_classif
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler


def _names(X, input_features):
    if input_features is not None:
        return np.asarray(input_features, dtype=object)
    return np.asarray(X.columns, dtype=object) if hasattr(X, "columns") else np.array([f"x{i}" for i in range(X.shape[1])], dtype=object)


class InfToNan(BaseEstimator, TransformerMixin):
    """Replace +/-inf (zero-duration rates etc.) with NaN so the imputer treats them as missing."""
    def fit(self, X, y=None):
        self.feature_names_in_ = _names(X, None); return self
    def transform(self, X):
        if hasattr(X, "replace"):
            return X.replace([np.inf, -np.inf], np.nan)
        A = np.asarray(X, dtype=float).copy(); A[~np.isfinite(A) & ~np.isnan(A)] = np.nan; return A
    def get_feature_names_out(self, input_features=None):
        return np.asarray(input_features if input_features is not None else self.feature_names_in_, dtype=object)


class SignedLog1p(BaseEstimator, TransformerMixin):
    """sign(x) * log1p(|x|): compresses heavy tails and keeps negative sentinels distinguishable."""
    def fit(self, X, y=None):
        self.feature_names_in_ = _names(X, None); return self
    def transform(self, X):
        A = np.asarray(X, dtype=float)
        out = np.sign(A) * np.log1p(np.abs(A))
        return pd.DataFrame(out, index=X.index, columns=X.columns) if hasattr(X, "columns") else out
    def get_feature_names_out(self, input_features=None):
        return np.asarray(input_features if input_features is not None else self.feature_names_in_, dtype=object)


class _ColumnSelector(BaseEstimator, TransformerMixin):
    def _select(self, X):
        return X.loc[:, self.keep_mask_] if hasattr(X, "loc") else np.asarray(X)[:, self.keep_mask_]
    def transform(self, X):
        return self._select(X)
    def get_feature_names_out(self, input_features=None):
        return np.asarray(self.feature_names_in_, dtype=object)[self.keep_mask_]


class VarianceFilter(_ColumnSelector):
    """Drop columns whose training variance is <= threshold (constants when threshold=0)."""
    def __init__(self, threshold: float = 0.0):
        self.threshold = threshold
    def fit(self, X, y=None):
        self.feature_names_in_ = _names(X, None)
        self.variances_ = np.nanvar(np.asarray(X, dtype=float), axis=0)
        self.keep_mask_ = self.variances_ > self.threshold
        return self


class CorrelationFilter(_ColumnSelector):
    """Greedy redundancy filter: visit features by descending training F-score, keep one if |r| with every kept
    feature is below `threshold`. Uses a seeded training subsample; records which feature replaced each drop."""
    def __init__(self, threshold: float = 0.98, max_rows: int = 100_000, seed: int = 0):
        self.threshold, self.max_rows, self.seed = threshold, max_rows, seed
    def fit(self, X, y=None):
        names = _names(X, None); A = np.asarray(X, dtype=float)
        if len(A) > self.max_rows:
            A = A[np.random.default_rng(self.seed).choice(len(A), self.max_rows, replace=False)]; y_s = None if y is None else np.asarray(y)[np.random.default_rng(self.seed).choice(len(np.asarray(y)), self.max_rows, replace=False)]
        else:
            y_s = None if y is None else np.asarray(y)
        with np.errstate(invalid="ignore", divide="ignore"):
            R = np.nan_to_num(np.corrcoef(A, rowvar=False), nan=0.0)
        if y_s is not None and len(np.unique(y_s)) > 1:
            F = np.nan_to_num(f_classif(A, y_s)[0], nan=0.0)
        else:
            F = np.arange(A.shape[1])[::-1].astype(float)
        order = np.argsort(-F, kind="stable"); kept, dropped = [], []
        for i in order:
            hit = next((j for j in kept if abs(R[i, j]) >= self.threshold), None)
            if hit is None:
                kept.append(i)
            else:
                dropped.append({"dropped": names[i], "kept_instead": names[hit], "abs_r": float(abs(R[i, hit]))})
        self.feature_names_in_ = names
        self.keep_mask_ = np.zeros(len(names), dtype=bool); self.keep_mask_[kept] = True
        self.dropped_ = pd.DataFrame(dropped, columns=["dropped", "kept_instead", "abs_r"])
        return self


def build_preprocessor(numeric_cols, categorical_cols=(), log: bool = True, scale: bool = True,
                       var_threshold: float | None = 0.0, corr_threshold: float | None = 0.98, seed: int = 0, corr_max_rows: int = 100_000) -> Pipeline:
    """median-impute (after inf->NaN) -> signed log -> standardize; one-hot for categoricals; then train-fitted filters.
    Log and standardization are monotonic, so tree models see the same splits they would on raw values."""
    num = [("inf", InfToNan()), ("impute", SimpleImputer(strategy="median", keep_empty_features=True))]
    if log: num.append(("log", SignedLog1p()))
    if scale: num.append(("scale", StandardScaler()))
    parts = [("num", Pipeline(num), list(numeric_cols))]
    if len(categorical_cols):
        parts.append(("cat", OneHotEncoder(handle_unknown="ignore", sparse_output=False), list(categorical_cols)))
    steps = [("columns", ColumnTransformer(parts, verbose_feature_names_out=False))]
    if var_threshold is not None: steps.append(("variance", VarianceFilter(var_threshold)))
    if corr_threshold: steps.append(("correlation", CorrelationFilter(corr_threshold, max_rows=corr_max_rows, seed=seed)))
    return Pipeline(steps).set_output(transform="pandas")
