"""Metrics for imbalanced intrusion detection (baseline section 13).

All functions accept an optional `sample_weight`. The representative sample over-represents small strata, so weighted
metrics (weights = sampling_weight) estimate population behaviour; unweighted metrics describe the sample as drawn.
Classes absent from y_true are never scored as zeros."""
from __future__ import annotations
import io
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (average_precision_score, confusion_matrix, precision_recall_curve,
                             precision_recall_fscore_support, roc_auc_score, roc_curve)


def per_class_report(y_true, y_pred, labels=None, sample_weight=None, macro_classes=None) -> pd.DataFrame:
    """Per-class precision/recall/F1. `support` is the (weighted) number of true rows; `n_rows` the unweighted count.
    Macro averages run over `macro_classes` (default: classes with support > 0)."""
    y_true, y_pred = np.asarray(y_true), np.asarray(y_pred)
    labels = list(labels) if labels is not None else sorted(set(y_true) | set(y_pred))
    p, r, f, s = precision_recall_fscore_support(y_true, y_pred, labels=labels, zero_division=0, sample_weight=sample_weight)
    n = pd.Series(y_true).value_counts().reindex(labels).fillna(0).astype(int).to_numpy()
    df = pd.DataFrame({"precision": p, "recall": r, "f1": f, "support": s, "n_rows": n}, index=labels)
    pres = df[df.index.isin(macro_classes)] if macro_classes is not None else df[df["support"] > 0]
    pres = pres[pres["support"] > 0]
    df.loc["macro avg (evaluated classes)"] = [pres["precision"].mean(), pres["recall"].mean(), pres["f1"].mean(), pres["support"].sum(), pres["n_rows"].sum()]
    df.loc["weighted avg"] = [np.average(pres["precision"], weights=pres["support"]), np.average(pres["recall"], weights=pres["support"]),
                              np.average(pres["f1"], weights=pres["support"]), pres["support"].sum(), pres["n_rows"].sum()]
    return df


def confusion_frame(y_true, y_pred, labels, sample_weight=None, normalize_rows: bool = False) -> pd.DataFrame:
    cm = confusion_matrix(y_true, y_pred, labels=labels, sample_weight=sample_weight).astype(float)
    if normalize_rows:
        cm = cm / np.clip(cm.sum(axis=1, keepdims=True), 1e-12, None)
    return pd.DataFrame(cm, index=[f"true:{l}" for l in labels], columns=[f"pred:{l}" for l in labels])


def binary_summary(y_true, score, threshold: float, sample_weight=None) -> dict:
    y = np.asarray(y_true).astype(int); s = np.asarray(score, dtype=float)
    w = np.ones(len(y)) if sample_weight is None else np.asarray(sample_weight, dtype=float)
    pred = (s >= threshold).astype(int)
    tp = float(w[(pred == 1) & (y == 1)].sum()); fp = float(w[(pred == 1) & (y == 0)].sum())
    fn = float(w[(pred == 0) & (y == 1)].sum()); tn = float(w[(pred == 0) & (y == 0)].sum())
    both = len(np.unique(y)) == 2
    prec = tp / (tp + fp) if tp + fp else 0.0; rec = tp / (tp + fn) if tp + fn else 0.0
    return {"threshold": float(threshold), "precision": prec, "recall": rec,
            "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
            "fpr": fp / (fp + tn) if fp + tn else 0.0, "fnr": fn / (fn + tp) if fn + tp else 0.0,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "roc_auc": float(roc_auc_score(y, s, sample_weight=w)) if both else np.nan,
            "pr_auc": float(average_precision_score(y, s, sample_weight=w)) if both else np.nan}


def pick_threshold(y_true, score, strategy: str = "max_f1", target: float = 0.99, sample_weight=None) -> float:
    """Choose an operating threshold. Call it on VALIDATION data only (never on test)."""
    y = np.asarray(y_true).astype(int); s = np.asarray(score, dtype=float)
    if strategy in ("max_f1", "recall_at_least"):
        p, r, t = precision_recall_curve(y, s, sample_weight=sample_weight)
        if len(t) == 0:
            return float(np.min(s))
        if strategy == "max_f1":
            f = 2 * p[:-1] * r[:-1] / np.clip(p[:-1] + r[:-1], 1e-12, None)
            return float(t[int(np.nanargmax(f))])
        ok = np.where(r[:-1] >= target)[0]
        return float(t[ok[np.argmax(p[:-1][ok])]]) if len(ok) else float(t[0])
    if strategy == "fpr_at_most":
        fpr, tpr, t = roc_curve(y, s, sample_weight=sample_weight)
        ok = np.where(fpr <= target)[0]
        return float(t[ok[np.argmax(tpr[ok])]])
    raise ValueError(strategy)


def scores_from(model, X) -> np.ndarray:
    """Positive-class score (binary) or probability matrix (multiclass) from any fitted estimator."""
    if hasattr(model, "predict_proba"):
        P = model.predict_proba(X)
        return P[:, 1] if P.shape[1] == 2 else P
    return model.decision_function(X)


def macro_ap(y_true, proba, classes, sample_weight=None, only=None) -> float:
    """Macro one-vs-rest average precision over classes present in y_true (optionally restricted to `only`)."""
    y = np.asarray(y_true); vals = []
    for i, c in enumerate(classes):
        if only is not None and c not in only:
            continue
        if (y == c).any() and (y != c).any():
            vals.append(average_precision_score((y == c).astype(int), proba[:, i], sample_weight=sample_weight))
    return float(np.mean(vals)) if vals else np.nan


def latency_ms_per_1000(predict_fn, X, repeats: int = 3) -> float:
    n = len(X); ts = []
    for _ in range(repeats):
        t0 = time.perf_counter(); predict_fn(X); ts.append(time.perf_counter() - t0)
    return float(np.median(ts) / max(n, 1) * 1000 * 1000)


def model_size_mb(model) -> float:
    buf = io.BytesIO(); joblib.dump(model, buf)
    return buf.tell() / 2**20


def weighted_auc(score, positive, weight) -> float:
    """Weighted AUC of `score` for `positive` vs the rest. NaN scores are dropped; +-inf are ordinary extreme values.
    Ties count one half. Returns NaN when either side has no weight."""
    s = np.asarray(score, dtype=float); pos = np.asarray(positive, dtype=bool); w = np.asarray(weight, dtype=float)
    m = ~np.isnan(s); s, pos, w = s[m], pos[m], w[m]
    wp, wn = w * pos, w * ~pos
    P, N = wp.sum(), wn.sum()
    if P == 0 or N == 0:
        return float("nan")
    u, inv = np.unique(s, return_inverse=True)
    p = np.bincount(inv, weights=wp, minlength=len(u)); n = np.bincount(inv, weights=wn, minlength=len(u))
    return float((np.sum(p * (np.cumsum(n) - n)) + 0.5 * np.sum(p * n)) / (P * N))


def cluster_bootstrap(metric_fn, clusters, n_boot: int = 200, seed: int = 0, **arrays) -> dict:
    """Resample whole clusters (e.g. time blocks) with replacement and recompute `metric_fn(**resampled arrays)`.

    Rows inside a block are strongly correlated, so a row-level bootstrap would understate uncertainty.
    `metric_fn` may return a paired difference (compute two models on the same resample). Returns the point estimate on the
    original data, a 95% percentile interval, and the number of clusters (the real sample size for this kind of data)."""
    clusters = np.asarray(clusters); ids, inv = np.unique(clusters, return_inverse=True)
    order = np.argsort(inv, kind="stable"); bounds = np.searchsorted(inv[order], np.arange(len(ids) + 1))
    members = [order[bounds[i]:bounds[i + 1]] for i in range(len(ids))]
    arrays = {k: np.asarray(v) for k, v in arrays.items()}
    rng = np.random.default_rng(seed); vals = []
    for _ in range(n_boot):
        idx = np.concatenate([members[i] for i in rng.integers(0, len(ids), len(ids))])
        v = metric_fn(**{k: a[idx] for k, a in arrays.items()})
        if v == v: vals.append(v)
    vals = np.asarray(vals)
    lo, hi = (np.percentile(vals, [2.5, 97.5]) if len(vals) else (np.nan, np.nan))
    return {"point": float(metric_fn(**arrays)), "ci_low": float(lo), "ci_high": float(hi), "n_clusters": int(len(ids)), "n_valid_resamples": int(len(vals))}
