"""Metrics for imbalanced intrusion detection (baseline section 13). Classes absent from y_true are never scored as zeros."""
from __future__ import annotations
import io
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (average_precision_score, confusion_matrix, precision_recall_curve,
                             precision_recall_fscore_support, roc_auc_score, roc_curve)


def per_class_report(y_true, y_pred, labels=None) -> pd.DataFrame:
    y_true, y_pred = np.asarray(y_true), np.asarray(y_pred)
    labels = list(labels) if labels is not None else sorted(set(y_true) | set(y_pred))
    p, r, f, s = precision_recall_fscore_support(y_true, y_pred, labels=labels, zero_division=0)
    df = pd.DataFrame({"precision": p, "recall": r, "f1": f, "support": s}, index=labels)
    pres = df[df["support"] > 0]
    df.loc["macro avg (classes with support)"] = [pres["precision"].mean(), pres["recall"].mean(), pres["f1"].mean(), pres["support"].sum()]
    df.loc["weighted avg"] = [np.average(pres["precision"], weights=pres["support"]), np.average(pres["recall"], weights=pres["support"]),
                              np.average(pres["f1"], weights=pres["support"]), pres["support"].sum()]
    return df


def confusion_frame(y_true, y_pred, labels) -> pd.DataFrame:
    return pd.DataFrame(confusion_matrix(y_true, y_pred, labels=labels), index=[f"true:{l}" for l in labels],
                        columns=[f"pred:{l}" for l in labels])


def binary_summary(y_true, score, threshold: float) -> dict:
    y = np.asarray(y_true).astype(int); s = np.asarray(score, dtype=float)
    pred = (s >= threshold).astype(int)
    tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum()); tn = int(((pred == 0) & (y == 0)).sum())
    both = len(np.unique(y)) == 2
    prec = tp / (tp + fp) if tp + fp else 0.0; rec = tp / (tp + fn) if tp + fn else 0.0
    return {"threshold": float(threshold), "precision": prec, "recall": rec,
            "f1": 2 * prec * rec / (prec + rec) if prec + rec else 0.0,
            "fpr": fp / (fp + tn) if fp + tn else 0.0, "fnr": fn / (fn + tp) if fn + tp else 0.0,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "roc_auc": float(roc_auc_score(y, s)) if both else np.nan,
            "pr_auc": float(average_precision_score(y, s)) if both else np.nan}


def pick_threshold(y_true, score, strategy: str = "max_f1", target: float = 0.99) -> float:
    """Choose an operating threshold on VALIDATION data only."""
    y = np.asarray(y_true).astype(int); s = np.asarray(score, dtype=float)
    if strategy == "max_f1":
        p, r, t = precision_recall_curve(y, s)
        f = 2 * p[:-1] * r[:-1] / np.clip(p[:-1] + r[:-1], 1e-12, None)
        return float(t[int(np.nanargmax(f))])
    if strategy == "recall_at_least":
        p, r, t = precision_recall_curve(y, s)
        ok = np.where(r[:-1] >= target)[0]
        return float(t[ok[np.argmax(p[:-1][ok])]]) if len(ok) else float(t[0])
    if strategy == "fpr_at_most":
        fpr, tpr, t = roc_curve(y, s)
        ok = np.where(fpr <= target)[0]
        return float(t[ok[np.argmax(tpr[ok])]])
    raise ValueError(strategy)


def scores_from(model, X) -> np.ndarray:
    """Positive-class score (binary) or probability matrix (multiclass) from any fitted estimator."""
    if hasattr(model, "predict_proba"):
        P = model.predict_proba(X)
        return P[:, 1] if P.shape[1] == 2 else P
    D = model.decision_function(X)
    return D


def macro_ap(y_true, proba, classes) -> float:
    """Macro one-vs-rest average precision over classes present in y_true."""
    y = np.asarray(y_true); vals = []
    for i, c in enumerate(classes):
        if (y == c).any() and (y != c).any():
            vals.append(average_precision_score((y == c).astype(int), proba[:, i]))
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
