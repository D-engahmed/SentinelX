"""Group alerts into incidents and summarise each incident from observable flow evidence."""
from __future__ import annotations
import numpy as np
import pandas as pd


def sessionize(alerts: pd.DataFrame, key_cols=("Source IP", "pred_family"), ts_col="timestamp", gap_minutes: float = 10.0) -> pd.DataFrame:
    """Flows sharing `key_cols` belong to one incident until a silence longer than `gap_minutes`.
    Rows without a timestamp cannot be ordered and are returned with incident_id = -1."""
    a = alerts.copy()
    a["incident_id"] = -1
    ok = a[ts_col].notna()
    s = a[ok].sort_values([*key_cols, ts_col], kind="stable")
    new_key = (s[list(key_cols)] != s[list(key_cols)].shift()).any(axis=1)
    # Comparing a timedelta64 Series with pd.Timedelta emits a NumPy 2.x
    # "generic unit" deprecation warning; a timedelta64 threshold avoids it and
    # keeps the exact nanosecond boundary.
    threshold = np.timedelta64(int(round(float(gap_minutes) * 60 * 1_000_000_000)), "ns")
    gap = s.groupby(list(key_cols), sort=False)[ts_col].diff() > threshold
    a.loc[s.index, "incident_id"] = (new_key | gap.fillna(False)).cumsum().to_numpy() - 1
    return a


def summarise_incidents(a: pd.DataFrame, ts_col="timestamp", truth_col: str | None = "label", weight_col: str | None = None) -> pd.DataFrame:
    """One row per incident. With `weight_col` (sampling weights) the incident also gets `weighted_flows`, an estimate of the real
    number of flows it stands for, and `flows_per_min` is computed from it; a subsampled stream would otherwise understate rates."""
    g = a[a["incident_id"] >= 0].groupby("incident_id")
    out = pd.DataFrame({
        "src_ip": g["Source IP"].first(), "pred_family": g["pred_family"].first(),
        "start": g[ts_col].min(), "end": g[ts_col].max(), "n_flows": g.size(),
        "n_dst_ips": g["Destination IP"].nunique(), "n_dst_ports": g["Destination Port"].nunique(),
        "mean_score": g["score"].mean(), "max_score": g["score"].max(),
        "median_fwd_packets": g["Total Fwd Packets"].median(),
    })
    port = a[a["incident_id"] >= 0].groupby(["incident_id", "Destination Port"]).size().rename("n").reset_index().sort_values(["incident_id", "n"], ascending=[True, False]).drop_duplicates("incident_id").set_index("incident_id")
    out["top_dst_port"] = port["Destination Port"]; out["top_dst_port_share"] = port["n"] / out["n_flows"]
    out["duration_min"] = (out["end"] - out["start"]).dt.total_seconds() / 60.0
    out["weighted_flows"] = g[weight_col].sum() if weight_col else out["n_flows"].astype(float)
    out["flows_per_min"] = out["weighted_flows"] / np.maximum(out["duration_min"], 1.0)
    if truth_col and truth_col in a.columns:
        t = a[a["incident_id"] >= 0].groupby(["incident_id", truth_col]).size().rename("n").reset_index().sort_values(["incident_id", "n"], ascending=[True, False]).drop_duplicates("incident_id").set_index("incident_id")
        out["true_majority_label"] = t[truth_col]; out["true_purity"] = t["n"] / out["n_flows"]
        out["attack_flow_share"] = a[a["incident_id"] >= 0].assign(_atk=lambda d: d["is_attack"].astype(float)).groupby("incident_id")["_atk"].mean()
    return out.reset_index()
