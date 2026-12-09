"""Transparent Incident Priority Score. A heuristic ranking aid; NOT a validated cyber-risk score
(no asset criticality, business impact, exposure or control information is available in flow data)."""
from __future__ import annotations
import numpy as np
import pandas as pd

DEFAULT_WEIGHTS = {"confidence": 0.35, "severity": 0.25, "volume": 0.15, "persistence": 0.10, "breadth": 0.15}
# Analyst-adjustable heuristic severity per predicted family (0-1). Not derived from data.
DEFAULT_SEVERITY = {"Benign": 0.0, "Reconnaissance": 0.4, "Brute Force": 0.6, "DoS": 0.6, "DDoS": 0.7,
                    "Web Attack": 0.7, "Botnet": 0.8, "Infiltration": 0.9, "Heartbleed": 0.9}
DEFAULT_CAPS = {"volume_flows": 10_000, "persistence_min": 60.0, "breadth_targets": 1_000}


def priority_scores(inc: pd.DataFrame, weights=None, severity=None, caps=None, default_severity: float = 0.5) -> pd.DataFrame:
    w = {**DEFAULT_WEIGHTS, **(weights or {})}; sev = {**DEFAULT_SEVERITY, **(severity or {})}; c = {**DEFAULT_CAPS, **(caps or {})}
    assert abs(sum(w.values()) - 1.0) < 1e-9, "weights must sum to 1"
    comp = pd.DataFrame(index=inc.index)
    comp["confidence"] = inc["mean_score"].clip(0, 1)
    comp["severity"] = inc["pred_family"].map(sev).fillna(default_severity).clip(0, 1)
    flows = inc["weighted_flows"] if "weighted_flows" in inc else inc["n_flows"]          # estimated real volume when sampling weights are known
    comp["volume"] = (np.log10(flows.clip(lower=1)) / np.log10(c["volume_flows"])).clip(0, 1)
    comp["persistence"] = (inc["duration_min"] / c["persistence_min"]).clip(0, 1)
    comp["breadth"] = (np.log10(1 + inc[["n_dst_ips", "n_dst_ports"]].max(axis=1)) / np.log10(1 + c["breadth_targets"])).clip(0, 1)
    out = comp.add_prefix("c_")
    out["priority_score"] = 100.0 * sum(w[k] * comp[k] for k in w)
    return out
