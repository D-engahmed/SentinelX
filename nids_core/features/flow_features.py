"""Flow feature engineering (baseline 7.4).

Every feature declares: source columns, formula, unit assumption, the *kind of unverified semantics* it depends on,
the range it must stay inside, and how undefined cases (zero denominators) are handled. Undefined cases never raise
and never produce inf/NaN: they take the documented fill value AND are reported through `undefined`, so that
"truly zero" and "undefined" stay distinguishable.

Dependency classes (what must be verified in the extractor documentation before the feature is trusted):
  structural : only relates packet/byte counts and lengths to each other
  time       : depends on the unit/meaning of duration, inter-arrival, or active/idle columns (unit never assumed)
  flag       : depends on the meaning of the TCP flag-count columns (several look redundant with each other in Phase 1/2)
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Callable, NamedTuple
import numpy as np
import pandas as pd

ZERO_DENOMINATOR_FILL = 0.0


def _ok(n, d, positive_den: bool):
    return np.isfinite(n) & np.isfinite(d) & ((d > 0) if positive_den else (d != 0))


def safe_div(num, den, fill: float = ZERO_DENOMINATOR_FILL, positive_den: bool = False) -> np.ndarray:
    n = np.asarray(num, dtype=float); d = np.asarray(den, dtype=float)
    ok = _ok(n, d, positive_den)
    out = np.full(n.shape, fill, dtype=float)
    out[ok] = n[ok] / d[ok]
    return out


@dataclass(frozen=True)
class FeatureSpec:
    name: str
    sources: tuple
    fn: Callable[[pd.DataFrame], np.ndarray]
    description: str
    unit: str = "unitless"
    dependency: str = "structural"
    lo: float | None = None
    hi: float | None = None
    undefined: Callable[[pd.DataFrame], np.ndarray] | None = None
    semantics_verified: bool = False


class Engineered(NamedTuple):
    values: pd.DataFrame      # float64, always finite
    undefined: pd.DataFrame   # bool, True where the fill value replaced an undefined quotient
    report: pd.DataFrame      # built / skipped per spec


def _c(d, col): return d[col].to_numpy(dtype=float)
FWD_P, BWD_P = "Total Fwd Packets", "Total Backward Packets"
FWD_B, BWD_B = "Total Length of Fwd Packets", "Total Length of Bwd Packets"


def _ratio(num, den, positive=False):
    return (lambda d: safe_div(num(d), den(d), positive_den=positive)), (lambda d: ~_ok(num(d), den(d), positive))


_tp = lambda d: _c(d, FWD_P) + _c(d, BWD_P)       # noqa: E731
_tb = lambda d: _c(d, FWD_B) + _c(d, BWD_B)       # noqa: E731


def _safe_sum(total):
    """A sum with a non-finite term is undefined: it takes the fill value and is reported, exactly like a zero denominator."""
    return (lambda d: np.where(np.isfinite(total(d)), total(d), ZERO_DENOMINATOR_FILL)), (lambda d: ~np.isfinite(total(d)))


def _spec(name, sources, ratio, description, unit="unitless", dependency="structural", lo=None, hi=None):
    fn, und = ratio
    return FeatureSpec(name, tuple(sources), fn, description, unit, dependency, lo, hi, und)


FEATURES = [
    FeatureSpec("total_packets", (FWD_P, BWD_P), _safe_sum(_tp)[0], "forward + backward packets (non-finite source -> fill)", "packets", "structural", 0.0, None, _safe_sum(_tp)[1]),
    FeatureSpec("total_bytes", (FWD_B, BWD_B), _safe_sum(_tb)[0], "forward + backward length columns summed (non-finite source -> fill)", "bytes (as recorded)", "structural", 0.0, None, _safe_sum(_tb)[1]),
    _spec("fwd_packet_share", (FWD_P, BWD_P), _ratio(lambda d: _c(d, FWD_P), _tp), "forward share of packets", lo=0.0, hi=1.0),
    _spec("fwd_byte_share", (FWD_B, BWD_B), _ratio(lambda d: _c(d, FWD_B), _tb), "forward share of bytes", lo=0.0, hi=1.0),
    _spec("packet_asymmetry", (FWD_P, BWD_P), _ratio(lambda d: _c(d, FWD_P) - _c(d, BWD_P), _tp), "(fwd - bwd) / (fwd + bwd) packets", lo=-1.0, hi=1.0),
    _spec("byte_asymmetry", (FWD_B, BWD_B), _ratio(lambda d: _c(d, FWD_B) - _c(d, BWD_B), _tb), "(fwd - bwd) / (fwd + bwd) bytes", lo=-1.0, hi=1.0),
    _spec("bytes_per_packet", (FWD_P, BWD_P, FWD_B, BWD_B), _ratio(_tb, _tp), "bytes per packet over the whole flow", "bytes/packet", lo=0.0),
    _spec("fwd_bytes_per_packet", (FWD_P, FWD_B), _ratio(lambda d: _c(d, FWD_B), lambda d: _c(d, FWD_P)), "forward bytes per forward packet", "bytes/packet", lo=0.0),
    _spec("bwd_bytes_per_packet", (BWD_P, BWD_B), _ratio(lambda d: _c(d, BWD_B), lambda d: _c(d, BWD_P)), "backward bytes per backward packet", "bytes/packet", lo=0.0),
    _spec("packets_per_duration_unit", (FWD_P, BWD_P, "Flow Duration"), _ratio(_tp, lambda d: _c(d, "Flow Duration"), True),
          "packets per raw Flow Duration unit (non-positive duration -> fill)", "packets / raw duration unit", "time", 0.0),
    _spec("bytes_per_duration_unit", (FWD_B, BWD_B, "Flow Duration"), _ratio(_tb, lambda d: _c(d, "Flow Duration"), True),
          "bytes per raw Flow Duration unit (non-positive duration -> fill)", "bytes / raw duration unit", "time", 0.0),
    _spec("iat_cv", ("Flow IAT Mean", "Flow IAT Std"), _ratio(lambda d: _c(d, "Flow IAT Std"), lambda d: _c(d, "Flow IAT Mean"), True),
          "coefficient of variation of inter-arrival times (std / mean)", "unitless", "time", 0.0),
    _spec("active_fraction", ("Active Mean", "Idle Mean"), _ratio(lambda d: _c(d, "Active Mean"), lambda d: _c(d, "Active Mean") + _c(d, "Idle Mean"), True),
          "Active Mean / (Active Mean + Idle Mean)", "unitless", "time", 0.0, 1.0),
] + [
    _spec(f"{n.lower()}_per_packet", (f"{n} Flag Count", FWD_P, BWD_P), _ratio((lambda nn: lambda d: _c(d, f"{nn} Flag Count"))(n), _tp),
          f"{n} flag count divided by total packets", "unitless", "flag", 0.0)
    for n in ("SYN", "FIN", "RST", "PSH", "ACK")
]


def catalogue(specs=FEATURES) -> pd.DataFrame:
    return pd.DataFrame([{"feature": s.name, "dependency": s.dependency, "unit": s.unit, "sources": "; ".join(s.sources), "description": s.description,
                          "lower_bound": s.lo, "upper_bound": s.hi, "undefined_rule": "fill 0.0 and report" if s.undefined else "always defined",
                          "semantics_verified": s.semantics_verified} for s in specs])


def engineer_features(df: pd.DataFrame, specs=FEATURES) -> Engineered:
    vals, und, rep = {}, {}, []
    for s in specs:
        missing = [c for c in s.sources if c not in df.columns]
        if missing:
            rep.append({"feature": s.name, "status": "skipped", "detail": f"missing sources {missing}"}); continue
        v = np.asarray(s.fn(df), dtype=float)
        vals[s.name] = v
        und[s.name] = np.asarray(s.undefined(df), dtype=bool) if s.undefined else np.zeros(len(df), dtype=bool)
        rep.append({"feature": s.name, "status": "built", "detail": ""})
    return Engineered(pd.DataFrame(vals, index=df.index), pd.DataFrame(und, index=df.index), pd.DataFrame(rep))


def bound_violations(values: pd.DataFrame, specs=FEATURES) -> pd.DataFrame:
    rows = []
    for s in specs:
        if s.name not in values:
            continue
        v = values[s.name].to_numpy()
        rows.append({"feature": s.name, "non_finite": int((~np.isfinite(v)).sum()),
                     "below_lower": int((v < s.lo).sum()) if s.lo is not None else 0,
                     "above_upper": int((v > s.hi).sum()) if s.hi is not None else 0})
    return pd.DataFrame(rows).set_index("feature")
