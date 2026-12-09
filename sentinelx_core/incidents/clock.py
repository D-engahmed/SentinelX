"""Recorded-clock correction for CIC-IDS2017 timestamps.

The CSV timestamps carry no AM/PM marker: notebook 00 found hours 1-12 only, with the morning files starting at 08:59 and the
afternoon files starting at 01:00. Under the documented working-hours capture (about 09:00-17:00) hours 1-7 are afternoon.
This is an EVIDENCE-SUPPORTED ASSUMPTION, not a verified fact; callers must test it (ordering and known attack windows)."""
from __future__ import annotations
import pandas as pd

def clock12_to_24(ts: pd.Series, pm_below: int = 8) -> pd.Series:
    """Hours in [1, pm_below) become afternoon (+12 h); 8-11 stay morning; 12 stays noon; other hours unchanged. NaT stays NaT."""
    h = ts.dt.hour
    return ts + pd.to_timedelta(((h >= 1) & (h < pm_below)).astype(int) * 12, unit="h")
