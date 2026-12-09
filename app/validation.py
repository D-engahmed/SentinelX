"""Upload validation and preparation.

The rules follow the project's data-integrity principle: nothing is dropped
silently.  Blank records and records with no usable feature values are rejected
with a reason and counted; data-bearing rows with missing fields are kept and
imputed by the frozen preprocessing pipeline, and the missingness is reported.

The feature contract is the model's input interface.  A file that does not
provide the 51 raw source columns cannot be scored, because the frozen
preprocessor was fitted on exactly those columns.
"""
from __future__ import annotations

import hashlib
import io
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from app.model_registry import ENGINEERED_FEATURES, ModelBundle
from sentinelx_core.incidents.clock import clock12_to_24

REQUIRED_METADATA = ["Source IP", "Timestamp"]
KEEP_METADATA = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Timestamp"]
LABEL_COLUMNS = ["Label", "label_canonical", "label_family", "is_attack", "partition"]
MAX_REPORTED_COLUMNS = 80


class UploadError(ValueError):
    """A user-correctable upload problem."""

    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}


@dataclass(frozen=True)
class PreparedUpload:
    flows: pd.DataFrame
    quality: dict
    rejected: pd.DataFrame
    filename: str
    n_bytes: int
    input_sha256: str
    label_present: bool


# --------------------------------------------------------------------------- read
def _sniff(data: bytes) -> tuple[str, str]:
    """Return (delimiter, encoding) using the first 64 KiB."""
    text = ""
    encoding = "utf-8-sig"
    for candidate in ("utf-8-sig", "latin-1"):
        try:
            text = data[:65536].decode(candidate)
            encoding = candidate
            break
        except UnicodeDecodeError:
            continue
    first_line = next((line for line in text.splitlines() if line.strip()), "")
    counts = {sep: first_line.count(sep) for sep in (",", ";", "\t")}
    delimiter = max(counts, key=counts.get) if max(counts.values()) > 0 else ","
    return delimiter, encoding


def read_csv_bytes(data: bytes, filename: str) -> pd.DataFrame:
    if not data:
        raise UploadError("empty_file", "The uploaded file is empty.")
    delimiter, encoding = _sniff(data)
    try:
        try:
            frame = pd.read_csv(
                io.BytesIO(data),
                sep=delimiter,
                encoding=encoding,
                skipinitialspace=True,
                skip_blank_lines=False,
                low_memory=False,
            )
        except UnicodeDecodeError:
            frame = pd.read_csv(
                io.BytesIO(data),
                sep=delimiter,
                encoding="latin-1",
                skipinitialspace=True,
                skip_blank_lines=False,
                low_memory=False,
            )
    except pd.errors.EmptyDataError as exc:
        raise UploadError("empty_file", "The uploaded file contains no CSV data.") from exc
    except pd.errors.ParserError as exc:
        raise UploadError(
            "parse_error",
            "The CSV could not be parsed. Check the delimiter, quoting, and that every row has the same number of fields.",
            {"parser_message": str(exc)[:500]},
        ) from exc

    if frame.shape[1] <= 1 and delimiter != ",":
        # A wrong delimiter guess should not turn a comma-separated file into one column.
        try:
            retry = pd.read_csv(
                io.BytesIO(data),
                sep=",",
                encoding=encoding,
                skipinitialspace=True,
                skip_blank_lines=False,
                low_memory=False,
            )
            if retry.shape[1] > frame.shape[1]:
                frame = retry
        except Exception:  # noqa: BLE001 - the original parse result is still usable
            pass
    if frame.shape[1] == 0:
        raise UploadError("empty_file", "The uploaded file has no columns.")
    return frame


def normalize_columns(frame: pd.DataFrame) -> tuple[pd.DataFrame, list[str]]:
    """Strip header whitespace/BOM and make duplicate names explicit."""
    original = [str(c) for c in frame.columns]
    cleaned = [str(c).replace("\ufeff", "").strip() for c in original]
    counts: dict[str, int] = {}
    names: list[str] = []
    for name in cleaned:
        if name in counts:
            counts[name] += 1
            names.append(f"{name}__dup{counts[name]}")
        else:
            counts[name] = 0
            names.append(name)
    frame = frame.copy()
    frame.columns = names
    renamed = [new for old, new in zip(original, names) if old != new]
    return frame, renamed


# ----------------------------------------------------------------------- timestamps
def parse_timestamps(series: pd.Series) -> tuple[pd.Series, str, int]:
    """Parse the most likely timestamp convention, returning (values, method, parsed_count).

    CIC-IDS2017 is day-first.  The raw capture CSV uses ``7/7/2017 3:30`` while
    the resampled Parquet uses ``07/07/2017 15:30:00``; both parse day-first.
    After the day-first attempt, ISO timestamps are tried, so a 24-hour export
    is not forced through the 12-hour rule.
    """
    attempts: list[tuple[str, pd.Series]] = []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        attempts.append(
            ("dd/mm/yyyy HH:MM:SS", pd.to_datetime(series, format="%d/%m/%Y %H:%M:%S", errors="coerce"))
        )
        # CIC-IDS2017 exports mix minute-only and second-precision rows; format="mixed"
        # parses both conventions in one pass without forcing a single inferred layout.
        attempts.append(
            ("mixed dayfirst", pd.to_datetime(series, format="mixed", dayfirst=True, errors="coerce"))
        )
        attempts.append(("dayfirst", pd.to_datetime(series, dayfirst=True, errors="coerce")))
        attempts.append(("ISO / automatic", pd.to_datetime(series, errors="coerce")))
    best_method, best = max(attempts, key=lambda item: int(item[1].notna().sum()))
    parsed = int(best.notna().sum())
    if parsed == 0:
        return pd.Series(pd.NaT, index=series.index, dtype="datetime64[ns]"), "unparseable", 0
    if getattr(best.dt, "tz", None) is not None:
        best = best.dt.tz_convert("UTC").dt.tz_localize(None)
    return best, best_method, parsed


def apply_clock_rule(timestamps: pd.Series, requested: bool) -> tuple[pd.Series, dict]:
    """Apply the documented CIC-IDS2017 12-hour repair only when it is coherent."""
    hours = timestamps.dt.hour.dropna()
    has_afternoon_24h = bool((hours > 12).any())
    affected = int(((hours >= 1) & (hours < 8)).sum())
    applied = False
    note = "Clock repair was not requested."
    if requested:
        if has_afternoon_24h:
            note = (
                "Values above 12:00 were found, so the file already looks like a 24-hour clock; "
                "the 12-hour repair was skipped."
            )
        elif len(hours) == 0:
            note = "No timestamps could be parsed, so no clock repair was applied."
        else:
            applied = True
            if affected:
                note = (
                    f"The CIC-IDS2017 12-hour repair added 12 hours to {affected:,} row(s) with an hour in 1-7. "
                    "This is an evidence-supported assumption, not a verified capture schedule."
                )
            else:
                note = "The clock repair was applied, but no timestamp had an hour in 1-7."
    return (clock12_to_24(timestamps) if applied else timestamps), {
        "requested": bool(requested),
        "applied": applied,
        "affected_rows": affected if applied else 0,
        "detected_24h_values": has_afternoon_24h,
        "note": note,
    }


# ------------------------------------------------------------------------ prepare
def prepare_upload(
    data: bytes,
    filename: str,
    bundle: ModelBundle,
    *,
    max_rows: int,
    max_upload_bytes: int,
    clock_repair: bool = True,
) -> PreparedUpload:
    if len(data) > max_upload_bytes:
        raise UploadError(
            "file_too_large",
            f"The file is {len(data) / 1_048_576:.1f} MB; the limit is {max_upload_bytes / 1_048_576:.0f} MB.",
            {"max_upload_mb": max_upload_bytes // 1_048_576},
        )

    frame = read_csv_bytes(data, filename)
    frame, renamed_columns = normalize_columns(frame)
    input_rows = int(len(frame))

    raw_columns = bundle.raw_columns
    required = list(dict.fromkeys(raw_columns + REQUIRED_METADATA))
    missing = [c for c in required if c not in frame.columns]
    if missing:
        raise UploadError(
            "schema_missing_columns",
            "The file does not match the frozen model's feature contract: "
            f"{len(missing)} required column(s) are missing.",
            {"missing_columns": missing[:40], "missing_count": len(missing), "required_count": len(required)},
        )

    if input_rows > max_rows:
        raise UploadError(
            "too_many_rows",
            f"The file has {input_rows:,} rows; this application accepts at most {max_rows:,} per run. "
            "Split the file into smaller windows rather than silently sampling it.",
            {"rows": input_rows, "max_rows": max_rows},
        )

    label_columns_present = [c for c in LABEL_COLUMNS if c in frame.columns]
    extra_columns = [
        c for c in frame.columns if c not in raw_columns and c not in KEEP_METADATA and c not in LABEL_COLUMNS
    ]

    # Blank records: every field is missing.  Counted and rejected, never silently discarded.
    blank_mask = frame.isna().all(axis=1)
    blank_count = int(blank_mask.sum())
    blank_rows = frame.index[blank_mask] + 2
    frame = frame.loc[~blank_mask].copy()

    # Numeric coercion; report non-numeric strings and infinities before imputation.
    non_numeric: dict[str, int] = {}
    inf_values: dict[str, int] = {}
    for column in raw_columns:
        series = frame[column]
        numeric = pd.to_numeric(series, errors="coerce")
        bad = int((series.notna() & numeric.isna()).sum())
        if bad:
            non_numeric[column] = bad
        frame[column] = numeric
    if len(frame):
        raw_matrix = frame[raw_columns].to_numpy(dtype="float64")
        inf_mask = np.isinf(raw_matrix)
        if inf_mask.any():
            for idx, column in enumerate(raw_columns):
                count = int(inf_mask[:, idx].sum())
                if count:
                    inf_values[column] = count
            frame.loc[:, raw_columns] = frame[raw_columns].replace([np.inf, -np.inf], np.nan)

    # Records with no usable predictor at all cannot be scored meaningfully.
    no_feature_mask = frame[raw_columns].isna().all(axis=1)
    no_feature_count = int(no_feature_mask.sum())
    no_feature_rows = frame.index[no_feature_mask] + 2
    frame = frame.loc[~no_feature_mask].copy()

    rejected = pd.concat(
        [
            pd.DataFrame({"csv_row": blank_rows, "reason": "blank_record"}),
            pd.DataFrame({"csv_row": no_feature_rows, "reason": "no_feature_values"}),
        ],
        ignore_index=True,
    ).sort_values("csv_row", kind="stable")

    if frame.empty:
        raise UploadError(
            "no_valid_rows",
            "No usable rows remain after removing blank records and records with no feature values.",
            {"rejected": {"blank_record": blank_count, "no_feature_values": no_feature_count}},
        )

    # Metadata needed by incident analysis.  Destination fields are optional;
    # the app keeps the row but labels the missing target explicitly.
    frame["Source IP"] = frame["Source IP"].astype("string").fillna("unknown").str.strip()
    if "Destination IP" not in frame.columns:
        frame["Destination IP"] = "unknown"
    else:
        frame["Destination IP"] = frame["Destination IP"].astype("string").fillna("unknown").str.strip()
    if "Destination Port" not in frame.columns:
        frame["Destination Port"] = -1
    else:
        frame["Destination Port"] = pd.to_numeric(frame["Destination Port"], errors="coerce").fillna(-1).astype("int64")
    if "Protocol" in frame.columns:
        frame["Protocol"] = pd.to_numeric(frame["Protocol"], errors="coerce").fillna(-1).astype("int64")

    timestamps, timestamp_method, parsed_count = parse_timestamps(frame["Timestamp"])
    timestamps, clock_info = apply_clock_rule(timestamps, clock_repair)
    timestamp_failed = int(len(timestamps) - parsed_count)
    frame["timestamp"] = timestamps
    frame["csv_row"] = frame.index + 2
    frame["_row_id"] = np.arange(len(frame), dtype="int64")

    missing_values = {c: int(n) for c, n in frame[raw_columns].isna().sum().items() if int(n) > 0}
    duplicate_mask = frame.duplicated(subset=raw_columns, keep="first")
    duplicate_count = int(duplicate_mask.sum())
    frame["is_duplicate"] = duplicate_mask.to_numpy()

    warnings_list: list[str] = []
    if blank_count:
        warnings_list.append(f"{blank_count:,} blank record(s) were removed and counted.")
    if no_feature_count:
        warnings_list.append(f"{no_feature_count:,} record(s) with no feature values were removed and counted.")
    if timestamp_failed:
        warnings_list.append(
            f"{timestamp_failed:,} timestamp(s) could not be parsed; those rows are scored but cannot be placed on the incident timeline."
        )
    if clock_info["applied"]:
        warnings_list.append(clock_info["note"])
    if label_columns_present:
        warnings_list.append(
            "Ground-truth label columns were present and ignored for inference: " + ", ".join(label_columns_present) + "."
        )
    if duplicate_count:
        warnings_list.append(
            f"{duplicate_count:,} duplicate feature row(s) were kept and flagged; they are not assumed to be harmless."
        )
    if non_numeric:
        warnings_list.append(
            f"{sum(non_numeric.values()):,} non-numeric value(s) were treated as missing and imputed by the frozen pipeline."
        )
    if inf_values:
        warnings_list.append(
            f"{sum(inf_values.values()):,} infinite value(s) were treated as missing and imputed by the frozen pipeline."
        )
    if extra_columns:
        warnings_list.append(f"{len(extra_columns)} extra column(s) were ignored for inference.")

    quality = {
        "input_rows": input_rows,
        "accepted_rows": int(len(frame)),
        "rejected_rows": int(blank_count + no_feature_count),
        "rejected": {"blank_record": blank_count, "no_feature_values": no_feature_count},
        "row_accounting_ok": int(blank_count + no_feature_count + len(frame)) == input_rows,
        "duplicate_feature_rows": duplicate_count,
        "missing_values": dict(sorted(missing_values.items(), key=lambda item: -item[1])),
        "missing_value_cells": int(sum(missing_values.values())),
        "inf_values": inf_values,
        "non_numeric_values": non_numeric,
        "timestamp": {
            "method": timestamp_method,
            "parsed": parsed_count,
            "failed": timestamp_failed,
            **clock_info,
        },
        "columns": {
            "n_columns": int(frame.shape[1]),
            "required_columns": len(required),
            "missing_columns": [],
            "extra_columns": extra_columns[:MAX_REPORTED_COLUMNS],
            "extra_column_count": len(extra_columns),
            "renamed_columns": renamed_columns[:MAX_REPORTED_COLUMNS],
            "label_columns_present": label_columns_present,
        },
        "limits": {"max_rows": max_rows, "max_upload_mb": max_upload_bytes // 1_048_576},
        "warnings": warnings_list,
    }

    return PreparedUpload(
        flows=frame.reset_index(drop=True),
        quality=quality,
        rejected=rejected.reset_index(drop=True),
        filename=Path(filename or "upload.csv").name,
        n_bytes=len(data),
        input_sha256=hashlib.sha256(data).hexdigest(),
        label_present=bool(label_columns_present),
    )
