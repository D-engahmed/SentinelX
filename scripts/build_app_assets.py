"""Build the two static assets used by the Phase 6 analyst application.

1. ``app/assets/demo_cic_ids2017_flows.csv`` — a 1,500-row, attack-dense but
   representative demo in the raw CIC-IDS2017 column layout.  Rows are drawn
   from the Phase 2 representative sample; labels and sampling weights are not
   written to the demo, so the uploaded file behaves like deployment data.
2. ``app/assets/global_importance.json`` — permutation importance for the
   frozen binary model on a reference sample of the *training* partition only.
   The test partition is never used for this asset.

Run from the repository root:

    python scripts/build_app_assets.py

The script is deterministic (fixed seeds) and refuses to overwrite an existing
asset unless ``--force`` is supplied.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import Settings  # noqa: E402
from app.inference import score_flows  # noqa: E402
from app.model_registry import load_bundle  # noqa: E402

SAMPLE_PATH = ROOT / "data" / "samples" / "cic_ids2017" / "cic_ids2017_representative.parquet"

# (canonical label, start, end, maximum rows).  Windows are chosen from the
# representative sample's densest 10-minute bins so the demo contains incidents
# rather than an unhelpful uniform trickle of alerts.  DoS, Web Attack and Brute
# Force have several sub-labels; each is represented explicitly.
DEMO_WINDOWS = [
    ("PortScan", "2017-07-07 02:45", "2017-07-07 03:05", 80),
    ("DDoS", "2017-07-07 03:55", "2017-07-07 04:10", 85),
    ("DoS Hulk", "2017-07-05 10:40", "2017-07-05 11:00", 80),
    ("DoS GoldenEye", "2017-07-05 11:05", "2017-07-05 11:15", 32),
    ("DoS slowloris", "2017-07-05 09:45", "2017-07-05 09:55", 28),
    ("DoS Slowhttptest", "2017-07-05 10:15", "2017-07-05 10:25", 28),
    ("FTP-Patator", "2017-07-04 09:45", "2017-07-04 09:55", 42),
    ("SSH-Patator", "2017-07-04 02:40", "2017-07-04 03:10", 32),
    ("Web Attack - XSS", "2017-07-06 10:15", "2017-07-06 10:30", 42),
    ("Web Attack - Brute Force", "2017-07-06 09:35", "2017-07-06 09:55", 42),
    ("Web Attack - Sql Injection", "2017-07-06 10:35", "2017-07-06 10:50", 12),
    ("Bot", "2017-07-07 10:20", "2017-07-07 10:45", 48),
    ("Infiltration", "2017-07-06 02:25", "2017-07-06 03:35", 36),
    ("Heartbleed", "2017-07-05 03:05", "2017-07-05 03:35", 11),
]
DEMO_TARGET_ROWS = 1500
DEMO_SEED = 20261208
IMPORTANCE_SEED = 20261208


def _parse_timestamps(frame: pd.DataFrame) -> pd.Series:
    return pd.to_datetime(frame["Timestamp"], format="mixed", dayfirst=True, errors="coerce")


def _demo_frame() -> pd.DataFrame:
    sample = pd.read_parquet(SAMPLE_PATH)
    sample = sample.copy()
    sample["_ts"] = _parse_timestamps(sample)
    if sample["_ts"].isna().any():
        raise RuntimeError("The representative sample has timestamps that cannot be parsed.")

    rng = np.random.default_rng(DEMO_SEED)
    picked: list[int] = []
    for label, start, end, limit in DEMO_WINDOWS:
        mask = (sample["label_canonical"] == label) & sample["_ts"].between(start, end, inclusive="both")
        candidates = sample.index[mask].to_list()
        if not candidates:
            raise RuntimeError(f"No demo rows found for {label} between {start} and {end}.")
        rng.shuffle(candidates)
        picked.extend(candidates[: int(limit)])

    attack_target = len(picked)
    benign_target = max(DEMO_TARGET_ROWS - attack_target, 250)
    attack_days = set(sample.loc[picked, "_ts"].dt.date)
    benign_candidates = sample.index[sample["label_family"] == "Benign"].to_list()
    # Keep benign rows close to the attack collection window (July 4-7) plus a
    # small July 3 baseline, so the demo timeline is coherent.
    benign_days = sample.loc[benign_candidates, "_ts"].dt.date
    preferred = [
        index for index, day in zip(benign_candidates, benign_days, strict=False)
        if day in attack_days or day == pd.Timestamp("2017-07-03").date()
    ]
    if len(preferred) < benign_target:
        preferred = benign_candidates
    rng.shuffle(preferred)
    picked.extend(preferred[:benign_target])

    picked = list(dict.fromkeys(picked))
    frame = sample.loc[picked].copy()
    frame = frame.sort_values("_ts", kind="stable").reset_index(drop=True)

    # The app infers these features from raw fields; do not ship them in the demo.
    engineered = {"total_packets", "fwd_packet_share", "fwd_byte_share", "packet_asymmetry", "byte_asymmetry"}
    metadata = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Timestamp"]
    drop = {
        "label_canonical", "label_family", "is_attack", "partition", "split_block",
        "feature_hash", "feature_group_size", "label_conflict", "n_missing", "n_inf",
        "n_unparseable", "timestamp_parsed", "sampling_weight", "source_file", "source_row",
        "Label", "_ts",
    }
    columns = [
        column for column in sample.columns
        if column not in drop and column not in engineered
    ]
    frame = frame[columns + ["_ts"]].copy()
    # The raw CIC export has two "Fwd Header Length" columns.  The sample
    # disambiguates the second one as __dup1; restore the conventional .1 name.
    frame = frame.rename(columns={"Fwd Header Length__dup1": "Fwd Header Length.1"})
    if not set(metadata).issubset(frame.columns):
        raise RuntimeError("Demo frame is missing required metadata columns.")
    # Uniform day-first timestamp text; preserve CIC's 12-hour values so the
    # documented clock-repair option remains meaningful for the demo.
    frame["Timestamp"] = frame["_ts"].dt.strftime("%d/%m/%Y %H:%M:%S")
    frame = frame.drop(columns=["_ts"])
    return frame


def build_demo(path: Path, force: bool) -> None:
    if path.exists() and not force:
        print(f"Keeping existing demo asset: {path}")
        return
    frame = _demo_frame()
    path.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(path, index=False)
    print(f"Wrote {len(frame):,} demo rows to {path} ({path.stat().st_size / 1024:.0f} KB)")


def _importance_frame() -> tuple[list[dict], dict]:
    sample = pd.read_parquet(SAMPLE_PATH)
    train = sample.loc[sample["partition"] == "train"].copy()
    if train.empty:
        raise RuntimeError("The representative sample has no training partition.")
    rng = np.random.default_rng(IMPORTANCE_SEED)
    take = min(6000, len(train))
    reference = train.sample(n=take, random_state=IMPORTANCE_SEED).copy()
    reference["timestamp"] = pd.NaT
    reference["csv_row"] = np.arange(2, len(reference) + 2, dtype="int64")
    reference["_row_id"] = np.arange(len(reference), dtype="int64")
    reference["is_duplicate"] = False

    bundle = load_bundle(Settings.from_env(ROOT))
    scored = score_flows(reference, bundle)
    y = reference["is_attack"].to_numpy(dtype=bool)
    weights = reference["sampling_weight"].to_numpy(dtype="float64")
    if not y.any():
        raise RuntimeError("The importance reference sample contains no attacks.")
    baseline = float(average_precision_score(y, scored.scores["score_binary"].to_numpy(), sample_weight=weights))

    feature_rows: list[dict] = []
    repeats = 3
    for feature_index, feature in enumerate(scored.feature_names):
        drops: list[float] = []
        for _ in range(repeats):
            # Permutation importance: shuffle one frozen-model input column
            # across rows, then measure the drop in weighted average precision.
            permuted = scored.Z.copy()
            order = rng.permutation(len(permuted))
            permuted[:, feature_index] = permuted[order, feature_index]
            model_input = pd.DataFrame(permuted, columns=scored.feature_names, copy=False)
            scores = bundle.binary.predict_proba(model_input)[:, scored.binary_positive_index]
            drops.append(baseline - float(average_precision_score(y, scores, sample_weight=weights)))
        feature_rows.append(
            {
                "feature": str(feature),
                "importance_mean": float(np.mean(drops)),
                "importance_std": float(np.std(drops, ddof=0)),
                "repeats": repeats,
            }
        )
    feature_rows.sort(key=lambda item: item["importance_mean"], reverse=True)
    metadata = {
        "generated_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "method": "permutation_importance",
        "metric": "weighted_average_precision",
        "reference": {
            "source": "data/samples/cic_ids2017/cic_ids2017_representative.parquet",
            "partition": "train",
            "rows": int(len(reference)),
            "repeats": repeats,
            "seed": IMPORTANCE_SEED,
            "note": "The test partition is not used for this app asset.",
        },
        "baseline_weighted_average_precision": baseline,
        "model": {
            "binary_model": bundle.frozen["binary"]["model"],
            "feature_set": bundle.feature_set,
            "alert_threshold": bundle.threshold,
            "frozen_selection_sha256": bundle.frozen_sha,
        },
        "features": feature_rows,
    }
    return feature_rows, metadata


def build_importance(path: Path, force: bool) -> None:
    if path.exists() and not force:
        print(f"Keeping existing importance asset: {path}")
        return
    rows, metadata = _importance_frame()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(metadata, indent=2, ensure_ascii=False, allow_nan=False), encoding="utf-8")
    print(f"Wrote {len(rows)} feature importances to {path}")
    for item in rows[:8]:
        print(f"  {item['feature']:<32} {item['importance_mean']:+.5f}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true", help="Overwrite existing assets.")
    parser.add_argument("--demo-only", action="store_true")
    parser.add_argument("--importance-only", action="store_true")
    args = parser.parse_args()
    settings = Settings.from_env(ROOT)
    settings.ensure_directories()
    if not args.importance_only:
        build_demo(settings.demo_csv_path, args.force)
    if not args.demo_only:
        build_importance(settings.global_importance_path, args.force)


if __name__ == "__main__":
    main()
