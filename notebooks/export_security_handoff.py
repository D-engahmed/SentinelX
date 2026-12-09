#!/usr/bin/env python
"""Export the CIC-IDS2017 test-split hand-off for the security / GRC side.

Read-only on every pipeline artifact. Needs the artifacts of notebooks 01-07, loads the frozen multiclass
model for inference only (no fitting, no tuning), and appends one entry to the test-access ledger.

Outputs (in reports/security_handoff_cic_ids2017/):
  cic_ids2017_test_flows.csv        src_ip, timestamp, score, proba_<family>  (one row per test flow)
  cic_ids2017_test_flows_truth.csv  row_id, family, label, predicted_family, alert, sampling_weight  (same row order)
  confusion_family_counts.csv       true family (rows) x predicted family (columns), flows in the sample
  confusion_family_weighted.csv     the same, weighted by sampling_weight (estimated real flows)
  calibration_reliability.csv       reliability table of `score`
  calibration_summary.json          ECE (weighted and unweighted), Brier, calibration status
  README.md, handoff_facts.json     what the files contain, and the answers to the format questions

Run:  python scripts/export_security_handoff.py
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

import joblib
import numpy as np
import pandas as pd

KEYS = ["source_file", "source_row"]
HANDOFF_FAMILIES = ["BENIGN", "DDoS", "DoS", "PortScan", "BruteForce", "WebAttack", "Botnet", "Infiltration", "Heartbleed"]
FAMILY_RENAME = {"Reconnaissance": "PortScan", "Brute Force": "BruteForce", "Web Attack": "WebAttack"}   # our name -> hand-off name
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"
MIN_ARGMAX_AGREEMENT = 0.999      # recomputed multiclass predictions must match the stored ones


# --------------------------------------------------------------------------------------------- pure helpers
def handoff_family(label_canonical: str, label_family: str) -> str:
    """Family name in the hand-off vocabulary. Fails loudly instead of guessing."""
    if label_canonical == "BENIGN":
        return "BENIGN"
    family = FAMILY_RENAME.get(label_family, label_family)
    if family not in HANDOFF_FAMILIES:
        raise ValueError(f"No hand-off family for label {label_canonical!r} (family {label_family!r}); extend FAMILY_RENAME.")
    return family


def family_probabilities(proba: np.ndarray, classes: list[str], family_of: dict[str, str]) -> pd.DataFrame:
    """Class probabilities -> family probabilities (classes of one family are disjoint events, so they add up)."""
    by_class = pd.DataFrame(proba, columns=[family_of[c] for c in classes])
    by_family = by_class.T.groupby(level=0).sum().T
    ordered = ["BENIGN"] + sorted(c for c in by_family.columns if c != "BENIGN")
    return by_family[ordered].add_prefix("proba_")


def predicted_family(probabilities: pd.DataFrame) -> pd.Series:
    return probabilities.idxmax(axis=1).str.removeprefix("proba_")


def family_confusion(true: pd.Series, pred: pd.Series, weight: pd.Series) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Square matrices (true family in rows, predicted family in columns): flow counts and summed sampling weights."""
    present = set(true) | set(pred)
    labels = [f for f in HANDOFF_FAMILIES if f in present]
    frame = pd.DataFrame({"true_family": true.to_numpy(), "predicted_family": pred.to_numpy(), "w": weight.to_numpy()})
    grouped = frame.groupby(["true_family", "predicted_family"])
    counts = grouped.size().unstack(fill_value=0).reindex(index=labels, columns=labels, fill_value=0)
    weighted = grouped["w"].sum().unstack(fill_value=0.0).reindex(index=labels, columns=labels, fill_value=0.0)
    return counts, weighted


def reliability_table(score: np.ndarray, y: np.ndarray, weight: np.ndarray, bins: int = 10) -> pd.DataFrame:
    """Same binning as notebook 07: equal-width bins on [0, 1]; empty bins are left out."""
    edges = np.linspace(0, 1, bins + 1)
    index = np.clip(np.digitize(score, edges) - 1, 0, bins - 1)
    rows = []
    for b in range(bins):
        in_bin = index == b
        if in_bin.any():
            rows.append({"bin": f"[{edges[b]:.1f}, {edges[b + 1]:.1f})", "n_rows": int(in_bin.sum()), "weight": float(weight[in_bin].sum()),
                         "mean_score": float(np.average(score[in_bin], weights=weight[in_bin])),
                         "observed_attack_rate": float(np.average(y[in_bin], weights=weight[in_bin]))})
    return pd.DataFrame(rows)


def expected_calibration_error(table: pd.DataFrame) -> float:
    share = table["weight"] / table["weight"].sum()
    return float((share * (table["mean_score"] - table["observed_attack_rate"]).abs()).sum())


def calibration_summary(score: np.ndarray, y: np.ndarray, weight: np.ndarray, bins: int = 10) -> tuple[pd.DataFrame, dict]:
    weighted = reliability_table(score, y, weight, bins)
    unweighted = reliability_table(score, y, np.ones_like(weight), bins)
    summary = {"bins": bins, "ece_weighted": expected_calibration_error(weighted), "ece_unweighted": expected_calibration_error(unweighted),
               "brier_weighted": float(np.average((score - y) ** 2, weights=weight)),
               "score_is": "raw probability output of the frozen binary model; no calibrator (e.g. IsotonicCalibrator) was applied"}
    return weighted, summary


def format_timestamps(timestamps: pd.Series) -> pd.Series:
    return timestamps.dt.strftime(TIMESTAMP_FORMAT)


def sha256_file(path: Path, block: int = 1 << 23) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(block):
            digest.update(chunk)
    return digest.hexdigest()


# --------------------------------------------------------------------------------------------- locations
@dataclass(frozen=True)
class Paths:
    root: Path
    sample: Path
    processed: Path
    phase2: Path
    prep: Path
    adv: Path
    evaluation: Path
    models: Path
    out: Path

    @classmethod
    def from_env(cls, root: Path) -> "Paths":
        def get(variable: str, default: Path) -> Path:
            return Path(os.environ.get(variable, default)).resolve()
        root = Path(os.environ.get("SENTINELX_ROOT", root)).resolve()
        return cls(root=root,
                   sample=get("SENTINELX_SAMPLE_DIR", root / "data" / "samples" / "cic_ids2017"),
                   processed=get("SENTINELX_PROCESSED_DIR", root / "data" / "processed" / "cic_ids2017"),
                   phase2=get("SENTINELX_PHASE2_REPORT_DIR", root / "reports" / "phase2_sampling"),
                   prep=get("SENTINELX_PREPROCESSING_REPORT_DIR", root / "reports" / "preprocessing_cic_ids2017"),
                   adv=get("SENTINELX_ADVANCED_REPORT_DIR", root / "reports" / "advanced_models_cic_ids2017"),
                   evaluation=get("SENTINELX_EVALUATION_REPORT_DIR", root / "reports" / "evaluation_cic_ids2017"),
                   models=get("SENTINELX_MODELS_DIR", root / "models"),
                   out=get("SENTINELX_HANDOFF_DIR", root / "reports" / "security_handoff_cic_ids2017"))


def read_json(path: Path) -> dict:
    if not path.is_file():
        raise FileNotFoundError(f"{path} not found. Run notebooks 01 to 07 first.")
    return json.loads(path.read_text(encoding="utf-8"))


def model_file(recorded: str, models_dir: Path) -> Path:
    """The path recorded at freeze time, or the same file name under models/advanced (other machine)."""
    path = Path(recorded)
    return path if path.is_file() else models_dir / "advanced" / path.name


def verify_artifacts(paths: Paths, frozen: dict, m4: dict, m6: dict, m7: dict) -> dict[str, Path]:
    """Same integrity checks as notebook 07 for everything this export reads. Returns the resolved model paths."""
    fb, fm = frozen["binary"], frozen["multiclass"]
    binary_path, multiclass_path = model_file(fb["model_path"], paths.models), model_file(fm["model_path"], paths.models)
    predictions = paths.processed / "test_predictions.parquet"
    checks = {"frozen_selection.json vs notebook 06": sha256_file(paths.adv / "frozen_selection.json") == m6["outputs"]["frozen_selection.json"],
              "test_predictions vs notebook 07": sha256_file(predictions) == m7["outputs"]["test_predictions"]["sha256"],
              "frozen binary model": sha256_file(binary_path) == fb["model_sha256"],
              "frozen multiclass model": sha256_file(multiclass_path) == fm["model_sha256"],
              "meta vs notebook 04": sha256_file(paths.processed / "meta_representative.parquet") == m4["outputs"]["meta_representative"]["sha256"],
              "multiclass matrix": sha256_file(paths.processed / f"X_{fm['feature_set']}.parquet") == fm["input_matrix_sha256"]}
    failed = [name for name, ok in checks.items() if not ok]
    if failed:
        raise RuntimeError(f"Artifacts differ from their recorded SHA-256 values: {failed}")
    return {"binary": binary_path, "multiclass": multiclass_path, "predictions": predictions}


def log_test_access(paths: Paths, frozen_sha: str, model_hashes: list[str]) -> dict:
    """Every read of test rows is logged, as in notebook 07."""
    ledger_path = paths.evaluation / "test_access_ledger.json"
    ledger = json.loads(ledger_path.read_text(encoding="utf-8")) if ledger_path.is_file() else {"evaluations": []}
    entry = {"timestamp_utc": pd.Timestamp.now(tz="UTC").isoformat(timespec="seconds"), "notebook": "scripts/export_security_handoff.py",
             "re_evaluation": bool(ledger["evaluations"]), "frozen_selection_sha256": frozen_sha, "models_evaluated": model_hashes,
             "purpose": "inference-only export of test-split scores and family probabilities for the security hand-off (no selection use)"}
    ledger["evaluations"].append(entry)
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    ledger_path.write_text(json.dumps(ledger, indent=2), encoding="utf-8")
    return entry


# --------------------------------------------------------------------------------------------- the export
def load_test_inputs(paths: Paths, frozen: dict, model_paths: dict[str, Path]) -> dict:
    fb, fm = frozen["binary"], frozen["multiclass"]
    only_test = [("partition", "==", "test")]
    predictions = pd.read_parquet(model_paths["predictions"]).reset_index(drop=True)
    meta = pd.read_parquet(paths.processed / "meta_representative.parquet", columns=KEYS + ["partition", "label_canonical", "label_family"])
    raw = pd.read_parquet(paths.sample / "cic_ids2017_representative.parquet", columns=KEYS + ["Source IP", "timestamp_parsed"], filters=only_test).reset_index(drop=True)
    matrix = pd.read_parquet(paths.processed / f"X_{fm['feature_set']}.parquet", filters=only_test).reset_index(drop=True)
    contract = read_json(paths.prep / f"feature_contract_{fm['feature_set']}.json")
    features = [c for c in matrix.columns if c not in KEYS + ["partition"]]
    if features != contract["output_columns"]:
        raise RuntimeError("Matrix columns differ from the feature contract.")
    for name, frame in (("sample", raw), ("matrix", matrix)):
        if not frame[KEYS].equals(predictions[KEYS]):
            raise RuntimeError(f"{name} rows are not aligned with test_predictions.parquet.")
    return {"predictions": predictions, "raw": raw, "X": matrix[features], "meta": meta, "binary": joblib.load(model_paths["binary"]),
            "multiclass": joblib.load(model_paths["multiclass"])}


def build_tables(inputs: dict, pm_below: int, clock_fn: Callable) -> dict:
    pred, raw, meta = inputs["predictions"], inputs["raw"], inputs["meta"]
    binary, multiclass = inputs["binary"], inputs["multiclass"]
    if not hasattr(binary, "predict_proba"):
        raise RuntimeError("The frozen binary model has no probability output, so `score` would not be an attack probability.")
    if not hasattr(multiclass, "predict_proba"):
        raise RuntimeError("The frozen multiclass model has no probability output; per-class probabilities cannot be exported.")

    classes = [str(c) for c in multiclass.classes_]
    class_proba = multiclass.predict_proba(inputs["X"])
    agreement = float((np.asarray(multiclass.classes_)[class_proba.argmax(axis=1)] == pred["pred_label"].to_numpy()).mean())
    if agreement < MIN_ARGMAX_AGREEMENT:
        raise RuntimeError(f"Recomputed multiclass predictions match the stored ones for only {agreement:.4%} of rows; stop and investigate.")

    label_family = meta.drop_duplicates("label_canonical").set_index("label_canonical")["label_family"]
    family_of = {c: handoff_family(c, label_family[c]) for c in classes}
    probabilities = family_probabilities(class_proba, classes, family_of)
    sums = probabilities.sum(axis=1)
    if not np.allclose(sums, 1.0, atol=1e-4):
        raise RuntimeError(f"Family probabilities do not sum to 1 (range {sums.min():.6f}-{sums.max():.6f}).")
    score = pred["score_binary"].to_numpy(dtype="float64")
    if not ((score >= 0) & (score <= 1)).all():
        raise RuntimeError("score_binary has values outside [0, 1].")

    corrected = clock_fn(raw["timestamp_parsed"], pm_below=pm_below)
    true_family = [handoff_family(c, f) for c, f in zip(pred["label_canonical"], pred["label_family"])]
    flows = pd.concat([pd.DataFrame({"src_ip": raw["Source IP"].to_numpy(), "timestamp": corrected.to_numpy(), "score": score}), probabilities], axis=1)
    truth = pd.DataFrame({"family": true_family, "label": pred["label_canonical"].to_numpy(), "predicted_family": predicted_family(probabilities).to_numpy(),
                          "alert": pred["alert"].to_numpy(dtype=bool), "sampling_weight": pred["sampling_weight"].to_numpy(dtype="float64"),
                          "is_attack": pred["is_attack"].to_numpy(dtype=int)})
    dropped_without_time = int(flows["timestamp"].isna().sum())
    keep = flows["timestamp"].notna().to_numpy()
    order = np.argsort(flows.loc[keep, "timestamp"].to_numpy(), kind="stable")
    flows, truth = flows[keep].iloc[order].reset_index(drop=True), truth[keep].iloc[order].reset_index(drop=True)
    truth.insert(0, "row_id", np.arange(len(truth)))
    flows["timestamp"] = format_timestamps(flows["timestamp"])
    return {"flows": flows, "truth": truth, "dropped_without_time": dropped_without_time, "argmax_agreement": agreement, "family_of": family_of}


def describe_split(m2: dict, seed: int) -> dict:
    config = m2.get("config", {})
    keys = ("split_fractions", "min_rows_per_block", "min_blocks", "max_blocks", "embargo_block_share")
    return {"method": ("Blocked split inside every (source file x label) stratum: rows are taken in file order (which is close to, but not strictly, "
                       "chronological), cut into contiguous blocks, and whole blocks are assigned to train / validation / test. Rows next to a partition "
                       "change are dropped as an embargo, and rows with identical feature vectors never span two partitions. Strata too small to split "
                       "stay entirely in train. It is NOT a random row-level split and NOT one global time cut."),
            "seed": seed, "parameters": {k: config[k] for k in keys if k in config},
            "rows_by_partition": m2.get("samples", {}).get("representative", {}).get("rows_by_partition")}


def render_readme(facts: dict) -> str:
    missing = facts["families_absent_from_test"]
    lines = [
        "# SentinelX -> security hand-off: CIC-IDS2017, test split", "",
        f"Generated {facts['generated_utc']} by `scripts/export_security_handoff.py`. All numbers come from the frozen models; nothing was refitted.", "",
        "## Files", "",
        "- `cic_ids2017_test_flows.csv`: Format 1. Columns `src_ip, timestamp, score, proba_<family>` (one row per test flow, sorted by timestamp). Has no source-file column.",
        "- `cic_ids2017_test_flows_truth.csv`: same row order (`row_id` = row position). True `family`, fine-grained `label`, `predicted_family`, `alert`, `sampling_weight`. Keep it out of anything that feeds the model.",
        "- `confusion_family_counts.csv`, `confusion_family_weighted.csv`: C1, true family in rows, predicted family in columns.",
        "- `calibration_reliability.csv`, `calibration_summary.json`: C2.", "",
        "## Format rules (B)", "",
        f"1. **Timestamps** are the repaired values: day-first parse, 12-hour clock without AM/PM repaired by adding 12 h to hours 1-{facts['pm_below'] - 1} "
        "(`clock12_to_24`). They are **naive local capture time** (no time zone). The repair is an evidence-supported assumption, tested against file names and "
        f"file contiguity in notebook 08, not verified against the official capture schedule. {facts['dropped_without_time']} test flow(s) had no parseable timestamp and are not in the file.",
        "2. **src_ip** is the raw `Source IP` column of the flow record, not direction-corrected. It is the column notebook 08 groups incidents by.",
        f"3. **Families** use the names `{', '.join(HANDOFF_FAMILIES)}`. Our internal names are renamed ({', '.join(f'{a} -> {b}' for a, b in FAMILY_RENAME.items())}). "
        "`proba_<family>` sums the multiclass model's probabilities over the classes of that family; the columns of one row sum to 1.",
        f"4. No source-file column is exported. Test flows: {facts['n_flows']:,}.", "",
        "## Families that have no test rows", "",
        (f"**{', '.join(missing)}** have no rows in the test split (their strata were too small to split and stay in train), so they cannot appear in these files; "
         "no honest test estimate exists for them." if missing else "Every family has at least one test row."), "",
        "## Test-split facts (C)", "",
        f"- **Split:** {facts['split']['method']} Seed {facts['split']['seed']}. Parameters: {facts['split']['parameters'] or 'see 01_run_manifest.json'}.",
        f"- **Calibration of `score`:** raw output, no calibrator. Weighted ECE {facts['calibration']['ece_weighted']:.4f}, unweighted ECE {facts['calibration']['ece_unweighted']:.4f}, "
        f"weighted Brier {facts['calibration']['brier_weighted']:.4f}, {facts['calibration']['bins']} equal-width bins. The weighted value is the one notebook 07 reports.",
        f"- **Family confusion:** predicted family = argmax of the `proba_*` columns. The recomputed multiclass predictions match the stored ones for {facts['argmax_agreement']:.3%} of test rows. "
        f"Overall family accuracy on the test flows: {facts['family_accuracy']:.4f} (unweighted), {facts['family_accuracy_weighted']:.4f} (weighted).", "",
        "## Read before building windows", "",
        "The test flows are a **weighted sample** of the real traffic, not a continuous stream: small classes are over-represented, and consecutive flows are missing. "
        "Window sizes, flow counts and noisy-OR values built from these rows are therefore not operational volumes. `sampling_weight` in the truth file estimates how many real flows each row stands for.", ""]
    return "\n".join(lines)


def run(paths: Paths, pm_below: int = 8, clock_fn: Callable | None = None) -> dict:
    if clock_fn is None:
        import sys
        if str(paths.root) not in sys.path:
            sys.path.insert(0, str(paths.root))
        from sentinelx_core.incidents.clock import clock12_to_24 as clock_fn
    m2, m4 = read_json(paths.phase2 / "01_run_manifest.json"), read_json(paths.prep / "04_run_manifest.json")
    m6, m7 = read_json(paths.adv / "06_run_manifest.json"), read_json(paths.evaluation / "07_run_manifest.json")
    frozen = read_json(paths.adv / "frozen_selection.json")
    model_paths = verify_artifacts(paths, frozen, m4, m6, m7)
    log_test_access(paths, sha256_file(paths.adv / "frozen_selection.json"), [frozen["binary"]["model_sha256"], frozen["multiclass"]["model_sha256"]])

    inputs = load_test_inputs(paths, frozen, model_paths)
    tables = build_tables(inputs, pm_below, clock_fn)
    flows, truth = tables["flows"], tables["truth"]
    counts, weighted = family_confusion(truth["family"], truth["predicted_family"], truth["sampling_weight"])
    reliability, calibration = calibration_summary(inputs["predictions"]["score_binary"].to_numpy(dtype="float64"), inputs["predictions"]["is_attack"].to_numpy(dtype=int),
                                                   inputs["predictions"]["sampling_weight"].to_numpy(dtype="float64"))
    all_families = {handoff_family(c, f) for c, f in zip(inputs["meta"]["label_canonical"], inputs["meta"]["label_family"])}
    hit = truth["family"] == truth["predicted_family"]
    facts = {"generated_utc": pd.Timestamp.now(tz="UTC").isoformat(timespec="seconds"), "pm_below": pm_below, "n_flows": len(flows),
             "dropped_without_time": tables["dropped_without_time"], "argmax_agreement": tables["argmax_agreement"],
             "families_absent_from_test": sorted(all_families - set(truth["family"])), "split": describe_split(m2, int(frozen.get("seed", 42))),
             "calibration": calibration, "family_accuracy": float(hit.mean()), "family_accuracy_weighted": float(np.average(hit, weights=truth["sampling_weight"]))}

    paths.out.mkdir(parents=True, exist_ok=True)
    flows.to_csv(paths.out / "cic_ids2017_test_flows.csv", index=False)
    truth.to_csv(paths.out / "cic_ids2017_test_flows_truth.csv", index=False)
    counts.to_csv(paths.out / "confusion_family_counts.csv", index_label="true_family")
    weighted.to_csv(paths.out / "confusion_family_weighted.csv", index_label="true_family")
    reliability.to_csv(paths.out / "calibration_reliability.csv", index=False)
    (paths.out / "calibration_summary.json").write_text(json.dumps(calibration, indent=2), encoding="utf-8")
    (paths.out / "handoff_facts.json").write_text(json.dumps(facts, indent=2, default=str), encoding="utf-8")
    (paths.out / "README.md").write_text(render_readme(facts), encoding="utf-8")
    return facts


if __name__ == "__main__":
    result = run(Paths.from_env(Path(__file__).resolve().parents[1]))
    print(f"Wrote {result['n_flows']:,} flows to {Paths.from_env(Path(__file__).resolve().parents[1]).out}")
    print("Families without test rows:", result["families_absent_from_test"] or "none")
