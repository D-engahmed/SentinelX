import hashlib
import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import export_security_handoff as ex  # noqa: E402


def test_handoff_family_renames_and_rejects_unknown():
    assert ex.handoff_family("BENIGN", "Benign") == "BENIGN"
    assert ex.handoff_family("PortScan", "Reconnaissance") == "PortScan"
    assert ex.handoff_family("FTP-Patator", "Brute Force") == "BruteForce"
    assert ex.handoff_family("Web Attack - XSS", "Web Attack") == "WebAttack"
    with pytest.raises(ValueError):
        ex.handoff_family("Mystery", "Weird")


def test_family_probabilities_add_classes_of_one_family_and_sum_to_one():
    classes = ["BENIGN", "DoS Hulk", "DoS slowloris", "PortScan"]
    family_of = {"BENIGN": "BENIGN", "DoS Hulk": "DoS", "DoS slowloris": "DoS", "PortScan": "PortScan"}
    proba = np.array([[0.1, 0.2, 0.3, 0.4], [1.0, 0.0, 0.0, 0.0]])
    out = ex.family_probabilities(proba, classes, family_of)
    assert list(out.columns) == ["proba_BENIGN", "proba_DoS", "proba_PortScan"]
    assert out.loc[0, "proba_DoS"] == pytest.approx(0.5) and np.allclose(out.sum(axis=1), 1)
    assert ex.predicted_family(out).tolist() == ["DoS", "BENIGN"]


def test_family_confusion_is_square_and_weighted():
    true = pd.Series(["BENIGN", "BENIGN", "DoS", "DoS"])
    pred = pd.Series(["BENIGN", "DoS", "DoS", "DoS"])
    counts, weighted = ex.family_confusion(true, pred, pd.Series([1.0, 2.0, 3.0, 4.0]))
    assert counts.loc["BENIGN", "DoS"] == 1 and counts.loc["DoS", "DoS"] == 2 and counts.shape == (2, 2)
    assert weighted.loc["BENIGN", "DoS"] == 2.0 and weighted.loc["DoS", "DoS"] == 7.0


def test_calibration_perfect_and_overconfident():
    rng = np.random.default_rng(0)
    p = rng.uniform(0, 1, 20_000)
    y_good = (rng.uniform(0, 1, p.size) < p).astype(int)
    _, good = ex.calibration_summary(p, y_good, np.ones(p.size))
    assert good["ece_weighted"] < 0.02
    _, bad = ex.calibration_summary(np.full(p.size, 0.99), y_good, np.ones(p.size))   # always 99% sure
    assert bad["ece_weighted"] > 0.3


def test_calibration_weights_change_ece():
    score, y = np.array([0.9, 0.9, 0.1]), np.array([1, 0, 0])
    _, a = ex.calibration_summary(score, y, np.array([1.0, 1.0, 1.0]))
    _, b = ex.calibration_summary(score, y, np.array([1.0, 1.0, 100.0]))
    assert a["ece_weighted"] != b["ece_weighted"]


def test_timestamps_are_iso_without_t():
    ts = pd.Series(pd.to_datetime(["2017-07-03 13:05:09"]))
    assert ex.format_timestamps(ts).tolist() == ["2017-07-03 13:05:09"]


# ------------------------------------------------------------------------------- end-to-end on a fabricated project
def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def project(tmp_path: Path):
    rng = np.random.default_rng(1)
    paths = ex.Paths.from_env(tmp_path)
    for d in (paths.processed, paths.sample, paths.phase2, paths.prep, paths.adv, paths.evaluation, paths.models / "advanced"):
        d.mkdir(parents=True, exist_ok=True)
    labels = ["BENIGN"] * 300 + ["DoS Hulk"] * 120 + ["PortScan"] * 120 + ["FTP-Patator"] * 90 + ["Heartbleed"] * 12
    family = {"BENIGN": "Benign", "DoS Hulk": "DoS", "PortScan": "Reconnaissance", "FTP-Patator": "Brute Force", "Heartbleed": "Heartbleed"}
    n = len(labels)
    meta = pd.DataFrame({"source_file": ["Monday"] * n, "source_row": np.arange(1, n + 1), "label_canonical": labels})
    meta["label_family"] = meta["label_canonical"].map(family)
    meta["is_attack"] = (meta["label_canonical"] != "BENIGN").astype(int)
    meta["sampling_weight"] = rng.uniform(1, 5, n)
    meta["split_block"] = 0
    meta["partition"] = np.where(meta["label_canonical"] == "Heartbleed", "train", rng.choice(["train", "validation", "test"], n, p=[0.6, 0.2, 0.2]))
    centre = {l: i * 3.0 for i, l in enumerate(dict.fromkeys(labels))}
    X = pd.DataFrame(rng.normal(size=(n, 3)) + np.array([[centre[l]] * 3 for l in labels]), columns=["f1", "f2", "f3"]).astype("float32")
    meta.to_parquet(paths.processed / "meta_representative.parquet", index=False)
    pd.concat([meta[["source_file", "source_row", "partition"]], X], axis=1).to_parquet(paths.processed / "X_set.parquet", index=False)
    (paths.prep / "feature_contract_set.json").write_text(json.dumps({"output_columns": ["f1", "f2", "f3"]}))
    stamps = pd.Series(pd.date_range("2017-07-03 01:00", periods=n, freq="min"))
    stamps.iloc[5] = pd.NaT
    raw = pd.DataFrame({"source_file": "Monday", "source_row": meta["source_row"], "partition": meta["partition"], "Source IP": [f"10.0.0.{i % 7}" for i in range(n)], "timestamp_parsed": stamps})
    raw.to_parquet(paths.sample / "cic_ids2017_representative.parquet", index=False)

    is_tr = (meta["partition"] == "train").to_numpy()
    model_b = RandomForestClassifier(20, random_state=0).fit(X[is_tr], meta.loc[is_tr, "is_attack"])
    model_m = RandomForestClassifier(20, random_state=0).fit(X[is_tr], meta.loc[is_tr, "label_canonical"])
    pb, pm = paths.models / "advanced" / "frozen_binary.joblib", paths.models / "advanced" / "frozen_multiclass.joblib"
    joblib.dump(model_b, pb), joblib.dump(model_m, pm)
    is_te = (meta["partition"] == "test").to_numpy()
    score = model_b.predict_proba(X[is_te])[:, 1]
    pred = meta[is_te][["source_file", "source_row", "label_canonical", "label_family", "is_attack", "sampling_weight", "split_block"]].reset_index(drop=True)
    pred = pred.assign(score_binary=score, alert=score >= 0.5, pred_label=model_m.predict(X[is_te]))
    pred.to_parquet(paths.processed / "test_predictions.parquet", index=False)

    frozen = {"seed": 42, "binary": {"model_path": str(pb), "model_sha256": sha(pb), "feature_set": "set", "input_matrix_sha256": sha(paths.processed / "X_set.parquet")},
              "multiclass": {"model_path": str(pm), "model_sha256": sha(pm), "feature_set": "set", "input_matrix_sha256": sha(paths.processed / "X_set.parquet")}}
    (paths.adv / "frozen_selection.json").write_text(json.dumps(frozen))
    (paths.adv / "06_run_manifest.json").write_text(json.dumps({"outputs": {"frozen_selection.json": sha(paths.adv / "frozen_selection.json")}}))
    (paths.prep / "04_run_manifest.json").write_text(json.dumps({"outputs": {"meta_representative": {"sha256": sha(paths.processed / "meta_representative.parquet")}}}))
    (paths.evaluation / "07_run_manifest.json").write_text(json.dumps({"outputs": {"test_predictions": {"sha256": sha(paths.processed / "test_predictions.parquet")}}}))
    (paths.phase2 / "01_run_manifest.json").write_text(json.dumps({"config": {"seed": 42, "min_blocks": 7}, "samples": {"representative": {"rows_by_partition": {"test": int(is_te.sum())}}}}))
    return paths, meta, is_te


def fake_clock(series, pm_below):
    return series.where(series.dt.hour >= pm_below, series + pd.Timedelta(hours=12))


def test_export_writes_consistent_files(project):
    paths, meta, is_te = project
    facts = ex.run(paths, pm_below=8, clock_fn=fake_clock)
    flows = pd.read_csv(paths.out / "cic_ids2017_test_flows.csv")
    truth = pd.read_csv(paths.out / "cic_ids2017_test_flows_truth.csv")

    assert list(flows.columns)[:3] == ["src_ip", "timestamp", "score"] and not any("file" in c.lower() for c in flows.columns)
    assert [c for c in flows.columns if c.startswith("proba_")] == ["proba_BENIGN", "proba_BruteForce", "proba_DoS", "proba_Heartbleed", "proba_PortScan"]
    assert np.allclose(flows.filter(like="proba_").sum(axis=1), 1, atol=1e-4)
    assert pd.to_datetime(flows["timestamp"], format=ex.TIMESTAMP_FORMAT).is_monotonic_increasing
    assert flows["timestamp"].str.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$").all()
    assert len(flows) == len(truth) == int(is_te.sum()) - facts["dropped_without_time"] and truth["row_id"].tolist() == list(range(len(truth)))
    assert set(truth["family"]) <= set(ex.HANDOFF_FAMILIES) and "Reconnaissance" not in set(truth["family"])
    assert facts["families_absent_from_test"] == ["Heartbleed"]            # present in train only
    assert 0.9 < facts["family_accuracy"] <= 1.0 and facts["argmax_agreement"] == 1.0
    confusion = pd.read_csv(paths.out / "confusion_family_counts.csv", index_col="true_family")
    assert confusion.to_numpy().sum() == len(truth)
    readme = (paths.out / "README.md").read_text()
    assert "Heartbleed" in readme and "naive local" in readme and "weighted sample" in readme
    assert json.loads((paths.out / "calibration_summary.json").read_text())["bins"] == 10


def test_export_logs_every_test_access(project):
    paths, _, _ = project
    ex.run(paths, clock_fn=fake_clock)
    ex.run(paths, clock_fn=fake_clock)
    ledger = json.loads((paths.evaluation / "test_access_ledger.json").read_text())["evaluations"]
    assert [e["re_evaluation"] for e in ledger] == [False, True]


def test_export_refuses_a_tampered_artifact(project):
    paths, _, _ = project
    pred = pd.read_parquet(paths.processed / "test_predictions.parquet")
    pred["score_binary"] = 0.5
    pred.to_parquet(paths.processed / "test_predictions.parquet", index=False)
    with pytest.raises(RuntimeError, match="differ from their recorded"):
        ex.run(paths, clock_fn=fake_clock)
    assert not (paths.evaluation / "test_access_ledger.json").exists()     # refused before any test access
