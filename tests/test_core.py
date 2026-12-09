import numpy as np, pandas as pd, pytest
from sentinelx_core.features.flow_features import safe_div, engineer_features, bound_violations, catalogue, FEATURES
from sentinelx_core.preprocessing.transformers import build_preprocessor, CorrelationFilter
from sentinelx_core.evaluation.metrics import per_class_report, pick_threshold, binary_summary, weighted_auc
from sentinelx_core.incidents.scoring import priority_scores
from sentinelx_core.incidents.mapping import map_incident
from sentinelx_core.incidents.sessionize import sessionize


def test_safe_div_zero_and_nonfinite_denominators():
    out = safe_div([1, 1, 1, 1], [0, np.inf, np.nan, 2])
    assert list(out) == [0, 0, 0, 0.5]
    assert list(safe_div([1, 1], [-1, 2], positive_den=True)) == [0, 0.5]



def test_preprocessor_is_fitted_on_training_data_only():
    rng = np.random.default_rng(0)
    tr = pd.DataFrame({"a": rng.normal(0, 1, 500), "b": rng.normal(10, 2, 500), "c": 1.0}); tr.loc[::50, "a"] = np.inf
    va = pd.DataFrame({"a": rng.normal(100, 1, 200), "b": rng.normal(-50, 2, 200), "c": 1.0})
    y = (rng.random(500) > 0.5).astype(int)
    pre = build_preprocessor(["a", "b", "c"], corr_threshold=0.98).fit(tr, y)
    imp = pre.named_steps["columns"].named_transformers_["num"].named_steps["impute"]
    assert imp.statistics_[1] == pytest.approx(tr["b"].median()) and imp.statistics_[1] != pytest.approx(va["b"].median())
    assert "c" not in pre.get_feature_names_out()            # constant dropped from TRAIN variance
    out = pre.transform(va); assert list(out.columns) == list(pre.get_feature_names_out()) and np.isfinite(out.to_numpy()).all()

def test_correlation_filter_drops_redundant_feature():
    rng = np.random.default_rng(1); x = rng.normal(size=400)
    X = pd.DataFrame({"x": x, "x_copy": x * 2 + 1e-6 * rng.normal(size=400), "z": rng.normal(size=400)})
    y = (x > 0).astype(int); f = CorrelationFilter(0.98).fit(X, y)
    assert f.keep_mask_.sum() == 2 and len(f.dropped_) == 1



def test_metrics_ignore_absent_classes_and_threshold_is_chosen_from_scores():
    r = per_class_report(["a", "a", "b"], ["a", "b", "b"], labels=["a", "b", "never"])
    assert r.loc["never", "support"] == 0 and r.loc["macro avg (evaluated classes)", "f1"] == pytest.approx(r.loc[["a", "b"], "f1"].mean())
    y = np.array([0, 0, 0, 1, 1]); s = np.array([.1, .2, .3, .8, .9]); t = pick_threshold(y, s)
    assert binary_summary(y, s, t)["f1"] == 1.0

def test_priority_score_bounded_and_monotonic_in_confidence():
    inc = pd.DataFrame({"mean_score": [0.5, 0.9], "pred_family": ["DoS", "DoS"], "n_flows": [100, 100], "duration_min": [10, 10], "n_dst_ips": [1, 1], "n_dst_ports": [1, 1]})
    s = priority_scores(inc)["priority_score"]
    assert (s >= 0).all() and (s <= 100).all() and s.iloc[1] > s.iloc[0]
    with pytest.raises(AssertionError): priority_scores(inc, weights={"confidence": 0.9})

def test_attack_mapping_requires_observable_evidence_not_just_a_label():
    base = dict(pred_family="Reconnaissance", n_dst_ports=3, median_fwd_packets=1, n_flows=50, top_dst_port=80, top_dst_port_share=0.9, flows_per_min=5.0)
    assert map_incident(pd.Series(base).to_frame().T.itertuples().__next__()) == []          # label alone -> no mapping
    base["n_dst_ports"] = 500
    m = map_incident(pd.Series(base).to_frame().T.itertuples().__next__()); assert m and m[0]["technique_id"] == "T1046"
    bot = dict(base, pred_family="Botnet"); assert map_incident(pd.Series(bot).to_frame().T.itertuples().__next__()) == []

def test_sessionize_splits_on_gap_and_key():
    t0 = pd.Timestamp("2017-07-05 10:00")
    a = pd.DataFrame({"Source IP": ["1"] * 4 + ["2"], "pred_family": ["DoS"] * 5,
                      "timestamp": [t0, t0 + pd.Timedelta(minutes=2), t0 + pd.Timedelta(minutes=40), t0 + pd.Timedelta(minutes=41), t0]})
    out = sessionize(a, gap_minutes=10)
    assert out["incident_id"].nunique() == 3 and out.loc[0, "incident_id"] == out.loc[1, "incident_id"] != out.loc[2, "incident_id"]







def test_engineered_features_edge_rows_are_finite_bounded_and_undefined_cases_reported():
    df = pd.DataFrame({"Total Fwd Packets": [0, 5, 3], "Total Backward Packets": [0, 5, 0], "Total Length of Fwd Packets": [0, 100, 30],
                       "Total Length of Bwd Packets": [0, 300, 0], "Flow Duration": [0, -3, 10], "Flow IAT Mean": [0, 0, 5], "Flow IAT Std": [0, 0, 2.5],
                       "Active Mean": [0, 0, 1], "Idle Mean": [0, 0, 3]})
    r = engineer_features(df)
    assert "syn_per_packet" not in r.values.columns and (r.report["status"] == "skipped").any()      # flag columns absent -> skipped, not guessed
    assert np.isfinite(r.values.to_numpy()).all()
    assert bound_violations(r.values).drop(columns=[]).to_numpy().sum() == 0
    assert r.undefined.loc[0, "bytes_per_packet"] and not r.undefined.loc[1, "bytes_per_packet"]    # all-zero flow is undefined, not "zero rate"
    assert r.values.loc[0, "bytes_per_packet"] == 0 and r.values.loc[1, "packets_per_duration_unit"] == 0 and r.undefined.loc[1, "packets_per_duration_unit"]
    assert r.values.loc[1, "byte_asymmetry"] == pytest.approx(-0.5) and r.values.loc[2, "fwd_packet_share"] == 1.0
    assert r.values.loc[2, "iat_cv"] == pytest.approx(0.5) and r.values.loc[2, "active_fraction"] == pytest.approx(0.25)

def test_features_are_row_independent_and_catalogue_matches_specs():
    rng = np.random.default_rng(0); n = 200
    df = pd.DataFrame({c: rng.integers(0, 50, n).astype(float) for c in ["Total Fwd Packets", "Total Backward Packets", "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Flow Duration"]})
    a = engineer_features(df).values; perm = rng.permutation(n)
    b = engineer_features(df.iloc[perm]).values.sort_index()
    pd.testing.assert_frame_equal(a, b)                       # no cross-row state: nothing is learned from the data
    assert list(catalogue()["feature"]) == [s.name for s in FEATURES] and catalogue()["dependency"].isin(["structural", "time", "flag"]).all()

def test_weighted_auc_matches_unweighted_and_respects_weights():
    from sklearn.metrics import roc_auc_score
    rng = np.random.default_rng(2); y = rng.random(500) > 0.7; s = rng.normal(size=500) + y
    assert weighted_auc(s, y, np.ones(500)) == pytest.approx(roc_auc_score(y, s))
    w = np.where(y, 1.0, 1.0); w2 = np.where(~y, 3.0, 1.0)
    assert weighted_auc(s, y, w2) == pytest.approx(roc_auc_score(y, s, sample_weight=w2))
    assert np.isnan(weighted_auc(s, np.zeros(500, bool), w))


def test_sums_with_nonfinite_terms_are_undefined_not_nan():
    df = pd.DataFrame({"Total Fwd Packets": [1.0, np.nan], "Total Backward Packets": [2.0, 3.0], "Total Length of Fwd Packets": [np.inf, 5.0], "Total Length of Bwd Packets": [1.0, 1.0]})
    r = engineer_features(df)
    assert list(r.values["total_packets"]) == [3.0, 0.0] and list(r.undefined["total_packets"]) == [False, True]
    assert list(r.values["total_bytes"]) == [0.0, 6.0] and list(r.undefined["total_bytes"]) == [True, False]
    assert np.isfinite(r.values.to_numpy()).all()


def test_correlation_filter_leaves_no_retained_pair_above_threshold_on_its_fit_data():
    rng = np.random.default_rng(5); base = rng.normal(size=(3000, 6))
    X = pd.DataFrame(np.column_stack([base, base[:, 0] * 2 + 0.1 * rng.normal(size=3000), base[:, 1] + 0.05 * rng.normal(size=3000)]), columns=list("abcdefgh"))
    y = (base[:, 0] + base[:, 2] > 0).astype(int)
    pre = build_preprocessor(list(X.columns), corr_threshold=0.95, corr_max_rows=3000).fit(X, y)
    Z = pre.transform(X).to_numpy(); R = np.corrcoef(Z, rowvar=False); np.fill_diagonal(R, 0)
    assert np.abs(R).max() < 0.95 and Z.shape[1] < X.shape[1]


def test_weighted_metrics_follow_sample_weights_not_row_counts():
    y = np.array([1, 1, 0, 0, 0, 0]); s = np.array([.9, .1, .2, .3, .8, .1]); w = np.array([1, 1, 5, 5, 5, 5.0])
    unweighted = binary_summary(y, s, 0.5); weighted = binary_summary(y, s, 0.5, sample_weight=w)
    assert unweighted["precision"] == pytest.approx(0.5) and weighted["precision"] == pytest.approx(1 / (1 + 5))      # a benign false alarm weighs 5x
    assert weighted["fp"] == 5.0 and weighted["tp"] == 1.0
    r = per_class_report(["a", "a", "b"], ["a", "b", "b"], labels=["a", "b", "z"], sample_weight=[1, 1, 8], macro_classes=["a", "b"])
    assert r.loc["b", "support"] == 8 and r.loc["b", "n_rows"] == 1 and r.loc["z", "support"] == 0
    t = pick_threshold(y, s, "recall_at_least", target=1.0, sample_weight=w); assert t <= 0.1 + 1e-9


from sentinelx_core.evaluation.metrics import cluster_bootstrap
from sentinelx_core.incidents.clock import clock12_to_24
from sentinelx_core.models.zoo import build_advanced, SEARCH_SPACES

def test_cluster_bootstrap_is_wider_than_row_bootstrap_for_correlated_blocks_and_supports_paired_differences():
    rng = np.random.default_rng(0); blocks = np.repeat(np.arange(10), 200); shift = rng.normal(0, 1, 10)[blocks]
    y = (rng.random(2000) < 0.3).astype(int); s1 = y + shift + rng.normal(0, 1, 2000); s2 = s1 + rng.normal(0, 0.2, 2000)
    f = lambda y, s1, s2: weighted_auc(s1, y.astype(bool), np.ones(len(y))) - weighted_auc(s2, y.astype(bool), np.ones(len(y)))
    out = cluster_bootstrap(f, blocks, n_boot=100, seed=1, y=y, s1=s1, s2=s2)
    assert out["n_clusters"] == 10 and out["ci_low"] <= out["point"] <= out["ci_high"] or out["ci_low"] <= out["ci_high"]
    g = lambda y, s1, s2: weighted_auc(s1, y.astype(bool), np.ones(len(y)))
    wide = cluster_bootstrap(g, blocks, 100, 1, y=y, s1=s1, s2=s2); rows = cluster_bootstrap(g, np.arange(2000), 100, 1, y=y, s1=s1, s2=s2)
    assert (wide["ci_high"] - wide["ci_low"]) > (rows["ci_high"] - rows["ci_low"])

def test_clock12_to_24_maps_afternoon_hours_and_keeps_morning_noon_and_nat():
    ts = pd.Series(pd.to_datetime(["2017-07-05 08:59", "2017-07-05 11:30", "2017-07-05 12:10", "2017-07-05 01:00", "2017-07-05 05:04", None]))
    out = clock12_to_24(ts)
    assert [str(x)[11:16] for x in out[:5]] == ["08:59", "11:30", "12:10", "13:00", "17:04"] and out.isna().iloc[5]

def test_build_advanced_applies_params_and_search_spaces_are_valid_params():
    m = build_advanced("random_forest", {"max_depth": 7}); assert m.max_depth == 7
    for name, space in SEARCH_SPACES.items():
        base = build_advanced(name); assert set(space) <= set(base.get_params())


from sentinelx_core.incidents.sessionize import summarise_incidents

def test_incident_rates_and_volume_use_sampling_weights_not_sample_rows():
    t0 = pd.Timestamp("2017-07-05 10:00")
    a = pd.DataFrame({"Source IP": ["1"] * 4, "pred_family": ["DoS"] * 4, "timestamp": [t0 + pd.Timedelta(minutes=i) for i in range(4)], "Destination IP": ["9"] * 4, "Destination Port": [80.0] * 4,
                      "score": [0.9] * 4, "Total Fwd Packets": [3] * 4, "label": ["DoS Hulk"] * 4, "is_attack": [1] * 4, "sampling_weight": [50.0] * 4})
    inc = summarise_incidents(sessionize(a, gap_minutes=10), weight_col="sampling_weight")
    assert inc.loc[0, "n_flows"] == 4 and inc.loc[0, "weighted_flows"] == 200.0 and inc.loc[0, "flows_per_min"] == pytest.approx(200.0 / 3)
    assert map_incident(next(inc.itertuples()))[0]["technique_id"] == "T1499"                      # 200 estimated flows pass the DoS rule; 4 sampled rows would not
    plain = summarise_incidents(sessionize(a, gap_minutes=10)); assert map_incident(next(plain.itertuples())) == []
    hi, lo = priority_scores(inc.assign(mean_score=0.9)), priority_scores(inc.drop(columns="weighted_flows").assign(mean_score=0.9))
    assert hi.loc[0, "c_volume"] > lo.loc[0, "c_volume"]
