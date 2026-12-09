"""Model factories. The 'deep learning' entry is a multi-layer feed-forward network (scikit-learn MLPClassifier);
PyTorch was not available in the development environment, so no PyTorch model is shipped here."""
from __future__ import annotations
import numpy as np
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.base import BaseEstimator, ClassifierMixin
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.svm import LinearSVC, SVC
from sklearn.tree import DecisionTreeClassifier

DEEP_MODEL_NAME = "mlp_128_64_32"


class SubsampledSVC(BaseEstimator, ClassifierMixin):
    """RBF SVM trained on a class-stratified training subsample (kernel SVMs do not scale to 10^5+ rows)."""
    def __init__(self, max_train: int = 20_000, C: float = 1.0, seed: int = 0):
        self.max_train, self.C, self.seed = max_train, C, seed
    def fit(self, X, y):
        X = np.asarray(X); y = np.asarray(y); rng = np.random.default_rng(self.seed)
        if len(X) > self.max_train:
            idx = []
            for c in np.unique(y):
                ci = np.where(y == c)[0]; k = max(2, int(round(self.max_train * len(ci) / len(y)))) if len(ci) > 1 else 1
                idx.append(rng.choice(ci, min(len(ci), k), replace=False))
            idx = np.concatenate(idx)
        else:
            idx = np.arange(len(X))
        self.n_train_used_ = len(idx)
        self.model_ = SVC(kernel="rbf", C=self.C, class_weight="balanced", decision_function_shape="ovr").fit(X[idx], y[idx])
        self.classes_ = self.model_.classes_; return self
    def predict(self, X): return self.model_.predict(np.asarray(X))
    def decision_function(self, X): return self.model_.decision_function(np.asarray(X))


def baseline_models(seed: int = 42) -> dict:
    return {
        "dummy_prior": DummyClassifier(strategy="prior"),
        "dummy_stratified": DummyClassifier(strategy="stratified", random_state=seed),
        "logistic_regression": LogisticRegression(max_iter=300, class_weight="balanced"),
        "decision_tree_depth6": DecisionTreeClassifier(max_depth=6, class_weight="balanced", random_state=seed),
    }


def advanced_models(seed: int = 42, n_jobs: int = 1, svc_max_train: int = 20_000) -> dict:
    models = {
        "random_forest": RandomForestClassifier(n_estimators=200, min_samples_leaf=2, class_weight="balanced_subsample", n_jobs=n_jobs, random_state=seed),
        "hist_gradient_boosting": HistGradientBoostingClassifier(max_iter=200, class_weight="balanced", random_state=seed),
        "linear_svm": LinearSVC(class_weight="balanced", dual="auto", max_iter=3000, random_state=seed),
        "rbf_svm_subsampled": SubsampledSVC(max_train=svc_max_train, seed=seed),
        DEEP_MODEL_NAME: MLPClassifier(hidden_layer_sizes=(128, 64, 32), activation="relu", solver="adam", alpha=1e-4, batch_size=512,
                                       learning_rate_init=1e-3, early_stopping=True, validation_fraction=0.1, n_iter_no_change=5,
                                       max_iter=60, random_state=seed),
    }
    try:                                    # optional, only if installed
        from xgboost import XGBClassifier
        models["xgboost"] = XGBClassifier(n_estimators=300, learning_rate=0.1, max_depth=6, n_jobs=n_jobs, random_state=seed, tree_method="hist")
    except Exception:
        pass
    return models


# Random-search spaces (sampled with sklearn's ParameterSampler; the budget is a notebook knob). Models not listed use their defaults.
SEARCH_SPACES = {
    "random_forest": {"n_estimators": [150, 250], "max_depth": [None, 16, 24], "min_samples_leaf": [1, 2, 5], "max_features": ["sqrt", 0.3]},
    "hist_gradient_boosting": {"learning_rate": [0.05, 0.1, 0.2], "max_leaf_nodes": [15, 31, 63], "max_iter": [150, 300], "l2_regularization": [0.0, 1.0]},
    "linear_svm": {"C": [0.1, 1.0, 10.0]},
}


def build_advanced(name: str, params: dict | None = None, seed: int = 42, n_jobs: int = 1, svc_max_train: int = 20_000):
    """Fresh, unfitted instance of an advanced model with `params` applied (used for tuning, refits and ablations)."""
    model = advanced_models(seed, n_jobs, svc_max_train)[name]
    return model.set_params(**params) if params else model
