# SentinelX claims and limitations matrix

This document is a release guardrail. Use it when preparing the presentation, README, report, and examiner answers.

| Capability / claim | Current evidence | Safe wording for delivery | Do not claim |
|---|---|---|---|
| CIC-IDS2017 classification | Existing notebooks compare multiple scikit-learn estimators; frozen app inference uses binary and multiclass models | "SentinelX performs supervised flow-based intrusion classification using frozen models trained in the CIC-IDS2017 research pipeline." | "Detects every real-world attack" |
| Model comparison | Notebooks contain Logistic Regression, Decision Tree, Random Forest, HistGradientBoosting, Linear SVM, RBF SVM and MLP experiments | "The research pipeline evaluates multiple classical ML models and an MLP neural-network baseline." | "All models were fairly evaluated on an independent external test set" without the correct report |
| Deep Learning | Current MLP is scikit-learn's MLPClassifier; no separate PyTorch/TensorFlow architecture is established in the application repo | "An MLP neural-network model is included in the model experiments." | "A modern deep-learning architecture" unless separately implemented and evidenced |
| Hybrid detection | Current operational path combines supervised predictions with deterministic incident/evidence rules | "A supervised detector is complemented by rule-based incident analytics and explainability." | "Supervised + unsupervised hybrid detection" |
| Zero-day / novel attack detection | No validated unsupervised detector and no external zero-day evaluation | "Novel-attack detection remains future work." | "Detects zero-day attacks" |
| Incident grouping | Alerts are grouped by source IP and predicted family using a configurable silence gap | "SentinelX correlates alerts into analyst-facing incident sessions." | "Reconstructs ground-truth attack campaigns" |
| Incident priority | Transparent heuristic 0–100 ranking using confidence, heuristic severity, volume, persistence and breadth | "Incident Priority Score is a transparent investigation-ranking aid." | "Validated cyber-risk score" or business-impact severity |
| ATT&CK mapping in core | A small set of evidence-gated candidate rules; flow-only evidence has limits | "The core app reports evidence-qualified ATT&CK technique candidates and explicit evidence limitations." | "Proves that a technique occurred" |
| GRC ATT&CK / NIST / ISO mapping | Optional external sentinelx-grc package maps predicted families to advisory references and declared impact | "Family-level governance references and provisional GRC estimates are available when the integration is installed." | "NIST compliant", "ISO certified", or technique proof |
| GRC likelihood | GRC receives noisy-OR aggregation of raw binary predict_proba scores from thresholded alert flows only; the selected subset is not a full-window probability and a fitted calibration artifact was not verified | "Likelihood bands and 5x5 levels are provisional and uncalibrated." | "Calibrated probability" |
| GRC impact | Impact is declared per family in the friend's mapping file | "The impact value is a declared family-level assumption." | "Impact is measured from asset criticality or business loss" |
| SHAP | Local explanations are available for selected incidents when SHAP and the compatible model artifacts are installed | "SHAP describes contributions to the model's prediction in its output space." | "Explains the causal reason for an attack" |
| UNSW-NB15 | Dataset selected/planned; no production adapter or cross-dataset results verified in the current branch baseline | "UNSW-NB15 support is planned / under development." | "Generalizes to UNSW-NB15" |
| Docker | Clean-checkout image build and degraded-mode smoke test exist in CI; frozen model artifacts are external | "The container image builds from a clean checkout; runtime inference requires provisioned, hash-verified artifacts." | "Production deployment verified" from build-only evidence |
| Application readiness | /health reports degraded when models are missing | "Model readiness is explicitly checked." | "App is ready to analyze" when health is degraded |
| Compliance | Mappings reference NIST CSF and ISO controls; no organization-specific controls audit or certification | "SentinelX provides governance references that can support analyst review." | "Automatically assesses organizational compliance" |

## Important distinctions

### Priority is not cyber risk

SentinelX's 0–100 score prioritizes investigation. It does not include organization-specific asset value, exposure, business impact, vulnerability context, or compensating controls.

### Family mapping is not technique evidence

A predicted family is a model output. The external GRC map is an advisory reference attached to that family. The core incident-specific ATT&CK rules remain the stronger evidence-gated output, and neither should be described as proof from flow metadata alone.

### Test metrics are not operational performance

Metrics from a particular CIC-IDS2017 split describe that experiment and split. They do not automatically measure generalization to a new organization, network, time period, or dataset.

### Build success is not deployment success

A clean Docker build proves the image can be constructed. Model provisioning, readiness, a real upload, inference, reporting, and persistence must be checked separately.
