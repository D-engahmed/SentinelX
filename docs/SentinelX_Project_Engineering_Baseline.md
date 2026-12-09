# SentinelX

## Project Engineering Specification and Development Baseline

**Project title:** SentinelX --- Explainable Hybrid Network Intrusion
Detection System with Automated Incident Prioritization and Compliance
Mapping\
**Document purpose:** Establish the engineering baseline, development
methodology, scope, quality gates, and deliverables for the next
implementation iteration.\
**Development strategy:** Sample-first, evidence-driven, then full-scale
generalization.\
**Initial dataset:** CIC-IDS2017\
**Planned secondary dataset:** UNSW-NB15

------------------------------------------------------------------------

## 1. Executive Summary

SentinelX is a Network Intrusion Detection System (NIDS) research and
engineering project. It analyzes network-flow records, identifies
potentially malicious activity, explains model predictions, groups
related detections into incidents, and assigns an explainable incident
priority.

The project will be developed using an **iterative, sample-first
engineering methodology**. We will first characterize the complete
available dataset, construct carefully designed experimental samples,
and implement the end-to-end pipeline on those samples. After validating
the pipeline's correctness and scientific integrity, we will generalize
it to process the complete dataset and, subsequently, additional
datasets.

The sample is a controlled development environment. It is **not** a
substitute for full-dataset evaluation, nor does good sample performance
prove that the system will generalize to unseen traffic or attack
families.

The initial focus is CIC-IDS2017. UNSW-NB15 will be introduced after the
CIC pipeline has stable data contracts and reproducible evaluation
procedures.

## 2. Project Vision and Objectives

### 2.1 Vision

Build an explainable, experimentally validated NIDS that helps a
security analyst investigate suspicious network activity and prioritize
incidents using evidence from network-flow data.

### 2.2 Core objectives

1.  Build a reliable ingestion and data-validation workflow for
    network-flow datasets.
2.  Understand and document the statistical, temporal, and semantic
    properties of the source data.
3.  Develop a reproducible feature-engineering and preprocessing
    pipeline.
4.  Train and compare multiple machine-learning models, including at
    least one Deep Learning model.
5.  Evaluate models using metrics appropriate for imbalanced
    intrusion-detection tasks.
6.  Explain model predictions and investigate false positives and false
    negatives.
7.  Aggregate related detections into incidents and calculate a
    transparent Incident Priority Score.
8.  Map findings to MITRE ATT&CK and relevant NIST Cybersecurity
    Framework (CSF) 2.0 outcomes only when the available evidence
    supports the mapping.
9.  Generalize the validated implementation to the complete CIC-IDS2017
    dataset and later assess cross-dataset behavior using UNSW-NB15.
10. Integrate the validated pipeline into a usable application.

### 2.3 Intended users and workflow

The primary user is a security analyst or SOC operator.

Expected workflow:

1.  Upload a supported network-flow CSV file.
2.  Validate its schema and data quality.
3.  Run the selected detection model.
4.  Review suspicious flows and model explanations.
5.  Inspect grouped incidents and their priority scores.
6.  Review evidence-supported threat and framework mappings.
7.  Export an incident report.

## 3. Scope and Claims

### 3.1 In scope

-   CIC-IDS2017 as the first dataset.
-   UNSW-NB15 as a later generalization dataset.
-   Binary and multiclass intrusion-detection experiments, depending on
    label quality and project requirements.
-   Classical Machine Learning and at least one Deep Learning model.
-   Explainability and error analysis.
-   Incident aggregation and evidence-based prioritization.
-   MITRE ATT&CK and NIST CSF 2.0 mapping where justified.
-   A deployed application suitable for demonstration.

### 3.2 Out of scope unless separately validated

-   Claiming reliable zero-day detection solely because a model
    classifies known attack labels.
-   Claiming production-grade SOC effectiveness based only on
    benchmark-dataset results.
-   Claiming full ISO 27001 compliance or certification.
-   Treating a model probability as a calibrated probability of
    real-world compromise without calibration evidence.
-   Treating an incident priority score as a validated organizational
    cyber-risk score.

### 3.3 Terminology discipline

Use **Incident Priority Score** or **Alert Priority Score**, not
"validated cyber-risk score," unless asset criticality, business impact,
exposure, control effectiveness, and other relevant organizational
context are actually incorporated and validated.

CIC-IDS2017 and UNSW-NB15 network-flow records do not, by themselves,
provide all the information needed to quantify organizational business
risk.

MITRE ATT&CK mappings must be tied to observable evidence and must not
be inferred from a model label alone. NIST CSF mappings should describe
relevant supported cybersecurity outcomes, not imply certification or
complete control coverage.

## 4. Development Methodology: Sample-First Engineering

### 4.1 Rationale

Processing the entire dataset before understanding its structure can
make debugging expensive and encourage premature abstractions. The first
iteration will therefore use representative experimental data to
establish a correct, understandable, and reproducible end-to-end
workflow.

This is not merely a computational shortcut. It is a risk-controlled
engineering method for:

-   discovering data-quality problems early;
-   validating schema and feature assumptions;
-   testing transformations and model workflows;
-   detecting leakage and evaluation flaws;
-   measuring runtime and memory requirements;
-   establishing reproducible experiments;
-   identifying which components need to be generalized before
    full-scale execution.

### 4.2 Lifecycle overview

1.  Dataset reconnaissance and characterization.
2.  Representative sampling and experimental dataset construction.
3.  End-to-end pipeline development on the sample.
4.  Pipeline verification and scientific validation.
5.  Generalization and full-scale data engineering.
6.  Application integration and deployment.

Each phase has explicit deliverables and an exit gate. A phase is not
considered complete merely because its notebook executes without an
exception.

------------------------------------------------------------------------

## 5. Phase 1 --- Dataset Reconnaissance and Characterization

**Objective:** Understand the complete available source dataset before
deciding how to sample, clean, transform, or model it.

The initial reconnaissance should avoid loading all source data into
memory unnecessarily. Use file metadata, header inspection, bounded
previews, streaming counts, and the existing strict inspection utilities
where appropriate.

### 5.1 Engineering activities

#### A. Source inventory

-   Identify every available source file and directory.
-   Record file names, formats, sizes, modification metadata, and
    dataset provenance where known.
-   Identify archives, extracted copies, duplicate exports, and
    checksums.
-   Distinguish original source files from previously processed or
    modified files.

#### B. Schema discovery

-   Extract column names and observed data types.
-   Identify schema differences across files.
-   Detect inconsistent naming, whitespace, capitalization, and
    duplicate column names.
-   Determine whether columns have consistent meanings across files.

#### C. Data-quality profiling

Investigate:

-   total records and records per file;
-   missing and blank values;
-   infinite and non-finite numeric values;
-   duplicate and near-duplicate records;
-   malformed rows and parsing failures;
-   invalid or out-of-range values;
-   rows containing no data;
-   records with missing or invalid timestamps.

Do not silently discard records. Distinguish fully empty records from
data-bearing records with missing fields. Record rejection reasons and
counts.

#### D. Semantic feature analysis

For every candidate feature, document:

-   name and meaning;
-   source and unit;
-   observed data type;
-   valid range or domain, where known;
-   whether it is available at prediction time;
-   whether it is metadata, an identifier, a target, or a predictor;
-   potential leakage or shortcut risk.

Do not infer units or semantics from column names alone when
authoritative dataset documentation or source-code evidence is
available.

#### E. Label analysis

-   Identify binary and multiclass labels.
-   Enumerate attack families and label variants.
-   Normalize label spelling only through documented mappings.
-   Measure class frequencies per file and across the dataset.
-   Identify ambiguous, missing, or inconsistent labels.
-   Distinguish attack labels from auxiliary metadata.

#### F. Temporal and capture analysis

-   Inspect timestamp formats and parsing conventions.
-   Determine capture windows and chronological ordering.
-   Understand whether files represent different days, sessions,
    scenarios, or attack periods.
-   Identify temporal dependencies and potential leakage across
    partitions.

#### G. Cross-file consistency

Determine whether files can safely be combined. Check schema
compatibility, label semantics, timestamp conventions, and whether rows
overlap across exports.

### 5.2 Deliverables

-   Dataset inventory report.
-   Schema specification.
-   Feature dictionary.
-   Data-quality report.
-   Label and class-distribution report.
-   Temporal and capture analysis.
-   List of known risks, assumptions, and unresolved questions.

### 5.3 Exit gate

Sampling may begin only when the available source files, schema
variations, labels, and major data-quality risks are sufficiently
understood to define a defensible sampling strategy. Unverified
assumptions must be documented rather than silently encoded.

------------------------------------------------------------------------

## 6. Phase 2 --- Representative Sampling and Experimental Dataset Construction

**Objective:** Create a manageable experimental dataset that captures
the important characteristics of the complete source data while
retaining traceability to the original records.

### 6.1 Sampling principles

Sampling must be designed from observed dataset structure, not from an
arbitrary percentage or the first rows of a file.

Consider:

-   **File coverage:** include relevant source files.
-   **Class coverage:** preserve important attack categories.
-   **Prevalence:** retain a representative view of natural class
    frequencies.
-   **Rare classes:** ensure minority classes have enough examples for
    diagnostic experiments.
-   **Temporal coverage:** represent relevant capture periods and
    traffic conditions.
-   **Duplicate awareness:** avoid treating repeated observations as
    independent evidence.
-   **Reproducibility:** fix and record random seeds and sampling
    parameters.
-   **Provenance:** preserve source file and original row identifiers
    where feasible.

### 6.2 Two complementary sample views

Maintain two distinct sample types:

  -----------------------------------------------------------------------
  Sample                  Purpose                 Interpretation
  ----------------------- ----------------------- -----------------------
  Representative sample   Approximate the source  Useful for studying
                          population and support  natural prevalence and
                          realistic exploratory   typical behavior
                          analysis                

  Diagnostic sample       Include enough examples Useful for debugging
                          of rare classes and     and class-specific
                          unusual conditions for  analysis; not a
                          investigation           prevalence estimate
  -----------------------------------------------------------------------

A diagnostic sample must not be presented as naturally distributed data.

### 6.3 Experimental partitioning

Create training, validation, and test partitions with a documented
strategy.

-   **Training set:** fit model parameters and training-only
    transformations.
-   **Validation set:** tune hyperparameters, compare candidate models,
    and select configurations.
-   **Test set:** provide an isolated final estimate after model and
    configuration decisions are complete.

The split strategy must account for temporal structure, capture
scenarios, duplicate records, and related flows. Random stratification
alone may be insufficient. Where feasible, use group-aware or time-aware
splitting to reduce dependence between partitions.

All learned preprocessing, imputation, scaling, feature selection, and
resampling must be fitted using training data only. Apply the fitted
transformations to validation and test data without refitting.

### 6.4 Sampling provenance

Record at minimum:

-   source file list and source checksums where available;
-   sampling method;
-   sampling seed;
-   target sample size or selection constraints;
-   per-file and per-class counts before and after sampling;
-   inclusion rules for rare classes;
-   excluded records and reasons;
-   split strategy and group/time constraints.

### 6.5 Deliverables

-   Reproducible representative sample.
-   Diagnostic sample, if needed.
-   Sampling configuration and provenance manifest.
-   Class and file coverage comparison.
-   Train/validation/test split definitions.
-   Sampling limitations report.

### 6.6 Exit gate

The sample must have documented coverage and limitations. Evaluation
partitions must be designed to minimize leakage from duplicate or
related observations. If a class has too few independent examples for
meaningful evaluation, report that limitation rather than manufacturing
confidence through oversampling.

------------------------------------------------------------------------

## 7. Phase 3 --- End-to-End Pipeline Development on the Sample

**Objective:** Implement the complete research workflow on experimental
data, prioritizing functional correctness, traceability, and scientific
validity.

### 7.1 Data ingestion and validation

-   Load the selected experimental records.
-   Validate expected columns and data types.
-   Apply explicit timestamp parsing rules.
-   Detect missing, infinite, malformed, and invalid values.
-   Detect duplicates using documented keys or fingerprints.
-   Validate target labels.
-   Track accepted, rejected, and excluded records by reason.
-   Preserve original information needed for investigation and
    reporting.

### 7.2 Data cleaning and transformation

-   Normalize labels using explicit mappings.
-   Handle missing values according to feature semantics.
-   Convert numeric features safely.
-   Handle categorical variables explicitly.
-   Separate metadata, identifiers, targets, and predictors.
-   Exclude fields unavailable at prediction time or likely to encode
    the target.
-   Preserve provenance and row-level traceability.

### 7.3 Exploratory Data Analysis

Investigate and interpret:

-   binary and multiclass distributions;
-   attack-family prevalence;
-   per-file and temporal distributions;
-   feature distributions and outliers;
-   missingness and non-finite values;
-   correlations and redundancy;
-   relationships between features and target labels;
-   source concentration and traffic patterns;
-   possible dataset artifacts and shortcut features.

EDA must produce written findings, not only plots. Every important chart
should answer a question and state what can and cannot be inferred from
it.

### 7.4 Feature engineering

Candidate features may include:

-   total forward and backward packets;
-   total forward and backward bytes;
-   directional packet and byte shares;
-   directional asymmetry ratios;
-   packet and byte rates;
-   mean bytes per packet;
-   inter-arrival-time statistics;
-   TCP flag counts or ratios;
-   active/idle behavior indicators.

Only create a feature when its source columns, definition, units, and
prediction-time availability are understood. Protect divisions against
zero denominators and define behavior for missing source columns.

Do not assume duration units are identical across datasets.
Dataset-specific feature adapters must verify units and semantics.

### 7.5 Preprocessing and feature selection

-   Build explicit numerical and categorical preprocessing pipelines.
-   Impute missing values using training data only.
-   Encode categorical features using training data only.
-   Scale features for algorithms that require or benefit from scaling.
-   Investigate feature redundancy and importance.
-   Perform feature selection inside the training/validation workflow.
-   Use dimensionality reduction for analysis or modeling only when
    justified.
-   Preserve feature names and order for inference and explanation.

### 7.6 Model development

Establish simple baselines before advanced models. Candidate algorithms
include:

-   Logistic Regression;
-   Decision Tree;
-   Random Forest;
-   Support Vector Machine;
-   Gradient Boosting, such as XGBoost where available;
-   a Neural Network or other suitable Deep Learning model.

The final comparison must include at least five models, including a Deep
Learning model, as required by the project. Model selection must be
based on controlled experiments rather than popularity.

Record model configuration, training data version, feature set, random
seed, training time, and artifact version.

### 7.7 Evaluation and explainability

Evaluate using metrics appropriate for imbalanced intrusion detection:

-   per-class Precision, Recall, and F1-score;
-   macro and weighted averages;
-   confusion matrix;
-   ROC-AUC where meaningful;
-   PR-AUC, especially for rare positive classes;
-   false-positive and false-negative analysis;
-   training time, inference latency, and memory use.

Use feature importance, permutation importance, SHAP, or other suitable
explanation techniques where their assumptions are satisfied.
Explanations should be interpreted as model behavior, not proof of
causation or proof that an attack occurred.

### 7.8 Deliverables

-   Working end-to-end sample pipeline.
-   Reusable preprocessing and feature-engineering components.
-   Baseline and candidate model artifacts.
-   Experiment configuration and results.
-   Evaluation and error-analysis reports.
-   Explainability outputs.
-   Documented limitations.

### 7.9 Exit gate

The complete workflow must execute reproducibly from the experimental
data to evaluation outputs. Each transformation must have a defined
contract and validation. The evaluation must be leakage-aware, and model
performance must be compared with simple baselines.

------------------------------------------------------------------------

## 8. Phase 4 --- Pipeline Verification and Scientific Validation

**Objective:** Demonstrate that the pipeline is correct and that
reported results are credible.

Successful execution is not sufficient evidence of scientific validity.

### 8.1 Data leakage audit

Investigate:

-   direct target leakage;
-   identifiers or metadata that reveal labels;
-   features derived from post-event information;
-   duplicate or near-duplicate overlap across partitions;
-   temporal and capture-scenario leakage;
-   preprocessing fitted on validation or test data;
-   feature selection performed before splitting;
-   resampling performed before splitting.

### 8.2 Split integrity

Verify that the actual partitions satisfy the intended strategy. Check
group overlap, duplicate overlap, temporal ordering, and class coverage.
Document any unavoidable dependencies.

### 8.3 Reproducibility

-   Repeat selected experiments using recorded seeds.
-   Record package versions and runtime environment.
-   Version datasets, configurations, and model artifacts.
-   Ensure the same inputs and configuration produce consistent outputs
    within expected numerical tolerances.

### 8.4 Data and transformation contracts

Test:

-   required and optional columns;
-   unexpected columns;
-   data types and units;
-   missing and infinite values;
-   empty files and malformed records;
-   zero denominators;
-   unseen categories;
-   missing classes in a sample;
-   stable feature order;
-   prediction input/output schema.

### 8.5 Model sanity checks and error analysis

-   Compare against simple baselines.
-   Investigate unexpectedly high metrics.
-   Inspect false positives and false negatives.
-   Analyze minority-class failures.
-   Evaluate threshold sensitivity.
-   Determine whether the model learns meaningful traffic patterns or
    dataset-specific artifacts.

### 8.6 Resource profiling

Measure:

-   ingestion throughput;
-   processing time;
-   peak memory use;
-   feature-generation time;
-   model training time;
-   inference latency;
-   model artifact size.

### 8.7 Deliverables and exit gate

Deliver automated tests, leakage audit, reproducibility evidence, model
validation report, resource benchmarks, and a prioritized remediation
list. Do not promote a model based only on a high aggregate score.

------------------------------------------------------------------------

## 9. Phase 5 --- Generalization and Full-Scale Data Engineering

**Objective:** Generalize the validated sample implementation to the
complete CIC-IDS2017 dataset without changing its intended semantics.

This phase moves the project from experimental correctness to robust
data engineering.

### 9.1 Generalize ingestion

-   Remove assumptions tied to the sampled files.
-   Introduce configurable paths, schemas, encodings, and timestamp
    rules.
-   Support multiple source files consistently.
-   Introduce chunked or streaming ingestion where measured resource
    needs justify it.
-   Track row counts, rejection reasons, and provenance across batches.
-   Ensure global operations, such as duplicate detection and
    chronological episode assignment, remain correct across chunk
    boundaries.

Chunking is not automatically correct simply because each chunk can be
processed independently. Operations requiring global context must use
staging, persistent indexes, or other explicit cross-batch mechanisms.

### 9.2 Generalize feature engineering

-   Separate dataset-specific feature definitions from common
    transformations.
-   Validate feature availability and semantic compatibility.
-   Standardize canonical feature names only when meanings are genuinely
    equivalent.
-   Define behavior for absent, incompatible, or differently measured
    features.
-   Preserve feature order, data types, and model input contracts.

### 9.3 Improve computational efficiency

-   Profile full-scale resource requirements.
-   Avoid unnecessary copies and repeated concatenations.
-   Use efficient intermediate formats such as Parquet where
    appropriate.
-   Apply batch processing or incremental transformations when
    justified.
-   Optimize measured bottlenecks rather than prematurely optimizing
    every component.

### 9.4 Full-scale validation

-   Run the generalized pipeline on all intended CIC-IDS2017 source
    files.
-   Reconcile source, accepted, rejected, and output row counts.
-   Compare sample and full-dataset statistics.
-   Compare class and feature distributions.
-   Investigate performance differences.
-   Re-evaluate model performance using a documented, valid evaluation
    protocol.
-   Record runtime, memory, and throughput.

Sample-versus-full comparisons must distinguish between differences
caused by sampling and differences caused by implementation changes.

### 9.5 Introduce UNSW-NB15

After CIC-IDS2017 generalization is stable:

-   implement a dataset-specific adapter;
-   inspect its schema, labels, and feature semantics independently;
-   define justified label mappings;
-   map only semantically compatible features;
-   investigate domain shift;
-   evaluate within-dataset and cross-dataset performance separately.

Do not assume that similarly named columns in CIC-IDS2017 and UNSW-NB15
have identical definitions or units.

### 9.6 Deliverables and exit gate

Deliver generalized ingestion and preprocessing, full CIC processed
outputs, scalable feature engineering, resource benchmarks,
sample-versus-full comparison, and UNSW-NB15 integration evidence. The
generalized implementation must preserve validated behavior or document
and test intentional changes.

------------------------------------------------------------------------

## 10. Phase 6 --- Application Integration and Deployment

**Objective:** Operationalize the validated ML workflow in an
analyst-oriented application.

### 10.1 Core capabilities

1.  CSV upload and supported-format validation.
2.  Schema and data-quality reporting.
3.  Model inference and prediction results.
4.  Explainable detection evidence.
5.  Incident aggregation.
6.  Transparent Incident Priority Score.
7.  Evidence-supported MITRE ATT&CK mapping.
8.  Relevant NIST CSF 2.0 outcome mapping.
9.  Structured incident reporting and export.
10. Model and processing observability.

### 10.2 Operational requirements

-   Version models and preprocessing artifacts together.
-   Validate inference inputs against the model contract.
-   Log processing failures and operational metrics.
-   Track model and dataset versions.
-   Keep secrets and environment-specific configuration outside source
    control.
-   Provide clear error messages for unsupported schemas and invalid
    input.
-   Preserve traceability from an incident to its source records and
    model outputs.
-   Test application behavior with valid, invalid, empty, and unusually
    large inputs.

### 10.3 Deliverables

-   Functional SentinelX application.
-   Model inference integration.
-   Analyst dashboard.
-   Incident analysis and reporting.
-   Deployment configuration.
-   System tests and demonstration workflow.

------------------------------------------------------------------------

## 11. Engineering Principles

These principles govern every phase.

  -----------------------------------------------------------------------
  Principle                           Requirement
  ----------------------------------- -----------------------------------
  Reproducibility                     Every experiment is traceable to
                                      data, configuration, code, and
                                      environment versions.

  Data integrity                      No silent row deletion or
                                      undocumented transformation.

  Leakage prevention                  Evaluation data does not influence
                                      fitting, feature selection, or
                                      model selection.

  Modularity                          Dataset-specific behavior is
                                      separated from reusable ML logic
                                      where justified.

  Observability                       Processing counts, rejection
                                      reasons, resource use, metrics, and
                                      failures are recorded.

  Scalability                         Optimization is driven by measured
                                      bottlenecks and verified semantics.

  Explainability                      Predictions are accompanied by
                                      appropriate evidence and
                                      limitations.

  Scientific honesty                  Claims match the strength and scope
                                      of the experiments.

  Traceability                        Predictions and incidents can be
                                      traced to source records and model
                                      versions.

  Maintainability                     Code, notebooks, tests, and
                                      documentation remain understandable
                                      and consistent.
  -----------------------------------------------------------------------

## 12. Notebook and Code Organization

The following is the intended research notebook sequence. Not every
supporting module must be created on day one.

  ------------------------------------------------------------------------------
  Notebook                                   Responsibility
  ------------------------------------------ -----------------------------------
  `00_dataset_understanding.ipynb`           Inventory, schema discovery, and
                                             source characterization

  `01_sampling_and_validation.ipynb`         Reproducible sample construction
                                             and data-quality validation

  `02_exploratory_data_analysis.ipynb`       Statistical, temporal, and feature
                                             analysis

  `03_feature_engineering.ipynb`             Feature construction and validation

  `04_preprocessing_and_selection.ipynb`     Leakage-safe preprocessing and
                                             feature selection

  `05_baseline_models.ipynb`                 Baselines and initial model
                                             comparison

  `06_advanced_models.ipynb`                 Ensemble and Deep Learning
                                             experiments

  `07_explainability_and_evaluation.ipynb`   Evaluation, robustness, and
                                             explanations

  `08_incident_analysis.ipynb`               Incident aggregation, priority, and
                                             mapping
  ------------------------------------------------------------------------------

### 12.1 Notebook quality standard

Each notebook should:

-   state its objective and prerequisites;
-   explain the engineering and analytical decisions;
-   separate configuration, loading, transformation, analysis, and
    conclusions;
-   use descriptive variable and function names;
-   validate important assumptions;
-   produce interpretable plots with titles, labels, units, and legends;
-   interpret findings in Markdown;
-   avoid hidden state and execution-order dependencies;
-   save important outputs to documented paths;
-   be reproducible from a clean kernel.

Notebooks are research and communication artifacts. Stable, reusable
logic should progressively move into tested Python modules.

### 12.2 Intended repository layout

``` text
SentinelX/
├── notebooks/
├── data/
│   ├── raw/
│   ├── samples/
│   ├── processed/
│   └── external/
├── nids_core/
│   ├── datasets/
│   ├── validation/
│   ├── preprocessing/
│   ├── features/
│   ├── models/
│   ├── evaluation/
│   ├── explainability/
│   └── incidents/
├── models/
├── reports/
├── tests/
├── app/
├── configs/
└── docs/
```

This is a target structure, not an instruction to create empty modules
prematurely. Raw datasets and large generated artifacts should not be
committed to Git. Use documented data paths and appropriate artifact
storage.

------------------------------------------------------------------------

## 13. Model Evaluation Standard

Model comparison must not rely on accuracy alone.

At minimum, report:

-   per-class Precision, Recall, and F1-score;
-   macro F1 and weighted F1;
-   confusion matrix;
-   PR-AUC for relevant positive classes;
-   ROC-AUC where meaningful;
-   false-positive and false-negative counts or rates;
-   training time;
-   inference latency;
-   resource use;
-   model size.

Explain the averaging method and positive-class definition. For
multiclass problems, report per-class behavior so that strong
performance on majority classes does not conceal failures on rare
attacks.

Use threshold selection on validation data. Do not tune thresholds on
the final test set.

Where the project claims detection of previously unseen attack families,
design a separate evaluation that excludes those families from training
and validation. A conventional random split over known labels does not
establish zero-day detection.

------------------------------------------------------------------------

## 14. Definition of Done for the Sample-First Iteration

The sample-first iteration is complete only when the following evidence
exists:

-   [ ] Complete source inventory and dataset profile.
-   [ ] Documented schema and feature dictionary.
-   [ ] Data-quality and label analysis.
-   [ ] Reproducible representative sample.
-   [ ] Diagnostic sample or documented reason it is unnecessary.
-   [ ] Sampling provenance and partition strategy.
-   [ ] Leakage-aware train/validation/test partitions.
-   [ ] End-to-end sample pipeline.
-   [ ] EDA with interpreted findings.
-   [ ] Validated feature engineering.
-   [ ] Reusable preprocessing pipeline.
-   [ ] At least five evaluated models, including Deep Learning.
-   [ ] Per-class metrics and error analysis.
-   [ ] Explainability results with limitations.
-   [ ] Automated tests for important contracts and edge cases.
-   [ ] Reproducibility evidence.
-   [ ] Runtime and memory measurements.
-   [ ] Documented assumptions, risks, and unresolved issues.

Only after these criteria are satisfied should the project move to
full-scale generalization. Any exception must be explicitly justified
and recorded.

------------------------------------------------------------------------

## 15. Immediate Starting Point

### Phase 1: Dataset Reconnaissance

The first implementation task is `00_dataset_understanding.ipynb`.

It must answer:

1.  What source files are available?
2.  What is the size of each file?
3.  How many records does each file contain?
4.  Do the files share the same schema?
5.  Which labels and attack families exist?
6.  How are records distributed across files, classes, and time?
7.  Which columns are metadata, identifiers, labels, or candidate
    predictors?
8.  What data-quality problems exist?
9.  Which assumptions remain unverified?
10. What sampling strategy is defensible given the observed structure?

**Do not begin model training or arbitrary data cleaning before this
reconnaissance is complete.**

### First phase output

A dataset reconnaissance report and a justified sampling plan. The
sampling plan should be based on measured properties of the actual
available data, not assumptions about what the dataset is expected to
contain.

------------------------------------------------------------------------

## 16. Final Engineering Direction

The SentinelX development strategy is:

**Understand the complete source → construct controlled experimental
data → build the complete pipeline → verify scientific validity →
generalize to full-scale data → integrate and deploy.**

The representative sample is the first engineering environment, not the
final evidence of model quality. Full-scale and cross-dataset claims
must be supported by separate experiments.

The governing principle is:

> Build a complete and understandable pipeline on controlled data.
> Validate its correctness and scientific integrity. Then generalize it
> using measured requirements and explicit data contracts.
