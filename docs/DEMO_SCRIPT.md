# SentinelX presentation demo script

Target duration: 5–7 minutes. Use only real application output from the run being demonstrated. Do not invent metrics or use screenshots from a different run without identifying them.

## 0:00–0:45 — Problem and objective

"SentinelX is a flow-based Network Intrusion Detection and analyst-triage application. It takes network-flow CSV records, scores them with frozen supervised models, correlates alerts into incidents, and presents evidence and explanations to an analyst."

Clarify that this is a research prototype and analyst workbench, not an autonomous SOC or a packet-payload inspection tool.

## 0:45–1:30 — Architecture

Show the high-level path:

CSV upload → validation → feature engineering → frozen binary/multiclass inference → incident sessionization → evidence mapping → priority → SHAP/reporting

Explain that the trained model artifacts are frozen at runtime and verified by hashes. The web app does not retrain models during an upload request.

## 1:30–2:30 — Data validation and analysis

Open the Analyze page. Point out:

- Upload limits and required CIC flow schema.
- Row accounting (input, accepted and rejected rows).
- Timestamp parsing/clock repair note.
- Data-quality warnings.

Upload the built-in generated demo CSV only if /health confirms a model is loaded. State that the demo is attack-dense and illustrative, not an operational traffic sample.

## 2:30–3:45 — Incident investigation

Open the produced run and incident table.

Choose one real incident from the current run and explain:

- Predicted family.
- Source and time window.
- Number of flows and destination breadth.
- Priority components and the 0–100 Incident Priority Score.
- Existing evidence-gated ATT&CK candidates, or why evidence is insufficient.

Emphasize that an alert family or port number alone does not prove an ATT&CK technique.

## 3:45–4:45 — Explainability and GRC

Open the local explanation if available. Explain that SHAP describes how the model's features contribute to its prediction, not the causal intent of an actor.

Open GRC & Governance when the GRC extra is installed and the run produced incidents. Explain:

- Family-level ATT&CK/NIST CSF/ISO references are advisory.
- GRC impact is declared by family.
- The current binary scores are raw, not verified calibrated probabilities.
- Noisy-OR has an independence assumption.
- The 5x5 output is provisional, not organizational cyber risk or compliance status.

## 4:45–5:30 — Reports and traceability

Show Markdown/JSON reports, run metadata, and SHA-256 manifest. Show GRC PDF/CSV/JSON only when those files exist and the assessment status is provisional.

Explain that run manifests connect outputs to the source upload and frozen model artifacts.

## If the model is not ready

If /health returns HTTP 503 or model_loaded=false, do not attempt to fake the analysis. Demonstrate the architecture, validation code, notebook research evidence, and report templates, then explicitly state that the runtime model bundle has not been provisioned in that environment.

## Likely examiner questions

**Does it detect zero-day attacks?**  
Not validated. The current detector is supervised, with rule-based incident analytics. Zero-day claims require a separate unsupervised/novelty detector and a valid unseen-family or external-dataset evaluation.

**Is the priority score a risk score?**  
No. It is an incident investigation ranking aid. The external GRC 5x5 estimate is separate and provisional.

**Does it prove MITRE ATT&CK techniques?**  
No. It surfaces evidence-qualified candidates and explicit limitations from flow-level observations.

**Is it NIST/ISO compliant?**  
No certification or compliance assessment is claimed. It provides mappings to relevant framework outcomes and control references.

**Does it generalize to UNSW-NB15?**  
Only claim that after the adapter and a real cross-dataset experiment have been completed and reviewed.
