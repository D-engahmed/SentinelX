# SentinelX frontend redesign — product requirements

**Status:** implemented on `feat/soc-frontend-redesign`
**Scope:** frontend only (Jinja2, CSS, vanilla JS), plus the smallest service additions required to surface real per-run GRC state.

## Problem

SentinelX produces defensible flow-level detection, incident prioritisation, and a provisional GRC
assessment, but the UI reads as a generic dark dashboard. The analysis evidence is hard to scan, the
GRC output is buried inside a tab that looks like a settings panel, and run history does not say
whether a GRC assessment exists. An analyst cannot move from "a run exists" to "here is its
governance evidence" without opening each run and hunting.

## Users

| Persona | Job to be done |
| --- | --- |
| SOC analyst (primary) | Triage a flow upload, understand why an incident was ranked, and decide what to investigate next. |
| Detection engineer | Confirm the frozen model contract and reproduce a score without retraining. |
| GRC / risk reviewer | Find the run's provisional risk register, ATT&CK/NIST/ISO references, and exports without reading the codebase. |
| Lecturer / assessor | See that the evidence is real, traceable, and honestly qualified. |

## Primary workflows

1. **Analyze:** confirm model readiness → inspect schema/limits → upload a CIC-IDS2017 CSV → see processing state → land on the result.
2. **Investigate:** scan summary metrics → open the ranked incident table → read priority components, network evidence, SHAP, and evidence-gated ATT&CK.
3. **Assess governance:** from run history, see GRC availability → open the run → open GRC & Governance → read assessment metadata, family advisories, control references, 5×5 matrix, register, exports, and limitations.
4. **Audit:** identify the run, its input hash, model hashes, manifest, and download every artifact.

## Current UX problems

- A large decorative hero consumes the first screen on Analyze; the actual action is below it.
- Cards inside cards, four competing accent colours, and near-identical surface levels flatten hierarchy.
- Runs history has no GRC state, so availability is invisible until a run is opened.
- GRC is one undifferentiated tab: no assessment header, no control-reference grouping, no matrix, no register filter, no clear export set.
- Incident pages give every value equal visual weight; priority components are not explained as weighted contributions.
- Tables are readable but not dense enough for repeated analyst use; IDs and timestamps lack a consistent monospace treatment.
- Navigation has no grouping, no current-page semantics beyond colour, and the desktop sidebar is marked `aria-hidden`.

## Information architecture

```
Workspace
  Analyze            /
  Runs               /runs
Platform
  Method & limits    /about
  Health             /health  (JSON, new tab)

Run detail           /runs/{run_id}
  Overview | Incidents | Explainability | GRC & Governance | Flows | Data quality | Reports & Evidence
Incident detail      /runs/{run_id}/incidents/{id}
```

No global Incidents or GRC route is invented: the backend has no cross-run incident or governance
analytics endpoint. GRC stays run-scoped and is surfaced from every run.

## Design requirements

- Deep charcoal/navy surfaces with one restrained cyan accent; status colour is reserved for state.
- A documented token set for surfaces, borders, text, accent, severity, spacing, radii, shadows, focus, and motion.
- Reusable patterns: app shell, page header, breadcrumb, panel, metric strip, data table, status badge, tabs, empty state, notice, download action, form field, risk matrix.
- Dense but readable tables: 12–13 px, sticky headers, monospace identifiers, right-aligned numerics, horizontal scroll rather than layout breakage.
- Typography hierarchy: 26–28 px page title, 15–18 px section title, 12–13 px body/meta. No oversized marketing headings.
- Motion only where it communicates state: press feedback, drawer, dropzone, tab-panel fade, filter feedback. No page-load data animation, no moving charts, no number count-ups.
- Keyboard focus visible on every control; tabs follow the WAI-ARIA tabs pattern; drawer traps focus and closes on Escape; `prefers-reduced-motion` is honoured.
- Responsive at 1440, 1280, 900, 768, and 390 px. The risk matrix may scroll horizontally below 900 px but must remain labelled.

## GRC visibility and navigation (highest priority)

- Run history exposes a real GRC status per run: **Assessment available**, **No incidents**, **Unavailable**, **Failed**, or **Not generated**, read from `grc_assessment.json`.
- Run detail shows a persistent GRC availability strip under the summary, with an "Open GRC assessment" action.
- The GRC workspace contains, in order: assessment header (run id, status, generation time, provisional warning); overview metrics; ATT&CK evidence-gated findings separated from advisory family mappings; NIST CSF 2.0 and ISO/IEC 27001 reference groups; a labelled 5×5 matrix using the package's own bands (Critical ≥20, High ≥12, Medium ≥5); a filterable register; the four real export actions; and readable methodology limitations.
- Every value comes from the generated assessment, run metadata, or frozen model info. No static example data, invented likelihoods, or implied certification.

## Functional acceptance criteria

- All existing routes return the same status codes and preserve working upload, analysis, download, and error behaviour.
- `POST /analyze` and `POST /api/analyze` still produce the same run artifacts and GRC exports.
- The real run `20261210-014438-d5d797` still renders; its GRC PDF, CSV, JSON, and assessment JSON download with matching manifest hashes.
- Run history shows the real GRC state for each run, including older runs without an assessment.
- The GRC matrix and register display the four real items (Botnet ×1, DoS ×3, all L5 × I4 = 20 Critical).
- Incident pages show weighted priority contributions that sum to the displayed score.
- Tabs work by mouse and keyboard, update the hash, and preserve deep links.
- No console errors on any redesigned page.
- Ruff, pytest, template rendering, and download checks pass.

## Out of scope

- Backend model, preprocessing, threshold, incident grouping, priority formula, GRC aggregation, or API contract changes.
- New global incident/GRC dashboards without a backend route.
- Framework migration (React, Next.js, Vite, Tailwind build), new runtime dependencies, or a component library install.
- New datasets, retraining, notebook changes, or model artifact edits.
- Authentication, multi-user tenancy, persistence, or deployment changes.

## Success metrics

- GRC assessment reachable from any run in **one click** and identifiable from run history without opening it.
- Zero fabricated values: every displayed GRC/incident number traces to a run artifact.
- All seven page types pass visual and interaction checks at desktop and mobile widths.
- Existing automated suite stays green, with added regression coverage for GRC status and matrix derivation.
