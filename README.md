# CoreFind — Evidence-Based Incident Investigation & Remediation Intelligence

> **SHAASTRA 2027 Self-Healing Platform Hackathon — Level 2 Submission**
> Team: **DEVILS** | Team Lead: Shaik Salman

CoreFind is an evidence-based incident investigation and remediation intelligence platform built around simulated operational telemetry. It detects abnormal signals, investigates incidents using read-only tools, identifies evidence-backed root causes, generates remediation proposals, assesses risks, and supports human review and approval.

CoreFind extends its Level 1 diagnostic capabilities with a structured Level 2 remediation workflow. It records human approval decisions and exports complete approval packages in JSON and Markdown formats.

**Important:** CoreFind does not automatically execute remediation or modify operational systems. All proposed changes require human review and remain unexecuted within the platform.

---

## Key Features

### Level 1 — Evidence-Based Investigation

- **Read-Only Security Guard (`core/security.py`):** Restricts investigation operations to simulated telemetry. Prohibited write or modification attempts raise `ReadOnlyViolationError`.
- **Incident Simulator (`simulator/scenario_engine.py`):** Generates simulated telemetry for five failure scenarios and a healthy baseline.
- **Six Investigation Tools (`tools/investigation_tools.py`):**
  - `read_application_logs`
  - `check_database_health`
  - `inspect_api_metrics`
  - `check_pipeline_history`
  - `inspect_configuration`
  - `check_component_dependencies`
- **Evidence-Based Diagnosis (`core/engine.py`):** Collects evidence, compares competing hypotheses, identifies supporting and contradicting evidence, and calculates transparent confidence scores.
- **Optional Gemini Integration (`core/gemini_provider.py`):** Supports optional AI-assisted narrative generation with a local deterministic fallback.
- **SQLite Persistence (`core/storage.py`):** Stores investigation reports and audit history separately from simulated operational telemetry.

### Level 2 — Remediation Intelligence

- **Remediation Plan Generation (`core/remediation.py`):** Generates structured remediation proposals based on the diagnosed incident.
- **Risk Assessment:** Classifies proposed remediation risk and provides supporting risk details.
- **Affected Component Identification:** Lists components potentially affected by the proposed change.
- **Prerequisites:** Identifies preparation and review requirements before any operational change.
- **Validation Plan:** Provides structured validation steps for evaluating a proposed remediation.
- **Rollback Plan:** Documents recovery considerations if a proposed change does not produce the expected result.

### Human Approval Centre (`core/approval.py`)

CoreFind provides a human-in-the-loop approval workflow with three possible decisions:

- `APPROVED`
- `REJECTED`
- `CHANGES_REQUESTED`

Each approval record includes:

- Plan and incident identifiers
- Reviewer name
- Decision
- Review comments
- Decision timestamp
- Execution status

Approval decisions are persisted locally in `data/remediation_approvals.json`.

**Recording approval does not execute the proposed remediation.**

### Complete Approval Package Export

CoreFind supports two export formats:

1. **JSON:** Structured remediation plan, approval history, and execution safety information.
2. **Markdown:** Human-readable remediation and approval report containing incident details, risk assessment, prerequisites, validation steps, rollback plan, and reviewer decisions.

Both exports explicitly retain the `NOT_EXECUTED` execution status.

---

## Investigation and Remediation Workflow

CoreFind follows:

**Observe → Detect → Investigate → Diagnose → Recommend → Review → Record Approval → Export**

1. **Observe:** Monitor simulated operational signals.
2. **Detect:** Identify abnormal signals and telemetry issues.
3. **Investigate:** Collect evidence using read-only investigation tools.
4. **Diagnose:** Compare competing failure hypotheses and identify the most likely root cause.
5. **Recommend:** Generate a structured remediation proposal with risk, impact, prerequisites, validation, and rollback information.
6. **Review:** Present the proposal to a human reviewer.
7. **Record Approval:** Save the reviewer's decision and comments.
8. **Export:** Generate JSON and Markdown approval packages.

The diagnosis distinguishes observed evidence from inferred causes. Confidence scores are heuristic estimates and do not guarantee diagnostic certainty.

---

## Project Structure

```text
corefind/
├── app.py
├── README.md
├── requirements.txt
├── .gitignore
├── .env.example
├── .streamlit/
│   └── config.toml
├── core/
│   ├── config.py
│   ├── models.py
│   ├── security.py
│   ├── storage.py
│   ├── engine.py
│   ├── gemini_provider.py
│   ├── reporting.py
│   ├── remediation.py
│   └── approval.py
├── tools/
│   └── investigation_tools.py
├── simulator/
│   └── scenario_engine.py
├── ui/
│   ├── theme.py
│   ├── charts.py
│   └── components.py
├── data/
│   ├── samples/
│   ├── environment/
│   ├── corefind.db
│   └── remediation_approvals.json
└── tests/
    ├── test_corefind.py
    ├── test_remediation.py
    └── test_approval.py
```

Generated runtime data files are created locally and should not be committed unless explicitly required.

---

## Setup and Run — Windows 11

Python **3.12.10** is the tested version.

Open Command Prompt:

```cmd
D:
cd \corefind
python --version
```

Create and activate a virtual environment if needed:

```cmd
python -m venv .venv
.venv\Scripts\activate
```

### Install dependencies

```cmd
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### Optional Gemini configuration

CoreFind supports a Local Deterministic Engine fallback without requiring a Gemini API key.

To configure Gemini, copy `.env.example` to `.env`, then provide your key:

```text
GEMINI_API_KEY=your_api_key_here
```

Never commit `.env` or expose API credentials.

### Run tests

```cmd
python -m pytest -q
```

### Launch the application

```cmd
python -m streamlit run app.py
```

Open the local URL printed in the terminal.

---

## Judge Demonstration Workflow

1. Open the Overview Dashboard.
2. Navigate to Live Demo Console.
3. Select a simulated incident scenario, such as Schema Mismatch.
4. Trigger the incident simulation.
5. Run the investigation.
6. Review the root cause, evidence registry, hypothesis comparison, and confidence score.
7. Inspect the generated remediation proposal.
8. Review its risk, affected components, prerequisites, validation steps, and rollback plan.
9. Enter a reviewer name and comments in the Human Approval Centre.
10. Select Approve, Reject, or Request Changes.
11. Inspect the recorded approval history.
12. Download the complete JSON approval package.
13. Download the human-readable Markdown approval report.

The demonstration should show that a recorded approval does not trigger automatic execution.

---

## Testing

The current verified test result during development:

```text
61 passed
```

The test suite covers the existing investigation engine, remediation plan generation, approval persistence, and execution-safety behavior.

Run the tests locally before submission:

```cmd
python -m pytest -q
```

---

## Safety and Execution Boundaries

- All operational telemetry used in the demonstration is simulated.
- Investigation tools are designed to operate in read-only mode.
- CoreFind does not automatically restart services, deploy changes, modify configurations, or execute database migrations.
- Remediation plans are proposals, not executed fixes.
- Human approval decisions are recorded separately from operational execution.
- The execution status remains `NOT_EXECUTED`.
- Validation and rollback steps are documented for human review.
- The local application stores its own reports and approval history separately from simulated operational telemetry.

CoreFind demonstrates evidence-based diagnosis, remediation planning, and human-controlled approval without claiming automatic production remediation.

---

## Team

**Team Name:** DEVILS

**Team Lead:** Shaik Salman

**Team Member:** Shaik Salam

**Project:** CoreFind

**Event:** SHAASTRA 2027 — Self-Healing Platform Hackathon

**GitHub Repository:** https://github.com/shaiksalman-27/CoreFind

---

*CoreFind — From Evidence-Based Incident Diagnosis to Human-Approved Remediation Planning.*