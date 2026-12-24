# CoreFind — Evidence-Based Incident Investigation

> **SHAASTRA 2027 Self-Healing Platform Hackathon — Level 1 Submission (STRICTLY READ-ONLY)**

CoreFind is a Level 1 incident investigation platform for simulated operational telemetry. It detects abnormal signals, gathers evidence through six dedicated **read-only** investigation tools, compares competing failure hypotheses against supporting and contradicting evidence, estimates a transparent confidence score, and generates structured 15-section diagnostic reports. CoreFind provides diagnostic findings and suggested actions; it does not automatically heal or change monitored systems.

---

## Key Features

- **Level 1 Read-Only Security Guard (`core/security.py`)**: Investigation reads are sandboxed to `data/environment/`. Investigation tools cannot write, delete, execute, restart, deploy, or otherwise alter monitored telemetry; prohibited actions raise `ReadOnlyViolationError`. Investigation calls are recorded in an immutable audit trail.
- **Separate Incident Simulator (`simulator/scenario_engine.py`)**: Generates realistic **SIMULATED** operational telemetry for 5 failure scenarios + a healthy baseline — with **zero embedded answer keys**:
  1. Database Connection Failure
  2. API Response Delay
  3. Data Pipeline Failure
  4. Schema Mismatch
  5. Authentication / Permission Failure
- **6 Reusable Read-Only Investigation Tools (`tools/investigation_tools.py`)**:
  - `read_application_logs`
  - `check_database_health`
  - `inspect_api_metrics`
  - `check_pipeline_history`
  - `inspect_configuration`
  - `check_component_dependencies`
- **Multi-Hypothesis Evidence Engine (`core/engine.py`)**: Correlates anomalies, builds chronological timelines, scores competing hypotheses with supporting/contradicting evidence IDs (`EV-xxx`), computes a transparent confidence formula, flags missing evidence, and produces suggestion-only recommended actions.
- **Optional Gemini AI Integration (`core/gemini_provider.py`)**: Works completely **offline with zero API keys** using the Local Deterministic Engine. When `GEMINI_API_KEY` is configured in `.env`, Gemini refines the narrative while a strict verifier strips any ungrounded/hallucinated evidence IDs.
- **Local SQLite Persistence (`core/storage.py`)**: Saves reports and audit logs to `data/corefind.db`, separate from monitored telemetry, with Markdown and JSON report exports.
- **Enterprise Dark-Emerald Streamlit Dashboard (`app.py`)**: Interactive dependency topology graph, KPI cards, live step-by-step investigation console, incident history browser, evidence explorer, and guardrail test button.

## Investigation Approach

CoreFind follows **Observe → Detect → Investigate → Diagnose**:

1. **Observe** simulated monitoring signals and telemetry.
2. **Detect** abnormal signals and identify unavailable or invalid telemetry without treating missing data as proof of health.
3. **Investigate** by collecting evidence through the read-only tools. Retrieved evidence is registered with IDs; source errors and evidence gaps are reported.
4. **Diagnose** by comparing competing hypotheses against supporting and contradicting evidence, including relevant timeline context.

The diagnosis is evidence-based: observed facts are distinguished from inferred causes, and the report references evidence used in its explanations. Hypothesis scores represent the relative fit of each candidate explanation; the incident confidence score is a separate, transparent heuristic estimate derived from the collected evidence and its limitations. It is not a guarantee or a promise of certainty.

Recommended corrective actions are **suggestions only**. CoreFind does not execute them. Any corrective action requires human review and approval, and must be carried out outside CoreFind.

---

## Project Structure

```text
corefind/
├── app.py                        # Streamlit dashboard and demo workflow
├── README.md                     # Setup, architecture, safety, and demo guide
├── requirements.txt              # Python dependencies
├── .gitignore                    # Excludes secrets and generated/runtime files
├── .env.example                  # Optional Gemini API configuration template
├── .streamlit/
│   └── config.toml               # Streamlit theme configuration
├── core/
│   ├── config.py                 # App paths and environment loading
│   ├── models.py                 # Signals, evidence, hypotheses, and report schemas
│   ├── security.py               # ReadOnlyGuard and path-traversal protection
│   ├── storage.py                # Local report and audit-log persistence
│   ├── engine.py                 # Read-only investigation and scoring
│   ├── gemini_provider.py        # Optional Gemini synthesis and evidence-ID verifier
│   └── reporting.py              # Markdown report formatter
├── tools/
│   └── investigation_tools.py    # Six reusable read-only investigation tools
├── simulator/
│   └── scenario_engine.py        # Simulated telemetry scenario generator
├── ui/
│   ├── theme.py                  # Dashboard theme
│   ├── charts.py                 # Topology, latency, and hypothesis charts
│   └── components.py             # Dashboard components and report renderer
├── data/
│   ├── samples/                  # Static simulated scenario fixtures (included)
│   ├── environment/              # Generated locally at runtime; not included in GitHub
│   └── corefind.db               # Generated local report/audit database; not included in GitHub
└── tests/
    └── test_corefind.py          # Automated pytest suite
```

---

## Setup and Run (Windows 11)

Use PowerShell and open the project folder. Python **3.12.10** is the tested version.

```powershell
cd D:\corefind
py -3.12 --version
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
```

Confirm the version output is `Python 3.12.10`. If PowerShell blocks virtual-environment activation due to the machine's execution policy, follow your organization's policy or use the environment's Python executable directly as `.venv\Scripts\python.exe`.

### Install dependencies

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### Optional: configure Gemini

Gemini configuration is optional. CoreFind runs without an API key using its **Local Deterministic Engine** fallback. To optionally enable Gemini (a key can be obtained from [Google AI Studio](https://aistudio.google.com/)):

```powershell
Copy-Item .env.example .env
```

Then open `.env` and paste your key into `GEMINI_API_KEY=...`.
Do not commit `.env` or share your API key. Without a configured key, CoreFind continues using local fallback; Gemini availability may require network access.

### Run all tests

```powershell
python -m pytest -v
```

### Start the Streamlit application

```powershell
python -m streamlit run app.py
```

Then open the printed URL (normally `http://localhost:8501`) in your browser.

Using `python -m pip`, `python -m pytest`, and `python -m streamlit` runs these tools through the active Python environment rather than standalone executable shims.

---

## Judge Demo Flow (60 Seconds)

1. Open **Overview Dashboard** to see system health, dependency topology, and KPIs.
2. Switch to **Live Demo Console**.
3. Pick any scenario (e.g., *Database Connection Failure* or *Schema Mismatch*) and click **Trigger Incident Simulation**.
4. Inspect the detected abnormal signal emitted by monitoring.
5. Click **Start Read-Only Investigation** and watch CoreFind execute all 7 read-only tool steps live.
6. Review the **Root Cause**, **Hypothesis Comparison Chart**, **Transparent Confidence Formula**, **Timeline**, **Evidence Registry**, **Missing Evidence**, and **Suggestion-Only Actions**.
7. Download the report as Markdown or JSON, or verify read-only blocking in **Evidence & Security Audit → Simulate Blocked Write Attempt**.

---

## Data & Safety Disclaimer

- All operational telemetry is **SIMULATED** and explicitly labeled `SIMULATED`.
- Investigation is **Level 1 READ-ONLY**: its tools do not modify, delete, or execute against operational telemetry or monitored systems. The separate simulator generates local simulated telemetry for the demo, and CoreFind writes its own reports and audit history to its local SQLite database.
- `data/environment/` and `data/corefind.db` are created locally at runtime and are excluded from GitHub. They are not sample inputs to commit; the static fixtures under `data/samples/` are included.
- CoreFind does not automatically heal, apply configuration changes, restart services, or deploy fixes. Corrective actions in reports are advisory and require human review and approval before any action is taken outside the platform.
