# CoreFind Technical Design

## Purpose and scope

CoreFind is a SHAASTRA 2027 Level 1 incident-investigation demo. It investigates **simulated** operational telemetry and produces evidence-linked diagnostic reports. It does not automatically repair, restart, redeploy, or change monitored systems.

## Architecture

```text
Streamlit dashboard (app.py)
  ├─ Scenario controls ──> Simulator (simulator/scenario_engine.py)
  │                         └─ writes local simulated telemetry under data/environment/
  ├─ Alert intake ─────────> alerts.json
  └─ Investigation request
       └─ InvestigationEngine (core/engine.py)
            ├─ InvestigationToolbox (tools/investigation_tools.py)
            │    └─ ReadOnlyGuard (core/security.py)
            ├─ Evidence registry, hypothesis ranking, confidence breakdown
            ├─ Optional Gemini narrative synthesis (core/gemini_provider.py)
            └─ Structured report (core/models.py, core/reporting.py)
                 └─ IncidentStore (core/storage.py)
                      └─ local SQLite database: data/corefind.db
```

- **Dashboard:** Streamlit pages provide the overview, live demo, incident history, evidence/security audit, and settings/compliance views.
- **Simulator:** Generates a baseline or one of five fault scenarios. It is separate from the investigation tools and writes only the local simulated environment.
- **Investigation engine:** Coordinates seven investigation steps, aggregates evidence and missing-source explanations, evaluates candidate hypotheses, and builds the report.
- **Toolbox and guard:** Six tools collect normalized evidence. All monitored-file reads go through the guard.
- **Reasoning providers:** The deterministic local engine is available without an API key. Gemini is optional and is used to refine report narrative; cited evidence IDs are checked against the retrieved registry.
- **Persistence and reporting:** Reports and audit entries are stored in CoreFind's separate local SQLite database. Markdown and JSON report exports are supported.

## Observe → Detect → Investigate → Diagnose

1. **Observe:** The dashboard and investigation engine read simulated alert, log, metric, configuration, dependency, database-health, and pipeline-history data.
2. **Detect:** `detect_active_signals()` reads `alerts.json`. A valid active alert seeds the investigation. With no alert, the engine can start a manual health audit. An invalid alert feed is recorded as a source error rather than treated as a valid empty feed.
3. **Investigate:** The engine maps dependencies, reads the alerting component's logs, correlates cross-service logs, then inspects database health, API metrics, pipeline history, and configuration. It records each step and collects evidence with IDs such as `EV-001`.
4. **Diagnose:** Candidate explanations are ranked from collected evidence, contradictions, dependency topology, and event timing. The report distinguishes the observed evidence from the inferred cause, confidence estimate, missing evidence, and advisory actions.

When a required core source is unavailable or invalid, its source and reason are reported. If the evidence otherwise supports an incident, the engine can still return `DIAGNOSED` with lower confidence. If the leading candidate is “No Critical Incident Detected” while one or more core sources are unavailable, the result is `INSUFFICIENT_DATA`, not a confirmed healthy result.

## Simulated telemetry

The simulator writes files below `data/environment/`:

- `alerts.json` — active simulated alerts used for signal intake.
- `logs/<component>.log` — JSON Lines records for application, database, API, pipeline, and monitoring components.
- `db_health.json` — connection-pool, lock, authentication, and schema snapshot.
- `api_metrics.json` — latency, error-rate, status-code, and endpoint metrics.
- `pipeline_history.json` — ETL runs, exit codes, memory use, and checkpoint lag.
- `config_snapshot.json` — redacted service configuration snapshots.
- `dependencies.json` — component dependency graph.

All scenario data is labeled `SIMULATED`. The six simulator scenarios are a healthy baseline plus database connection failure, API response delay, data pipeline failure, schema mismatch, and authentication/permission failure. Static fault-scenario fixtures are under `data/samples/`. Scenario identifiers and answer keys are not used by the investigation engine to select a diagnosis.

`data/environment/` is generated locally by the simulator. The app also creates `data/corefind.db` locally for report and audit persistence. Neither runtime directory/file is intended for GitHub.

## Investigation tools and evidence

`InvestigationToolbox` exposes six read-only tools:

| Tool | Main evidence |
|---|---|
| `read_application_logs` | Component JSONL logs, parsed into timestamped log evidence and signal tags |
| `check_database_health` | Connection health, locks, authentication/permission counters, errors, slow queries, and schema information |
| `inspect_api_metrics` | API latency, error rate, status codes, upstream latency, and thread-pool utilization |
| `check_pipeline_history` | Run outcomes, exit codes, memory use, and checkpoint lag |
| `inspect_configuration` | Selected service configuration risks, schema drift, and credential status |
| `check_component_dependencies` | Dependency graph and upstream/downstream relationships |

Each successful observation becomes an `EvidenceItem` with a generated `EV-xxx` ID, source tool, component, timestamp, summary, details, tags, anomaly flag, and simulated-data provenance. Hypothesis and timeline references are drawn from this registry. Missing or invalid sources produce source-specific missing-evidence messages; an invalid source does not produce substitute healthy or failure evidence.

## Competing hypothesis evaluation

The engine evaluates five fixed fault hypotheses—database connection failure, API latency, pipeline failure, schema mismatch, and authentication/permission failure—plus a no-incident/false-positive candidate. These are candidate explanations, not scenario answer keys.

For fault hypotheses, the separate **ranking score** (0–100) combines:

- A saturating primary-tag evidence term: `55 × (1 − exp(−primary_hits / 5.5))`.
- Required evidence-type coverage among primary-match sources (up to 20 points).
- Corroborating secondary anomalies (up to 10 points).
- Dependency/topology and temporal ranking bonuses.
- A contradiction deduction based on 14 points per contradicting evidence ID, capped at 35.

When there is at least one primary hit, those terms are summed and the result is clamped to 0–100. With no primary hits, the engine uses a fallback score capped at 18: `max(0, min(18, secondary_score − 0.5 × contradiction_deduction))`. The no-incident candidate is separate: it scores 60 when there are no anomalous evidence items, otherwise `max(0, 30 − 4 × anomalous_items)`. The sorted candidates receive `PRIMARY_ROOT_CAUSE`, `ALTERNATIVE`, `WEAK`, or `RULED_OUT` labels based on rank and score thresholds.

Scores are bounded to 0–100 and sorted to identify the leading and alternative candidates. Successful pipeline history is tagged as healthy context, not as direct pipeline-failure support. A newer/current successful run can contradict an active pipeline failure; older success before the failure is retained as historical context without that contradiction.

Dependency fit and causal fit express how well an observed pattern aligns with the dependency graph; they are not independent evidence items. Direct support comes from retrieved evidence and its tags.

## Confidence scoring

The report's final incident confidence is a distinct, explicitly **non-calibrated heuristic**. It is not the winning hypothesis's ranking score and should not be read as a statistically calibrated probability.

For a fault-hypothesis winner:

```text
raw confidence =
    direct signal strength (0–35)
  + evidence coverage (0–25)
  + dependency fit and temporal precedence (0–20)
  + separation from runner-up (0–20)
  - contradiction penalty
  - missing-evidence penalty

final confidence = clamp(raw confidence, 0, 100)
```

The implemented terms are:

- **Direct signal strength:** `35 × (1 − exp(−primary_hits / 6))`.
- **Evidence coverage:** 20 points scaled by the fraction of required evidence types represented in the winner's supporting evidence, plus 2.5 points per extra evidence type, capped at 5 extra points.
- **Dependency and temporal precedence:** dependency-fit points (up to 12) plus explicit event-order points (up to 8).
- **Hypothesis separation:** `20 × (winner_score − runner_up_score) / (winner_score + runner_up_score)` when the winner is ahead and the denominator is nonzero; otherwise zero.
- **Contradictions:** 8 points per contradicting evidence ID, capped at 25.
- **Missing evidence:** up to 10 points for uncovered required evidence types, plus 2.5 points per reported gap, capped at 15 for reported gaps.

Reported gaps combine tool-reported telemetry gaps and the winning hypothesis's predefined missing checks. The current implementation removes exact duplicate strings, not semantically equivalent gaps.

The no-incident candidate uses a separate low-likelihood branch: anomalous incident evidence contributes up to 15 points (3 per anomalous item); each unavailable core feed subtracts 2.5 points, capped at a 10-point deduction; the result is clamped to 0–15. Consequently, an `INSUFFICIENT_DATA` report can show 0% incident confidence. The status and missing-source explanations—not the score alone—distinguish insufficient evidence from a confirmed healthy result.

## Read-only security enforcement

`ReadOnlyGuard` is the investigation access boundary:

- It accepts only the `READ` operation; write, update, delete, insert, schema changes, execution, restart, deployment, and remediation verbs are rejected with `ReadOnlyViolationError`.
- It resolves each requested path and verifies that it remains under the configured telemetry root, blocking path traversal.
- It records allowed reads and blocked actions as audit entries. Malformed JSON, invalid JSONL, and invalid UTF-8 are surfaced as `TelemetryDataError`.
- Tools catch telemetry-data errors per source, report why evidence is unavailable, and allow collection from unaffected sources to continue.
- Audit entries are persisted in the separate CoreFind SQLite database. Deleting an investigation report from history does not delete its audit entries.

The read-only boundary applies to investigation tools and monitored telemetry. The separate simulator intentionally writes simulated data, and CoreFind writes its own reports/audit history to its local database. Corrective actions in reports are suggestions only, carry a human-approval notice, and are not executed by CoreFind.

## Limitations and future improvements

- The current data sources are simulated local files, not production telemetry adapters. External provider status, distributed traces, kernel/container OOM logs, and CI/CD deployment history are outside the current investigation scope.
- The candidate hypotheses, tag rules, thresholds, and recommended-action playbooks are defined in code. The engine is not an open-ended root-cause discovery system.
- Confidence is heuristic and not calibrated against a labeled operational dataset. Calibrating it would require representative labeled cases and evaluation.
- Missing-gap deduplication is exact-string only. Canonicalizing equivalent gaps would reduce potential double counting.
- A malformed JSONL record currently invalidates that component log read; valid lines in that same file are not salvaged, although other sources can still contribute evidence.
- The Gemini verifier checks cited evidence IDs; it does not independently prove every factual statement in generated prose.
- Audit records are retained by the application when reports are deleted, but the local SQLite database is not a tamper-evident or centralized audit service.
- Future work could add schema-versioned telemetry adapters, partial log recovery, calibrated scoring, semantic gap deduplication, stronger provenance verification, and externally protected audit retention—while preserving human approval and the Level 1 read-only boundary.
