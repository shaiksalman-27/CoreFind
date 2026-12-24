# CoreFind Validation Report

## Scope and result provenance

This document records current validation behavior from the inspected implementation and automated tests. The test and scenario execution results below are **historical results recorded before this documentation change**. Tests and simulator scenarios were **not rerun** to create this report. The documentation update itself adds no source or test changes.

## Six simulator scenarios

The simulator defines one healthy baseline and five fault scenarios. The latest recorded scenario verification reported all six expected outcomes:

| Scenario | Previously recorded outcome | Previously recorded confidence |
|---|---|---:|
| Healthy baseline | `NO_ISSUE_CONFIRMED`; no critical root cause fabricated | 0.0% |
| Database connection failure | `DIAGNOSED` — Database Connection Failure | 75.6% |
| API response delay | `DIAGNOSED` — API Response Delay | 63.9% |
| Data pipeline failure | `DIAGNOSED` — Data Pipeline Failure | 68.9% |
| Schema mismatch | `DIAGNOSED` — Schema Mismatch | 79.1% |
| Authentication / permission failure | `DIAGNOSED` — Authentication / Permission Failure | 81.4% |

These confidence values are recorded outputs, not guaranteed constants or newly reproduced results.

## Automated tests

The latest recorded full-suite result is **31 tests passed**. That is a historical run; the suite was not rerun for this report.

The inspected tests cover:

- Expected diagnoses for each of the five fault scenarios and a healthy baseline.
- Evidence-ID references resolving to evidence in the report.
- Confidence breakdown arithmetic and score bounds.
- Missing required telemetry and preservation of valid evidence from other sources.
- Malformed JSON, null and nonnumeric measurements, missing required fields, invalid UTF-8, malformed log records, and malformed alert feeds.
- Routine successful ETL logs not being counted as direct pipeline-failure support, and genuine pipeline failures retaining direct support.
- Healthy ETL history before a failure versus a newer successful recovery run.
- Report deletion preserving audit records.
- Read-only write/restart blocks, path traversal protection, and preservation of telemetry bytes after a blocked write.

## Malformed telemetry

The guard converts invalid JSON, invalid JSONL, and invalid UTF-8 into source-specific `TelemetryDataError` messages. Tool validators reject malformed shapes, null/nonnumeric required measurements, and missing required numeric fields before creating evidence from that source.

Tool results report the affected file and the validation reason as missing evidence. The investigation continues with other sources; tests assert both the source-specific gap and evidence preservation from unaffected sources. A malformed component log invalidates that component's JSONL read, so valid lines in the same file are not partially recovered.

Malformed `alerts.json` is not accepted as an empty valid feed. During investigation, the error is added to missing evidence and the engine can continue with a manual health audit. In the dashboard, the alert-feed issue is surfaced to the user.

## Missing telemetry

The four core feeds used to determine whether system health can be confirmed are:

- `db_health.json`
- `api_metrics.json`
- `pipeline_history.json`
- `config_snapshot.json`

If the leading candidate is the no-incident candidate while one or more of these feeds is unavailable or invalid, the final status is `INSUFFICIENT_DATA`; unavailable sources are listed and the report avoids unsupported healthy claims. If valid evidence from remaining sources supports a fault hypothesis, the result can remain `DIAGNOSED`, with missing-source penalties and limitations reported.

The healthy/no-incident confidence branch is intentionally limited to 0–15 and subtracts a penalty for unavailable core feeds. A displayed 0% alone is not proof of health; status and missing-evidence explanations must be considered.

## ETL false-positive prevention

Routine INFO text such as successful batch completion does not receive a `pipeline_failure` tag. The pipeline hypothesis only counts primary-tagged pipeline evidence as support when that evidence is anomalous. Successful pipeline-history runs are retained as healthy context. Older successful runs preceding a failed run are not treated as contradictions, while a newer/current successful run can contradict an active pipeline-failure hypothesis. Tests cover routine INFO, genuine failures, and these timeline cases.

## Read-only security verification

The inspected guard permits only `READ`, confines resolved paths to the telemetry root, and raises `ReadOnlyViolationError` for writes, restarts, and other prohibited operations. Existing tests assert that a blocked write leaves telemetry bytes unchanged, that path traversal is rejected, and that rejected actions are recorded.

The boundary is specifically the investigation's access to monitored telemetry. The simulator intentionally writes local simulated telemetry, and CoreFind stores reports and audit records in its separate local SQLite database. Report-history deletion preserves the audit records.

## Known limitations

- Validation is against deterministic simulated fixtures, not a live production integration.
- Confidence is explicitly heuristic and non-calibrated; the score is not a statistical probability.
- The engine evaluates a fixed set of candidate hypotheses and code-defined signal tags.
- Exact-string gap deduplication can leave semantically duplicate missing-evidence gaps.
- One malformed JSONL line currently prevents recovery of otherwise valid lines from that same component log file.
- Gemini evidence-ID validation does not establish that all generated narrative statements are factually correct.
- Local SQLite audit retention is not cryptographic or tamper-evident against an actor with direct access to the database.

## Validation status for this documentation change

No application tests or scenarios were run as part of creating these documents. Only `docs/TECHNICAL_DESIGN.md` and `docs/VALIDATION_REPORT.md` were intended to be created; source code, tests, README, and existing audit files were not changed.
