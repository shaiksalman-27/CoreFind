"""Automated pytest suite verifying CoreFind's investigation logic, grounding, and security."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.engine import InvestigationEngine, _score_hypotheses, detect_active_signals, get_environment_health_snapshot
from core.gemini_provider import synthesize_with_gemini, validate_cited_evidence_ids
from core.models import (
    CURRENT_CONFIDENCE_FORMULA_VERSION,
    UNKNOWN_CONFIDENCE_FORMULA_VERSION,
    EvidenceItem,
    IncidentStatus,
    InvestigationReport,
)
from core.reporting import report_to_markdown
from core.security import ReadOnlyGuard, ReadOnlyViolationError, TelemetryDataError
from core.storage import IncidentStore
from simulator.scenario_engine import deploy_scenario
from tools.investigation_tools import _classify_log_tags

FIXED_BASE = datetime(2026, 12, 23, 17, 0, 0, tzinfo=timezone.utc)


def _setup_env(tmp_path: Path, scenario: str) -> tuple[Path, IncidentStore]:
    env_dir = tmp_path / "env"
    db_path = tmp_path / "corefind_test.db"
    deploy_scenario(scenario, target_dir=env_dir, base_time=FIXED_BASE)
    store = IncidentStore(db_path=db_path)
    return env_dir, store


def _insert_legacy_report(store: IncidentStore, report: InvestigationReport) -> tuple[str, str]:
    report_json = json.loads(report.model_dump_json())
    report_json["confidence_score"] = 97.0
    breakdown = report_json["confidence_breakdown"]
    breakdown["total_score"] = 97.0
    breakdown.pop("scoring_formula_version", None)
    breakdown.pop("scoring_method", None)
    breakdown["formula_explanation"] = (
        "Signal Strength + Evidence Diversity + Causal/Dependency Fit + Margin "
        "- Contradiction Penalty - Missing Coverage Penalty = 97.0%"
    )
    serialized = json.dumps(report_json)
    with sqlite3.connect(store.db_path) as conn:
        conn.execute(
            """
            INSERT INTO investigations (
                incident_id, generated_at, classification, severity, status,
                primary_component, affected_components, root_cause, confidence_score,
                reasoning_engine, scenario_label, data_source_label, report_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report_json["incident_id"],
                report_json["generated_at"],
                report_json["classification"],
                report_json["severity"],
                report_json["status"],
                report_json["primary_component"],
                json.dumps(report_json["affected_components"]),
                report_json["root_cause"],
                report_json["confidence_score"],
                report_json["reasoning_engine"],
                report_json.get("scenario_label"),
                report_json["data_source_label"],
                serialized,
            ),
        )
    return report_json["incident_id"], serialized


@pytest.mark.parametrize(
    "scenario_id,expected_classification,expected_component",
    [
        ("db_connection_failure", "Database Connection Failure", "database"),
        ("api_response_delay", "API Response Delay", "api_service"),
        ("data_pipeline_failure", "Data Pipeline Failure", "pipeline"),
        ("schema_mismatch", "Schema Mismatch", "database"),
        ("auth_permission_failure", "Authentication / Permission Failure", "app_service"),
    ],
)
def test_engine_diagnoses_all_five_scenarios_accurately(
    tmp_path: Path,
    scenario_id: str,
    expected_classification: str,
    expected_component: str,
) -> None:
    env_dir, store = _setup_env(tmp_path, scenario_id)
    engine = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False)
    report = engine.run_investigation(persist=True)

    assert report.status == IncidentStatus.DIAGNOSED
    assert report.classification == expected_classification
    assert report.primary_component == expected_component
    assert 0.0 <= report.confidence_score <= 100.0
    assert report.confidence_score >= 45.0
    assert len(report.investigation_steps) == 7
    assert all(s.read_only_verified for s in report.investigation_steps)
    assert len(report.evidence_collected) > 5
    assert len(report.evaluated_hypotheses) >= 5
    assert len(report.recommended_actions) >= 2
    assert report.data_source_label == "SIMULATED"
    assert report.read_only_policy.read_only_mode is True

    # Zero hallucinated evidence IDs: every referenced EV-xxx must exist in registry
    valid_ids = {e.evidence_id for e in report.evidence_collected}
    for h in report.evaluated_hypotheses:
        assert set(h.supporting_evidence_ids).issubset(valid_ids)
        assert set(h.contradicting_evidence_ids).issubset(valid_ids)
    for ev in report.incident_timeline:
        assert set(ev.evidence_ids).issubset(valid_ids)

    # Report exports cleanly and persists to SQLite
    md = report_to_markdown(report)
    assert report.incident_id in md
    assert expected_classification in md
    fetched = store.get_report(report.incident_id)
    assert fetched is not None
    assert fetched.incident_id == report.incident_id
    assert len(store.list_audit_logs(report.incident_id)) == report.audit_event_count


def test_healthy_baseline_does_not_fabricate_critical_root_cause(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "healthy")
    signals = detect_active_signals(env_dir)
    assert signals == []

    engine = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False)
    report = engine.run_investigation(persist=True)
    assert report.status == IncidentStatus.NO_ISSUE_CONFIRMED
    assert report.classification == "No Critical Incident Detected"


def test_missing_all_core_telemetry_reports_insufficient_data(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "healthy")
    core_feeds = ("db_health.json", "api_metrics.json", "pipeline_history.json", "config_snapshot.json")
    for feed in core_feeds:
        (env_dir / feed).unlink()

    report = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=True)

    assert report.status == IncidentStatus.INSUFFICIENT_DATA
    assert report.classification == "Insufficient Data / Health Unknown"
    assert report.confidence_breakdown.missing_evidence_penalty == 10.0
    assert report.confidence_breakdown.raw_score == -10.0
    assert all(any(feed in gap for gap in report.missing_evidence) for feed in core_feeds)
    assert "health cannot be confirmed" in report.root_cause.lower()
    assert "healthy database" not in report.root_cause.lower()
    assert "nominal api" not in report.root_cause.lower()
    assert report.affected_components == ["unknown (insufficient core telemetry)"]
    assert any("overall health cannot be confirmed" in note.lower() for note in report.uncertainty_notes)
    persisted = store.get_report(report.incident_id)
    assert persisted is not None
    assert persisted.status == IncidentStatus.INSUFFICIENT_DATA


def test_one_missing_core_feed_prevents_no_issue_confirmation(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "healthy")
    (env_dir / "api_metrics.json").unlink()

    report = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=False)

    assert report.status == IncidentStatus.INSUFFICIENT_DATA
    assert report.confidence_breakdown.missing_evidence_penalty == 2.5
    assert any("api_metrics.json" in gap for gap in report.missing_evidence)
    assert "health cannot be confirmed" in report.root_cause.lower()
    assert "nominal api" not in report.root_cause.lower()


@pytest.mark.parametrize(
    "relative_path,component,source_detail",
    [
        ("db_health.json", "database", "db_health.json"),
        ("api_metrics.json", "api_service", "api_metrics.json"),
        ("pipeline_history.json", "pipeline", "pipeline_history.json"),
        ("logs/app_service.log", "app_service", "component 'app_service'"),
        ("logs/monitoring.log", "monitoring", "component 'monitoring'"),
        ("alerts.json", "monitoring", "alerts.json"),
    ],
)
def test_health_snapshot_marks_components_unknown_when_sources_are_missing(
    tmp_path: Path,
    relative_path: str,
    component: str,
    source_detail: str,
) -> None:
    env_dir, _ = _setup_env(tmp_path, "healthy")
    (env_dir / relative_path).unlink()

    snapshot = get_environment_health_snapshot(env_dir)

    assert snapshot["components"][component] == "UNKNOWN"
    assert any(source_detail in gap for gap in snapshot["missing_signals"])


@pytest.mark.parametrize(
    "relative_path,component,source_detail",
    [
        ("db_health.json", "database", "db_health.json"),
        ("api_metrics.json", "api_service", "api_metrics.json"),
        ("pipeline_history.json", "pipeline", "pipeline_history.json"),
        ("logs/app_service.log", "app_service", "logs/app_service.log"),
        ("alerts.json", "monitoring", "alerts.json"),
    ],
)
def test_health_snapshot_marks_components_unknown_when_sources_are_malformed(
    tmp_path: Path,
    relative_path: str,
    component: str,
    source_detail: str,
) -> None:
    env_dir, _ = _setup_env(tmp_path, "healthy")
    (env_dir / relative_path).write_text("{ invalid", encoding="utf-8")

    snapshot = get_environment_health_snapshot(env_dir)

    assert snapshot["components"][component] == "UNKNOWN"
    assert any(source_detail in gap and "invalid JSON" in gap for gap in snapshot["missing_signals"])


@pytest.mark.parametrize(
    "filename,field_path",
    [
        ("db_health.json", ("status",)),
        ("pipeline_history.json", ("runs", 0, "status")),
    ],
)
def test_health_snapshot_marks_missing_component_status_fields_unknown(
    tmp_path: Path,
    filename: str,
    field_path: tuple[str | int, ...],
) -> None:
    env_dir, _ = _setup_env(tmp_path, "healthy")
    telemetry_path = env_dir / filename
    data = json.loads(telemetry_path.read_text(encoding="utf-8"))
    target = data
    for key in field_path[:-1]:
        target = target[key]
    del target[field_path[-1]]
    telemetry_path.write_text(json.dumps(data), encoding="utf-8")

    snapshot = get_environment_health_snapshot(env_dir)

    component = "database" if filename == "db_health.json" else "pipeline"
    assert snapshot["components"][component] == "UNKNOWN"
    assert any(filename in gap and "status" in gap for gap in snapshot["missing_signals"])


def test_health_snapshot_preserves_statuses_with_valid_telemetry(tmp_path: Path) -> None:
    env_dir, _ = _setup_env(tmp_path, "healthy")

    snapshot = get_environment_health_snapshot(env_dir)

    assert snapshot["components"] == {
        "app_service": "HEALTHY",
        "database": "HEALTHY",
        "api_service": "HEALTHY",
        "pipeline": "HEALTHY",
        "monitoring": "HEALTHY",
    }


def test_missing_metric_feed_can_be_degraded_by_valid_component_error_logs(tmp_path: Path) -> None:
    env_dir, _ = _setup_env(tmp_path, "healthy")
    (env_dir / "api_metrics.json").unlink()
    errors = [
        {
            "timestamp": f"2026-12-23T16:{minute}:00Z",
            "level": "ERROR",
            "component": "api_service",
            "message": "Service returned an error.",
        }
        for minute in ("50", "55")
    ]
    (env_dir / "logs" / "api_service.log").write_text(
        "\n".join(json.dumps(error) for error in errors),
        encoding="utf-8",
    )

    snapshot = get_environment_health_snapshot(env_dir)

    assert snapshot["components"]["api_service"] == "DEGRADED"
    assert any("api_metrics.json" in gap for gap in snapshot["missing_signals"])


def test_routine_info_etl_log_is_not_pipeline_failure_support() -> None:
    routine_message = "Batch ETL job completed successfully"
    routine_tags = _classify_log_tags(routine_message)
    assert "pipeline_failure" not in routine_tags

    routine_log = EvidenceItem(
        evidence_id="EV-INFO-ETL",
        source_tool="read_application_logs",
        component="pipeline",
        timestamp="2026-12-23T17:00:00Z",
        evidence_type="log",
        summary=routine_message,
        signal_tags=routine_tags,
        is_anomalous=False,
    )
    successful_run = EvidenceItem(
        evidence_id="EV-HIST-ETL",
        source_tool="check_pipeline_history",
        component="pipeline",
        timestamp="2026-12-23T17:00:00Z",
        evidence_type="pipeline",
        summary="Run ETL-481 [SUCCEEDED] exit=0",
        signal_tags=["pipeline_healthy"],
        is_anomalous=False,
        details={"run_id": "ETL-481"},
    )
    hypotheses, _ = _score_hypotheses([routine_log, successful_run], {}, missing_signals=[])
    pipeline_hypothesis = next(h for h in hypotheses if h.hypothesis_id == "HYP-PIPELINE-OOM")

    assert routine_log.evidence_id not in pipeline_hypothesis.supporting_evidence_ids
    assert successful_run.evidence_id in pipeline_hypothesis.contradicting_evidence_ids


def test_genuine_pipeline_failure_remains_direct_support(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "data_pipeline_failure")

    report = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=False)

    valid_evidence = {item.evidence_id: item for item in report.evidence_collected}
    pipeline_hypothesis = next(h for h in report.evaluated_hypotheses if h.hypothesis_id == "HYP-PIPELINE-OOM")
    assert report.status == IncidentStatus.DIAGNOSED
    assert report.classification == "Data Pipeline Failure"
    assert any(
        valid_evidence[evidence_id].is_anomalous
        and "pipeline_failure" in valid_evidence[evidence_id].signal_tags
        for evidence_id in pipeline_hypothesis.supporting_evidence_ids
    )


def test_incomplete_telemetry_does_not_hide_incident_in_valid_sources(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "api_response_delay")
    complete_report = InvestigationEngine(
        environment_dir=env_dir, store=store, use_gemini=False
    ).run_investigation(persist=False)
    (env_dir / "db_health.json").unlink()

    partial_report = InvestigationEngine(
        environment_dir=env_dir, store=store, use_gemini=False
    ).run_investigation(persist=False)

    assert partial_report.status == IncidentStatus.DIAGNOSED
    assert partial_report.classification == "API Response Delay"
    assert any(item.source_tool == "inspect_api_metrics" for item in partial_report.evidence_collected)
    assert any("db_health.json" in gap for gap in partial_report.missing_evidence)
    assert partial_report.confidence_score < complete_report.confidence_score


def test_malformed_json_source_is_reported_without_aborting_investigation(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "healthy")
    (env_dir / "db_health.json").write_text("{ invalid", encoding="utf-8")

    report = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=False)

    assert report.status == IncidentStatus.INSUFFICIENT_DATA
    assert any("db_health.json" in gap and "invalid JSON" in gap for gap in report.missing_evidence)
    assert not any(item.source_tool == "check_database_health" for item in report.evidence_collected)
    assert any(item.source_tool == "inspect_api_metrics" for item in report.evidence_collected)


def test_null_numeric_telemetry_is_reported_without_fabricating_database_evidence(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "healthy")
    db_path = env_dir / "db_health.json"
    data = json.loads(db_path.read_text(encoding="utf-8"))
    data["active_connections"] = None
    db_path.write_text(json.dumps(data), encoding="utf-8")

    report = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=False)

    assert any("db_health.json" in gap and "active_connections" in gap for gap in report.missing_evidence)
    assert not any(item.source_tool == "check_database_health" for item in report.evidence_collected)
    assert any(item.source_tool == "inspect_api_metrics" for item in report.evidence_collected)


def test_invalid_numeric_telemetry_is_reported_without_aborting_investigation(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "healthy")
    api_path = env_dir / "api_metrics.json"
    data = json.loads(api_path.read_text(encoding="utf-8"))
    data["overall"]["p95_ms"] = "not-a-number"
    api_path.write_text(json.dumps(data), encoding="utf-8")

    report = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=False)

    assert any("api_metrics.json" in gap and "p95_ms" in gap for gap in report.missing_evidence)
    assert not any(item.source_tool == "inspect_api_metrics" for item in report.evidence_collected)
    assert any(item.source_tool == "check_database_health" for item in report.evidence_collected)


def test_malformed_component_log_is_reported_and_other_logs_are_kept(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "db_connection_failure")
    (env_dir / "logs" / "database.log").write_text('{"level":"ERROR"}\n{ invalid\n', encoding="utf-8")

    report = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=False)

    assert any("logs/database.log" in gap and "line 2" in gap for gap in report.missing_evidence)
    assert not any(item.component == "database" and item.source_tool == "read_application_logs" for item in report.evidence_collected)
    assert any(item.component == "app_service" and item.source_tool == "read_application_logs" for item in report.evidence_collected)


def test_malformed_alert_feed_is_reported_and_investigation_continues(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "healthy")
    (env_dir / "alerts.json").write_text("{ invalid", encoding="utf-8")

    report = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=False)

    assert any("alerts.json" in gap and "invalid JSON" in gap for gap in report.missing_evidence)
    assert any(item.source_tool == "check_database_health" for item in report.evidence_collected)


def test_missing_required_api_metric_is_reported_without_api_evidence(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "healthy")
    api_path = env_dir / "api_metrics.json"
    data = json.loads(api_path.read_text(encoding="utf-8"))
    del data["overall"]["p95_ms"]
    api_path.write_text(json.dumps(data), encoding="utf-8")

    report = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=False)

    assert any("api_metrics.json" in gap and "overall.p95_ms" in gap for gap in report.missing_evidence)
    assert not any(item.source_tool == "inspect_api_metrics" for item in report.evidence_collected)
    assert any(item.source_tool == "check_database_health" for item in report.evidence_collected)


@pytest.mark.parametrize(
    "filename,field,tool_name",
    [
        ("db_health.json", "active_connections", "check_database_health"),
        ("pipeline_history.json", "checkpoint_lag_minutes", "check_pipeline_history"),
    ],
)
def test_missing_required_database_or_pipeline_metric_is_reported(
    tmp_path: Path,
    filename: str,
    field: str,
    tool_name: str,
) -> None:
    env_dir, store = _setup_env(tmp_path, "healthy")
    telemetry_path = env_dir / filename
    data = json.loads(telemetry_path.read_text(encoding="utf-8"))
    del data[field]
    telemetry_path.write_text(json.dumps(data), encoding="utf-8")

    report = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=False)

    assert any(filename in gap and field in gap for gap in report.missing_evidence)
    assert not any(item.source_tool == tool_name for item in report.evidence_collected)
    unaffected_tool = "check_pipeline_history" if filename == "db_health.json" else "check_database_health"
    assert any(item.source_tool == unaffected_tool for item in report.evidence_collected)


def test_missing_required_configuration_metric_is_reported(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "healthy")
    config_path = env_dir / "config_snapshot.json"
    data = json.loads(config_path.read_text(encoding="utf-8"))
    del data["services"]["app_service"]["db_pool_size"]
    config_path.write_text(json.dumps(data), encoding="utf-8")

    report = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=False)

    assert any("config_snapshot.json" in gap and "services.app_service.db_pool_size" in gap for gap in report.missing_evidence)
    assert not any(item.source_tool == "inspect_configuration" for item in report.evidence_collected)
    assert any(item.source_tool == "check_database_health" for item in report.evidence_collected)


def test_invalid_utf8_source_is_reported_and_other_evidence_is_preserved(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "healthy")
    (env_dir / "db_health.json").write_bytes(b"\xff")

    report = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=False)

    assert any("db_health.json" in gap and "UTF-8" in gap for gap in report.missing_evidence)
    assert not any(item.source_tool == "check_database_health" for item in report.evidence_collected)
    assert any(item.source_tool == "inspect_api_metrics" for item in report.evidence_collected)


def test_direct_alert_reader_raises_for_malformed_feed(tmp_path: Path) -> None:
    env_dir, _ = _setup_env(tmp_path, "healthy")
    (env_dir / "alerts.json").write_text("{ invalid", encoding="utf-8")

    with pytest.raises(TelemetryDataError, match="alerts.json.*invalid JSON"):
        detect_active_signals(env_dir)


def test_telemetry_files_contain_no_answer_keys(tmp_path: Path) -> None:
    env_dir, _ = _setup_env(tmp_path, "db_connection_failure")
    for p in env_dir.rglob("*.json"):
        txt = p.read_text(encoding="utf-8").lower()
        assert "expected_root_cause" not in txt
        assert "ground_truth" not in txt
        assert "answer_key" not in txt
        assert "scenario_id" not in txt


def test_read_only_guard_blocks_writes_and_path_traversal(tmp_path: Path) -> None:
    env_dir, _ = _setup_env(tmp_path, "healthy")
    guard = ReadOnlyGuard(allowed_root=env_dir, incident_id="SEC-TEST")

    with pytest.raises(ReadOnlyViolationError):
        guard.attempt_write("db_health.json", {"bad": True})

    with pytest.raises(ReadOnlyViolationError):
        guard.validate_operation("RESTART", "api_service")

    with pytest.raises(ReadOnlyViolationError):
        guard.read_text("../outside_secret.txt")

    blocked = [e for e in guard.audit_entries if not e.allowed]
    assert len(blocked) == 3


def test_blocked_write_attempt_preserves_file_and_persists_audit_log(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "healthy")
    target_file = env_dir / "db_health.json"
    original_bytes = target_file.read_bytes()

    guard = ReadOnlyGuard(allowed_root=env_dir, incident_id="GUARD_TEST")
    with pytest.raises(ReadOnlyViolationError, match="Operation 'WRITE' on 'db_health.json' is forbidden"):
        guard.attempt_write("db_health.json", {"tamper": True})

    # File must remain completely untouched
    assert target_file.read_bytes() == original_bytes

    # Persist rejected attempt into SQLite audit log and verify stored fields
    store.save_audit_entries(guard.audit_entries)
    rows = store.list_audit_logs(incident_id="GUARD_TEST")
    assert len(rows) == 1
    entry = rows[0]
    assert entry["incident_id"] == "GUARD_TEST"
    assert entry["operation"] == "WRITE"
    assert entry["target"] == "db_health.json"
    assert entry["action_type"] == "BLOCKED"
    assert entry["allowed"] == 0
    assert entry["timestamp"]

    stats = store.get_summary_stats()
    assert stats["blocked_writes"] == 1


def test_gemini_evidence_id_verification_strips_hallucinated_ids(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "schema_mismatch")
    engine = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False)
    base_report = engine.run_investigation(persist=False)

    real_id = base_report.evidence_collected[0].evidence_id
    fake_id = "EV-999"

    verified, warnings = validate_cited_evidence_ids([real_id, fake_id], {real_id})
    assert verified == [real_id]
    assert len(warnings) == 1

    # Mock Gemini client returning one valid ID and one hallucinated ID
    mock_payload = {
        "root_cause_narrative": f"Schema mismatch confirmed via {real_id} and {fake_id}.",
        "causal_explanation": f"Migration broke consumers ({real_id}).",
        "uncertainty_notes": ["CI/CD deploy history unavailable."],
        "cited_evidence_ids": [real_id, fake_id],
    }

    class FakeModels:
        def generate_content(self, model: str, contents: str):
            assert model
            assert "Retrieved Evidence Registry" in contents
            return SimpleNamespace(text=json.dumps(mock_payload))

    fake_client = SimpleNamespace(models=FakeModels())
    res = synthesize_with_gemini(
        signal_summary=base_report.initial_abnormal_signal.summary,
        evidence_items=base_report.evidence_collected,
        hypotheses=base_report.evaluated_hypotheses,
        missing_evidence=base_report.missing_evidence,
        client_override=fake_client,
    )
    assert res.used_gemini is True
    assert fake_id not in (res.root_cause_narrative or "")
    assert "[UNVERIFIED_ID_REMOVED]" in (res.root_cause_narrative or "")
    assert any(fake_id in w for w in res.grounding_warnings)


def test_storage_summary_and_delete(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "api_response_delay")
    engine = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False)
    rep = engine.run_investigation(persist=True)

    stats = store.get_summary_stats()
    assert stats["total_incidents"] == 1
    assert stats["resolved_diagnoses"] == 1
    audit_rows_before = store.list_audit_logs(rep.incident_id)
    audit_total_before = stats["audit_total"]
    assert len(audit_rows_before) == rep.audit_event_count

    assert store.delete_report(rep.incident_id) is True
    assert store.get_report(rep.incident_id) is None
    assert store.list_reports() == []
    assert store.list_audit_logs(rep.incident_id) == audit_rows_before

    stats_after_delete = store.get_summary_stats()
    assert stats_after_delete["total_incidents"] == 0
    assert stats_after_delete["audit_total"] == audit_total_before


def test_new_confidence_formula_version_is_persisted_and_reported(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "api_response_delay")
    report = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(
        persist=True
    )

    assert report.confidence_breakdown.scoring_formula_version == CURRENT_CONFIDENCE_FORMULA_VERSION
    with sqlite3.connect(store.db_path) as conn:
        stored_json = conn.execute(
            "SELECT report_json FROM investigations WHERE incident_id = ?",
            (report.incident_id,),
        ).fetchone()[0]
    assert json.loads(stored_json)["confidence_breakdown"]["scoring_formula_version"] == CURRENT_CONFIDENCE_FORMULA_VERSION

    loaded = store.get_report(report.incident_id)
    assert loaded is not None
    assert loaded.confidence_score == report.confidence_score
    assert loaded.confidence_breakdown.scoring_formula_version == CURRENT_CONFIDENCE_FORMULA_VERSION
    markdown = report_to_markdown(loaded)
    assert f"**Formula Version:** `{CURRENT_CONFIDENCE_FORMULA_VERSION}`" in markdown
    assert f"**Method:** {loaded.confidence_breakdown.scoring_method}" in markdown


def test_legacy_report_loads_as_unknown_without_rewriting_stored_json(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "db_connection_failure")
    report = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(
        persist=False
    )
    incident_id, legacy_json = _insert_legacy_report(store, report)

    loaded = store.get_report(incident_id)

    assert loaded is not None
    assert loaded.confidence_score == 97.0
    assert loaded.confidence_breakdown.total_score == 97.0
    assert loaded.confidence_breakdown.scoring_formula_version == UNKNOWN_CONFIDENCE_FORMULA_VERSION
    assert loaded.confidence_breakdown.scoring_method == UNKNOWN_CONFIDENCE_FORMULA_VERSION
    markdown = report_to_markdown(loaded)
    assert f"**Formula Version:** `{UNKNOWN_CONFIDENCE_FORMULA_VERSION}`" in markdown
    assert f"**Method:** {UNKNOWN_CONFIDENCE_FORMULA_VERSION}" in markdown

    with sqlite3.connect(store.db_path) as conn:
        stored_after_load = conn.execute(
            "SELECT report_json FROM investigations WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()[0]
    assert stored_after_load == legacy_json


def test_mixed_legacy_and_current_history_keeps_formula_versions_separate(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "schema_mismatch")
    engine = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False)
    current_report = engine.run_investigation(persist=True)
    legacy_report = engine.run_investigation(persist=False)
    legacy_id, legacy_json = _insert_legacy_report(store, legacy_report)

    loaded_by_id = {report.incident_id: report for report in store.list_reports()}
    assert loaded_by_id[current_report.incident_id].confidence_breakdown.scoring_formula_version == (
        CURRENT_CONFIDENCE_FORMULA_VERSION
    )
    assert loaded_by_id[legacy_id].confidence_breakdown.scoring_formula_version == (
        UNKNOWN_CONFIDENCE_FORMULA_VERSION
    )
    assert loaded_by_id[legacy_id].confidence_score == 97.0
    assert loaded_by_id[current_report.incident_id].confidence_score == current_report.confidence_score
    with sqlite3.connect(store.db_path) as conn:
        assert conn.execute(
            "SELECT report_json FROM investigations WHERE incident_id = ?",
            (legacy_id,),
        ).fetchone()[0] == legacy_json


def test_duplicate_report_save_does_not_replace_report_or_audit_history(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "api_response_delay")
    report = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(
        persist=True
    )
    with sqlite3.connect(store.db_path) as conn:
        original_json = conn.execute(
            "SELECT report_json FROM investigations WHERE incident_id = ?",
            (report.incident_id,),
        ).fetchone()[0]
    original_audit = store.list_audit_logs(report.incident_id)
    conflicting_report = report.model_copy(update={"confidence_score": 1.0})

    with pytest.raises(sqlite3.IntegrityError):
        store.save_report(conflicting_report)

    with sqlite3.connect(store.db_path) as conn:
        stored_json = conn.execute(
            "SELECT report_json FROM investigations WHERE incident_id = ?",
            (report.incident_id,),
        ).fetchone()[0]
    assert stored_json == original_json
    assert store.list_audit_logs(report.incident_id) == original_audit


def test_confidence_formula_reconciles_and_no_artificial_97_cap(tmp_path: Path) -> None:
    scores: dict[str, float] = {}
    for scenario_id in (
        "db_connection_failure",
        "schema_mismatch",
        "auth_permission_failure",
        "api_response_delay",
        "data_pipeline_failure",
    ):
        env_dir, store = _setup_env(tmp_path / scenario_id, scenario_id)
        rep = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=False)
        cb = rep.confidence_breakdown
        reconciled = round(
            cb.signal_strength_score
            + cb.evidence_coverage_score
            + cb.causal_precedence_score
            + cb.margin_score
            - cb.contradiction_penalty
            - cb.missing_evidence_penalty,
            1,
        )
        assert reconciled == cb.raw_score
        assert cb.total_score == round(max(0.0, min(100.0, cb.raw_score)), 1)
        assert cb.causal_precedence_score == round(cb.dependency_fit_score + cb.temporal_precedence_score, 1)
        assert cb.missing_gap_count > 0
        assert cb.missing_evidence_penalty > 0.0
        assert f"{cb.raw_score:.1f}%" in cb.formula_explanation
        assert "Heuristic Evidence Confidence Score" in cb.scoring_method
        assert cb.scoring_formula_version == CURRENT_CONFIDENCE_FORMULA_VERSION
        scores[scenario_id] = cb.total_score

    # Scenarios with different evidence strength, gaps, and separation must not all collapse to 97.0%
    assert len(set(scores.values())) >= 4
    assert all(s != 97.0 for s in scores.values())


def test_prior_healthy_etl_run_does_not_contradict_active_pipeline_failure(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "data_pipeline_failure")
    rep = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=False)
    winner = rep.evaluated_hypotheses[0]
    assert winner.hypothesis_id == "HYP-PIPELINE-OOM"
    assert winner.contradicting_evidence_ids == []
    assert rep.confidence_breakdown.contradiction_penalty == 0.0


def test_newer_healthy_etl_run_still_contradicts_pipeline_failure(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "data_pipeline_failure")
    pl_path = env_dir / "pipeline_history.json"
    data = json.loads(pl_path.read_text(encoding="utf-8"))
    # Insert a newer SUCCEEDED recovery run ETL-485 after ETL-484 failed
    data["runs"].insert(
        0,
        {
            "run_id": "ETL-485",
            "started_at": "2026-12-23T17:10:00Z",
            "finished_at": "2026-12-23T17:20:00Z",
            "status": "SUCCEEDED",
            "rows_processed": 120000,
            "duration_sec": 600,
            "peak_memory_mb": 1450,
            "exit_code": 0,
            "stage_failed": None,
            "error_message": None,
            "partition": "2026-12-23T17",
        },
    )
    pl_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    rep = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=False)
    winner = rep.evaluated_hypotheses[0]
    assert winner.hypothesis_id == "HYP-PIPELINE-OOM"
    assert len(winner.contradicting_evidence_ids) == 1
    assert rep.confidence_breakdown.contradiction_penalty == 8.0


def test_healthy_baseline_receives_low_incident_confidence(tmp_path: Path) -> None:
    env_dir, store = _setup_env(tmp_path, "healthy")
    rep = InvestigationEngine(environment_dir=env_dir, store=store, use_gemini=False).run_investigation(persist=False)
    assert rep.status == IncidentStatus.NO_ISSUE_CONFIRMED
    assert rep.confidence_score <= 15.0
    assert rep.confidence_breakdown.scoring_formula_version == CURRENT_CONFIDENCE_FORMULA_VERSION
    assert rep.confidence_breakdown.raw_score == rep.confidence_score
    assert "No anomalous incident evidence in available telemetry" in rep.confidence_breakdown.formula_explanation
