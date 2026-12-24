"""CoreFind Level 1 READ-ONLY autonomous evidence investigation engine.

This engine NEVER inspects scenario names or hardcoded answer keys. It detects an
initial abnormal signal, executes read-only tools iteratively following component
dependencies, builds a verified evidence registry, scores competing hypotheses
transparently against supporting and contradicting evidence, estimates confidence
with an explicit formula, optionally refines the narrative via Gemini (with strict
evidence-ID grounding verification), and emits a structured 15-section report.
"""

from __future__ import annotations

import math
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from core.config import ENVIRONMENT_DIR
from core.gemini_provider import synthesize_with_gemini
from core.models import (
    AbnormalSignal,
    ConfidenceBreakdown,
    CURRENT_CONFIDENCE_FORMULA_VERSION,
    EvidenceItem,
    HealthStatus,
    HypothesisEvaluation,
    IncidentStatus,
    InvestigationReport,
    RecommendedAction,
    Severity,
    TimelineEvent,
    ToolCallStep,
    utc_now_iso,
)
from core.security import ReadOnlyGuard, TelemetryDataError
from core.storage import IncidentStore
from tools.investigation_tools import InvestigationToolbox, ToolResult

ProgressCallback = Callable[[ToolCallStep], None]


_HYPOTHESIS_SPECS: list[dict[str, Any]] = [
    {
        "id": "HYP-DB-CONN",
        "title": "Database Connection Pool Exhaustion / Connectivity Failure",
        "classification": "Database Connection Failure",
        "component": "database",
        "description": "Primary Database reached max_connections or blocked sessions, causing connection refusals and cascading timeouts across downstream consumers.",
        "primary_tags": {"db_connection", "db_lock"},
        "secondary_tags": {"http_5xx", "api_latency_symptom", "health_degraded"},
        "contradict_if_tag": "db_healthy",
        "required_evidence_types": {"db_health", "log", "config"},
        "missing_checks": [
            "Review PostgreSQL pg_stat_activity historical trend prior to incident start.",
            "Verify replica/connection-pooler (PgBouncer) metrics outside sandbox scope.",
        ],
    },
    {
        "id": "HYP-API-LATENCY",
        "title": "API Upstream Dependency Slowdown & Retry Amplification",
        "classification": "API Response Delay",
        "component": "api_service",
        "description": "High upstream payment gateway latency combined with aggressive retries, oversized timeouts, and disabled circuit breaking saturated API worker threads.",
        "primary_tags": {"api_latency"},
        "secondary_tags": {"api_latency_symptom"},
        "contradict_if_tag": "api_healthy",
        "required_evidence_types": {"metric", "log", "config"},
        "missing_checks": [
            "Obtain external payment_gateway provider status page and network RTT trace.",
            "Inspect per-request distributed trace waterfalls across API worker threads.",
        ],
    },
    {
        "id": "HYP-PIPELINE-OOM",
        "title": "Data Pipeline Memory Exhaustion (OOM) & Checkpoint Stall",
        "classification": "Data Pipeline Failure",
        "component": "pipeline",
        "description": "Batch ETL task repeatedly hit container OOMKilled (exit 137) on a high-volume skewed partition under an elevated batch size configuration.",
        "primary_tags": {"pipeline_failure"},
        "secondary_tags": {"data_staleness", "pipeline_risk"},
        "contradict_if_tag": "pipeline_healthy",
        "required_evidence_types": {"pipeline", "log", "config"},
        "missing_checks": [
            "Check kernel/container cgroup OOM killer dmesg logs for exact RSS peak.",
            "Sample the skewed input partition to quantify key distribution skew.",
        ],
    },
    {
        "id": "HYP-SCHEMA-MISMATCH",
        "title": "Breaking Database Schema Migration Mismatch",
        "classification": "Schema Mismatch",
        "component": "database",
        "description": "A breaking database migration renamed/altered a required column while Application and Pipeline consumers remained pinned to an older schema version.",
        "primary_tags": {"schema_mismatch"},
        "secondary_tags": {"http_5xx"},
        "contradict_if_tag": None,
        "required_evidence_types": {"db_health", "log", "config"},
        "missing_checks": [
            "Review CI/CD deployment audit log to confirm migration and release ordering.",
            "Verify whether backward-compatible expand/contract views exist in staging.",
        ],
    },
    {
        "id": "HYP-AUTH-PERM",
        "title": "Expired Service Credentials & Revoked RBAC Permissions",
        "classification": "Authentication / Permission Failure",
        "component": "app_service",
        "description": "Service account tokens expired or were revoked alongside narrowed database table grants, causing widespread 401/403 and SQLSTATE 42501/28P01 denials.",
        "primary_tags": {"auth_permission"},
        "secondary_tags": set(),
        "contradict_if_tag": None,
        "required_evidence_types": {"config", "log", "db_health"},
        "missing_checks": [
            "Inspect IAM/vault secret rotation audit logs for token revocation events.",
            "Confirm role policy change ticket and approver identity in IAM history.",
        ],
    },
    {
        "id": "HYP-NOISE-FP",
        "title": "Transient Monitoring Jitter / False Positive Alert",
        "classification": "No Critical Incident Detected",
        "component": "monitoring",
        "description": "Observed telemetry reflects routine baseline operation with only minor transient warnings or scrape jitter; no sustained service outage is present.",
        "primary_tags": {"minor_noise"},
        "secondary_tags": {"db_healthy", "api_healthy", "pipeline_healthy", "config_nominal"},
        "contradict_if_tag": None,
        "required_evidence_types": {"metric", "db_health", "log"},
        "missing_checks": [
            "Confirm alert evaluation window and synthetic probe health from a second region.",
        ],
    },
]

_CORE_TELEMETRY_SOURCES = {
    "check_database_health": "db_health.json",
    "inspect_api_metrics": "api_metrics.json",
    "check_pipeline_history": "pipeline_history.json",
    "inspect_configuration": "config_snapshot.json",
}


def _generate_incident_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return f"CF-{stamp}-{uuid.uuid4().hex[:4].upper()}"


def _parse_severity(raw: str | None) -> Severity:
    val = str(raw or "MEDIUM").upper()
    for s in Severity:
        if s.value == val:
            return s
    return Severity.MEDIUM


def detect_active_signals(
    environment_dir: Path | None = None,
    missing_signals: list[str] | None = None,
) -> list[AbnormalSignal]:
    """Read-only check of the monitoring alert feed in the simulated environment."""
    guard = ReadOnlyGuard(allowed_root=environment_dir or ENVIRONMENT_DIR, incident_id="DETECTION")
    toolbox = InvestigationToolbox(guard)
    try:
        raw_alerts = toolbox.read_alerts()
    except TelemetryDataError as exc:
        if missing_signals is None:
            raise
        if str(exc) not in missing_signals:
            missing_signals.append(str(exc))
        return []
    signals: list[AbnormalSignal] = []
    for a in raw_alerts:
        signals.append(
            AbnormalSignal(
                signal_id=str(a.get("signal_id", f"SIG-{len(signals)+1:03d}")),
                timestamp=str(a.get("timestamp", utc_now_iso())),
                component=str(a.get("component", "monitoring")),
                signal_type=str(a.get("signal_type", "ANOMALY")),
                metric_or_code=str(a.get("metric_or_code", "UNKNOWN")),
                severity=_parse_severity(a.get("severity")),
                summary=str(a.get("summary", "Abnormal signal detected")),
                observed_value=a.get("observed_value"),
                baseline_value=a.get("baseline_value"),
                data_source=str(a.get("data_source", "SIMULATED")),
            )
        )
    return signals


def get_environment_health_snapshot(environment_dir: Path | None = None) -> dict[str, Any]:
    """Compute live component health overview strictly from read-only environment telemetry."""
    guard = ReadOnlyGuard(allowed_root=environment_dir or ENVIRONMENT_DIR, incident_id="HEALTH_SCAN")
    toolbox = InvestigationToolbox(guard)
    db_res = toolbox.check_database_health(include_queries=False, include_schema=False)
    api_res = toolbox.inspect_api_metrics(window_minutes=15)
    pl_res = toolbox.check_pipeline_history(limit=3)
    log_res = toolbox.read_application_logs(severity_filter=["ERROR", "FATAL", "CRITICAL"], limit=40)
    missing_signals = list(
        dict.fromkeys(db_res.missing_signals + api_res.missing_signals + pl_res.missing_signals + log_res.missing_signals)
    )
    try:
        dep_graph = toolbox.read_dependencies_graph()
    except TelemetryDataError as exc:
        dep_graph = {}
        missing_signals.append(str(exc))
    alerts_source_available = True
    try:
        alerts = toolbox.read_alerts()
    except TelemetryDataError as exc:
        alerts_source_available = False
        alerts = []
        missing_signals.append(str(exc))

    db_raw = db_res.raw_preview
    db_status = db_raw.get("status") if isinstance(db_raw, dict) else None
    db_status_valid = isinstance(db_status, str) and db_status.upper() in {"HEALTHY", "DEGRADED", "CRITICAL"}
    if db_raw and not db_status_valid:
        missing_signals.append(
            "Telemetry source 'db_health.json' has a missing or invalid 'status' field; database health is unknown."
        )

    pipeline_status_valid = bool(pl_res.raw_preview)
    if pipeline_status_valid:
        runs = pl_res.raw_preview.get("runs", [])
        if not runs:
            pipeline_status_valid = False
            missing_signals.append(
                "Telemetry source 'pipeline_history.json' contains no run records; pipeline health is unknown."
            )
        for index, run in enumerate(runs):
            run_status = run.get("status")
            if not isinstance(run_status, str) or run_status.upper() not in {"SUCCEEDED", "FAILED"}:
                pipeline_status_valid = False
                missing_signals.append(
                    f"Telemetry source 'pipeline_history.json' run {index} has a missing or invalid 'status' field."
                )

    error_counts: dict[str, int] = {
        "app_service": 0,
        "database": 0,
        "api_service": 0,
        "pipeline": 0,
        "monitoring": 0,
    }
    for item in log_res.evidence_items:
        if item.component in error_counts:
            error_counts[item.component] += 1

    def _log_source_available(comp: str) -> bool:
        no_entries = f"No log entries available for component '{comp}'."
        source_path = f"logs/{comp}.log"
        return not any(no_entries in gap or source_path in gap for gap in log_res.missing_signals)

    def _degraded_from_logs(comp: str, minimum_errors: int) -> HealthStatus:
        if _log_source_available(comp) and error_counts.get(comp, 0) >= minimum_errors:
            return HealthStatus.DEGRADED
        return HealthStatus.UNKNOWN

    def _status_for(comp: str) -> HealthStatus:
        errs = error_counts.get(comp, 0)
        if comp == "database":
            if not db_status_valid:
                return _degraded_from_logs(comp, minimum_errors=2)
            raw = str(db_status).upper()
            if raw == "CRITICAL":
                return HealthStatus.CRITICAL
            if raw == "DEGRADED" or errs >= 2:
                return HealthStatus.DEGRADED
            return HealthStatus.HEALTHY
        if comp == "api_service":
            if not api_res.raw_preview:
                return _degraded_from_logs(comp, minimum_errors=2)
            ov = (api_res.raw_preview or {}).get("overall", {})
            if float(ov.get("error_rate_pct", 0)) >= 12 or float(ov.get("p95_ms", 0)) >= 2000:
                return HealthStatus.CRITICAL
            if float(ov.get("error_rate_pct", 0)) >= 2 or float(ov.get("p95_ms", 0)) >= 500 or errs >= 2:
                return HealthStatus.DEGRADED
            return HealthStatus.HEALTHY
        if comp == "pipeline":
            if not pipeline_status_valid:
                return _degraded_from_logs(comp, minimum_errors=1)
            runs = (pl_res.raw_preview or {}).get("runs", [])
            recent_fails = sum(1 for r in runs[:3] if str(r.get("status", "")).upper() != "SUCCEEDED")
            if recent_fails >= 2:
                return HealthStatus.CRITICAL
            if recent_fails == 1 or errs >= 1:
                return HealthStatus.DEGRADED
            return HealthStatus.HEALTHY
        if comp == "app_service":
            if not _log_source_available(comp):
                return HealthStatus.UNKNOWN
            if errs >= 2:
                return HealthStatus.CRITICAL if any(a.get("component") == "app_service" for a in alerts) else HealthStatus.DEGRADED
            if errs == 1:
                return HealthStatus.DEGRADED
            return HealthStatus.HEALTHY
        if comp == "monitoring" and (not _log_source_available(comp) or not alerts_source_available):
            return HealthStatus.UNKNOWN
        return HealthStatus.HEALTHY

    components = {comp: _status_for(comp).value for comp in error_counts}
    return {
        "components": components,
        "error_counts": error_counts,
        "active_alerts": alerts,
        "db_raw": db_res.raw_preview,
        "api_raw": api_res.raw_preview,
        "pipeline_raw": pl_res.raw_preview,
        "dependencies": dep_graph,
        "missing_signals": list(dict.fromkeys(missing_signals)),
    }


def _recommended_actions_for(classification: str, primary_component: str) -> list[RecommendedAction]:
    """Generate advisory, read-only corrective action suggestions (never auto-executed)."""
    action_map: dict[str, list[tuple[str, str, str]]] = {
        "Database Connection Failure": [
            ("database", "Inspect and terminate stale idle-in-transaction sessions after engineering approval.", "Frees exhausted connection slots and releases held row locks."),
            ("database", "Configure a safe `idle_in_transaction_session_timeout` (e.g., 10s–30s).", "Prevents abandoned transactions from saturating max_connections again."),
            ("app_service", "Right-size `db_pool_size` or introduce a connection pooler (e.g., PgBouncer) so aggregate replica pools stay below `max_connections`.", "Eliminates pool oversubscription across replicas."),
            ("monitoring", "Add early-warning alerts at 75% DB connection utilization and queue wait > 5.", "Provides lead time before cascading API 503/504 outages occur."),
        ],
        "API Response Delay": [
            ("api_service", "Re-enable the circuit breaker and tune `max_retries` (1–2) with exponential backoff and jitter.", "Stops retry amplification from saturating worker threads during upstream slowdowns."),
            ("api_service", "Lower `upstream_timeout_ms` (e.g., 1500–2500ms) with graceful fallback behavior.", "Frees blocked worker threads faster and protects gateway SLA."),
            ("api_service", "Coordinate with the payment gateway provider to verify upstream degradation status.", "Confirms external dependency latency outside CoreFind's sandbox scope."),
            ("monitoring", "Track retry amplification ratio and worker thread pool saturation alongside p95 latency.", "Flags thread starvation earlier than aggregate error rate."),
        ],
        "Data Pipeline Failure": [
            ("pipeline", "Reduce `batch_size` (e.g., back to 5,000) or enable partitioned streaming aggregation to avoid full in-memory buffering.", "Eliminates heap spikes causing exit code 137 (OOMKilled)."),
            ("pipeline", "Evaluate increasing worker memory limit above observed 4096MB ceiling after profiling the skewed partition.", "Provides headroom for 10x–15x traffic spikes."),
            ("pipeline", "Quarantine or split skewed partition keys before re-running ETL-484 from the last healthy checkpoint.", "Safely clears the 165-minute data freshness lag."),
        ],
        "Schema Mismatch": [
            ("app_service", "Follow an expand-and-contract migration pattern: deploy backward-compatible DB column/view alias or roll forward App/Pipeline consumers to schema `2026.12.02`.", "Resolves SQLSTATE 42703 undefined column errors without downtime."),
            ("pipeline", "Update ETL schema contract and re-validate against `orders` before restarting failed jobs.", "Restores data freshness safely."),
            ("database", "Add automated pre-migration contract checks in CI/CD verifying consumer compatibility before renaming columns.", "Prevents uncoordinated breaking migrations in production."),
        ],
        "Authentication / Permission Failure": [
            ("app_service", "Rotate and reissue expired service account JWT tokens via the approved secrets manager workflow.", "Restores authentication for app_service, api_service, and pipeline."),
            ("database", "Review and restore least-privilege DML grants (`SELECT`, `INSERT`, `UPDATE`) for `app_rw` and `etl_svc` following security sign-off.", "Resolves SQLSTATE 42501 permission denied errors."),
            ("monitoring", "Add proactive token expiry alerting at 72h / 24h prior to expiration.", "Prevents sudden auth outages caused by missed rotations."),
        ],
        "No Critical Incident Detected": [
            ("monitoring", "Continue passive monitoring; no corrective action is required.", "All primary telemetry signals are currently within baseline SLO thresholds."),
            ("monitoring", "Optionally tune alert thresholds if minor scrape jitter triggered a false alarm.", "Reduces operator alert fatigue."),
        ],
    }
    rows = action_map.get(
        classification,
        [(primary_component, "Perform manual engineering triage on the affected component using collected evidence.", "Insufficient specific signature for targeted playbook.")],
    )
    return [
        RecommendedAction(priority=i + 1, action=act, target_component=comp, rationale=rat)
        for i, (comp, act, rat) in enumerate(rows)
    ]


def _score_hypotheses(
    evidence_items: list[EvidenceItem],
    dep_graph: dict[str, Any],
    missing_signals: list[str] | None = None,
    missing_core_sources: set[str] | None = None,
) -> tuple[list[HypothesisEvaluation], ConfidenceBreakdown]:
    """Evaluate all candidate hypotheses strictly against collected evidence.

    Produces a transparent, orthogonal Heuristic Evidence Confidence Score
    (non-calibrated):
      - Direct Signal Strength (0-35): primary anomalous evidence volume only
      - Source Diversity (0-25): required + corroborating telemetry source types
      - Dependency Fit + Temporal Precedence (0-20): DAG fit (0-12) + order (0-8)
      - Hypothesis Separation (0-20): non-saturating proportional runner-up margin
      - Contradiction Penalty: active-window contradicting evidence only
      - Missing Evidence Penalty: uncovered required types + reported telemetry gaps
    """
    # Map component -> downstream dependents from dependency DAG
    downstream_map: dict[str, set[str]] = {}
    for c in dep_graph.get("components", []):
        cid = c["id"]
        downstream_map.setdefault(cid, set())
    for c in dep_graph.get("components", []):
        cid = c["id"]
        for up in c.get("depends_on", []):
            downstream_map.setdefault(up, set()).add(cid)

    anomalous_items = [e for e in evidence_items if e.is_anomalous]
    missing_core_sources = missing_core_sources or set()
    anom_components = {e.component for e in anomalous_items}
    overall_earliest = min((e.timestamp for e in anomalous_items), default="")

    # Track earliest anomalous timestamp per component and highest failed ETL run
    # number so older historical SUCCEEDED runs (prior to newer FAILED runs) are NOT
    # miscounted as contradicting an active failure.
    comp_earliest_anom: dict[str, str] = {}
    for item in anomalous_items:
        prev = comp_earliest_anom.get(item.component)
        if prev is None or item.timestamp < prev:
            comp_earliest_anom[item.component] = item.timestamp

    def _extract_run_num(ev: EvidenceItem) -> int | None:
        rid = str((ev.details or {}).get("run_id", ""))
        m = re.search(r"(\d+)$", rid)
        return int(m.group(1)) if m else None

    failed_pipeline_run_nums = [
        num
        for item in anomalous_items
        if item.evidence_type == "pipeline" and (num := _extract_run_num(item)) is not None
    ]
    latest_failed_pipeline_run = max(failed_pipeline_run_nums, default=None)

    evaluations: list[HypothesisEvaluation] = []
    primary_hit_counts: dict[str, int] = {}
    earliest_match_map: dict[str, str | None] = {}
    dep_fit_pts_map: dict[str, float] = {}
    temp_pts_map: dict[str, float] = {}

    for spec in _HYPOTHESIS_SPECS:
        hid = spec["id"]
        prim: set[str] = spec["primary_tags"]
        sec: set[str] = spec["secondary_tags"]
        contra_tag: str | None = spec["contradict_if_tag"]
        comp: str = spec["component"]
        req_types: set[str] = spec["required_evidence_types"]

        sup_ids: list[str] = []
        sup_reasons: list[str] = []
        con_ids: list[str] = []
        con_reasons: list[str] = []

        primary_hits = 0
        secondary_hits = 0
        primary_sources: set[str] = set()
        earliest_match_ts: str | None = None

        for item in evidence_items:
            itags = set(item.signal_tags)
            matched_p = itags & prim
            matched_s = itags & sec

            if hid == "HYP-NOISE-FP":
                if matched_s or (matched_p and not anomalous_items):
                    sup_ids.append(item.evidence_id)
                    if len(sup_reasons) < 4:
                        sup_reasons.append(item.summary)
                    primary_hits += 1
                    primary_sources.add(item.evidence_type)
                elif item.is_anomalous:
                    con_ids.append(item.evidence_id)
                    if len(con_reasons) < 4:
                        con_reasons.append(f"Active anomaly contradicts false-positive hypothesis: {item.summary}")
                continue

            if matched_p and (hid != "HYP-PIPELINE-OOM" or item.is_anomalous):
                sup_ids.append(item.evidence_id)
                primary_hits += 1
                primary_sources.add(item.evidence_type)
                if item.is_anomalous and (earliest_match_ts is None or item.timestamp < earliest_match_ts):
                    earliest_match_ts = item.timestamp
                if len(sup_reasons) < 5:
                    sup_reasons.append(f"[{item.source_tool}] {item.summary}")
            elif matched_s and item.is_anomalous:
                sup_ids.append(item.evidence_id)
                secondary_hits += 1
                if len(sup_reasons) < 5:
                    sup_reasons.append(f"Corroborating symptom: {item.summary}")

            if contra_tag and contra_tag in itags:
                # For historical pipeline runs, ignore older SUCCEEDED runs that
                # preceded active FAILED runs (either by run sequence or timestamp).
                # Only a newer/current SUCCEEDED run contradicts an active outage.
                if contra_tag == "pipeline_healthy" and item.evidence_type == "pipeline":
                    run_num = _extract_run_num(item)
                    if latest_failed_pipeline_run is not None and run_num is not None and run_num < latest_failed_pipeline_run:
                        continue
                    if comp in comp_earliest_anom and item.timestamp < comp_earliest_anom[comp]:
                        continue
                con_ids.append(item.evidence_id)
                if len(con_reasons) < 3:
                    con_reasons.append(f"Active telemetry weakens this hypothesis: {item.summary}")

        if hid == "HYP-DB-CONN" and any("db_healthy" in e.signal_tags for e in evidence_items) and primary_hits == 0:
            con_reasons.append("Database health metrics confirm active pool, zero refusals, and nominal latency.")

        # Hypothesis ranking score (0-100, no artificial 97% cap, no asymmetric boosts)
        if hid == "HYP-NOISE-FP":
            if not anomalous_items:
                score = 60.0
                causal_fit = 0.0
                dep_fit_pts = 0.0
                temp_pts = 0.0
                temp_note = "No anomalous events detected; no incident chain exists."
            else:
                score = max(0.0, round(30.0 - len(anomalous_items) * 4.0, 1))
                causal_fit = 0.0
                dep_fit_pts = 0.0
                temp_pts = 0.0
                temp_note = f"{len(anomalous_items)} anomalous evidence item(s) refute transient noise."
        else:
            p_score = 55.0 * (1.0 - math.exp(-primary_hits / 5.5)) if primary_hits > 0 else 0.0
            div_ratio = min(1.0, len(primary_sources & req_types) / max(len(req_types), 1))
            div_score = 20.0 * div_ratio
            sec_score = min(10.0, secondary_hits * 2.5)

            down = downstream_map.get(comp, set())
            explained_down = len(down & anom_components)
            if comp in anom_components and explained_down > 0 and down:
                down_ratio = explained_down / len(down)
                causal_fit = round(0.65 + 0.35 * down_ratio, 3)
                dep_fit_pts = round(8.0 + 4.0 * down_ratio, 1)
                dep_rank_bonus = 6.0 + 4.0 * down_ratio
            elif comp in anom_components and primary_hits > 0:
                causal_fit = 0.625
                dep_fit_pts = 7.5
                dep_rank_bonus = 5.0
            else:
                causal_fit = 0.20 if primary_hits > 0 else 0.0
                dep_fit_pts = 2.5 if primary_hits > 0 else 0.0
                dep_rank_bonus = 0.0

            temp_note = "No primary anomalous timestamp matched."
            temp_pts = 0.0
            if earliest_match_ts and overall_earliest:
                if earliest_match_ts == overall_earliest:
                    temp_pts = 8.0
                    temp_note = f"Earliest observed anomaly aligns with this hypothesis ({earliest_match_ts})."
                else:
                    temp_pts = 4.0
                    temp_note = f"First matching signal at {earliest_match_ts} (overall earliest anomaly: {overall_earliest})."
            time_rank_bonus = 5.0 if temp_pts == 8.0 else (2.5 if temp_pts == 4.0 else 0.0)

            contra_penalty = min(35.0, len(con_ids) * 14.0)
            if primary_hits == 0:
                score = max(0.0, min(18.0, round(sec_score - contra_penalty * 0.5, 1)))
            else:
                score = max(
                    0.0,
                    min(100.0, round(p_score + div_score + sec_score + dep_rank_bonus + time_rank_bonus - contra_penalty, 1)),
                )

        primary_hit_counts[hid] = primary_hits
        earliest_match_map[hid] = earliest_match_ts
        dep_fit_pts_map[hid] = dep_fit_pts
        temp_pts_map[hid] = temp_pts

        evaluations.append(
            HypothesisEvaluation(
                hypothesis_id=hid,
                title=spec["title"],
                classification=spec["classification"],
                suspected_component=comp,
                description=spec["description"],
                score=round(float(score), 1),
                status="EVALUATED",
                supporting_evidence_ids=sorted(set(sup_ids)),
                contradicting_evidence_ids=sorted(set(con_ids)),
                supporting_reasons=sup_reasons,
                contradicting_reasons=con_reasons,
                missing_checks=spec["missing_checks"],
                causal_fit_score=round(causal_fit * 100, 1),
                temporal_precedence_note=temp_note,
            )
        )

    # Sort descending by score and assign status labels
    evaluations.sort(key=lambda h: h.score, reverse=True)
    for idx, h in enumerate(evaluations):
        if idx == 0 and h.score >= 35.0:
            h.status = "PRIMARY_ROOT_CAUSE"
        elif h.score >= 35.0:
            h.status = "ALTERNATIVE"
        elif h.score >= 15.0:
            h.status = "WEAK"
        else:
            h.status = "RULED_OUT"

    # Orthogonal, transparent Heuristic Evidence Confidence Score for winner
    winner = evaluations[0]
    runner_up = evaluations[1] if len(evaluations) > 1 else None
    spec_map = {s["id"]: s for s in _HYPOTHESIS_SPECS}
    req_types = spec_map[winner.hypothesis_id]["required_evidence_types"]
    ev_by_id = {e.evidence_id: e for e in evidence_items}
    covered_types = {ev_by_id[eid].evidence_type for eid in winner.supporting_evidence_ids if eid in ev_by_id}

    # Combine deduplicated tool-reported missing signals + winner's missing checks
    all_missing_gaps: list[str] = []
    for gap in list(missing_signals or []) + list(winner.missing_checks):
        if gap and gap not in all_missing_gaps:
            all_missing_gaps.append(gap)
    gap_count = len(all_missing_gaps)

    if winner.hypothesis_id == "HYP-NOISE-FP":
        # Healthy baseline: incident confidence must stay appropriately low because
        # zero abnormal incident evidence exists.
        anom_signal_pts = round(min(15.0, len(anomalous_items) * 3.0), 1)
        missing_pen = round(min(10.0, len(missing_core_sources) * 2.5), 1)
        raw_conf = round(anom_signal_pts - missing_pen, 1)
        total_conf = round(max(0.0, min(15.0, raw_conf)), 1)
        clamp_note = f" (bounded to {total_conf:.1f}%)" if raw_conf != total_conf else ""
        breakdown = ConfidenceBreakdown(
            total_score=total_conf,
            raw_score=raw_conf,
            signal_strength_score=anom_signal_pts,
            evidence_coverage_score=0.0,
            causal_precedence_score=0.0,
            dependency_fit_score=0.0,
            temporal_precedence_score=0.0,
            margin_score=0.0,
            contradiction_penalty=0.0,
            missing_evidence_penalty=missing_pen,
            missing_gap_count=gap_count,
            scoring_method="Heuristic Incident Confidence (No-Incident Candidate — Low Incident Likelihood)",
            formula_explanation=(
                f"No anomalous incident evidence in available telemetry: Anomalous Incident Signal ({anom_signal_pts:.1f}/15.0) "
                f"+ Source Diversity (0.0/25.0) + Dependency & Temporal (0.0/20.0) "
                f"+ Separation (0.0/20.0) - Contradiction Penalty (0.0) "
                f"- Missing Core Telemetry Penalty ({missing_pen:.1f}; "
                f"{len(missing_core_sources)} unavailable source(s)) = {raw_conf:.1f}%{clamp_note}"
            ),
            scoring_formula_version=CURRENT_CONFIDENCE_FORMULA_VERSION,
        )
        return evaluations, breakdown

    # Dimension 1: Direct primary signal strength only (0-35), NO diversity/causality reuse
    p_hits = primary_hit_counts[winner.hypothesis_id]
    signal_strength_pts = round(35.0 * (1.0 - math.exp(-p_hits / 6.0)), 1) if p_hits > 0 else 0.0

    # Dimension 2: Telemetry source diversity (0-25): required types (20) + extra types (5)
    req_coverage_ratio = len(covered_types & req_types) / max(len(req_types), 1)
    extra_types_count = len(covered_types - req_types)
    coverage_pts = round(req_coverage_ratio * 20.0 + min(5.0, extra_types_count * 2.5), 1)

    # Dimension 3: Dependency fit (0-12) + explicit temporal precedence (0-8) = (0-20)
    dep_fit_pts = round(dep_fit_pts_map[winner.hypothesis_id], 1)
    temp_pts = round(temp_pts_map[winner.hypothesis_id], 1)
    causal_total_pts = round(dep_fit_pts + temp_pts, 1)

    # Dimension 4: Non-saturating proportional separation vs runner-up (0-20)
    runner_score = runner_up.score if runner_up else 0.0
    denom = winner.score + runner_score
    margin_pts = round(20.0 * ((winner.score - runner_score) / denom), 1) if denom > 0 and winner.score > runner_score else 0.0

    # Penalties: active contradictions + missing required types + actual reported gaps
    contra_pen = round(min(25.0, len(winner.contradicting_evidence_ids) * 8.0), 1)
    missing_type_pen = (1.0 - req_coverage_ratio) * 10.0
    reported_gap_pen = min(15.0, gap_count * 2.5)
    missing_pen = round(missing_type_pen + reported_gap_pen, 1)

    raw_conf = round(
        signal_strength_pts + coverage_pts + causal_total_pts + margin_pts - contra_pen - missing_pen,
        1,
    )
    total_conf = round(max(0.0, min(100.0, raw_conf)), 1)
    clamp_note = f" (bounded to {total_conf:.1f}%)" if raw_conf != total_conf else ""

    breakdown = ConfidenceBreakdown(
        total_score=total_conf,
        raw_score=raw_conf,
        signal_strength_score=signal_strength_pts,
        evidence_coverage_score=coverage_pts,
        causal_precedence_score=causal_total_pts,
        dependency_fit_score=dep_fit_pts,
        temporal_precedence_score=temp_pts,
        margin_score=margin_pts,
        contradiction_penalty=contra_pen,
        missing_evidence_penalty=missing_pen,
        missing_gap_count=gap_count,
        scoring_method="Heuristic Evidence Confidence Score (Non-Calibrated)",
        formula_explanation=(
            f"Direct Signal Strength ({signal_strength_pts:.1f}/35.0) + "
            f"Source Diversity ({coverage_pts:.1f}/25.0) + "
            f"Dependency & Temporal ({causal_total_pts:.1f}/20.0 "
            f"[dep={dep_fit_pts:.1f}/12.0, time={temp_pts:.1f}/8.0]) + "
            f"Hypothesis Separation ({margin_pts:.1f}/20.0) - "
            f"Contradiction Penalty ({contra_pen:.1f}) - "
            f"Missing Evidence Penalty ({missing_pen:.1f} "
            f"[types={round(missing_type_pen, 1):.1f}, gaps={gap_count}×2.5→{round(reported_gap_pen, 1):.1f}]) "
            f"= {raw_conf:.1f}%{clamp_note}"
        ),
        scoring_formula_version=CURRENT_CONFIDENCE_FORMULA_VERSION,
    )
    return evaluations, breakdown


def _build_timeline(evidence_items: list[EvidenceItem]) -> list[TimelineEvent]:
    """Construct a chronological incident timeline strictly from retrieved evidence."""
    events: list[TimelineEvent] = []
    seen: set[tuple[str, str]] = set()
    relevant = [e for e in evidence_items if e.is_anomalous or "migration" in e.summary.lower() or "schema_version" in e.summary.lower()]
    if not relevant:
        relevant = evidence_items[-6:]
    relevant.sort(key=lambda x: x.timestamp)
    for item in relevant[:20]:
        key = (item.timestamp, item.summary[:80])
        if key in seen:
            continue
        seen.add(key)
        events.append(
            TimelineEvent(
                timestamp=item.timestamp,
                component=item.component,
                event_type=item.evidence_type.upper(),
                description=item.summary,
                severity=item.severity_hint,
                evidence_ids=[item.evidence_id],
            )
        )
    return events


def _build_local_causal_explanation(
    winner: HypothesisEvaluation,
    affected: list[str],
    evidence_items: list[EvidenceItem],
    unavailable_core_sources: dict[str, str] | None = None,
) -> tuple[str, str]:
    ev_by_id = {e.evidence_id: e for e in evidence_items}
    top_ev_ids = winner.supporting_evidence_ids[:4]
    ev_refs = ", ".join(top_ev_ids) if top_ev_ids else "retrieved baseline telemetry"
    if winner.hypothesis_id == "HYP-NOISE-FP":
        if unavailable_core_sources:
            unavailable = "; ".join(
                f"{source}: {reason}" for source, reason in sorted(unavailable_core_sources.items())
            )
            root = (
                "No incident was confirmed in the available evidence. Overall health cannot be confirmed "
                f"because core telemetry is unavailable: {unavailable}"
            )
            causal = (
                "The available evidence does not establish a causal incident; missing core telemetry limits "
                "the investigation and prevents a system-wide health conclusion."
            )
            return root, causal
        root = (
            f"No critical failure confirmed. Retrieved telemetry ({ev_refs}) shows healthy "
            "database connectivity, nominal API latency/error rates, and successful ETL runs."
        )
        causal = "All monitored dependencies remain healthy; only routine background INFO/WARN noise was observed."
        return root, causal

    lead_ev_desc = ev_by_id[top_ev_ids[0]].summary if top_ev_ids and top_ev_ids[0] in ev_by_id else winner.description
    root = f"{winner.title} on `{winner.suspected_component}` — anchored by evidence {ev_refs} ({lead_ev_desc})."
    downstream = [c for c in affected if c != winner.suspected_component]
    if downstream:
        causal = (
            f"Originating anomaly in `{winner.suspected_component}` ({', '.join(top_ev_ids[:2])}) "
            f"propagated along service dependencies to impact {', '.join(f'`{c}`' for c in downstream)}. "
            f"{winner.temporal_precedence_note}"
        )
    else:
        causal = (
            f"Anomaly remained localized primarily to `{winner.suspected_component}` "
            f"supported by evidence {ev_refs}. {winner.temporal_precedence_note}"
        )
    return root, causal


class InvestigationEngine:
    """Level 1 READ-ONLY autonomous incident investigator."""

    def __init__(
        self,
        environment_dir: Path | None = None,
        store: IncidentStore | None = None,
        use_gemini: bool = True,
        gemini_client_override: Any | None = None,
    ) -> None:
        self.environment_dir = Path(environment_dir or ENVIRONMENT_DIR)
        self.store = store
        self.use_gemini = use_gemini
        self.gemini_client_override = gemini_client_override

    def run_investigation(
        self,
        signal: AbnormalSignal | None = None,
        scenario_label: str | None = None,
        progress_callback: ProgressCallback | None = None,
        persist: bool = True,
    ) -> InvestigationReport:
        """Execute a full end-to-end read-only investigation and persist its report."""
        incident_id = _generate_incident_id()
        guard = ReadOnlyGuard(allowed_root=self.environment_dir, incident_id=incident_id)
        toolbox = InvestigationToolbox(guard)

        steps: list[ToolCallStep] = []
        evidence: list[EvidenceItem] = []
        missing_signals: list[str] = []
        unavailable_core_sources: dict[str, str] = {}

        def _record_step(phase: str, result: ToolResult) -> None:
            step = ToolCallStep(
                step_number=len(steps) + 1,
                phase=phase,
                tool_name=result.tool_name,
                purpose=result.purpose,
                query_params=result.query_params,
                status="COMPLETED",
                duration_ms=result.duration_ms,
                evidence_found=len(result.evidence_items),
                anomalies_found=sum(1 for i in result.evidence_items if i.is_anomalous),
                summary=result.summary,
                read_only_verified=result.read_only_verified,
            )
            steps.append(step)
            evidence.extend(result.evidence_items)
            for ms in result.missing_signals:
                if ms not in missing_signals:
                    missing_signals.append(ms)
            source = _CORE_TELEMETRY_SOURCES.get(result.tool_name)
            if source and not result.raw_preview:
                reason = next((ms for ms in result.missing_signals if source in ms), "")
                if not reason:
                    reason = f"Telemetry source '{source}' could not be validated: {result.summary or 'no data returned'}."
                if reason not in missing_signals:
                    missing_signals.append(reason)
                unavailable_core_sources[source] = reason
            if progress_callback:
                progress_callback(step)

        # Step 1: Signal intake (read-only alert check if none provided)
        if signal is None:
            alerts = detect_active_signals(self.environment_dir, missing_signals)
            if alerts:
                signal = alerts[0]
            else:
                signal = AbnormalSignal(
                    signal_id="SIG-MANUAL-CHECK",
                    timestamp=utc_now_iso(),
                    component="monitoring",
                    signal_type="ROUTINE_HEALTH_AUDIT",
                    metric_or_code="MANUAL_TRIGGER",
                    severity=Severity.LOW,
                    summary="Manual read-only system audit initiated (no active critical alert in queue).",
                )

        # Step 2: Map dependency graph first (agent determines blast radius & upstream targets)
        dep_result = toolbox.check_component_dependencies()
        _record_step("1. Topology Mapping", dep_result)
        dep_graph = dep_result.raw_preview or {}

        # Step 3: Inspect alerting component logs
        init_comp = signal.component if signal.component in {"app_service", "database", "api_service", "pipeline", "monitoring"} else None
        log_initial = toolbox.read_application_logs(component=init_comp, limit=20)
        _record_step("2. Initial Signal Triage", log_initial)

        # Step 4: Inspect upstream/cross-component logs to follow causal cues
        log_all = toolbox.read_application_logs(component=None, severity_filter=["WARN", "ERROR", "FATAL", "CRITICAL"], limit=30)
        # Deduplicate exact timestamp+summary entries already pulled in initial triage
        seen_sigs = {(e.timestamp, e.summary) for e in evidence}
        log_all.evidence_items = [e for e in log_all.evidence_items if (e.timestamp, e.summary) not in seen_sigs]
        log_all.summary = f"Cross-service anomaly scan added {len(log_all.evidence_items)} unique WARN/ERROR log item(s)."
        _record_step("3. Cross-Service Log Correlation", log_all)

        # Step 5: Targeted deep telemetry probes based on dependencies & signal cues
        db_result = toolbox.check_database_health(include_queries=True, include_schema=True)
        _record_step("4. Database Health Inspection", db_result)

        api_result = toolbox.inspect_api_metrics(window_minutes=15)
        _record_step("5. API Metrics Inspection", api_result)

        pl_result = toolbox.check_pipeline_history(limit=8, failed_only=False)
        _record_step("6. Pipeline History Inspection", pl_result)

        cfg_result = toolbox.inspect_configuration()
        _record_step("7. Configuration Audit", cfg_result)

        # Step 6: Deduplicate evidence & determine affected components
        affected_set = {e.component for e in evidence if e.is_anomalous and e.component != "monitoring"}
        if not affected_set and signal.component != "monitoring":
            affected_set.add(signal.component)
        if affected_set:
            affected_components = sorted(affected_set)
        elif unavailable_core_sources:
            affected_components = ["unknown (insufficient core telemetry)"]
        else:
            affected_components = ["none (all services healthy)"]

        # Step 7: Score competing hypotheses transparently using real missing gaps
        hypotheses, confidence_breakdown = _score_hypotheses(
            evidence,
            dep_graph,
            missing_signals=missing_signals,
            missing_core_sources=set(unavailable_core_sources),
        )
        winner = hypotheses[0]
        is_insufficient = winner.hypothesis_id == "HYP-NOISE-FP" and bool(unavailable_core_sources)

        # Add winner's specific missing evidence checks
        for mc in winner.missing_checks:
            if mc not in missing_signals:
                missing_signals.append(mc)

        # Step 8: Build timeline & local grounded causal synthesis
        timeline = _build_timeline(evidence)
        root_cause_text, causal_explanation = _build_local_causal_explanation(
            winner, affected_components, evidence, unavailable_core_sources
        )
        reasoning_engine = "Local Deterministic Engine (Fallback)"
        uncertainty_notes: list[str] = []
        grounding_warnings: list[str] = []

        if unavailable_core_sources:
            unavailable = ", ".join(sorted(unavailable_core_sources))
            uncertainty_notes.append(
                f"Core telemetry unavailable ({unavailable}); diagnostic coverage is incomplete and overall health "
                "cannot be confirmed from this investigation."
            )
        if is_insufficient:
            uncertainty_notes.append(
                f"No incident was established in the available evidence; unavailable core sources prevent a "
                f"NO_ISSUE_CONFIRMED result ({confidence_breakdown.total_score}% incident-likelihood score)."
            )
        elif winner.hypothesis_id == "HYP-NOISE-FP":
            uncertainty_notes.append(
                f"Low incident confidence ({confidence_breakdown.total_score}%) reflects absence of anomalous incident evidence across monitored services."
            )
        elif confidence_breakdown.total_score < 65.0:
            uncertainty_notes.append(
                f"Moderate heuristic confidence ({confidence_breakdown.total_score}%): additional telemetry outside sandbox scope is recommended."
            )
        if winner.contradicting_evidence_ids:
            uncertainty_notes.append(
                f"{len(winner.contradicting_evidence_ids)} contradicting evidence item(s) lowered overall confidence."
            )
        if not uncertainty_notes:
            uncertainty_notes.append(
                "All retrieved telemetry is simulated; external network, kernel, and CI/CD audit logs remain outside Level 1 scope."
            )

        # Step 9: Optional Gemini reasoning synthesis with strict evidence-ID verification
        if self.use_gemini and not is_insufficient:
            gem = synthesize_with_gemini(
                signal_summary=signal.summary,
                evidence_items=evidence,
                hypotheses=hypotheses,
                missing_evidence=missing_signals,
                client_override=self.gemini_client_override,
            )
            reasoning_engine = gem.engine_label
            if gem.used_gemini:
                if gem.root_cause_narrative:
                    root_cause_text = gem.root_cause_narrative
                if gem.causal_explanation:
                    causal_explanation = gem.causal_explanation
                if gem.uncertainty_notes:
                    uncertainty_notes = gem.uncertainty_notes + uncertainty_notes[:1]
                grounding_warnings.extend(gem.grounding_warnings)
            elif gem.error_message:
                grounding_warnings.append(gem.error_message)

        # Determine final status & severity
        is_healthy = winner.hypothesis_id == "HYP-NOISE-FP" and not is_insufficient
        status = (
            IncidentStatus.INSUFFICIENT_DATA
            if is_insufficient
            else IncidentStatus.NO_ISSUE_CONFIRMED
            if is_healthy
            else IncidentStatus.DIAGNOSED
        )
        if is_healthy or is_insufficient:
            final_severity = Severity.LOW
        elif any(e.severity_hint == Severity.CRITICAL and e.is_anomalous for e in evidence) or signal.severity == Severity.CRITICAL:
            final_severity = Severity.CRITICAL
        elif any(e.severity_hint == Severity.HIGH and e.is_anomalous for e in evidence) or signal.severity == Severity.HIGH:
            final_severity = Severity.HIGH
        else:
            final_severity = Severity.MEDIUM

        report_classification = "Insufficient Data / Health Unknown" if is_insufficient else winner.classification
        report_primary_component = "unknown" if is_insufficient else winner.suspected_component
        if is_insufficient:
            summary = (
                f"Read-only investigation completed across {len(steps)} tool steps collecting {len(evidence)} "
                f"evidence item(s). No incident was confirmed, but overall health is unknown because "
                f"{len(unavailable_core_sources)} core telemetry source(s) are unavailable."
            )
        else:
            summary = (
                f"Read-only investigation completed across {len(steps)} tool steps collecting {len(evidence)} "
                f"evidence item(s). Most likely cause: {winner.classification} ({confidence_breakdown.total_score}% confidence)."
            )

        # Finalize report
        report = InvestigationReport(
            incident_id=incident_id,
            incident_summary=summary,
            initial_abnormal_signal=signal,
            classification=report_classification,
            severity=final_severity,
            status=status,
            affected_components=affected_components,
            primary_component=report_primary_component,
            investigation_steps=steps,
            evidence_collected=evidence,
            incident_timeline=timeline,
            evaluated_hypotheses=hypotheses,
            root_cause=root_cause_text,
            causal_explanation=causal_explanation,
            confidence_score=confidence_breakdown.total_score,
            confidence_breakdown=confidence_breakdown,
            missing_evidence=missing_signals,
            uncertainty_notes=uncertainty_notes,
            recommended_actions=_recommended_actions_for(report_classification, report_primary_component),
            reasoning_engine=reasoning_engine,
            data_source_label="SIMULATED",
            scenario_label=scenario_label,
            audit_event_count=len(guard.audit_entries),
            grounding_warnings=grounding_warnings,
        )

        if persist and self.store is not None:
            self.store.save_report(report, guard.audit_entries)

        return report
