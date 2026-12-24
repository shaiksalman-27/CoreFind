"""Six distinct read-only investigation tools for CoreFind Level 1 agent.

Every tool:
- Reads exclusively via `ReadOnlyGuard` (no writes, restarts, or mutations possible).
- Returns structured `ToolResult` containing normalized `EvidenceItem` records.
- Explicitly records missing signals when telemetry files or fields are absent.
- Preserves `"data_source": "SIMULATED"` provenance.
"""

from __future__ import annotations

import math
import time
from typing import Any
from pydantic import BaseModel, Field

from core.config import MONITORED_COMPONENTS
from core.models import EvidenceItem, Severity, utc_now_iso
from core.security import ReadOnlyGuard, TelemetryDataError


class ToolResult(BaseModel):
    tool_name: str
    purpose: str
    query_params: dict[str, Any] = Field(default_factory=dict)
    evidence_items: list[EvidenceItem] = Field(default_factory=list)
    missing_signals: list[str] = Field(default_factory=list)
    summary: str = ""
    duration_ms: float = 0.0
    read_only_verified: bool = True
    raw_preview: dict[str, Any] = Field(default_factory=dict)


def _read_object(guard: ReadOnlyGuard, relative_path: str, operation: str) -> dict[str, Any]:
    data = guard.read_json(relative_path, operation=operation)
    if not isinstance(data, dict) or not data:
        raise TelemetryDataError(f"Telemetry source '{relative_path}' must contain a non-empty JSON object.")
    return data


def _validate_numbers(
    values: dict[str, Any],
    fields: tuple[str, ...],
    relative_path: str,
    *,
    integer: bool = False,
    prefix: str = "",
) -> None:
    for field in fields:
        if field not in values:
            continue
        value = values[field]
        valid = not isinstance(value, bool) and isinstance(value, (int, float))
        if valid:
            try:
                valid = math.isfinite(float(value)) and (not integer or float(value).is_integer())
            except OverflowError:
                valid = False
        if not valid:
            expected = "integer" if integer else "finite number"
            raise TelemetryDataError(
                f"Telemetry source '{relative_path}' field '{prefix}{field}' must be an {expected}; received {value!r}."
            )


def _require_fields(
    values: dict[str, Any],
    fields: tuple[str, ...],
    relative_path: str,
    *,
    prefix: str = "",
) -> None:
    missing = [f"{prefix}{field}" for field in fields if field not in values]
    if missing:
        raise TelemetryDataError(
            f"Telemetry source '{relative_path}' is incomplete: missing required field(s) {', '.join(missing)}."
        )


def _require_mapping(value: Any, relative_path: str, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise TelemetryDataError(
            f"Telemetry source '{relative_path}' field '{field}' must be an object; received {type(value).__name__}."
        )
    return value


def _require_mappings(value: Any, relative_path: str, field: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise TelemetryDataError(
            f"Telemetry source '{relative_path}' field '{field}' must be an array of objects."
        )
    return value


def _validate_db_health(data: dict[str, Any]) -> None:
    path = "db_health.json"
    required_fields = (
        "max_connections",
        "active_connections",
        "waiting_connections",
        "connection_refused_count_5m",
        "connection_timeout_count_5m",
        "idle_in_transaction",
        "lock_wait_count",
        "auth_failures_5m",
        "permission_denied_count_5m",
    )
    _require_fields(data, required_fields, path)
    _validate_numbers(
        data,
        required_fields,
        path,
        integer=True,
    )
    for field in ("recent_errors", "active_slow_queries"):
        if field in data:
            _require_mappings(data[field], path, field)
    if "recent_migrations" in data:
        _require_mappings(data["recent_migrations"], path, "recent_migrations")
    if "table_columns" in data:
        _require_mapping(data["table_columns"], path, "table_columns")


def _validate_api_metrics(data: dict[str, Any]) -> None:
    path = "api_metrics.json"
    overall = _require_mapping(data.get("overall", {}), path, "overall")
    status_codes = _require_mapping(data.get("status_codes", {}), path, "status_codes")
    required_overall = (
        "p95_ms",
        "error_rate_pct",
        "thread_pool_utilization_pct",
        "upstream_payment_latency_ms",
        "retry_amplification_ratio",
    )
    _require_fields(overall, required_overall, path, prefix="overall.")
    _validate_numbers(
        overall,
        required_overall
        + (
            "baseline_p95_ms",
            "baseline_error_rate_pct",
            "baseline_upstream_latency_ms",
        ),
        path,
    )
    required_status_counts = ("401_403", "5xx", "502_503_504")
    _require_fields(status_codes, required_status_counts, path, prefix="status_codes.")
    _validate_numbers(status_codes, required_status_counts, path, integer=True, prefix="status_codes.")
    if "endpoints" in data:
        endpoints = _require_mappings(data["endpoints"], path, "endpoints")
        for index, endpoint in enumerate(endpoints):
            required_endpoint_fields = ("p95_ms", "error_rate_pct")
            _require_fields(endpoint, required_endpoint_fields, path, prefix=f"endpoints[{index}].")
            _validate_numbers(
                endpoint,
                required_endpoint_fields + ("baseline_p95_ms",),
                path,
                prefix=f"endpoints[{index}].",
            )


def _validate_pipeline_history(data: dict[str, Any]) -> None:
    path = "pipeline_history.json"
    required_fields = ("checkpoint_lag_minutes", "memory_limit_mb")
    _require_fields(data, required_fields, path)
    _validate_numbers(data, required_fields, path, integer=True)
    _require_fields(data, ("runs",), path)
    runs = _require_mappings(data["runs"], path, "runs")
    for index, run in enumerate(runs):
        run_fields = ("exit_code", "peak_memory_mb")
        _require_fields(run, run_fields, path, prefix=f"runs[{index}].")
        _validate_numbers(run, run_fields, path, integer=True, prefix=f"runs[{index}].")


def _validate_configuration(data: dict[str, Any]) -> None:
    path = "config_snapshot.json"
    services = _require_mapping(data.get("services", {}), path, "services")
    for service, config in services.items():
        _require_mapping(config, path, f"services.{service}")
    required_fields = {
        "database": ("max_connections",),
        "app_service": ("db_pool_size",),
        "api_service": ("max_retries", "upstream_timeout_ms"),
        "pipeline": ("batch_size", "memory_limit_mb"),
    }
    for service, fields in required_fields.items():
        config = _require_mapping(services.get(service), path, f"services.{service}")
        _require_fields(config, fields, path, prefix=f"services.{service}.")
        _validate_numbers(config, fields, path, integer=True, prefix=f"services.{service}.")
    db_config = services.get("database", {})
    if "service_account_grants" in db_config:
        grants = db_config["service_account_grants"]
        if not isinstance(grants, list) or any(not isinstance(grant, str) for grant in grants):
            raise TelemetryDataError(
                f"Telemetry source '{path}' field 'services.database.service_account_grants' must be an array of strings."
            )


def _validate_dependencies(data: dict[str, Any]) -> None:
    path = "dependencies.json"
    components = _require_mappings(data.get("components", []), path, "components")
    if not components:
        raise TelemetryDataError(f"Telemetry source '{path}' field 'components' must not be empty.")
    for index, component in enumerate(components):
        if not isinstance(component.get("id"), str):
            raise TelemetryDataError(
                f"Telemetry source '{path}' field 'components[{index}].id' must be a string."
            )
        dependencies = component.get("depends_on", [])
        if not isinstance(dependencies, list) or any(not isinstance(dep, str) for dep in dependencies):
            raise TelemetryDataError(
                f"Telemetry source '{path}' field 'components[{index}].depends_on' must be an array of strings."
            )
    if "edges" in data:
        _require_mappings(data["edges"], path, "edges")


def _classify_log_tags(message: str) -> list[str]:
    """Extract objective, lexical operational signal tags from a log message."""
    m = message.lower()
    tags: list[str] = []
    if any(k in m for k in ("connection slot", "too many clients", "pool exhausted", "connection refused", "db connection", "could not connect")):
        tags.append("db_connection")
    if any(k in m for k in ("idle-in-transaction", "idle in transaction", "row lock", "deadlock")):
        tags.append("db_lock")
    if any(k in m for k in ("payment_gateway", "upstream latency", "upstream http socket", "retry storm", "thread pool saturated", "p95 latency", "p99=", "thread starvation")):
        tags.append("api_latency")
    if any(k in m for k in ("503", "504", "500", "5xx", "gateway timeout")):
        tags.append("http_5xx")
    if any(
        k in m
        for k in (
            "oomkilled",
            "exit_code=137",
            "heap usage",
            "checkpoint stalled",
            "etl failed",
            "etl failure",
            "etl error",
            "pipeline failed",
            "pipeline failure",
            "skewed records",
            "dead-letter",
        )
    ):
        tags.append("pipeline_failure")
    if any(k in m for k in ("42703", "does not exist", "undefinedcolumn", "schema mismatch", "schema validation", "rename column", "migration", "missing expected field")):
        tags.append("schema_mismatch")
    if any(k in m for k in ("28p01", "42501", "permission denied", "authentication failed", "401", "403", "token expired", "unauthorized", "forbidden", "insufficientprivilege")):
        tags.append("auth_permission")
    if any(k in m for k in ("scrape jitter", "transient client disconnect")):
        tags.append("minor_noise")
    if any(k in m for k in ("stale data", "lag since last etl")):
        tags.append("data_staleness")
    if any(k in m for k in ("healthcheck degraded", "ping failed")):
        tags.append("health_degraded")
    return tags


def _level_to_severity(level: str) -> Severity:
    lvl = level.upper()
    if lvl in ("FATAL", "CRITICAL"):
        return Severity.CRITICAL
    if lvl == "ERROR":
        return Severity.HIGH
    if lvl == "WARN":
        return Severity.MEDIUM
    return Severity.LOW


class InvestigationToolbox:
    """Collection of strictly read-only tools bound to a ReadOnlyGuard."""

    def __init__(self, guard: ReadOnlyGuard) -> None:
        self.guard = guard
        self._ev_counter = 0

    def _next_id(self) -> str:
        self._ev_counter += 1
        return f"EV-{self._ev_counter:03d}"

    def read_application_logs(
        self,
        component: str | None = None,
        severity_filter: list[str] | None = None,
        search_terms: list[str] | None = None,
        limit: int = 25,
    ) -> ToolResult:
        """Read and filter JSONL logs from one or all monitored components."""
        t0 = time.perf_counter()
        targets = [component] if component and component in MONITORED_COMPONENTS else list(MONITORED_COMPONENTS)
        sev_set = {s.upper() for s in severity_filter} if severity_filter else None
        terms = [t.lower() for t in (search_terms or []) if t]

        items: list[EvidenceItem] = []
        missing: list[str] = []
        total_scanned = 0

        for comp in targets:
            relative_path = f"logs/{comp}.log"
            try:
                records = self.guard.read_jsonl(relative_path, operation="READ_LOGS")
            except TelemetryDataError as exc:
                missing.append(str(exc))
                continue
            if not records:
                missing.append(f"No log entries available for component '{comp}'.")
                continue
            total_scanned += len(records)
            for rec in records:
                level = str(rec.get("level", "INFO")).upper()
                msg = str(rec.get("message", ""))
                if sev_set and level not in sev_set:
                    continue
                if terms and not any(t in msg.lower() for t in terms):
                    continue
                tags = _classify_log_tags(msg)
                is_anom = (
                    level in ("ERROR", "FATAL", "CRITICAL")
                    or (level == "WARN" and "minor_noise" not in tags)
                    or "pipeline_failure" in tags
                )
                items.append(
                    EvidenceItem(
                        evidence_id=self._next_id(),
                        source_tool="read_application_logs",
                        component=str(rec.get("component", comp)),
                        timestamp=str(rec.get("timestamp", utc_now_iso())),
                        evidence_type="log",
                        summary=f"[{level}] {comp}: {msg}",
                        details=rec,
                        signal_tags=tags,
                        severity_hint=_level_to_severity(level),
                        is_anomalous=is_anom,
                        data_source=str(rec.get("data_source", "SIMULATED")),
                    )
                )

        # Keep most recent up to limit (preserving chronological order)
        items.sort(key=lambda x: x.timestamp)
        if len(items) > limit:
            items = items[-limit:]
        anom_count = sum(1 for i in items if i.is_anomalous)
        duration = (time.perf_counter() - t0) * 1000
        return ToolResult(
            tool_name="read_application_logs",
            purpose=f"Inspect operational logs for {', '.join(targets)}",
            query_params={"component": component or "ALL", "severity_filter": severity_filter or ["ALL"], "limit": limit},
            evidence_items=items,
            missing_signals=missing,
            summary=f"Scanned {total_scanned} log lines across {len(targets)} component(s); extracted {len(items)} relevant item(s) ({anom_count} anomalous).",
            duration_ms=round(duration, 2),
        )

    def check_database_health(self, include_queries: bool = True, include_schema: bool = True) -> ToolResult:
        """Inspect read-only database health metrics, locks, auth stats, and schema metadata."""
        t0 = time.perf_counter()
        try:
            data = _read_object(self.guard, "db_health.json", "READ_DB_HEALTH")
            _validate_db_health(data)
        except TelemetryDataError as exc:
            return ToolResult(
                tool_name="check_database_health",
                purpose="Inspect database connectivity, pool, locks, auth errors, and schema",
                query_params={"include_queries": include_queries, "include_schema": include_schema},
                missing_signals=[str(exc)],
                summary=f"Evidence unavailable: {exc}",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

        ts = str(data.get("timestamp", utc_now_iso()))
        items: list[EvidenceItem] = []
        missing: list[str] = []

        max_c = int(data.get("max_connections", 0) or 0)
        act_c = int(data.get("active_connections", 0) or 0)
        wait_c = int(data.get("waiting_connections", 0) or 0)
        refused = int(data.get("connection_refused_count_5m", 0) or 0)
        timeouts = int(data.get("connection_timeout_count_5m", 0) or 0)
        idle_tx = int(data.get("idle_in_transaction", 0) or 0)
        conn_ratio = (act_c / max_c) if max_c else 0.0
        conn_anom = (not data.get("reachable", True)) or conn_ratio >= 0.85 or refused > 0 or timeouts > 0 or wait_c > 5
        conn_tags = ["db_connection"] if conn_anom else ["db_healthy"]
        if idle_tx >= 5 or int(data.get("lock_wait_count", 0) or 0) > 0:
            conn_tags.append("db_lock")
        items.append(
            EvidenceItem(
                evidence_id=self._next_id(),
                source_tool="check_database_health",
                component="database",
                timestamp=ts,
                evidence_type="db_health",
                summary=(
                    f"DB status={data.get('status')} reachable={data.get('reachable')} "
                    f"connections={act_c}/{max_c} ({conn_ratio*100:.0f}%), waiting={wait_c}, "
                    f"refused_5m={refused}, timeouts_5m={timeouts}, idle_in_tx={idle_tx}"
                ),
                details={
                    "status": data.get("status"),
                    "reachable": data.get("reachable"),
                    "active_connections": act_c,
                    "max_connections": max_c,
                    "waiting_connections": wait_c,
                    "connection_refused_count_5m": refused,
                    "connection_timeout_count_5m": timeouts,
                    "idle_in_transaction": idle_tx,
                    "lock_wait_count": data.get("lock_wait_count", 0),
                    "deadlocks_5m": data.get("deadlocks_5m", 0),
                    "avg_query_ms": data.get("avg_query_ms"),
                    "p95_query_ms": data.get("p95_query_ms"),
                },
                signal_tags=conn_tags,
                severity_hint=Severity.CRITICAL if (not data.get("reachable", True) or refused > 50) else (Severity.HIGH if conn_anom else Severity.LOW),
                is_anomalous=conn_anom,
                data_source=str(data.get("data_source", "SIMULATED")),
            )
        )

        # Auth & privileges check
        auth_fail = int(data.get("auth_failures_5m", 0) or 0)
        perm_deny = int(data.get("permission_denied_count_5m", 0) or 0)
        if auth_fail > 0 or perm_deny > 0:
            items.append(
                EvidenceItem(
                    evidence_id=self._next_id(),
                    source_tool="check_database_health",
                    component="database",
                    timestamp=ts,
                    evidence_type="db_health",
                    summary=f"DB auth/RBAC denials detected: auth_failures_5m={auth_fail}, permission_denied_5m={perm_deny}",
                    details={"auth_failures_5m": auth_fail, "permission_denied_count_5m": perm_deny},
                    signal_tags=["auth_permission"],
                    severity_hint=Severity.HIGH,
                    is_anomalous=True,
                )
            )

        # Recent DB errors
        for err in data.get("recent_errors", []):
            code = str(err.get("code", ""))
            msg = str(err.get("message", ""))
            tags = _classify_log_tags(f"{code} {msg}")
            if code in ("53300", "08006"):
                tags.append("db_connection")
            elif code == "42703":
                tags.append("schema_mismatch")
            elif code in ("28P01", "42501"):
                tags.append("auth_permission")
            items.append(
                EvidenceItem(
                    evidence_id=self._next_id(),
                    source_tool="check_database_health",
                    component="database",
                    timestamp=str(err.get("timestamp", ts)),
                    evidence_type="db_health",
                    summary=f"DB error {code}: {msg}",
                    details=err,
                    signal_tags=sorted(set(tags)),
                    severity_hint=Severity.HIGH,
                    is_anomalous=True,
                )
            )

        if include_queries:
            slow = data.get("active_slow_queries", [])
            if slow:
                for q in slow:
                    items.append(
                        EvidenceItem(
                            evidence_id=self._next_id(),
                            source_tool="check_database_health",
                            component="database",
                            timestamp=ts,
                            evidence_type="db_health",
                            summary=f"Slow/blocking query {q.get('query_id')} ({q.get('duration_ms')}ms, state={q.get('state')}): {q.get('note', '')}",
                            details=q,
                            signal_tags=["db_lock"] if "idle in transaction" in str(q.get("state", "")).lower() else ["db_slow_query"],
                            severity_hint=Severity.HIGH,
                            is_anomalous=True,
                        )
                    )
            else:
                missing.append("No query EXPLAIN plans or pg_stat_statements history available in snapshot.")

        if include_schema:
            migrations = data.get("recent_migrations", [])
            latest = migrations[0] if migrations else None
            schema_anom = bool(latest and ("breaking" in str(latest.get("summary", "")).lower() or "rename" in str(latest.get("summary", "")).lower()))
            items.append(
                EvidenceItem(
                    evidence_id=self._next_id(),
                    source_tool="check_database_health",
                    component="database",
                    timestamp=str(latest.get("applied_at", ts)) if latest else ts,
                    evidence_type="db_health",
                    summary=(
                        f"DB schema_version={data.get('schema_version')}; orders_columns={data.get('table_columns', {}).get('orders', [])}"
                        + (f"; latest_migration={latest.get('version')} ({latest.get('summary')})" if latest else "")
                    ),
                    details={
                        "schema_version": data.get("schema_version"),
                        "table_columns": data.get("table_columns", {}),
                        "latest_migration": latest,
                    },
                    signal_tags=["schema_mismatch"] if schema_anom else ["schema_info"],
                    severity_hint=Severity.MEDIUM if schema_anom else Severity.LOW,
                    is_anomalous=schema_anom,
                )
            )

        anom_count = sum(1 for i in items if i.is_anomalous)
        duration = (time.perf_counter() - t0) * 1000
        return ToolResult(
            tool_name="check_database_health",
            purpose="Inspect database connectivity, pool saturation, locks, auth counts, and schema version",
            query_params={"include_queries": include_queries, "include_schema": include_schema},
            evidence_items=items,
            missing_signals=missing,
            summary=f"DB status={data.get('status')}, connections={act_c}/{max_c}, extracted {len(items)} item(s) ({anom_count} anomalous).",
            duration_ms=round(duration, 2),
            raw_preview=data,
        )

    def inspect_api_metrics(self, endpoint: str | None = None, window_minutes: int = 15) -> ToolResult:
        """Read API latency percentiles, error rates, status codes, and upstream metrics."""
        t0 = time.perf_counter()
        try:
            data = _read_object(self.guard, "api_metrics.json", "READ_API_METRICS")
            _validate_api_metrics(data)
        except TelemetryDataError as exc:
            return ToolResult(
                tool_name="inspect_api_metrics",
                purpose="Inspect API latency, error rate, status codes, and thread saturation",
                query_params={"endpoint": endpoint or "ALL", "window_minutes": window_minutes},
                missing_signals=[str(exc)],
                summary=f"Evidence unavailable: {exc}",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

        ts = str(data.get("timestamp", utc_now_iso()))
        ov = data.get("overall", {})
        sc = data.get("status_codes", {})
        items: list[EvidenceItem] = []

        p95 = float(ov.get("p95_ms", 0))
        base_p95 = float(ov.get("baseline_p95_ms", 155) or 155)
        err_rate = float(ov.get("error_rate_pct", 0))
        base_err = float(ov.get("baseline_error_rate_pct", 0.2) or 0.2)
        thread_pct = float(ov.get("thread_pool_utilization_pct", 0))
        upstream_ms = float(ov.get("upstream_payment_latency_ms", 0))
        base_upstream = float(ov.get("baseline_upstream_latency_ms", 65) or 65)
        retry_ratio = float(ov.get("retry_amplification_ratio", 1.0))

        lat_ratio = p95 / max(base_p95, 1.0)
        upstream_ratio = upstream_ms / max(base_upstream, 1.0)

        lat_tags: list[str] = []
        if lat_ratio >= 3.0:
            lat_tags.append("api_latency_symptom")
        if upstream_ratio >= 5.0 or thread_pct >= 85.0 or retry_ratio >= 2.0:
            lat_tags.append("api_latency")
        if err_rate >= 2.0:
            if int(sc.get("401_403", 0)) > int(sc.get("5xx", 0)):
                lat_tags.append("auth_permission")
            else:
                lat_tags.append("http_5xx")
        if not lat_tags:
            lat_tags.append("api_healthy")

        is_anom = any(t != "api_healthy" for t in lat_tags)
        sev = Severity.CRITICAL if err_rate >= 15.0 or lat_ratio >= 12.0 else (Severity.HIGH if is_anom else Severity.LOW)

        items.append(
            EvidenceItem(
                evidence_id=self._next_id(),
                source_tool="inspect_api_metrics",
                component="api_service",
                timestamp=ts,
                evidence_type="metric",
                summary=(
                    f"API metrics ({window_minutes}m): p95={p95:.0f}ms (baseline {base_p95:.0f}ms, {lat_ratio:.1f}x), "
                    f"error_rate={err_rate:.1f}% (baseline {base_err:.1f}%), threads={thread_pct:.0f}%, "
                    f"upstream_payment={upstream_ms:.0f}ms (baseline {base_upstream:.0f}ms), retry_ratio={retry_ratio:.2f}x"
                ),
                details={**ov, "status_codes": sc, "latency_ratio": round(lat_ratio, 2)},
                signal_tags=lat_tags,
                severity_hint=sev,
                is_anomalous=is_anom,
            )
        )

        # Status code breakdown evidence when auth or 5xx spike exists
        auth_4xx = int(sc.get("401_403", 0))
        gw_5xx = int(sc.get("502_503_504", 0))
        tot_5xx = int(sc.get("5xx", 0))
        if auth_4xx >= 1000:
            items.append(
                EvidenceItem(
                    evidence_id=self._next_id(),
                    source_tool="inspect_api_metrics",
                    component="api_service",
                    timestamp=ts,
                    evidence_type="metric",
                    summary=f"HTTP 401/403 authorization rejections surged to {auth_4xx} (5xx={tot_5xx})",
                    details=sc,
                    signal_tags=["auth_permission"],
                    severity_hint=Severity.HIGH,
                    is_anomalous=True,
                )
            )
        elif gw_5xx >= 1000 or tot_5xx >= 5000:
            items.append(
                EvidenceItem(
                    evidence_id=self._next_id(),
                    source_tool="inspect_api_metrics",
                    component="api_service",
                    timestamp=ts,
                    evidence_type="metric",
                    summary=f"HTTP 5xx errors surged to {tot_5xx} (502/503/504={gw_5xx}, 401/403={auth_4xx})",
                    details=sc,
                    signal_tags=["http_5xx"],
                    severity_hint=Severity.HIGH,
                    is_anomalous=True,
                )
            )

        for ep in data.get("endpoints", []):
            if endpoint and ep.get("path") != endpoint:
                continue
            ep_p95 = float(ep.get("p95_ms", 0))
            ep_base = float(ep.get("baseline_p95_ms", 150) or 150)
            ep_err = float(ep.get("error_rate_pct", 0))
            ep_anom = ep_p95 >= ep_base * 2.5 or ep_err >= 2.0
            if ep_anom:
                items.append(
                    EvidenceItem(
                        evidence_id=self._next_id(),
                        source_tool="inspect_api_metrics",
                        component="api_service",
                        timestamp=ts,
                        evidence_type="metric",
                        summary=f"Endpoint {ep.get('path')} degraded: p95={ep_p95:.0f}ms (base {ep_base:.0f}ms), error_rate={ep_err:.1f}%",
                        details=ep,
                        signal_tags=["api_latency_symptom"] if ep_p95 >= ep_base * 2.5 else ["http_5xx"],
                        severity_hint=Severity.HIGH if ep_err >= 10 or ep_p95 >= ep_base * 5 else Severity.MEDIUM,
                        is_anomalous=True,
                    )
                )

        missing: list[str] = []
        if upstream_ratio >= 5.0:
            missing.append("External payment_gateway provider status page and network packet trace are outside monitored scope.")
        if not endpoint:
            missing.append("Per-request distributed trace spans (OpenTelemetry waterfalls) are not stored in this snapshot.")

        anom_count = sum(1 for i in items if i.is_anomalous)
        return ToolResult(
            tool_name="inspect_api_metrics",
            purpose="Analyze API latency percentiles, error rate spikes, status codes, and upstream pressure",
            query_params={"endpoint": endpoint or "ALL", "window_minutes": window_minutes},
            evidence_items=items,
            missing_signals=missing,
            summary=f"API p95={p95:.0f}ms ({lat_ratio:.1f}x base), error_rate={err_rate:.1f}%; {len(items)} item(s) ({anom_count} anomalous).",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            raw_preview=data,
        )

    def check_pipeline_history(self, limit: int = 10, failed_only: bool = False) -> ToolResult:
        """Inspect recent data processing pipeline runs, exit codes, memory peaks, and lag."""
        t0 = time.perf_counter()
        try:
            data = _read_object(self.guard, "pipeline_history.json", "READ_PIPELINE_HISTORY")
            _validate_pipeline_history(data)
        except TelemetryDataError as exc:
            return ToolResult(
                tool_name="check_pipeline_history",
                purpose="Inspect ETL execution history, failure streak, memory usage, and checkpoint lag",
                query_params={"limit": limit, "failed_only": failed_only},
                missing_signals=[str(exc)],
                summary=f"Evidence unavailable: {exc}",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

        runs = list(data.get("runs", []))
        if failed_only:
            runs = [r for r in runs if str(r.get("status", "")).upper() != "SUCCEEDED"]
        runs = runs[:limit]

        lag = int(data.get("checkpoint_lag_minutes", 0) or 0)
        mem_limit = int(data.get("memory_limit_mb", 4096) or 4096)
        ts = str(data.get("timestamp", utc_now_iso()))
        items: list[EvidenceItem] = []

        if lag >= 45:
            items.append(
                EvidenceItem(
                    evidence_id=self._next_id(),
                    source_tool="check_pipeline_history",
                    component="pipeline",
                    timestamp=ts,
                    evidence_type="pipeline",
                    summary=f"Pipeline checkpoint stalled: lag={lag} min (last success {data.get('last_successful_checkpoint')})",
                    details={"checkpoint_lag_minutes": lag, "last_successful_checkpoint": data.get("last_successful_checkpoint")},
                    signal_tags=["data_staleness"],
                    severity_hint=Severity.HIGH if lag >= 120 else Severity.MEDIUM,
                    is_anomalous=True,
                )
            )

        failed_count = 0
        for run in runs:
            status = str(run.get("status", "UNKNOWN")).upper()
            err = str(run.get("error_message") or "")
            exit_code = int(run.get("exit_code", 0) or 0)
            peak_mem = int(run.get("peak_memory_mb", 0) or 0)
            is_fail = status != "SUCCEEDED"
            if is_fail:
                failed_count += 1
            tags: list[str] = []
            if is_fail:
                err_lower = err.lower()
                if exit_code == 137 or "oom" in err_lower or peak_mem >= mem_limit * 0.95:
                    tags.append("pipeline_failure")
                elif "schema" in err_lower or "missing column" in err_lower:
                    tags.append("schema_mismatch")
                elif "42501" in err_lower or "permission denied" in err_lower or "auth" in err_lower:
                    tags.append("auth_permission")
                elif "connection" in err_lower or "psql" in err_lower:
                    tags.append("db_connection")
                else:
                    tags.append("pipeline_failure")
            else:
                tags.append("pipeline_healthy")

            items.append(
                EvidenceItem(
                    evidence_id=self._next_id(),
                    source_tool="check_pipeline_history",
                    component="pipeline",
                    timestamp=str(run.get("finished_at") or run.get("started_at") or ts),
                    evidence_type="pipeline",
                    summary=(
                        f"Run {run.get('run_id')} [{status}] exit={exit_code} rows={run.get('rows_processed')} "
                        f"peak_mem={peak_mem}/{mem_limit}MB"
                        + (f" stage={run.get('stage_failed')} err={err}" if err else "")
                    ),
                    details=run,
                    signal_tags=tags,
                    severity_hint=Severity.HIGH if is_fail else Severity.LOW,
                    is_anomalous=is_fail,
                )
            )

        missing = []
        if failed_count > 0:
            missing.append("Container cgroup/OOM kernel dmesg logs and raw input partition sample are not attached.")
        return ToolResult(
            tool_name="check_pipeline_history",
            purpose="Review ETL run history, exit codes, memory utilization, and checkpoint freshness",
            query_params={"limit": limit, "failed_only": failed_only},
            evidence_items=items,
            missing_signals=missing,
            summary=f"Reviewed {len(runs)} ETL run(s): {failed_count} failed, checkpoint lag={lag} min.",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            raw_preview=data,
        )

    def inspect_configuration(self, component: str | None = None) -> ToolResult:
        """Inspect read-only configuration snapshots and detect risky drifts/mismatches."""
        t0 = time.perf_counter()
        try:
            data = _read_object(self.guard, "config_snapshot.json", "READ_CONFIGURATION")
            _validate_configuration(data)
        except TelemetryDataError as exc:
            return ToolResult(
                tool_name="inspect_configuration",
                purpose="Inspect redacted service configuration parameters for drift or misconfiguration",
                query_params={"component": component or "ALL"},
                missing_signals=[str(exc)],
                summary=f"Evidence unavailable: {exc}",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

        services: dict[str, dict[str, Any]] = data["services"]
        ts = str(data.get("timestamp", utc_now_iso()))
        db_cfg = services.get("database", {})
        db_schema = db_cfg.get("schema_version")
        db_max_conn = int(db_cfg.get("max_connections", 60) or 60)
        db_grants = set(db_cfg.get("service_account_grants", []))

        targets = [component] if component and component in services else list(services.keys())
        items: list[EvidenceItem] = []

        for svc in targets:
            cfg = services[svc]
            findings: list[str] = []
            tags: list[str] = []

            if svc == "database":
                if cfg.get("idle_in_tx_timeout_ms") == 0:
                    findings.append("idle_in_tx_timeout_ms is 0 (disabled), allowing abandoned transactions to hold connections indefinitely")
                    tags.extend(["db_connection", "db_lock"])
                if db_grants and not {"SELECT", "INSERT", "UPDATE"}.issubset(db_grants):
                    findings.append(f"service_account_grants restricted to {sorted(db_grants)} (missing DML grants)")
                    tags.append("auth_permission")

            if svc == "app_service":
                pool = int(cfg.get("db_pool_size", 0) or 0)
                if pool > db_max_conn * 0.6:
                    findings.append(f"db_pool_size={pool} is oversized relative to DB max_connections={db_max_conn}")
                    tags.append("db_connection")
                if db_schema and cfg.get("expected_schema_version") and cfg.get("expected_schema_version") != db_schema:
                    findings.append(f"schema version mismatch: app expects {cfg.get('expected_schema_version')} vs DB {db_schema}")
                    tags.append("schema_mismatch")
                if str(cfg.get("auth_token_status", "VALID")).upper() in ("EXPIRED", "REVOKED"):
                    findings.append(f"auth_token_status={cfg.get('auth_token_status')} (expires_in_hours={cfg.get('auth_token_expires_in_hours')})")
                    tags.append("auth_permission")

            if svc == "api_service":
                retries = int(cfg.get("max_retries", 1) or 1)
                up_timeout = int(cfg.get("upstream_timeout_ms", 2000) or 2000)
                cb = bool(cfg.get("circuit_breaker_enabled", True))
                if retries >= 3 or up_timeout >= 8000 or not cb:
                    findings.append(
                        f"risky resilience config: max_retries={retries}, upstream_timeout_ms={up_timeout}, "
                        f"retry_backoff_ms={cfg.get('retry_backoff_ms')}, circuit_breaker_enabled={cb}"
                    )
                    tags.append("api_latency")
                if str(cfg.get("auth_token_status", "VALID")).upper() in ("EXPIRED", "REVOKED"):
                    findings.append(f"auth_token_status={cfg.get('auth_token_status')}")
                    tags.append("auth_permission")

            if svc == "pipeline":
                batch = int(cfg.get("batch_size", 5000) or 5000)
                mem = int(cfg.get("memory_limit_mb", 4096) or 4096)
                if batch >= 25000 and mem <= 4096:
                    findings.append(f"high batch_size={batch} paired with tight memory_limit_mb={mem}")
                    tags.append("pipeline_risk")
                if db_schema and cfg.get("expected_schema_version") and cfg.get("expected_schema_version") != db_schema:
                    findings.append(f"schema version mismatch: pipeline expects {cfg.get('expected_schema_version')} vs DB {db_schema}")
                    tags.append("schema_mismatch")
                if str(cfg.get("auth_token_status", "VALID")).upper() in ("EXPIRED", "REVOKED"):
                    findings.append(f"auth_token_status={cfg.get('auth_token_status')}")
                    tags.append("auth_permission")

            is_anom = bool(findings)
            items.append(
                EvidenceItem(
                    evidence_id=self._next_id(),
                    source_tool="inspect_configuration",
                    component=svc,
                    timestamp=ts,
                    evidence_type="config",
                    summary=f"Config [{svc}]: " + ("; ".join(findings) if findings else "nominal (no risky flags detected)"),
                    details=cfg,
                    signal_tags=sorted(set(tags)) if tags else ["config_nominal"],
                    severity_hint=Severity.HIGH if is_anom else Severity.LOW,
                    is_anomalous=is_anom,
                )
            )

        anom_count = sum(1 for i in items if i.is_anomalous)
        return ToolResult(
            tool_name="inspect_configuration",
            purpose="Audit redacted configuration snapshots for drift, mismatches, or expired credentials",
            query_params={"component": component or "ALL"},
            evidence_items=items,
            missing_signals=["Full Git commit diff / deployment history (CI/CD audit) is not included in this Level 1 snapshot."],
            summary=f"Inspected {len(targets)} service config(s); detected {anom_count} anomalous configuration item(s).",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            raw_preview=data,
        )

    def check_component_dependencies(self, component: str | None = None) -> ToolResult:
        """Read component dependency DAG and report upstream/downstream relationships."""
        t0 = time.perf_counter()
        try:
            data = _read_object(self.guard, "dependencies.json", "READ_DEPENDENCIES")
            _validate_dependencies(data)
        except TelemetryDataError as exc:
            return ToolResult(
                tool_name="check_component_dependencies",
                purpose="Inspect service dependency graph to separate root causes from downstream symptoms",
                query_params={"component": component or "ALL"},
                missing_signals=[str(exc)],
                summary=f"Evidence unavailable: {exc}",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

        comps = {c["id"]: c for c in data["components"]}
        dependents: dict[str, list[str]] = {cid: [] for cid in comps}
        for cid, c in comps.items():
            for dep in c.get("depends_on", []):
                if dep in dependents:
                    dependents[dep].append(cid)

        targets = [component] if component and component in comps else list(comps.keys())
        items: list[EvidenceItem] = []
        for cid in targets:
            c = comps[cid]
            up = c.get("depends_on", [])
            down = dependents.get(cid, [])
            items.append(
                EvidenceItem(
                    evidence_id=self._next_id(),
                    source_tool="check_component_dependencies",
                    component=cid,
                    timestamp=utc_now_iso(),
                    evidence_type="dependency",
                    summary=f"Topology [{cid}] tier={c.get('tier')} depends_on={up or ['none']} | impacts_downstream={down or ['none']}",
                    details={"component": c, "upstream": up, "downstream": down},
                    signal_tags=["topology"],
                    severity_hint=Severity.LOW,
                    is_anomalous=False,
                )
            )

        return ToolResult(
            tool_name="check_component_dependencies",
            purpose="Map upstream dependencies and downstream blast radius",
            query_params={"component": component or "ALL"},
            evidence_items=items,
            missing_signals=[],
            summary=f"Mapped dependency graph across {len(comps)} component(s) and {len(data.get('edges', []))} edge(s).",
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            raw_preview=data,
        )

    def read_alerts(self) -> list[dict[str, Any]]:
        """Read currently active abnormal signals from the monitoring alert feed."""
        data = self.guard.read_json("alerts.json", operation="READ_ALERTS")
        if not isinstance(data, list) or any(not isinstance(alert, dict) for alert in data):
            raise TelemetryDataError("Telemetry source 'alerts.json' must contain an array of alert objects.")
        for index, alert in enumerate(data):
            for field in ("observed_value", "baseline_value"):
                value = alert.get(field)
                if value is not None and (
                    isinstance(value, bool)
                    or not isinstance(value, (str, int, float))
                    or (isinstance(value, float) and not math.isfinite(value))
                ):
                    raise TelemetryDataError(
                        f"Telemetry source 'alerts.json' field '[{index}].{field}' must be a string or finite number."
                    )
        return data

    def read_dependencies_graph(self) -> dict[str, Any]:
        """Return parsed dependency graph dict for UI/engine graph traversal."""
        data = _read_object(self.guard, "dependencies.json", "READ_DEPENDENCIES")
        _validate_dependencies(data)
        return data
