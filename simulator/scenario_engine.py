"""Operational environment simulator producing realistic telemetry (SIMULATED).

This module is strictly SEPARATE from the investigation agent. It writes simulated
logs, metrics, database snapshots, pipeline histories, configs, dependencies, and
alerts into `data/environment/`. No expected root cause or answer hints are written
into any telemetry artifact so the investigation agent must derive diagnoses solely
from operational evidence.
"""

from __future__ import annotations

import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from core.config import ENVIRONMENT_DIR, SAMPLE_DATA_DIR
from core.models import Severity, utc_now_iso

SCENARIOS: dict[str, dict[str, str]] = {
    "healthy": {
        "name": "Baseline Healthy State",
        "short_desc": "All services nominal with normal latency, healthy DB pool, and clean pipeline runs.",
        "trigger_component": "monitoring",
        "category": "Baseline",
    },
    "db_connection_failure": {
        "name": "Database Connection Failure",
        "short_desc": "Primary DB connection pool exhaustion causes cascading timeouts across App, API, and Pipeline.",
        "trigger_component": "api_service",
        "category": "Database",
    },
    "api_response_delay": {
        "name": "API Response Delay",
        "short_desc": "Severe latency spike on /v1/orders driven by upstream dependency slowdown and aggressive retry amplification.",
        "trigger_component": "api_service",
        "category": "API / Latency",
    },
    "data_pipeline_failure": {
        "name": "Data Pipeline Failure",
        "short_desc": "Nightly ETL job repeatedly crashes with OOM / checkpoint stall on a high-volume malformed partition.",
        "trigger_component": "pipeline",
        "category": "Data Pipeline",
    },
    "schema_mismatch": {
        "name": "Schema Mismatch",
        "short_desc": "Breaking DB migration renamed a column without matching App/Pipeline consumer schema versions.",
        "trigger_component": "app_service",
        "category": "Schema / Migration",
    },
    "auth_permission_failure": {
        "name": "Authentication / Permission Failure",
        "short_desc": "Expired service token and revoked RBAC SELECT/WRITE grants block service queries and API calls.",
        "trigger_component": "app_service",
        "category": "Auth / Security",
    },
}


def _ts(base: datetime, seconds_offset: int) -> str:
    return (base + timedelta(seconds=seconds_offset)).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _base_dependencies() -> dict[str, Any]:
    return {
        "data_source": "SIMULATED",
        "components": [
            {
                "id": "api_service",
                "display_name": "API Gateway Service",
                "tier": "edge",
                "criticality": "critical",
                "depends_on": ["app_service", "monitoring"],
            },
            {
                "id": "app_service",
                "display_name": "Application Service",
                "tier": "application",
                "criticality": "critical",
                "depends_on": ["database", "monitoring"],
            },
            {
                "id": "database",
                "display_name": "Primary Database",
                "tier": "storage",
                "criticality": "critical",
                "depends_on": [],
            },
            {
                "id": "pipeline",
                "display_name": "Data Processing Pipeline",
                "tier": "data",
                "criticality": "high",
                "depends_on": ["database", "app_service"],
            },
            {
                "id": "monitoring",
                "display_name": "Monitoring & Alerting",
                "tier": "observability",
                "criticality": "high",
                "depends_on": [],
            },
        ],
        "edges": [
            {"source": "api_service", "target": "app_service", "protocol": "HTTPS/gRPC", "critical": True},
            {"source": "app_service", "target": "database", "protocol": "PostgreSQL/TCP", "critical": True},
            {"source": "pipeline", "target": "database", "protocol": "PostgreSQL/JDBC", "critical": True},
            {"source": "pipeline", "target": "app_service", "protocol": "HTTP/REST", "critical": False},
            {"source": "monitoring", "target": "api_service", "protocol": "Prometheus/scrape", "critical": False},
            {"source": "monitoring", "target": "app_service", "protocol": "Prometheus/scrape", "critical": False},
            {"source": "monitoring", "target": "database", "protocol": "pg_exporter", "critical": False},
            {"source": "monitoring", "target": "pipeline", "protocol": "StatsD/OTLP", "critical": False},
        ],
    }


def _healthy_telemetry(base: datetime) -> dict[str, Any]:
    logs = {
        "api_service": [
            {"timestamp": _ts(base, -600), "level": "INFO", "component": "api_service", "trace_id": "tr-101", "message": "GET /v1/orders 200 completed in 92ms"},
            {"timestamp": _ts(base, -300), "level": "INFO", "component": "api_service", "trace_id": "tr-102", "message": "POST /v1/checkout 201 completed in 118ms"},
            {"timestamp": _ts(base, -120), "level": "WARN", "component": "api_service", "trace_id": "tr-103", "message": "Transient client disconnect on /v1/health; connection closed by peer"},
            {"timestamp": _ts(base, -40), "level": "INFO", "component": "api_service", "trace_id": "tr-104", "message": "GET /v1/orders 200 completed in 88ms"},
        ],
        "app_service": [
            {"timestamp": _ts(base, -580), "level": "INFO", "component": "app_service", "trace_id": "tr-101", "message": "Order query returned 14 records in 21ms"},
            {"timestamp": _ts(base, -240), "level": "INFO", "component": "app_service", "trace_id": "tr-102", "message": "Checkout transaction committed successfully"},
            {"timestamp": _ts(base, -30), "level": "INFO", "component": "app_service", "trace_id": "tr-104", "message": "Healthcheck OK; schema_version=2026.12.01 verified"},
        ],
        "database": [
            {"timestamp": _ts(base, -590), "level": "INFO", "component": "database", "trace_id": "db-01", "message": "Connection pool utilization normal: 18/60 active connections"},
            {"timestamp": _ts(base, -200), "level": "INFO", "component": "database", "trace_id": "db-02", "message": "Checkpoint completed in 1.4s; WAL sync healthy"},
            {"timestamp": _ts(base, -25), "level": "INFO", "component": "database", "trace_id": "db-03", "message": "Replication lag 12ms; zero lock waits detected"},
        ],
        "pipeline": [
            {"timestamp": _ts(base, -1800), "level": "INFO", "component": "pipeline", "trace_id": "pl-901", "message": "Batch ETL job #481 started for partition 2026-12-23T15"},
            {"timestamp": _ts(base, -1200), "level": "INFO", "component": "pipeline", "trace_id": "pl-901", "message": "Batch ETL job #481 completed: 124500 rows written, peak_mem_mb=1420"},
        ],
        "monitoring": [
            {"timestamp": _ts(base, -150), "level": "INFO", "component": "monitoring", "trace_id": "mon-01", "message": "All 5 monitored services reporting green heartbeats"},
            {"timestamp": _ts(base, -15), "level": "INFO", "component": "monitoring", "trace_id": "mon-02", "message": "SLO evaluation pass: error_budget_remaining=98.4%"},
        ],
    }

    db_health = {
        "data_source": "SIMULATED",
        "timestamp": _ts(base, -10),
        "status": "HEALTHY",
        "reachable": True,
        "engine": "PostgreSQL 16.4",
        "max_connections": 60,
        "active_connections": 18,
        "idle_in_transaction": 0,
        "waiting_connections": 0,
        "connection_refused_count_5m": 0,
        "connection_timeout_count_5m": 0,
        "lock_wait_count": 0,
        "deadlocks_5m": 0,
        "avg_query_ms": 14.2,
        "p95_query_ms": 42.5,
        "replication_lag_ms": 12,
        "disk_usage_pct": 48.0,
        "cpu_usage_pct": 24.5,
        "schema_version": "2026.12.01",
        "table_columns": {"orders": ["id", "customer_id", "total_amount", "status", "created_at"]},
        "auth_failures_5m": 0,
        "permission_denied_count_5m": 0,
        "recent_errors": [],
        "active_slow_queries": [],
        "recent_migrations": [
            {"version": "2026.12.01", "applied_at": _ts(base, -86400), "summary": "Add covering index on orders(created_at)"}
        ],
    }

    api_metrics = {
        "data_source": "SIMULATED",
        "timestamp": _ts(base, -10),
        "window_minutes": 15,
        "overall": {
            "rps": 412.5,
            "baseline_rps": 405.0,
            "error_rate_pct": 0.18,
            "baseline_error_rate_pct": 0.20,
            "p50_ms": 74.0,
            "p95_ms": 148.0,
            "p99_ms": 215.0,
            "baseline_p95_ms": 155.0,
            "thread_pool_utilization_pct": 31.0,
            "upstream_payment_latency_ms": 62.0,
            "baseline_upstream_latency_ms": 65.0,
            "retry_amplification_ratio": 1.02,
        },
        "status_codes": {"2xx": 370500, "4xx": 410, "5xx": 120, "401_403": 8, "502_503_504": 42},
        "endpoints": [
            {"path": "/v1/orders", "p50_ms": 68, "p95_ms": 135, "p99_ms": 195, "baseline_p95_ms": 140, "error_rate_pct": 0.15, "rps": 195.0},
            {"path": "/v1/checkout", "p50_ms": 88, "p95_ms": 172, "p99_ms": 240, "baseline_p95_ms": 175, "error_rate_pct": 0.22, "rps": 112.0},
            {"path": "/v1/analytics", "p50_ms": 65, "p95_ms": 138, "p99_ms": 205, "baseline_p95_ms": 142, "error_rate_pct": 0.12, "rps": 105.5},
        ],
        "timeseries": [
            {"timestamp": _ts(base, -900 + i * 180), "p95_ms": 140 + (i % 3) * 6, "error_rate_pct": 0.18, "rps": 400 + i * 3}
            for i in range(6)
        ],
    }

    pipeline_history = {
        "data_source": "SIMULATED",
        "timestamp": _ts(base, -10),
        "pipeline_name": "orders_hourly_etl",
        "consumer_schema_version": "2026.12.01",
        "last_successful_checkpoint": _ts(base, -1200),
        "checkpoint_lag_minutes": 18,
        "memory_limit_mb": 4096,
        "runs": [
            {
                "run_id": "ETL-481",
                "started_at": _ts(base, -1800),
                "finished_at": _ts(base, -1200),
                "status": "SUCCEEDED",
                "rows_processed": 124500,
                "duration_sec": 600,
                "peak_memory_mb": 1420,
                "exit_code": 0,
                "stage_failed": None,
                "error_message": None,
                "partition": "2026-12-23T15",
            },
            {
                "run_id": "ETL-480",
                "started_at": _ts(base, -5400),
                "finished_at": _ts(base, -4820),
                "status": "SUCCEEDED",
                "rows_processed": 119800,
                "duration_sec": 580,
                "peak_memory_mb": 1380,
                "exit_code": 0,
                "stage_failed": None,
                "error_message": None,
                "partition": "2026-12-23T14",
            },
            {
                "run_id": "ETL-479",
                "started_at": _ts(base, -9000),
                "finished_at": _ts(base, -8410),
                "status": "SUCCEEDED",
                "rows_processed": 121320,
                "duration_sec": 590,
                "peak_memory_mb": 1405,
                "exit_code": 0,
                "stage_failed": None,
                "error_message": None,
                "partition": "2026-12-23T13",
            },
        ],
    }

    config_snapshot = {
        "data_source": "SIMULATED",
        "timestamp": _ts(base, -10),
        "secrets_redacted": True,
        "services": {
            "database": {
                "max_connections": 60,
                "statement_timeout_ms": 5000,
                "idle_in_tx_timeout_ms": 10000,
                "schema_version": "2026.12.01",
                "service_account_grants": ["CONNECT", "SELECT", "INSERT", "UPDATE"],
            },
            "app_service": {
                "db_pool_size": 20,
                "db_pool_timeout_ms": 3000,
                "expected_schema_version": "2026.12.01",
                "expected_orders_columns": ["id", "customer_id", "total_amount", "status", "created_at"],
                "auth_token_status": "VALID",
                "auth_token_expires_in_hours": 168,
                "service_account_role": "app_rw",
            },
            "api_service": {
                "request_timeout_ms": 4000,
                "upstream_timeout_ms": 2000,
                "max_retries": 1,
                "retry_backoff_ms": 200,
                "worker_threads": 64,
                "circuit_breaker_enabled": True,
                "auth_token_status": "VALID",
            },
            "pipeline": {
                "batch_size": 5000,
                "memory_limit_mb": 4096,
                "max_retries": 3,
                "expected_schema_version": "2026.12.01",
                "expected_orders_columns": ["id", "customer_id", "total_amount", "status", "created_at"],
                "auth_token_status": "VALID",
            },
            "monitoring": {
                "scrape_interval_sec": 15,
                "alert_evaluation_window_sec": 60,
                "latency_slo_p95_ms": 400,
                "error_rate_slo_pct": 2.0,
            },
        },
    }

    return {
        "logs": logs,
        "db_health": db_health,
        "api_metrics": api_metrics,
        "pipeline_history": pipeline_history,
        "config_snapshot": config_snapshot,
        "dependencies": _base_dependencies(),
        "alerts": [],
    }


def build_scenario_telemetry(scenario_id: str, base_time: datetime | None = None) -> dict[str, Any]:
    """Build realistic simulated telemetry for a scenario with NO embedded answer keys."""
    if scenario_id not in SCENARIOS:
        raise ValueError(f"Unknown scenario '{scenario_id}'. Valid options: {sorted(SCENARIOS)}")

    base = base_time or datetime.now(timezone.utc)
    env = _healthy_telemetry(base)

    if scenario_id == "healthy":
        return env

    if scenario_id == "db_connection_failure":
        # Earlier root failure in database -> cascading timeouts in app_service -> api_service -> pipeline
        env["logs"]["database"].extend([
            {"timestamp": _ts(base, -420), "level": "WARN", "component": "database", "trace_id": "db-201", "message": "Connection pool rising sharply: 54/60 connections active, 18 idle_in_transaction"},
            {"timestamp": _ts(base, -390), "level": "ERROR", "component": "database", "trace_id": "db-202", "message": "FATAL: remaining connection slots are reserved for superuser; pool exhausted (60/60)"},
            {"timestamp": _ts(base, -365), "level": "ERROR", "component": "database", "trace_id": "db-203", "message": "Connection refused for client app_service: max_connections=60 reached, waiting_queue=34"},
            {"timestamp": _ts(base, -210), "level": "ERROR", "component": "database", "trace_id": "db-204", "message": "Idle-in-transaction sessions holding row locks for >180s; deadlock risk elevated"},
        ])
        env["logs"]["app_service"].extend([
            {"timestamp": _ts(base, -360), "level": "ERROR", "component": "app_service", "trace_id": "tr-501", "message": "DB connection acquire timeout after 3000ms: pool exhausted waiting on Primary Database"},
            {"timestamp": _ts(base, -320), "level": "ERROR", "component": "app_service", "trace_id": "tr-502", "message": "OperationalError: could not connect to server: FATAL remaining connection slots reserved"},
            {"timestamp": _ts(base, -180), "level": "WARN", "component": "app_service", "trace_id": "tr-503", "message": "Healthcheck degraded: database ping failed (timeout 3000ms)"},
        ])
        env["logs"]["api_service"].extend([
            {"timestamp": _ts(base, -350), "level": "ERROR", "component": "api_service", "trace_id": "tr-501", "message": "POST /v1/checkout 503 Service Unavailable — downstream app_service timed out waiting on DB"},
            {"timestamp": _ts(base, -290), "level": "ERROR", "component": "api_service", "trace_id": "tr-504", "message": "GET /v1/orders 504 Gateway Timeout after 4000ms"},
            {"timestamp": _ts(base, -170), "level": "WARN", "component": "api_service", "trace_id": "tr-505", "message": "5xx error rate crossed SLO threshold (18.4% > 2.0%)"},
        ])
        env["logs"]["pipeline"].extend([
            {"timestamp": _ts(base, -280), "level": "ERROR", "component": "pipeline", "trace_id": "pl-902", "message": "ETL-482 failed connecting to PostgreSQL source: connection refused / slots exhausted"},
        ])
        env["logs"]["monitoring"].extend([
            {"timestamp": _ts(base, -340), "level": "WARN", "component": "monitoring", "trace_id": "mon-201", "message": "Alert fired: api_service 5xx error rate 18.4% (baseline 0.2%)"},
            {"timestamp": _ts(base, -330), "level": "WARN", "component": "monitoring", "trace_id": "mon-202", "message": "Minor scrape jitter on monitoring node-2 (45ms delay)"},
            {"timestamp": _ts(base, -200), "level": "ERROR", "component": "monitoring", "trace_id": "mon-203", "message": "pg_exporter reports 60/60 active connections and 34 waiting clients"},
        ])

        env["db_health"].update({
            "status": "CRITICAL",
            "reachable": False,
            "max_connections": 60,
            "active_connections": 60,
            "idle_in_transaction": 29,
            "waiting_connections": 34,
            "connection_refused_count_5m": 184,
            "connection_timeout_count_5m": 127,
            "lock_wait_count": 19,
            "deadlocks_5m": 2,
            "avg_query_ms": 2840.0,
            "p95_query_ms": 4950.0,
            "cpu_usage_pct": 89.2,
            "recent_errors": [
                {"timestamp": _ts(base, -390), "code": "53300", "message": "FATAL: sorry, too many clients already"},
                {"timestamp": _ts(base, -365), "code": "08006", "message": "Connection refused / pool exhausted"},
            ],
            "active_slow_queries": [
                {"query_id": "q-71", "duration_ms": 184000, "state": "idle in transaction", "note": "Unclosed transaction holding locks"}
            ],
        })
        env["api_metrics"]["overall"].update({
            "rps": 398.0,
            "error_rate_pct": 18.4,
            "p50_ms": 1420.0,
            "p95_ms": 3890.0,
            "p99_ms": 4020.0,
            "thread_pool_utilization_pct": 78.0,
            "upstream_payment_latency_ms": 68.0,
            "retry_amplification_ratio": 1.15,
        })
        env["api_metrics"]["status_codes"].update({"2xx": 292000, "4xx": 520, "5xx": 66100, "502_503_504": 65900})
        env["api_metrics"]["endpoints"][0].update({"p95_ms": 3920, "error_rate_pct": 19.2})
        env["api_metrics"]["endpoints"][1].update({"p95_ms": 4010, "error_rate_pct": 21.8})
        env["api_metrics"]["timeseries"] = [
            {"timestamp": _ts(base, -900 + i * 180), "p95_ms": v, "error_rate_pct": e, "rps": 402}
            for i, (v, e) in enumerate([(150, 0.2), (168, 0.3), (1240, 4.8), (3410, 14.9), (3890, 18.4), (3920, 19.1)])
        ]
        env["pipeline_history"]["runs"].insert(0, {
            "run_id": "ETL-482",
            "started_at": _ts(base, -310),
            "finished_at": _ts(base, -280),
            "status": "FAILED",
            "rows_processed": 0,
            "duration_sec": 30,
            "peak_memory_mb": 480,
            "exit_code": 1,
            "stage_failed": "extract_connect",
            "error_message": "PSQLException: FATAL remaining connection slots are reserved",
            "partition": "2026-12-23T16",
        })
        env["config_snapshot"]["services"]["database"]["max_connections"] = 60
        env["config_snapshot"]["services"]["database"]["idle_in_tx_timeout_ms"] = 0  # disabled!
        env["config_snapshot"]["services"]["app_service"]["db_pool_size"] = 45  # oversized per replica!
        env["alerts"] = [
            {
                "signal_id": "SIG-DB-001",
                "timestamp": _ts(base, -340),
                "component": "api_service",
                "signal_type": "ERROR_RATE_SPIKE",
                "metric_or_code": "HTTP_5XX_RATE",
                "severity": Severity.CRITICAL.value,
                "summary": "API 5xx error rate spiked to 18.4% with cascading 503/504 timeouts across /v1/orders and /v1/checkout.",
                "observed_value": 18.4,
                "baseline_value": 0.2,
                "data_source": "SIMULATED",
            }
        ]
        return env

    if scenario_id == "api_response_delay":
        # Database healthy, pipeline healthy, auth healthy. Slow upstream dependency + misconfigured retries in API!
        env["logs"]["api_service"].extend([
            {"timestamp": _ts(base, -460), "level": "WARN", "component": "api_service", "trace_id": "tr-601", "message": "Upstream payment_gateway latency elevated: 2850ms (baseline 65ms)"},
            {"timestamp": _ts(base, -430), "level": "WARN", "component": "api_service", "trace_id": "tr-602", "message": "Retry storm detected on /v1/checkout: retry_count=5 per request, circuit_breaker=DISABLED"},
            {"timestamp": _ts(base, -390), "level": "ERROR", "component": "api_service", "trace_id": "tr-603", "message": "Worker thread pool saturated at 96% (61/64 threads blocked waiting on upstream HTTP socket)"},
            {"timestamp": _ts(base, -260), "level": "ERROR", "component": "api_service", "trace_id": "tr-604", "message": "GET /v1/orders p95 latency 2940ms; request queue backlog growing due to thread starvation"},
            {"timestamp": _ts(base, -120), "level": "ERROR", "component": "api_service", "trace_id": "tr-605", "message": "Client timeout SLA breach: p99=4680ms on api_service"},
        ])
        env["logs"]["app_service"].extend([
            {"timestamp": _ts(base, -340), "level": "INFO", "component": "app_service", "trace_id": "tr-606", "message": "Internal DB query duration normal: 16ms average"},
            {"timestamp": _ts(base, -220), "level": "WARN", "component": "app_service", "trace_id": "tr-607", "message": "Received duplicate retried requests from api_service (idempotency hits elevated 3.8x)"},
        ])
        env["logs"]["monitoring"].extend([
            {"timestamp": _ts(base, -380), "level": "WARN", "component": "monitoring", "trace_id": "mon-301", "message": "Alert fired: api_service p95 latency reached 2940ms (SLO 400ms)"},
            {"timestamp": _ts(base, -240), "level": "INFO", "component": "monitoring", "trace_id": "mon-302", "message": "Database and ETL pipeline health checks remain nominal"},
        ])
        env["api_metrics"]["overall"].update({
            "rps": 438.0,
            "error_rate_pct": 3.4,
            "p50_ms": 1180.0,
            "p95_ms": 2940.0,
            "p99_ms": 4680.0,
            "thread_pool_utilization_pct": 96.2,
            "upstream_payment_latency_ms": 2850.0,
            "retry_amplification_ratio": 4.2,
        })
        env["api_metrics"]["status_codes"].update({"2xx": 351000, "4xx": 640, "5xx": 12400, "502_503_504": 11900})
        env["api_metrics"]["endpoints"][0].update({"p50_ms": 980, "p95_ms": 2580, "p99_ms": 3980, "error_rate_pct": 2.9})
        env["api_metrics"]["endpoints"][1].update({"p50_ms": 1820, "p95_ms": 3640, "p99_ms": 5120, "error_rate_pct": 5.1})
        env["api_metrics"]["timeseries"] = [
            {"timestamp": _ts(base, -900 + i * 180), "p95_ms": v, "error_rate_pct": e, "rps": r}
            for i, (v, e, r) in enumerate([
                (148, 0.2, 405), (195, 0.3, 410), (1120, 1.1, 422), (2350, 2.4, 434), (2940, 3.4, 438), (3010, 3.6, 441)
            ])
        ]
        env["config_snapshot"]["services"]["api_service"].update({
            "upstream_timeout_ms": 12000,  # excessive timeout holding worker threads!
            "max_retries": 5,              # aggressive retries causing amplification!
            "retry_backoff_ms": 25,        # almost no backoff!
            "circuit_breaker_enabled": False,
        })
        env["alerts"] = [
            {
                "signal_id": "SIG-API-001",
                "timestamp": _ts(base, -380),
                "component": "api_service",
                "signal_type": "LATENCY_SPIKE",
                "metric_or_code": "API_P95_LATENCY_MS",
                "severity": Severity.HIGH.value,
                "summary": "API gateway p95 response latency jumped to 2940ms (19x above 155ms baseline) with worker pool saturation.",
                "observed_value": 2940.0,
                "baseline_value": 155.0,
                "data_source": "SIMULATED",
            }
        ]
        return env

    if scenario_id == "data_pipeline_failure":
        # DB/API/Auth healthy; pipeline repeatedly crashes with OOM on oversized skewed batch + stale checkpoint
        env["logs"]["pipeline"].extend([
            {"timestamp": _ts(base, -1500), "level": "WARN", "component": "pipeline", "trace_id": "pl-910", "message": "ETL-482 partition 2026-12-23T16 contains 1890000 skewed records (15x normal volume)"},
            {"timestamp": _ts(base, -1380), "level": "WARN", "component": "pipeline", "trace_id": "pl-910", "message": "Transform stage heap usage at 3980MB / 4096MB limit (97.2%)"},
            {"timestamp": _ts(base, -1350), "level": "ERROR", "component": "pipeline", "trace_id": "pl-910", "message": "ETL-482 killed with exit_code=137 (OOMKilled) during transform_aggregate stage"},
            {"timestamp": _ts(base, -900), "level": "ERROR", "component": "pipeline", "trace_id": "pl-911", "message": "ETL-483 retry failed with exit_code=137 (OOMKilled) at transform_aggregate; peak_mem_mb=4096"},
            {"timestamp": _ts(base, -420), "level": "ERROR", "component": "pipeline", "trace_id": "pl-912", "message": "ETL-484 retry failed with exit_code=137 (OOMKilled); checkpoint stalled 165 minutes behind"},
            {"timestamp": _ts(base, -360), "level": "ERROR", "component": "pipeline", "trace_id": "pl-912", "message": "Dead-letter queue alert: 3 consecutive ETL failures exceeded max_retries=3"},
        ])
        env["logs"]["app_service"].extend([
            {"timestamp": _ts(base, -240), "level": "WARN", "component": "app_service", "trace_id": "tr-701", "message": "Analytics summary table serving stale data (>160m lag since last ETL checkpoint)"},
        ])
        env["logs"]["monitoring"].extend([
            {"timestamp": _ts(base, -400), "level": "ERROR", "component": "monitoring", "trace_id": "mon-401", "message": "Alert fired: orders_hourly_etl failed 3 consecutive runs; data freshness SLO breached"},
        ])
        env["pipeline_history"].update({
            "last_successful_checkpoint": _ts(base, -9900),
            "checkpoint_lag_minutes": 165,
            "runs": [
                {
                    "run_id": "ETL-484",
                    "started_at": _ts(base, -540),
                    "finished_at": _ts(base, -420),
                    "status": "FAILED",
                    "rows_processed": 640000,
                    "duration_sec": 120,
                    "peak_memory_mb": 4096,
                    "exit_code": 137,
                    "stage_failed": "transform_aggregate",
                    "error_message": "Container OOMKilled (exit 137): heap exhausted buffering skewed partition 2026-12-23T16",
                    "partition": "2026-12-23T16",
                },
                {
                    "run_id": "ETL-483",
                    "started_at": _ts(base, -1020),
                    "finished_at": _ts(base, -900),
                    "status": "FAILED",
                    "rows_processed": 612000,
                    "duration_sec": 120,
                    "peak_memory_mb": 4096,
                    "exit_code": 137,
                    "stage_failed": "transform_aggregate",
                    "error_message": "Container OOMKilled (exit 137): memory limit 4096MB exceeded during in-memory groupby",
                    "partition": "2026-12-23T16",
                },
                {
                    "run_id": "ETL-482",
                    "started_at": _ts(base, -1480),
                    "finished_at": _ts(base, -1350),
                    "status": "FAILED",
                    "rows_processed": 598000,
                    "duration_sec": 130,
                    "peak_memory_mb": 4096,
                    "exit_code": 137,
                    "stage_failed": "transform_aggregate",
                    "error_message": "Container OOMKilled (exit 137): memory limit 4096MB exceeded",
                    "partition": "2026-12-23T16",
                },
                env["pipeline_history"]["runs"][0],
            ],
        })
        env["config_snapshot"]["services"]["pipeline"].update({
            "batch_size": 50000,  # raised 10x recently without raising memory_limit_mb!
            "memory_limit_mb": 4096,
        })
        # Slight red herring in API
        env["api_metrics"]["endpoints"][2].update({"p95_ms": 182, "error_rate_pct": 0.4})
        env["alerts"] = [
            {
                "signal_id": "SIG-PL-001",
                "timestamp": _ts(base, -400),
                "component": "pipeline",
                "signal_type": "PIPELINE_JOB_FAILURE",
                "metric_or_code": "ETL_EXIT_137_STREAK",
                "severity": Severity.HIGH.value,
                "summary": "Data pipeline orders_hourly_etl failed 3 consecutive runs (exit 137) with 165-minute checkpoint lag.",
                "observed_value": 3,
                "baseline_value": 0,
                "data_source": "SIMULATED",
            }
        ]
        return env

    if scenario_id == "schema_mismatch":
        # Recent DB migration renamed orders.total_amount -> orders.gross_amount_cents; App & Pipeline still query old schema!
        env["logs"]["database"].extend([
            {"timestamp": _ts(base, -540), "level": "INFO", "component": "database", "trace_id": "db-301", "message": "Migration 2026.12.02 applied: ALTER TABLE orders RENAME COLUMN total_amount TO gross_amount_cents"},
            {"timestamp": _ts(base, -480), "level": "ERROR", "component": "database", "trace_id": "db-302", "message": "ERROR 42703: column orders.total_amount does not exist (query from app_service)"},
            {"timestamp": _ts(base, -310), "level": "ERROR", "component": "database", "trace_id": "db-303", "message": "ERROR 42703: column orders.total_amount does not exist (query from pipeline)"},
        ])
        env["logs"]["app_service"].extend([
            {"timestamp": _ts(base, -475), "level": "ERROR", "component": "app_service", "trace_id": "tr-801", "message": "UndefinedColumn: column orders.total_amount does not exist; app expects schema_version=2026.12.01"},
            {"timestamp": _ts(base, -410), "level": "ERROR", "component": "app_service", "trace_id": "tr-802", "message": "Serialization failure on OrderDTO mapping: missing expected field 'total_amount'"},
        ])
        env["logs"]["api_service"].extend([
            {"timestamp": _ts(base, -460), "level": "ERROR", "component": "api_service", "trace_id": "tr-801", "message": "GET /v1/orders 500 Internal Server Error — upstream app_service query error"},
        ])
        env["logs"]["pipeline"].extend([
            {"timestamp": _ts(base, -305), "level": "ERROR", "component": "pipeline", "trace_id": "pl-920", "message": "Schema validation failed: expected column 'total_amount' not found in source table 'orders'"},
        ])
        env["logs"]["monitoring"].extend([
            {"timestamp": _ts(base, -450), "level": "ERROR", "component": "monitoring", "trace_id": "mon-501", "message": "Alert fired: app_service unhandled SQL errors spiked immediately after DB migration window"},
        ])
        env["db_health"].update({
            "status": "DEGRADED",
            "schema_version": "2026.12.02",
            "table_columns": {"orders": ["id", "customer_id", "gross_amount_cents", "status", "created_at"]},
            "recent_errors": [
                {"timestamp": _ts(base, -480), "code": "42703", "message": "column orders.total_amount does not exist"},
                {"timestamp": _ts(base, -310), "code": "42703", "message": "column orders.total_amount does not exist"},
            ],
            "recent_migrations": [
                {
                    "version": "2026.12.02",
                    "applied_at": _ts(base, -540),
                    "summary": "BREAKING: Rename orders.total_amount (numeric) -> orders.gross_amount_cents (bigint)",
                },
                {
                    "version": "2026.12.01",
                    "applied_at": _ts(base, -86400),
                    "summary": "Add covering index on orders(created_at)",
                },
            ],
        })
        env["api_metrics"]["overall"].update({"error_rate_pct": 12.6, "p95_ms": 210.0})
        env["api_metrics"]["status_codes"].update({"2xx": 318000, "5xx": 45200, "502_503_504": 180})
        env["api_metrics"]["endpoints"][0].update({"error_rate_pct": 24.5, "p95_ms": 225})
        env["pipeline_history"].update({
            "consumer_schema_version": "2026.12.01",
            "checkpoint_lag_minutes": 48,
        })
        env["pipeline_history"]["runs"].insert(0, {
            "run_id": "ETL-482",
            "started_at": _ts(base, -330),
            "finished_at": _ts(base, -305),
            "status": "FAILED",
            "rows_processed": 0,
            "duration_sec": 25,
            "peak_memory_mb": 520,
            "exit_code": 2,
            "stage_failed": "schema_validate",
            "error_message": "SchemaMismatchError: missing column 'total_amount' (DB schema 2026.12.02 vs expected 2026.12.01)",
            "partition": "2026-12-23T16",
        })
        env["config_snapshot"]["services"]["database"]["schema_version"] = "2026.12.02"
        env["alerts"] = [
            {
                "signal_id": "SIG-SCH-001",
                "timestamp": _ts(base, -450),
                "component": "app_service",
                "signal_type": "QUERY_SCHEMA_ERROR",
                "metric_or_code": "SQLSTATE_42703",
                "severity": Severity.CRITICAL.value,
                "summary": "App service raising repeated SQLSTATE 42703 undefined column errors and HTTP 500 responses on /v1/orders.",
                "observed_value": "42703",
                "baseline_value": "0",
                "data_source": "SIMULATED",
            }
        ]
        return env

    # auth_permission_failure
    env["logs"]["database"].extend([
        {"timestamp": _ts(base, -510), "level": "ERROR", "component": "database", "trace_id": "db-401", "message": "FATAL 28P01: authentication failed for user 'app_rw' (expired credential token)"},
        {"timestamp": _ts(base, -440), "level": "ERROR", "component": "database", "trace_id": "db-402", "message": "ERROR 42501: permission denied for table orders (role 'app_rw' lacks SELECT/INSERT grants)"},
        {"timestamp": _ts(base, -320), "level": "ERROR", "component": "database", "trace_id": "db-403", "message": "ERROR 42501: permission denied for table orders_analytics (role 'etl_svc')"},
    ])
    env["logs"]["app_service"].extend([
        {"timestamp": _ts(base, -500), "level": "ERROR", "component": "app_service", "trace_id": "tr-901", "message": "AuthError: service account JWT token expired at 2026-12-23T16:15:00Z"},
        {"timestamp": _ts(base, -435), "level": "ERROR", "component": "app_service", "trace_id": "tr-902", "message": "InsufficientPrivilege: permission denied for table orders while serving /v1/orders"},
    ])
    env["logs"]["api_service"].extend([
        {"timestamp": _ts(base, -490), "level": "ERROR", "component": "api_service", "trace_id": "tr-901", "message": "GET /v1/orders 403 Forbidden — upstream authorization denied"},
        {"timestamp": _ts(base, -420), "level": "ERROR", "component": "api_service", "trace_id": "tr-903", "message": "POST /v1/checkout 401 Unauthorized — invalid or expired service bearer token"},
    ])
    env["logs"]["pipeline"].extend([
        {"timestamp": _ts(base, -315), "level": "ERROR", "component": "pipeline", "trace_id": "pl-930", "message": "ETL-482 failed with 42501 permission denied on table orders_analytics"},
    ])
    env["logs"]["monitoring"].extend([
        {"timestamp": _ts(base, -480), "level": "ERROR", "component": "monitoring", "trace_id": "mon-601", "message": "Alert fired: spike in HTTP 401/403 authorization rejections (38,400 events / 15m)"},
    ])
    env["db_health"].update({
        "status": "DEGRADED",
        "auth_failures_5m": 162,
        "permission_denied_count_5m": 218,
        "recent_errors": [
            {"timestamp": _ts(base, -510), "code": "28P01", "message": "authentication failed for user 'app_rw'"},
            {"timestamp": _ts(base, -440), "code": "42501", "message": "permission denied for table orders"},
        ],
    })
    env["api_metrics"]["overall"].update({"error_rate_pct": 14.9, "p95_ms": 115.0})
    env["api_metrics"]["status_codes"].update({"2xx": 309000, "4xx": 53800, "5xx": 190, "401_403": 53200})
    env["api_metrics"]["endpoints"][0].update({"error_rate_pct": 16.2})
    env["api_metrics"]["endpoints"][1].update({"error_rate_pct": 19.4})
    env["pipeline_history"]["runs"].insert(0, {
        "run_id": "ETL-482",
        "started_at": _ts(base, -340),
        "finished_at": _ts(base, -315),
        "status": "FAILED",
        "rows_processed": 0,
        "duration_sec": 25,
        "peak_memory_mb": 460,
        "exit_code": 3,
        "stage_failed": "extract_authorize",
        "error_message": "ERROR 42501: permission denied for table orders_analytics",
        "partition": "2026-12-23T16",
    })
    env["config_snapshot"]["services"]["database"]["service_account_grants"] = ["CONNECT"]  # SELECT/INSERT/UPDATE revoked!
    env["config_snapshot"]["services"]["app_service"]["auth_token_status"] = "EXPIRED"
    env["config_snapshot"]["services"]["app_service"]["auth_token_expires_in_hours"] = -2
    env["config_snapshot"]["services"]["api_service"]["auth_token_status"] = "EXPIRED"
    env["config_snapshot"]["services"]["pipeline"]["auth_token_status"] = "REVOKED"
    env["alerts"] = [
        {
            "signal_id": "SIG-AUTH-001",
            "timestamp": _ts(base, -480),
            "component": "app_service",
            "signal_type": "AUTH_FAILURE_SPIKE",
            "metric_or_code": "HTTP_401_403_SPIKE",
            "severity": Severity.HIGH.value,
            "summary": "Surge in HTTP 401/403 and database authorization denials impacting app_service, api_service, and pipeline.",
            "observed_value": 53200,
            "baseline_value": 8,
            "data_source": "SIMULATED",
        }
    ]
    return env


def deploy_scenario(
    scenario_id: str,
    target_dir: Path | None = None,
    base_time: datetime | None = None,
) -> dict[str, Any]:
    """Write a simulated environment snapshot to `target_dir` (default: data/environment/)."""
    dest = Path(target_dir or ENVIRONMENT_DIR)
    logs_dir = dest / "logs"
    if dest.exists():
        shutil.rmtree(dest)
    logs_dir.mkdir(parents=True, exist_ok=True)

    env = build_scenario_telemetry(scenario_id, base_time=base_time)

    # Write JSONL logs per component
    for component, entries in env["logs"].items():
        log_path = logs_dir / f"{component}.log"
        lines = [json.dumps({**entry, "data_source": "SIMULATED"}) for entry in entries]
        log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Write structured telemetry snapshots
    for key in ("db_health", "api_metrics", "pipeline_history", "config_snapshot", "dependencies", "alerts"):
        (dest / f"{key}.json").write_text(json.dumps(env[key], indent=2), encoding="utf-8")

    # Write environment metadata (NO scenario answer key stored as ground truth hint!)
    meta = {
        "data_source": "SIMULATED",
        "snapshot_created_at": utc_now_iso(),
        "environment_label": "CoreFind Simulated Production Sandbox",
        "read_only_monitoring_target": True,
    }
    (dest / "environment_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

    return {
        "scenario_id": scenario_id,
        "scenario_name": SCENARIOS[scenario_id]["name"],
        "target_dir": str(dest),
        "alerts": env["alerts"],
        "timestamp": meta["snapshot_created_at"],
    }


def export_sample_fixtures(sample_dir: Path | None = None) -> None:
    """Export deterministic static sample telemetry JSON files into data/samples/."""
    out = Path(sample_dir or SAMPLE_DATA_DIR)
    out.mkdir(parents=True, exist_ok=True)
    fixed_base = datetime(2026, 12, 23, 17, 0, 0, tzinfo=timezone.utc)
    for scenario_id in SCENARIOS:
        if scenario_id == "healthy":
            continue
        bundle = build_scenario_telemetry(scenario_id, base_time=fixed_base)
        (out / f"{scenario_id}.json").write_text(json.dumps(bundle, indent=2), encoding="utf-8")


def ensure_environment_initialized() -> None:
    """Initialize baseline healthy environment if data/environment/ is empty."""
    if not (ENVIRONMENT_DIR / "db_health.json").exists():
        deploy_scenario("healthy")


if __name__ == "__main__":
    export_sample_fixtures()
    ensure_environment_initialized()
    print("Exported sample fixtures to", SAMPLE_DATA_DIR)
