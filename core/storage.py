"""Local SQLite persistence for CoreFind reports, incidents, and audit logs.

Note: This database belongs strictly to CoreFind's diagnostic workspace and is completely
separate from the monitored simulated environment under data/environment/.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from core.config import DB_PATH
from core.models import AuditLogEntry, InvestigationReport


class IncidentStore:
    """Thread-safe SQLite store for CoreFind investigation history and audit trails."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or DB_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS investigations (
                    incident_id TEXT PRIMARY KEY,
                    generated_at TEXT NOT NULL,
                    classification TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    primary_component TEXT NOT NULL,
                    affected_components TEXT NOT NULL,
                    root_cause TEXT NOT NULL,
                    confidence_score REAL NOT NULL,
                    reasoning_engine TEXT NOT NULL,
                    scenario_label TEXT,
                    data_source_label TEXT NOT NULL DEFAULT 'SIMULATED',
                    report_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    operation TEXT NOT NULL,
                    target TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    allowed INTEGER NOT NULL,
                    details TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_inv_generated_at ON investigations(generated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_incident ON audit_logs(incident_id);
                """
            )

    def save_report(self, report: InvestigationReport, audit_entries: list[AuditLogEntry] | None = None) -> None:
        """Persist an investigation report and its associated read-only audit trail."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO investigations (
                    incident_id, generated_at, classification, severity, status,
                    primary_component, affected_components, root_cause, confidence_score,
                    reasoning_engine, scenario_label, data_source_label, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report.incident_id,
                    report.generated_at,
                    report.classification,
                    report.severity.value,
                    report.status.value,
                    report.primary_component,
                    json.dumps(report.affected_components),
                    report.root_cause,
                    float(report.confidence_score),
                    report.reasoning_engine,
                    report.scenario_label,
                    report.data_source_label,
                    report.model_dump_json(),
                ),
            )
            if audit_entries:
                self._insert_audit_entries(conn, audit_entries)

    def _insert_audit_entries(
        self,
        conn: sqlite3.Connection,
        audit_entries: list[AuditLogEntry],
    ) -> None:
        conn.executemany(
            """
            INSERT INTO audit_logs (
                incident_id, timestamp, operation, target, action_type, allowed, details
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    entry.incident_id,
                    entry.timestamp,
                    entry.operation,
                    entry.target,
                    entry.action_type,
                    1 if entry.allowed else 0,
                    entry.details,
                )
                for entry in audit_entries
            ],
        )

    def save_audit_entries(self, audit_entries: list[AuditLogEntry]) -> None:
        """Persist standalone audit log entries (e.g., blocked write verification tests)."""
        if not audit_entries:
            return
        with self._connect() as conn:
            self._insert_audit_entries(conn, audit_entries)

    def get_report(self, incident_id: str) -> InvestigationReport | None:
        """Load a full InvestigationReport by ID."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT report_json FROM investigations WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
        if not row:
            return None
        return InvestigationReport.model_validate_json(row["report_json"])

    def list_reports(
        self,
        severity: str | None = None,
        classification: str | None = None,
        limit: int = 100,
    ) -> list[InvestigationReport]:
        """Return persisted investigation reports ordered newest first."""
        query = "SELECT report_json FROM investigations WHERE 1=1"
        params: list[Any] = []
        if severity and severity != "ALL":
            query += " AND severity = ?"
            params.append(severity)
        if classification and classification != "ALL":
            query += " AND classification = ?"
            params.append(classification)
        query += " ORDER BY generated_at DESC LIMIT ?"
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [InvestigationReport.model_validate_json(r["report_json"]) for r in rows]

    def list_audit_logs(self, incident_id: str | None = None, limit: int = 300) -> list[dict[str, Any]]:
        """Return immutable read-only audit log entries."""
        if incident_id and incident_id != "ALL":
            sql = "SELECT * FROM audit_logs WHERE incident_id = ? ORDER BY id DESC LIMIT ?"
            params: tuple[Any, ...] = (incident_id, limit)
        else:
            sql = "SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?"
            params = (limit,)
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def get_summary_stats(self) -> dict[str, Any]:
        """Return KPI counts across stored investigations."""
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM investigations").fetchone()[0]
            critical = conn.execute(
                "SELECT COUNT(*) FROM investigations WHERE severity = 'CRITICAL'"
            ).fetchone()[0]
            high = conn.execute(
                "SELECT COUNT(*) FROM investigations WHERE severity = 'HIGH'"
            ).fetchone()[0]
            diagnosed = conn.execute(
                "SELECT COUNT(*) FROM investigations WHERE status = 'DIAGNOSED'"
            ).fetchone()[0]
            avg_conf = conn.execute(
                "SELECT AVG(confidence_score) FROM investigations"
            ).fetchone()[0]
            audit_total = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
            blocked_writes = conn.execute(
                "SELECT COUNT(*) FROM audit_logs WHERE allowed = 0"
            ).fetchone()[0]
            by_class_rows = conn.execute(
                "SELECT classification, COUNT(*) as cnt FROM investigations GROUP BY classification ORDER BY cnt DESC"
            ).fetchall()
            by_sev_rows = conn.execute(
                "SELECT severity, COUNT(*) as cnt FROM investigations GROUP BY severity"
            ).fetchall()
        return {
            "total_incidents": int(total),
            "critical_incidents": int(critical),
            "high_incidents": int(high),
            "resolved_diagnoses": int(diagnosed),
            "avg_confidence": round(float(avg_conf), 1) if avg_conf is not None else 0.0,
            "audit_total": int(audit_total),
            "blocked_writes": int(blocked_writes),
            "by_classification": {r["classification"]: int(r["cnt"]) for r in by_class_rows},
            "by_severity": {r["severity"]: int(r["cnt"]) for r in by_sev_rows},
        }

    def delete_report(self, incident_id: str) -> bool:
        """Delete a report from local history while preserving its security audit trail."""
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM investigations WHERE incident_id = ?", (incident_id,))
            return cur.rowcount > 0
