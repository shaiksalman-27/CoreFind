"""Read-only enforcement guard for Level 1 compliance (SHAASTRA 2027)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from core.config import ENVIRONMENT_DIR
from core.models import AuditLogEntry, ReadOnlyPolicy


class ReadOnlyViolationError(PermissionError):
    """Raised when any component attempts a prohibited write or out-of-scope access."""


class TelemetryDataError(ValueError):
    """Raised when read telemetry is malformed or has an invalid data shape."""


PROHIBITED_VERBS = frozenset({
    "WRITE",
    "UPDATE",
    "DELETE",
    "INSERT",
    "DROP",
    "ALTER",
    "RESTART",
    "REDEPLOY",
    "DEPLOY",
    "PATCH",
    "MODIFY",
    "EXEC",
    "EXECUTE",
    "KILL",
    "CHMOD",
    "CHOWN",
    "REMEDIATE",
})


class ReadOnlyGuard:
    """Enforces strict read-only, path-sandboxed access to monitored environment files.

    The investigation engine and its tools must ONLY access monitored telemetry through
    this guard. It records every inspection in an in-memory audit log that is persisted
    to CoreFind's separate diagnostic database (never into the monitored environment).
    """

    def __init__(self, allowed_root: Path | None = None, incident_id: str = "SYSTEM") -> None:
        self.allowed_root = (allowed_root or ENVIRONMENT_DIR).resolve()
        self.incident_id = incident_id
        self.policy = ReadOnlyPolicy()
        self._audit_entries: list[AuditLogEntry] = []

    @property
    def audit_entries(self) -> list[AuditLogEntry]:
        return list(self._audit_entries)

    def _record(
        self,
        operation: str,
        target: str,
        action_type: str,
        allowed: bool,
        details: str = "",
    ) -> None:
        self._audit_entries.append(
            AuditLogEntry(
                incident_id=self.incident_id,
                operation=operation,
                target=target,
                action_type=action_type,
                allowed=allowed,
                details=details,
            )
        )

    def validate_operation(self, action_type: str, target: str = "") -> None:
        """Raise ReadOnlyViolationError if the requested action is not strictly read-only."""
        normalized = action_type.strip().upper()
        if normalized in PROHIBITED_VERBS or normalized != "READ":
            self._record(
                operation=normalized,
                target=target,
                action_type="BLOCKED",
                allowed=False,
                details="Blocked by Level 1 Read-Only Policy",
            )
            raise ReadOnlyViolationError(
                f"Operation '{normalized}' on '{target}' is forbidden in Level 1 READ-ONLY mode."
            )

    def _resolve_safe_path(self, relative_path: str | Path) -> Path:
        candidate = (self.allowed_root / relative_path).resolve()
        try:
            candidate.relative_to(self.allowed_root)
        except ValueError as exc:
            self._record(
                operation="BLOCKED_PATH_TRAVERSAL",
                target=str(relative_path),
                action_type="READ",
                allowed=False,
                details=f"Outside monitored root {self.allowed_root}",
            )
            raise ReadOnlyViolationError(
                f"Access denied: '{relative_path}' is outside the monitored environment directory."
            ) from exc
        return candidate

    def read_text(self, relative_path: str | Path, operation: str = "READ_FILE") -> str:
        """Safely read a UTF-8 text file inside the monitored environment root."""
        self.validate_operation("READ", str(relative_path))
        path = self._resolve_safe_path(relative_path)
        if not path.exists():
            self._record(
                operation=operation,
                target=str(relative_path),
                action_type="READ",
                allowed=True,
                details="File not present (recorded as missing evidence)",
            )
            return ""
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            self._record(
                operation=operation,
                target=str(relative_path),
                action_type="READ",
                allowed=True,
                details=f"Read failed: invalid UTF-8 ({exc.reason})",
            )
            raise TelemetryDataError(
                f"Telemetry source '{relative_path}' is not valid UTF-8: {exc.reason} at byte {exc.start}."
            ) from exc
        self._record(
            operation=operation,
            target=str(relative_path),
            action_type="READ",
            allowed=True,
            details=f"Read {len(content)} bytes (read-only)",
        )
        return content

    def read_json(self, relative_path: str | Path, operation: str = "READ_JSON") -> dict[str, Any] | list[Any]:
        """Safely read and parse a JSON file inside the monitored environment root."""
        raw = self.read_text(relative_path, operation=operation)
        if not raw.strip():
            return {}
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise TelemetryDataError(
                f"Telemetry source '{relative_path}' contains invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}."
            ) from exc
        if not isinstance(data, (dict, list)):
            raise TelemetryDataError(
                f"Telemetry source '{relative_path}' must contain a JSON object or array, not {type(data).__name__}."
            )
        return data

    def read_jsonl(self, relative_path: str | Path, operation: str = "READ_LOGS") -> list[dict[str, Any]]:
        """Safely read a JSONL log file inside the monitored environment root."""
        raw = self.read_text(relative_path, operation=operation)
        if not raw.strip():
            return []
        records: list[dict[str, Any]] = []
        for line_number, line in enumerate(raw.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError as exc:
                raise TelemetryDataError(
                    f"Telemetry source '{relative_path}' contains invalid JSON on line {line_number}: {exc.msg}."
                ) from exc
            if not isinstance(parsed, dict):
                raise TelemetryDataError(
                    f"Telemetry source '{relative_path}' line {line_number} must contain a JSON object."
                )
            records.append(parsed)
        return records

    def attempt_write(self, relative_path: str | Path, payload: Any = None) -> None:
        """Explicit guardrail stub verifying that writes are always rejected."""
        del payload
        self.validate_operation("WRITE", str(relative_path))
