
"""CoreFind Level 2 human approval records.

Approval decisions are recorded only.
They never execute remediation plans.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field


APPROVAL_FILE = Path(__file__).resolve().parent.parent / "data" / "remediation_approvals.json"


class ApprovalRecord(BaseModel):
    plan_id: str
    incident_id: str
    decision: Literal["APPROVED", "REJECTED", "CHANGES_REQUESTED"]
    reviewer: str = Field(min_length=1)
    comments: str = ""
    decided_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    execution_status: str = "NOT_EXECUTED"


def save_approval(record: ApprovalRecord) -> None:
    """Persist an approval decision without executing the proposal."""
    APPROVAL_FILE.parent.mkdir(parents=True, exist_ok=True)

    records = get_approval_history()
    records.append(record)

    temporary_file = APPROVAL_FILE.with_suffix(".tmp")

    temporary_file.write_text(
        json.dumps([item.model_dump() for item in records], indent=2),
        encoding="utf-8",
    )

    os.replace(temporary_file, APPROVAL_FILE)


def get_approval_history() -> list[ApprovalRecord]:
    """Return previously recorded approval decisions."""
    if not APPROVAL_FILE.exists():
        return []

    try:
        data = json.loads(APPROVAL_FILE.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            return []
        return [ApprovalRecord.model_validate(item) for item in data]
    except (OSError, ValueError):
        raise ValueError("Approval history is unreadable. Original file preserved.")
