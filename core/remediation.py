
"""CoreFind Level 2 remediation planning.

Generates evidence-grounded remediation proposals.
Never executes or applies operational changes.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class RemediationPlan(BaseModel):
    plan_id: str
    incident_id: str
    root_cause: str
    target_component: str
    proposed_change: str
    rationale: str
    expected_outcome: str
    risk_level: str
    risk_details: list[str] = Field(default_factory=list)
    affected_components: list[str] = Field(default_factory=list)
    prerequisites: list[str] = Field(default_factory=list)
    validation_steps: list[str] = Field(default_factory=list)
    rollback_plan: list[str] = Field(default_factory=list)
    requires_human_approval: bool = True
    execution_status: str = "NOT_EXECUTED"


def _classify_risk(severity: str, confidence: float) -> str:
    """Conservatively classify proposal risk."""
    if severity == "CRITICAL" or confidence < 50:
        return "HIGH"
    if severity == "HIGH" or confidence < 75:
        return "MEDIUM"
    return "LOW"


def generate_remediation_plan(report: Any) -> RemediationPlan:
    """Generate a remediation proposal from an investigation report."""

    classification = str(report.classification).lower()
    component = report.primary_component
    severity = str(report.severity.value if hasattr(report.severity, "value")
                   else report.severity)
    confidence = float(report.confidence_score)

    if "database" in classification or "connection" in classification:
        proposed_change = (
            "Review database connection-pool limits, connection lifecycle, "
            "and application connection reuse. Propose a controlled configuration "
            "change only after capacity analysis."
        )
        rationale = "Investigate evidence of database connection exhaustion."
        validation = [
            "Review database connection utilization.",
            "Run controlled connection-load tests.",
            "Verify application error rate and query latency.",
            "Confirm no connection leaks remain."
        ]
        rollback = [
            "Restore the previously approved connection-pool configuration.",
            "Verify database connectivity and application health."
        ]

    elif "api" in classification or "response delay" in classification:
        proposed_change = (
            "Review slow API dependencies, request timeouts, and service "
            "resource utilization. Propose targeted performance tuning."
        )
        rationale = "Address the observed API latency using collected metrics."
        validation = [
            "Run representative API requests.",
            "Compare response latency against baseline.",
            "Check timeout and error rates."
        ]
        rollback = [
            "Restore the previous approved API configuration.",
            "Recheck latency and error rates."
        ]

    elif "pipeline" in classification:
        proposed_change = (
            "Review failed pipeline stages, input integrity, dependency "
            "availability, and retry configuration."
        )
        rationale = "Address the pipeline failure identified by investigation."
        validation = [
            "Validate input data and dependencies.",
            "Run a controlled pipeline test.",
            "Verify output integrity and completion status."
        ]
        rollback = [
            "Restore the previous pipeline configuration.",
            "Preserve failed-run evidence for further investigation."
        ]

    elif "schema" in classification:
        proposed_change = (
            "Prepare a backward-compatible database schema migration or "
            "update affected application and pipeline consumers."
        )
        rationale = "Resolve the detected schema compatibility mismatch."
        validation = [
            "Compare expected and actual schema definitions.",
            "Test migration against a non-production copy.",
            "Verify all affected consumers.",
            "Run compatibility and data-integrity checks."
        ]
        rollback = [
            "Use the reviewed migration rollback procedure.",
            "Restore the previous compatible application version if necessary.",
            "Verify schema and data integrity."
        ]

    elif "authentication" in classification or "permission" in classification:
        proposed_change = (
            "Review identity configuration, access policies, and required "
            "service permissions. Propose least-privilege corrections."
        )
        rationale = "Address the authentication or permission failure."
        validation = [
            "Verify the affected identity and access policy.",
            "Test authorized access.",
            "Confirm unauthorized access remains blocked."
        ]
        rollback = [
            "Restore the previous approved access-policy version.",
            "Verify authorized service access."
        ]

    else:
        proposed_change = (
            "Insufficient diagnosis for a safe corrective proposal. "
            "Collect additional evidence before proposing changes."
        )
        rationale = "The incident classification is not sufficiently specific."
        validation = [
            "Collect additional diagnostic evidence.",
            "Re-run the investigation."
        ]
        rollback = [
            "No operational change has been proposed or applied."
        ]

    risk = _classify_risk(severity, confidence)

    return RemediationPlan(
        plan_id=f"REM-{report.incident_id}",
        incident_id=report.incident_id,
        root_cause=report.root_cause,
        target_component=component,
        proposed_change=proposed_change,
        rationale=rationale,
        expected_outcome=(
            "Reduce the identified failure and restore expected component health."
        ),
        risk_level=risk,
        risk_details=[
            "Proposed changes may affect dependent components.",
            "Validate in a non-production environment before deployment.",
            "Human review is required before any operational change."
        ],
        affected_components=list(report.affected_components),
        prerequisites=[
            "Review supporting investigation evidence.",
            "Confirm configuration and deployment ownership.",
            "Prepare a verified backup or recovery point where applicable."
        ],
        validation_steps=validation,
        rollback_plan=rollback
    )
