"""Pydantic schemas for CoreFind telemetry, investigation steps, and reports."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


CURRENT_CONFIDENCE_FORMULA_VERSION = "corefind-heuristic-v2"
UNKNOWN_CONFIDENCE_FORMULA_VERSION = "LEGACY/UNKNOWN"


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class HealthStatus(str, Enum):
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


class IncidentStatus(str, Enum):
    DETECTED = "DETECTED"
    INVESTIGATING = "INVESTIGATING"
    DIAGNOSED = "DIAGNOSED"
    NO_ISSUE_CONFIRMED = "NO_ISSUE_CONFIRMED"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"


class ReadOnlyPolicy(BaseModel):
    read_only_mode: bool = True
    allowed_operations: list[str] = Field(
        default_factory=lambda: [
            "READ_LOGS",
            "READ_DB_HEALTH",
            "READ_API_METRICS",
            "READ_PIPELINE_HISTORY",
            "READ_CONFIGURATION",
            "READ_DEPENDENCIES",
            "READ_ALERTS",
        ]
    )
    prohibited_operations: list[str] = Field(
        default_factory=lambda: [
            "MODIFY_DATABASE",
            "MODIFY_FILES",
            "RESTART_SERVICE",
            "DEPLOY_CODE",
            "CHANGE_CONFIGURATION",
            "EXECUTE_REMEDIATION",
        ]
    )


class AbnormalSignal(BaseModel):
    signal_id: str
    timestamp: str
    component: str
    signal_type: str
    metric_or_code: str
    severity: Severity
    summary: str
    observed_value: str | float | int | None = None
    baseline_value: str | float | int | None = None
    data_source: str = "SIMULATED"


class EvidenceItem(BaseModel):
    evidence_id: str
    source_tool: str
    component: str
    timestamp: str
    evidence_type: str  # log, metric, db_health, pipeline, config, dependency
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
    signal_tags: list[str] = Field(default_factory=list)
    severity_hint: Severity = Severity.LOW
    is_anomalous: bool = False
    data_source: str = "SIMULATED"


class ToolCallStep(BaseModel):
    step_number: int
    phase: str
    tool_name: str
    purpose: str
    query_params: dict[str, Any] = Field(default_factory=dict)
    status: str = "COMPLETED"
    duration_ms: float = 0.0
    evidence_found: int = 0
    anomalies_found: int = 0
    summary: str = ""
    read_only_verified: bool = True
    timestamp: str = Field(default_factory=utc_now_iso)


class TimelineEvent(BaseModel):
    timestamp: str
    component: str
    event_type: str
    description: str
    severity: Severity = Severity.LOW
    evidence_ids: list[str] = Field(default_factory=list)


class ConfidenceBreakdown(BaseModel):
    total_score: float = Field(ge=0.0, le=100.0)
    raw_score: float = 0.0
    signal_strength_score: float = 0.0
    evidence_coverage_score: float = 0.0
    causal_precedence_score: float = 0.0
    dependency_fit_score: float = 0.0
    temporal_precedence_score: float = 0.0
    margin_score: float = 0.0
    contradiction_penalty: float = 0.0
    missing_evidence_penalty: float = 0.0
    missing_gap_count: int = 0
    scoring_method: str = UNKNOWN_CONFIDENCE_FORMULA_VERSION
    formula_explanation: str = ""
    scoring_formula_version: str = UNKNOWN_CONFIDENCE_FORMULA_VERSION


class HypothesisEvaluation(BaseModel):
    hypothesis_id: str
    title: str
    classification: str
    suspected_component: str
    description: str
    score: float = Field(ge=0.0, le=100.0)
    status: str  # PRIMARY_ROOT_CAUSE, ALTERNATIVE, WEAK, RULED_OUT
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    contradicting_evidence_ids: list[str] = Field(default_factory=list)
    supporting_reasons: list[str] = Field(default_factory=list)
    contradicting_reasons: list[str] = Field(default_factory=list)
    missing_checks: list[str] = Field(default_factory=list)
    causal_fit_score: float = 0.0
    temporal_precedence_note: str = ""


class RecommendedAction(BaseModel):
    priority: int
    action: str
    target_component: str
    rationale: str
    safety_note: str = "SUGGESTION ONLY — Requires human approval. Not executed by CoreFind."


class InvestigationReport(BaseModel):
    incident_id: str
    generated_at: str = Field(default_factory=utc_now_iso)
    incident_summary: str
    initial_abnormal_signal: AbnormalSignal
    classification: str
    severity: Severity
    status: IncidentStatus
    affected_components: list[str]
    primary_component: str
    investigation_steps: list[ToolCallStep]
    evidence_collected: list[EvidenceItem]
    incident_timeline: list[TimelineEvent]
    evaluated_hypotheses: list[HypothesisEvaluation]
    root_cause: str
    causal_explanation: str
    confidence_score: float = Field(ge=0.0, le=100.0)
    confidence_breakdown: ConfidenceBreakdown
    missing_evidence: list[str]
    uncertainty_notes: list[str]
    recommended_actions: list[RecommendedAction]
    reasoning_engine: str  # "Local Deterministic Engine (Fallback)" or "Gemini AI + Evidence Verifier (...)"
    read_only_policy: ReadOnlyPolicy = Field(default_factory=ReadOnlyPolicy)
    data_source_label: str = "SIMULATED"
    scenario_label: str | None = None
    audit_event_count: int = 0
    grounding_warnings: list[str] = Field(default_factory=list)


class AuditLogEntry(BaseModel):
    timestamp: str = Field(default_factory=utc_now_iso)
    incident_id: str
    operation: str
    target: str
    action_type: str = "READ"
    allowed: bool = True
    details: str = ""
