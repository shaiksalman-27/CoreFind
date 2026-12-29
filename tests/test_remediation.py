
from types import SimpleNamespace

import pytest

from core.remediation import generate_remediation_plan


def make_report(classification, severity="HIGH", confidence=85):
    return SimpleNamespace(
        incident_id="TEST-001",
        classification=classification,
        severity=severity,
        confidence_score=confidence,
        primary_component="app_service",
        root_cause="Test root cause supported by evidence.",
        affected_components=["app_service", "database"],
    )


@pytest.mark.parametrize(
    "classification,expected",
    [
        ("Database Connection Failure", "connection-pool"),
        ("API Response Delay", "API"),
        ("Data Pipeline Failure", "pipeline"),
        ("Schema Mismatch", "schema"),
        ("Authentication / Permission Failure", "identity"),
    ],
)
def test_generates_classification_specific_plan(classification, expected):
    plan = generate_remediation_plan(make_report(classification))

    assert expected.lower() in plan.proposed_change.lower()
    assert plan.requires_human_approval is True
    assert plan.execution_status == "NOT_EXECUTED"
    assert plan.incident_id == "TEST-001"


def test_plan_contains_validation_and_rollback():
    plan = generate_remediation_plan(
        make_report("Database Connection Failure")
    )

    assert len(plan.validation_steps) > 0
    assert len(plan.rollback_plan) > 0
    assert len(plan.prerequisites) > 0


def test_low_confidence_is_high_risk():
    plan = generate_remediation_plan(
        make_report("Database Connection Failure", confidence=40)
    )

    assert plan.risk_level == "HIGH"


def test_unknown_classification_does_not_invent_a_fix():
    plan = generate_remediation_plan(
        make_report("Unknown Incident Type")
    )

    assert "Insufficient diagnosis" in plan.proposed_change
    assert plan.execution_status == "NOT_EXECUTED"
