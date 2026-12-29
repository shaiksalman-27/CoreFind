
from core.approval import (
    ApprovalRecord,
    get_approval_history,
    save_approval,
)


def test_approval_decision_is_persisted(tmp_path, monkeypatch):
    import core.approval as approval

    monkeypatch.setattr(
        approval,
        "APPROVAL_FILE",
        tmp_path / "approvals.json",
    )

    record = ApprovalRecord(
        plan_id="REM-TEST-001",
        incident_id="TEST-001",
        decision="APPROVED",
        reviewer="Test Reviewer",
        comments="Reviewed the proposal.",
    )

    save_approval(record)

    history = get_approval_history()

    assert len(history) == 1
    assert history[0].decision == "APPROVED"
    assert history[0].execution_status == "NOT_EXECUTED"


def test_multiple_decisions_are_preserved(tmp_path, monkeypatch):
    import core.approval as approval

    monkeypatch.setattr(
        approval,
        "APPROVAL_FILE",
        tmp_path / "approvals.json",
    )

    for decision in ["REJECTED", "CHANGES_REQUESTED"]:
        save_approval(
            ApprovalRecord(
                plan_id="REM-TEST-002",
                incident_id="TEST-002",
                decision=decision,
                reviewer="Test Reviewer",
            )
        )

    history = get_approval_history()

    assert len(history) == 2
    assert history[0].decision == "REJECTED"
    assert history[1].decision == "CHANGES_REQUESTED"


def test_approval_never_executes_remediation():
    record = ApprovalRecord(
        plan_id="REM-TEST-003",
        incident_id="TEST-003",
        decision="APPROVED",
        reviewer="Test Reviewer",
    )

    assert record.execution_status == "NOT_EXECUTED"
