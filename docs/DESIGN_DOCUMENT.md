# CoreFind — Level 2 Design Document

**Hackathon:** SHAASTRA 2027 — Self-Healing Platform  
**Team:** DEVILS  
**Team Lead:** Shaik Salman  
**Project:** CoreFind

## 1. Problem Statement

Modern software systems generate logs, telemetry and error signals when failures occur. Identifying the underlying cause requires engineers to investigate multiple signals and affected components.

CoreFind is designed to assist this process by investigating simulated incidents, identifying probable root causes and preparing evidence-backed remediation proposals for human review.

## 2. System Architecture

CoreFind uses a modular Python architecture with a Streamlit interface.

Main components:

- **Simulator:** Provides synthetic healthy and failure scenarios.
- **Investigation Engine:** Observes signals, detects anomalies, investigates evidence and produces a diagnosis.
- **Evidence and Reporting:** Records investigation findings, supporting evidence and confidence information.
- **Remediation Engine:** Generates a proposed corrective action based on the diagnosed incident.
- **Approval Centre:** Allows a human reviewer to approve, reject or request changes to a proposal.
- **Export Module:** Produces JSON and Markdown approval packages.

## 3. Investigation and Remediation Workflow

The system follows this workflow:

1. Observe simulated system telemetry.
2. Detect abnormal signals.
3. Investigate relevant evidence.
4. Diagnose the probable root cause.
5. Generate a remediation proposal.
6. Present the proposal, risk and affected components.
7. Collect a human approval decision.
8. Export the approval package and report.

## 4. Remediation Proposal

The remediation engine generates a structured plan containing:

- Incident and plan identifiers.
- Diagnosed root cause and target component.
- Proposed change and rationale.
- Expected outcome.
- Risk classification and risk details.
- Affected components.
- Prerequisites.
- Validation steps.
- Rollback plan.
- Human approval requirement.

The current remediation recommendations and risk classification use rule-based heuristics. They are recommendations, not guaranteed fixes.

## 5. Human-in-the-Loop Approval

The Approval Centre supports three decisions:

- APPROVED
- REJECTED
- CHANGES_REQUESTED

The reviewer can enter their name and comments. Decisions are recorded in local JSON approval history.

Approval records document human decisions only. They do not execute the proposed change.

## 6. Safety and Execution Boundaries

CoreFind is designed as a controlled demonstration using synthetic incident scenarios.

- No automatic remediation is performed.
- No proposed code or infrastructure change is executed.
- Human approval is required before any hypothetical future execution.
- Validation and rollback steps are provided for reviewer consideration.
- Investigation and approval records are maintained separately.

## 7. Testing

The project includes automated tests for investigation, remediation planning and approval persistence.

Latest local verification:

- Python compilation: Passed.
- Automated test suite: 61 passed.

These results represent the current local test run.

## 8. Limitations and Future Improvements

Current remediation plans are generated using classification-based rules and heuristic risk scoring. They do not yet validate a proposed fix against a real production environment.

Future improvements could include deeper evidence-to-remediation mapping, integration with controlled staging validation, more advanced risk analysis and additional approval controls.

**Conclusion:** CoreFind Level 2 extends read-only incident investigation with structured remediation intelligence, human approval recording and exportable approval packages, while keeping execution disabled.