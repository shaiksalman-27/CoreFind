# CoreFind — Sample Inputs and Outputs

**Hackathon:** SHAASTRA 2027 — Self-Healing Platform Level 2  
**Team:** DEVILS

## 1. Sample Input: Schema Mismatch Incident

Scenario identifier:

`schema_mismatch`

Example simulated error:

`UndefinedColumn: column orders.total_amount does not exist`

The application expects schema version `2026.12.01`, but the required column is unavailable.

## 2. Sample Investigation Output

CoreFind investigates the simulated incident and identifies:

- Probable root cause: Breaking database schema migration mismatch.
- Target component: Database.
- Supporting evidence: EV-009, EV-010, EV-013 and EV-014.
- Diagnosis confidence: 79.1% in the recorded example.

The confidence value is an output of the project's heuristic investigation process, not a guarantee.

## 3. Sample Remediation Output

**Proposed change:**

Prepare a backward-compatible database schema migration or update affected application and pipeline consumers.

**Risk classification:** HIGH

**Affected components:**

- API service
- Application service
- Database
- Pipeline

**Prerequisites:**

- Review supporting evidence.
- Confirm component ownership.
- Prepare backup and recovery arrangements.

**Validation:**

- Compare the expected and actual schema.
- Test the migration in a non-production environment.
- Verify affected consumers.
- Check compatibility and data integrity.

**Rollback:**

- Use a reviewed migration rollback procedure.
- Restore the previous compatible application version if needed.
- Verify schema and data integrity.

## 4. Sample Human Approval Output

Example approval record:

- Decision: APPROVED
- Reviewer: salman
- Comments: Level 2 approval package test.
- Execution status: NOT_EXECUTED

Approval records a human decision. It does not execute the remediation.

## 5. Exported Outputs

CoreFind provides two downloadable formats:

1. **JSON approval package:** Contains the remediation plan, approval history and execution-safety fields.
2. **Markdown approval report:** Presents the incident, proposed change, risks, validation, rollback and human approval history.

## 6. Execution Safety

The sample demonstrates the complete recommendation and approval-recording workflow.

`automatic_execution: false`

`execution_status: NOT_EXECUTED`

No automatic remediation is performed.