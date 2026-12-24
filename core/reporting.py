"""Report export formatters (Markdown and JSON) for CoreFind."""

from __future__ import annotations

from core.models import InvestigationReport


def report_to_markdown(report: InvestigationReport) -> str:
    """Render a full 15-section structured Markdown investigation report."""
    lines: list[str] = [
        f"# CoreFind Investigation Report — `{report.incident_id}`",
        "",
        f"> **Mode:** Level 1 READ-ONLY (No automated remediation executed)  ",
        f"> **Data Source:** `{report.data_source_label}`  ",
        f"> **Reasoning Engine:** {report.reasoning_engine}  ",
        f"> **Generated At:** {report.generated_at}",
        "",
        "## 1. Incident Summary",
        report.incident_summary,
        "",
        "## 2. Classification & Severity",
        f"- **Classification:** {report.classification}",
        f"- **Severity:** {report.severity.value}",
        f"- **Status:** {report.status.value}",
        f"- **Primary Component:** `{report.primary_component}`",
        f"- **Confidence Score:** **{report.confidence_score:.1f}%**",
        "",
        "## 3. Initial Abnormal Signal",
        f"- **Signal ID:** `{report.initial_abnormal_signal.signal_id}`",
        f"- **Component:** `{report.initial_abnormal_signal.component}`",
        f"- **Metric/Code:** `{report.initial_abnormal_signal.metric_or_code}`",
        f"- **Observed vs Baseline:** {report.initial_abnormal_signal.observed_value} vs {report.initial_abnormal_signal.baseline_value}",
        f"- **Summary:** {report.initial_abnormal_signal.summary}",
        "",
        "## 4. Affected Components",
        ", ".join(f"`{c}`" for c in report.affected_components),
        "",
        "## 5. Investigation Steps (Read-Only Tool Trace)",
        "| # | Phase | Tool | Evidence | Anomalies | Duration (ms) | Read-Only |",
        "|---|---|---|---|---|---|---|",
    ]
    for s in report.investigation_steps:
        lines.append(
            f"| {s.step_number} | {s.phase} | `{s.tool_name}` | {s.evidence_found} | {s.anomalies_found} | {s.duration_ms:.1f} | {'YES' if s.read_only_verified else 'NO'} |"
        )

    lines.extend(["", "## 6. Root Cause", report.root_cause, ""])
    lines.extend(["## 7. Causal Explanation", report.causal_explanation, ""])
    lines.extend([
        "## 8. Confidence Score Breakdown",
        f"- **Formula Version:** `{report.confidence_breakdown.scoring_formula_version}`",
        f"- **Method:** {report.confidence_breakdown.scoring_method}",
        f"- **Formula:** {report.confidence_breakdown.formula_explanation}",
        "",
        "## 9. Evaluated Hypotheses",
        "| Rank | Hypothesis | Component | Score | Status | Supporting IDs | Contradicting IDs |",
        "|---|---|---|---|---|---|---|",
    ])
    for i, h in enumerate(report.evaluated_hypotheses, start=1):
        lines.append(
            f"| {i} | {h.title} | `{h.suspected_component}` | {h.score:.1f} | {h.status} | "
            f"{', '.join(h.supporting_evidence_ids[:6]) or '—'} | {', '.join(h.contradicting_evidence_ids[:4]) or '—'} |"
        )

    lines.extend(["", "## 10. Incident Timeline"])
    for ev in report.incident_timeline:
        lines.append(f"- **{ev.timestamp}** `{ev.component}` [{ev.event_type}]: {ev.description} *(refs: {', '.join(ev.evidence_ids)})*")

    lines.extend(["", "## 11. Collected Evidence Ledger (SIMULATED)"])
    for item in report.evidence_collected:
        flag = "ANOMALY" if item.is_anomalous else "BASELINE"
        lines.append(f"- **`{item.evidence_id}`** [{flag}] (`{item.source_tool}` / `{item.component}`): {item.summary}")

    lines.extend(["", "## 12. Missing Evidence & Uncertainty"])
    for m in report.missing_evidence:
        lines.append(f"- Missing: {m}")
    for u in report.uncertainty_notes:
        lines.append(f"- Uncertainty: {u}")

    lines.extend(["", "## 13. Recommended Corrective Actions (Suggestions Only)"])
    for act in report.recommended_actions:
        lines.append(f"{act.priority}. **[{act.target_component}]** {act.action}  \n   *Rationale:* {act.rationale}  \n   *{act.safety_note}*")

    if report.grounding_warnings:
        lines.extend(["", "## 14. Grounding / Fallback Notices"])
        for w in report.grounding_warnings:
            lines.append(f"- {w}")

    lines.extend([
        "",
        "## 15. Read-Only Compliance Statement",
        f"This investigation executed **{report.audit_event_count}** read-only audit event(s). "
        "Zero writes, restarts, deployments, or configuration mutations were performed on monitored systems.",
    ])
    return "\n".join(lines) + "\n"
