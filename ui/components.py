"""Reusable Streamlit rendering helpers for CoreFind reports and KPIs."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from core.models import InvestigationReport
from core.reporting import report_to_markdown
from ui.charts import build_confidence_breakdown_figure, build_hypothesis_scores_figure


def kpi_card(label: str, value: str | int, note: str = "", variant: str = "") -> None:
    cls = f"cf-kpi {variant}".strip()
    st.markdown(
        f"""
        <div class="{cls}">
            <div class="cf-kpi-label">{label}</div>
            <div class="cf-kpi-value">{value}</div>
            <div class="cf-kpi-note">{note}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def severity_badge_html(severity: str) -> str:
    s = severity.upper()
    cls = {
        "CRITICAL": "cf-badge-red",
        "HIGH": "cf-badge-amber",
        "MEDIUM": "cf-badge-blue",
        "LOW": "cf-badge-emerald",
    }.get(s, "cf-badge-blue")
    return f'<span class="cf-badge {cls}">{s}</span>'


def render_full_report(report: InvestigationReport, key_prefix: str = "rep") -> None:
    """Render the complete 15-section CoreFind Investigation Report."""
    # Top headline box
    st.markdown(
        f"""
        <div class="cf-root-box">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
                <div>
                    <span class="cf-badge cf-badge-emerald">READ-ONLY VERIFIED</span>
                    <span class="cf-badge cf-badge-blue">{report.data_source_label}</span>
                    {severity_badge_html(report.severity.value)}
                </div>
                <div class="cf-mono" style="color:#8FA89E;font-size:0.8rem;">{report.incident_id} · {report.generated_at}</div>
            </div>
            <h3 style="margin:10px 0 4px 0;color:#F0FDF4;">{report.classification}</h3>
            <div style="color:#C9E5D8;font-size:0.93rem;line-height:1.5;">{report.root_cause}</div>
            <div style="margin-top:10px;font-size:0.8rem;color:#8FA89E;">
                <b>Reasoning Engine:</b> {report.reasoning_engine} &nbsp;|&nbsp;
                <b>Primary Component:</b> <code>{report.primary_component}</code> &nbsp;|&nbsp;
                <b>Confidence:</b> <span style="color:#34D399;font-weight:700;">{report.confidence_score:.1f}%</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if report.grounding_warnings:
        for w in report.grounding_warnings:
            st.warning(f"Notice: {w}")

    # Export row
    c_dl1, c_dl2, _ = st.columns([1.2, 1.2, 3.6])
    with c_dl1:
        st.download_button(
            "Download Markdown Report",
            data=report_to_markdown(report),
            file_name=f"{report.incident_id}.md",
            mime="text/markdown",
            key=f"{key_prefix}_dl_md_{report.incident_id}",
            width="stretch",
        )
    with c_dl2:
        st.download_button(
            "Download JSON Report",
            data=report.model_dump_json(indent=2),
            file_name=f"{report.incident_id}.json",
            mime="application/json",
            key=f"{key_prefix}_dl_json_{report.incident_id}",
            width="stretch",
        )

    tabs = st.tabs([
        "Summary & Root Cause",
        "Hypotheses & Confidence",
        "Investigation Steps",
        "Evidence & Timeline",
        "Missing Evidence & Actions",
    ])

    with tabs[0]:
        col_a, col_b = st.columns(2)
        with col_a:
            st.markdown("#### Incident Summary")
            st.write(report.incident_summary)
            st.markdown("#### Causal Explanation")
            st.info(report.causal_explanation)
            st.markdown("#### Affected Components")
            st.write(", ".join(f"`{c}`" for c in report.affected_components))
        with col_b:
            sig = report.initial_abnormal_signal
            st.markdown("#### Initial Abnormal Signal")
            st.markdown(
                f"""
                <div class="cf-card">
                    <div><b>Signal ID:</b> <span class="cf-mono">{sig.signal_id}</span></div>
                    <div><b>Component:</b> <code>{sig.component}</code></div>
                    <div><b>Type / Metric:</b> <code>{sig.signal_type}</code> / <code>{sig.metric_or_code}</code></div>
                    <div><b>Observed vs Baseline:</b> {sig.observed_value} vs {sig.baseline_value}</div>
                    <div><b>Timestamp:</b> <span class="cf-mono">{sig.timestamp}</span></div>
                    <div style="margin-top:6px;color:#C9E5D8;">{sig.summary}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.markdown("#### Read-Only Security Guarantee")
            st.success(
                f"Verified: **{report.audit_event_count}** strictly read-only inspection calls executed. "
                "Zero writes, restarts, or configuration changes were performed."
            )

    with tabs[1]:
        ch1, ch2 = st.columns([1.25, 1])
        with ch1:
            st.plotly_chart(build_hypothesis_scores_figure(report.evaluated_hypotheses), width="stretch", key=f"{key_prefix}_hyp_chart_{report.incident_id}")
        with ch2:
            st.plotly_chart(build_confidence_breakdown_figure(report.confidence_breakdown), width="stretch", key=f"{key_prefix}_conf_chart_{report.incident_id}")
        st.caption(
            f"**Formula version:** `{report.confidence_breakdown.scoring_formula_version}` · "
            f"**Method:** {report.confidence_breakdown.scoring_method}"
        )
        st.caption(f"**Formula:** {report.confidence_breakdown.formula_explanation}")

        for idx, h in enumerate(report.evaluated_hypotheses, start=1):
            label = f"#{idx} · {h.title} — {h.score:.1f}/100 [{h.status}]"
            with st.expander(label, expanded=(idx == 1)):
                st.write(h.description)
                st.markdown(f"- **Suspected Component:** `{h.suspected_component}` &nbsp;|&nbsp; **Causal Fit:** `{h.causal_fit_score:.0f}%`")
                st.markdown(f"- **Temporal Note:** {h.temporal_precedence_note}")
                sc1, sc2 = st.columns(2)
                with sc1:
                    st.markdown(f"**Supporting Evidence ({len(h.supporting_evidence_ids)})**")
                    if h.supporting_reasons:
                        for r in h.supporting_reasons:
                            st.markdown(f"- ✅ {r}")
                    else:
                        st.caption("No direct supporting evidence.")
                with sc2:
                    st.markdown(f"**Contradicting Evidence ({len(h.contradicting_evidence_ids)})**")
                    if h.contradicting_reasons:
                        for r in h.contradicting_reasons:
                            st.markdown(f"- ❌ {r}")
                    else:
                        st.caption("No contradicting evidence found.")

    with tabs[2]:
        step_rows = [
            {
                "#": s.step_number,
                "Phase": s.phase,
                "Tool": s.tool_name,
                "Evidence": s.evidence_found,
                "Anomalies": s.anomalies_found,
                "Duration (ms)": s.duration_ms,
                "Read-Only": "YES" if s.read_only_verified else "NO",
                "Summary": s.summary,
            }
            for s in report.investigation_steps
        ]
        st.dataframe(pd.DataFrame(step_rows), width="stretch", hide_index=True)

    with tabs[3]:
        st.markdown("#### Incident Timeline")
        if report.incident_timeline:
            tl_rows = [
                {
                    "Timestamp": ev.timestamp,
                    "Component": ev.component,
                    "Type": ev.event_type,
                    "Severity": ev.severity.value,
                    "Evidence IDs": ", ".join(ev.evidence_ids),
                    "Description": ev.description,
                }
                for ev in report.incident_timeline
            ]
            st.dataframe(pd.DataFrame(tl_rows), width="stretch", hide_index=True)
        else:
            st.caption("No timeline events recorded.")

        st.markdown("#### Evidence Registry (SIMULATED — Grounding Source of Truth)")
        only_anom = st.checkbox("Show anomalous evidence only", value=False, key=f"{key_prefix}_only_anom_{report.incident_id}")
        ev_filtered = [e for e in report.evidence_collected if (not only_anom or e.is_anomalous)]
        ev_rows = [
            {
                "ID": e.evidence_id,
                "Tool": e.source_tool,
                "Component": e.component,
                "Type": e.evidence_type,
                "Flag": "ANOMALY" if e.is_anomalous else "BASELINE",
                "Timestamp": e.timestamp,
                "Tags": ", ".join(e.signal_tags),
                "Summary": e.summary,
            }
            for e in ev_filtered
        ]
        st.dataframe(pd.DataFrame(ev_rows), width="stretch", hide_index=True)

    with tabs[4]:
        c_m1, c_m2 = st.columns(2)
        with c_m1:
            st.markdown("#### Missing Evidence")
            for m in report.missing_evidence:
                st.markdown(f"- ⚠️ {m}")
            st.markdown("#### Uncertainty Notes")
            for u in report.uncertainty_notes:
                st.markdown(f"- ℹ️ {u}")
        with c_m2:
            st.markdown("#### Recommended Corrective Actions (Suggestions Only)")
            for act in report.recommended_actions:
                st.markdown(
                    f"""
                    <div class="cf-card">
                        <div class="cf-card-title">P{act.priority} · <code>{act.target_component}</code></div>
                        <div style="font-size:0.89rem;color:#E6F4EE;">{act.action}</div>
                        <div style="font-size:0.79rem;color:#8FA89E;margin-top:4px;"><b>Why:</b> {act.rationale}</div>
                        <div style="font-size:0.72rem;color:#FBBF24;margin-top:5px;">🛡️ {act.safety_note}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
