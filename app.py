"""CoreFind — AI-Powered Incident Intelligence Platform (Streamlit Dashboard).

SHAASTRA 2027 Self-Healing Platform Hackathon — Level 1 (STRICTLY READ-ONLY).
"""

from __future__ import annotations

import json
import time
import pandas as pd
import streamlit as st

from core.config import (
    APP_NAME,
    APP_TAGLINE,
    COMPONENT_DISPLAY_NAMES,
    ENVIRONMENT_DIR,
    HACKATHON_LABEL,
)
from core.engine import (
    InvestigationEngine,
    detect_active_signals,
    get_environment_health_snapshot,
)
from core.gemini_provider import get_ai_status
from core.remediation import generate_remediation_plan
from core.approval import ApprovalRecord, save_approval, get_approval_history
from core.security import ReadOnlyGuard, ReadOnlyViolationError, TelemetryDataError
from core.storage import IncidentStore
from simulator.scenario_engine import SCENARIOS, deploy_scenario, ensure_environment_initialized
from ui.charts import (
    build_api_latency_figure,
    build_dependency_graph_figure,
    build_distribution_donut,
)
from ui.components import kpi_card, render_full_report, severity_badge_html
from ui.theme import DARK_EMERALD_CSS

st.set_page_config(
    page_title=f"{APP_NAME} · {APP_TAGLINE}",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(DARK_EMERALD_CSS, unsafe_allow_html=True)

# Initialize baseline simulated environment & CoreFind SQLite history store
ensure_environment_initialized()
store = IncidentStore()

if "active_report_id" not in st.session_state:
    st.session_state["active_report_id"] = None
if "last_simulated_scenario" not in st.session_state:
    st.session_state["last_simulated_scenario"] = "healthy"
if "investigation_status" not in st.session_state:
    st.session_state["investigation_status"] = "IDLE"


def _render_sidebar() -> str:
    ai_status = get_ai_status()
    stats = store.get_summary_stats()
    alert_feed_error: str | None = None
    try:
        active_alerts = detect_active_signals()
    except TelemetryDataError as exc:
        active_alerts = []
        alert_feed_error = str(exc)
    investigation_status = st.session_state["investigation_status"]
    investigation_status_color = (
        "#F59E0B" if investigation_status == "INSUFFICIENT_DATA" else "#34D399"
    )

    with st.sidebar:
        if alert_feed_error:
            st.warning(f"Alert feed unavailable: {alert_feed_error}")
        st.markdown(
            f"""
            <div style="padding:8px 4px 14px 4px;">
                <div style="font-size:1.45rem;font-weight:800;color:#F0FDF4;letter-spacing:-0.02em;">
                    <span style="color:#10B981;">◈</span> {APP_NAME}
                </div>
                <div style="font-size:0.78rem;color:#8FA89E;margin-top:2px;">{APP_TAGLINE}</div>
                <div style="margin-top:10px;display:flex;flex-wrap:wrap;gap:6px;">
                    <span class="cf-badge cf-badge-emerald">LEVEL 1 · READ-ONLY</span>
                    <span class="cf-badge cf-badge-blue">SIMULATED DATA</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        page = st.radio(
            "Navigation",
            [
                "Overview Dashboard",
                "Live Demo Console",
                "Incident History",
                "Evidence & Security Audit",
                "Settings & Compliance",
            ],
            label_visibility="collapsed",
        )

        st.markdown("---")
        st.markdown("**Runtime Status**")
        st.markdown(
            f"""
            <div class="cf-card" style="padding:11px 12px;font-size:0.79rem;">
                <div><b>Active Alerts:</b> <span style="color:{'#EF4444' if active_alerts else '#34D399'};font-weight:700;">{len(active_alerts)}</span></div>
                <div style="margin-top:4px;"><b>Investigation:</b> <span class="cf-mono" style="color:{investigation_status_color};">{investigation_status}</span></div>
                <div style="margin-top:4px;"><b>Stored Reports:</b> {stats['total_incidents']}</div>
                <div style="margin-top:4px;"><b>AI Reasoning:</b><br><span style="color:#C9E5D8;">{ai_status['mode_label']}</span></div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown(
            """
            <div style="font-size:0.72rem;color:#6B8B80;line-height:1.4;margin-top:8px;">
                <b>SHAASTRA 2027 Compliance:</b><br>
                CoreFind never modifies, repairs, restarts, or deploys monitored systems. All telemetry is simulated.
            </div>
            """,
            unsafe_allow_html=True,
        )
    return page


def _render_hero(title: str, subtitle: str) -> None:
    ai_status = get_ai_status()
    st.markdown(
        f"""
        <div class="cf-hero">
            <div class="cf-hero-title">{title}</div>
            <div class="cf-hero-sub">{subtitle}</div>
            <div class="cf-badges">
                <span class="cf-badge cf-badge-emerald">🛡️ Read-Only Investigation Agent</span>
                <span class="cf-badge cf-badge-blue">🧪 Simulated Environment</span>
                <span class="cf-badge cf-badge-amber">{HACKATHON_LABEL}</span>
                <span class="cf-badge cf-badge-emerald">AI: {'Gemini Active' if ai_status['gemini_configured'] else 'Local Fallback Ready'}</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def page_overview() -> None:
    _render_hero(
        "CoreFind Command Center",
        "Real-time read-only incident detection, dependency topology, evidence collection, and root cause intelligence.",
    )

    stats = store.get_summary_stats()
    env = get_environment_health_snapshot()
    alerts = env["active_alerts"]
    if env.get("missing_signals"):
        with st.expander("Telemetry gaps in health snapshot"):
            for gap in env["missing_signals"]:
                st.warning(gap)

    # KPI Row
    k1, k2, k3, k4, k5 = st.columns(5)
    with k1:
        kpi_card("Total Incidents", stats["total_incidents"], "Saved in local SQLite history")
    with k2:
        kpi_card("Critical Incidents", stats["critical_incidents"], f"{stats['high_incidents']} high severity", variant="critical")
    with k3:
        kpi_card("Resolved Diagnoses", stats["resolved_diagnoses"], "Evidence-backed root causes")
    with k4:
        kpi_card("Avg Confidence", f"{stats['avg_confidence']:.1f}%", "Transparent formula score", variant="blue")
    with k5:
        inv_state = "ALERT" if alerts else investigation_status
        kpi_card(
            "Investigation Status",
            inv_state,
            f"{len(alerts)} active signal(s) in queue",
            variant="amber" if alerts or investigation_status == "INSUFFICIENT_DATA" else "",
        )

    st.markdown("<div style='height:14px;'></div>", unsafe_allow_html=True)

    # Active alert banner
    if alerts:
        a = alerts[0]
        st.markdown(
            f"""
            <div class="cf-card" style="border-left:4px solid #EF4444;background:rgba(239,68,68,0.08);">
                <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
                    <div>
                        <span class="cf-badge cf-badge-red">ACTIVE ABNORMAL SIGNAL</span>
                        <strong style="margin-left:8px;color:#FEF2F2;">{a.get('metric_or_code')} on <code>{a.get('component')}</code></strong>
                    </div>
                    <span class="cf-mono" style="color:#FCA5A5;font-size:0.78rem;">{a.get('signal_id')} · {a.get('timestamp')}</span>
                </div>
                <div style="margin-top:6px;color:#FEE2E2;font-size:0.9rem;">{a.get('summary')}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # System Health & Topology
    c_left, c_right = st.columns([1.1, 1.3])
    with c_left:
        st.markdown("#### System Health Overview (SIMULATED)")
        for cid, status in env["components"].items():
            dot_cls = {
                "HEALTHY": "cf-dot-healthy",
                "DEGRADED": "cf-dot-degraded",
                "CRITICAL": "cf-dot-critical",
            }.get(status, "cf-dot-unknown")
            errs = env["error_counts"].get(cid, 0)
            st.markdown(
                f"""
                <div class="cf-health-row">
                    <div>
                        <span class="cf-dot {dot_cls}"></span>
                        <strong style="color:#E6F4EE;">{COMPONENT_DISPLAY_NAMES.get(cid, cid)}</strong>
                        <span class="cf-mono" style="color:#6B8B80;font-size:0.76rem;margin-left:6px;">{cid}</span>
                    </div>
                    <div style="font-size:0.8rem;color:#8FA89E;">
                        {errs} error log(s) &nbsp;|&nbsp;
                        <strong style="color:{'#10B981' if status=='HEALTHY' else ('#F59E0B' if status=='DEGRADED' else ('#EF4444' if status=='CRITICAL' else '#64748B'))};">{status}</strong>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        st.caption("Tip: Open **Live Demo Console** in the sidebar to simulate an incident and watch CoreFind investigate it live.")

    with c_right:
        st.plotly_chart(
            build_dependency_graph_figure(env["components"], env["dependencies"], env["error_counts"]),
            width="stretch",
        )

    # Telemetry & Analytics Charts
    ch1, ch2, ch3 = st.columns([1.4, 1, 1])
    with ch1:
        st.plotly_chart(build_api_latency_figure(env["api_raw"]), width="stretch")
    with ch2:
        st.plotly_chart(build_distribution_donut(stats["by_severity"], "Incidents by Severity"), width="stretch")
    with ch3:
        st.plotly_chart(build_distribution_donut(stats["by_classification"], "Root Cause Classifications"), width="stretch")

    # Recent Investigations Table
    st.markdown("#### Recent Investigations")
    recent = store.list_reports(limit=10)
    if recent:
        rows = [
            {
                "Incident ID": r.incident_id,
                "Generated": r.generated_at,
                "Classification": r.classification,
                "Severity": r.severity.value,
                "Primary Component": r.primary_component,
                "Confidence": f"{r.confidence_score:.1f}%",
                "Engine": "Gemini" if "Gemini" in r.reasoning_engine else "Local Fallback",
                "Status": r.status.value,
            }
            for r in recent
        ]
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
    else:
        st.info("No investigations saved yet. Go to **Live Demo Console** to trigger a simulated incident and run your first investigation.")


def page_demo_console() -> None:
    _render_hero(
        "Live Demo & Investigation Console",
        "Judge-ready flow: (1) Trigger a simulated incident → (2) Review abnormal signal → (3) Run the autonomous read-only agent → (4) Inspect evidence-backed report.",
    )

    # Step 1: Incident Simulator (Strictly separate subsystem!)
    st.markdown("### Step 1 · Incident Simulator *(Separate from Investigation Agent)*")
    st.caption(
        "Triggering a scenario writes raw operational telemetry (logs, metrics, DB snapshots, configs) to "
        "`data/environment/`. No expected root cause or answer hint is stored in the telemetry."
    )

    scenario_ids = [
        "db_connection_failure",
        "api_response_delay",
        "data_pipeline_failure",
        "schema_mismatch",
        "auth_permission_failure",
        "healthy",
    ]
    cols = st.columns([2.2, 1.1, 1.1])
    with cols[0]:
        chosen = st.selectbox(
            "Select Incident Scenario to Simulate",
            scenario_ids,
            format_func=lambda sid: f"{SCENARIOS[sid]['name']}  —  [{SCENARIOS[sid]['category']}]",
        )
        st.caption(SCENARIOS[chosen]["short_desc"])
    with cols[1]:
        st.markdown("<div style='height:26px;'></div>", unsafe_allow_html=True)
        if st.button("Trigger Incident Simulation", type="secondary", width="stretch"):
            result = deploy_scenario(chosen)
            st.session_state["last_simulated_scenario"] = chosen
            st.session_state["active_report_id"] = None
            st.session_state["investigation_status"] = "SIGNAL_DETECTED" if result["alerts"] else "IDLE"
            st.success(f"Simulated **{result['scenario_name']}** written to `data/environment/` ({len(result['alerts'])} alert signal(s) emitted).")
            st.rerun()
    with cols[2]:
        st.markdown("<div style='height:26px;'></div>", unsafe_allow_html=True)
        if st.button("Reset to Healthy", width="stretch"):
            deploy_scenario("healthy")
            st.session_state["last_simulated_scenario"] = "healthy"
            st.session_state["active_report_id"] = None
            st.session_state["investigation_status"] = "IDLE"
            st.info("Environment reset to Baseline Healthy State.")
            st.rerun()

    st.markdown("---")

    # Step 2: Active Signal Inspection
    st.markdown("### Step 2 · Detected Abnormal Signal(s)")
    alert_feed_error: str | None = None
    try:
        signals = detect_active_signals()
    except TelemetryDataError as exc:
        signals = []
        alert_feed_error = str(exc)
    selected_signal = None
    if signals:
        for s in signals:
            st.markdown(
                f"""
                <div class="cf-card" style="border-left:4px solid #F59E0B;">
                    <div style="display:flex;justify-content:space-between;flex-wrap:wrap;gap:6px;">
                        <div>{severity_badge_html(s.severity.value)} <strong style="margin-left:6px;">{s.signal_type}</strong> · <code>{s.component}</code></div>
                        <span class="cf-mono" style="color:#8FA89E;font-size:0.78rem;">{s.signal_id} · {s.timestamp}</span>
                    </div>
                    <div style="margin-top:6px;color:#E6F4EE;">{s.summary}</div>
                    <div style="margin-top:4px;font-size:0.78rem;color:#8FA89E;">
                        Metric/Code: <code>{s.metric_or_code}</code> &nbsp;|&nbsp; Observed: <b>{s.observed_value}</b> &nbsp;|&nbsp; Baseline: <b>{s.baseline_value}</b> &nbsp;|&nbsp; Source: <code>SIMULATED</code>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        selected_signal = signals[0]
    elif alert_feed_error:
        st.warning(f"Alert feed unavailable: {alert_feed_error} The read-only investigation can still run using other telemetry.")
    else:
        st.success("No abnormal alerts currently active in the monitoring feed. You can still run a read-only health audit below.")

    st.markdown("---")

    # Step 3: Run Autonomous Read-Only Investigation
    st.markdown("### Step 3 · Autonomous Read-Only Investigation")
    ai_status = get_ai_status()
    opt_col1, opt_col2 = st.columns([2.2, 1.2])
    with opt_col1:
        use_gemini = st.checkbox(
            f"Use optional Gemini AI synthesis when key is configured ({'Key detected' if ai_status['gemini_configured'] else 'No key — local fallback will run automatically'})",
            value=True,
        )
    with opt_col2:
        run_btn = st.button("Start Read-Only Investigation", type="primary", width="stretch")

    if run_btn:
        st.session_state["investigation_status"] = "INVESTIGATING"
        progress_bar = st.progress(0, text="Initializing read-only guardrails & toolbox...")
        trace_container = st.container()
        total_expected_steps = 7

        def _on_step(step) -> None:
            pct = min(98, int((step.step_number / total_expected_steps) * 95))
            progress_bar.progress(pct, text=f"Step {step.step_number}: {step.phase} ({step.tool_name})...")
            with trace_container:
                st.markdown(
                    f"""
                    <div class="cf-step-item">
                        <strong>Step {step.step_number} · {step.phase}</strong>
                        <span class="cf-badge cf-badge-emerald" style="margin-left:8px;">READ-ONLY</span>
                        <span class="cf-mono" style="float:right;color:#8FA89E;font-size:0.75rem;">{step.tool_name} · {step.duration_ms:.1f}ms</span>
                        <div style="color:#C9E5D8;margin-top:4px;">{step.summary}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
            time.sleep(0.18)  # brief pacing so judges can visually follow live collection

        with st.status("CoreFind Agent executing read-only investigation...", expanded=True) as status_box:
            engine = InvestigationEngine(
                environment_dir=ENVIRONMENT_DIR,
                store=store,
                use_gemini=use_gemini,
            )
            report = engine.run_investigation(
                signal=selected_signal,
                scenario_label=SCENARIOS.get(st.session_state["last_simulated_scenario"], {}).get("name"),
                progress_callback=_on_step,
                persist=True,
            )
            progress_bar.progress(100, text="Investigation complete — report verified & saved to SQLite.")
            status_box.update(
                label=f"Investigation Complete: {report.classification} ({report.confidence_score:.1f}% confidence)",
                state="complete",
                expanded=False,
            )

        st.session_state["active_report_id"] = report.incident_id
        st.session_state["investigation_status"] = (
            "DIAGNOSED"
            if report.status.value == "DIAGNOSED"
            else "INSUFFICIENT_DATA"
            if report.status.value == "INSUFFICIENT_DATA"
            else "NOMINAL"
        )

    # Step 4: Render Final Report
    if st.session_state.get("active_report_id"):
        st.markdown("---")
        st.markdown("### Step 4 · Evidence-Backed Investigation Report")
        loaded = store.get_report(st.session_state["active_report_id"])
        if loaded:
            render_full_report(loaded, key_prefix="demo")

            st.markdown("---")
            st.markdown("## Step 5 · Remediation Intelligence")

            plan = generate_remediation_plan(loaded)

            st.subheader("Proposed Fix")
            st.info(plan.proposed_change)

            st.write("**Target Component:**", plan.target_component)
            st.write("**Risk Level:**", plan.risk_level)
            st.write("**Reason:**", plan.rationale)

            st.subheader("Affected Components")
            for component in plan.affected_components:
                st.write(f"- {component}")

            st.subheader("Prerequisites")
            for item in plan.prerequisites:
                st.write(f"- {item}")

            st.subheader("Validation Plan")
            for index, item in enumerate(plan.validation_steps, 1):
                st.write(f"{index}. {item}")

            st.subheader("Rollback Plan")
            for index, item in enumerate(plan.rollback_plan, 1):
                st.write(f"{index}. {item}")

            st.warning(
                "Human approval required. CoreFind does not automatically "
                "execute or apply this proposed remediation."
            )

            st.download_button(
                "Download Remediation Plan (JSON)",
                data=plan.model_dump_json(indent=2),
                file_name=f"{plan.plan_id}.json",
                mime="application/json",
            )

            st.markdown("---")
            st.markdown("## Step 6 · Human Approval Centre")

            st.caption(
                "Review the remediation proposal and record your decision. "
                "Recording approval does not execute the proposed change."
            )

            reviewer = st.text_input(
                "Reviewer Name",
                key=f"reviewer_{plan.plan_id}",
            )

            comments = st.text_area(
                "Review Comments",
                key=f"comments_{plan.plan_id}",
                placeholder="Explain your approval decision or requested changes...",
            )

            col1, col2, col3 = st.columns(3)

            with col1:
                approve_clicked = st.button(
                    "Approve",
                    key=f"approve_{plan.plan_id}",
                    disabled=not reviewer.strip(),
                    type="primary",
                    width="stretch",
                )

            with col2:
                reject_clicked = st.button(
                    "Reject",
                    key=f"reject_{plan.plan_id}",
                    disabled=not reviewer.strip(),
                    width="stretch",
                )

            with col3:
                changes_clicked = st.button(
                    "Request Changes",
                    key=f"changes_{plan.plan_id}",
                    disabled=not reviewer.strip(),
                    width="stretch",
                )

            decision = None

            if approve_clicked:
                decision = "APPROVED"
            elif reject_clicked:
                decision = "REJECTED"
            elif changes_clicked:
                decision = "CHANGES_REQUESTED"

            if decision:
                record = ApprovalRecord(
                    plan_id=plan.plan_id,
                    incident_id=plan.incident_id,
                    decision=decision,
                    reviewer=reviewer.strip(),
                    comments=comments.strip(),
                )

                save_approval(record)

                st.success(f"Decision recorded: {decision}")
                st.info("Execution status: NOT_EXECUTED")

            st.markdown("### Approval History")

            history = [
                item for item in get_approval_history()
                if item.plan_id == plan.plan_id
            ]

            if history:
                for item in reversed(history):
                    st.write(
                        f"**{item.decision}** — {item.reviewer} "
                        f"— {item.decided_at}"
                    )
                    if item.comments:
                        st.caption(item.comments)
            else:
                st.info("No approval decision recorded for this proposal yet.")

            st.markdown("---")
            st.markdown("## Step 7 · Complete Approval Package")

            approval_package = {
                "package_type": "CoreFind Remediation Approval Package",
                "plan": plan.model_dump(),
                "approval_history": [
                    item.model_dump() for item in history
                ],
                "execution_status": "NOT_EXECUTED",
                "automatic_execution": False,
            }

            st.download_button(
                "Download Complete Approval Package (JSON)",
                data=json.dumps(
                    approval_package,
                    indent=2,
                    ensure_ascii=False,
                ),
                file_name=f"{plan.plan_id}_approval_package.json",
                mime="application/json",
                key=f"approval_json_{plan.plan_id}",
            )

            markdown_report = f"""# CoreFind Remediation Approval Package

## Incident Details
- Incident ID: {plan.incident_id}
- Plan ID: {plan.plan_id}
- Root Cause: {plan.root_cause}
- Target Component: {plan.target_component}

## Proposed Remediation
{plan.proposed_change}

## Rationale
{plan.rationale}

## Expected Outcome
{plan.expected_outcome}

## Risk Assessment
- Risk Level: {plan.risk_level}
- Risk Details: {plan.risk_details}

## Affected Components
{chr(10).join("- " + item for item in plan.affected_components)}

## Prerequisites
{chr(10).join("- " + item for item in plan.prerequisites)}

## Validation Steps
{chr(10).join(f"{i}. {item}" for i, item in enumerate(plan.validation_steps, 1))}

## Rollback Plan
{chr(10).join(f"{i}. {item}" for i, item in enumerate(plan.rollback_plan, 1))}

## Human Approval History
{chr(10).join(
    f"- **{item.decision}** | Reviewer: {item.reviewer} | "
    f"Date: {item.decided_at} | Comments: {item.comments or 'None'}"
    for item in history
) if history else "No approval decision recorded."}

## Execution Safety
- Human approval required: {plan.requires_human_approval}
- Execution status: NOT_EXECUTED
- Automatic execution: Disabled

This package documents a proposed remediation and human review.
It does not execute or apply operational changes.
"""

            st.download_button(
                "Download Human-Readable Approval Report (Markdown)",
                data=markdown_report,
                file_name=f"{plan.plan_id}_approval_report.md",
                mime="text/markdown",
                key=f"approval_md_{plan.plan_id}",
            )




def page_history() -> None:
    _render_hero(
        "Incident History & Diagnostic Reports",
        "Browse, filter, review, and export previously saved CoreFind investigations stored in local SQLite.",
    )

    f1, f2, f3 = st.columns([1.2, 1.8, 1.2])
    with f1:
        sev_filter = st.selectbox("Filter by Severity", ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"])
    with f2:
        all_reports = store.list_reports(limit=200)
        classes = sorted({r.classification for r in all_reports})
        cls_filter = st.selectbox("Filter by Classification", ["ALL"] + classes)
    with f3:
        st.markdown("<div style='height:26px;'></div>", unsafe_allow_html=True)
        st.caption(f"Showing matching records from {len(all_reports)} total report(s)")

    reports = store.list_reports(severity=sev_filter, classification=cls_filter, limit=100)
    if not reports:
        st.info("No saved investigations match your filters yet.")
        return

    df_rows = [
        {
            "Incident ID": r.incident_id,
            "Timestamp": r.generated_at,
            "Severity": r.severity.value,
            "Classification": r.classification,
            "Component": r.primary_component,
            "Confidence %": r.confidence_score,
            "Evidence Items": len(r.evidence_collected),
            "Audit Calls": r.audit_event_count,
            "Engine": r.reasoning_engine,
        }
        for r in reports
    ]
    st.dataframe(pd.DataFrame(df_rows), width="stretch", hide_index=True)

    st.markdown("---")
    selected_id = st.selectbox(
        "Select Investigation Report to Inspect",
        [r.incident_id for r in reports],
        format_func=lambda iid: f"{iid} — {next(x.classification for x in reports if x.incident_id == iid)} ({next(x.severity.value for x in reports if x.incident_id == iid)})",
    )
    selected_report = store.get_report(selected_id)
    if selected_report:
        c_del, _ = st.columns([1.4, 4.6])
        with c_del:
            if st.button("Delete from Local History", key=f"del_{selected_id}"):
                store.delete_report(selected_id)
                if st.session_state.get("active_report_id") == selected_id:
                    st.session_state["active_report_id"] = None
                st.success(f"Deleted `{selected_id}` from CoreFind local history.")
                st.rerun()
        render_full_report(selected_report, key_prefix="hist")


def page_evidence_audit() -> None:
    _render_hero(
        "Evidence Explorer & Read-Only Security Audit",
        "Inspect the raw SIMULATED telemetry files in `data/environment/` and verify every read-only operation enforced by CoreFind's security guard.",
    )

    tab1, tab2 = st.tabs(["Raw Simulated Telemetry", "Read-Only Audit Trail"])

    with tab1:
        st.warning("All telemetry below is labeled **SIMULATED** and is accessed strictly in read-only mode via `ReadOnlyGuard`.")
        guard = ReadOnlyGuard(allowed_root=ENVIRONMENT_DIR, incident_id="UI_EXPLORER")
        artifact = st.selectbox(
            "Select Environment Artifact",
            [
                "alerts.json",
                "db_health.json",
                "api_metrics.json",
                "pipeline_history.json",
                "config_snapshot.json",
                "dependencies.json",
                "logs/api_service.log",
                "logs/app_service.log",
                "logs/database.log",
                "logs/pipeline.log",
                "logs/monitoring.log",
            ],
        )
        raw_text = guard.read_text(artifact, operation="UI_READ_INSPECT")
        if artifact.endswith(".json"):
            try:
                st.json(json.loads(raw_text))
            except Exception:
                st.code(raw_text or "(empty)", language="json")
        else:
            st.code(raw_text or "(no log entries)", language="json")

    with tab2:
        st.markdown("#### Live Read-Only Guardrail Verification Test")
        st.write("Judges can click below to confirm `ReadOnlyGuard` immediately blocks any write or mutation attempt.")
        if st.button("Simulate Blocked Write Attempt"):
            audit_incident_id = st.session_state.get("active_report_id") or "GUARD_TEST"
            test_guard = ReadOnlyGuard(allowed_root=ENVIRONMENT_DIR, incident_id=audit_incident_id)
            try:
                test_guard.attempt_write("db_health.json", {"tamper": True})
                st.error("Unexpected: write was allowed!")
            except ReadOnlyViolationError as exc:
                store.save_audit_entries(test_guard.audit_entries)
                st.success(f"BLOCKED AS REQUIRED: {exc}")
                st.caption("Rejected attempt recorded in CoreFind's SQLite Immutable Audit Log below.")

        st.markdown("#### Immutable Audit Log (Persisted in CoreFind SQLite)")
        audit_rows = store.list_audit_logs(limit=250)
        if audit_rows:
            st.dataframe(pd.DataFrame(audit_rows), width="stretch", hide_index=True)
        else:
            st.info("No investigation audit events recorded yet. Run an investigation from the Live Demo Console.")


def page_settings() -> None:
    _render_hero(
        "Configuration & SHAASTRA 2027 Compliance",
        "AI provider status, architecture overview, and Level 1 read-only safety checklist.",
    )
    ai = get_ai_status()
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("#### AI Reasoning Provider")
        st.markdown(
            f"""
            <div class="cf-card">
                <div><b>Active Mode:</b> <span style="color:#34D399;">{ai['mode_label']}</span></div>
                <div style="margin-top:6px;"><b>Gemini Model:</b> <code>{ai['model']}</code></div>
                <div style="margin-top:6px;"><b>API Key Status:</b> {ai['key_hint']}</div>
                <div style="margin-top:10px;font-size:0.84rem;color:#8FA89E;">
                    To enable optional Gemini reasoning (free tier available), copy <code>.env.example</code> to
                    <code>.env</code>, add your <code>GEMINI_API_KEY</code>, and restart Streamlit.
                    If no key is set, CoreFind runs seamlessly with its local deterministic evidence-scoring engine.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with c2:
        st.markdown("#### Level 1 Read-Only Compliance Checklist")
        checks = [
            "No automatic repairs, rollbacks, or restarts implemented",
            "Zero write/delete/exec tools registered on the investigation agent",
            "Filesystem access sandboxed to `data/environment/` with traversal protection",
            "Incident simulator strictly separated from investigation engine",
            "No expected root cause or answer hints stored in telemetry files",
            "All evidence citations verified against retrieved `EV-xxx` registry",
            "All simulated records explicitly tagged `SIMULATED`",
            "Recommended actions marked suggestion-only requiring human approval",
        ]
        for ch in checks:
            st.markdown(f"- ✅ {ch}")

    st.markdown("#### Architecture Flow")
    st.code(
        """
[Separate Incident Simulator] ──writes──► data/environment/ (SIMULATED telemetry, NO answer hints)
                                               │
                                               ▼ (strictly read-only via ReadOnlyGuard)
                         [6 Read-Only Investigation Tools]
             Logs | DB Health | API Metrics | Pipeline | Config | Dependencies
                                               │
                                               ▼
               [CoreFind Evidence Engine + Multi-Hypothesis Scorer]
         • Correlates anomalies & timeline   • Compares supporting/contradicting EV-xxx
         • Transparent confidence formula    • Optional Gemini synthesis (ID-verified!)
                                               │
                                               ▼
                 [CoreFind Local SQLite DB (data/corefind.db)]
                      15-Section Reports + Read-Only Audit Trail
        """,
        language="text",
    )


selected_page = _render_sidebar()
if selected_page == "Overview Dashboard":
    page_overview()
elif selected_page == "Live Demo Console":
    page_demo_console()
elif selected_page == "Incident History":
    page_history()
elif selected_page == "Evidence & Security Audit":
    page_evidence_audit()
else:
    page_settings()
