"""Interactive Plotly charts styled for CoreFind's dark-emerald theme."""

from __future__ import annotations

from typing import Any
import plotly.graph_objects as go

from core.config import COMPONENT_DISPLAY_NAMES
from core.models import ConfidenceBreakdown, HypothesisEvaluation


_LAYOUT_BASE = dict(
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(13,21,26,0.6)",
    font=dict(family="Inter, sans-serif", color="#D8EDE4", size=12),
    margin=dict(l=16, r=16, t=34, b=16),
)

_STATUS_COLOR = {
    "HEALTHY": "#10B981",
    "DEGRADED": "#F59E0B",
    "CRITICAL": "#EF4444",
    "UNKNOWN": "#64748B",
}


def build_dependency_graph_figure(
    components_status: dict[str, str],
    dep_graph: dict[str, Any],
    error_counts: dict[str, int] | None = None,
) -> go.Figure:
    """Render an interactive dependency DAG colored by live component health."""
    positions = {
        "api_service": (0.15, 0.72),
        "app_service": (0.48, 0.72),
        "database": (0.84, 0.56),
        "pipeline": (0.48, 0.25),
        "monitoring": (0.15, 0.25),
    }

    fig = go.Figure()
    edges = dep_graph.get("edges", [])
    for e in edges:
        src = e.get("source")
        tgt = e.get("target")
        if src not in positions or tgt not in positions:
            continue
        x0, y0 = positions[src]
        x1, y1 = positions[tgt]
        is_crit = bool(e.get("critical", False))
        src_st = components_status.get(src, "HEALTHY")
        tgt_st = components_status.get(tgt, "HEALTHY")
        if "CRITICAL" in (src_st, tgt_st) and is_crit:
            color = "rgba(239, 68, 68, 0.78)"
            width = 2.6
        elif is_crit:
            color = "rgba(16, 185, 129, 0.55)"
            width = 2.2
        else:
            color = "rgba(143, 168, 158, 0.30)"
            width = 1.4

        fig.add_trace(
            go.Scatter(
                x=[x0, x1],
                y=[y0, y1],
                mode="lines",
                line=dict(color=color, width=width, dash="solid" if is_crit else "dot"),
                hoverinfo="text",
                hovertext=f"{src} → {tgt} ({e.get('protocol', '')})",
                showlegend=False,
            )
        )

    xs, ys, colors, texts, hovers = [], [], [], [], []
    err_map = error_counts or {}
    for cid, (x, y) in positions.items():
        st = components_status.get(cid, "UNKNOWN")
        errs = err_map.get(cid, 0)
        xs.append(x)
        ys.append(y)
        colors.append(_STATUS_COLOR.get(st, "#64748B"))
        short_name = COMPONENT_DISPLAY_NAMES.get(cid, cid)
        texts.append(f"<b>{short_name}</b><br>{st}")
        hovers.append(f"{short_name} (`{cid}`)<br>Status: {st}<br>Error logs: {errs}")

    fig.add_trace(
        go.Scatter(
            x=xs,
            y=ys,
            mode="markers+text",
            marker=dict(size=42, color=colors, line=dict(width=2.5, color="#070B0E"), opacity=0.95),
            text=texts,
            textposition="bottom center",
            textfont=dict(size=11, color="#E6F4EE"),
            hovertext=hovers,
            hoverinfo="text",
            showlegend=False,
        )
    )

    fig.update_layout(
        **_LAYOUT_BASE,
        title=dict(text="Service Dependency & Live Health Topology (SIMULATED)", font=dict(size=13, color="#E6F4EE")),
        height=310,
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[-0.05, 1.02]),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False, range=[0.0, 0.98]),
    )
    return fig


def build_api_latency_figure(api_raw: dict[str, Any]) -> go.Figure:
    """Render API p95 latency and error rate time-series."""
    ts_data = (api_raw or {}).get("timeseries", [])
    times = [str(p.get("timestamp", ""))[-9:-1] for p in ts_data]
    p95s = [float(p.get("p95_ms", 0)) for p in ts_data]
    errs = [float(p.get("error_rate_pct", 0)) for p in ts_data]

    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=times,
            y=p95s,
            name="p95 Latency (ms)",
            mode="lines+markers",
            line=dict(color="#10B981", width=2.5),
            fill="tozeroy",
            fillcolor="rgba(16, 185, 129, 0.12)",
        )
    )
    fig.add_trace(
        go.Scatter(
            x=times,
            y=errs,
            name="Error Rate (%)",
            mode="lines+markers",
            yaxis="y2",
            line=dict(color="#F59E0B", width=2.0, dash="dot"),
        )
    )
    fig.update_layout(
        **_LAYOUT_BASE,
        title=dict(text="API p95 Latency & Error Rate (15m Window)", font=dict(size=13, color="#E6F4EE")),
        height=310,
        legend=dict(orientation="h", yanchor="bottom", y=1.01, xanchor="right", x=1),
        xaxis=dict(showgrid=False, color="#8FA89E"),
        yaxis=dict(title="ms", gridcolor="rgba(28,46,56,0.65)", color="#8FA89E"),
        yaxis2=dict(title="err %", overlaying="y", side="right", showgrid=False, color="#F59E0B"),
    )
    return fig


def build_hypothesis_scores_figure(hypotheses: list[HypothesisEvaluation]) -> go.Figure:
    """Horizontal bar chart comparing evaluated hypotheses scores."""
    ordered = list(reversed(hypotheses))
    labels = [h.title[:48] + ("…" if len(h.title) > 48 else "") for h in ordered]
    scores = [h.score for h in ordered]
    colors = [
        "#10B981" if h.status == "PRIMARY_ROOT_CAUSE"
        else ("#F59E0B" if h.status == "ALTERNATIVE" else "#334852")
        for h in ordered
    ]

    fig = go.Figure(
        go.Bar(
            x=scores,
            y=labels,
            orientation="h",
            marker=dict(color=colors, line=dict(color="#070B0E", width=1)),
            text=[f"{s:.1f}" for s in scores],
            textposition="outside",
            hovertemplate="<b>%{y}</b><br>Score: %{x:.1f}/100<extra></extra>",
        )
    )
    fig.update_layout(
        **_LAYOUT_BASE,
        title=dict(text="Competing Hypothesis Scores (Evidence-Weighted)", font=dict(size=13, color="#E6F4EE")),
        height=290,
        xaxis=dict(range=[0, 112], gridcolor="rgba(28,46,56,0.65)", title="Score (0–100)"),
        yaxis=dict(showgrid=False),
    )
    return fig


def build_confidence_breakdown_figure(cb: ConfidenceBreakdown) -> go.Figure:
    """Render transparent factor-by-factor heuristic evidence confidence breakdown."""
    cats = [
        "Direct Signal (/35)",
        "Source Diversity (/25)",
        "Dep. & Temporal (/20)",
        "Separation (/20)",
        "Contradiction Pen.",
        "Missing Evidence Pen.",
    ]
    vals = [
        cb.signal_strength_score,
        cb.evidence_coverage_score,
        cb.causal_precedence_score,
        cb.margin_score,
        -cb.contradiction_penalty,
        -cb.missing_evidence_penalty,
    ]
    colors = ["#10B981" if v >= 0 else "#EF4444" for v in vals]

    fig = go.Figure(
        go.Bar(
            x=cats,
            y=vals,
            marker=dict(color=colors),
            text=[f"{v:+.1f}" for v in vals],
            textposition="outside",
        )
    )
    fig.update_layout(
        **_LAYOUT_BASE,
        title=dict(text=f"Heuristic Evidence Confidence Breakdown → {cb.total_score:.1f}%", font=dict(size=13, color="#E6F4EE")),
        height=265,
        yaxis=dict(gridcolor="rgba(28,46,56,0.65)", title="Points"),
        xaxis=dict(tickangle=-18, showgrid=False),
    )
    return fig


def build_distribution_donut(counts: dict[str, int], title: str) -> go.Figure:
    """Render donut chart for severity or classification distribution."""
    if not counts:
        counts = {"No data yet": 1}
        palette = ["#1C2E38"]
    else:
        palette = ["#10B981", "#EF4444", "#F59E0B", "#38BDF8", "#8B5CF6", "#34D399"]

    fig = go.Figure(
        data=[
            go.Pie(
                labels=list(counts.keys()),
                values=list(counts.values()),
                hole=0.62,
                marker=dict(colors=palette, line=dict(color="#070B0E", width=2)),
                textinfo="label+percent",
                textfont=dict(size=11),
            )
        ]
    )
    fig.update_layout(
        **_LAYOUT_BASE,
        title=dict(text=title, font=dict(size=13, color="#E6F4EE")),
        height=270,
        showlegend=False,
    )
    return fig
