"""Custom dark-emerald enterprise CSS theme for CoreFind Streamlit dashboard."""

DARK_EMERALD_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

:root {
    --cf-bg: #070B0E;
    --cf-surface: #0D151A;
    --cf-surface-elevated: #111D24;
    --cf-border: #1C2E38;
    --cf-emerald: #10B981;
    --cf-emerald-bright: #34D399;
    --cf-emerald-dim: rgba(16, 185, 129, 0.14);
    --cf-text: #E6F4EE;
    --cf-muted: #8FA89E;
    --cf-critical: #EF4444;
    --cf-high: #F59E0B;
    --cf-info: #38BDF8;
}

html, body, [class*="css"] {
    font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
}

code, pre, .cf-mono {
    font-family: 'JetBrains Mono', monospace !important;
}

.stApp {
    background: radial-gradient(circle at 12% 0%, rgba(16, 185, 129, 0.08) 0%, #070B0E 42%, #05080A 100%);
    color: var(--cf-text);
}

/* Sidebar */
section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #091014 0%, #060A0D 100%);
    border-right: 1px solid var(--cf-border);
}

/* Top header strip */
.cf-hero {
    background: linear-gradient(135deg, rgba(16,185,129,0.12) 0%, rgba(13,21,26,0.92) 55%, rgba(6,10,13,0.98) 100%);
    border: 1px solid rgba(16, 185, 129, 0.28);
    border-radius: 14px;
    padding: 20px 24px;
    margin-bottom: 18px;
}

.cf-hero-title {
    font-size: 1.75rem;
    font-weight: 800;
    letter-spacing: -0.02em;
    color: #F0FDF4;
    margin: 0;
    line-height: 1.2;
}

.cf-hero-sub {
    color: var(--cf-muted);
    font-size: 0.92rem;
    margin-top: 6px;
}

.cf-badges {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 12px;
}

.cf-badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    font-size: 0.72rem;
    font-weight: 600;
    letter-spacing: 0.03em;
    text-transform: uppercase;
}

.cf-badge-emerald {
    background: rgba(16, 185, 129, 0.14);
    color: #34D399;
    border: 1px solid rgba(16, 185, 129, 0.38);
}

.cf-badge-amber {
    background: rgba(245, 158, 11, 0.14);
    color: #FBBF24;
    border: 1px solid rgba(245, 158, 11, 0.35);
}

.cf-badge-red {
    background: rgba(239, 68, 68, 0.14);
    color: #F87171;
    border: 1px solid rgba(239, 68, 68, 0.38);
}

.cf-badge-blue {
    background: rgba(56, 189, 248, 0.12);
    color: #7DD3FC;
    border: 1px solid rgba(56, 189, 248, 0.35);
}

/* KPI Cards */
.cf-kpi {
    background: linear-gradient(180deg, #0F191F 0%, #0B1317 100%);
    border: 1px solid var(--cf-border);
    border-top: 2px solid var(--cf-emerald);
    border-radius: 12px;
    padding: 16px 18px;
    height: 100%;
    transition: border-color 0.18s ease;
}

.cf-kpi.critical { border-top-color: #EF4444; }
.cf-kpi.amber { border-top-color: #F59E0B; }
.cf-kpi.blue { border-top-color: #38BDF8; }

.cf-kpi-label {
    font-size: 0.74rem;
    font-weight: 600;
    color: var(--cf-muted);
    text-transform: uppercase;
    letter-spacing: 0.05em;
}

.cf-kpi-value {
    font-size: 1.95rem;
    font-weight: 800;
    color: #F0FDF4;
    margin-top: 6px;
    line-height: 1.1;
}

.cf-kpi-note {
    font-size: 0.75rem;
    color: #6B8B80;
    margin-top: 6px;
}

/* Generic Card */
.cf-card {
    background: #0D151A;
    border: 1px solid var(--cf-border);
    border-radius: 12px;
    padding: 16px 18px;
    margin-bottom: 12px;
}

.cf-card-title {
    font-size: 0.92rem;
    font-weight: 700;
    color: #E6F4EE;
    margin-bottom: 8px;
}

.cf-root-box {
    background: linear-gradient(135deg, rgba(16,185,129,0.12) 0%, rgba(13,21,26,0.96) 100%);
    border: 1px solid rgba(16,185,129,0.42);
    border-left: 4px solid #10B981;
    border-radius: 12px;
    padding: 18px 20px;
    margin: 10px 0 14px 0;
}

.cf-health-row {
    display: flex;
    justify-content: space-between;
    align-items: center;
    background: #0D151A;
    border: 1px solid var(--cf-border);
    border-radius: 10px;
    padding: 11px 14px;
    margin-bottom: 8px;
}

.cf-dot {
    height: 9px;
    width: 9px;
    border-radius: 50%;
    display: inline-block;
    margin-right: 8px;
}

.cf-dot-healthy { background: #10B981; box-shadow: 0 0 8px #10B981; }
.cf-dot-degraded { background: #F59E0B; box-shadow: 0 0 8px #F59E0B; }
.cf-dot-critical { background: #EF4444; box-shadow: 0 0 8px #EF4444; }
.cf-dot-unknown { background: #64748B; }

.cf-step-item {
    background: #0B1216;
    border: 1px solid #1A2C35;
    border-left: 3px solid #10B981;
    border-radius: 8px;
    padding: 10px 14px;
    margin-bottom: 8px;
    font-size: 0.85rem;
}

/* Primary Buttons */
div.stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #10B981 0%, #059669 100%);
    border: 1px solid #34D399;
    color: #03150E;
    font-weight: 700;
    border-radius: 9px;
}
div.stButton > button[kind="primary"]:hover {
    background: linear-gradient(135deg, #34D399 0%, #10B981 100%);
    color: #03150E;
}

div.stButton > button {
    border-radius: 9px;
}

/* Metric containers / tables */
[data-testid="stDataFrame"] {
    border: 1px solid var(--cf-border);
    border-radius: 10px;
}

hr {
    border-color: var(--cf-border);
}
</style>
"""
