"""Professional dark SOC theme, CSS styling, and reusable UI components."""

from __future__ import annotations

import html
from typing import Any, Dict

import plotly.graph_objects as go
import streamlit as st

SEVERITY_COLORS: Dict[str, str] = {
    "Critical": "#EF4444",
    "High": "#F97316",
    "Medium": "#EAB308",
    "Low": "#38BDF8",
}

RISK_COLORS: Dict[str, str] = {
    "Critical Risk": "#EF4444",
    "High Risk": "#F97316",
    "Medium Risk": "#EAB308",
    "Low Risk": "#22C55E",
}


def inject_soc_css() -> None:
    """Apply dark navy/cyan SOC aesthetic overriding default Streamlit styles."""
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;600&display=swap');

        :root {
            --bg-primary: #060B16;
            --bg-surface: #0D1526;
            --bg-card: #111C33;
            --border-subtle: #1E2D4A;
            --accent-cyan: #06B6D4;
            --accent-blue: #3B82F6;
            --text-primary: #F1F5F9;
            --text-muted: #94A3B8;
        }

        html, body, [class*="css"] {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            color: var(--text-primary);
        }

        .stApp {
            background: radial-gradient(circle at top right, #0D1B36 0%, #060B16 55%);
        }

        section[data-testid="stSidebar"] {
            background-color: #080F1E;
            border-right: 1px solid var(--border-subtle);
        }

        section[data-testid="stSidebar"] .stRadio label {
            border-radius: 8px;
            padding: 4px 8px;
            transition: background-color 0.15s ease;
        }

        /* Hide default Streamlit branding clutter */
        #MainMenu {visibility: hidden;}
        footer {visibility: hidden;}

        .soc-header-bar {
            background: linear-gradient(135deg, rgba(17, 28, 51, 0.95), rgba(10, 19, 38, 0.98));
            border: 1px solid #1E3A5F;
            border-left: 4px solid #06B6D4;
            border-radius: 12px;
            padding: 16px 22px;
            margin-bottom: 18px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
        }

        .soc-title {
            font-size: 1.45rem;
            font-weight: 700;
            color: #F8FAFC;
            margin: 0;
            letter-spacing: -0.02em;
        }

        .soc-subtitle {
            font-size: 0.85rem;
            color: #94A3B8;
            margin-top: 3px;
        }

        .soc-badge {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 5px 12px;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
            letter-spacing: 0.03em;
            text-transform: uppercase;
        }

        .badge-live {
            background: rgba(34, 197, 94, 0.15);
            color: #4ADE80;
            border: 1px solid rgba(34, 197, 94, 0.4);
        }

        .badge-demo {
            background: rgba(234, 179, 8, 0.15);
            color: #FACC15;
            border: 1px solid rgba(234, 179, 8, 0.45);
        }

        .badge-pcap {
            background: rgba(6, 182, 212, 0.15);
            color: #22D3EE;
            border: 1px solid rgba(6, 182, 212, 0.4);
        }

        .kpi-card {
            background: linear-gradient(180deg, #111C33 0%, #0C1425 100%);
            border: 1px solid #1E2D4A;
            border-radius: 12px;
            padding: 14px 16px;
            margin-bottom: 10px;
            box-shadow: 0 4px 14px rgba(0, 0, 0, 0.25);
        }

        .kpi-label {
            font-size: 0.74rem;
            font-weight: 600;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            color: #94A3B8;
            margin-bottom: 6px;
        }

        .kpi-value {
            font-size: 1.65rem;
            font-weight: 700;
            font-family: 'JetBrains Mono', monospace;
            line-height: 1.15;
        }

        .kpi-sub {
            font-size: 0.74rem;
            color: #64748B;
            margin-top: 4px;
        }

        .soc-panel {
            background: #0F172A;
            border: 1px solid #1E2D4A;
            border-radius: 12px;
            padding: 16px 18px;
            margin-bottom: 14px;
        }

        .sev-pill {
            display: inline-block;
            padding: 2px 9px;
            border-radius: 999px;
            font-size: 0.74rem;
            font-weight: 600;
        }

        .mono-code {
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.85rem;
            color: #38BDF8;
        }

        div[data-testid="stDataFrame"] {
            border: 1px solid #1E2D4A;
            border-radius: 10px;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_page_header(title: str, subtitle: str, data_mode: str, monitoring_active: bool = False) -> None:
    """Render standardized SOC page header with explicit live vs simulated mode badge."""
    if data_mode == "demo":
        badge_cls = "badge-demo"
        badge_text = "SIMULATED DATA (DEMO MODE)"
    elif data_mode == "pcap":
        badge_cls = "badge-pcap"
        badge_text = "OFFLINE PCAP ANALYSIS"
    else:
        badge_cls = "badge-live"
        badge_text = "LIVE SENSOR ACTIVE" if monitoring_active else "LIVE MODE (IDLE)"

    st.markdown(
        f"""
        <div class="soc-header-bar">
            <div>
                <div class="soc-title">{html.escape(title)}</div>
                <div class="soc-subtitle">{html.escape(subtitle)}</div>
            </div>
            <div class="soc-badge {badge_cls}">{html.escape(badge_text)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_card(label: str, value: Any, accent: str = "#38BDF8", subtext: str = "") -> None:
    """Render a rounded dark SOC KPI metric card."""
    st.markdown(
        f"""
        <div class="kpi-card" style="border-top: 3px solid {accent};">
            <div class="kpi-label">{html.escape(str(label))}</div>
            <div class="kpi-value" style="color: {accent};">{html.escape(str(value))}</div>
            <div class="kpi-sub">{html.escape(subtext)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def severity_pill(severity: str) -> str:
    """Return HTML pill badge for alert/incident severity."""
    color = SEVERITY_COLORS.get(severity, "#38BDF8")
    return (
        f'<span class="sev-pill" style="background:{color}22; color:{color}; '
        f'border:1px solid {color}66;">{html.escape(severity)}</span>'
    )


def apply_plotly_soc_theme(fig: go.Figure, title: str = "", height: int = 320) -> go.Figure:
    """Apply consistent dark SOC styling to Plotly charts."""
    fig.update_layout(
        title=dict(text=title, font=dict(size=14, color="#E2E8F0", family="Inter")),
        paper_bgcolor="rgba(15, 23, 42, 0.85)",
        plot_bgcolor="rgba(15, 23, 42, 0.35)",
        font=dict(color="#CBD5E1", family="Inter", size=11),
        height=height,
        margin=dict(l=24, r=20, t=46, b=28),
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(size=11)),
        xaxis=dict(gridcolor="#1E293B", zerolinecolor="#1E293B"),
        yaxis=dict(gridcolor="#1E293B", zerolinecolor="#1E293B"),
    )
    return fig
