"""Page 1: SOC Overview — KPIs and 7 interactive Plotly threat visualizations."""

from __future__ import annotations

from typing import Any, Dict

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from dashboard.theme import (
    SEVERITY_COLORS,
    apply_plotly_soc_theme,
    render_kpi_card,
    render_page_header,
)
from database.db_manager import DatabaseManager


def render_overview_page(
    db: DatabaseManager,
    data_mode: str,
    monitoring_active: bool,
    auto_refresh: bool = False,
) -> None:
    render_page_header(
        "SOC Overview",
        "Real-time security posture, telemetry volume, and multi-vector threat analytics",
        data_mode=data_mode,
        monitoring_active=monitoring_active,
    )

    if data_mode == "demo":
        st.info(
            "Demo Mode active: displaying **SIMULATED** network events and alerts. "
            "Simulated telemetry is strictly isolated from live monitoring data."
        )

    stats: Dict[str, Any] = db.get_dashboard_stats(data_mode=data_mode)
    alerts = db.get_alerts(data_mode=data_mode, limit=2000)
    events = db.get_events(data_mode=data_mode, limit=3000)

    # Row 1: Primary KPIs
    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        render_kpi_card("Total Network Events", f"{stats['total_events']:,}", "#38BDF8", "Normalized telemetry")
    with c2:
        render_kpi_card("Total Security Alerts", f"{stats['total_alerts']:,}", "#06B6D4", "Signature + Behavioral")
    with c3:
        render_kpi_card("Unique Source IPs", f"{stats['unique_source_ips']:,}", "#818CF8", "Alerting origins")
    with c4:
        render_kpi_card("Detected Incidents", f"{stats['detected_incidents']:,}", "#F472B6", "Correlated groups")
    with c5:
        status_txt = "ACTIVE" if monitoring_active else ("SIMULATED" if data_mode == "demo" else "STANDBY")
        status_color = "#22C55E" if monitoring_active else ("#EAB308" if data_mode == "demo" else "#94A3B8")
        render_kpi_card("Monitoring Status", status_txt, status_color, f"Scope: {data_mode.upper()}")

    # Row 2: Severity Breakdown KPIs
    s1, s2, s3, s4 = st.columns(4)
    with s1:
        render_kpi_card("Critical Alerts", stats["critical_alerts"], SEVERITY_COLORS["Critical"], "Immediate triage")
    with s2:
        render_kpi_card("High-Severity Alerts", stats["high_alerts"], SEVERITY_COLORS["High"], "Priority review")
    with s3:
        render_kpi_card("Medium-Severity Alerts", stats["medium_alerts"], SEVERITY_COLORS["Medium"], "Investigate pattern")
    with s4:
        render_kpi_card("Low-Severity Alerts", stats["low_alerts"], SEVERITY_COLORS["Low"], "Informational")

    if not alerts and not events:
        st.warning(
            "No events or alerts found in the current scope. "
            "Enable **Demo Mode** in the sidebar or start **Live Network Monitoring** / **PCAP Analyzer**."
        )
        return

    df_alerts = pd.DataFrame(alerts)
    df_events = pd.DataFrame(events)

    # Row 3: Chart 1 (Alerts by Severity) + Chart 2 (Attack Types Distribution)
    col_a, col_b = st.columns(2)
    with col_a:
        if not df_alerts.empty:
            sev_counts = df_alerts["severity"].value_counts().reset_index()
            sev_counts.columns = ["Severity", "Count"]
            fig1 = px.pie(
                sev_counts,
                names="Severity",
                values="Count",
                hole=0.52,
                color="Severity",
                color_discrete_map=SEVERITY_COLORS,
            )
            st.plotly_chart(apply_plotly_soc_theme(fig1, "1. Security Alerts by Severity"), use_container_width=True)
        else:
            st.caption("No alert severity data available.")

    with col_b:
        if not df_alerts.empty:
            cat_counts = df_alerts["attack_category"].value_counts().reset_index()
            cat_counts.columns = ["Attack Category", "Alerts"]
            fig2 = px.bar(
                cat_counts,
                x="Alerts",
                y="Attack Category",
                orientation="h",
                color="Alerts",
                color_continuous_scale=["#0EA5E9", "#06B6D4", "#F97316"],
            )
            fig2.update_layout(coloraxis_showscale=False, yaxis=dict(autorange="reversed"))
            st.plotly_chart(apply_plotly_soc_theme(fig2, "2. Attack Types Distribution"), use_container_width=True)

    # Row 4: Chart 3 (Alerts Over Time) + Chart 4 (Top Attacking Source IPs)
    col_c, col_d = st.columns(2)
    with col_c:
        if not df_alerts.empty:
            df_t = df_alerts.copy()
            df_t["ts"] = pd.to_datetime(df_t["timestamp"], errors="coerce")
            df_t = df_t.dropna(subset=["ts"])
            if not df_t.empty:
                df_t["bucket"] = df_t["ts"].dt.floor("1min")
                timeline = df_t.groupby(["bucket", "severity"]).size().reset_index(name="Count")
                fig3 = px.area(
                    timeline,
                    x="bucket",
                    y="Count",
                    color="severity",
                    color_discrete_map=SEVERITY_COLORS,
                )
                st.plotly_chart(apply_plotly_soc_theme(fig3, "3. Alerts Over Time"), use_container_width=True)

    with col_d:
        if not df_alerts.empty:
            top_ips = df_alerts["src_ip"].value_counts().head(8).reset_index()
            top_ips.columns = ["Source IP", "Alert Count"]
            fig4 = px.bar(
                top_ips,
                x="Source IP",
                y="Alert Count",
                color="Alert Count",
                color_continuous_scale=["#38BDF8", "#EF4444"],
            )
            fig4.update_layout(coloraxis_showscale=False)
            st.plotly_chart(apply_plotly_soc_theme(fig4, "4. Top Attacking Source IPs"), use_container_width=True)

    # Row 5: Chart 5 (Most Targeted Destination Ports) + Chart 6 (Protocol Distribution)
    col_e, col_f = st.columns(2)
    with col_e:
        port_source = df_alerts if not df_alerts.empty else df_events
        ports_df = port_source[port_source["dst_port"].notna()].copy()
        if not ports_df.empty:
            ports_df["dst_port"] = ports_df["dst_port"].astype(int).astype(str)
            top_ports = ports_df["dst_port"].value_counts().head(10).reset_index()
            top_ports.columns = ["Destination Port", "Hits"]
            fig5 = px.bar(
                top_ports,
                x="Destination Port",
                y="Hits",
                color="Hits",
                color_continuous_scale=["#0284C7", "#22D3EE"],
            )
            fig5.update_layout(coloraxis_showscale=False)
            st.plotly_chart(apply_plotly_soc_theme(fig5, "5. Most Targeted Destination Ports"), use_container_width=True)
        else:
            st.caption("No destination port telemetry recorded.")

    with col_f:
        proto_df = df_events if not df_events.empty else df_alerts
        if not proto_df.empty:
            proto_counts = proto_df["protocol"].fillna("UNKNOWN").value_counts().reset_index()
            proto_counts.columns = ["Protocol", "Count"]
            fig6 = px.pie(
                proto_counts,
                names="Protocol",
                values="Count",
                hole=0.45,
                color_discrete_sequence=["#06B6D4", "#3B82F6", "#818CF8", "#22C55E", "#F59E0B", "#EC4899"],
            )
            st.plotly_chart(apply_plotly_soc_theme(fig6, "6. Protocol Distribution"), use_container_width=True)

    # Row 6: Chart 7 (Attack Activity Timeline Scatter)
    if not df_alerts.empty:
        df_tl = df_alerts.copy()
        df_tl["ts"] = pd.to_datetime(df_tl["timestamp"], errors="coerce")
        df_tl = df_tl.dropna(subset=["ts"])
        if not df_tl.empty:
            fig7 = px.scatter(
                df_tl,
                x="ts",
                y="attack_category",
                color="severity",
                color_discrete_map=SEVERITY_COLORS,
                hover_data=["alert_id", "src_ip", "dst_ip", "dst_port", "detection_name"],
                size_max=14,
            )
            fig7.update_traces(marker=dict(size=11, line=dict(width=1, color="#0F172A")))
            st.plotly_chart(
                apply_plotly_soc_theme(fig7, "7. Attack Activity Timeline", height=340),
                use_container_width=True,
            )

    if auto_refresh:
        st.caption("Auto-refresh is enabled in the sidebar to poll newly ingested EVE events.")
