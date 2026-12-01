"""Page 9: SOC Reports — Export Markdown, CSV, JSON, and PDF Incident Reports."""

from __future__ import annotations

import streamlit as st

from dashboard.theme import render_kpi_card, render_page_header
from database.db_manager import DatabaseManager
from utils.report_generator import (
    generate_csv_report,
    generate_json_report,
    generate_markdown_report,
    generate_pdf_report,
)


def render_reports_page(db: DatabaseManager, data_mode: str, monitoring_active: bool) -> None:
    render_page_header(
        "SOC Reports",
        "Generate executive summaries and exportable alert/incident artifacts in PDF, Markdown, CSV, and JSON",
        data_mode=data_mode,
        monitoring_active=monitoring_active,
    )

    report_scope = st.selectbox(
        "Select Dataset Scope for Report",
        ["demo", "live", "pcap"],
        index=["demo", "live", "pcap"].index(data_mode) if data_mode in ("demo", "live", "pcap") else 0,
        format_func=lambda m: {
            "demo": "Demo Mode (SIMULATED)",
            "live": "Live Network Monitoring",
            "pcap": "Offline PCAP Analysis",
        }[m],
    )

    stats = db.get_dashboard_stats(data_mode=report_scope)
    alerts = db.get_alerts(data_mode=report_scope, limit=2000)
    incidents = db.get_incidents(data_mode=report_scope)

    c1, c2, c3 = st.columns(3)
    with c1:
        render_kpi_card("Events in Scope", stats["total_events"], "#38BDF8")
    with c2:
        render_kpi_card("Alerts in Scope", stats["total_alerts"], "#EF4444")
    with c3:
        render_kpi_card("Incidents in Scope", stats["detected_incidents"], "#F97316")

    md_text = generate_markdown_report(stats, alerts, incidents, report_scope)
    csv_text = generate_csv_report(alerts)
    json_text = generate_json_report(stats, alerts, incidents, report_scope)
    pdf_bytes = generate_pdf_report(stats, alerts, incidents, report_scope)

    d1, d2, d3, d4 = st.columns(4)
    with d1:
        st.download_button(
            "Download PDF Report",
            data=pdf_bytes,
            file_name=f"sentinelx_report_{report_scope}.pdf",
            mime="application/pdf",
            type="primary",
            use_container_width=True,
        )
    with d2:
        st.download_button(
            "Download Markdown",
            data=md_text,
            file_name=f"sentinelx_report_{report_scope}.md",
            mime="text/markdown",
            use_container_width=True,
        )
    with d3:
        st.download_button(
            "Download Alerts CSV",
            data=csv_text,
            file_name=f"sentinelx_alerts_{report_scope}.csv",
            mime="text/csv",
            use_container_width=True,
        )
    with d4:
        st.download_button(
            "Download JSON Bundle",
            data=json_text,
            file_name=f"sentinelx_bundle_{report_scope}.json",
            mime="application/json",
            use_container_width=True,
        )

    st.markdown("### Report Preview")
    st.markdown(md_text)
