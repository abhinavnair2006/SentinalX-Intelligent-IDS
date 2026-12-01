"""Page 4: Security Alerts — Search, Multi-Facet Filtering, Investigation Status & Analyst Notes."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from config.settings import ATTACK_CATEGORIES, SEVERITY_LEVELS
from dashboard.theme import render_page_header, severity_pill
from database.db_manager import DatabaseManager


def render_alerts_page(db: DatabaseManager, data_mode: str, monitoring_active: bool) -> None:
    render_page_header(
        "Security Alerts",
        "Search, filter, triage, and document security alerts stored in SQLite",
        data_mode=data_mode,
        monitoring_active=monitoring_active,
    )

    # Filter bar
    with st.container():
        f1, f2, f3, f4, f5 = st.columns([2, 1.2, 1.4, 1.4, 1.2])
        with f1:
            search_q = st.text_input("Search (ID, rule, IP, description, notes)", placeholder="e.g. 185.220 or SSH")
        with f2:
            sev_filter = st.selectbox("Severity", ["All"] + list(SEVERITY_LEVELS))
        with f3:
            cat_filter = st.selectbox("Attack Category", ["All"] + list(ATTACK_CATEGORIES))
        with f4:
            ip_filter = st.text_input("Source IP Filter", placeholder="e.g. 192.168.")
        with f5:
            status_filter = st.selectbox("Status", ["All", "New", "Investigated", "False Positive"])

        d1, d2 = st.columns(2)
        with d1:
            start_dt = st.text_input("Start Timestamp (ISO UTC, optional)", placeholder="2026-01-01T00:00:00Z")
        with d2:
            end_dt = st.text_input("End Timestamp (ISO UTC, optional)", placeholder="2026-12-31T23:59:59Z")

    alerts = db.get_alerts(
        data_mode=data_mode,
        severity=sev_filter,
        category=cat_filter,
        src_ip=ip_filter,
        status=status_filter,
        search=search_q,
        start_time=start_dt.strip() or None,
        end_time=end_dt.strip() or None,
        limit=1000,
    )

    st.caption(f"Showing **{len(alerts)}** alert(s) in `{data_mode.upper()}` scope.")
    if not alerts:
        st.info("No security alerts match the current filter criteria.")
        return

    df = pd.DataFrame(alerts)
    table_cols = [
        "alert_id",
        "timestamp",
        "severity",
        "attack_category",
        "detection_name",
        "src_ip",
        "dst_ip",
        "dst_port",
        "protocol",
        "rule_id",
        "detection_source",
        "status",
    ]
    st.dataframe(df[[c for c in table_cols if c in df.columns]], use_container_width=True, hide_index=True, height=320)

    # Alert Investigation Detail & Triage Panel
    st.markdown("---")
    st.subheader("Alert Triage & Analyst Investigation")
    alert_ids = [a["alert_id"] for a in alerts]
    selected_id = st.selectbox(
        "Select Alert ID to Inspect / Update",
        alert_ids,
        format_func=lambda aid: next(
            (f"{aid} | [{a['severity']}] {a['detection_name']} ({a['src_ip']})" for a in alerts if a["alert_id"] == aid),
            aid,
        ),
    )

    selected_alert = db.get_alert_by_id(selected_id)
    if selected_alert:
        left, right = st.columns([1.4, 1])
        with left:
            st.markdown(
                f"#### {selected_alert['detection_name']} &nbsp; {severity_pill(selected_alert['severity'])}",
                unsafe_allow_html=True,
            )
            st.write(
                f"**Alert ID:** `{selected_alert['alert_id']}` | **Rule ID:** `{selected_alert['rule_id']}` | "
                f"**Engine:** `{selected_alert['detection_source']}`"
            )
            st.write(
                f"**Timestamp:** `{selected_alert['timestamp']}` | **Protocol:** `{selected_alert['protocol']}`"
            )
            st.write(
                f"**Source:** `{selected_alert['src_ip']}:{selected_alert.get('src_port') or '-'}`  →  "
                f"**Destination:** `{selected_alert['dst_ip']}:{selected_alert.get('dst_port') or '-'}`"
            )
            st.write(f"**Description:** {selected_alert['description']}")
            st.markdown("**Recommended Investigation Steps:**")
            for step in selected_alert.get("recommended_steps", []):
                st.markdown(f"- {step}")

        with right:
            with st.form(key=f"triage_form_{selected_id}"):
                status_choices = ["New", "Investigated", "False Positive"]
                current_idx = status_choices.index(selected_alert["status"]) if selected_alert["status"] in status_choices else 0
                new_status = st.selectbox("Investigation Status", status_choices, index=current_idx)
                notes_val = st.text_area(
                    "Analyst Notes",
                    value=selected_alert.get("analyst_notes", ""),
                    height=150,
                    placeholder="Document triage findings, ticket references, or verification evidence...",
                )
                submitted = st.form_submit_button("Save Triage Update", type="primary", use_container_width=True)
                if submitted:
                    db.update_alert(selected_id, status=new_status, analyst_notes=notes_val)
                    st.success(f"Updated {selected_id} -> Status: {new_status}")
                    st.rerun()
