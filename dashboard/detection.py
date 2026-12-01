"""Page 3: Intrusion Detection Engine — Signature vs Behavioral Detection Inspector."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from config.settings import ATTACK_CATEGORIES
from dashboard.theme import render_kpi_card, render_page_header, severity_pill
from database.db_manager import DatabaseManager


def render_intrusion_detection_page(db: DatabaseManager, data_mode: str, monitoring_active: bool) -> None:
    render_page_header(
        "Intrusion Detection Engine",
        "Hybrid Suricata signature matching and Python stateful behavioral detection",
        data_mode=data_mode,
        monitoring_active=monitoring_active,
    )

    alerts = db.get_alerts(data_mode=data_mode, limit=1500)
    sig_alerts = [a for a in alerts if "Suricata" in a.get("detection_source", "")]
    beh_alerts = [a for a in alerts if "Behavioral" in a.get("detection_source", "")]

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Total Detections", len(alerts), "#06B6D4", "Combined engine output")
    with c2:
        render_kpi_card("Suricata Signature", len(sig_alerts), "#3B82F6", "Rule-based matches")
    with c3:
        render_kpi_card("Python Behavioral", len(beh_alerts), "#A855F7", "Multi-event sliding windows")
    with c4:
        covered = len({a.get("attack_category") for a in alerts})
        render_kpi_card("Active Categories", f"{covered} / {len(ATTACK_CATEGORIES)}", "#22C55E", "Attack vectors triggered")

    st.markdown("### Detection Coverage by Category")
    cat_rows = []
    for cat in ATTACK_CATEGORIES:
        cat_items = [a for a in alerts if a.get("attack_category") == cat]
        cat_rows.append(
            {
                "Attack Category": cat,
                "Suricata Signature": sum(1 for a in cat_items if "Suricata" in a.get("detection_source", "")),
                "Python Behavioral": sum(1 for a in cat_items if "Behavioral" in a.get("detection_source", "")),
                "Total Alerts": len(cat_items),
                "Highest Severity": (
                    "Critical"
                    if any(a["severity"] == "Critical" for a in cat_items)
                    else "High"
                    if any(a["severity"] == "High" for a in cat_items)
                    else "Medium"
                    if any(a["severity"] == "Medium" for a in cat_items)
                    else "Low"
                    if cat_items
                    else "None"
                ),
            }
        )
    st.dataframe(pd.DataFrame(cat_rows), use_container_width=True, hide_index=True)

    st.markdown("### Detailed Detection Inspector")
    source_filter = st.radio(
        "Filter by Detection Engine",
        ["All Detections", "Suricata Signature", "Python Behavioral"],
        horizontal=True,
    )
    filtered = alerts
    if source_filter != "All Detections":
        filtered = [a for a in alerts if a.get("detection_source") == source_filter]

    if not filtered:
        st.info("No detections match the selected engine filter.")
        return

    for al in filtered[:25]:
        with st.expander(
            f"[{al['severity']}] {al['detection_name']} — {al['src_ip']} -> {al['dst_ip']}:{al.get('dst_port') or '-'} ({al['detection_source']})"
        ):
            st.markdown(
                f"{severity_pill(al['severity'])} &nbsp; **Engine:** `{al['detection_source']}` "
                f"&nbsp; **Rule ID:** `{al['rule_id']}` &nbsp; **Protocol:** `{al['protocol']}`",
                unsafe_allow_html=True,
            )
            st.write(
                f"**Source:** `{al['src_ip']}:{al.get('src_port') or '-'}`  ->  "
                f"**Destination:** `{al['dst_ip']}:{al.get('dst_port') or '-'}` | "
                f"**Timestamp:** `{al['timestamp']}`"
            )
            st.write(f"**Description:** {al['description']}")
            st.markdown("**Recommended Investigation Steps:**")
            for step in al.get("recommended_steps", []):
                st.markdown(f"- {step}")
