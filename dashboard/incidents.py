"""Page 5: Incident Investigation — Attack Correlation Engine, Threat Risk Scoring & Response."""

from __future__ import annotations

import os
from datetime import timedelta
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from config.settings import RISK_CLASSIFICATIONS, SEVERITY_LEVELS
from core.ip_intelligence import IPIntelligenceService
from core.risk_scoring import RiskScoringEngine
from dashboard.theme import (
    RISK_COLORS,
    SEVERITY_COLORS,
    apply_plotly_soc_theme,
    render_kpi_card,
    render_page_header,
    severity_pill,
)
from database.db_manager import DatabaseManager
from utils.helpers import parse_timestamp
from utils.report_generator import generate_incident_pdf_report


def summarize_incident_destinations(alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute unique destination IPs and targeted ports for an incident's alerts."""
    dst_ips = sorted({str(a["dst_ip"]).strip() for a in alerts if a.get("dst_ip")})
    ports_set = set()
    for al in alerts:
        port = al.get("dst_port")
        if port is not None and str(port).strip() != "":
            try:
                ports_set.add(int(port))
            except (TypeError, ValueError):
                continue
    targeted_ports = sorted(ports_set)

    if len(dst_ips) <= 2:
        dst_ips_summary = ", ".join(dst_ips) if dst_ips else "—"
    else:
        dst_ips_summary = f"{', '.join(dst_ips[:2])} (+{len(dst_ips) - 2} more)"

    if len(targeted_ports) <= 4:
        ports_summary = ", ".join(str(p) for p in targeted_ports) if targeted_ports else "—"
    else:
        ports_summary = f"{', '.join(str(p) for p in targeted_ports[:4])} (+{len(targeted_ports) - 4} more)"

    return {
        "unique_dst_count": len(dst_ips),
        "dst_ips": dst_ips,
        "targeted_ports": targeted_ports,
        "dst_ips_summary": dst_ips_summary,
        "ports_summary": ports_summary,
    }


def build_incident_timeline_figure(alerts: List[Dict[str, Any]]) -> Tuple[Optional[go.Figure], int]:
    """
    Build a chronological Plotly timeline for an incident's related alerts.
    Safely handles single-alert incidents and missing/invalid timestamps.
    """
    rows: List[Dict[str, Any]] = []
    skipped = 0
    for al in alerts:
        dt = parse_timestamp(str(al.get("timestamp") or ""))
        if dt is None:
            skipped += 1
            continue
        rows.append(
            {
                "dt": dt,
                "timestamp_str": dt.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "severity": al.get("severity", "Medium"),
                "attack_category": al.get("attack_category", "Policy / Anomaly"),
                "alert_id": al.get("alert_id", ""),
                "detection_name": al.get("detection_name", ""),
                "dst_ip": al.get("dst_ip", ""),
                "dst_port": al.get("dst_port") if al.get("dst_port") is not None else "—",
                "status": al.get("status", "New"),
            }
        )

    if not rows:
        return None, skipped

    rows.sort(key=lambda r: r["dt"])
    df_tl = pd.DataFrame(rows)

    fig = px.scatter(
        df_tl,
        x="dt",
        y="attack_category",
        color="severity",
        color_discrete_map=SEVERITY_COLORS,
        category_orders={"severity": list(SEVERITY_LEVELS)},
        hover_data={
            "dt": False,
            "timestamp_str": True,
            "alert_id": True,
            "detection_name": True,
            "dst_ip": True,
            "dst_port": True,
            "status": True,
            "severity": True,
            "attack_category": False,
        },
    )
    fig.update_traces(marker=dict(size=12, line=dict(width=1, color="#0F172A")))
    apply_plotly_soc_theme(fig, "Incident Alert Timeline (Chronological UTC)", height=280)

    # Pad x-axis range when all valid alerts share a single timestamp
    min_dt = rows[0]["dt"]
    max_dt = rows[-1]["dt"]
    if min_dt == max_dt:
        fig.update_xaxes(range=[min_dt - timedelta(minutes=2), max_dt + timedelta(minutes=2)])

    fig.update_xaxes(title_text="Timestamp (UTC)")
    fig.update_yaxes(title_text="")
    return fig, skipped


def render_incidents_page(
    db: DatabaseManager,
    risk_engine: RiskScoringEngine,
    data_mode: str,
    monitoring_active: bool,
    ip_intel: Optional[IPIntelligenceService] = None,
) -> None:
    render_page_header(
        "Incident Investigation",
        "Attack Correlation Engine & Transparent Threat Risk Scoring (0–100 Triage Priority)",
        data_mode=data_mode,
        monitoring_active=monitoring_active,
    )

    ip_service = ip_intel or IPIntelligenceService(db_manager=db)

    all_incidents = db.get_incidents(data_mode=data_mode)
    if not all_incidents:
        st.info(
            "No correlated incidents exist in the current scope yet. "
            "Incidents are automatically created when multiple related alerts or critical events share a source IP."
        )
        return

    top_score = max(i["risk_score"] for i in all_incidents)
    critical_inc = sum(1 for i in all_incidents if i["risk_classification"] == "Critical Risk")
    open_inc = sum(1 for i in all_incidents if i["status"] in ("Open", "Investigating"))

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Correlated Incidents", len(all_incidents), "#06B6D4", "Multi-alert groupings")
    with k2:
        render_kpi_card("Critical Risk Incidents", critical_inc, "#EF4444", "Score 80–100")
    with k3:
        render_kpi_card("Open / Investigating", open_inc, "#F97316", "Pending closure")
    with k4:
        render_kpi_card("Highest Risk Score", f"{top_score}/100", "#EAB308", "Triage priority")

    st.caption(
        "Analytical Note: Correlated alerts indicate repeated or multi-vector suspicious activity from a source IP. "
        "They do not prove a successful breach, and the Threat Risk Score is a triage priority metric rather than a probability of compromise."
    )

    # Filter & Search Bar
    risk_labels = [lbl for _, _, lbl in reversed(RISK_CLASSIFICATIONS)]
    with st.container():
        f1, f2, f3, f4, f5 = st.columns([2, 1.2, 1.1, 1.3, 1.3])
        with f1:
            search_q = st.text_input(
                "Search (Incident ID, Source IP, Attack Category)",
                placeholder="e.g. INC-A5BEE3C9, 192.168.56.102, Port Scanning",
            )
        with f2:
            status_filter = st.selectbox(
                "Incident Status",
                ["All", "Open", "Investigating", "Resolved", "False Positive"],
            )
        with f3:
            sev_filter = st.selectbox("Severity", ["All"] + list(SEVERITY_LEVELS))
        with f4:
            risk_filter = st.selectbox("Risk Classification", ["All"] + risk_labels)
        with f5:
            ip_filter = st.text_input("Source IP Filter", placeholder="e.g. 192.168.")

    incidents = db.get_incidents(
        data_mode=data_mode,
        status=status_filter,
        severity=sev_filter,
        risk_classification=risk_filter,
        src_ip=ip_filter,
        search=search_q,
    )

    st.caption(f"Showing **{len(incidents)}** of **{len(all_incidents)}** incident(s) in `{data_mode.upper()}` scope.")
    if not incidents:
        st.info("No incidents match the current filter criteria.")
        return

    # Batch-fetch all alerts referenced by visible incidents (chunked, no 2,000-record cap)
    referenced_ids = [
        aid
        for inc in incidents
        for aid in inc.get("related_alert_ids", [])
    ]
    alerts_by_id = {
        al["alert_id"]: al
        for al in db.get_alerts_by_ids(referenced_ids, data_mode=data_mode)
    }

    summary_rows = []
    for inc in incidents:
        inc_alerts = [alerts_by_id[aid] for aid in inc.get("related_alert_ids", []) if aid in alerts_by_id]
        dest_info = summarize_incident_destinations(inc_alerts)
        summary_rows.append(
            {
                "Incident ID": inc["incident_id"],
                "Source IP": inc["source_ip"],
                "Severity": inc["severity"],
                "Risk Score": f"{inc['risk_score']}/100",
                "Classification": inc["risk_classification"],
                "Total Alerts": inc["total_alerts"],
                "Unique Dst IPs": dest_info["unique_dst_count"],
                "Destination IPs": dest_info["dst_ips_summary"],
                "Targeted Ports": dest_info["ports_summary"],
                "Categories": ", ".join(inc.get("categories", [])),
                "First Detected": inc["first_detected"],
                "Last Detected": inc["last_detected"],
                "Status": inc["status"],
            }
        )

    st.dataframe(pd.DataFrame(summary_rows), use_container_width=True, hide_index=True)

    st.markdown("---")
    selected_inc_id = st.selectbox(
        "Select Incident to Investigate",
        [i["incident_id"] for i in incidents],
        format_func=lambda iid: next(
            (
                f"{iid} | {i['source_ip']} | Score {i['risk_score']}/100 ({i['risk_classification']}) | {i['status']}"
                for i in incidents
                if i["incident_id"] == iid
            ),
            iid,
        ),
    )

    inc = next(i for i in incidents if i["incident_id"] == selected_inc_id)
    related_alerts = db.get_alerts_by_ids(inc.get("related_alert_ids", []), data_mode=data_mode)
    dest_detail = summarize_incident_destinations(related_alerts)
    live_risk = risk_engine.calculate_risk_score(related_alerts, related_incident_count=1)

    # Local IP classification + cached intel only (never auto-uploads)
    ip_info = ip_service.lookup_ip(inc["source_ip"], use_external_api=False)
    vt_configured = bool(os.environ.get("VIRUSTOTAL_API_KEY", "").strip())

    col_left, col_right = st.columns([1.15, 1])
    with col_left:
        st.markdown(
            f"### {inc['incident_id']} — `{inc['source_ip']}` &nbsp; {severity_pill(inc['severity'])}",
            unsafe_allow_html=True,
        )
        st.write(
            f"**Status:** `{inc['status']}` | **First Detected:** `{inc['first_detected']}` | "
            f"**Last Detected:** `{inc['last_detected']}` | **Total Alerts:** `{inc['total_alerts']}`"
        )
        st.write(f"**Attack Categories:** {', '.join(inc.get('categories', []))}")

        dst_list_str = ", ".join(f"`{ip}`" for ip in dest_detail["dst_ips"]) if dest_detail["dst_ips"] else "None"
        port_list_str = (
            ", ".join(f"`{p}`" for p in dest_detail["targeted_ports"])
            if dest_detail["targeted_ports"]
            else "None (Layer-3 / ICMP)"
        )
        st.write(f"**Unique Destination IPs ({dest_detail['unique_dst_count']}):** {dst_list_str}")
        st.write(f"**Targeted Ports:** {port_list_str}")

        # IP Threat Intelligence Summary (local + cached; explicit opt-in for external API)
        st.markdown("#### Source IP Threat Intelligence")
        st.write(
            f"**IP Classification:** `{ip_info.get('ip_scope', 'Unknown')}` | "
            f"**Provider:** `{ip_info.get('provider', 'Local')}` | "
            f"**Cache:** `{'Cached' if ip_info.get('from_cache') else 'Local Evaluation'}`"
        )
        st.write(f"**Summary:** {ip_info.get('reputation_summary', 'Unavailable')}")
        if ip_info.get("provider") == "VirusTotal v3":
            st.write(
                f"**Votes:** Malicious `{ip_info.get('malicious_votes', 0)}` | "
                f"Suspicious `{ip_info.get('suspicious_votes', 0)}` | "
                f"Harmless `{ip_info.get('harmless_votes', 0)}` | "
                f"**Country:** `{ip_info.get('country') or 'Unknown'}` | **ASN:** `{ip_info.get('asn') or '-'}`"
            )
        if ip_info.get("ip_scope") == "Public" and vt_configured:
            if st.button("Query External Threat Intel (VirusTotal)", key=f"vt_lookup_{selected_inc_id}"):
                ext_res = ip_service.lookup_ip(inc["source_ip"], use_external_api=True)
                st.session_state[f"vt_last_{selected_inc_id}"] = ext_res
                st.rerun()
        elif ip_info.get("ip_scope") == "Public":
            st.caption("No external API key configured; displaying local/cached classification only.")

        st.markdown("#### Contributing Risk Factors")
        for reason in live_risk["reasons"]:
            st.markdown(f"- {reason}")

        st.markdown("#### Recommended Investigation Steps (Informational Only)")
        for step in inc.get("suggested_steps", []):
            st.markdown(f"- {step}")

    with col_right:
        score = live_risk["score"]
        classification = live_risk["classification"]
        gauge_color = RISK_COLORS.get(classification, "#38BDF8")

        fig_gauge = go.Figure(
            go.Indicator(
                mode="gauge+number",
                value=score,
                number={"suffix": "/100", "font": {"color": gauge_color, "size": 34}},
                title={"text": f"Threat Risk Score: {classification}", "font": {"color": "#E2E8F0", "size": 14}},
                gauge={
                    "axis": {"range": [0, 100], "tickcolor": "#94A3B8"},
                    "bar": {"color": gauge_color},
                    "bgcolor": "#0F172A",
                    "steps": [
                        {"range": [0, 29], "color": "rgba(34, 197, 94, 0.15)"},
                        {"range": [30, 59], "color": "rgba(234, 179, 8, 0.15)"},
                        {"range": [60, 79], "color": "rgba(249, 115, 22, 0.18)"},
                        {"range": [80, 100], "color": "rgba(239, 68, 68, 0.22)"},
                    ],
                },
            )
        )
        st.plotly_chart(apply_plotly_soc_theme(fig_gauge, height=250), use_container_width=True)

        breakdown = live_risk["breakdown"]
        bd_df = pd.DataFrame(
            [
                {"Factor": "Severity Weight (max 40)", "Points": breakdown["severity"]},
                {"Factor": "Alert Volume (max 20)", "Points": breakdown["volume"]},
                {"Factor": "Repetition Rate (max 15)", "Points": breakdown["frequency"]},
                {"Factor": "Category Diversity (max 15)", "Points": breakdown["diversity"]},
                {"Factor": "Correlated Activity (max 10)", "Points": breakdown["incident"]},
            ]
        )
        st.dataframe(bd_df, use_container_width=True, hide_index=True)

        # Individual Incident PDF Download
        inc_pdf = generate_incident_pdf_report(
            incident=inc,
            related_alerts=related_alerts,
            risk_result=live_risk,
            dest_summary=dest_detail,
            ip_intel=ip_info,
            data_mode=data_mode,
        )
        st.download_button(
            "Download Incident PDF Report",
            data=inc_pdf,
            file_name=f"sentinelx_incident_{selected_inc_id}.pdf",
            mime="application/pdf",
            use_container_width=True,
        )

    # Incident Timeline Visualization
    st.markdown("---")
    st.markdown("#### Incident Alert Timeline")
    tl_fig, skipped_ts = build_incident_timeline_figure(related_alerts)
    if tl_fig is not None:
        st.plotly_chart(tl_fig, use_container_width=True)
        if skipped_ts > 0:
            st.caption(f"{skipped_ts} alert(s) omitted from timeline due to missing or invalid timestamps.")
    else:
        st.info("Timeline unavailable: no valid alert timestamps found for this incident.")

    # Timestamped Analyst Investigation Worklog & Status Management
    st.markdown("---")
    st.markdown("#### Analyst Investigation Worklog & Status")
    legacy_notes = str(inc.get("analyst_notes") or "").strip()
    if legacy_notes:
        st.info(f"**Preserved Legacy Analyst Notes:** {legacy_notes}")

    worklog_entries = inc.get("worklog") or []
    if worklog_entries:
        wl_df = pd.DataFrame(
            [
                {
                    "Timestamp (UTC)": entry.get("timestamp", ""),
                    "Status": entry.get("status", ""),
                    "Investigation Note": entry.get("note", ""),
                }
                for entry in worklog_entries
            ]
        )
        st.dataframe(wl_df, use_container_width=True, hide_index=True)
    else:
        st.caption("No timestamped worklog entries recorded yet.")

    with st.form(key=f"inc_worklog_form_{selected_inc_id}"):
        statuses = ["Open", "Investigating", "Resolved", "False Positive"]
        idx = statuses.index(inc["status"]) if inc["status"] in statuses else 0
        c_st, c_nt = st.columns([1, 2])
        with c_st:
            new_status = st.selectbox("Incident Status", statuses, index=idx)
        with c_nt:
            new_note = st.text_area(
                "Append Investigation Worklog Entry",
                value="",
                height=90,
                placeholder="Record triage findings, firewall log checks, or escalation notes (appended with UTC timestamp)...",
            )
        if st.form_submit_button("Save Status & Append Worklog", type="primary"):
            db.add_incident_worklog(selected_inc_id, note=new_note, status=new_status)
            st.success(f"Incident {selected_inc_id} updated.")
            st.rerun()

    if related_alerts:
        st.markdown(f"#### Related Alerts in This Incident ({len(related_alerts)})")
        rel_df = pd.DataFrame(related_alerts)[
            [
                "alert_id",
                "timestamp",
                "severity",
                "attack_category",
                "detection_name",
                "src_ip",
                "dst_ip",
                "src_port",
                "dst_port",
                "protocol",
                "detection_source",
                "status",
                "description",
            ]
        ].rename(
            columns={
                "alert_id": "Alert ID",
                "timestamp": "Timestamp",
                "severity": "Severity",
                "attack_category": "Attack Category",
                "detection_name": "Detection Name",
                "src_ip": "Source IP",
                "dst_ip": "Destination IP",
                "src_port": "Source Port",
                "dst_port": "Destination Port",
                "protocol": "Protocol",
                "detection_source": "Detection Source",
                "status": "Alert Status",
                "description": "Description",
            }
        )
        st.dataframe(rel_df, use_container_width=True, hide_index=True)
