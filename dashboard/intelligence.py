"""Page 7: IP Threat Intelligence — Scope Classification, Optional VirusTotal & SQLite Cache."""

from __future__ import annotations

import os

import pandas as pd
import streamlit as st

from core.ip_intelligence import IPIntelligenceService
from dashboard.theme import render_kpi_card, render_page_header
from database.db_manager import DatabaseManager


def render_intelligence_page(
    db: DatabaseManager,
    ip_service: IPIntelligenceService,
    data_mode: str,
    monitoring_active: bool,
) -> None:
    render_page_header(
        "IP Threat Intelligence",
        "Private/Public IP classification, cached reputation history, and optional VirusTotal v3 enrichment",
        data_mode=data_mode,
        monitoring_active=monitoring_active,
    )

    vt_configured = bool(os.environ.get("VIRUSTOTAL_API_KEY", "").strip())
    st.info(
        f"External API Status: **{'VirusTotal API Key Configured' if vt_configured else 'Offline Local Mode (No API Key Required)'}**. "
        "SentinelX never automatically uploads captured traffic or queries private/internal IPs externally."
    )

    alerts = db.get_alerts(data_mode=data_mode, limit=1000)
    alert_ips = sorted({a["src_ip"] for a in alerts if a.get("src_ip")})

    col_in1, col_in2 = st.columns([2, 1])
    with col_in1:
        manual_ip = st.text_input("Enter IP Address to Investigate", placeholder="e.g. 185.220.101.47 or 192.168.10.35")
    with col_in2:
        selected_alert_ip = st.selectbox("Or Pick from Current Alert Source IPs", ["(None)"] + alert_ips)

    target_ip = manual_ip.strip() or ("" if selected_alert_ip == "(None)" else selected_alert_ip)
    use_external = st.checkbox(
        "Query VirusTotal API for public IPs (if VIRUSTOTAL_API_KEY is set)",
        value=vt_configured,
    )

    if st.button("Analyze IP Address", type="primary"):
        if not target_ip:
            st.warning("Please enter or select an IP address.")
        else:
            result = ip_service.lookup_ip(target_ip, use_external_api=use_external)
            if not result.get("valid"):
                st.error(result["reputation_summary"])
            else:
                k1, k2, k3, k4 = st.columns(4)
                with k1:
                    render_kpi_card("IP Scope", result["ip_scope"], "#38BDF8", result["ip_address"])
                with k2:
                    mal = int(result.get("malicious_votes", 0))
                    render_kpi_card("Malicious Votes", mal, "#EF4444" if mal > 0 else "#22C55E", result["provider"])
                with k3:
                    render_kpi_card("Country", result.get("country") or "Unknown", "#06B6D4", f"ASN {result.get('asn') or '-'}")
                with k4:
                    render_kpi_card("Cache Status", "Cached" if result.get("from_cache") else "Fresh", "#A855F7", result.get("cached_at", "")[:19])

                st.success(f"**Reputation Summary:** {result['reputation_summary']}")
                if result.get("as_owner"):
                    st.write(f"**AS Owner / Network:** {result['as_owner']}")

                # Show matching local alerts for this IP
                matching = [a for a in alerts if a.get("src_ip") == target_ip or a.get("dst_ip") == target_ip]
                if matching:
                    st.markdown(f"#### Local Telemetry Involving `{target_ip}` ({len(matching)} alert(s))")
                    st.dataframe(
                        pd.DataFrame(matching)[["alert_id", "timestamp", "severity", "attack_category", "detection_name", "dst_ip", "dst_port"]],
                        use_container_width=True,
                        hide_index=True,
                    )

    # Batch classify current alert IPs locally without external calls
    if alert_ips:
        st.markdown("---")
        st.subheader("Source IP Scope Summary (Current Dataset)")
        rows = []
        for ip in alert_ips[:25]:
            info = ip_service.lookup_ip(ip, use_external_api=False)
            rows.append(
                {
                    "IP Address": ip,
                    "Scope": info["ip_scope"],
                    "Alert Count": sum(1 for a in alerts if a["src_ip"] == ip),
                    "Reputation Summary": info["reputation_summary"],
                    "Cached At": info.get("cached_at", ""),
                }
            )
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
