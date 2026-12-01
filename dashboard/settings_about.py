"""Page 10: Settings & About — System Diagnostics, Thresholds, Ethics & Architecture."""

from __future__ import annotations

import os

import pandas as pd
import streamlit as st

from config.settings import (
    APP_NAME,
    APP_SUBTITLE,
    APP_VERSION,
    BEHAVIORAL_THRESHOLDS,
    HIGH_RISK_PORTS,
    MAX_PCAP_SIZE_MB,
    RISK_CLASSIFICATIONS,
)
from core.suricata_manager import SuricataManager
from dashboard.theme import render_page_header
from database.db_manager import DatabaseManager


def render_settings_about_page(
    db: DatabaseManager,
    suricata: SuricataManager,
    data_mode: str,
    monitoring_active: bool,
) -> None:
    render_page_header(
        "Settings & About",
        "System diagnostics, detection thresholds, dataset hygiene, and ethical usage guidelines",
        data_mode=data_mode,
        monitoring_active=monitoring_active,
    )

    env = suricata.get_environment_status()
    vt_set = bool(os.environ.get("VIRUSTOTAL_API_KEY", "").strip())

    col1, col2 = st.columns(2)
    with col1:
        st.subheader("System & Sensor Diagnostics")
        diag_rows = [
            {"Component": "Platform Version", "Value": f"{APP_NAME} v{APP_VERSION}"},
            {"Component": "Operating System", "Value": env["os"]},
            {"Component": "Suricata Installed", "Value": "Yes" if env["suricata_installed"] else "No"},
            {"Component": "Suricata Binary", "Value": env["suricata_binary"]},
            {"Component": "Suricata Version", "Value": env["suricata_version"]},
            {"Component": "Elevated Privileges", "Value": "Yes" if env["is_admin"] else "No (Standard User)"},
            {"Component": "EVE Log Path", "Value": env["eve_log_path"]},
            {"Component": "VirusTotal API Key", "Value": "Configured via env var" if vt_set else "Not set (Optional)"},
            {"Component": "PCAP Upload Limit", "Value": f"{MAX_PCAP_SIZE_MB} MB"},
            {"Component": "SQLite Database", "Value": str(db.db_path)},
        ]
        st.dataframe(pd.DataFrame(diag_rows), use_container_width=True, hide_index=True)

    with col2:
        st.subheader("Behavioral Detection Thresholds")
        st.caption("Runtime session thresholds for Python multi-event behavioral analytics:")
        thresholds = st.session_state.setdefault("behavioral_thresholds", dict(BEHAVIORAL_THRESHOLDS))
        with st.form("thresholds_form"):
            ps_ports = st.number_input("Port Scan Unique Ports", 3, 100, int(thresholds["port_scan_unique_ports"]))
            syn_cnt = st.number_input("SYN Flood Packet Count", 5, 500, int(thresholds["syn_flood_packet_count"]))
            bf_cnt = st.number_input("Brute-Force Attempt Count", 2, 100, int(thresholds["brute_force_attempts"]))
            icmp_cnt = st.number_input("ICMP Flood Packet Count", 5, 500, int(thresholds["icmp_flood_packet_count"]))
            dns_cnt = st.number_input("DNS Burst Query Count", 5, 500, int(thresholds["dns_burst_query_count"]))
            if st.form_submit_button("Apply Behavioral Thresholds"):
                thresholds["port_scan_unique_ports"] = int(ps_ports)
                thresholds["syn_flood_packet_count"] = int(syn_cnt)
                thresholds["brute_force_attempts"] = int(bf_cnt)
                thresholds["icmp_flood_packet_count"] = int(icmp_cnt)
                thresholds["dns_burst_query_count"] = int(dns_cnt)
                st.success("Updated behavioral detection thresholds for this session.")

    st.markdown("---")
    st.subheader("Threat Risk Score Reference & High-Risk Ports")
    r_col, p_col = st.columns(2)
    with r_col:
        st.dataframe(
            pd.DataFrame(
                [{"Min": lo, "Max": hi, "Classification": lbl} for lo, hi, lbl in RISK_CLASSIFICATIONS]
            ),
            use_container_width=True,
            hide_index=True,
        )
    with p_col:
        st.dataframe(
            pd.DataFrame(
                [{"Port": port, "Service / Indicator": desc} for port, desc in sorted(HIGH_RISK_PORTS.items())]
            ),
            use_container_width=True,
            hide_index=True,
        )

    st.markdown("---")
    st.subheader("Dataset Maintenance")
    m1, m2, m3 = st.columns(3)
    with m1:
        if st.button("Clear Demo (SIMULATED) Data", use_container_width=True):
            db.clear_data("demo")
            st.success("Cleared simulated demo records.")
    with m2:
        if st.button("Clear Offline PCAP Data", use_container_width=True):
            db.clear_data("pcap")
            st.success("Cleared offline PCAP records.")
    with m3:
        if st.button("Clear Live Monitoring Data", use_container_width=True):
            db.clear_data("live")
            st.warning("Cleared live monitoring records.")

    st.markdown("---")
    st.subheader(f"About {APP_NAME}")
    st.markdown(
        f"""
        **{APP_NAME} — {APP_SUBTITLE}** is a defensive network intrusion detection and SOC triage platform built with
        Suricata IDS, Python, Pandas, SQLite, Plotly, and Streamlit.

        **Security & Ethical Boundaries:**
        - Designed strictly for authorized network monitoring and controlled laboratory testing.
        - Never implements packet injection, ARP spoofing, MITM interception, or exploitation.
        - Never collects credentials or automatically modifies firewall rules.
        - Never uploads captured traffic to external APIs; private IPs are never queried externally.
        """
    )
