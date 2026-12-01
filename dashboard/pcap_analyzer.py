"""Page 8: Offline PCAP / PCAPNG Analyzer — Isolated from Live Network Monitoring."""

from __future__ import annotations

import uuid
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from config.settings import MAX_PCAP_SIZE_MB, PCAP_UPLOAD_DIR
from core.attack_correlation import AttackCorrelationEngine
from core.event_processor import EventProcessor
from core.suricata_manager import SuricataManager
from core.threat_detector import ThreatDetector
from dashboard.theme import (
    SEVERITY_COLORS,
    apply_plotly_soc_theme,
    render_kpi_card,
    render_page_header,
)
from database.db_manager import DatabaseManager
from utils.helpers import validate_pcap_upload


def render_pcap_page(
    db: DatabaseManager,
    suricata: SuricataManager,
    processor: EventProcessor,
    detector: ThreatDetector,
    correlator: AttackCorrelationEngine,
    data_mode: str,
    monitoring_active: bool,
) -> None:
    render_page_header(
        "PCAP Analyzer",
        "Offline PCAP & PCAPNG forensic inspection (strictly isolated from live monitoring)",
        data_mode="pcap",
        monitoring_active=monitoring_active,
    )

    st.info(
        f"Upload a `.pcap` or `.pcapng` capture (max **{MAX_PCAP_SIZE_MB} MB**). "
        "SentinelX uses Suricata (`suricata -r`) when installed, and falls back to Scapy packet inspection "
        "for protocol statistics and behavioral intrusion detection."
    )

    uploaded = st.file_uploader(
        "Select PCAP / PCAPNG Capture File",
        type=["pcap", "pcapng", "cap"],
        accept_multiple_files=False,
    )

    if uploaded is not None:
        raw_bytes = uploaded.getvalue()
        is_valid, val_msg = validate_pcap_upload(uploaded.name, len(raw_bytes), raw_bytes[:8])
        if not is_valid:
            st.error(f"Upload rejected: {val_msg}")
        else:
            if st.button("Run Offline PCAP Analysis", type="primary"):
                safe_name = f"{uuid.uuid4().hex[:8]}_{Path(uploaded.name).name}"
                dest_path = PCAP_UPLOAD_DIR / safe_name
                dest_path.write_bytes(raw_bytes)

                with st.spinner("Inspecting packet capture..."):
                    db.clear_data("pcap")
                    engine_used = "Scapy Offline Packet Parser + Python Behavioral Engine"
                    events = []

                    # Try Suricata offline PCAP mode first if available
                    if suricata.is_suricata_available():
                        ok_suri, suri_msg, eve_file = suricata.analyze_pcap_with_suricata(dest_path)
                        if ok_suri and eve_file:
                            events = processor.parse_eve_file(eve_file)
                            engine_used = "Suricata IDS (-r offline) + Python Behavioral Engine"
                        else:
                            st.warning(f"Suricata offline run unavailable ({suri_msg}); falling back to Scapy.")

                    if not events:
                        events, _ = processor.parse_pcap_with_scapy(dest_path)

                    alerts = detector.analyze_events(events, simulated=False)
                    incidents = correlator.correlate_alerts(alerts)

                    db.insert_events(events, data_mode="pcap")
                    db.insert_alerts(alerts, data_mode="pcap")
                    db.upsert_incidents(incidents, data_mode="pcap")
                    st.session_state["pcap_engine_used"] = engine_used
                    st.session_state["pcap_filename"] = uploaded.name

                st.success(
                    f"Completed analysis of `{uploaded.name}` using **{engine_used}**: "
                    f"{len(events)} event(s), {len(alerts)} alert(s), {len(incidents)} incident(s)."
                )

    # Display PCAP results stored in isolated 'pcap' scope
    pcap_events = db.get_events(data_mode="pcap", limit=5000)
    pcap_alerts = db.get_alerts(data_mode="pcap", limit=1000)
    pcap_incidents = db.get_incidents(data_mode="pcap")

    if not pcap_events:
        st.caption("No offline PCAP analysis results loaded yet.")
        return

    if st.session_state.get("pcap_filename"):
        st.caption(
            f"Active PCAP Artifact: `{st.session_state['pcap_filename']}` | "
            f"Engine: **{st.session_state.get('pcap_engine_used', 'Offline Analyzer')}**"
        )

    k1, k2, k3, k4 = st.columns(4)
    with k1:
        render_kpi_card("Parsed Packets/Events", len(pcap_events), "#06B6D4")
    with k2:
        render_kpi_card("Generated Alerts", len(pcap_alerts), "#EF4444")
    with k3:
        render_kpi_card("Correlated Incidents", len(pcap_incidents), "#F97316")
    with k4:
        uniq_ips = len({e["src_ip"] for e in pcap_events if e.get("src_ip")})
        render_kpi_card("Unique Source IPs", uniq_ips, "#38BDF8")

    df_ev = pd.DataFrame(pcap_events)
    c_left, c_right = st.columns(2)
    with c_left:
        proto_counts = df_ev["protocol"].fillna("UNKNOWN").value_counts().reset_index()
        proto_counts.columns = ["Protocol", "Packets"]
        fig_p = px.pie(proto_counts, names="Protocol", values="Packets", hole=0.45)
        st.plotly_chart(apply_plotly_soc_theme(fig_p, "PCAP Protocol Statistics"), use_container_width=True)

    with c_right:
        src_counts = df_ev["src_ip"].value_counts().head(10).reset_index()
        src_counts.columns = ["Source IP", "Packets"]
        fig_ip = px.bar(src_counts, x="Source IP", y="Packets", color="Packets", color_continuous_scale=["#0284C7", "#22D3EE"])
        fig_ip.update_layout(coloraxis_showscale=False)
        st.plotly_chart(apply_plotly_soc_theme(fig_ip, "Top Source IPs in Capture"), use_container_width=True)

    if pcap_alerts:
        df_al = pd.DataFrame(pcap_alerts)
        df_al["ts"] = pd.to_datetime(df_al["timestamp"], errors="coerce")
        fig_tl = px.scatter(
            df_al.dropna(subset=["ts"]),
            x="ts",
            y="attack_category",
            color="severity",
            color_discrete_map=SEVERITY_COLORS,
            hover_data=["detection_name", "src_ip", "dst_ip", "dst_port"],
        )
        fig_tl.update_traces(marker=dict(size=11))
        st.plotly_chart(apply_plotly_soc_theme(fig_tl, "PCAP Attack Timeline"), use_container_width=True)
        st.subheader("PCAP Security Alerts")
        st.dataframe(
            df_al[["alert_id", "timestamp", "severity", "attack_category", "detection_name", "src_ip", "dst_ip", "dst_port", "rule_id"]],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No suspicious indicators triggered in this packet capture.")

    st.subheader("Source & Destination Communication Pairs")
    pairs = (
        df_ev.groupby(["src_ip", "dst_ip", "protocol"])
        .size()
        .reset_index(name="Packet Count")
        .sort_values("Packet Count", ascending=False)
        .head(25)
    )
    st.dataframe(pairs, use_container_width=True, hide_index=True)

    if st.button("Clear PCAP Analysis Results"):
        db.clear_data("pcap")
        st.session_state.pop("pcap_filename", None)
        st.rerun()
