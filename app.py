"""SentinelX — Intelligent Network Intrusion Detection and Threat Monitoring Platform."""

from __future__ import annotations

import os
import time
from pathlib import Path

import streamlit as st

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    _env_file = Path(__file__).resolve().parent / ".env"
    if _env_file.is_file():
        for _line in _env_file.read_text(encoding="utf-8").splitlines():
            _s = _line.strip()
            if _s and not _s.startswith("#") and "=" in _s:
                _k, _v = _s.split("=", 1)
                os.environ.setdefault(_k.strip(), _v.strip().strip('"').strip("'"))

from config.settings import APP_NAME, APP_VERSION, BEHAVIORAL_THRESHOLDS, DEFAULT_EVE_LOG_PATH
from core.attack_correlation import AttackCorrelationEngine
from core.event_processor import EventProcessor
from core.ip_intelligence import IPIntelligenceService
from core.risk_scoring import RiskScoringEngine
from core.suricata_manager import SuricataManager
from core.threat_detector import ThreatDetector
from dashboard.alerts import render_alerts_page
from dashboard.detection import render_intrusion_detection_page
from dashboard.intelligence import render_intelligence_page
from dashboard.incidents import render_incidents_page
from dashboard.monitoring import ingest_eve_updates, render_monitoring_page
from dashboard.overview import render_overview_page
from dashboard.pcap_analyzer import render_pcap_page
from dashboard.reports import render_reports_page
from dashboard.rules import render_rules_page
from dashboard.settings_about import render_settings_about_page
from dashboard.theme import inject_soc_css
from database.db_manager import DatabaseManager

PAGES = [
    "SOC Overview",
    "Live Network Monitoring",
    "Intrusion Detection",
    "Security Alerts",
    "Incident Investigation",
    "IDS Rule Management",
    "IP Threat Intelligence",
    "PCAP Analyzer",
    "Reports",
    "Settings and About",
]


def _get_services():
    """Cache lightweight stateful managers across Streamlit reruns."""
    if "db_manager" not in st.session_state:
        st.session_state["db_manager"] = DatabaseManager()
    if "suricata_manager" not in st.session_state:
        st.session_state["suricata_manager"] = SuricataManager()
    if "event_processor" not in st.session_state:
        st.session_state["event_processor"] = EventProcessor()
    if "risk_engine" not in st.session_state:
        st.session_state["risk_engine"] = RiskScoringEngine()
    if "correlator" not in st.session_state:
        st.session_state["correlator"] = AttackCorrelationEngine(
            risk_engine=st.session_state["risk_engine"]
        )
    if "ip_intel" not in st.session_state:
        st.session_state["ip_intel"] = IPIntelligenceService(
            db_manager=st.session_state["db_manager"]
        )

    thresholds = st.session_state.get("behavioral_thresholds", BEHAVIORAL_THRESHOLDS)
    detector = ThreatDetector(thresholds=thresholds)
    return (
        st.session_state["db_manager"],
        st.session_state["suricata_manager"],
        st.session_state["event_processor"],
        detector,
        st.session_state["correlator"],
        st.session_state["risk_engine"],
        st.session_state["ip_intel"],
    )


def main() -> None:
    st.set_page_config(
        page_title=f"{APP_NAME} | SOC NIDS Platform",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    inject_soc_css()

    db, suricata, processor, detector, correlator, risk_engine, ip_intel = _get_services()
    monitoring_active = suricata.is_monitoring_running()

    with st.sidebar:
        st.markdown(
            f"""
            <div style="padding: 8px 4px 14px 4px; border-bottom: 1px solid #1E2D4A; margin-bottom: 14px;">
                <div style="font-size: 1.35rem; font-weight: 700; color: #38BDF8; letter-spacing: -0.02em;">
                    SentinelX
                </div>
                <div style="font-size: 0.75rem; color: #94A3B8;">
                    Intelligent NIDS &bull; v{APP_VERSION}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # Operating Data Scope (strict isolation between Live, Demo, and PCAP)
        default_mode = st.session_state.get("data_mode", "demo")
        mode_labels = {
            "demo": "Demo Mode (SIMULATED)",
            "live": "Live Monitoring",
            "pcap": "Offline PCAP Scope",
        }
        selected_mode = st.radio(
            "Telemetry Scope",
            options=["demo", "live", "pcap"],
            index=["demo", "live", "pcap"].index(default_mode),
            format_func=lambda m: mode_labels[m],
        )
        st.session_state["data_mode"] = selected_mode

        if selected_mode == "demo" and db.count_events("demo") == 0:
            if st.button("Load Simulated SOC Data", type="primary", use_container_width=True):
                demo_events = processor.generate_demo_events(save_sample=True)
                demo_alerts = detector.analyze_events(demo_events, simulated=True)
                demo_incidents = correlator.correlate_alerts(demo_alerts)
                db.insert_events(demo_events, data_mode="demo")
                db.insert_alerts(demo_alerts, data_mode="demo")
                db.upsert_incidents(demo_incidents, data_mode="demo")
                st.rerun()

        st.markdown("---")
        page = st.radio("SOC Navigation", PAGES, index=0)

        st.markdown("---")
        auto_refresh = st.checkbox("Auto-refresh Live Telemetry (5s)", value=False)
        if auto_refresh and selected_mode == "live":
            eve_path = Path(DEFAULT_EVE_LOG_PATH)
            if eve_path.is_file():
                ingest_eve_updates(db, processor, detector, correlator, eve_path)

        st.caption(
            f"Suricata: {'Ready' if suricata.is_suricata_available() else 'Not Installed'} | "
            f"Sensor: {'Running' if monitoring_active else 'Idle'}"
        )

    # Route to selected page
    if page == "SOC Overview":
        render_overview_page(db, selected_mode, monitoring_active, auto_refresh=auto_refresh)
    elif page == "Live Network Monitoring":
        render_monitoring_page(db, suricata, processor, detector, correlator, selected_mode)
    elif page == "Intrusion Detection":
        render_intrusion_detection_page(db, selected_mode, monitoring_active)
    elif page == "Security Alerts":
        render_alerts_page(db, selected_mode, monitoring_active)
    elif page == "Incident Investigation":
        render_incidents_page(db, risk_engine, selected_mode, monitoring_active, ip_intel=ip_intel)
    elif page == "IDS Rule Management":
        render_rules_page(suricata, selected_mode, monitoring_active)
    elif page == "IP Threat Intelligence":
        render_intelligence_page(db, ip_intel, selected_mode, monitoring_active)
    elif page == "PCAP Analyzer":
        render_pcap_page(db, suricata, processor, detector, correlator, selected_mode, monitoring_active)
    elif page == "Reports":
        render_reports_page(db, selected_mode, monitoring_active)
    elif page == "Settings and About":
        render_settings_about_page(db, suricata, selected_mode, monitoring_active)

    if auto_refresh:
        time.sleep(5)
        st.rerun()


if __name__ == "__main__":
    main()
