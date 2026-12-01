"""Page 2: Live Network Monitoring — Suricata control, EVE JSON ingestion, and Demo Mode."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, Dict

import pandas as pd
import streamlit as st

from config.settings import DEFAULT_EVE_LOG_PATH
from core.attack_correlation import AttackCorrelationEngine
from core.event_processor import EventProcessor
from core.suricata_manager import SuricataManager
from core.threat_detector import ThreatDetector
from dashboard.theme import render_kpi_card, render_page_header
from database.db_manager import DatabaseManager


def ingest_eve_updates(
    db: DatabaseManager,
    processor: EventProcessor,
    detector: ThreatDetector,
    correlator: AttackCorrelationEngine,
    eve_path: Path,
) -> Dict[str, int]:
    """Read new EVE JSON lines incrementally, detect threats, correlate incidents, and persist."""
    new_events = processor.read_new_eve_events(eve_path)
    if not new_events:
        return {"events": 0, "alerts": 0, "incidents": 0}

    db.insert_events(new_events, data_mode="live")
    # Analyze newly ingested events directly (avoids dropping alerts in batches > 300 lines)
    # and also evaluate the recent stored window for multi-event behavioral context.
    new_alerts = detector.analyze_events(new_events, simulated=False)
    recent_window = db.get_events(data_mode="live", limit=300)
    window_alerts = detector.analyze_events(recent_window, simulated=False)

    deduped_alerts = list({al["alert_id"]: al for al in (new_alerts + window_alerts)}.values())
    inserted_alerts = db.insert_alerts(deduped_alerts, data_mode="live")

    all_live_alerts = db.get_alerts(data_mode="live", limit=1500)
    incidents = correlator.correlate_alerts(all_live_alerts)
    db.upsert_incidents(incidents, data_mode="live")
    return {"events": len(new_events), "alerts": inserted_alerts, "incidents": len(incidents)}


def render_monitoring_page(
    db: DatabaseManager,
    suricata: SuricataManager,
    processor: EventProcessor,
    detector: ThreatDetector,
    correlator: AttackCorrelationEngine,
    data_mode: str,
) -> None:
    env = suricata.get_environment_status()
    render_page_header(
        "Live Network Monitoring",
        "Authorized network interface capture via Suricata IDS and continuous EVE JSON stream processing",
        data_mode=data_mode,
        monitoring_active=env["process_running"],
    )

    # Environment & Readiness Cards
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card(
            "Suricata Engine",
            "Installed" if env["suricata_installed"] else "Unavailable",
            "#22C55E" if env["suricata_installed"] else "#F97316",
            env["suricata_version"][:38],
        )
    with c2:
        render_kpi_card(
            "Privileges",
            "Elevated" if env["is_admin"] else "Standard User",
            "#22C55E" if env["is_admin"] else "#EAB308",
            "Admin/Root needed for NIC capture",
        )
    with c3:
        live_stats = db.get_dashboard_stats(data_mode="live")
        render_kpi_card("Live Events Logged", f"{live_stats['total_events']:,}", "#38BDF8", "Real capture DB")
    with c4:
        render_kpi_card("Live Alerts", f"{live_stats['total_alerts']:,}", "#EF4444", "Real detections")

    if not env["suricata_installed"]:
        st.warning(
            "Suricata IDS binary was not detected on this system. Live NIC capture requires Suricata "
            "(plus Npcap on Windows). You can still:\n"
            "1. Switch to **Demo Mode (SIMULATED)** below or in the sidebar to evaluate all SOC workflows.\n"
            "2. Point SentinelX to an external `eve.json` log produced on a separate sensor.\n"
            "3. Upload a `.pcap`/`.pcapng` file in **PCAP Analyzer**."
        )

    tab_live, tab_eve, tab_demo = st.tabs(
        ["Live Sensor Control", "External EVE JSON Stream", "Demo Mode (SIMULATED)"]
    )

    # ------------------------------------------------------------------
    # Tab 1: Suricata Interface Selection & Control
    # ------------------------------------------------------------------
    with tab_live:
        interfaces = suricata.list_network_interfaces()
        if not interfaces:
            st.error("No network interfaces could be enumerated via psutil.")
        else:
            iface_labels = [
                f"{i['name']}  |  {'UP' if i['is_up'] else 'DOWN'}  |  IPv4: {', '.join(i['ipv4']) or 'None'}"
                for i in interfaces
            ]
            selected_idx = st.selectbox(
                "Select Authorized Network Interface",
                range(len(interfaces)),
                format_func=lambda idx: iface_labels[idx],
            )
            chosen_iface = interfaces[selected_idx]["name"]

            st.caption(
                "Ethical notice: Only start monitoring on network interfaces you own or have explicit authorization to monitor."
            )

            col_btn1, col_btn2, col_btn3 = st.columns(3)
            with col_btn1:
                if st.button("Start Suricata Monitoring", type="primary", use_container_width=True):
                    ok, msg = suricata.start_live_monitoring(chosen_iface)
                    if ok:
                        sid = f"SESS-{uuid.uuid4().hex[:8].upper()}"
                        st.session_state["active_session_id"] = sid
                        db.record_session_start(sid, chosen_iface, "live")
                        st.success(msg)
                    else:
                        st.error(msg)
            with col_btn2:
                if st.button("Stop Monitoring", use_container_width=True):
                    ok, msg = suricata.stop_live_monitoring()
                    sid = st.session_state.pop("active_session_id", None)
                    if sid:
                        s = db.get_dashboard_stats("live")
                        db.record_session_stop(sid, s["total_events"], s["total_alerts"])
                    if ok:
                        st.success(msg)
                    else:
                        st.info(msg)
            with col_btn3:
                if st.button("Poll Live EVE Log Now", use_container_width=True):
                    res = ingest_eve_updates(db, processor, detector, correlator, DEFAULT_EVE_LOG_PATH)
                    st.info(f"Ingested {res['events']} new event(s), {res['alerts']} new alert(s).")

            with st.expander("Detected Network Interfaces Inventory"):
                st.dataframe(pd.DataFrame(interfaces), use_container_width=True, hide_index=True)

    # ------------------------------------------------------------------
    # Tab 2: Lightweight Separate-Sensor EVE JSON Ingestion
    # ------------------------------------------------------------------
    with tab_eve:
        st.markdown(
            "On low-RAM laptops or distributed setups, you can run Suricata independently and point "
            "SentinelX to its `eve.json` output file."
        )
        eve_input = st.text_input("EVE JSON Log File Path", value=str(DEFAULT_EVE_LOG_PATH))
        col_e1, col_e2 = st.columns(2)
        with col_e1:
            if st.button("Ingest New EVE Events", use_container_width=True):
                target_path = Path(eve_input.strip())
                if not target_path.is_file():
                    st.error(f"File not found: {target_path}")
                else:
                    res = ingest_eve_updates(db, processor, detector, correlator, target_path)
                    st.success(
                        f"Processed {res['events']} new EVE event(s), generated {res['alerts']} alert(s), "
                        f"updated {res['incidents']} incident(s)."
                    )
        with col_e2:
            if st.button("Reset EVE Read Offset", use_container_width=True):
                processor.reset_tail_offset(Path(eve_input.strip()))
                st.info("EVE log tail offset reset to beginning of file.")

    # ------------------------------------------------------------------
    # Tab 3: Isolated Demo Mode (SIMULATED)
    # ------------------------------------------------------------------
    with tab_demo:
        st.warning(
            "All events generated here are **SIMULATED** synthetic telemetry stored separately from real live traffic."
        )
        col_d1, col_d2 = st.columns(2)
        with col_d1:
            seed_val = st.number_input("Simulation Scenario Seed", min_value=1, max_value=9999, value=42, step=1)
        with col_d2:
            st.write("")
            st.write("")
            if st.button("Generate & Load Simulated SOC Dataset", type="primary", use_container_width=True):
                db.clear_data("demo")
                demo_events = processor.generate_demo_events(seed=int(seed_val), save_sample=True)
                demo_alerts = detector.analyze_events(demo_events, simulated=True)
                demo_incidents = correlator.correlate_alerts(demo_alerts)
                db.insert_events(demo_events, data_mode="demo")
                db.insert_alerts(demo_alerts, data_mode="demo")
                db.upsert_incidents(demo_incidents, data_mode="demo")
                st.session_state["data_mode"] = "demo"
                st.success(
                    f"Loaded {len(demo_events)} SIMULATED events, {len(demo_alerts)} SIMULATED alerts, "
                    f"and {len(demo_incidents)} correlated incidents."
                )

        if st.button("Clear Simulated Demo Data"):
            db.clear_data("demo")
            st.info("Simulated demo dataset cleared.")

    # ------------------------------------------------------------------
    # Live / Active Mode Network Event Stream Table
    # ------------------------------------------------------------------
    st.subheader(f"Recent Network Events ({data_mode.upper()} Scope)")
    events = db.get_events(data_mode=data_mode, limit=250)
    if not events:
        st.info(f"No events stored yet for `{data_mode}` mode.")
    else:
        df = pd.DataFrame(events)
        display_cols = [
            "timestamp",
            "event_type",
            "protocol",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "tcp_flags",
            "dns_query",
            "http_uri",
            "payload_summary",
        ]
        existing_cols = [c for c in display_cols if c in df.columns]
        st.dataframe(df[existing_cols], use_container_width=True, hide_index=True, height=360)

    sessions = db.get_recent_sessions(limit=5)
    if sessions:
        with st.expander("Recent Live Monitoring Sessions"):
            st.dataframe(pd.DataFrame(sessions), use_container_width=True, hide_index=True)
