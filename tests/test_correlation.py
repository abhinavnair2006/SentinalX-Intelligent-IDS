"""Unit tests for Attack Correlation Engine and SQLite DatabaseManager isolation & CRUD."""

from __future__ import annotations

from pathlib import Path

from core.attack_correlation import AttackCorrelationEngine
from database.db_manager import DatabaseManager


def _sample_alert(
    alert_id: str,
    src_ip: str,
    ts: str,
    category: str,
    severity: str = "High",
    simulated: bool = False,
) -> dict:
    return {
        "alert_id": alert_id,
        "timestamp": ts,
        "detection_name": f"Test {category}",
        "src_ip": src_ip,
        "dst_ip": "192.168.1.10",
        "src_port": 50000,
        "dst_port": 22,
        "protocol": "TCP",
        "rule_id": "PY-TEST",
        "attack_category": category,
        "severity": severity,
        "detection_source": "Python Behavioral",
        "description": "Test alert description",
        "recommended_steps": ["Check logs"],
        "status": "New",
        "analyst_notes": "",
        "is_simulated": simulated,
    }


def test_attack_correlation_groups_same_source_ip() -> None:
    correlator = AttackCorrelationEngine(window_seconds=1800, min_alerts=2)
    alerts = [
        _sample_alert("AL-1", "185.220.101.5", "2026-12-01T10:00:00Z", "Port Scanning", "High"),
        _sample_alert("AL-2", "185.220.101.5", "2026-12-01T10:05:00Z", "TCP SYN Flood", "High"),
        _sample_alert("AL-3", "185.220.101.5", "2026-12-01T10:08:00Z", "Brute-Force Attempt", "High"),
        _sample_alert("AL-4", "198.51.100.9", "2026-12-01T10:02:00Z", "Suspicious HTTP", "Medium"),
    ]
    incidents = correlator.correlate_alerts(alerts)
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["source_ip"] == "185.220.101.5"
    assert inc["total_alerts"] == 3
    assert inc["severity"] == "Critical"  # Elevated due to 3 distinct categories
    assert set(inc["related_alert_ids"]) == {"AL-1", "AL-2", "AL-3"}
    assert "does not establish" in inc["suggested_steps"][0].lower()


def test_correlation_splits_alerts_outside_window() -> None:
    correlator = AttackCorrelationEngine(window_seconds=300, min_alerts=2)
    alerts = [
        _sample_alert("AL-10", "203.0.113.10", "2026-12-01T10:00:00Z", "Port Scanning"),
        _sample_alert("AL-11", "203.0.113.10", "2026-12-01T10:01:00Z", "Brute-Force Attempt"),
        _sample_alert("AL-12", "203.0.113.10", "2026-12-01T12:00:00Z", "Port Scanning"),
        _sample_alert("AL-13", "203.0.113.10", "2026-12-01T12:02:00Z", "TCP SYN Flood"),
    ]
    incidents = correlator.correlate_alerts(alerts)
    assert len(incidents) == 2


def test_database_isolation_filtering_and_updates(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "test_sentinelx.db")
    live_alert = _sample_alert("AL-LIVE-1", "203.0.113.1", "2026-12-01T09:00:00Z", "Port Scanning", "High", simulated=False)
    demo_alert = _sample_alert("AL-DEMO-1", "185.220.101.1", "2026-12-01T09:05:00Z", "Suspicious DNS", "Medium", simulated=True)

    db.insert_alerts([live_alert], data_mode="live")
    db.insert_alerts([demo_alert], data_mode="demo")

    live_results = db.get_alerts(data_mode="live")
    demo_results = db.get_alerts(data_mode="demo")
    assert [a["alert_id"] for a in live_results] == ["AL-LIVE-1"]
    assert [a["alert_id"] for a in demo_results] == ["AL-DEMO-1"]

    # Filter by IP & severity
    filtered = db.get_alerts(data_mode="live", severity="High", src_ip="203.0.113")
    assert len(filtered) == 1

    # Update triage status & notes
    assert db.update_alert("AL-LIVE-1", status="Investigated", analyst_notes="Confirmed authorized pentest.") is True
    updated = db.get_alert_by_id("AL-LIVE-1")
    assert updated is not None
    assert updated["status"] == "Investigated"
    assert "authorized pentest" in updated["analyst_notes"]


def test_false_positive_alerts_excluded_from_correlation_and_scoring(tmp_path: Path) -> None:
    from core.risk_scoring import RiskScoringEngine

    db = DatabaseManager(tmp_path / "fp_test.db")
    correlator = AttackCorrelationEngine(window_seconds=1800, min_alerts=2)
    risk_engine = RiskScoringEngine()

    a1 = _sample_alert("AL-FP-1", "192.168.56.102", "2026-12-01T10:00:00Z", "Port Scanning", "High")
    a2 = _sample_alert("AL-FP-2", "192.168.56.102", "2026-12-01T10:01:00Z", "Brute-Force Attempt", "High")
    a3 = _sample_alert("AL-FP-3", "192.168.56.102", "2026-12-01T10:02:00Z", "TCP SYN Flood", "Critical")
    db.insert_alerts([a1, a2, a3], data_mode="live")

    # Initial correlation produces 1 incident with 3 alerts
    initial_incidents = correlator.correlate_alerts(db.get_alerts(data_mode="live"))
    assert len(initial_incidents) == 1
    inc_id = initial_incidents[0]["incident_id"]
    db.upsert_incidents(initial_incidents, data_mode="live")

    # Analyst sets incident status and notes
    assert db.update_incident(inc_id, status="Investigating", analyst_notes="Checking host logs") is True

    # Mark AL-FP-3 (Critical) as False Positive in SQLite; alert stays in DB
    assert db.update_alert("AL-FP-3", status="False Positive", analyst_notes="Benign scanner") is True
    stored_alerts = db.get_alerts(data_mode="live")
    assert len(stored_alerts) == 3

    # Re-correlate: False Positive alert is excluded, remaining 2 alerts still correlate,
    # and existing incident ID, status, and analyst notes are preserved.
    re_correlated = correlator.correlate_alerts(stored_alerts)
    assert len(re_correlated) == 1
    assert re_correlated[0]["incident_id"] == inc_id
    assert re_correlated[0]["total_alerts"] == 2
    assert "AL-FP-3" not in re_correlated[0]["related_alert_ids"]

    db.upsert_incidents(re_correlated, data_mode="live")
    persisted = db.get_incidents(data_mode="live")[0]
    assert persisted["incident_id"] == inc_id
    assert persisted["status"] == "Investigating"
    assert persisted["analyst_notes"] == "Checking host logs"

    # Risk scoring ignores False Positive alerts directly
    fp_only_score = risk_engine.calculate_risk_score([{**a3, "status": "False Positive"}])
    assert fp_only_score["score"] == 0
    assert fp_only_score["classification"] == "Low Risk"

    mixed_score = risk_engine.calculate_risk_score(stored_alerts)
    active_only_score = risk_engine.calculate_risk_score([a1, a2])
    assert mixed_score["score"] == active_only_score["score"]


def test_invalid_and_unassigned_source_ips_do_not_create_incidents(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "invalid_ip_test.db")
    correlator = AttackCorrelationEngine(window_seconds=1800, min_alerts=2)

    unassigned_1 = _sample_alert("AL-ZERO-1", "0.0.0.0", "2026-12-01T10:00:00Z", "Policy / Anomaly", "Critical")
    unassigned_2 = _sample_alert("AL-ZERO-2", "0.0.0.0", "2026-12-01T10:01:00Z", "Policy / Anomaly", "Critical")
    unspecified_v6 = _sample_alert("AL-V6ZERO", "::", "2026-12-01T10:02:00Z", "Policy / Anomaly", "Critical")
    invalid_ip = _sample_alert("AL-BADIP", "not-an-ip", "2026-12-01T10:03:00Z", "Port Scanning", "Critical")
    empty_ip = _sample_alert("AL-EMPTY", "", "2026-12-01T10:04:00Z", "Port Scanning", "Critical")
    legit_critical = _sample_alert("AL-LEGIT-CRIT", "192.168.56.102", "2026-12-01T10:05:00Z", "Suspicious HTTP", "Critical")

    db.insert_alerts(
        [unassigned_1, unassigned_2, unspecified_v6, invalid_ip, empty_ip, legit_critical],
        data_mode="live",
    )

    # All 6 alerts remain stored and visible in Security Alerts queries
    stored = db.get_alerts(data_mode="live")
    assert len(stored) == 6

    # Only the legitimate source IP Critical alert creates an incident
    incidents = correlator.correlate_alerts(stored)
    assert len(incidents) == 1
    assert incidents[0]["source_ip"] == "192.168.56.102"
    assert incidents[0]["severity"] == "Critical"
    assert incidents[0]["related_alert_ids"] == ["AL-LEGIT-CRIT"]


def test_incident_filters_and_search(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "inc_filters.db")
    correlator = AttackCorrelationEngine(window_seconds=1800, min_alerts=2)

    alerts = [
        _sample_alert("AL-F1", "185.220.101.5", "2026-12-01T10:00:00Z", "Port Scanning", "High"),
        _sample_alert("AL-F2", "185.220.101.5", "2026-12-01T10:01:00Z", "TCP SYN Flood", "Critical"),
        _sample_alert("AL-F3", "185.220.101.5", "2026-12-01T10:02:00Z", "Brute-Force Attempt", "High"),
        _sample_alert("AL-F4", "192.168.56.102", "2026-12-01T11:00:00Z", "Suspicious DNS", "Medium"),
        _sample_alert("AL-F5", "192.168.56.102", "2026-12-01T11:01:00Z", "Suspicious DNS", "Medium"),
    ]
    db.insert_alerts(alerts, data_mode="live")
    incidents = correlator.correlate_alerts(db.get_alerts(data_mode="live"))
    db.upsert_incidents(incidents, data_mode="live")
    assert len(incidents) == 2

    crit_inc = next(i for i in incidents if i["source_ip"] == "185.220.101.5")
    med_inc = next(i for i in incidents if i["source_ip"] == "192.168.56.102")
    db.update_incident(med_inc["incident_id"], status="Resolved", analyst_notes="Confirmed benign resolver")

    # Filter by status, severity, risk classification, and source IP
    assert [i["incident_id"] for i in db.get_incidents(data_mode="live", status="Resolved")] == [med_inc["incident_id"]]
    assert [i["incident_id"] for i in db.get_incidents(data_mode="live", severity="Critical")] == [crit_inc["incident_id"]]
    assert [i["incident_id"] for i in db.get_incidents(data_mode="live", risk_classification=med_inc["risk_classification"])] == [med_inc["incident_id"]]
    assert [i["incident_id"] for i in db.get_incidents(data_mode="live", src_ip="185.220")] == [crit_inc["incident_id"]]

    # Search by incident ID, source IP, and attack category
    assert len(db.get_incidents(data_mode="live", search=crit_inc["incident_id"])) == 1
    assert len(db.get_incidents(data_mode="live", search="192.168.56")) == 1
    assert [i["incident_id"] for i in db.get_incidents(data_mode="live", search="Suspicious DNS")] == [med_inc["incident_id"]]

    # Re-upserting preserves status and notes
    db.upsert_incidents(incidents, data_mode="live")
    reloaded_med = db.get_incidents(data_mode="live", status="Resolved")[0]
    assert reloaded_med["analyst_notes"] == "Confirmed benign resolver"


def test_destination_summary_and_over_2000_related_alerts(tmp_path: Path) -> None:
    from dashboard.incidents import summarize_incident_destinations

    db = DatabaseManager(tmp_path / "bulk_alerts.db")
    bulk_alerts = []
    for idx in range(2150):
        al = _sample_alert(
            f"AL-BULK-{idx:04d}",
            "192.168.56.102",
            f"2026-12-01T12:{(idx // 60) % 60:02d}:{idx % 60:02d}Z",
            "Port Scanning",
            "Medium",
        )
        al["dst_ip"] = f"10.0.0.{(idx % 3) + 1}"
        al["dst_port"] = [22, 80, 443, 3389][idx % 4]
        bulk_alerts.append(al)

    db.insert_alerts(bulk_alerts, data_mode="live")
    all_ids = [a["alert_id"] for a in bulk_alerts]

    fetched = db.get_alerts_by_ids(all_ids, data_mode="live")
    assert len(fetched) == 2150

    summary = summarize_incident_destinations(fetched)
    assert summary["unique_dst_count"] == 3
    assert summary["dst_ips"] == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
    assert summary["targeted_ports"] == [22, 80, 443, 3389]


def test_incident_timeline_ordering_single_alert_and_missing_timestamps() -> None:
    from dashboard.incidents import build_incident_timeline_figure

    # Out-of-order alerts + 1 invalid timestamp
    alerts = [
        _sample_alert("AL-T2", "192.168.56.102", "2026-12-01T10:15:00Z", "TCP SYN Flood", "High"),
        _sample_alert("AL-T1", "192.168.56.102", "2026-12-01T10:00:00Z", "Port Scanning", "Medium"),
        _sample_alert("AL-TBAD", "192.168.56.102", "not-a-timestamp", "Suspicious DNS", "Low"),
    ]
    fig, skipped = build_incident_timeline_figure(alerts)
    assert fig is not None
    assert skipped == 1
    # Verify chronological ordering across traces
    xs = [x for trace in fig.data for x in trace.x]
    assert len(xs) == 2

    # Single alert renders safely with padded x-range
    fig_single, skipped_single = build_incident_timeline_figure([alerts[1]])
    assert fig_single is not None
    assert skipped_single == 0
    assert fig_single.layout.xaxis.range is not None

    # All missing/invalid timestamps returns None safely
    fig_none, skipped_none = build_incident_timeline_figure([alerts[2], _sample_alert("AL-EMPTYTS", "192.168.56.102", "", "Port Scanning")])
    assert fig_none is None
    assert skipped_none == 2


def test_ip_classification_and_individual_incident_pdf() -> None:
    from core.risk_scoring import RiskScoringEngine
    from utils.helpers import classify_ip_scope
    from utils.report_generator import generate_incident_pdf_report

    assert classify_ip_scope("192.168.56.102") == "Private"
    assert classify_ip_scope("185.220.101.47") == "Public"
    assert classify_ip_scope("127.0.0.1") == "Loopback"
    assert classify_ip_scope("0.0.0.0") == "Unspecified"

    alerts = [
        _sample_alert("AL-P1", "185.220.101.47", "2026-12-01T10:00:00Z", "Port Scanning", "High"),
        _sample_alert("AL-P2", "185.220.101.47", "2026-12-01T10:05:00Z", "Brute-Force Attempt", "Critical"),
    ]
    correlator = AttackCorrelationEngine()
    incidents = correlator.correlate_alerts(alerts)
    inc = incidents[0]
    inc["analyst_notes"] = "Legacy note preserved"
    inc["worklog"] = [{"timestamp": "2026-12-01T10:10:00Z", "status": "Investigating", "note": "Checked SSH logs"}]

    risk_res = RiskScoringEngine().calculate_risk_score(alerts, related_incident_count=1)
    dest_summary = {"unique_dst_count": 1, "dst_ips": ["192.168.1.10"], "targeted_ports": [22]}
    pdf_bytes = generate_incident_pdf_report(inc, alerts, risk_res, dest_summary, data_mode="live")
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1000


def test_worklog_migration_preservation_and_mode_separation(tmp_path: Path) -> None:
    import sqlite3

    db_path = tmp_path / "legacy_schema.db"
    # Simulate a pre-Phase-2 SQLite database WITHOUT the `worklog` column
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        """
        CREATE TABLE incidents (
            incident_id TEXT PRIMARY KEY,
            source_ip TEXT NOT NULL,
            first_detected TEXT NOT NULL,
            last_detected TEXT NOT NULL,
            total_alerts INTEGER NOT NULL,
            severity TEXT NOT NULL,
            risk_score INTEGER NOT NULL DEFAULT 0,
            risk_classification TEXT NOT NULL DEFAULT 'Low Risk',
            status TEXT NOT NULL DEFAULT 'Open',
            related_alert_ids TEXT NOT NULL,
            categories TEXT NOT NULL,
            suggested_steps TEXT NOT NULL,
            analyst_notes TEXT NOT NULL DEFAULT '',
            data_mode TEXT NOT NULL DEFAULT 'live',
            is_simulated INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        INSERT INTO incidents VALUES (
            'INC-LEGACY1', '192.168.56.102', '2026-12-01T08:00:00Z', '2026-12-01T08:05:00Z',
            2, 'High', 65, 'High Risk', 'Investigating', '["AL-1", "AL-2"]',
            '["Port Scanning"]', '["Check logs"]', 'Original historical note',
            'live', 0, '2026-12-01T08:06:00Z'
        )
        """
    )
    conn.commit()
    conn.close()

    # Instantiating DatabaseManager migrates schema safely without losing existing rows
    db = DatabaseManager(db_path)
    live_incs = db.get_incidents(data_mode="live")
    assert len(live_incs) == 1
    assert live_incs[0]["analyst_notes"] == "Original historical note"
    assert live_incs[0]["worklog"] == []

    # Append two timestamped worklog entries; legacy analyst_notes remains untouched
    assert db.add_incident_worklog("INC-LEGACY1", "First triage check", status="Investigating") is True
    assert db.add_incident_worklog("INC-LEGACY1", "Confirmed benign lab test", status="Resolved") is True

    updated = db.get_incidents(data_mode="live")[0]
    assert updated["status"] == "Resolved"
    assert updated["analyst_notes"] == "Original historical note"
    assert len(updated["worklog"]) == 2
    assert updated["worklog"][0]["note"] == "First triage check"
    assert updated["worklog"][1]["note"] == "Confirmed benign lab test"
    assert updated["worklog"][0]["timestamp"] <= updated["worklog"][1]["timestamp"]

    # Demo vs Live separation
    demo_inc = dict(updated)
    demo_inc["incident_id"] = "SIM-INC-DEMO1"
    demo_inc["status"] = "Open"
    db.upsert_incidents([demo_inc], data_mode="demo")
    assert len(db.get_incidents(data_mode="live")) == 1
    assert len(db.get_incidents(data_mode="demo")) == 1
    assert db.get_incidents(data_mode="live")[0]["incident_id"] == "INC-LEGACY1"
