"""Unit tests for signature-based and Python behavioral threat detections."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from core.threat_detector import ThreatDetector
from utils.helpers import normalize_severity


def _ts(offset_sec: int) -> str:
    base = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    return (base + timedelta(seconds=offset_sec)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_severity_normalization() -> None:
    assert normalize_severity(1) == "Critical"
    assert normalize_severity(2) == "High"
    assert normalize_severity("med") == "Medium"
    assert normalize_severity("INFO") == "Low"


def test_suricata_signature_distinction() -> None:
    detector = ThreatDetector()
    events = [
        {
            "timestamp": _ts(0),
            "event_type": "alert",
            "src_ip": "203.0.113.5",
            "src_port": 50000,
            "dst_ip": "10.0.0.5",
            "dst_port": 80,
            "protocol": "HTTP",
            "suricata_alert": {
                "signature_id": 1000007,
                "signature": "SentinelX Suspicious HTTP - Directory Traversal Probe",
                "category": "Web Application Attack",
                "severity": 2,
            },
        }
    ]
    alerts = detector.analyze_events(events)
    assert len(alerts) == 1
    assert alerts[0]["detection_source"] == "Suricata Signature"
    assert alerts[0]["rule_id"] == "SID-1000007"
    assert alerts[0]["severity"] == "High"
    assert len(alerts[0]["recommended_steps"]) > 0


def test_behavioral_port_scan_and_brute_force() -> None:
    detector = ThreatDetector(
        thresholds={
            "port_scan_unique_ports": 5,
            "port_scan_window_seconds": 60,
            "brute_force_attempts": 4,
            "brute_force_window_seconds": 60,
        }
    )
    events = [
        {
            "timestamp": _ts(i * 2),
            "event_type": "flow",
            "src_ip": "198.51.100.77",
            "src_port": 40000 + i,
            "dst_ip": "10.0.0.10",
            "dst_port": 100 + i,
            "protocol": "TCP",
            "tcp_flags": "S",
        }
        for i in range(6)
    ] + [
        {
            "timestamp": _ts(20 + i * 3),
            "event_type": "flow",
            "src_ip": "198.51.100.77",
            "src_port": 50000 + i,
            "dst_ip": "10.0.0.10",
            "dst_port": 22,
            "protocol": "TCP",
            "tcp_flags": "S",
        }
        for i in range(5)
    ]

    alerts = detector.analyze_events(events)
    categories = {a["attack_category"] for a in alerts}
    assert "Port Scanning" in categories
    assert "Brute-Force Attempt" in categories
    assert all(a["detection_source"] == "Python Behavioral" for a in alerts)


def test_behavioral_syn_icmp_dns_http_and_high_risk_ports() -> None:
    detector = ThreatDetector(
        thresholds={
            "syn_flood_packet_count": 10,
            "syn_flood_window_seconds": 30,
            "icmp_flood_packet_count": 8,
            "icmp_flood_window_seconds": 30,
        }
    )
    events = []
    # SYN burst
    for i in range(12):
        events.append(
            {
                "timestamp": _ts(i),
                "event_type": "flow",
                "src_ip": "203.0.113.99",
                "src_port": 30000 + i,
                "dst_ip": "10.0.0.20",
                "dst_port": 443,
                "protocol": "TCP",
                "tcp_flags": "S",
            }
        )
    # ICMP burst
    for i in range(9):
        events.append(
            {
                "timestamp": _ts(30 + i),
                "event_type": "icmp",
                "src_ip": "203.0.113.88",
                "dst_ip": "10.0.0.20",
                "protocol": "ICMP",
            }
        )
    # Suspicious DNS + HTTP + High-risk port 4444
    events.extend(
        [
            {
                "timestamp": _ts(50),
                "event_type": "dns",
                "src_ip": "10.0.0.45",
                "dst_ip": "10.0.0.2",
                "dst_port": 53,
                "protocol": "DNS",
                "dns_query": "k8m2z9x4q1p7v6n3r5t8w.xyz",
            },
            {
                "timestamp": _ts(55),
                "event_type": "http",
                "src_ip": "203.0.113.50",
                "dst_ip": "10.0.0.20",
                "dst_port": 80,
                "protocol": "HTTP",
                "http_uri": "/login.php?user=1' OR '1'='1",
                "http_user_agent": "sqlmap/1.7",
            },
            {
                "timestamp": _ts(60),
                "event_type": "flow",
                "src_ip": "10.0.0.45",
                "dst_ip": "203.0.113.120",
                "dst_port": 4444,
                "protocol": "TCP",
                "tcp_flags": "S",
            },
        ]
    )

    alerts = detector.analyze_events(events)
    categories = {a["attack_category"] for a in alerts}
    assert "TCP SYN Flood" in categories
    assert "ICMP Flood" in categories
    assert "Suspicious DNS" in categories
    assert "Suspicious HTTP" in categories
    assert "High-Risk Port Activity" in categories


def test_suricata_alert_action_allowed_severity_3_and_1() -> None:
    import json
    from core.event_processor import EventProcessor

    processor = EventProcessor()
    detector = ThreatDetector()

    icmp_line = json.dumps(
        {
            "timestamp": "2026-12-01T03:00:03.282457-0500",
            "event_type": "alert",
            "src_ip": "192.168.56.102",
            "dest_ip": "192.168.56.1",
            "proto": "ICMP",
            "alert": {
                "action": "allowed",
                "gid": 1,
                "signature_id": 1000001,
                "rev": 1,
                "signature": "SENTINELX ICMP TEST ALERT",
                "category": "",
                "severity": 3,
            },
        }
    )
    dhcp_line = json.dumps(
        {
            "timestamp": "2026-12-01T02:44:00.852411-0500",
            "event_type": "alert",
            "src_ip": "192.168.56.102",
            "src_port": 68,
            "dest_ip": "192.168.56.100",
            "dest_port": 67,
            "proto": "UDP",
            "alert": {
                "action": "allowed",
                "gid": 1,
                "signature_id": 2022973,
                "rev": 1,
                "signature": "ET INFO Possible Kali Linux hostname in DHCP Request Packet",
                "category": "Potential Corporate Privacy Violation",
                "severity": 1,
            },
        }
    )

    parsed = [processor.parse_eve_line(icmp_line), processor.parse_eve_line(dhcp_line)]
    alerts = detector.analyze_events([p for p in parsed if p is not None], simulated=False)
    assert len(alerts) == 2

    by_rule = {a["rule_id"]: a for a in alerts}
    assert by_rule["SID-1000001"]["severity"] == "Medium"
    assert by_rule["SID-1000001"]["detection_name"] == "SENTINELX ICMP TEST ALERT"
    assert by_rule["SID-1000001"]["src_ip"] == "192.168.56.102"
    assert by_rule["SID-1000001"]["dst_ip"] == "192.168.56.1"

    assert by_rule["SID-2022973"]["severity"] == "Critical"
    assert "Kali Linux" in by_rule["SID-2022973"]["detection_name"]


def test_suricata_alert_loaded_from_sqlite_raw_json(tmp_path) -> None:
    import json
    from core.event_processor import EventProcessor
    from database.db_manager import DatabaseManager

    db = DatabaseManager(tmp_path / "raw_json_recovery.db")
    processor = EventProcessor()
    detector = ThreatDetector()

    eve_line = json.dumps(
        {
            "timestamp": "2026-12-01T03:00:04.288898-0500",
            "event_type": "alert",
            "src_ip": "192.168.56.102",
            "dest_ip": "192.168.56.1",
            "proto": "ICMP",
            "alert": {
                "action": "allowed",
                "gid": 1,
                "signature_id": 1000001,
                "rev": 1,
                "signature": "SENTINELX ICMP TEST ALERT",
                "category": "",
                "severity": 3,
            },
        }
    )
    stats_line = json.dumps({"timestamp": "2026-12-01T03:00:05Z", "event_type": "stats", "stats": {"uptime": 10}})
    parsed_events = [processor.parse_eve_line(eve_line), processor.parse_eve_line(stats_line)]
    db.insert_events([p for p in parsed_events if p is not None], data_mode="live")

    # Rows from SQLite do NOT include 'suricata_alert', only 'raw_json'
    stored_rows = db.get_events(data_mode="live", limit=100)
    assert all("suricata_alert" not in row for row in stored_rows)

    # Also ensure invalid/missing raw_json on malformed alert rows is handled safely
    stored_rows.append({"event_type": "alert", "raw_json": "{bad json", "timestamp": "2026-12-01T03:00:06Z"})
    stored_rows.append({"event_type": "alert", "raw_json": None, "timestamp": "2026-12-01T03:00:07Z"})

    alerts = detector.analyze_events(stored_rows, simulated=False)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "SID-1000001"
    assert alerts[0]["severity"] == "Medium"
    assert alerts[0]["detection_source"] == "Suricata Signature"
