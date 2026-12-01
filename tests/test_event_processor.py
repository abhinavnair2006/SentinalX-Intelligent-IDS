"""Unit tests for EVE JSON parsing, incremental tailing, Demo Mode, and PCAP validation/parsing."""

from __future__ import annotations

import json
from pathlib import Path

from scapy.all import DNS, DNSQR, IP, TCP, UDP, wrpcap  # type: ignore

from core.event_processor import EventProcessor
from utils.helpers import validate_pcap_upload


def test_parse_eve_alert_and_http_lines() -> None:
    processor = EventProcessor()
    alert_line = json.dumps(
        {
            "timestamp": "2026-12-01T10:00:00.123456+0000",
            "event_type": "alert",
            "src_ip": "198.51.100.10",
            "src_port": 55111,
            "dest_ip": "192.168.1.20",
            "dest_port": 22,
            "proto": "TCP",
            "alert": {
                "signature_id": 1000005,
                "signature": "SentinelX SSH Brute-Force Indicator",
                "category": "Attempted Administrator Privilege Gain",
                "severity": 2,
            },
        }
    )
    parsed = processor.parse_eve_line(alert_line)
    assert parsed is not None
    assert parsed["event_type"] == "alert"
    assert parsed["src_ip"] == "198.51.100.10"
    assert parsed["dst_ip"] == "192.168.1.20"
    assert parsed["dst_port"] == 22
    assert parsed["suricata_alert"]["signature_id"] == 1000005

    http_line = json.dumps(
        {
            "timestamp": "2026-12-01T10:01:00Z",
            "event_type": "http",
            "src_ip": "198.51.100.11",
            "src_port": 51000,
            "dest_ip": "192.168.1.30",
            "dest_port": 80,
            "proto": "TCP",
            "app_proto": "http",
            "http": {"http_method": "GET", "url": "/../../etc/passwd", "http_user_agent": "Nikto/2.1.6"},
        }
    )
    parsed_http = processor.parse_eve_line(http_line)
    assert parsed_http is not None
    assert parsed_http["protocol"] == "HTTP"
    assert parsed_http["http_uri"] == "/../../etc/passwd"
    assert parsed_http["http_user_agent"] == "Nikto/2.1.6"


def test_parse_invalid_eve_lines_safely() -> None:
    processor = EventProcessor()
    assert processor.parse_eve_line("") is None
    assert processor.parse_eve_line("{not valid json") is None
    assert processor.parse_eve_line('["array", "not", "dict"]') is None


def test_incremental_eve_tailing(tmp_path: Path) -> None:
    eve_file = tmp_path / "eve.json"
    ev1 = json.dumps({"timestamp": "2026-12-01T10:00:00Z", "event_type": "flow", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2", "proto": "TCP"})
    ev2 = json.dumps({"timestamp": "2026-12-01T10:00:05Z", "event_type": "dns", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.3", "proto": "UDP", "dns": {"rrname": "example.org"}})

    eve_file.write_text(ev1 + "\n", encoding="utf-8")
    processor = EventProcessor()
    batch1 = processor.read_new_eve_events(eve_file)
    assert len(batch1) == 1
    assert processor.read_new_eve_events(eve_file) == []

    with eve_file.open("a", encoding="utf-8") as fh:
        fh.write(ev2 + "\n")
    batch2 = processor.read_new_eve_events(eve_file)
    assert len(batch2) == 1
    assert batch2[0]["dns_query"] == "example.org"


def test_demo_mode_generation_marks_simulated() -> None:
    processor = EventProcessor()
    events = processor.generate_demo_events(seed=7, save_sample=False)
    assert len(events) > 50
    assert all(ev.get("is_simulated") is True for ev in events)


def test_pcap_validation_and_scapy_parsing(tmp_path: Path) -> None:
    pcap_path = tmp_path / "lab_sample.pcap"
    pkts = [
        IP(src="192.168.1.10", dst="192.168.1.50") / TCP(sport=44444, dport=22, flags="S"),
        IP(src="192.168.1.10", dst="192.168.1.2") / UDP(sport=53535, dport=53) / DNS(rd=1, qd=DNSQR(qname="suspicious-test.xyz")),
    ]
    wrpcap(str(pcap_path), pkts)

    raw_bytes = pcap_path.read_bytes()
    ok, _ = validate_pcap_upload("lab_sample.pcap", len(raw_bytes), raw_bytes[:8])
    assert ok is True

    bad_ext, _ = validate_pcap_upload("capture.txt", len(raw_bytes), raw_bytes[:8])
    assert bad_ext is False

    bad_magic, _ = validate_pcap_upload("fake.pcap", 100, b"NOTAPCAP")
    assert bad_magic is False

    processor = EventProcessor()
    events, summary = processor.parse_pcap_with_scapy(pcap_path)
    assert summary["total_packets"] == 2
    assert len(events) == 2
    assert events[0]["dst_port"] == 22
    assert events[1]["dns_query"] == "suspicious-test.xyz"


def test_ingest_large_eve_batch_and_deduplication(tmp_path: Path) -> None:
    from core.attack_correlation import AttackCorrelationEngine
    from core.threat_detector import ThreatDetector
    from dashboard.monitoring import ingest_eve_updates
    from database.db_manager import DatabaseManager

    eve_file = tmp_path / "large_eve.json"
    lines = [
        json.dumps(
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
        ),
        json.dumps(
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
        ),
    ]
    # Add 350 stats lines AFTER the alerts so the alerts fall outside the newest 300-event window
    for i in range(350):
        lines.append(
            json.dumps(
                {
                    "timestamp": f"2026-12-01T04:{i // 60:02d}:{i % 60:02d}Z",
                    "event_type": "stats",
                    "stats": {"uptime": i},
                }
            )
        )
    eve_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    db = DatabaseManager(tmp_path / "large_batch.db")
    processor = EventProcessor()
    detector = ThreatDetector()
    correlator = AttackCorrelationEngine()

    res1 = ingest_eve_updates(db, processor, detector, correlator, eve_file)
    assert res1["events"] == 352
    assert res1["alerts"] == 2
    assert res1["incidents"] == 1

    # Re-polling at EOF should read 0 new events and add 0 alerts
    res2 = ingest_eve_updates(db, processor, detector, correlator, eve_file)
    assert res2 == {"events": 0, "alerts": 0, "incidents": 0}

    # Even if offset is reset and file is re-read, SQLite deduplication prevents duplicate alerts
    processor.reset_tail_offset(eve_file)
    res3 = ingest_eve_updates(db, processor, detector, correlator, eve_file)
    assert res3["events"] == 352
    assert res3["alerts"] == 0
    assert len(db.get_alerts(data_mode="live")) == 2
