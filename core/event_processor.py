"""EVE JSON event parser, incremental log tailer, PCAP fallback parser, and Demo Mode generator."""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from config.settings import DEMO_EVENTS_PATH
from utils.helpers import parse_timestamp, sanitize_text, utc_now_iso


class EventProcessor:
    """Processes Suricata EVE JSON logs, offline PCAPs, and isolated Demo Mode traffic."""

    def __init__(self) -> None:
        self._file_offsets: Dict[str, int] = {}

    @staticmethod
    def _extract_protocol(raw: Dict[str, Any]) -> str:
        app_proto = str(raw.get("app_proto") or "").upper()
        proto = str(raw.get("proto") or "").upper()
        event_type = str(raw.get("event_type") or "").upper()

        if app_proto and app_proto not in ("FAILED", "UNKNOWN", ""):
            return app_proto
        if event_type in ("DNS", "HTTP", "TLS", "SSH", "FTP", "SMB"):
            return event_type
        if proto:
            return proto
        return "UNKNOWN"

    @staticmethod
    def _extract_tcp_flags(raw: Dict[str, Any]) -> str:
        tcp = raw.get("tcp")
        if isinstance(tcp, dict):
            if tcp.get("tcp_flags"):
                return str(tcp["tcp_flags"]).upper()
            flags = []
            for flag_name, code in (("syn", "S"), ("ack", "A"), ("fin", "F"), ("rst", "R"), ("psh", "P")):
                if tcp.get(flag_name):
                    flags.append(code)
            if flags:
                return "".join(flags)
        return str(raw.get("tcp_flags") or "").upper()

    def parse_eve_line(self, line: str) -> Optional[Dict[str, Any]]:
        """Parse and normalize a single Suricata EVE JSON line. Returns None for invalid/empty lines."""
        stripped = line.strip()
        if not stripped:
            return None
        try:
            raw = json.loads(stripped)
        except json.JSONDecodeError:
            return None

        if not isinstance(raw, dict):
            return None

        event_type = str(raw.get("event_type") or "flow").lower()
        timestamp = str(raw.get("timestamp") or utc_now_iso())
        parsed_dt = parse_timestamp(timestamp)
        iso_ts = parsed_dt.strftime("%Y-%m-%dT%H:%M:%SZ") if parsed_dt else utc_now_iso()

        dns_obj = raw.get("dns") if isinstance(raw.get("dns"), dict) else {}
        dns_query = dns_obj.get("rrname") or ""
        if not dns_query and isinstance(dns_obj.get("queries"), list) and dns_obj["queries"]:
            first_q = dns_obj["queries"][0]
            if isinstance(first_q, dict):
                dns_query = str(first_q.get("rrname") or "")

        http_obj = raw.get("http") if isinstance(raw.get("http"), dict) else {}
        http_method = str(http_obj.get("http_method") or "")
        http_uri = str(http_obj.get("url") or "")
        http_ua = str(http_obj.get("http_user_agent") or "")

        alert_obj = raw.get("alert") if isinstance(raw.get("alert"), dict) else None
        payload_summary = ""
        if alert_obj:
            payload_summary = str(alert_obj.get("signature") or "")
        elif dns_query:
            payload_summary = f"DNS query: {dns_query}"
        elif http_uri:
            payload_summary = f"{http_method or 'HTTP'} {http_uri}"

        def _safe_int(val: Any) -> Optional[int]:
            try:
                return int(val) if val is not None else None
            except (TypeError, ValueError):
                return None

        normalized: Dict[str, Any] = {
            "timestamp": iso_ts,
            "event_type": event_type,
            "src_ip": str(raw.get("src_ip") or ""),
            "src_port": _safe_int(raw.get("src_port")),
            "dst_ip": str(raw.get("dest_ip") or raw.get("dst_ip") or ""),
            "dst_port": _safe_int(raw.get("dest_port") or raw.get("dst_port")),
            "protocol": self._extract_protocol(raw),
            "tcp_flags": self._extract_tcp_flags(raw),
            "dns_query": sanitize_text(dns_query, 255),
            "http_method": sanitize_text(http_method, 20),
            "http_uri": sanitize_text(http_uri, 500),
            "http_user_agent": sanitize_text(http_ua, 255),
            "payload_summary": sanitize_text(payload_summary, 500),
            "raw_json": json.dumps(raw),
            "suricata_alert": alert_obj,
        }
        return normalized

    def parse_eve_file(self, eve_path: Path, max_lines: int = 10000) -> List[Dict[str, Any]]:
        """Read and normalize all events from a Suricata EVE JSON file."""
        if not eve_path.is_file():
            return []
        events: List[Dict[str, Any]] = []
        with eve_path.open("r", encoding="utf-8", errors="replace") as fh:
            for idx, line in enumerate(fh):
                if idx >= max_lines:
                    break
                parsed = self.parse_eve_line(line)
                if parsed is not None:
                    events.append(parsed)
        return events

    def read_new_eve_events(self, eve_path: Path) -> List[Dict[str, Any]]:
        """Incrementally tail new lines from an active EVE JSON log without re-reading prior lines."""
        if not eve_path.is_file():
            return []
        key = str(eve_path.resolve())
        file_size = eve_path.stat().st_size
        offset = self._file_offsets.get(key, 0)
        if file_size < offset:
            # File was rotated or truncated
            offset = 0

        events: List[Dict[str, Any]] = []
        with eve_path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(offset)
            for line in fh:
                parsed = self.parse_eve_line(line)
                if parsed is not None:
                    events.append(parsed)
            self._file_offsets[key] = fh.tell()
        return events

    def reset_tail_offset(self, eve_path: Path) -> None:
        key = str(eve_path.resolve())
        self._file_offsets.pop(key, None)

    # ------------------------------------------------------------------
    # Offline PCAP/PCAPNG Fallback Parser (Scapy)
    # ------------------------------------------------------------------
    @staticmethod
    def parse_pcap_with_scapy(pcap_path: Path, max_packets: int = 15000) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Parse PCAP/PCAPNG packets into normalized SentinelX events using Scapy.
        Used when Suricata is unavailable or to enrich protocol/packet statistics.
        """
        from scapy.all import DNS, DNSQR, ICMP, IP, IPv6, Raw, TCP, UDP, rdpcap  # type: ignore

        packets = rdpcap(str(pcap_path), count=max_packets)
        events: List[Dict[str, Any]] = []
        proto_counts: Dict[str, int] = {}

        for pkt in packets:
            ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            src_ip = ""
            dst_ip = ""
            if IP in pkt:
                src_ip = pkt[IP].src
                dst_ip = pkt[IP].dst
            elif IPv6 in pkt:
                src_ip = pkt[IPv6].src
                dst_ip = pkt[IPv6].dst
            else:
                continue

            src_port: Optional[int] = None
            dst_port: Optional[int] = None
            protocol = "IP"
            tcp_flags = ""
            dns_query = ""
            http_method = ""
            http_uri = ""
            http_ua = ""
            event_type = "flow"

            if TCP in pkt:
                src_port = int(pkt[TCP].sport)
                dst_port = int(pkt[TCP].dport)
                tcp_flags = str(pkt[TCP].flags)
                protocol = "TCP"
                if Raw in pkt and dst_port in (80, 8080, 8000):
                    raw_bytes = bytes(pkt[Raw].load)
                    text = raw_bytes.decode("utf-8", errors="ignore")
                    first_line = text.splitlines()[0] if text else ""
                    for m in ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS "):
                        if first_line.startswith(m):
                            parts = first_line.split(" ")
                            http_method = parts[0]
                            http_uri = parts[1] if len(parts) > 1 else "/"
                            protocol = "HTTP"
                            event_type = "http"
                            break
                    for line in text.splitlines()[1:15]:
                        if line.lower().startswith("user-agent:"):
                            http_ua = line.split(":", 1)[1].strip()
                            break
            elif UDP in pkt:
                src_port = int(pkt[UDP].sport)
                dst_port = int(pkt[UDP].dport)
                protocol = "UDP"
                if DNS in pkt and pkt[DNS].qd is not None and DNSQR in pkt:
                    qname = pkt[DNSQR].qname
                    dns_query = qname.decode("utf-8", errors="ignore").rstrip(".") if isinstance(qname, bytes) else str(qname).rstrip(".")
                    protocol = "DNS"
                    event_type = "dns"
            elif ICMP in pkt:
                protocol = "ICMP"
                event_type = "icmp"

            proto_counts[protocol] = proto_counts.get(protocol, 0) + 1
            events.append(
                {
                    "timestamp": ts,
                    "event_type": event_type,
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dst_ip": dst_ip,
                    "dst_port": dst_port,
                    "protocol": protocol,
                    "tcp_flags": tcp_flags,
                    "dns_query": sanitize_text(dns_query, 255),
                    "http_method": sanitize_text(http_method, 20),
                    "http_uri": sanitize_text(http_uri, 500),
                    "http_user_agent": sanitize_text(http_ua, 255),
                    "payload_summary": f"{protocol} {src_ip}:{src_port or '-'} -> {dst_ip}:{dst_port or '-'}",
                    "raw_json": "{}",
                    "suricata_alert": None,
                }
            )

        summary = {
            "total_packets": len(packets),
            "normalized_events": len(events),
            "protocols": proto_counts,
        }
        return events, summary

    # ------------------------------------------------------------------
    # Isolated Demo Mode Synthetic Event Generator
    # ------------------------------------------------------------------
    def generate_demo_events(self, seed: Optional[int] = 42, save_sample: bool = True) -> List[Dict[str, Any]]:
        """
        Generate realistic synthetic EVE-format events for Demo Mode.
        All events are explicitly tagged SIMULATED and never mixed with real monitoring data.
        """
        rng = random.Random(seed)
        base_time = datetime.now(timezone.utc) - timedelta(minutes=25)
        raw_events: List[Dict[str, Any]] = []

        def ts_at(offset_sec: int) -> str:
            return (base_time + timedelta(seconds=offset_sec)).strftime("%Y-%m-%dT%H:%M:%SZ")

        internal_hosts = ["192.168.10.15", "192.168.10.22", "192.168.10.35", "192.168.10.50"]
        benign_domains = ["api.github.com", "pypi.org", "update.microsoft.com", "cdn.cloudflare.net", "ntp.ubuntu.com"]

        # 1. Normal background traffic (HTTPS, DNS, internal services)
        for i in range(45):
            src = rng.choice(internal_hosts)
            if i % 3 == 0:
                domain = rng.choice(benign_domains)
                raw_events.append(
                    {
                        "timestamp": ts_at(i * 25),
                        "event_type": "dns",
                        "src_ip": src,
                        "src_port": rng.randint(49152, 65000),
                        "dest_ip": "192.168.10.2",
                        "dest_port": 53,
                        "proto": "UDP",
                        "app_proto": "dns",
                        "dns": {"rrname": domain, "type": "query"},
                        "simulated": True,
                    }
                )
            else:
                raw_events.append(
                    {
                        "timestamp": ts_at(i * 25 + 5),
                        "event_type": "flow",
                        "src_ip": src,
                        "src_port": rng.randint(49152, 65000),
                        "dest_ip": rng.choice(["140.82.114.4", "151.101.1.63", "104.16.132.229"]),
                        "dest_port": 443,
                        "proto": "TCP",
                        "app_proto": "tls",
                        "tcp": {"syn": True, "ack": True},
                        "simulated": True,
                    }
                )

        # 2. Simulated Multi-Stage Attacker #1 (185.220.101.47): Port Scan + SYN Flood + SSH Brute Force
        attacker_1 = "185.220.101.47"
        scan_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 1433, 3306, 3389, 8080]
        for idx, port in enumerate(scan_ports):
            raw_events.append(
                {
                    "timestamp": ts_at(300 + idx * 2),
                    "event_type": "flow",
                    "src_ip": attacker_1,
                    "src_port": 54100 + idx,
                    "dest_ip": "192.168.10.15",
                    "dest_port": port,
                    "proto": "TCP",
                    "tcp": {"syn": True},
                    "simulated": True,
                }
            )
        # Signature-style alert paired with port scan simulation
        raw_events.append(
            {
                "timestamp": ts_at(332),
                "event_type": "alert",
                "src_ip": attacker_1,
                "src_port": 54114,
                "dest_ip": "192.168.10.15",
                "dest_port": 445,
                "proto": "TCP",
                "alert": {
                    "signature_id": 1000001,
                    "signature": "[SIMULATED] SentinelX Potential TCP Port Scan Indicator",
                    "category": "Attempted Information Leak",
                    "severity": 2,
                },
                "simulated": True,
            }
        )

        # Simulated SYN Flood burst from same attacker_1
        for i in range(36):
            raw_events.append(
                {
                    "timestamp": ts_at(420 + (i % 15)),
                    "event_type": "flow",
                    "src_ip": attacker_1,
                    "src_port": 40000 + i,
                    "dest_ip": "192.168.10.15",
                    "dest_port": 80,
                    "proto": "TCP",
                    "tcp": {"syn": True},
                    "simulated": True,
                }
            )

        # Simulated SSH Brute-Force from attacker_1
        for i in range(8):
            raw_events.append(
                {
                    "timestamp": ts_at(500 + i * 8),
                    "event_type": "flow",
                    "src_ip": attacker_1,
                    "src_port": 60100 + i,
                    "dest_ip": "192.168.10.15",
                    "dest_port": 22,
                    "proto": "TCP",
                    "app_proto": "ssh",
                    "tcp": {"syn": True},
                    "simulated": True,
                }
            )

        # 3. Simulated Attacker #2 (45.155.205.91): Suspicious HTTP & Brute Force
        attacker_2 = "45.155.205.91"
        raw_events.append(
            {
                "timestamp": ts_at(650),
                "event_type": "http",
                "src_ip": attacker_2,
                "src_port": 51234,
                "dest_ip": "192.168.10.22",
                "dest_port": 80,
                "proto": "TCP",
                "app_proto": "http",
                "http": {
                    "http_method": "GET",
                    "url": "/index.php?id=1' OR '1'='1",
                    "http_user_agent": "sqlmap/1.7",
                },
                "simulated": True,
            }
        )
        raw_events.append(
            {
                "timestamp": ts_at(665),
                "event_type": "http",
                "src_ip": attacker_2,
                "src_port": 51239,
                "dest_ip": "192.168.10.22",
                "dest_port": 80,
                "proto": "TCP",
                "app_proto": "http",
                "http": {
                    "http_method": "GET",
                    "url": "/../../etc/passwd",
                    "http_user_agent": "Nikto/2.1.6",
                },
                "simulated": True,
            }
        )
        for i in range(6):
            raw_events.append(
                {
                    "timestamp": ts_at(680 + i * 10),
                    "event_type": "flow",
                    "src_ip": attacker_2,
                    "src_port": 52000 + i,
                    "dest_ip": "192.168.10.22",
                    "dest_port": 3389,
                    "proto": "TCP",
                    "tcp": {"syn": True},
                    "simulated": True,
                }
            )

        # 4. Simulated Suspicious DNS Activity from internal workstation 192.168.10.35
        suspicious_domains = [
            "xj9k2m8q4v1z7p3n6r5t.xyz",
            "a8f7c6e5d4b3a2910fedcba987654321.c2-beacon.top",
            "telemetry-check-99182.pw",
        ]
        for idx, dom in enumerate(suspicious_domains):
            raw_events.append(
                {
                    "timestamp": ts_at(820 + idx * 12),
                    "event_type": "dns",
                    "src_ip": "192.168.10.35",
                    "src_port": 55400 + idx,
                    "dest_ip": "192.168.10.2",
                    "dest_port": 53,
                    "proto": "UDP",
                    "app_proto": "dns",
                    "dns": {"rrname": dom, "type": "query"},
                    "simulated": True,
                }
            )

        # 5. Simulated High-Risk Port Activity (port 4444 & 23) + ICMP Flood from 203.0.113.77
        attacker_3 = "203.0.113.77"
        raw_events.append(
            {
                "timestamp": ts_at(900),
                "event_type": "flow",
                "src_ip": "192.168.10.50",
                "src_port": 49812,
                "dest_ip": attacker_3,
                "dest_port": 4444,
                "proto": "TCP",
                "tcp": {"syn": True},
                "simulated": True,
            }
        )
        for i in range(28):
            raw_events.append(
                {
                    "timestamp": ts_at(940 + (i % 10)),
                    "event_type": "icmp",
                    "src_ip": attacker_3,
                    "dest_ip": "192.168.10.15",
                    "proto": "ICMP",
                    "simulated": True,
                }
            )

        if save_sample:
            DEMO_EVENTS_PATH.parent.mkdir(parents=True, exist_ok=True)
            DEMO_EVENTS_PATH.write_text(
                "\n".join(json.dumps(item) for item in raw_events) + "\n",
                encoding="utf-8",
            )

        normalized: List[Dict[str, Any]] = []
        for item in raw_events:
            parsed = self.parse_eve_line(json.dumps(item))
            if parsed is not None:
                parsed["is_simulated"] = True
                normalized.append(parsed)
        return normalized
