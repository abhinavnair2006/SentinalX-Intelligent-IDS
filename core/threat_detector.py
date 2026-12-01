"""Hybrid Intrusion Detection Engine: Suricata Signatures + Python Behavioral Analytics."""

from __future__ import annotations

import hashlib
import json
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from config.settings import (
    BEHAVIORAL_THRESHOLDS,
    BRUTE_FORCE_PORTS,
    HIGH_RISK_PORTS,
    INCIDENT_RECOMMENDATIONS,
    SURICATA_SEVERITY_MAP,
    SUSPICIOUS_DNS_TLDS,
)
from utils.helpers import (
    calculate_shannon_entropy,
    normalize_severity,
    parse_timestamp,
    utc_now_iso,
)

# Safe controlled test patterns for HTTP anomaly inspection
_HTTP_SUSPICIOUS_PATTERNS: List[Tuple[str, re.Pattern[str], str, str]] = [
    (
        "SQL Injection Test Pattern",
        re.compile(r"(\bunion\s+select\b|\bor\s+['\"]?1['\"]?\s*=\s*['\"]?1|sleep\(\d+\)|benchmark\()", re.I),
        "High",
        "PY-HTTP-101",
    ),
    (
        "Directory / Path Traversal Probe",
        re.compile(r"(\.\./\.\.|/etc/passwd|win\.ini|boot\.ini)", re.I),
        "High",
        "PY-HTTP-102",
    ),
    (
        "Cross-Site Scripting (XSS) Probe",
        re.compile(r"(<script>|javascript:|onerror\s*=|onload\s*=)", re.I),
        "Medium",
        "PY-HTTP-103",
    ),
    (
        "Automated Web Scanner User-Agent",
        re.compile(r"(sqlmap|nikto|nmap|dirbuster|gobuster|wpscan|masscan|nuclei)", re.I),
        "Medium",
        "PY-HTTP-104",
    ),
]


class ThreatDetector:
    """
    Evaluates normalized network events using:
    1. Suricata Signature Alerts (from EVE `event_type == 'alert'`)
    2. Python Behavioral Detection (stateful multi-event correlation across sliding windows)
    """

    def __init__(self, thresholds: Optional[Dict[str, int]] = None) -> None:
        self.thresholds = dict(BEHAVIORAL_THRESHOLDS)
        if thresholds:
            self.thresholds.update(thresholds)

    @staticmethod
    def _build_alert_id(seed_text: str) -> str:
        digest = hashlib.sha256(seed_text.encode("utf-8")).hexdigest()[:12].upper()
        return f"AL-{digest}"

    @staticmethod
    def _infer_category(signature: str, protocol: str, dst_port: Optional[int]) -> str:
        sig = signature.lower()
        if "port scan" in sig or "portscan" in sig or "scan" in sig:
            return "Port Scanning"
        if "syn flood" in sig or "syn-flood" in sig:
            return "TCP SYN Flood"
        if "dns" in sig or protocol.upper() == "DNS":
            return "Suspicious DNS"
        if "brute" in sig or "ssh" in sig or dst_port in (22, 3389):
            return "Brute-Force Attempt"
        if "http" in sig or protocol.upper() == "HTTP":
            return "Suspicious HTTP"
        if "icmp" in sig or protocol.upper() == "ICMP":
            return "ICMP Flood"
        if "high-risk" in sig or (dst_port is not None and dst_port in HIGH_RISK_PORTS):
            return "High-Risk Port Activity"
        return "Policy / Anomaly"

    @staticmethod
    def _recommendations_for(category: str) -> List[str]:
        return list(
            INCIDENT_RECOMMENDATIONS.get(
                category,
                INCIDENT_RECOMMENDATIONS["Policy / Anomaly"],
            )
        )

    def _make_alert(
        self,
        *,
        detection_name: str,
        src_ip: str,
        dst_ip: str,
        src_port: Optional[int],
        dst_port: Optional[int],
        timestamp: str,
        protocol: str,
        rule_id: str,
        attack_category: str,
        severity: str,
        detection_source: str,
        description: str,
        simulated: bool = False,
        dedup_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        label_prefix = "[SIMULATED] " if simulated and not detection_name.startswith("[SIMULATED]") else ""
        full_name = f"{label_prefix}{detection_name}"
        seed = dedup_key or f"{detection_source}|{rule_id}|{src_ip}|{dst_ip}|{dst_port}|{timestamp}"
        return {
            "alert_id": self._build_alert_id(seed),
            "timestamp": timestamp or utc_now_iso(),
            "detection_name": full_name,
            "src_ip": src_ip or "0.0.0.0",
            "dst_ip": dst_ip or "0.0.0.0",
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol.upper() if protocol else "UNKNOWN",
            "rule_id": str(rule_id),
            "attack_category": attack_category,
            "severity": normalize_severity(severity),
            "detection_source": detection_source,
            "description": description,
            "recommended_steps": self._recommendations_for(attack_category),
            "status": "New",
            "analyst_notes": "",
            "is_simulated": simulated,
        }

    # ------------------------------------------------------------------
    # 1. Suricata Signature Extraction
    # ------------------------------------------------------------------
    def _process_suricata_alert(self, ev: Dict[str, Any], simulated: bool) -> Optional[Dict[str, Any]]:
        if ev.get("event_type") != "alert":
            return None

        alert_obj = ev.get("suricata_alert")
        if not isinstance(alert_obj, dict):
            raw_json = ev.get("raw_json")
            if isinstance(raw_json, str) and raw_json.strip():
                try:
                    parsed_raw = json.loads(raw_json)
                    if isinstance(parsed_raw, dict):
                        alert_obj = parsed_raw.get("alert")
                except (json.JSONDecodeError, TypeError, ValueError):
                    alert_obj = None

        if not isinstance(alert_obj, dict):
            return None

        sid = str(alert_obj.get("signature_id") or "SURICATA-0")
        sig_name = str(alert_obj.get("signature") or "Suricata Signature Match")
        raw_sev = alert_obj.get("severity", 2)
        if isinstance(raw_sev, int):
            severity = SURICATA_SEVERITY_MAP.get(raw_sev, "Medium")
        else:
            severity = normalize_severity(raw_sev)

        dst_port = ev.get("dst_port")
        protocol = ev.get("protocol", "TCP")
        category = self._infer_category(sig_name, protocol, dst_port)

        return self._make_alert(
            detection_name=sig_name,
            src_ip=ev.get("src_ip", ""),
            dst_ip=ev.get("dst_ip", ""),
            src_port=ev.get("src_port"),
            dst_port=dst_port,
            timestamp=ev.get("timestamp", utc_now_iso()),
            protocol=protocol,
            rule_id=f"SID-{sid}",
            attack_category=category,
            severity=severity,
            detection_source="Suricata Signature",
            description=(
                f"Suricata IDS signature match ({alert_obj.get('category', category)}): "
                f"{sig_name} from {ev.get('src_ip')} to {ev.get('dst_ip')}."
            ),
            simulated=simulated,
        )

    # ------------------------------------------------------------------
    # 2. Behavioral Multi-Event Analysis (Python)
    # ------------------------------------------------------------------
    def analyze_events(self, events: List[Dict[str, Any]], simulated: bool = False) -> List[Dict[str, Any]]:
        """
        Inspect normalized events and return deduplicated signature + behavioral alerts.
        """
        if not events:
            return []

        alerts: List[Dict[str, Any]] = []
        seen_ids: Set[str] = set()

        def add_alert(al: Optional[Dict[str, Any]]) -> None:
            if al and al["alert_id"] not in seen_ids:
                seen_ids.add(al["alert_id"])
                alerts.append(al)

        # Sort chronologically for accurate sliding window evaluation
        _utc_min = datetime.min.replace(tzinfo=timezone.utc)

        def _sort_key(item: Dict[str, Any]) -> datetime:
            return parse_timestamp(item.get("timestamp", "")) or _utc_min

        sorted_events = sorted(events, key=_sort_key)

        # Groupers for multi-event behavioral indicators
        port_scan_tracker: Dict[Tuple[str, str], List[Tuple[datetime, int, Optional[int]]]] = defaultdict(list)
        syn_tracker: Dict[Tuple[str, str], List[Tuple[datetime, Optional[int], Optional[int]]]] = defaultdict(list)
        brute_tracker: Dict[Tuple[str, str, int], List[Tuple[datetime, Optional[int]]]] = defaultdict(list)
        icmp_tracker: Dict[Tuple[str, str], List[datetime]] = defaultdict(list)
        dns_burst_tracker: Dict[str, List[Tuple[datetime, str, str]]] = defaultdict(list)

        high_risk_seen: Set[Tuple[str, str, int]] = set()
        dns_domain_seen: Set[Tuple[str, str]] = set()
        http_seen: Set[Tuple[str, str, str]] = set()

        for ev in sorted_events:
            ev_sim = simulated or bool(ev.get("is_simulated", False))

            # Path A: Suricata Signature Alerts
            if ev.get("event_type") == "alert":
                add_alert(self._process_suricata_alert(ev, ev_sim))
                continue

            src_ip = ev.get("src_ip") or ""
            dst_ip = ev.get("dst_ip") or ""
            src_port = ev.get("src_port")
            dst_port = ev.get("dst_port")
            proto = (ev.get("protocol") or "").upper()
            flags = (ev.get("tcp_flags") or "").upper()
            ts_str = ev.get("timestamp") or utc_now_iso()
            dt = parse_timestamp(ts_str) or datetime.now(timezone.utc)

            if not src_ip or not dst_ip:
                continue

            # Track Port Scan & SYN Flood & Brute Force for TCP
            if proto in ("TCP", "SSH", "HTTP", "TLS"):
                is_syn_only = ("S" in flags and "A" not in flags) or flags == ""
                if dst_port is not None and is_syn_only:
                    port_scan_tracker[(src_ip, dst_ip)].append((dt, int(dst_port), src_port))

                if "S" in flags and "A" not in flags:
                    syn_tracker[(src_ip, dst_ip)].append((dt, src_port, dst_port))

                if dst_port is not None and int(dst_port) in BRUTE_FORCE_PORTS and is_syn_only:
                    brute_tracker[(src_ip, dst_ip, int(dst_port))].append((dt, src_port))

            # Track High-Risk Port Activity (once per src/dst/port batch)
            if dst_port is not None and int(dst_port) in HIGH_RISK_PORTS:
                key = (src_ip, dst_ip, int(dst_port))
                if key not in high_risk_seen:
                    high_risk_seen.add(key)
                    service_label = HIGH_RISK_PORTS[int(dst_port)]
                    sev = "High" if int(dst_port) in (23, 4444, 6667) else "Medium"
                    add_alert(
                        self._make_alert(
                            detection_name=f"High-Risk Port Connection Detected ({dst_port})",
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            src_port=src_port,
                            dst_port=int(dst_port),
                            timestamp=ts_str,
                            protocol=proto or "TCP",
                            rule_id=f"PY-PORT-{dst_port}",
                            attack_category="High-Risk Port Activity",
                            severity=sev,
                            detection_source="Python Behavioral",
                            description=(
                                f"Connection attempt observed to high-risk port {dst_port} "
                                f"({service_label}) from {src_ip} to {dst_ip}."
                            ),
                            simulated=ev_sim,
                            dedup_key=f"PY-PORT|{src_ip}|{dst_ip}|{dst_port}|{ts_str[:13]}",
                        )
                    )

            # Track ICMP Flood
            if proto == "ICMP":
                icmp_tracker[(src_ip, dst_ip)].append(dt)

            # Track Suspicious DNS
            dns_query = (ev.get("dns_query") or "").strip().lower()
            if dns_query:
                dns_burst_tracker[src_ip].append((dt, dns_query, dst_ip))
                if (src_ip, dns_query) not in dns_domain_seen:
                    reasons = self._evaluate_dns_domain(dns_query)
                    if reasons:
                        dns_domain_seen.add((src_ip, dns_query))
                        add_alert(
                            self._make_alert(
                                detection_name="Suspicious DNS Domain Query Indicator",
                                src_ip=src_ip,
                                dst_ip=dst_ip,
                                src_port=src_port,
                                dst_port=dst_port or 53,
                                timestamp=ts_str,
                                protocol="DNS",
                                rule_id="PY-DNS-201",
                                attack_category="Suspicious DNS",
                                severity="High" if len(reasons) >= 2 else "Medium",
                                detection_source="Python Behavioral",
                                description=(
                                    f"DNS query for '{dns_query}' triggered heuristic checks: "
                                    + "; ".join(reasons)
                                ),
                                simulated=ev_sim,
                                dedup_key=f"PY-DNS-DOM|{src_ip}|{dns_query}",
                            )
                        )

            # Track Suspicious HTTP Traffic
            http_uri = ev.get("http_uri") or ""
            http_ua = ev.get("http_user_agent") or ""
            if http_uri or http_ua:
                combined_http = f"{http_uri} {http_ua}"
                for label, pattern, sev, rule_id in _HTTP_SUSPICIOUS_PATTERNS:
                    if pattern.search(combined_http):
                        hkey = (src_ip, dst_ip, rule_id)
                        if hkey not in http_seen:
                            http_seen.add(hkey)
                            add_alert(
                                self._make_alert(
                                    detection_name=f"Suspicious HTTP Traffic: {label}",
                                    src_ip=src_ip,
                                    dst_ip=dst_ip,
                                    src_port=src_port,
                                    dst_port=dst_port or 80,
                                    timestamp=ts_str,
                                    protocol="HTTP",
                                    rule_id=rule_id,
                                    attack_category="Suspicious HTTP",
                                    severity=sev,
                                    detection_source="Python Behavioral",
                                    description=(
                                        f"Matched '{label}' in HTTP request "
                                        f"(URI='{http_uri}', User-Agent='{http_ua}')."
                                    ),
                                    simulated=ev_sim,
                                    dedup_key=f"{rule_id}|{src_ip}|{dst_ip}|{http_uri[:60]}",
                                )
                            )

        # Evaluate Sliding-Window Behavioral Rules
        # 1. Port Scanning
        ps_win = self.thresholds["port_scan_window_seconds"]
        ps_min = self.thresholds["port_scan_unique_ports"]
        for (src_ip, dst_ip), records in port_scan_tracker.items():
            records.sort(key=lambda x: x[0])
            window_ports: Dict[int, datetime] = {}
            triggered = False
            for dt, dport, sport in records:
                window_ports[dport] = dt
                # Prune expired ports outside sliding window
                window_ports = {
                    p: t for p, t in window_ports.items() if (dt - t).total_seconds() <= ps_win
                }
                if len(window_ports) >= ps_min and not triggered:
                    triggered = True
                    sample_ports = sorted(window_ports.keys())[:10]
                    add_alert(
                        self._make_alert(
                            detection_name="Behavioral Port Scan Indicator",
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            src_port=sport,
                            dst_port=dport,
                            timestamp=dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                            protocol="TCP",
                            rule_id="PY-SCAN-001",
                            attack_category="Port Scanning",
                            severity="High",
                            detection_source="Python Behavioral",
                            description=(
                                f"Source {src_ip} probed {len(window_ports)} distinct destination ports "
                                f"on {dst_ip} within {ps_win}s (sample ports: {sample_ports})."
                            ),
                            simulated=simulated,
                            dedup_key=f"PY-SCAN|{src_ip}|{dst_ip}|{dt.strftime('%Y%m%d%H%M')}",
                        )
                    )

        # 2. TCP SYN Flood Indicators
        syn_win = self.thresholds["syn_flood_window_seconds"]
        syn_min = self.thresholds["syn_flood_packet_count"]
        for (src_ip, dst_ip), records in syn_tracker.items():
            records.sort(key=lambda x: x[0])
            left = 0
            for right, (dt, sport, dport) in enumerate(records):
                while (dt - records[left][0]).total_seconds() > syn_win:
                    left += 1
                count = right - left + 1
                if count >= syn_min:
                    add_alert(
                        self._make_alert(
                            detection_name="TCP SYN Flood Indicator",
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            src_port=sport,
                            dst_port=dport,
                            timestamp=dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                            protocol="TCP",
                            rule_id="PY-SYN-002",
                            attack_category="TCP SYN Flood",
                            severity="Critical" if count >= syn_min * 2 else "High",
                            detection_source="Python Behavioral",
                            description=(
                                f"Elevated TCP SYN volume: {count} SYN packets from {src_ip} "
                                f"to {dst_ip}:{dport or '*'} within {syn_win}s."
                            ),
                            simulated=simulated,
                            dedup_key=f"PY-SYN|{src_ip}|{dst_ip}|{dt.strftime('%Y%m%d%H%M')}",
                        )
                    )
                    break

        # 3. Brute-Force Indicators
        bf_win = self.thresholds["brute_force_window_seconds"]
        bf_min = self.thresholds["brute_force_attempts"]
        for (src_ip, dst_ip, dport), records in brute_tracker.items():
            records.sort(key=lambda x: x[0])
            left = 0
            for right, (dt, sport) in enumerate(records):
                while (dt - records[left][0]).total_seconds() > bf_win:
                    left += 1
                count = right - left + 1
                if count >= bf_min:
                    svc = {21: "FTP", 22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC"}.get(dport, str(dport))
                    add_alert(
                        self._make_alert(
                            detection_name=f"Repeated {svc} Connection Attempts (Brute-Force Indicator)",
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            src_port=sport,
                            dst_port=dport,
                            timestamp=dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                            protocol="SSH" if dport == 22 else "TCP",
                            rule_id="PY-BRUTE-003",
                            attack_category="Brute-Force Attempt",
                            severity="High",
                            detection_source="Python Behavioral",
                            description=(
                                f"Detected {count} rapid connection attempts to {svc} (port {dport}) "
                                f"on {dst_ip} from {src_ip} within {bf_win}s."
                            ),
                            simulated=simulated,
                            dedup_key=f"PY-BRUTE|{src_ip}|{dst_ip}|{dport}|{dt.strftime('%Y%m%d%H%M')}",
                        )
                    )
                    break

        # 4. ICMP Flood Indicators
        icmp_win = self.thresholds["icmp_flood_window_seconds"]
        icmp_min = self.thresholds["icmp_flood_packet_count"]
        for (src_ip, dst_ip), timestamps in icmp_tracker.items():
            timestamps.sort()
            left = 0
            for right, dt in enumerate(timestamps):
                while (dt - timestamps[left]).total_seconds() > icmp_win:
                    left += 1
                count = right - left + 1
                if count >= icmp_min:
                    add_alert(
                        self._make_alert(
                            detection_name="ICMP Flood Volume Indicator",
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            src_port=None,
                            dst_port=None,
                            timestamp=dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                            protocol="ICMP",
                            rule_id="PY-ICMP-004",
                            attack_category="ICMP Flood",
                            severity="Medium",
                            detection_source="Python Behavioral",
                            description=(
                                f"High ICMP volume: {count} ICMP packets from {src_ip} to {dst_ip} "
                                f"within {icmp_win}s."
                            ),
                            simulated=simulated,
                            dedup_key=f"PY-ICMP|{src_ip}|{dst_ip}|{dt.strftime('%Y%m%d%H%M')}",
                        )
                    )
                    break

        # 5. DNS Query Burst
        dns_win = self.thresholds["dns_burst_window_seconds"]
        dns_min = self.thresholds["dns_burst_query_count"]
        for src_ip, records in dns_burst_tracker.items():
            records.sort(key=lambda x: x[0])
            left = 0
            for right, (dt, _, dst_ip) in enumerate(records):
                while (dt - records[left][0]).total_seconds() > dns_win:
                    left += 1
                count = right - left + 1
                if count >= dns_min:
                    add_alert(
                        self._make_alert(
                            detection_name="Abnormal DNS Query Burst",
                            src_ip=src_ip,
                            dst_ip=dst_ip,
                            src_port=None,
                            dst_port=53,
                            timestamp=dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                            protocol="DNS",
                            rule_id="PY-DNS-202",
                            attack_category="Suspicious DNS",
                            severity="Medium",
                            detection_source="Python Behavioral",
                            description=(
                                f"Host {src_ip} issued {count} DNS queries within {dns_win}s, "
                                "which may indicate tunneling, scanning, or beaconing."
                            ),
                            simulated=simulated,
                            dedup_key=f"PY-DNS-BURST|{src_ip}|{dt.strftime('%Y%m%d%H%M')}",
                        )
                    )
                    break

        return alerts

    @staticmethod
    def _evaluate_dns_domain(domain: str) -> List[str]:
        """Inspect a queried domain name for suspicious TLD, excessive length, or high entropy."""
        reasons: List[str] = []
        clean = domain.strip(".").lower()
        if not clean:
            return reasons

        if any(clean.endswith(tld) for tld in SUSPICIOUS_DNS_TLDS):
            reasons.append("Suspicious/high-risk TLD")

        labels = clean.split(".")
        longest_label = max(labels, key=len) if labels else ""
        if len(clean) > 45 or len(longest_label) > 24:
            reasons.append(f"Unusually long DNS label ({len(longest_label)} chars)")

        # High entropy alphanumeric subdomain can indicate DGA or DNS tunneling
        alnum_label = re.sub(r"[^a-z0-9]", "", longest_label)
        if len(alnum_label) >= 14:
            entropy = calculate_shannon_entropy(alnum_label)
            if entropy >= 3.6:
                reasons.append(f"High subdomain entropy ({entropy:.2f} bits/char)")

        return reasons
