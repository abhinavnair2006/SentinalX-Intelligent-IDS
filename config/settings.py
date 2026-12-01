"""SentinelX global configuration and security constants."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List

# Base directories
BASE_DIR: Path = Path(__file__).resolve().parent.parent
DATA_DIR: Path = BASE_DIR / "data"
LOGS_DIR: Path = BASE_DIR / "logs"
RULES_DIR: Path = BASE_DIR / "rules"
SAMPLE_DATA_DIR: Path = BASE_DIR / "sample_data"
PCAP_UPLOAD_DIR: Path = DATA_DIR / "pcap_uploads"

# Ensure required runtime directories exist
for _directory in (DATA_DIR, LOGS_DIR, RULES_DIR, SAMPLE_DATA_DIR, PCAP_UPLOAD_DIR):
    _directory.mkdir(parents=True, exist_ok=True)

# Database & log files
DB_PATH: Path = Path(os.environ.get("SENTINELX_DB_PATH", str(DATA_DIR / "sentinelx.db")))
CUSTOM_RULES_PATH: Path = RULES_DIR / "custom.rules"
CUSTOM_RULES_BACKUP_PATH: Path = RULES_DIR / "custom.rules.bak"
DEMO_EVENTS_PATH: Path = SAMPLE_DATA_DIR / "demo_events.json"

# Suricata configuration
DEFAULT_EVE_LOG_PATH: Path = Path(
    os.environ.get("SURICATA_EVE_LOG", str(LOGS_DIR / "eve.json"))
)
SURICATA_CONFIG_PATH: Path = Path(
    os.environ.get("SURICATA_CONFIG_PATH", "")
)
SURICATA_BIN_OVERRIDE: str = os.environ.get("SURICATA_BIN", "").strip()

SURICATA_CANDIDATE_PATHS: List[str] = [
    r"C:\Program Files\Suricata\suricata.exe",
    r"C:\Program Files (x86)\Suricata\suricata.exe",
    "/usr/bin/suricata",
    "/usr/local/bin/suricata",
    "/opt/homebrew/bin/suricata",
]

# Threat intelligence API configuration (optional; never required for core operation)
VIRUSTOTAL_API_KEY: str = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
IP_INTEL_CACHE_TTL_HOURS: int = int(os.environ.get("IP_INTEL_CACHE_TTL_HOURS", "24"))
IP_INTEL_TIMEOUT_SECONDS: int = 8

# PCAP upload limits
MAX_PCAP_SIZE_MB: int = int(os.environ.get("MAX_PCAP_SIZE_MB", "25"))
MAX_PCAP_SIZE_BYTES: int = MAX_PCAP_SIZE_MB * 1024 * 1024
ALLOWED_PCAP_EXTENSIONS: tuple[str, ...] = (".pcap", ".pcapng", ".cap")

# Severity definitions and ordering
SEVERITY_LEVELS: tuple[str, ...] = ("Critical", "High", "Medium", "Low")
SEVERITY_ORDER: Dict[str, int] = {
    "Critical": 4,
    "High": 3,
    "Medium": 2,
    "Low": 1,
}

# Map Suricata numeric severities (1 = highest, 4 = lowest) to SentinelX levels
SURICATA_SEVERITY_MAP: Dict[int, str] = {
    1: "Critical",
    2: "High",
    3: "Medium",
    4: "Low",
}

# Attack categories
ATTACK_CATEGORIES: tuple[str, ...] = (
    "Port Scanning",
    "TCP SYN Flood",
    "Suspicious DNS",
    "Brute-Force Attempt",
    "Suspicious HTTP",
    "ICMP Flood",
    "High-Risk Port Activity",
    "Policy / Anomaly",
)

# Configurable behavioral detection thresholds
BEHAVIORAL_THRESHOLDS: Dict[str, int] = {
    "port_scan_unique_ports": 8,
    "port_scan_window_seconds": 60,
    "syn_flood_packet_count": 30,
    "syn_flood_window_seconds": 30,
    "brute_force_attempts": 5,
    "brute_force_window_seconds": 120,
    "icmp_flood_packet_count": 25,
    "icmp_flood_window_seconds": 30,
    "dns_burst_query_count": 20,
    "dns_burst_window_seconds": 60,
}

# Monitored authentication/service ports for brute-force indicators
BRUTE_FORCE_PORTS: tuple[int, ...] = (21, 22, 23, 3389, 5900)

# Configurable high-risk ports for suspicious port activity rules
HIGH_RISK_PORTS: Dict[int, str] = {
    23: "Telnet (Unencrypted Remote Shell)",
    135: "Microsoft RPC Endpoint Mapper",
    139: "NetBIOS Session Service",
    445: "SMB / File Sharing",
    1433: "Microsoft SQL Server",
    3389: "RDP (Remote Desktop Protocol)",
    4444: "Common Reverse Shell / Metasploit Default Port",
    5900: "VNC Remote Desktop",
    6667: "IRC (Legacy C2 Channel Indicator)",
}

# Suspicious DNS indicators (safe patterns for lab & heuristic analysis)
SUSPICIOUS_DNS_TLDS: tuple[str, ...] = (
    ".top",
    ".xyz",
    ".tk",
    ".pw",
    ".cc",
    ".onion",
    ".bit",
)

# Risk scoring configuration (0-100 scale; triage priority, not compromise probability)
RISK_SCORE_WEIGHTS: Dict[str, int] = {
    "Critical": 30,
    "High": 20,
    "Medium": 10,
    "Low": 4,
    "max_severity_component": 40,
    "max_volume_component": 20,
    "max_frequency_component": 15,
    "max_diversity_component": 15,
    "max_incident_component": 10,
}

RISK_CLASSIFICATIONS: list[tuple[int, int, str]] = [
    (0, 29, "Low Risk"),
    (30, 59, "Medium Risk"),
    (60, 79, "High Risk"),
    (80, 100, "Critical Risk"),
]

# Incident correlation settings
CORRELATION_WINDOW_SECONDS: int = 1800  # 30 minutes
MIN_ALERTS_FOR_INCIDENT: int = 2

# Incident response recommendations per category (informational only; no auto-blocking)
INCIDENT_RECOMMENDATIONS: Dict[str, List[str]] = {
    "Port Scanning": [
        "Investigate the source IP address and verify whether it belongs to an authorized vulnerability scanner.",
        "Review targeted destination ports to identify exposed services on the destination host.",
        "Check host and perimeter firewall logs for denied or permitted connection attempts.",
        "Verify that unnecessary ports are closed on affected internal endpoints.",
    ],
    "TCP SYN Flood": [
        "Verify whether destination hosts are experiencing degraded TCP connection capacity or half-open socket exhaustion.",
        "Inspect upstream router, switch, and firewall interface counters for abnormal SYN packet bursts.",
        "Confirm whether SYN cookies or rate-limiting protections are enabled on internet-facing hosts.",
        "Determine whether source IPs appear spoofed or originate from a small set of hosts.",
    ],
    "Suspicious DNS": [
        "Investigate the queried domain names and check internal DNS resolver logs.",
        "Determine which endpoint or process initiated the DNS queries.",
        "Check domain reputation using authorized threat intelligence feeds without submitting sensitive internal data.",
        "Review DNS logs for unusually long subdomains, high entropy strings, or beaconing intervals.",
    ],
    "Brute-Force Attempt": [
        "Review authentication logs (e.g., Windows Security Event Log 4625 or /var/log/auth.log) on the target host.",
        "Check for repeated failed login attempts followed by any unexpected successful logins.",
        "Verify that account lockout policies, MFA, and key-based SSH authentication are enforced.",
        "Confirm whether the targeted management port should be restricted to VPN or bastion access.",
    ],
    "Suspicious HTTP": [
        "Inspect web server access and error logs around the alert timestamp.",
        "Review requested URIs, query strings, and User-Agent headers for scanning or injection probes.",
        "Verify whether the web application returned 200 OK or 4xx/5xx error responses.",
        "Confirm WAF rules and application input validation are functioning properly.",
    ],
    "ICMP Flood": [
        "Check network interface utilization and ICMP packet rates across affected segments.",
        "Inspect host diagnostic tools or misconfigured monitoring scripts that may generate ping storms.",
        "Review perimeter ICMP rate-limiting policies.",
    ],
    "High-Risk Port Activity": [
        "Verify whether traffic on the flagged high-risk port is authorized administrative or business activity.",
        "Confirm source and destination hosts and review endpoint process-to-port mappings.",
        "Ensure legacy or plaintext protocols (e.g., Telnet, SMBv1) are disabled if not explicitly required.",
    ],
    "Policy / Anomaly": [
        "Correlate the event with endpoint telemetry and recent configuration changes.",
        "Review surrounding flow logs from the same source and destination IP pair.",
        "Document findings in analyst notes and escalate if additional indicators appear.",
    ],
}

# Application metadata
APP_NAME: str = "SentinelX"
APP_SUBTITLE: str = "Intelligent Network Intrusion Detection and Threat Monitoring Platform"
APP_VERSION: str = "1.0.0"
