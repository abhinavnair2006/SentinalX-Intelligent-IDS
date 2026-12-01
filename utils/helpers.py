"""Input validation, sanitization, and formatting utilities for SentinelX."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Tuple

from config.settings import ALLOWED_PCAP_EXTENSIONS, MAX_PCAP_SIZE_BYTES, SEVERITY_LEVELS

# Safe Suricata rule header regex:
# action proto src_ip src_port direction dst_ip dst_port (options)
_SURICATA_RULE_RE = re.compile(
    r"^\s*(alert|drop|reject|pass)\s+"
    r"(tcp|udp|icmp|ip|http|dns|tls|ssh|ftp|smb)\s+"
    r"(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s+"
    r"\((.+)\)\s*$",
    re.IGNORECASE | re.DOTALL,
)
_SID_RE = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
_MSG_RE = re.compile(r'\bmsg\s*:\s*"([^"]+)"\s*;')
_REV_RE = re.compile(r"\brev\s*:\s*(\d+)\s*;")
_CLASSTYPE_RE = re.compile(r"\bclasstype\s*:\s*([^;]+)\s*;")

# Dangerous characters that should never appear in rule fields or interface names
_UNSAFE_SHELL_CHARS_RE = re.compile(r"[;&|`$\r\n<>]")


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_timestamp(ts_str: str) -> Optional[datetime]:
    """Parse common ISO-8601 / Suricata timestamps into timezone-aware UTC datetime."""
    if not ts_str or not isinstance(ts_str, str):
        return None
    cleaned = ts_str.strip()
    # Handle Suricata format like 2026-12-01T10:15:30.123456+0000
    if re.match(r".*[+-]\d{4}$", cleaned):
        cleaned = f"{cleaned[:-5]}{cleaned[-5:-2]}:{cleaned[-2:]}"
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
            try:
                return datetime.strptime(ts_str.strip(), fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


def is_valid_ip(ip_str: str) -> bool:
    """Return True if string is a valid IPv4 or IPv6 address."""
    if not ip_str or not isinstance(ip_str, str):
        return False
    try:
        ipaddress.ip_address(ip_str.strip())
        return True
    except ValueError:
        return False


def classify_ip_scope(ip_str: str) -> str:
    """Classify an IP address as Private, Loopback, Link-Local, Multicast, Reserved, or Public."""
    if not is_valid_ip(ip_str):
        return "Invalid"
    addr = ipaddress.ip_address(ip_str.strip())
    if addr.is_unspecified:
        return "Unspecified"
    if addr.is_loopback:
        return "Loopback"
    if addr.is_link_local:
        return "Link-Local"
    if addr.is_multicast:
        return "Multicast"
    if addr.is_private:
        return "Private"
    if addr.is_reserved:
        return "Reserved"
    return "Public"


def is_valid_port(port: object) -> bool:
    """Validate TCP/UDP port number (0-65535)."""
    try:
        port_int = int(port)  # type: ignore[arg-type]
        return 0 <= port_int <= 65535
    except (TypeError, ValueError):
        return False


def normalize_severity(value: object) -> str:
    """Normalize severity text or integer into Critical/High/Medium/Low."""
    if isinstance(value, int):
        return {1: "Critical", 2: "High", 3: "Medium", 4: "Low"}.get(value, "Low")
    text = str(value or "").strip().lower()
    mapping = {
        "critical": "Critical",
        "crit": "Critical",
        "1": "Critical",
        "high": "High",
        "2": "High",
        "medium": "Medium",
        "med": "Medium",
        "3": "Medium",
        "low": "Low",
        "info": "Low",
        "4": "Low",
    }
    res = mapping.get(text, "Low")
    return res if res in SEVERITY_LEVELS else "Low"


def sanitize_text(text: object, max_length: int = 1000) -> str:
    """Clean free-form analyst text or parsed fields safely."""
    if text is None:
        return ""
    cleaned = str(text).replace("\x00", "").strip()
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length] + "..."
    return cleaned


def sanitize_interface_name(name: str) -> Optional[str]:
    """Validate a network interface name to prevent command injection."""
    if not name or not isinstance(name, str):
        return None
    stripped = name.strip()
    if len(stripped) > 128 or _UNSAFE_SHELL_CHARS_RE.search(stripped):
        return None
    if not re.match(r"^[A-Za-z0-9_.\- *():/\\]+$", stripped):
        return None
    return stripped


def validate_pcap_upload(filename: str, size_bytes: int, header_bytes: bytes = b"") -> Tuple[bool, str]:
    """Validate uploaded PCAP/PCAPNG file extension, size, and magic header."""
    if not filename:
        return False, "No filename provided."
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_PCAP_EXTENSIONS:
        return False, f"Unsupported file extension '{ext}'. Allowed: {', '.join(ALLOWED_PCAP_EXTENSIONS)}"
    if size_bytes <= 0:
        return False, "Uploaded file is empty."
    if size_bytes > MAX_PCAP_SIZE_BYTES:
        max_mb = MAX_PCAP_SIZE_BYTES // (1024 * 1024)
        return False, f"File exceeds maximum allowed size of {max_mb} MB."
    if header_bytes:
        # Standard PCAP (microsecond/nanosecond LE & BE) and PCAPNG Section Header Block magic
        valid_magics = (
            b"\xd4\xc3\xb2\xa1",
            b"\xa1\xb2\xc3\xd4",
            b"\x4d\x3c\xb2\xa1",
            b"\xa1\xb2\x3c\x4d",
            b"\x0a\x0d\x0d\x0a",
        )
        if not any(header_bytes.startswith(magic) for magic in valid_magics):
            return False, "File header does not match valid PCAP or PCAPNG magic bytes."
    return True, "Valid PCAP/PCAPNG file."


def validate_suricata_rule(rule_line: str) -> Tuple[bool, str, Optional[dict]]:
    """
    Validate a single Suricata rule line structurally and extract metadata.

    Returns (is_valid, message, parsed_metadata_dict).
    """
    if not rule_line or not isinstance(rule_line, str):
        return False, "Rule cannot be empty.", None

    stripped = rule_line.strip()
    if stripped.startswith("#"):
        stripped = stripped.lstrip("#").strip()

    if "\n" in stripped or "\r" in stripped:
        return False, "Rule must be a single line.", None

    match = _SURICATA_RULE_RE.match(stripped)
    if not match:
        return (
            False,
            "Invalid Suricata rule syntax. Expected: <action> <proto> <src> <sport> -> <dst> <dport> (<options>)",
            None,
        )

    action, proto, src_ip, src_port, direction, dst_ip, dst_port, options = match.groups()
    sid_match = _SID_RE.search(options)
    msg_match = _MSG_RE.search(options)
    rev_match = _REV_RE.search(options)
    classtype_match = _CLASSTYPE_RE.search(options)

    if not sid_match:
        return False, "Rule options must include a numeric 'sid:<id>;'.", None
    if not msg_match:
        return False, "Rule options must include a quoted 'msg:\"...\";'.", None

    sid = int(sid_match.group(1))
    if sid < 1000000:
        return False, "Custom rules should use SID >= 1000000 to avoid colliding with official ET/Suricata SIDs.", None

    parsed = {
        "action": action.lower(),
        "protocol": proto.lower(),
        "src_ip": src_ip,
        "src_port": src_port,
        "direction": direction,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "sid": sid,
        "msg": msg_match.group(1),
        "rev": int(rev_match.group(1)) if rev_match else 1,
        "classtype": classtype_match.group(1).strip() if classtype_match else "misc-activity",
    }
    return True, f"Valid Suricata rule (SID {sid}).", parsed


def calculate_shannon_entropy(text: str) -> float:
    """Compute Shannon entropy of a string (useful for detecting DGA-like domain labels)."""
    if not text:
        return 0.0
    import math
    from collections import Counter

    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())
