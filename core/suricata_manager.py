"""Suricata IDS integration, interface discovery, rule management, and safe execution."""

from __future__ import annotations

import ctypes
import os
import platform
import re
import shutil
import socket
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import psutil

from config.settings import (
    CUSTOM_RULES_BACKUP_PATH,
    CUSTOM_RULES_PATH,
    DEFAULT_EVE_LOG_PATH,
    LOGS_DIR,
    SURICATA_BIN_OVERRIDE,
    SURICATA_CANDIDATE_PATHS,
    SURICATA_CONFIG_PATH,
)
from utils.helpers import sanitize_interface_name, validate_suricata_rule


@dataclass
class SuricataRule:
    """Structured representation of a Suricata rule entry in custom.rules."""

    line_number: int
    sid: int
    enabled: bool
    category: str
    msg: str
    protocol: str
    severity_hint: str
    raw_rule: str


class SuricataManager:
    """Manages Suricata detection engine discovery, live monitoring, PCAP runs, and custom rules."""

    def __init__(
        self,
        rules_path: Path = CUSTOM_RULES_PATH,
        backup_path: Path = CUSTOM_RULES_BACKUP_PATH,
        eve_log_path: Path = DEFAULT_EVE_LOG_PATH,
    ) -> None:
        self.rules_path = Path(rules_path)
        self.backup_path = Path(backup_path)
        self.eve_log_path = Path(eve_log_path)
        self._process: Optional[subprocess.Popen[str]] = None

    # ------------------------------------------------------------------
    # Environment & Binary Diagnostics
    # ------------------------------------------------------------------
    def find_suricata_binary(self) -> Optional[str]:
        """Locate Suricata executable from override, PATH, or standard installation folders."""
        if SURICATA_BIN_OVERRIDE and Path(SURICATA_BIN_OVERRIDE).is_file():
            return SURICATA_BIN_OVERRIDE

        which_path = shutil.which("suricata")
        if which_path:
            return which_path

        for candidate in SURICATA_CANDIDATE_PATHS:
            if Path(candidate).is_file():
                return candidate
        return None

    def is_suricata_available(self) -> bool:
        return self.find_suricata_binary() is not None

    def get_suricata_version(self) -> str:
        """Return Suricata version string if installed."""
        binary = self.find_suricata_binary()
        if not binary:
            return "Not installed"
        try:
            res = subprocess.run(
                [binary, "-V"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            output = (res.stdout or res.stderr or "").strip()
            return output.splitlines()[0] if output else "Installed (version unknown)"
        except (OSError, subprocess.SubprocessError) as exc:
            return f"Unavailable ({exc})"

    @staticmethod
    def has_admin_privileges() -> bool:
        """Check whether the current process has elevated permissions for packet capture."""
        if platform.system() == "Windows":
            try:
                return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
            except Exception:
                return False
        return hasattr(os, "geteuid") and os.geteuid() == 0

    def get_environment_status(self) -> Dict[str, Any]:
        """Return diagnostic summary of Suricata, privileges, OS, and EVE log availability."""
        binary = self.find_suricata_binary()
        return {
            "os": platform.system(),
            "suricata_installed": binary is not None,
            "suricata_binary": binary or "Not found",
            "suricata_version": self.get_suricata_version(),
            "is_admin": self.has_admin_privileges(),
            "eve_log_path": str(self.eve_log_path),
            "eve_log_exists": self.eve_log_path.is_file(),
            "custom_rules_path": str(self.rules_path),
            "backup_exists": self.backup_path.is_file(),
            "process_running": self.is_monitoring_running(),
        }

    # ------------------------------------------------------------------
    # Network Interface Discovery
    # ------------------------------------------------------------------
    @staticmethod
    def list_network_interfaces() -> List[Dict[str, Any]]:
        """Discover local network interfaces with IPv4/IPv6 addresses and link status."""
        interfaces: List[Dict[str, Any]] = []
        try:
            addrs = psutil.net_if_addrs()
            stats = psutil.net_if_stats()
        except Exception:
            return []

        for iface_name, addr_list in addrs.items():
            ipv4_addrs: List[str] = []
            ipv6_addrs: List[str] = []
            mac_addr = ""
            for addr in addr_list:
                if addr.family == socket.AF_INET:
                    ipv4_addrs.append(addr.address)
                elif addr.family == socket.AF_INET6:
                    ipv6_addrs.append(addr.address.split("%")[0])
                elif getattr(psutil, "AF_LINK", -1) == addr.family:
                    mac_addr = addr.address

            stat = stats.get(iface_name)
            interfaces.append(
                {
                    "name": iface_name,
                    "is_up": bool(stat.isup) if stat else False,
                    "speed_mbps": int(stat.speed) if stat else 0,
                    "ipv4": ipv4_addrs,
                    "ipv6": ipv6_addrs,
                    "mac": mac_addr,
                }
            )
        # Prefer active interfaces with IPv4 addresses first
        interfaces.sort(key=lambda i: (not i["is_up"], len(i["ipv4"]) == 0, i["name"]))
        return interfaces

    # ------------------------------------------------------------------
    # Live Monitoring Control
    # ------------------------------------------------------------------
    def is_monitoring_running(self) -> bool:
        return self._process is not None and self._process.poll() is None

    def _resolve_suricata_config(self) -> Optional[Path]:
        if str(SURICATA_CONFIG_PATH) and SURICATA_CONFIG_PATH.is_file():
            return SURICATA_CONFIG_PATH
        candidates = [
            Path(r"C:\Program Files\Suricata\suricata.yaml"),
            Path("/etc/suricata/suricata.yaml"),
            Path("/usr/local/etc/suricata/suricata.yaml"),
        ]
        for candidate in candidates:
            if candidate.is_file():
                return candidate
        return None

    def start_live_monitoring(self, interface_name: str) -> Tuple[bool, str]:
        """Start Suricata on an authorized network interface with graceful error handling."""
        if self.is_monitoring_running():
            return False, "Suricata monitoring is already running."

        clean_iface = sanitize_interface_name(interface_name)
        if not clean_iface:
            return False, "Invalid or unsafe network interface name."

        available = {iface["name"] for iface in self.list_network_interfaces()}
        if clean_iface not in available:
            return False, f"Network interface '{clean_iface}' was not found on this host."

        binary = self.find_suricata_binary()
        if not binary:
            return (
                False,
                "Suricata executable was not found. Install Suricata (with Npcap on Windows) "
                "or switch to Demo Mode / PCAP Analyzer.",
            )

        if not self.has_admin_privileges():
            return (
                False,
                "Administrator/root privileges are required for live packet capture. "
                "Run SentinelX in an elevated terminal or use Demo Mode.",
            )

        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        cmd = [binary, "-i", clean_iface, "-l", str(LOGS_DIR)]
        cfg = self._resolve_suricata_config()
        if cfg:
            cmd.extend(["-c", str(cfg)])
        if self.rules_path.is_file():
            cmd.extend(["-S", str(self.rules_path)])

        try:
            self._process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            # Check quickly for immediate startup failure
            try:
                rc = self._process.wait(timeout=1.0)
                stderr_out = (self._process.stderr.read() if self._process.stderr else "").strip()
                self._process = None
                return False, f"Suricata exited immediately (code {rc}): {stderr_out or 'Check Npcap/permissions.'}"
            except subprocess.TimeoutExpired:
                return True, f"Suricata monitoring started on interface '{clean_iface}'."
        except OSError as exc:
            self._process = None
            return False, f"Failed to launch Suricata: {exc}"

    def stop_live_monitoring(self) -> Tuple[bool, str]:
        """Gracefully terminate the running Suricata process."""
        if not self.is_monitoring_running() or self._process is None:
            self._process = None
            return False, "Suricata monitoring is not currently running."
        try:
            self._process.terminate()
            self._process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._process.kill()
        finally:
            self._process = None
        return True, "Suricata live monitoring stopped."

    # ------------------------------------------------------------------
    # Offline PCAP Analysis via Suricata
    # ------------------------------------------------------------------
    def analyze_pcap_with_suricata(self, pcap_path: Path) -> Tuple[bool, str, Optional[Path]]:
        """Run Suricata in offline PCAP mode (-r) inside an isolated temporary log directory."""
        binary = self.find_suricata_binary()
        if not binary:
            return False, "Suricata is not installed on this system.", None
        if not pcap_path.is_file():
            return False, "PCAP file does not exist.", None

        out_dir = Path(tempfile.mkdtemp(prefix="sentinelx_pcap_"))
        cmd = [binary, "-r", str(pcap_path), "-l", str(out_dir)]
        cfg = self._resolve_suricata_config()
        if cfg:
            cmd.extend(["-c", str(cfg)])
        if self.rules_path.is_file():
            cmd.extend(["-S", str(self.rules_path)])

        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
            eve_file = out_dir / "eve.json"
            if res.returncode != 0 and not eve_file.is_file():
                err = (res.stderr or res.stdout or "Unknown error").strip()
                return False, f"Suricata PCAP run failed: {err}", None
            if not eve_file.is_file():
                return False, "Suricata completed but produced no eve.json output.", None
            return True, "Suricata offline PCAP analysis completed.", eve_file
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"Suricata execution error: {exc}", None

    # ------------------------------------------------------------------
    # Custom IDS Rule Management & Backup
    # ------------------------------------------------------------------
    def ensure_backup(self) -> bool:
        """Create a backup of custom.rules before any modification if backup doesn't exist."""
        if not self.rules_path.is_file():
            return False
        if not self.backup_path.is_file():
            shutil.copy2(self.rules_path, self.backup_path)
        return True

    def create_manual_backup(self) -> Tuple[bool, str]:
        """Overwrite backup snapshot from current custom.rules."""
        if not self.rules_path.is_file():
            return False, "Custom rules file does not exist."
        shutil.copy2(self.rules_path, self.backup_path)
        return True, f"Backup saved to {self.backup_path.name}."

    def restore_from_backup(self) -> Tuple[bool, str]:
        """Restore custom.rules from backup."""
        if not self.backup_path.is_file():
            return False, "No backup file found to restore."
        shutil.copy2(self.backup_path, self.rules_path)
        return True, "Custom rules restored from backup."

    @staticmethod
    def _infer_category_from_rule(rule_text: str) -> str:
        lower = rule_text.lower()
        if "port scan" in lower or "portscan" in lower or "scan" in lower:
            return "Port Scanning"
        if "syn flood" in lower or "syn-flood" in lower:
            return "TCP SYN Flood"
        if "dns" in lower:
            return "Suspicious DNS"
        if "brute" in lower or "ssh" in lower:
            return "Brute-Force Attempt"
        if "http" in lower:
            return "Suspicious HTTP"
        if "icmp" in lower:
            return "ICMP Flood"
        if "high-risk" in lower or "telnet" in lower or "4444" in lower or "smb" in lower:
            return "High-Risk Port Activity"
        return "Policy / Anomaly"

    @staticmethod
    def _infer_severity_from_rule(rule_text: str) -> str:
        match = re.search(r"severity:([a-zA-Z]+)", rule_text, re.IGNORECASE)
        if match:
            word = match.group(1).capitalize()
            if word in ("Critical", "High", "Medium", "Low"):
                return word
        prio = re.search(r"\bpriority\s*:\s*(\d+)\s*;", rule_text)
        if prio:
            return {1: "Critical", 2: "High", 3: "Medium", 4: "Low"}.get(int(prio.group(1)), "Medium")
        return "Medium"

    def load_rules(self) -> List[SuricataRule]:
        """Parse all active and commented rules from custom.rules."""
        if not self.rules_path.is_file():
            return []
        rules: List[SuricataRule] = []
        lines = self.rules_path.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            enabled = not stripped.startswith("#")
            candidate = stripped if enabled else stripped.lstrip("#").strip()
            is_valid, _, parsed = validate_suricata_rule(candidate)
            if is_valid and parsed:
                rules.append(
                    SuricataRule(
                        line_number=idx,
                        sid=parsed["sid"],
                        enabled=enabled,
                        category=self._infer_category_from_rule(candidate),
                        msg=parsed["msg"],
                        protocol=parsed["protocol"].upper(),
                        severity_hint=self._infer_severity_from_rule(candidate),
                        raw_rule=candidate,
                    )
                )
        return rules

    def test_rules_with_suricata(self, rules_file: Optional[Path] = None) -> Tuple[bool, str]:
        """Validate rules using `suricata -T` if Suricata is installed."""
        target = rules_file or self.rules_path
        binary = self.find_suricata_binary()
        if not binary:
            return True, "Syntax validated with SentinelX parser (Suricata binary not installed for -T test)."
        cfg = self._resolve_suricata_config()
        if not cfg:
            return True, "Syntax validated with SentinelX parser (suricata.yaml not configured for -T test)."
        try:
            res = subprocess.run(
                [binary, "-T", "-c", str(cfg), "-S", str(target)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if res.returncode == 0:
                return True, "Suricata (-T) rule validation passed."
            err = (res.stderr or res.stdout or "Validation failed").strip()
            return False, f"Suricata (-T) error: {err}"
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"Could not run Suricata -T: {exc}"

    def toggle_rule(self, sid: int, enable: bool) -> Tuple[bool, str]:
        """Enable or disable a custom rule by SID after ensuring backup."""
        if not self.rules_path.is_file():
            return False, "Custom rules file not found."
        self.ensure_backup()

        lines = self.rules_path.read_text(encoding="utf-8").splitlines()
        updated = False
        new_lines: List[str] = []
        for line in lines:
            stripped = line.strip()
            candidate = stripped.lstrip("#").strip()
            if f"sid:{sid};" in candidate or re.search(rf"\bsid\s*:\s*{sid}\s*;", candidate):
                is_valid, _, _ = validate_suricata_rule(candidate)
                if is_valid:
                    new_lines.append(candidate if enable else f"# {candidate}")
                    updated = True
                    continue
            new_lines.append(line)

        if not updated:
            return False, f"Rule with SID {sid} was not found."
        self.rules_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        state = "enabled" if enable else "disabled"
        return True, f"Rule SID {sid} {state} (backup preserved)."

    def add_custom_rule(self, rule_line: str) -> Tuple[bool, str]:
        """Validate and append a new Suricata rule after backing up existing rules."""
        is_valid, msg, parsed = validate_suricata_rule(rule_line)
        if not is_valid or not parsed:
            return False, msg

        existing_sids = {r.sid for r in self.load_rules()}
        if parsed["sid"] in existing_sids:
            return False, f"SID {parsed['sid']} already exists. Choose a unique SID."

        # Test against temporary file if Suricata -T is available
        with tempfile.NamedTemporaryFile("w", suffix=".rules", delete=False, encoding="utf-8") as tmp:
            existing_text = self.rules_path.read_text(encoding="utf-8") if self.rules_path.is_file() else ""
            tmp.write(existing_text.rstrip() + "\n" + rule_line.strip() + "\n")
            tmp_path = Path(tmp.name)

        try:
            ok_test, test_msg = self.test_rules_with_suricata(tmp_path)
            if not ok_test:
                return False, test_msg
        finally:
            tmp_path.unlink(missing_ok=True)

        self.ensure_backup()
        with self.rules_path.open("a", encoding="utf-8") as fh:
            fh.write(rule_line.strip() + "\n")

        return True, f"Added rule SID {parsed['sid']}: {parsed['msg']} ({test_msg})"
