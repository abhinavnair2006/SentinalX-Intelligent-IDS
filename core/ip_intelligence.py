"""Optional IP Threat Intelligence module with local scope classification and SQLite caching."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import requests

from config.settings import (
    IP_INTEL_CACHE_TTL_HOURS,
    IP_INTEL_TIMEOUT_SECONDS,
    VIRUSTOTAL_API_KEY,
)
from database.db_manager import DatabaseManager
from utils.helpers import classify_ip_scope, is_valid_ip, parse_timestamp, utc_now_iso


class IPIntelligenceService:
    """
    Provides IP address classification and optional VirusTotal v3 reputation enrichment.

    Privacy & Safety Guarantees:
    - No API key is required for core SentinelX operation.
    - Private, loopback, link-local, multicast, and reserved IPs are never sent to external APIs.
    - Never uploads packet payloads, logs, or internal host details externally.
    """

    VT_ENDPOINT = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"

    def __init__(
        self,
        db_manager: Optional[DatabaseManager] = None,
        api_key: Optional[str] = None,
        cache_ttl_hours: int = IP_INTEL_CACHE_TTL_HOURS,
    ) -> None:
        self.db = db_manager
        self._explicit_api_key = api_key
        self.cache_ttl_hours = cache_ttl_hours

    def _get_api_key(self) -> str:
        if self._explicit_api_key is not None:
            return self._explicit_api_key.strip()
        return os.environ.get("VIRUSTOTAL_API_KEY", VIRUSTOTAL_API_KEY).strip()

    def _is_cache_fresh(self, cached: Dict[str, Any]) -> bool:
        cached_at = parse_timestamp(cached.get("cached_at", ""))
        if not cached_at:
            return False
        age = datetime.now(timezone.utc) - cached_at
        return age <= timedelta(hours=self.cache_ttl_hours)

    def lookup_ip(self, ip_address: str, use_external_api: bool = True) -> Dict[str, Any]:
        """Inspect IP scope locally, check SQLite cache, and optionally enrich public IPs via VirusTotal."""
        clean_ip = (ip_address or "").strip()
        if not is_valid_ip(clean_ip):
            return {
                "ip_address": clean_ip,
                "valid": False,
                "ip_scope": "Invalid",
                "provider": "Validator",
                "reputation_summary": "Invalid IP address format.",
                "malicious_votes": 0,
                "suspicious_votes": 0,
                "harmless_votes": 0,
                "country": "",
                "asn": "",
                "as_owner": "",
                "from_cache": False,
                "cached_at": utc_now_iso(),
            }

        scope = classify_ip_scope(clean_ip)

        # Never send private or non-routable IPs to external threat intelligence services
        if scope != "Public":
            record = {
                "ip_address": clean_ip,
                "valid": True,
                "ip_scope": scope,
                "provider": "Local IP Classifier",
                "reputation_summary": f"{scope} IP address (not queried externally for privacy).",
                "malicious_votes": 0,
                "suspicious_votes": 0,
                "harmless_votes": 0,
                "country": "Local/Internal",
                "asn": "",
                "as_owner": "Non-Routable / Internal Network",
                "from_cache": False,
                "cached_at": utc_now_iso(),
                "raw_response": {},
            }
            if self.db:
                self.db.save_ip_intel_cache(record)
            return record

        # Check cache for public IP
        if self.db:
            cached = self.db.get_cached_ip_intel(clean_ip)
            if cached and self._is_cache_fresh(cached):
                cached["valid"] = True
                cached["from_cache"] = True
                return cached

        api_key = self._get_api_key()
        if not use_external_api or not api_key:
            record = {
                "ip_address": clean_ip,
                "valid": True,
                "ip_scope": scope,
                "provider": "Local IP Classifier (No External API Key)",
                "reputation_summary": (
                    "Public routable IP. Configure VIRUSTOTAL_API_KEY in .env for optional external reputation lookup."
                ),
                "malicious_votes": 0,
                "suspicious_votes": 0,
                "harmless_votes": 0,
                "country": "Unknown",
                "asn": "",
                "as_owner": "",
                "from_cache": False,
                "cached_at": utc_now_iso(),
                "raw_response": {},
            }
            if self.db:
                self.db.save_ip_intel_cache(record)
            return record

        # Optional VirusTotal v3 API lookup
        try:
            resp = requests.get(
                self.VT_ENDPOINT.format(ip=clean_ip),
                headers={"x-apikey": api_key, "Accept": "application/json"},
                timeout=IP_INTEL_TIMEOUT_SECONDS,
            )
            if resp.status_code == 429:
                return self._error_record(clean_ip, scope, "VirusTotal API rate limit reached (HTTP 429). Try again shortly.")
            if resp.status_code in (401, 403):
                return self._error_record(clean_ip, scope, "VirusTotal API authentication failed. Verify VIRUSTOTAL_API_KEY.")
            if resp.status_code != 200:
                return self._error_record(clean_ip, scope, f"VirusTotal returned HTTP {resp.status_code}.")

            payload = resp.json()
            attrs = payload.get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
            harmless = int(stats.get("harmless", 0))

            if malicious >= 3:
                summary = f"Flagged Malicious by {malicious} vendor(s)"
            elif malicious > 0 or suspicious > 0:
                summary = f"Potentially Suspicious ({malicious} malicious, {suspicious} suspicious)"
            else:
                summary = f"No malicious detections ({harmless} harmless)"

            record = {
                "ip_address": clean_ip,
                "valid": True,
                "ip_scope": scope,
                "provider": "VirusTotal v3",
                "reputation_summary": summary,
                "malicious_votes": malicious,
                "suspicious_votes": suspicious,
                "harmless_votes": harmless,
                "country": str(attrs.get("country") or "Unknown"),
                "asn": str(attrs.get("asn") or ""),
                "as_owner": str(attrs.get("as_owner") or ""),
                "from_cache": False,
                "cached_at": utc_now_iso(),
                "raw_response": {
                    "last_analysis_stats": stats,
                    "reputation": attrs.get("reputation"),
                    "network": attrs.get("network"),
                },
            }
            if self.db:
                self.db.save_ip_intel_cache(record)
            return record
        except requests.RequestException as exc:
            return self._error_record(clean_ip, scope, f"External lookup unavailable: {exc}")

    @staticmethod
    def _error_record(ip_address: str, scope: str, message: str) -> Dict[str, Any]:
        return {
            "ip_address": ip_address,
            "valid": True,
            "ip_scope": scope,
            "provider": "VirusTotal v3 (Fallback)",
            "reputation_summary": message,
            "malicious_votes": 0,
            "suspicious_votes": 0,
            "harmless_votes": 0,
            "country": "Unknown",
            "asn": "",
            "as_owner": "",
            "from_cache": False,
            "cached_at": utc_now_iso(),
            "raw_response": {},
        }
