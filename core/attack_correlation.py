"""Attack Correlation Engine: groups related alerts into actionable security incidents."""

from __future__ import annotations

import hashlib
import ipaddress
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from config.settings import (
    CORRELATION_WINDOW_SECONDS,
    INCIDENT_RECOMMENDATIONS,
    MIN_ALERTS_FOR_INCIDENT,
    SEVERITY_ORDER,
)
from core.risk_scoring import RiskScoringEngine
from utils.helpers import parse_timestamp


class AttackCorrelationEngine:
    """
    Correlates multiple related alerts from the same source IP into Security Incidents.

    Important: Correlated alerts reflect related suspicious behavior patterns (e.g., port scanning
    followed by SYN bursts or brute-force attempts) and do NOT prove a successful attack or breach.
    """

    CORRELATION_NOTE = (
        "Correlated indicators suggest coordinated or repeated suspicious activity from this source IP. "
        "Correlation aids triage and does not establish that an attack succeeded."
    )

    def __init__(
        self,
        window_seconds: int = CORRELATION_WINDOW_SECONDS,
        min_alerts: int = MIN_ALERTS_FOR_INCIDENT,
        risk_engine: Optional[RiskScoringEngine] = None,
    ) -> None:
        self.window_seconds = window_seconds
        self.min_alerts = min_alerts
        self.risk_engine = risk_engine or RiskScoringEngine()

    @staticmethod
    def _incident_id(source_ip: str, first_ts: str, simulated: bool) -> str:
        prefix = "SIM-INC" if simulated else "INC"
        digest = hashlib.sha256(f"{source_ip}|{first_ts}|{simulated}".encode("utf-8")).hexdigest()[:8].upper()
        return f"{prefix}-{digest}"

    @staticmethod
    def _is_false_positive(alert: Dict[str, Any]) -> bool:
        return str(alert.get("status") or "").strip().lower() == "false positive"

    @staticmethod
    def _is_correlatable_source_ip(src_ip: object) -> bool:
        if not isinstance(src_ip, str):
            return False
        cleaned = src_ip.strip()
        if not cleaned:
            return False
        try:
            addr = ipaddress.ip_address(cleaned)
        except ValueError:
            return False
        return not addr.is_unspecified

    def correlate_alerts(self, alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Group alerts by source IP within time windows and score resulting incidents."""
        if not alerts:
            return []

        utc_min = datetime.min.replace(tzinfo=timezone.utc)
        by_source: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for alert in alerts:
            if self._is_false_positive(alert):
                continue
            src_ip = alert.get("src_ip")
            if self._is_correlatable_source_ip(src_ip):
                by_source[str(src_ip).strip()].append(alert)

        incidents: List[Dict[str, Any]] = []
        for src_ip, src_alerts in by_source.items():
            src_alerts.sort(key=lambda a: parse_timestamp(a.get("timestamp", "")) or utc_min)

            # Cluster alerts by correlation time window
            clusters: List[List[Dict[str, Any]]] = []
            current_cluster: List[Dict[str, Any]] = []

            for alert in src_alerts:
                al_dt = parse_timestamp(alert.get("timestamp", "")) or utc_min
                if not current_cluster:
                    current_cluster.append(alert)
                    continue
                last_dt = parse_timestamp(current_cluster[-1].get("timestamp", "")) or utc_min
                if (al_dt - last_dt).total_seconds() <= self.window_seconds:
                    current_cluster.append(alert)
                else:
                    clusters.append(current_cluster)
                    current_cluster = [alert]
            if current_cluster:
                clusters.append(current_cluster)

            for cluster in clusters:
                # Escalate into an incident if >= min_alerts OR contains a Critical alert
                has_critical = any(a.get("severity") == "Critical" for a in cluster)
                if len(cluster) < self.min_alerts and not has_critical:
                    continue

                first_detected = cluster[0].get("timestamp", "")
                last_detected = cluster[-1].get("timestamp", "")
                categories = sorted({a.get("attack_category", "Policy / Anomaly") for a in cluster})
                severities = [a.get("severity", "Low") for a in cluster]
                max_sev = max(severities, key=lambda s: SEVERITY_ORDER.get(s, 1))
                # Elevate severity if multi-stage attack (>= 3 categories)
                if len(categories) >= 3 and max_sev == "High":
                    max_sev = "Critical"

                is_sim = any(bool(a.get("is_simulated")) for a in cluster)
                risk_result = self.risk_engine.calculate_risk_score(
                    cluster, related_incident_count=1
                )

                steps: List[str] = [self.CORRELATION_NOTE]
                for cat in categories:
                    for s in INCIDENT_RECOMMENDATIONS.get(cat, INCIDENT_RECOMMENDATIONS["Policy / Anomaly"]):
                        if s not in steps:
                            steps.append(s)

                incidents.append(
                    {
                        "incident_id": self._incident_id(src_ip, first_detected, is_sim),
                        "source_ip": src_ip,
                        "first_detected": first_detected,
                        "last_detected": last_detected,
                        "total_alerts": len(cluster),
                        "severity": max_sev,
                        "risk_score": risk_result["score"],
                        "risk_classification": risk_result["classification"],
                        "risk_breakdown": risk_result["breakdown"],
                        "risk_reasons": risk_result["reasons"],
                        "status": "Open",
                        "related_alert_ids": [a["alert_id"] for a in cluster],
                        "categories": categories,
                        "suggested_steps": steps[:8],
                        "analyst_notes": "",
                        "is_simulated": is_sim,
                    }
                )

        incidents.sort(key=lambda inc: (inc["risk_score"], inc["total_alerts"]), reverse=True)
        return incidents
