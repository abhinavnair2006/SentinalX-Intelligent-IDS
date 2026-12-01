"""Transparent, configurable Threat Risk Scoring engine (0-100 triage priority scale)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from config.settings import (
    INCIDENT_RECOMMENDATIONS,
    RISK_CLASSIFICATIONS,
    RISK_SCORE_WEIGHTS,
    SEVERITY_ORDER,
)
from utils.helpers import parse_timestamp


class RiskScoringEngine:
    """
    Calculates a transparent 0-100 Threat Risk Score for an IP, alert group, or incident.

    Note: The score represents SOC triage priority based on observable indicators,
    NOT a probability of successful compromise.
    """

    DISCLAIMER = (
        "Threat Risk Score (0–100) measures SOC triage priority based on alert severity, "
        "volume, repetition rate, category diversity, and correlated incident activity. "
        "It is not a probability of compromise."
    )

    def __init__(self, weights: Optional[Dict[str, int]] = None) -> None:
        self.weights = dict(RISK_SCORE_WEIGHTS)
        if weights:
            self.weights.update(weights)

    def classify_score(self, score: int) -> str:
        clamped = max(0, min(100, int(score)))
        for low, high, label in RISK_CLASSIFICATIONS:
            if low <= clamped <= high:
                return label
        return "Critical Risk"

    def calculate_risk_score(
        self,
        alerts: List[Dict[str, Any]],
        related_incident_count: int = 0,
        suspicious_event_count: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Compute itemized 0-100 risk score, classification, contributing reasons, and next steps."""
        active_alerts = [
            a for a in (alerts or [])
            if str(a.get("status") or "").strip().lower() != "false positive"
        ]
        if not active_alerts:
            empty_reason = (
                "All alerts for this entity are marked False Positive."
                if alerts
                else "No security alerts observed for this entity."
            )
            return {
                "score": 0,
                "classification": "Low Risk",
                "breakdown": {
                    "severity": 0,
                    "volume": 0,
                    "frequency": 0,
                    "diversity": 0,
                    "incident": 0,
                },
                "reasons": [empty_reason],
                "recommended_steps": INCIDENT_RECOMMENDATIONS["Policy / Anomaly"],
                "disclaimer": self.DISCLAIMER,
            }

        reasons: List[str] = []

        # 1. Alert Severity Component (max 40)
        severities = [a.get("severity", "Low") for a in active_alerts]
        highest_sev = max(severities, key=lambda s: SEVERITY_ORDER.get(s, 1))
        base_sev_pts = self.weights.get(highest_sev, 4)
        # Add small bonus for multiple high/critical alerts
        extra_high = sum(1 for s in severities if s in ("Critical", "High")) - (1 if highest_sev in ("Critical", "High") else 0)
        sev_score = min(
            self.weights["max_severity_component"],
            base_sev_pts + max(0, extra_high) * 5,
        )
        reasons.append(f"Highest alert severity is {highest_sev} (+{sev_score} pts).")

        # 2. Suspicious Event / Alert Volume Component (max 20)
        event_volume = suspicious_event_count if suspicious_event_count is not None else len(active_alerts)
        vol_score = min(self.weights["max_volume_component"], len(active_alerts) * 4 + max(0, event_volume - len(active_alerts)) // 10)
        reasons.append(f"Observed {len(active_alerts)} alert(s) across {event_volume} suspicious event(s) (+{vol_score} pts).")

        # 3. Frequency / Repetition Component (max 15)
        timestamps = [parse_timestamp(a.get("timestamp", "")) for a in active_alerts]
        valid_ts = sorted(t for t in timestamps if t is not None)
        if len(valid_ts) >= 2:
            span_minutes = max(1.0, (valid_ts[-1] - valid_ts[0]).total_seconds() / 60.0)
            rate_per_min = len(active_alerts) / span_minutes
            freq_score = min(self.weights["max_frequency_component"], int(round(rate_per_min * 6)))
        else:
            freq_score = 2 if len(active_alerts) == 1 else 5
        reasons.append(f"Repeated event frequency within active window (+{freq_score} pts).")

        # 4. Distinct Detection Category Diversity Component (max 15)
        categories = sorted({a.get("attack_category", "Policy / Anomaly") for a in active_alerts})
        div_score = min(self.weights["max_diversity_component"], len(categories) * 5)
        reasons.append(
            f"{len(categories)} distinct detection category/categories ({', '.join(categories)}) (+{div_score} pts)."
        )

        # 5. Correlated Incident Activity Component (max 10)
        inc_count = max(related_incident_count, 1 if len(active_alerts) >= 2 else 0)
        inc_score = min(self.weights["max_incident_component"], inc_count * 5 + (5 if len(categories) >= 2 else 0))
        if inc_score > 0:
            reasons.append(f"Correlated multi-alert incident activity present (+{inc_score} pts).")

        total_score = max(0, min(100, sev_score + vol_score + freq_score + div_score + inc_score))
        classification = self.classify_score(total_score)

        # Aggregate unique recommended investigation steps across observed categories
        rec_steps: List[str] = []
        for cat in categories:
            for step in INCIDENT_RECOMMENDATIONS.get(cat, INCIDENT_RECOMMENDATIONS["Policy / Anomaly"]):
                if step not in rec_steps:
                    rec_steps.append(step)

        return {
            "score": total_score,
            "classification": classification,
            "breakdown": {
                "severity": sev_score,
                "volume": vol_score,
                "frequency": freq_score,
                "diversity": div_score,
                "incident": inc_score,
            },
            "reasons": reasons,
            "recommended_steps": rec_steps[:6],
            "disclaimer": self.DISCLAIMER,
        }
