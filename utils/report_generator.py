"""SOC Report generation in Markdown, CSV, JSON, and PDF formats."""

from __future__ import annotations

import csv
import io
import json
from typing import Any, Dict, List

from fpdf import FPDF, XPos, YPos

from config.settings import APP_NAME, APP_SUBTITLE, APP_VERSION
from utils.helpers import utc_now_iso


def generate_markdown_report(
    stats: Dict[str, Any],
    alerts: List[Dict[str, Any]],
    incidents: List[Dict[str, Any]],
    data_mode: str,
) -> str:
    """Create a structured SOC summary report in Markdown."""
    mode_label = "DEMO MODE (SIMULATED)" if data_mode == "demo" else f"{data_mode.upper()} MODE"
    lines = [
        f"# {APP_NAME} SOC Threat & Incident Report",
        f"**Platform:** {APP_SUBTITLE} (v{APP_VERSION})",
        f"**Generated (UTC):** {utc_now_iso()}",
        f"**Dataset Scope:** {mode_label}",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        f"- **Total Network Events:** {stats.get('total_events', 0)}",
        f"- **Total Security Alerts:** {stats.get('total_alerts', 0)}",
        f"- **Critical Alerts:** {stats.get('critical_alerts', 0)}",
        f"- **High Alerts:** {stats.get('high_alerts', 0)}",
        f"- **Medium Alerts:** {stats.get('medium_alerts', 0)}",
        f"- **Low Alerts:** {stats.get('low_alerts', 0)}",
        f"- **Unique Source IPs:** {stats.get('unique_source_ips', 0)}",
        f"- **Correlated Incidents:** {stats.get('detected_incidents', 0)}",
        "",
        "## 2. Correlated Security Incidents",
    ]

    if not incidents:
        lines.append("_No correlated incidents in the current dataset._")
    else:
        for inc in incidents:
            lines.extend(
                [
                    f"### {inc['incident_id']} — Source IP `{inc['source_ip']}`",
                    f"- **Severity:** {inc['severity']} | **Risk Score:** {inc['risk_score']}/100 ({inc['risk_classification']})",
                    f"- **Status:** {inc['status']} | **Total Alerts:** {inc['total_alerts']}",
                    f"- **Time Window:** {inc['first_detected']} to {inc['last_detected']}",
                    f"- **Attack Categories:** {', '.join(inc.get('categories', []))}",
                    "- **Recommended Steps:**",
                ]
            )
            for step in inc.get("suggested_steps", [])[:5]:
                lines.append(f"  - {step}")
            lines.append("")

    lines.append("## 3. Recent Security Alerts (Top 25)")
    if not alerts:
        lines.append("_No alerts recorded._")
    else:
        lines.append("| Alert ID | Timestamp | Severity | Category | Source IP | Destination IP | Rule ID | Detection |")
        lines.append("|---|---|---|---|---|---|---|---|")
        for al in alerts[:25]:
            lines.append(
                f"| {al['alert_id']} | {al['timestamp']} | {al['severity']} | "
                f"{al['attack_category']} | {al['src_ip']} | {al['dst_ip']} | "
                f"{al['rule_id']} | {al['detection_name']} |"
            )

    lines.extend(
        [
            "",
            "---",
            "*Note: Threat Risk Scores reflect SOC triage priority, not probability of compromise. "
            "Correlated incidents do not imply confirmed exploitation.*",
        ]
    )
    return "\n".join(lines)


def generate_csv_report(alerts: List[Dict[str, Any]]) -> str:
    """Serialize alerts list to CSV text."""
    output = io.StringIO()
    fieldnames = [
        "alert_id",
        "timestamp",
        "severity",
        "attack_category",
        "detection_source",
        "rule_id",
        "detection_name",
        "src_ip",
        "src_port",
        "dst_ip",
        "dst_port",
        "protocol",
        "status",
        "analyst_notes",
        "description",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()
    for al in alerts:
        writer.writerow(al)
    return output.getvalue()


def generate_json_report(
    stats: Dict[str, Any],
    alerts: List[Dict[str, Any]],
    incidents: List[Dict[str, Any]],
    data_mode: str,
) -> str:
    """Serialize complete SOC snapshot to formatted JSON."""
    payload = {
        "platform": APP_NAME,
        "version": APP_VERSION,
        "generated_at_utc": utc_now_iso(),
        "data_mode": data_mode,
        "summary_metrics": stats,
        "incidents": incidents,
        "alerts": alerts,
    }
    return json.dumps(payload, indent=2)


def _new_pdf_context():
    """Initialize a shared FPDF document with ASCII-safe multi_cell helpers."""
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    def _safe_ascii(text: object) -> str:
        return str(text).encode("latin-1", "replace").decode("latin-1")

    def _write_line(text: str, h: float = 6) -> None:
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(pdf.epw, h, _safe_ascii(text), new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    return pdf, _safe_ascii, _write_line


def generate_pdf_report(
    stats: Dict[str, Any],
    alerts: List[Dict[str, Any]],
    incidents: List[Dict[str, Any]],
    data_mode: str,
) -> bytes:
    """Generate a lightweight PDF executive SOC report using fpdf2."""
    pdf, _safe_ascii, _write_line = _new_pdf_context()

    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(pdf.epw, 10, _safe_ascii(f"{APP_NAME} - SOC Security Report"), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_font("Helvetica", "", 10)
    mode_tag = "DEMO MODE (SIMULATED)" if data_mode == "demo" else f"{data_mode.upper()} MODE"
    _write_line(f"Generated (UTC): {utc_now_iso()} | Scope: {mode_tag}", h=6)
    pdf.ln(3)

    # Summary Metrics
    pdf.set_font("Helvetica", "B", 12)
    _write_line("1. Executive Summary", h=8)
    pdf.set_font("Helvetica", "", 10)
    summary_items = [
        f"- Total Network Events: {stats.get('total_events', 0)}",
        f"- Total Security Alerts: {stats.get('total_alerts', 0)} "
        f"(Critical: {stats.get('critical_alerts', 0)}, High: {stats.get('high_alerts', 0)}, "
        f"Medium: {stats.get('medium_alerts', 0)}, Low: {stats.get('low_alerts', 0)})",
        f"- Unique Source IPs: {stats.get('unique_source_ips', 0)} | Correlated Incidents: {stats.get('detected_incidents', 0)}",
    ]
    for item in summary_items:
        _write_line(item, h=6)
    pdf.ln(3)

    # Incidents
    pdf.set_font("Helvetica", "B", 12)
    _write_line("2. Correlated Incidents", h=8)
    pdf.set_font("Helvetica", "", 9)
    if not incidents:
        _write_line("No correlated incidents detected in current scope.", h=6)
    else:
        for inc in incidents[:10]:
            _write_line(
                f"[{inc['incident_id']}] Src: {inc['source_ip']} | Sev: {inc['severity']} | "
                f"Risk: {inc['risk_score']}/100 ({inc['risk_classification']}) | Alerts: {inc['total_alerts']}",
                h=5,
            )
            cats = ", ".join(inc.get("categories", []))
            _write_line(f"   Categories: {cats}", h=5)
    pdf.ln(3)

    # Alerts
    pdf.set_font("Helvetica", "B", 12)
    _write_line("3. Recent Alerts (Up to 20)", h=8)
    pdf.set_font("Helvetica", "", 8)
    if not alerts:
        _write_line("No alerts recorded.", h=6)
    else:
        for al in alerts[:20]:
            _write_line(
                f"{al['timestamp']} | {al['severity']} | {al['attack_category']} | "
                f"{al['src_ip']} -> {al['dst_ip']}:{al.get('dst_port') or '-'} | {al['detection_name']}",
                h=5,
            )

    return bytes(pdf.output())


def generate_incident_pdf_report(
    incident: Dict[str, Any],
    related_alerts: List[Dict[str, Any]],
    risk_result: Dict[str, Any],
    dest_summary: Dict[str, Any],
    ip_intel: Dict[str, Any] | None = None,
    data_mode: str = "live",
) -> bytes:
    """Generate a detailed PDF investigation report for a single correlated incident."""
    pdf, _safe_ascii, _write_line = _new_pdf_context()

    pdf.set_font("Helvetica", "B", 15)
    pdf.cell(
        pdf.epw,
        10,
        _safe_ascii(f"{APP_NAME} - Incident Investigation Report: {incident.get('incident_id', '')}"),
        new_x=XPos.LMARGIN,
        new_y=YPos.NEXT,
    )
    pdf.set_font("Helvetica", "", 9)
    mode_tag = "DEMO MODE (SIMULATED)" if data_mode == "demo" else f"{data_mode.upper()} MODE"
    _write_line(f"Generated (UTC): {utc_now_iso()} | Scope: {mode_tag}", h=5)
    pdf.ln(3)

    # 1. Incident Summary & Network Context
    pdf.set_font("Helvetica", "B", 12)
    _write_line("1. Incident Summary", h=7)
    pdf.set_font("Helvetica", "", 9)
    dst_ips_str = ", ".join(dest_summary.get("dst_ips", [])) or "None"
    ports_str = ", ".join(str(p) for p in dest_summary.get("targeted_ports", [])) or "None (Layer-3)"
    summary_lines = [
        f"Incident ID: {incident.get('incident_id')} | Status: {incident.get('status', 'Open')}",
        f"First Detected: {incident.get('first_detected')} | Last Detected: {incident.get('last_detected')}",
        f"Source IP: {incident.get('source_ip')}",
        f"Unique Destination IPs ({dest_summary.get('unique_dst_count', 0)}): {dst_ips_str}",
        f"Targeted Ports: {ports_str}",
        f"Severity: {incident.get('severity')} | Risk Score: {risk_result.get('score', incident.get('risk_score', 0))}/100 ({risk_result.get('classification', incident.get('risk_classification', 'Low Risk'))})",
        f"Attack Categories: {', '.join(incident.get('categories', []))}",
    ]
    if ip_intel:
        summary_lines.append(
            f"IP Classification: {ip_intel.get('ip_scope', 'Unknown')} | "
            f"Intel: {ip_intel.get('reputation_summary', 'N/A')} ({ip_intel.get('provider', 'Local')})"
        )
    for line in summary_lines:
        _write_line(f"- {line}", h=5)
    pdf.ln(2)

    # 2. Risk Contributing Factors
    pdf.set_font("Helvetica", "B", 12)
    _write_line("2. Risk Contributing Factors", h=7)
    pdf.set_font("Helvetica", "", 9)
    for reason in risk_result.get("reasons", []):
        _write_line(f"- {reason}", h=5)
    pdf.ln(2)

    # 3. Suggested Investigation Steps
    pdf.set_font("Helvetica", "B", 12)
    _write_line("3. Suggested Investigation Steps", h=7)
    pdf.set_font("Helvetica", "", 9)
    for step in incident.get("suggested_steps", []):
        _write_line(f"- {step}", h=5)
    pdf.ln(2)

    # 4. Analyst Notes & Investigation Worklog
    pdf.set_font("Helvetica", "B", 12)
    _write_line("4. Analyst Notes & Investigation History", h=7)
    pdf.set_font("Helvetica", "", 9)
    legacy_notes = str(incident.get("analyst_notes") or "").strip()
    worklog = incident.get("worklog") or []
    _write_line(f"Legacy Analyst Notes: {legacy_notes or 'None'}", h=5)
    if not worklog:
        _write_line("Timestamped Worklog: No entries recorded.", h=5)
    else:
        for entry in worklog:
            _write_line(
                f"  [{entry.get('timestamp', '')}] ({entry.get('status', '')}) {entry.get('note', '')}",
                h=5,
            )
    pdf.ln(2)

    # 5. Related Alerts
    pdf.set_font("Helvetica", "B", 12)
    _write_line(f"5. Related Alerts ({len(related_alerts)})", h=7)
    pdf.set_font("Helvetica", "", 8)
    if not related_alerts:
        _write_line("No related alerts found.", h=5)
    else:
        for al in related_alerts[:50]:
            _write_line(
                f"{al.get('alert_id')} | {al.get('timestamp')} | {al.get('severity')} | "
                f"{al.get('attack_category')} | {al.get('src_ip')}:{al.get('src_port') or '-'} -> "
                f"{al.get('dst_ip')}:{al.get('dst_port') or '-'} | {al.get('protocol')} | "
                f"{al.get('status')} | {al.get('detection_name')}",
                h=4.5,
            )
        if len(related_alerts) > 50:
            _write_line(f"... ({len(related_alerts) - 50} additional alerts omitted from PDF preview)", h=5)

    return bytes(pdf.output())
