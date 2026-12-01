"""Unit tests for Threat Risk Scoring, IP Intelligence, Rule Validation, and Dashboard Smoke Tests."""

from __future__ import annotations

import shutil
from pathlib import Path

from core.ip_intelligence import IPIntelligenceService
from core.risk_scoring import RiskScoringEngine
from core.suricata_manager import SuricataManager
from database.db_manager import DatabaseManager
from utils.helpers import validate_suricata_rule


def test_risk_scoring_classifications() -> None:
    engine = RiskScoringEngine()

    empty = engine.calculate_risk_score([])
    assert empty["score"] == 0
    assert empty["classification"] == "Low Risk"

    low_alerts = [
        {"severity": "Low", "attack_category": "Policy / Anomaly", "timestamp": "2026-12-01T10:00:00Z"}
    ]
    low_res = engine.calculate_risk_score(low_alerts)
    assert 0 <= low_res["score"] <= 29
    assert low_res["classification"] == "Low Risk"

    crit_alerts = [
        {"severity": "Critical", "attack_category": "TCP SYN Flood", "timestamp": "2026-12-01T10:00:00Z"},
        {"severity": "High", "attack_category": "Port Scanning", "timestamp": "2026-12-01T10:00:30Z"},
        {"severity": "High", "attack_category": "Brute-Force Attempt", "timestamp": "2026-12-01T10:01:00Z"},
        {"severity": "High", "attack_category": "High-Risk Port Activity", "timestamp": "2026-12-01T10:01:10Z"},
        {"severity": "Medium", "attack_category": "Suspicious HTTP", "timestamp": "2026-12-01T10:01:20Z"},
    ]
    crit_res = engine.calculate_risk_score(crit_alerts, related_incident_count=1)
    assert 80 <= crit_res["score"] <= 100
    assert crit_res["classification"] == "Critical Risk"
    assert "not a probability of compromise" in crit_res["disclaimer"].lower()


def test_ip_intelligence_private_vs_public_and_cache(tmp_path: Path) -> None:
    db = DatabaseManager(tmp_path / "intel.db")
    intel = IPIntelligenceService(db_manager=db, api_key="")

    priv = intel.lookup_ip("192.168.10.25", use_external_api=True)
    assert priv["valid"] is True
    assert priv["ip_scope"] == "Private"
    assert priv["provider"] == "Local IP Classifier"

    pub1 = intel.lookup_ip("8.8.8.8", use_external_api=False)
    assert pub1["ip_scope"] == "Public"
    assert pub1["from_cache"] is False

    pub2 = intel.lookup_ip("8.8.8.8", use_external_api=False)
    assert pub2["from_cache"] is True

    bad = intel.lookup_ip("999.999.1.1")
    assert bad["valid"] is False


def test_suricata_rule_validation_and_backup(tmp_path: Path) -> None:
    rules_file = tmp_path / "custom.rules"
    bak_file = tmp_path / "custom.rules.bak"
    shutil.copy2("rules/custom.rules", rules_file)

    mgr = SuricataManager(rules_path=rules_file, backup_path=bak_file)
    rules = mgr.load_rules()
    assert len(rules) >= 10

    ok_toggle, _ = mgr.toggle_rule(1000001, False)
    assert ok_toggle is True
    assert bak_file.is_file()

    reloaded = {r.sid: r.enabled for r in mgr.load_rules()}
    assert reloaded[1000001] is False

    ok_restore, _ = mgr.restore_from_backup()
    assert ok_restore is True
    assert {r.sid: r.enabled for r in mgr.load_rules()}[1000001] is True

    valid_ok, _, _ = validate_suricata_rule(
        'alert tcp any any -> $HOME_NET 8080 (msg:"SentinelX Lab Rule"; flags:S; sid:1000099; rev:1;)'
    )
    assert valid_ok is True

    invalid_ok, _, _ = validate_suricata_rule("alert tcp any any -> $HOME_NET 80 (msg:\"Missing SID\";)")
    assert invalid_ok is False


def test_streamlit_all_ten_pages_load_cleanly(tmp_path: Path, monkeypatch) -> None:
    from streamlit.testing.v1 import AppTest

    # Isolate DB for the UI test so user's runtime DB is untouched
    monkeypatch.setenv("SENTINELX_DB_PATH", str(tmp_path / "ui_test.db"))

    app_file = Path(__file__).resolve().parent.parent / "app.py"
    at = AppTest.from_file(str(app_file), default_timeout=20)
    at.run()
    assert not at.exception

    # Click "Load Simulated SOC Data" button in sidebar
    load_btns = [b for b in at.sidebar.button if "Load Simulated" in b.label]
    if load_btns:
        load_btns[0].click().run()
        assert not at.exception

    # Navigate across all 10 SOC pages
    nav_radio = at.sidebar.radio[1]
    for page_name in nav_radio.options:
        nav_radio.set_value(page_name).run()
        assert not at.exception, f"Page '{page_name}' raised an exception: {at.exception}"
