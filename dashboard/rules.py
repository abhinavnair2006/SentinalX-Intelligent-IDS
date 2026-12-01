"""Page 6: IDS Rule Management — Inspect, Toggle, Validate, Add & Backup Suricata Rules."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from core.suricata_manager import SuricataManager
from dashboard.theme import render_kpi_card, render_page_header


def render_rules_page(suricata: SuricataManager, data_mode: str, monitoring_active: bool) -> None:
    render_page_header(
        "IDS Rule Management",
        "Manage custom Suricata detection rules with syntax validation and automatic backup protection",
        data_mode=data_mode,
        monitoring_active=monitoring_active,
    )

    rules = suricata.load_rules()
    enabled_count = sum(1 for r in rules if r.enabled)
    disabled_count = len(rules) - enabled_count

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi_card("Total Custom Rules", len(rules), "#38BDF8", "rules/custom.rules")
    with c2:
        render_kpi_card("Enabled Rules", enabled_count, "#22C55E", "Active signatures")
    with c3:
        render_kpi_card("Disabled Rules", disabled_count, "#94A3B8", "Commented out")
    with c4:
        has_bak = suricata.backup_path.is_file()
        render_kpi_card("Backup Status", "Protected" if has_bak else "Pending", "#06B6D4" if has_bak else "#EAB308", "custom.rules.bak")

    # Backup & Restore controls
    b1, b2, b3 = st.columns(3)
    with b1:
        if st.button("Create Backup Snapshot", use_container_width=True):
            ok, msg = suricata.create_manual_backup()
            st.success(msg) if ok else st.error(msg)
    with b2:
        if st.button("Restore Rules from Backup", use_container_width=True):
            ok, msg = suricata.restore_from_backup()
            if ok:
                st.success(msg)
                st.rerun()
            else:
                st.error(msg)
    with b3:
        if st.button("Validate Active Ruleset", use_container_width=True):
            ok, msg = suricata.test_rules_with_suricata()
            st.success(msg) if ok else st.error(msg)

    # Rules organized by category
    st.markdown("### Custom Rules by Attack Category")
    categories = sorted({r.category for r in rules})
    selected_cat = st.selectbox("Filter by Category", ["All Categories"] + categories)

    visible_rules = rules if selected_cat == "All Categories" else [r for r in rules if r.category == selected_cat]
    if visible_rules:
        df = pd.DataFrame(
            [
                {
                    "SID": r.sid,
                    "Status": "Enabled" if r.enabled else "Disabled",
                    "Category": r.category,
                    "Protocol": r.protocol,
                    "Severity": r.severity_hint,
                    "Description (msg)": r.msg,
                }
                for r in visible_rules
            ]
        )
        st.dataframe(df, use_container_width=True, hide_index=True)

        st.markdown("#### Enable / Disable Individual Rule")
        t1, t2, t3 = st.columns([2, 1, 1])
        with t1:
            target_sid = st.selectbox(
                "Select Rule",
                [r.sid for r in visible_rules],
                format_func=lambda sid: next(
                    (f"SID {r.sid} ({'ON' if r.enabled else 'OFF'}) — {r.msg}" for r in visible_rules if r.sid == sid),
                    str(sid),
                ),
            )
        with t2:
            st.write("")
            if st.button("Enable Rule", use_container_width=True):
                ok, msg = suricata.toggle_rule(int(target_sid), True)
                if ok:
                    st.success(msg)
                    st.rerun()
                else:
                    st.error(msg)
        with t3:
            st.write("")
            if st.button("Disable Rule", use_container_width=True):
                ok, msg = suricata.toggle_rule(int(target_sid), False)
                if ok:
                    st.success(msg)
                    st.rerun()
                else:
                    st.error(msg)

        with st.expander("View Raw Rule Definitions"):
            for r in visible_rules:
                prefix = "" if r.enabled else "# "
                st.code(f"{prefix}{r.raw_rule}", language="text")

    # Add Custom Rule Form
    st.markdown("---")
    st.subheader("Add & Validate New Custom Rule")
    st.caption(
        "Custom rules must use SID >= 1000000 and valid Suricata header/option syntax. "
        "A backup of custom.rules is always ensured prior to modification."
    )
    example_rule = (
        'alert tcp any any -> $HOME_NET 8080 (msg:"SentinelX Lab Test - HTTP Admin Probe"; '
        'flags:S,12; classtype:web-application-attack; priority:2; metadata:severity High; sid:1000050; rev:1;)'
    )
    with st.form("add_rule_form"):
        new_rule_text = st.text_area("Suricata Rule Line", value=example_rule, height=90)
        submitted = st.form_submit_button("Validate & Activate Rule", type="primary")
        if submitted:
            ok, msg = suricata.add_custom_rule(new_rule_text)
            if ok:
                st.success(msg)
                st.rerun()
            else:
                st.error(msg)
