"""SQLite database management for SentinelX events, alerts, incidents, and IP cache."""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from config.settings import DB_PATH, SEVERITY_ORDER
from utils.helpers import sanitize_text, utc_now_iso


class DatabaseManager:
    """Lightweight SQLite persistence layer with strict separation of live, demo, and pcap data."""

    def __init__(self, db_path: Optional[Path | str] = None) -> None:
        resolved = db_path or os.environ.get("SENTINELX_DB_PATH") or DB_PATH
        self.db_path = Path(resolved)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    src_ip TEXT,
                    src_port INTEGER,
                    dst_ip TEXT,
                    dst_port INTEGER,
                    protocol TEXT,
                    tcp_flags TEXT,
                    dns_query TEXT,
                    http_method TEXT,
                    http_uri TEXT,
                    http_user_agent TEXT,
                    payload_summary TEXT,
                    raw_json TEXT,
                    data_mode TEXT NOT NULL DEFAULT 'live',
                    is_simulated INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_events_mode_ts
                    ON events (data_mode, timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_events_src_ip
                    ON events (src_ip);

                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    detection_name TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    src_port INTEGER,
                    dst_port INTEGER,
                    protocol TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    attack_category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    detection_source TEXT NOT NULL,
                    description TEXT NOT NULL,
                    recommended_steps TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'New',
                    analyst_notes TEXT NOT NULL DEFAULT '',
                    worklog TEXT NOT NULL DEFAULT '[]',
                    data_mode TEXT NOT NULL DEFAULT 'live',
                    is_simulated INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_alerts_mode_sev
                    ON alerts (data_mode, severity, timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_src_ip
                    ON alerts (src_ip);

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    source_ip TEXT NOT NULL,
                    first_detected TEXT NOT NULL,
                    last_detected TEXT NOT NULL,
                    total_alerts INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    risk_classification TEXT NOT NULL DEFAULT 'Low Risk',
                    status TEXT NOT NULL DEFAULT 'Open',
                    related_alert_ids TEXT NOT NULL,
                    categories TEXT NOT NULL,
                    suggested_steps TEXT NOT NULL,
                    analyst_notes TEXT NOT NULL DEFAULT '',
                    worklog TEXT NOT NULL DEFAULT '[]',
                    data_mode TEXT NOT NULL DEFAULT 'live',
                    is_simulated INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_mode_ip
                    ON incidents (data_mode, source_ip);

                CREATE TABLE IF NOT EXISTS ip_intel_cache (
                    ip_address TEXT PRIMARY KEY,
                    ip_scope TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    reputation_summary TEXT NOT NULL,
                    malicious_votes INTEGER DEFAULT 0,
                    suspicious_votes INTEGER DEFAULT 0,
                    harmless_votes INTEGER DEFAULT 0,
                    country TEXT DEFAULT '',
                    asn TEXT DEFAULT '',
                    as_owner TEXT DEFAULT '',
                    raw_response TEXT DEFAULT '{}',
                    cached_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS monitoring_sessions (
                    session_id TEXT PRIMARY KEY,
                    interface_name TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    stopped_at TEXT,
                    packet_count INTEGER DEFAULT 0,
                    alert_count INTEGER DEFAULT 0,
                    status TEXT NOT NULL,
                    notes TEXT DEFAULT ''
                );
                """
            )
            existing_inc_cols = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(incidents)").fetchall()
            }
            if "worklog" not in existing_inc_cols:
                conn.execute(
                    "ALTER TABLE incidents ADD COLUMN worklog TEXT NOT NULL DEFAULT '[]'"
                )

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------
    def insert_events(self, events: List[Dict[str, Any]], data_mode: str = "live") -> int:
        """Bulk insert normalized network events for a given data_mode ('live', 'demo', 'pcap')."""
        if not events:
            return 0
        is_sim = 1 if data_mode == "demo" else 0
        now = utc_now_iso()
        rows = [
            (
                ev.get("timestamp", now),
                ev.get("event_type", "flow"),
                ev.get("src_ip", ""),
                ev.get("src_port"),
                ev.get("dst_ip", ""),
                ev.get("dst_port"),
                ev.get("protocol", "UNKNOWN"),
                ev.get("tcp_flags", ""),
                ev.get("dns_query", ""),
                ev.get("http_method", ""),
                ev.get("http_uri", ""),
                ev.get("http_user_agent", ""),
                sanitize_text(ev.get("payload_summary", ""), 500),
                ev.get("raw_json", "{}"),
                data_mode,
                is_sim,
                now,
            )
            for ev in events
        ]
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO events (
                    timestamp, event_type, src_ip, src_port, dst_ip, dst_port,
                    protocol, tcp_flags, dns_query, http_method, http_uri,
                    http_user_agent, payload_summary, raw_json, data_mode,
                    is_simulated, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def get_events(
        self,
        data_mode: str = "live",
        limit: int = 500,
        protocol: Optional[str] = None,
        src_ip: Optional[str] = None,
        event_type: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Fetch recent events strictly isolated by data_mode."""
        query = "SELECT * FROM events WHERE data_mode = ?"
        params: List[Any] = [data_mode]
        if event_type and event_type != "All":
            query += " AND LOWER(event_type) = LOWER(?)"
            params.append(event_type)
        if protocol and protocol != "All":
            query += " AND UPPER(protocol) = UPPER(?)"
            params.append(protocol)
        if src_ip:
            query += " AND src_ip LIKE ?"
            params.append(f"%{src_ip.strip()}%")
        query += " ORDER BY timestamp DESC, id DESC LIMIT ?"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def count_events(self, data_mode: str = "live") -> int:
        """Count total stored events for the specified data_mode."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM events WHERE data_mode = ?", (data_mode,)
            ).fetchone()
        return int(row["cnt"]) if row else 0

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------
    def insert_alerts(self, alerts: List[Dict[str, Any]], data_mode: str = "live") -> int:
        """Insert or ignore security alerts strictly scoped to data_mode."""
        if not alerts:
            return 0
        is_sim = 1 if data_mode == "demo" else 0
        now = utc_now_iso()
        inserted = 0
        with self._connect() as conn:
            for al in alerts:
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO alerts (
                        alert_id, timestamp, detection_name, src_ip, dst_ip,
                        src_port, dst_port, protocol, rule_id, attack_category,
                        severity, detection_source, description, recommended_steps,
                        status, analyst_notes, data_mode, is_simulated,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        al["alert_id"],
                        al.get("timestamp", now),
                        al["detection_name"],
                        al["src_ip"],
                        al["dst_ip"],
                        al.get("src_port"),
                        al.get("dst_port"),
                        al.get("protocol", "TCP"),
                        str(al.get("rule_id", "PY-000")),
                        al.get("attack_category", "Policy / Anomaly"),
                        al.get("severity", "Medium"),
                        al.get("detection_source", "Python Behavioral"),
                        sanitize_text(al.get("description", ""), 1000),
                        json.dumps(al.get("recommended_steps", [])),
                        al.get("status", "New"),
                        sanitize_text(al.get("analyst_notes", ""), 2000),
                        data_mode,
                        is_sim,
                        now,
                        now,
                    ),
                )
                inserted += cur.rowcount
        return inserted

    def _hydrate_alert(self, row: sqlite3.Row) -> Dict[str, Any]:
        item = dict(row)
        try:
            item["recommended_steps"] = json.loads(item.get("recommended_steps") or "[]")
        except json.JSONDecodeError:
            item["recommended_steps"] = []
        return item

    def get_alerts(
        self,
        data_mode: str = "live",
        severity: Optional[str] = None,
        category: Optional[str] = None,
        src_ip: Optional[str] = None,
        status: Optional[str] = None,
        search: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        limit: int = 1000,
    ) -> List[Dict[str, Any]]:
        """Query and filter alerts strictly scoped by data_mode."""
        query = "SELECT * FROM alerts WHERE data_mode = ?"
        params: List[Any] = [data_mode]

        if severity and severity != "All":
            query += " AND severity = ?"
            params.append(severity)
        if category and category != "All":
            query += " AND attack_category = ?"
            params.append(category)
        if src_ip and src_ip.strip():
            query += " AND src_ip LIKE ?"
            params.append(f"%{src_ip.strip()}%")
        if status and status != "All":
            query += " AND status = ?"
            params.append(status)
        if start_time:
            query += " AND timestamp >= ?"
            params.append(start_time)
        if end_time:
            query += " AND timestamp <= ?"
            params.append(end_time)
        if search and search.strip():
            term = f"%{search.strip()}%"
            query += (
                " AND (alert_id LIKE ? OR detection_name LIKE ? OR description LIKE ?"
                " OR src_ip LIKE ? OR dst_ip LIKE ? OR rule_id LIKE ? OR analyst_notes LIKE ?)"
            )
            params.extend([term] * 7)

        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._hydrate_alert(r) for r in rows]

    def get_alert_by_id(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Fetch a single alert by ID."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)
            ).fetchone()
        return self._hydrate_alert(row) if row else None

    def get_alerts_by_ids(
        self,
        alert_ids: List[str],
        data_mode: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve all alerts matching alert_ids in safe SQLite chunks (supports >2,000 IDs)."""
        unique_ids = list(dict.fromkeys(aid for aid in alert_ids if aid))
        if not unique_ids:
            return []

        results: List[Dict[str, Any]] = []
        chunk_size = 500
        with self._connect() as conn:
            for start in range(0, len(unique_ids), chunk_size):
                chunk = unique_ids[start : start + chunk_size]
                placeholders = ", ".join("?" for _ in chunk)
                query = f"SELECT * FROM alerts WHERE alert_id IN ({placeholders})"
                params: List[Any] = list(chunk)
                if data_mode:
                    query += " AND data_mode = ?"
                    params.append(data_mode)
                rows = conn.execute(query, params).fetchall()
                results.extend(self._hydrate_alert(r) for r in rows)

        results.sort(key=lambda a: a.get("timestamp", ""), reverse=True)
        return results

    def update_alert(
        self,
        alert_id: str,
        status: Optional[str] = None,
        analyst_notes: Optional[str] = None,
    ) -> bool:
        """Update alert investigation status and/or analyst notes."""
        valid_statuses = {"New", "Investigated", "False Positive"}
        fields: List[str] = []
        params: List[Any] = []

        if status is not None:
            if status not in valid_statuses:
                raise ValueError(f"Invalid status '{status}'. Must be one of {valid_statuses}.")
            fields.append("status = ?")
            params.append(status)
        if analyst_notes is not None:
            fields.append("analyst_notes = ?")
            params.append(sanitize_text(analyst_notes, 2000))

        if not fields:
            return False

        fields.append("updated_at = ?")
        params.append(utc_now_iso())
        params.append(alert_id)

        with self._connect() as conn:
            cur = conn.execute(
                f"UPDATE alerts SET {', '.join(fields)} WHERE alert_id = ?", params
            )
        return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Incidents
    # ------------------------------------------------------------------
    def upsert_incidents(self, incidents: List[Dict[str, Any]], data_mode: str = "live") -> int:
        """Store or update correlated security incidents for a data_mode."""
        if not incidents:
            return 0
        is_sim = 1 if data_mode == "demo" else 0
        now = utc_now_iso()
        with self._connect() as conn:
            for inc in incidents:
                existing = conn.execute(
                    "SELECT status, analyst_notes FROM incidents WHERE incident_id = ?",
                    (inc["incident_id"],),
                ).fetchone()
                status = existing["status"] if existing else inc.get("status", "Open")
                notes = existing["analyst_notes"] if existing else inc.get("analyst_notes", "")

                conn.execute(
                    """
                    INSERT INTO incidents (
                        incident_id, source_ip, first_detected, last_detected,
                        total_alerts, severity, risk_score, risk_classification,
                        status, related_alert_ids, categories, suggested_steps,
                        analyst_notes, data_mode, is_simulated, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(incident_id) DO UPDATE SET
                        first_detected = excluded.first_detected,
                        last_detected = excluded.last_detected,
                        total_alerts = excluded.total_alerts,
                        severity = excluded.severity,
                        risk_score = excluded.risk_score,
                        risk_classification = excluded.risk_classification,
                        related_alert_ids = excluded.related_alert_ids,
                        categories = excluded.categories,
                        suggested_steps = excluded.suggested_steps,
                        updated_at = excluded.updated_at
                    """,
                    (
                        inc["incident_id"],
                        inc["source_ip"],
                        inc["first_detected"],
                        inc["last_detected"],
                        int(inc["total_alerts"]),
                        inc["severity"],
                        int(inc.get("risk_score", 0)),
                        inc.get("risk_classification", "Low Risk"),
                        status,
                        json.dumps(inc.get("related_alert_ids", [])),
                        json.dumps(inc.get("categories", [])),
                        json.dumps(inc.get("suggested_steps", [])),
                        sanitize_text(notes, 2000),
                        data_mode,
                        is_sim,
                        now,
                    ),
                )
        return len(incidents)

    def get_incidents(
        self,
        data_mode: str = "live",
        status: Optional[str] = None,
        severity: Optional[str] = None,
        risk_classification: Optional[str] = None,
        src_ip: Optional[str] = None,
        search: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve correlated incidents for a data_mode with optional SOC filters."""
        query = "SELECT * FROM incidents WHERE data_mode = ?"
        params: List[Any] = [data_mode]

        if status and status != "All":
            query += " AND status = ?"
            params.append(status)
        if severity and severity != "All":
            query += " AND severity = ?"
            params.append(severity)
        if risk_classification and risk_classification != "All":
            query += " AND risk_classification = ?"
            params.append(risk_classification)
        if src_ip and src_ip.strip():
            query += " AND source_ip LIKE ?"
            params.append(f"%{src_ip.strip()}%")
        if search and search.strip():
            term = f"%{search.strip()}%"
            query += " AND (incident_id LIKE ? OR source_ip LIKE ? OR categories LIKE ?)"
            params.extend([term, term, term])

        query += " ORDER BY risk_score DESC, last_detected DESC"

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        result: List[Dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            for json_col in ("related_alert_ids", "categories", "suggested_steps", "worklog"):
                try:
                    item[json_col] = json.loads(item.get(json_col) or "[]")
                except json.JSONDecodeError:
                    item[json_col] = []
            if isinstance(item.get("worklog"), list):
                item["worklog"].sort(key=lambda entry: str(entry.get("timestamp", "")))
            else:
                item["worklog"] = []
            result.append(item)
        return result

    def add_incident_worklog(
        self,
        incident_id: str,
        note: str,
        status: Optional[str] = None,
    ) -> bool:
        """Append a timestamped worklog entry to an incident without overwriting historical notes."""
        valid_statuses = {"Open", "Investigating", "Resolved", "False Positive"}
        if status is not None and status not in valid_statuses:
            raise ValueError(f"Invalid incident status '{status}'.")

        clean_note = sanitize_text(note, 2000)
        if not clean_note and status is None:
            return False

        now = utc_now_iso()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT status, worklog FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if not row:
                return False

            try:
                worklog = json.loads(row["worklog"] or "[]")
                if not isinstance(worklog, list):
                    worklog = []
            except json.JSONDecodeError:
                worklog = []

            target_status = status if status is not None else row["status"]
            if clean_note:
                worklog.append(
                    {
                        "timestamp": now,
                        "note": clean_note,
                        "status": target_status,
                    }
                )

            cur = conn.execute(
                """
                UPDATE incidents
                SET worklog = ?, status = ?, updated_at = ?
                WHERE incident_id = ?
                """,
                (json.dumps(worklog), target_status, now, incident_id),
            )
        return cur.rowcount > 0

    def update_incident(
        self,
        incident_id: str,
        status: Optional[str] = None,
        analyst_notes: Optional[str] = None,
    ) -> bool:
        """Update incident status or analyst notes."""
        valid_statuses = {"Open", "Investigating", "Resolved", "False Positive"}
        fields: List[str] = []
        params: List[Any] = []

        if status is not None:
            if status not in valid_statuses:
                raise ValueError(f"Invalid incident status '{status}'.")
            fields.append("status = ?")
            params.append(status)
        if analyst_notes is not None:
            fields.append("analyst_notes = ?")
            params.append(sanitize_text(analyst_notes, 2000))

        if not fields:
            return False

        fields.append("updated_at = ?")
        params.append(utc_now_iso())
        params.append(incident_id)

        with self._connect() as conn:
            cur = conn.execute(
                f"UPDATE incidents SET {', '.join(fields)} WHERE incident_id = ?", params
            )
        return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Dashboard Statistics & Data Lifecycle
    # ------------------------------------------------------------------
    def get_dashboard_stats(self, data_mode: str = "live") -> Dict[str, Any]:
        """Compute SOC summary KPIs for a single data_mode."""
        with self._connect() as conn:
            total_events = conn.execute(
                "SELECT COUNT(*) FROM events WHERE data_mode = ?", (data_mode,)
            ).fetchone()[0]
            alert_rows = conn.execute(
                "SELECT severity, src_ip FROM alerts WHERE data_mode = ?", (data_mode,)
            ).fetchall()
            incident_count = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE data_mode = ?", (data_mode,)
            ).fetchone()[0]

        sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        unique_ips = set()
        for row in alert_rows:
            sev = row["severity"]
            if sev in sev_counts:
                sev_counts[sev] += 1
            if row["src_ip"]:
                unique_ips.add(row["src_ip"])

        return {
            "total_events": int(total_events),
            "total_alerts": len(alert_rows),
            "critical_alerts": sev_counts["Critical"],
            "high_alerts": sev_counts["High"],
            "medium_alerts": sev_counts["Medium"],
            "low_alerts": sev_counts["Low"],
            "unique_source_ips": len(unique_ips),
            "detected_incidents": int(incident_count),
        }

    def clear_data(self, data_mode: str) -> None:
        """Clear events, alerts, and incidents for a specific data_mode ('live', 'demo', 'pcap')."""
        with self._connect() as conn:
            conn.execute("DELETE FROM events WHERE data_mode = ?", (data_mode,))
            conn.execute("DELETE FROM alerts WHERE data_mode = ?", (data_mode,))
            conn.execute("DELETE FROM incidents WHERE data_mode = ?", (data_mode,))

    # ------------------------------------------------------------------
    # IP Intelligence Cache
    # ------------------------------------------------------------------
    def get_cached_ip_intel(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """Return cached IP intelligence record if present."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM ip_intel_cache WHERE ip_address = ?", (ip_address,)
            ).fetchone()
        if not row:
            return None
        item = dict(row)
        try:
            item["raw_response"] = json.loads(item.get("raw_response") or "{}")
        except json.JSONDecodeError:
            item["raw_response"] = {}
        return item

    def save_ip_intel_cache(self, intel: Dict[str, Any]) -> None:
        """Upsert IP threat intelligence record into SQLite cache."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO ip_intel_cache (
                    ip_address, ip_scope, provider, reputation_summary,
                    malicious_votes, suspicious_votes, harmless_votes,
                    country, asn, as_owner, raw_response, cached_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip_address) DO UPDATE SET
                    ip_scope = excluded.ip_scope,
                    provider = excluded.provider,
                    reputation_summary = excluded.reputation_summary,
                    malicious_votes = excluded.malicious_votes,
                    suspicious_votes = excluded.suspicious_votes,
                    harmless_votes = excluded.harmless_votes,
                    country = excluded.country,
                    asn = excluded.asn,
                    as_owner = excluded.as_owner,
                    raw_response = excluded.raw_response,
                    cached_at = excluded.cached_at
                """,
                (
                    intel["ip_address"],
                    intel.get("ip_scope", "Unknown"),
                    intel.get("provider", "Local Classifier"),
                    intel.get("reputation_summary", "Unknown"),
                    int(intel.get("malicious_votes", 0)),
                    int(intel.get("suspicious_votes", 0)),
                    int(intel.get("harmless_votes", 0)),
                    intel.get("country", ""),
                    str(intel.get("asn", "")),
                    intel.get("as_owner", ""),
                    json.dumps(intel.get("raw_response", {})),
                    intel.get("cached_at", utc_now_iso()),
                ),
            )

    # ------------------------------------------------------------------
    # Monitoring Sessions
    # ------------------------------------------------------------------
    def record_session_start(self, session_id: str, interface_name: str, mode: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO monitoring_sessions (
                    session_id, interface_name, mode, started_at, status
                ) VALUES (?, ?, ?, ?, 'Running')
                """,
                (session_id, interface_name, mode, utc_now_iso()),
            )

    def record_session_stop(
        self, session_id: str, packet_count: int, alert_count: int, status: str = "Stopped", notes: str = ""
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE monitoring_sessions
                SET stopped_at = ?, packet_count = ?, alert_count = ?, status = ?, notes = ?
                WHERE session_id = ?
                """,
                (utc_now_iso(), packet_count, alert_count, status, sanitize_text(notes, 500), session_id),
            )

    def get_recent_sessions(self, limit: int = 10) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM monitoring_sessions ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    @staticmethod
    def max_severity(severities: List[str]) -> str:
        if not severities:
            return "Low"
        return max(severities, key=lambda s: SEVERITY_ORDER.get(s, 0))
