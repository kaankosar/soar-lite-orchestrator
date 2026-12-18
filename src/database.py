import sqlite3
from datetime import datetime
from typing import Dict, List, Any, Optional

DB_PATH = "soar_orchestrator.db"


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            title TEXT NOT NULL,
            ioc_value TEXT NOT NULL,
            ioc_type TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            severity TEXT NOT NULL,
            status TEXT NOT NULL,
            playbook_name TEXT NOT NULL,
            firewall_rule TEXT
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS timeline_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER NOT NULL,
            timestamp TEXT NOT NULL,
            stage TEXT NOT NULL,
            action TEXT NOT NULL,
            status TEXT NOT NULL,
            FOREIGN KEY (incident_id) REFERENCES incidents (id)
        )
    """)
    c.execute("""
        CREATE TABLE IF NOT EXISTS blocked_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            blocked_at TEXT NOT NULL,
            ioc_value TEXT UNIQUE NOT NULL,
            reason TEXT NOT NULL,
            firewall_rule TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def create_incident(title: str, ioc_value: str, ioc_type: str, risk_score: int,
                    severity: str, status: str, playbook_name: str, firewall_rule: str = "") -> int:
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        INSERT INTO incidents (created_at, title, ioc_value, ioc_type, risk_score, severity, status, playbook_name, firewall_rule)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (_now(), title, ioc_value, ioc_type, risk_score, severity, status, playbook_name, firewall_rule))
    inc_id = c.lastrowid
    conn.commit()
    conn.close()
    return inc_id


def add_timeline_event(incident_id: int, stage: str, action: str, status: str = "OK") -> None:
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        INSERT INTO timeline_events (incident_id, timestamp, stage, action, status)
        VALUES (?, ?, ?, ?, ?)
    """, (incident_id, _now(), stage, action, status))
    conn.commit()
    conn.close()


def block_indicator(ioc_value: str, reason: str, firewall_rule: str) -> None:
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
        INSERT OR IGNORE INTO blocked_ips (blocked_at, ioc_value, reason, firewall_rule)
        VALUES (?, ?, ?, ?)
    """, (_now(), ioc_value, reason, firewall_rule))
    conn.commit()
    conn.close()


def get_all_incidents() -> List[Dict[str, Any]]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute("SELECT * FROM incidents ORDER BY id DESC").fetchall()]
    conn.close()
    return rows


def get_incident_detail(incident_id: int) -> Optional[Dict[str, Any]]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    inc = conn.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if not inc:
        conn.close()
        return None
    events = [dict(r) for r in conn.execute(
        "SELECT * FROM timeline_events WHERE incident_id = ? ORDER BY id ASC", (incident_id,)
    ).fetchall()]
    conn.close()
    data = dict(inc)
    data["timeline"] = events
    return data


def update_incident_status(incident_id: int, new_status: str) -> bool:
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("UPDATE incidents SET status = ? WHERE id = ?", (new_status, incident_id))
    updated = c.rowcount > 0
    conn.commit()
    conn.close()
    if updated:
        add_timeline_event(incident_id, "ANALYST", f"Vaka durumu analist tarafından '{new_status}' olarak güncellendi.", "INFO")
    return updated


def get_blocked_ips() -> List[Dict[str, Any]]:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute("SELECT * FROM blocked_ips ORDER BY id DESC").fetchall()]
    conn.close()
    return rows
