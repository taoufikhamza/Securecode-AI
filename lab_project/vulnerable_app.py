"""
Lab Mini-Project — Intentionally VULNERABLE Python module (FICTITIOUS LABORATORY DATA).
Used ONLY for demonstrating SecureCode AI (Projet 12) detection, patching, and safe tests.
Contains 3 classic laboratory vulnerabilities:
  - CWE-89 : SQL Injection (in-memory SQLite only)
  - CWE-78 : OS Command Injection (simulated safe lab function signature)
  - CWE-79 : Cross-Site Scripting (XSS)
"""

import os
import sqlite3
from typing import Dict, List


def init_lab_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT, secret TEXT)")
    cur.execute("INSERT INTO users (username, role, secret) VALUES ('alice', 'student', 'alpha-123')")
    cur.execute("INSERT INTO users (username, role, secret) VALUES ('admin', 'admin', 'FLAG-LAB-ONLY')")
    conn.commit()
    return conn


def find_user_by_name(conn: sqlite3.Connection, username: str) -> List[Dict[str, str]]:
    """VULNERABLE (CWE-89): direct f-string interpolation into SQL query."""
    cursor = conn.cursor()
    cursor.execute(f"SELECT id, username, role FROM users WHERE username = '{username}'")
    rows = cursor.fetchall()
    return [{"id": r[0], "username": r[1], "role": r[2]} for r in rows]


def render_profile_html(display_name: str, bio: str) -> str:
    """VULNERABLE (CWE-79): raw HTML interpolation without escaping."""
    return f"<div class='profile'><h2>{display_name}</h2><p>{bio}</p></div>"


def ping_host_lab(host: str) -> int:
    """VULNERABLE (CWE-78): os.system() with untrusted host parameter."""
    return os.system(f"echo LAB_PING {host}")
