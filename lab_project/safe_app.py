"""
Lab Mini-Project — SAFE / REMEDIATED Python module.
Demonstrates verified fixes for CWE-89, CWE-79, and CWE-78:
  - CWE-89 fixed with parameterized SQL query (?)
  - CWE-79 fixed with html.escape()
  - CWE-78 fixed with strict allowlist validation + subprocess.run(..., shell=False)
"""

import html
import re
import sqlite3
import subprocess
import sys
from typing import Dict, List

HOST_ALLOWLIST_RE = re.compile(r"^[a-zA-Z0-9.-]{1,64}$")


def init_lab_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT, secret TEXT)")
    cur.execute("INSERT INTO users (username, role, secret) VALUES ('alice', 'student', 'alpha-123')")
    cur.execute("INSERT INTO users (username, role, secret) VALUES ('admin', 'admin', 'FLAG-LAB-ONLY')")
    conn.commit()
    return conn


def find_user_by_name(conn: sqlite3.Connection, username: str) -> List[Dict[str, str]]:
    """SAFE (CWE-89 mitigated): parameterized query prevents SQL injection."""
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, role FROM users WHERE username = ?", (username,))
    rows = cursor.fetchall()
    return [{"id": r[0], "username": r[1], "role": r[2]} for r in rows]


def render_profile_html(display_name: str, bio: str) -> str:
    """SAFE (CWE-79 mitigated): HTML output escaping neutralizes scripts."""
    return f"<div class='profile'><h2>{html.escape(str(display_name))}</h2><p>{html.escape(str(bio))}</p></div>"


def ping_host_lab(host: str) -> int:
    """SAFE (CWE-78 mitigated): allowlist validation + shell=False list execution."""
    if not HOST_ALLOWLIST_RE.fullmatch(host):
        raise ValueError(f"Host rejeté par la liste blanche : {host!r}")
    res = subprocess.run(
        [sys.executable, "-c", "import sys; print('LAB_PING', sys.argv[1])", host],
        shell=False,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.returncode
