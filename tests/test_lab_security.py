"""
Safe laboratory security test suite for SecureCode AI (Projet 12).

Tests the target lab module selected by SECURECODE_LAB_MODE:
  - 'safe'       (default): expects all security assertions to PASS
  - 'vulnerable'          : demonstrates that SQLi, XSS, and CMDi checks FAIL before patching

Never runs destructive payloads or real network/system attacks.
"""

from __future__ import annotations

import importlib
import inspect
import os
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


def _load_target_module():
    override_dir = os.getenv("SECURECODE_OVERRIDE_DIR")
    override_mod = os.getenv("SECURECODE_OVERRIDE_MODULE")
    if override_dir and override_mod:
        if override_dir not in sys.path:
            sys.path.insert(0, override_dir)
        return importlib.import_module(override_mod)

    mode = os.getenv("SECURECODE_LAB_MODE", "safe").lower()
    if mode == "vulnerable":
        from lab_project import vulnerable_app as mod
    else:
        from lab_project import safe_app as mod
    return mod


def test_cwe89_normal_user_lookup():
    mod = _load_target_module()
    conn = mod.init_lab_db()
    rows = mod.find_user_by_name(conn, "alice")
    assert len(rows) == 1
    assert rows[0]["username"] == "alice"


def test_cwe89_sql_injection_blocked():
    mod = _load_target_module()
    conn = mod.init_lab_db()
    payload = "' OR '1'='1"
    rows = mod.find_user_by_name(conn, payload)
    assert rows == [], f"SQL Injection réussie ! Lignes retournées pour payload={payload!r}: {rows}"


def test_cwe79_xss_script_escaped():
    mod = _load_target_module()
    payload = "<script>alert(1)</script>"
    rendered = mod.render_profile_html("alice", payload)
    assert "<script>" not in rendered.lower(), f"XSS non échappé dans la sortie HTML : {rendered}"
    assert "&lt;script&gt;" in rendered.lower()


def test_cwe78_command_injection_blocked_and_no_shell():
    mod = _load_target_module()
    src = inspect.getsource(mod.ping_host_lab)
    assert "os.system(" not in src, "Usage dangereux de os.system() détecté (CWE-78)."
    assert "shell=True" not in src, "Usage dangereux de shell=True détecté (CWE-78)."
    with pytest.raises((ValueError, Exception)):
        mod.ping_host_lab("127.0.0.1; echo PWNED")
