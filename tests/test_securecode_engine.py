"""Unit and integration tests for the SecureCode AI engine, API, and audit log."""

from __future__ import annotations

import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.securecode.audit import read_audit_log
from src.securecode.pipeline import SecureCodeAnalyzer
from src.securecode.remediation import apply_deterministic_patch, validate_patch_statically
from src.securecode.sast_baseline import analyze_sast_baseline, group_findings
from src.securecode.sandbox_runner import run_lab_security_tests


def test_sast_detects_all_three_cwes_in_vulnerable_python():
    vuln_path = PROJECT_ROOT / "lab_project" / "vulnerable_app.py"
    code = vuln_path.read_text(encoding="utf-8")
    findings = analyze_sast_baseline(code, file_name="vulnerable_app.py", language="python")
    detected_cwes = {f.cwe for f in findings}
    assert {"CWE-89", "CWE-79", "CWE-78"}.issubset(detected_cwes)
    groups = group_findings(findings)
    assert len(groups) == 3


def test_sast_zero_findings_on_safe_python():
    safe_path = PROJECT_ROOT / "lab_project" / "safe_app.py"
    code = safe_path.read_text(encoding="utf-8")
    findings = analyze_sast_baseline(code, file_name="safe_app.py", language="python")
    assert findings == []


def test_sast_detects_all_three_cwes_in_vulnerable_java():
    vuln_path = PROJECT_ROOT / "lab_project" / "VulnerableUserServlet.java"
    code = vuln_path.read_text(encoding="utf-8")
    findings = analyze_sast_baseline(code, file_name="VulnerableUserServlet.java", language="java")
    detected_cwes = {f.cwe for f in findings}
    assert {"CWE-89", "CWE-79", "CWE-78"}.issubset(detected_cwes)


def test_deterministic_patch_validates_python_sqli():
    vuln = (
        "def q(conn, user):\n"
        "    cur = conn.cursor()\n"
        '    cur.execute(f"SELECT * FROM users WHERE name = \'{user}\'")\n'
        "    return cur.fetchall()\n"
    )
    patched = apply_deterministic_patch(vuln, "CWE-89", "python")
    ok, notes = validate_patch_statically(vuln, patched, "CWE-89", "python", "q.py")
    assert ok, f"Expected valid patch, got notes={notes}, patched={patched}"


def test_deterministic_patch_validates_python_xss():
    vuln = 'def view(name):\n    return f"<h1>Hello {name}</h1>"\n'
    patched = apply_deterministic_patch(vuln, "CWE-79", "python")
    ok, notes = validate_patch_statically(vuln, patched, "CWE-79", "python", "v.py")
    assert ok, f"Expected valid patch, got notes={notes}, patched={patched}"


def test_deterministic_patch_validates_python_cmdi():
    vuln = 'import os\ndef ping(host):\n    return os.system(f"ping -c 1 {host}")\n'
    patched = apply_deterministic_patch(vuln, "CWE-78", "python")
    ok, notes = validate_patch_statically(vuln, patched, "CWE-78", "python", "p.py")
    assert ok, f"Expected valid patch, got notes={notes}, patched={patched}"


def test_sandbox_runner_vulnerable_fails_and_safe_passes():
    vuln_res = run_lab_security_tests(target_mode="vulnerable")
    assert vuln_res.executed
    assert not vuln_res.passed
    assert vuln_res.failed_tests >= 3

    safe_res = run_lab_security_tests(target_mode="safe")
    assert safe_res.executed
    assert safe_res.passed
    assert safe_res.passed_tests == safe_res.total_tests


def test_pipeline_and_audit_log_creation(tmp_path: Path):
    audit_file = tmp_path / "test_audit.jsonl"
    analyzer = SecureCodeAnalyzer(audit_log_path=audit_file)
    sample = (PROJECT_ROOT / "lab_project" / "vulnerable_app.py").read_text(encoding="utf-8")
    report = analyzer.analyze(sample, file_name="vulnerable_app.py", language="python", use_ollama=False)
    assert report.sast_verdict in {"CWE-78", "CWE-79", "CWE-89"}
    assert len(report.grouped_findings) == 3
    assert len(report.patch_proposals) == 3
    events = read_audit_log(limit=10, log_path=audit_file)
    assert len(events) == 1
    assert events[0]["analysis_id"] == report.analysis_id
    assert events[0]["event_type"] == "code_analysis"
