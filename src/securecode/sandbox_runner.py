"""
Safe test runner and sandboxed verification helper for SecureCode AI (Projet 12).

Executes ONLY vetted local pytest suites (with timeout, no arbitrary shell execution)
to prove that:
  - Vulnerable lab code triggers security test failures before remediation.
  - Patched code eliminates the finding and passes the security tests after remediation.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, Optional

from .schemas import TestVerificationResult

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
LAB_TESTS_PATH = PROJECT_ROOT / "tests" / "test_lab_security.py"


def _parse_pytest_summary(output: str) -> Dict[str, int]:
    passed = 0
    failed = 0
    m_pass = re.search(r"(\d+)\s+passed", output)
    m_fail = re.search(r"(\d+)\s+failed", output)
    m_err = re.search(r"(\d+)\s+error", output)
    if m_pass:
        passed = int(m_pass.group(1))
    if m_fail:
        failed += int(m_fail.group(1))
    if m_err:
        failed += int(m_err.group(1))
    return {"passed": passed, "failed": failed, "total": passed + failed}


def run_lab_security_tests(
    target_mode: str = "safe",
    override_code: Optional[str] = None,
    override_module_name: Optional[str] = None,
    timeout: int = 20,
) -> TestVerificationResult:
    """
    Execute the controlled lab security pytest suite.
      - target_mode='vulnerable' : runs security tests against the intentionally vulnerable lab app
      - target_mode='safe'       : runs security tests against the fixed/safe lab app
      - override_code            : writes a temporary Python module in a sandbox tempdir and tests it
    """
    if not LAB_TESTS_PATH.exists():
        return TestVerificationResult(
            executed=False,
            passed=False,
            summary=f"Fichier de tests introuvable : {LAB_TESTS_PATH}",
        )

    env = os.environ.copy()
    env["SECURECODE_LAB_MODE"] = target_mode
    temp_dir_obj: Optional[tempfile.TemporaryDirectory[str]] = None

    try:
        if override_code is not None and override_module_name:
            temp_dir_obj = tempfile.TemporaryDirectory(prefix="securecode_sandbox_")
            override_path = Path(temp_dir_obj.name) / f"{override_module_name}.py"
            override_path.write_text(override_code, encoding="utf-8")
            env["SECURECODE_OVERRIDE_DIR"] = temp_dir_obj.name
            env["SECURECODE_OVERRIDE_MODULE"] = override_module_name

        t0 = time.perf_counter()
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", str(LAB_TESTS_PATH), "-q", "--tb=short"],
            cwd=str(PROJECT_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
        duration_ms = (time.perf_counter() - t0) * 1000.0
        output = (proc.stdout + "\n" + proc.stderr).strip()
        counts = _parse_pytest_summary(output)
        passed = proc.returncode == 0
        summary = (
            f"{counts['passed']}/{counts['total']} tests réussis ({'PASS' if passed else 'FAIL'}) "
            f"en {duration_ms:.0f} ms"
        )
        return TestVerificationResult(
            executed=True,
            passed=passed,
            total_tests=counts["total"],
            passed_tests=counts["passed"],
            failed_tests=counts["failed"],
            duration_ms=round(duration_ms, 1),
            summary=summary,
            raw_output=output[-4000:],
        )
    except subprocess.TimeoutExpired:
        return TestVerificationResult(
            executed=True,
            passed=False,
            summary=f"Timeout dépassé ({timeout}s) pendant l'exécution des tests sûrs.",
        )
    finally:
        if temp_dir_obj is not None:
            temp_dir_obj.cleanup()
