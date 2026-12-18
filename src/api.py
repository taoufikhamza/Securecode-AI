"""
FastAPI backend for SecureCode AI (Projet 12).
Launch with: py -m uvicorn src.api:app --reload --port 8000
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from .securecode.audit import log_audit_event, read_audit_log
from .securecode.pipeline import SecureCodeAnalyzer
from .securecode.remediation import is_ollama_available
from .securecode.sandbox_runner import run_lab_security_tests
from .securecode.schemas import AnalysisReport, TestVerificationResult

PROJECT_ROOT = Path(__file__).resolve().parent.parent
METRICS_PATH = PROJECT_ROOT / "reports_assets" / "metrics_summary.json"

app = FastAPI(
    title="SecureCode AI API",
    description="Assistant de revue de code sécurisé (CWE-78, CWE-79, CWE-89) — EMSI Projet 12",
    version="1.0.0",
)

analyzer = SecureCodeAnalyzer()


class AnalyzeRequest(BaseModel):
    code: str = Field(..., min_length=1, description="Extrait de code Java ou Python à analyser")
    file_name: str = Field(default="snippet.java", description="Nom indicatif du fichier")
    language: Optional[Literal["java", "python"]] = None
    use_ollama: bool = Field(default=True, description="Utiliser Ollama local si disponible")


class LabTestRequest(BaseModel):
    target_mode: Literal["vulnerable", "safe"] = "safe"


@app.get("/health")
def health() -> Dict[str, Any]:
    ollama_ok, ollama_model = is_ollama_available()
    return {
        "status": "ok",
        "ml_model_loaded": analyzer.ml_service.is_ready,
        "ml_model_name": analyzer.ml_service.model_name,
        "ollama_available": ollama_ok,
        "ollama_model": ollama_model,
        "supported_cwes": ["CWE-78", "CWE-79", "CWE-89"],
    }


@app.post("/analyze", response_model=AnalysisReport)
def analyze_code(req: AnalyzeRequest) -> AnalysisReport:
    return analyzer.analyze(
        code=req.code,
        file_name=req.file_name,
        language=req.language,
        use_ollama=req.use_ollama,
        log_event=True,
    )


@app.post("/run-lab-tests", response_model=TestVerificationResult)
def run_tests(req: LabTestRequest) -> TestVerificationResult:
    res = run_lab_security_tests(target_mode=req.target_mode)
    log_audit_event(
        event_type="lab_security_tests",
        payload={
            "target_mode": req.target_mode,
            "passed": res.passed,
            "passed_tests": res.passed_tests,
            "failed_tests": res.failed_tests,
            "total_tests": res.total_tests,
            "duration_ms": res.duration_ms,
        },
    )
    return res


@app.get("/metrics")
def get_metrics() -> Dict[str, Any]:
    if not METRICS_PATH.exists():
        raise HTTPException(
            status_code=404,
            detail="Métriques introuvables. Exécutez d'abord le notebook d'évaluation.",
        )
    return json.loads(METRICS_PATH.read_text(encoding="utf-8"))


@app.get("/audit-logs")
def get_audit_logs(limit: int = 50) -> List[Dict[str, Any]]:
    return read_audit_log(limit=max(1, min(limit, 500)))
