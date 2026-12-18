"""Unified SecureCode AI analysis pipeline combining SAST, ML, Remediation, and Audit."""

from __future__ import annotations

import hashlib
import time
import uuid
from pathlib import Path
from typing import Optional

from .audit import DEFAULT_AUDIT_LOG, log_audit_event
from .ml_classifier import DEFAULT_MODEL_PATH, CWEClassifierService
from .remediation import generate_patch_proposals
from .sast_baseline import analyze_sast_baseline, detect_language, group_findings
from .schemas import AnalysisReport, MLPrediction


class SecureCodeAnalyzer:
    """Main orchestrator used by FastAPI, Streamlit, tests, and the demo CLI."""

    def __init__(
        self,
        model_path: Path = DEFAULT_MODEL_PATH,
        audit_log_path: Path = DEFAULT_AUDIT_LOG,
    ) -> None:
        self.ml_service = CWEClassifierService(model_path=model_path)
        self.audit_log_path = audit_log_path

    def analyze(
        self,
        code: str,
        file_name: str = "snippet.java",
        language: Optional[str] = None,
        use_ollama: bool = True,
        log_event: bool = True,
    ) -> AnalysisReport:
        t0 = time.perf_counter()
        analysis_id = str(uuid.uuid4())[:12]
        lang = language or detect_language(code, file_name)
        sha256 = hashlib.sha256(code.encode("utf-8", errors="ignore")).hexdigest()

        # 1. Deterministic SAST baseline + grouping
        findings = analyze_sast_baseline(code, file_name=file_name, language=lang)
        grouped = group_findings(findings)
        sast_verdict = grouped[0].cwe if grouped else "SAFE"

        # 2. ML CWE classifier (trained on leak-free OWASP + Juliet dataset)
        ml_pred: Optional[MLPrediction] = None
        if self.ml_service.is_ready:
            ml_pred = self.ml_service.predict(code, language=lang)

        # 3. Combined conservative decision (favor recall while flagging disagreements)
        if sast_verdict != "SAFE":
            combined_verdict = sast_verdict
        elif ml_pred and ml_pred.predicted_label != "SAFE":
            top_p = ml_pred.probabilities.get(ml_pred.predicted_label, 0.0)
            combined_verdict = ml_pred.predicted_label if top_p >= 0.55 else "SAFE"
        else:
            combined_verdict = "SAFE"

        # 4. Evidence-cited explanations + patches + static verification
        patches = generate_patch_proposals(
            code=code,
            grouped_findings=grouped,
            language=lang,
            file_name=file_name,
            ml_prediction=ml_pred,
            use_ollama=use_ollama,
        )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        report = AnalysisReport(
            analysis_id=analysis_id,
            file_name=file_name,
            language=lang,
            code_sha256=sha256,
            n_lines=len(code.splitlines()),
            sast_verdict=sast_verdict,
            findings=findings,
            grouped_findings=grouped,
            ml_prediction=ml_pred,
            combined_verdict=combined_verdict,
            patch_proposals=patches,
            latency_ms=latency_ms,
        )

        if log_event:
            log_audit_event(
                event_type="code_analysis",
                payload={
                    "analysis_id": analysis_id,
                    "file_name": file_name,
                    "language": lang,
                    "code_sha256": sha256[:16],
                    "n_lines": report.n_lines,
                    "sast_verdict": sast_verdict,
                    "ml_verdict": ml_pred.predicted_label if ml_pred else None,
                    "ml_confidence": (
                        ml_pred.probabilities.get(ml_pred.predicted_label, 0.0)
                        if ml_pred
                        else None
                    ),
                    "combined_verdict": combined_verdict,
                    "n_findings": len(findings),
                    "n_groups": len(grouped),
                    "n_patches": len(patches),
                    "patches_validated": sum(1 for p in patches if p.validation_passed),
                    "generation_modes": sorted({p.generation_mode for p in patches}),
                    "latency_ms": latency_ms,
                },
                log_path=self.audit_log_path,
            )

        return report
