"""Core Pydantic schemas and CWE metadata for SecureCode AI (Projet 12)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field

CWE_LABELS = ["SAFE", "CWE-78", "CWE-79", "CWE-89"]

CWE_INFO: Dict[str, Dict[str, str]] = {
    "CWE-89": {
        "name": "SQL Injection",
        "severity": "HIGH",
        "owasp": "A03:2021 - Injection",
        "summary": (
            "Une entrée non fiable est concaténée ou interpolée directement dans une requête SQL, "
            "permettant potentiellement à un attaquant de modifier la logique de la requête."
        ),
        "remediation": (
            "Utiliser exclusivement des requêtes paramétrées (PreparedStatement en Java, "
            "placeholders '?' ou '%s' en Python) et ne jamais concaténer d'entrées utilisateur dans le SQL."
        ),
    },
    "CWE-78": {
        "name": "OS Command Injection",
        "severity": "CRITICAL",
        "owasp": "A03:2021 - Injection",
        "summary": (
            "Une entrée externe est transmise à un interpréteur de commandes système (shell), "
            "exposant l'application à l'exécution de commandes arbitraires."
        ),
        "remediation": (
            "Éviter l'invocation via shell (shell=False en Python, ProcessBuilder avec liste d'arguments en Java) "
            "et valider strictement l'entrée par liste blanche (allowlist)."
        ),
    },
    "CWE-79": {
        "name": "Cross-Site Scripting (XSS)",
        "severity": "HIGH",
        "owasp": "A03:2021 - Injection",
        "summary": (
            "Une donnée non échappée provenant d'une requête est injectée directement dans une réponse HTML, "
            "permettant l'exécution de scripts côté client."
        ),
        "remediation": (
            "Encoder/échapper toutes les sorties contextuelles (HTML escaping via HtmlUtils.htmlEscape / "
            "StringEscapeUtils.escapeHtml4 en Java, html.escape / auto-escaping Jinja2 en Python)."
        ),
    },
    "SAFE": {
        "name": "Aucune vulnérabilité détectée (dans le périmètre)",
        "severity": "INFO",
        "owasp": "N/A",
        "summary": (
            "Aucun motif vulnérable CWE-78, CWE-79 ou CWE-89 n'a été confirmé. "
            "Attention : cela ne constitue pas une garantie d'absence totale de vulnérabilités."
        ),
        "remediation": "Maintenir la revue de code, les tests de sécurité et l'analyse SAST en CI/CD.",
    },
}


class Finding(BaseModel):
    rule_id: str
    cwe: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    line_number: int
    line_content: str
    evidence: str
    source_engine: str = "sast_baseline"
    confidence: float = Field(ge=0.0, le=1.0, default=0.8)


class FindingGroup(BaseModel):
    cwe: str
    cwe_name: str
    severity: str
    count: int
    lines: List[int]
    rule_ids: List[str]
    findings: List[Finding]


class MLPrediction(BaseModel):
    predicted_label: str
    probabilities: Dict[str, float]
    top_evidence_tokens: List[str] = Field(default_factory=list)
    model_name: str = "unknown"


class PatchProposal(BaseModel):
    cwe: str
    target_line: Optional[int] = None
    explanation: str
    evidence_citations: List[str] = Field(default_factory=list)
    patched_code: str
    unified_diff: str
    generation_mode: Literal["ollama_llm", "deterministic_evidence_engine"]
    validation_passed: bool = False
    validation_notes: List[str] = Field(default_factory=list)


class TestVerificationResult(BaseModel):
    executed: bool
    passed: bool
    total_tests: int = 0
    passed_tests: int = 0
    failed_tests: int = 0
    duration_ms: float = 0.0
    summary: str = ""
    raw_output: str = ""


class AnalysisReport(BaseModel):
    analysis_id: str
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    file_name: str
    language: str
    code_sha256: str
    n_lines: int
    sast_verdict: str
    findings: List[Finding] = Field(default_factory=list)
    grouped_findings: List[FindingGroup] = Field(default_factory=list)
    ml_prediction: Optional[MLPrediction] = None
    combined_verdict: str = "SAFE"
    patch_proposals: List[PatchProposal] = Field(default_factory=list)
    limitations_note: str = (
        "Périmètre limité à 3 classes (CWE-78, CWE-79, CWE-89). "
        "Cet outil d'assistance ne remplace pas un audit de sécurité complet."
    )
    latency_ms: float = 0.0
