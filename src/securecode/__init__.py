"""SecureCode AI - Assistant de revue de code (EMSI Projet 12)."""

from .pipeline import SecureCodeAnalyzer
from .sast_baseline import analyze_sast_baseline, classify_sample_sast_baseline, group_findings
from .schemas import CWE_INFO, CWE_LABELS, AnalysisReport, Finding, FindingGroup, MLPrediction, PatchProposal

__all__ = [
    "SecureCodeAnalyzer",
    "analyze_sast_baseline",
    "classify_sample_sast_baseline",
    "group_findings",
    "CWE_INFO",
    "CWE_LABELS",
    "AnalysisReport",
    "Finding",
    "FindingGroup",
    "MLPrediction",
    "PatchProposal",
]
