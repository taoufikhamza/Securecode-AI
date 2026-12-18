"""
Deterministic SAST baseline analyzer for Java and Python.

Covers 3 target CWEs:
  - CWE-89 : SQL Injection
  - CWE-78 : OS Command Injection
  - CWE-79 : Cross-Site Scripting (XSS)

Provides:
  - Line-level findings with explicit rule_id and evidence citations
  - Sanitizer / safe-pattern suppression (PreparedStatement, html.escape, shell=False, etc.)
  - Finding grouping by CWE
  - Single-label classification helper for fair benchmark comparison against ML models
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, List, Pattern, Tuple

from .schemas import CWE_INFO, Finding, FindingGroup


@dataclass(frozen=True)
class SASTRule:
    rule_id: str
    cwe: str
    language: str  # "java", "python", or "any"
    severity: str
    pattern: Pattern[str]
    description: str
    safe_context_patterns: Tuple[Pattern[str], ...] = ()
    confidence: float = 0.85


def _compile_rules() -> List[SASTRule]:
    return [
        # ========================= JAVA: CWE-89 (SQL Injection) =========================
        SASTRule(
            rule_id="JAVA-SQLI-001",
            cwe="CWE-89",
            language="java",
            severity="HIGH",
            pattern=re.compile(
                r"\b(executeQuery|executeUpdate|execute|addBatch)\s*\([^)]*\+",
                re.IGNORECASE,
            ),
            description="Concaténation directe dans une méthode JDBC execute*().",
            safe_context_patterns=(
                re.compile(r"\bprepareStatement\s*\(\s*\"[^\"]*\?"),
            ),
            confidence=0.92,
        ),
        SASTRule(
            rule_id="JAVA-SQLI-002",
            cwe="CWE-89",
            language="java",
            severity="HIGH",
            pattern=re.compile(
                r"\b(String\s+\w*sql\w*|sql)\s*=\s*\"[^\"]*\b(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE)\b[^\"]*\"\s*\+",
                re.IGNORECASE,
            ),
            description="Construction de requête SQL par concaténation de chaîne.",
            safe_context_patterns=(
                re.compile(r"\bPreparedStatement\b"),
            ),
            confidence=0.88,
        ),
        SASTRule(
            rule_id="JAVA-SQLI-003",
            cwe="CWE-89",
            language="java",
            severity="HIGH",
            pattern=re.compile(
                r"\b(prepareStatement|prepareCall|queryForObject|queryForList|query|update|execute)\s*\(\s*(sql|query|cmd|bar|str)\b",
                re.IGNORECASE,
            ),
            description="Appel SQL utilisant une variable potentiellement construite dynamiquement.",
            safe_context_patterns=(
                re.compile(r"prepareStatement\s*\(\s*sql\s*,.*set(String|Int|Object)\s*\("),
                re.compile(r"prepareStatement\s*\(\s*\"[^\"]*\?[^\"]*\""),
            ),
            confidence=0.72,
        ),
        SASTRule(
            rule_id="JAVA-SQLI-004",
            cwe="CWE-89",
            language="java",
            severity="HIGH",
            pattern=re.compile(
                r"\"\s*(SELECT|INSERT|UPDATE|DELETE)\b[^\"]*\"\s*\+\s*[A-Za-z_]\w*",
                re.IGNORECASE,
            ),
            description="Concaténation d'une variable dans un littéral SQL.",
            confidence=0.85,
        ),
        # ========================= JAVA: CWE-78 (OS Command Injection) =========================
        SASTRule(
            rule_id="JAVA-CMDI-001",
            cwe="CWE-78",
            language="java",
            severity="CRITICAL",
            pattern=re.compile(
                r"Runtime\.getRuntime\(\)\.exec\s*\(",
            ),
            description="Appel à Runtime.getRuntime().exec() potentiellement injectable.",
            safe_context_patterns=(
                re.compile(r"Runtime\.getRuntime\(\)\.exec\s*\(\s*new\s+String\s*\[\s*\]"),
            ),
            confidence=0.86,
        ),
        SASTRule(
            rule_id="JAVA-CMDI-002",
            cwe="CWE-78",
            language="java",
            severity="CRITICAL",
            pattern=re.compile(
                r"new\s+ProcessBuilder\s*\([^)]*(cmd\.exe|/bin/sh|/bin/bash|sh\s+-c|\"-c\")",
                re.IGNORECASE,
            ),
            description="ProcessBuilder invoque un interpréteur shell (cmd.exe / /bin/sh).",
            confidence=0.90,
        ),
        SASTRule(
            rule_id="JAVA-CMDI-003",
            cwe="CWE-78",
            language="java",
            severity="HIGH",
            pattern=re.compile(
                r"new\s+ProcessBuilder\s*\(\s*(cmd|command|argsList|argList|cmdList)\s*\)",
                re.IGNORECASE,
            ),
            description="ProcessBuilder reçoit une liste de commandes potentiellement influencée par l'entrée.",
            safe_context_patterns=(
                re.compile(r"allowlist|whitelist|Pattern\.matches"),
            ),
            confidence=0.70,
        ),
        SASTRule(
            rule_id="JAVA-CMDI-004",
            cwe="CWE-78",
            language="java",
            severity="CRITICAL",
            pattern=re.compile(
                r"\bexec\s*\(\s*([^\"')]+|\".*\"\s*\+)",
            ),
            description="Exécution de commande système avec argument dynamique ou concaténé.",
            safe_context_patterns=(
                re.compile(r"\bexec\s*\(\s*\"[a-zA-Z0-9_./-]+\"\s*\)"),
            ),
            confidence=0.80,
        ),
        # ========================= JAVA: CWE-79 (XSS) =========================
        SASTRule(
            rule_id="JAVA-XSS-001",
            cwe="CWE-79",
            language="java",
            severity="HIGH",
            pattern=re.compile(
                r"response\.getWriter\(\)\.(println|print|write|format|printf)\s*\(",
            ),
            description="Écriture directe dans la réponse HTTP via response.getWriter().",
            safe_context_patterns=(
                re.compile(r"(encodeForHTML|escapeHtml|htmlEscape|encodeForHTMLAttribute)"),
            ),
            confidence=0.82,
        ),
        SASTRule(
            rule_id="JAVA-XSS-002",
            cwe="CWE-79",
            language="java",
            severity="HIGH",
            pattern=re.compile(
                r"\b(out|writer|pw)\.(println|print|write|format|printf)\s*\([^)]*(param|bar|data|input|request|getParameter|value|name|msg|str|\+)",
                re.IGNORECASE,
            ),
            description="Sortie HTTP dynamique sans échappement HTML visible.",
            safe_context_patterns=(
                re.compile(r"(encodeForHTML|escapeHtml|htmlEscape|encodeForHTMLAttribute)"),
            ),
            confidence=0.84,
        ),
        SASTRule(
            rule_id="JAVA-XSS-003",
            cwe="CWE-79",
            language="java",
            severity="HIGH",
            pattern=re.compile(
                r"\.sendError\s*\(\s*\d+\s*,\s*[^)\"]+",
            ),
            description="Message dynamique passé à response.sendError() (risque de XSS réfléchi).",
            safe_context_patterns=(
                re.compile(r"(encodeForHTML|escapeHtml|htmlEscape)"),
            ),
            confidence=0.78,
        ),
        # ========================= PYTHON: CWE-89 (SQL Injection) =========================
        SASTRule(
            rule_id="PY-SQLI-001",
            cwe="CWE-89",
            language="python",
            severity="HIGH",
            pattern=re.compile(
                r"\.execute(?:many)?\s*\(\s*(?:f[\"']|[\"'][^\"']*[\"']\s*[\+%#]|\.format\(|[a-zA-Z_]\w*\s*\+)",
                re.IGNORECASE,
            ),
            description="Exécution SQL avec f-string, format(), % ou concaténation.",
            confidence=0.95,
        ),
        SASTRule(
            rule_id="PY-SQLI-002",
            cwe="CWE-89",
            language="python",
            severity="HIGH",
            pattern=re.compile(
                r"\b(query|sql)\s*=\s*(?:f[\"'][^\"']*\b(SELECT|INSERT|UPDATE|DELETE)\b|[\"'][^\"']*\b(SELECT|INSERT|UPDATE|DELETE)\b[^\"']*[\"']\s*(?:\+|\.format\(|%))",
                re.IGNORECASE,
            ),
            description="Construction dynamique d'une requête SQL en Python.",
            confidence=0.90,
        ),
        # ========================= PYTHON: CWE-78 (OS Command Injection) =========================
        SASTRule(
            rule_id="PY-CMDI-001",
            cwe="CWE-78",
            language="python",
            severity="CRITICAL",
            pattern=re.compile(
                r"\bos\.(system|popen)\s*\(",
            ),
            description="Appel à os.system() ou os.popen() vulnérable à l'injection de commandes.",
            confidence=0.93,
        ),
        SASTRule(
            rule_id="PY-CMDI-002",
            cwe="CWE-78",
            language="python",
            severity="CRITICAL",
            pattern=re.compile(
                r"\bsubprocess\.(run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True",
                re.DOTALL,
            ),
            description="Appel subprocess avec shell=True.",
            confidence=0.94,
        ),
        # ========================= PYTHON: CWE-79 (XSS) =========================
        SASTRule(
            rule_id="PY-XSS-001",
            cwe="CWE-79",
            language="python",
            severity="HIGH",
            pattern=re.compile(
                r"(return\s+f[\"']<[^>]+>|\bHTMLResponse\s*\(\s*f[\"']|\brender_template_string\s*\([^)]*(\+|f[\"']|\.format))",
                re.IGNORECASE,
            ),
            description="Rendu HTML direct avec interpolation non échappée (risque XSS).",
            safe_context_patterns=(
                re.compile(r"html\.escape\s*\("),
                re.compile(r"markupsafe\.escape\s*\("),
            ),
            confidence=0.88,
        ),
        SASTRule(
            rule_id="PY-XSS-002",
            cwe="CWE-79",
            language="python",
            severity="HIGH",
            pattern=re.compile(
                r"\b(make_response|HttpResponse)\s*\(\s*f?[\"'][^\"']*<",
                re.IGNORECASE,
            ),
            description="Réponse HTML construite dynamiquement sans échappement.",
            safe_context_patterns=(
                re.compile(r"html\.escape\s*\("),
            ),
            confidence=0.82,
        ),
    ]


RULES: List[SASTRule] = _compile_rules()

# Whole-snippet sanitizer indicators used to reduce obvious false positives
JAVA_XSS_SANITIZERS = re.compile(
    r"(encodeForHTML|encodeForHTMLAttribute|escapeHtml\d*|htmlEscape|StringEscapeUtils\.escapeHtml|HtmlUtils\.htmlEscape)",
    re.IGNORECASE,
)
JAVA_SQLI_SANITIZERS = re.compile(
    r"(setString\s*\(\s*\d+|setInt\s*\(\s*\d+|prepareStatement\s*\(\s*\"[^\"]*\?)",
    re.IGNORECASE,
)
JAVA_CMDI_SANITIZERS = re.compile(
    r"(allowlist|whitelist|Pattern\.matches\s*\(\"\^?\[a-zA-Z0-9)",
    re.IGNORECASE,
)


def detect_language(code: str, file_name: str = "") -> str:
    """Detect whether a snippet is Java or Python."""
    lower = file_name.lower()
    if lower.endswith(".java"):
        return "java"
    if lower.endswith(".py"):
        return "python"
    java_signals = len(
        re.findall(
            r"\b(public|private|protected|System\.|HttpServlet|PreparedStatement|Runtime\.getRuntime|ProcessBuilder|String\s+\w+)\b",
            code,
        )
    )
    py_signals = len(
        re.findall(
            r"\b(def\s+\w+\(|import\s+\w+|from\s+\w+\s+import|subprocess\.|os\.system|html\.escape|f[\"'])\b",
            code,
        )
    )
    return "python" if py_signals > java_signals else "java"


def _is_comment_line(stripped: str, language: str) -> bool:
    if language == "python":
        return stripped.startswith("#")
    return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")


def _has_whole_snippet_sanitizer(code: str, cwe: str, language: str) -> bool:
    if language == "java":
        if cwe == "CWE-79" and JAVA_XSS_SANITIZERS.search(code):
            return True
        if cwe == "CWE-89":
            # Only suppress SQLi if PreparedStatement uses ? placeholder AND no obvious '+' concat in execute*
            has_concat_exec = bool(
                re.search(r"execute(Query|Update)?\s*\([^)]*\+", code, re.IGNORECASE)
            )
            has_placeholder_sql = bool(
                re.search(r"\"[^\"]*(SELECT|INSERT|UPDATE|DELETE)[^\"]*\?[^\"]*\"", code, re.IGNORECASE)
            )
            if has_placeholder_sql and JAVA_SQLI_SANITIZERS.search(code) and not has_concat_exec:
                return True
        if cwe == "CWE-78" and JAVA_CMDI_SANITIZERS.search(code):
            return True
    elif language == "python":
        if cwe == "CWE-79" and ("html.escape(" in code or "escape(" in code):
            return True
        if cwe == "CWE-89" and re.search(r"\.execute\s*\([^,]+,\s*(\(|\{|\[)", code):
            if not re.search(r"\.execute\s*\(\s*f[\"']", code):
                return True
    return False


def analyze_sast_baseline(code: str, file_name: str = "snippet", language: str | None = None) -> List[Finding]:
    """Run deterministic line-level SAST rules and return structured findings."""
    lang = language or detect_language(code, file_name)
    lines = code.splitlines()
    findings: List[Finding] = []
    seen_line_cwe = set()

    for rule in RULES:
        if rule.language not in (lang, "any"):
            continue
        if _has_whole_snippet_sanitizer(code, rule.cwe, lang):
            continue

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or _is_comment_line(stripped, lang):
                continue
            if not rule.pattern.search(line):
                continue

            # Check local context window (+/- 4 lines) for safe patterns
            win_start = max(0, idx - 4)
            win_end = min(len(lines), idx + 3)
            window = "\n".join(lines[win_start:win_end])
            if any(sp.search(window) for sp in rule.safe_context_patterns):
                continue

            key = (idx, rule.cwe)
            if key in seen_line_cwe:
                continue
            seen_line_cwe.add(key)

            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    cwe=rule.cwe,
                    severity=rule.severity,  # type: ignore[arg-type]
                    line_number=idx,
                    line_content=stripped[:240],
                    evidence=f"[{rule.rule_id}] {rule.description}",
                    source_engine="sast_baseline",
                    confidence=rule.confidence,
                )
            )

    findings.sort(key=lambda f: (f.line_number, f.cwe))
    return findings


def group_findings(findings: List[Finding]) -> List[FindingGroup]:
    """Group findings by CWE category, keeping ordered lines and rule IDs."""
    buckets: Dict[str, List[Finding]] = defaultdict(list)
    for f in findings:
        buckets[f.cwe].append(f)

    groups: List[FindingGroup] = []
    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

    for cwe, items in buckets.items():
        info = CWE_INFO.get(cwe, {"name": cwe, "severity": "MEDIUM"})
        lines = sorted({it.line_number for it in items})
        rule_ids = sorted({it.rule_id for it in items})
        groups.append(
            FindingGroup(
                cwe=cwe,
                cwe_name=info["name"],
                severity=info["severity"],
                count=len(items),
                lines=lines,
                rule_ids=rule_ids,
                findings=items,
            )
        )

    groups.sort(key=lambda g: (severity_rank.get(g.severity, 9), -g.count, g.cwe))
    return groups


def classify_sample_sast_baseline(code: str, language: str = "java") -> str:
    """
    Convert SAST findings into a single class prediction for benchmarking
    against ML classifiers on the exact same held-out test set.
    """
    findings = analyze_sast_baseline(code, language=language)
    if not findings:
        return "SAFE"
    # Choose CWE with highest total confidence (ties broken by severity order)
    scores: Dict[str, float] = defaultdict(float)
    for f in findings:
        scores[f.cwe] += f.confidence
    return max(scores.items(), key=lambda kv: kv[1])[0]
