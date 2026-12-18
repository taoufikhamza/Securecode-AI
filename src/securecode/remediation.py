"""
Evidence-grounded explanation and patch generation for SecureCode AI (Projet 12).

Supports two modes:
  1. Local LLM via Ollama (optional — automatically used when `ollama` daemon is reachable
     and a model is available). Uses strict anti-hallucination prompting requiring exact
     line & snippet citations.
  2. Deterministic evidence-based patch engine (always available, 100% reproducible,
     zero hallucination risk) generating verified secure Java & Python remediations
     and unified diffs.

Every patch proposal is automatically re-checked statically (SAST re-scan + syntax check).
"""

from __future__ import annotations

import ast
import difflib
import os
import re
from typing import Dict, List, Optional, Tuple

import requests

from .sast_baseline import analyze_sast_baseline
from .schemas import CWE_INFO, Finding, FindingGroup, MLPrediction, PatchProposal

DEFAULT_OLLAMA_URL = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")
DEFAULT_OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:7b")


def is_ollama_available(base_url: str = DEFAULT_OLLAMA_URL, timeout: float = 1.5) -> Tuple[bool, Optional[str]]:
    """Check if a local Ollama server is running and return an installed model name if any."""
    try:
        resp = requests.get(f"{base_url.rstrip('/')}/api/tags", timeout=timeout)
        if resp.status_code != 200:
            return False, None
        models = resp.json().get("models", [])
        if not models:
            return False, None
        names = [m.get("name", "") for m in models]
        if DEFAULT_OLLAMA_MODEL in names:
            return True, DEFAULT_OLLAMA_MODEL
        return True, names[0]
    except Exception:
        return False, None


def compute_unified_diff(original: str, patched: str, file_name: str = "code") -> str:
    """Compute a readable unified diff between original and patched code."""
    orig_lines = original.splitlines(keepends=True)
    patch_lines = patched.splitlines(keepends=True)
    if original and not original.endswith("\n"):
        orig_lines[-1] += "\n"
    if patched and not patched.endswith("\n"):
        patch_lines[-1] += "\n"
    diff = difflib.unified_diff(
        orig_lines,
        patch_lines,
        fromfile=f"a/{file_name}",
        tofile=f"b/{file_name}",
    )
    return "".join(diff)


def _patch_python_sqli(code: str) -> str:
    patched = code
    # f-string execute: cursor.execute(f"SELECT ... '{var}' ...")
    def _repl_fstr(m: re.Match[str]) -> str:
        prefix = m.group(1)
        sql = m.group(2)
        vars_found: List[str] = []

        def _var_sub(vm: re.Match[str]) -> str:
            vars_found.append(vm.group(1).strip())
            return "?"

        param_sql = re.sub(r"['\"]?\{([^}]+)\}['\"]?", _var_sub, sql)
        args_tuple = ", ".join(vars_found)
        if len(vars_found) == 1:
            args_tuple += ","
        return f'{prefix}"{param_sql}", ({args_tuple}))'

    patched = re.sub(
        r'(\.execute(?:many)?\s*\(\s*)f"([^"]+)"\s*\)',
        _repl_fstr,
        patched,
    )
    patched = re.sub(
        r"(\.execute(?:many)?\s*\(\s*)f'([^']+)'\s*\)",
        _repl_fstr,
        patched,
    )
    # Also handle separate variable: query = f"SELECT ... '{x}'"\n cursor.execute(query)
    query_match = re.search(
        r"(?m)^(\s*)(query|sql)\s*=\s*f[\"']([^\"']+)[\"']\s*$",
        patched,
    )
    if query_match and re.search(r"\.execute\s*\(\s*(query|sql)\s*\)", patched):
        indent, var_name, sql = query_match.group(1), query_match.group(2), query_match.group(3)
        vars_found: List[str] = []

        def _var_sub2(vm: re.Match[str]) -> str:
            vars_found.append(vm.group(1).strip())
            return "?"

        param_sql = re.sub(r"['\"]?\{([^}]+)\}['\"]?", _var_sub2, sql)
        if vars_found:
            args_tuple = ", ".join(vars_found) + ("," if len(vars_found) == 1 else "")
            patched = patched.replace(
                query_match.group(0),
                f'{indent}{var_name} = "{param_sql}"',
            )
            patched = re.sub(
                rf"\.execute\s*\(\s*{var_name}\s*\)",
                f".execute({var_name}, ({args_tuple}))",
                patched,
            )
    return patched


def _patch_python_cmdi(code: str) -> str:
    patched = code
    needs_subprocess = False
    needs_shlex = False

    # os.system(f"ping -c 1 {host}")
    def _repl_os_sys_f(m: re.Match[str]) -> str:
        nonlocal needs_subprocess
        needs_subprocess = True
        cmd = m.group(1)
        tokens = cmd.strip().split()
        arr_elems = []
        for tok in tokens:
            vm = re.fullmatch(r"\{([^}]+)\}", tok)
            if vm:
                arr_elems.append(f"str({vm.group(1).strip()})")
            else:
                arr_elems.append(f'"{tok}"')
        return f"subprocess.run([{', '.join(arr_elems)}], shell=False, check=True, capture_output=True, text=True)"

    patched = re.sub(
        r'os\.system\s*\(\s*f["\']([^"\']+)["\']\s*\)',
        _repl_os_sys_f,
        patched,
    )
    # os.popen(f"...")
    patched = re.sub(
        r'os\.popen\s*\(\s*f["\']([^"\']+)["\']\s*\)',
        _repl_os_sys_f,
        patched,
    )
    # subprocess.run(f"...", shell=True)
    def _repl_sub_f(m: re.Match[str]) -> str:
        nonlocal needs_subprocess, needs_shlex
        needs_subprocess = True
        needs_shlex = True
        fn = m.group(1)
        inner = m.group(2)
        rest = m.group(3)
        tokens = inner.strip().split()
        arr_elems = []
        for tok in tokens:
            vm = re.fullmatch(r"\{([^}]+)\}", tok)
            if vm:
                arr_elems.append(f"str({vm.group(1).strip()})")
            else:
                arr_elems.append(f'"{tok}"')
        rest_clean = re.sub(r",?\s*shell\s*=\s*True", ", shell=False", rest)
        return f"subprocess.{fn}([{', '.join(arr_elems)}]{rest_clean})"

    patched = re.sub(
        r'subprocess\.(run|Popen|call|check_output|check_call)\s*\(\s*f["\']([^"\']+)["\']([^)]*shell\s*=\s*True[^)]*)\)',
        _repl_sub_f,
        patched,
        flags=re.DOTALL,
    )
    # Generic shell=True -> shell=False with shlex.split
    if "shell=True" in patched or re.search(r"shell\s*=\s*True", patched):
        needs_shlex = True
        patched = re.sub(r"shell\s*=\s*True", "shell=False", patched)

    # Generic os.system(cmd) -> subprocess.run(shlex.split(cmd), shell=False, check=True)
    if re.search(r"os\.(system|popen)\s*\(", patched):
        needs_subprocess = True
        needs_shlex = True
        patched = re.sub(
            r"os\.(system|popen)\s*\(\s*([^)]+)\)",
            r"subprocess.run(shlex.split(\2), shell=False, check=True)",
            patched,
        )

    if needs_subprocess and "import subprocess" not in patched:
        patched = "import subprocess\n" + patched
    if needs_shlex and "import shlex" not in patched:
        patched = "import shlex\n" + patched
    return patched


def _patch_python_xss(code: str) -> str:
    patched = code
    changed = False

    def _escape_interp(m: re.Match[str]) -> str:
        nonlocal changed
        prefix = m.group(1)
        html_body = m.group(2)
        if "html.escape(" in html_body:
            return m.group(0)
        new_body = re.sub(r"\{([A-Za-z_][A-Za-z0-9_.\[\]'\" ]*)\}", r"{html.escape(str(\1))}", html_body)
        if new_body != html_body:
            changed = True
        return f'{prefix}"{new_body}"'

    patched = re.sub(
        r'((?:return\s+|HTMLResponse\s*\(\s*|make_response\s*\(\s*|HttpResponse\s*\(\s*))f"([^"]*<[^>]+>[^"]*)"',
        _escape_interp,
        patched,
    )
    patched = re.sub(
        r"((?:return\s+|HTMLResponse\s*\(\s*|make_response\s*\(\s*|HttpResponse\s*\(\s*))f'([^']*<[^>]+>[^']*)'",
        lambda m: _escape_interp(m).replace('"', "'"),
        patched,
    )

    if changed and "import html" not in patched:
        patched = "import html\n" + patched
    return patched


def _patch_java_sqli(code: str) -> str:
    patched = code
    # Transform common SQL string concatenation pattern to PreparedStatement with placeholder
    m = re.search(
        r'(String\s+(\w*sql\w*)\s*=\s*)"([^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*)"\s*\+\s*([A-Za-z_]\w*)([^;]*);',
        patched,
        flags=re.IGNORECASE,
    )
    if m:
        decl, var_name, sql_prefix, user_var, tail = m.groups()
        # Replace trailing ' with ? if query had single quote
        clean_sql = re.sub(r"'\s*$", "", sql_prefix).rstrip() + " ?"
        replacement = (
            f'{decl}"{clean_sql}";\n'
            f"        PreparedStatement secureStmt = connection.prepareStatement({var_name});\n"
            f"        secureStmt.setString(1, {user_var});"
        )
        patched = patched.replace(m.group(0), replacement)
        patched = re.sub(
            rf"\b\w+\.executeQuery\s*\(\s*{var_name}\s*\)",
            "secureStmt.executeQuery()",
            patched,
        )
        patched = re.sub(
            rf"\b\w+\.executeUpdate\s*\(\s*{var_name}\s*\)",
            "secureStmt.executeUpdate()",
            patched,
        )
        return patched

    # Fallback: replace executeQuery("SELECT ..." + var)
    m2 = re.search(
        r'(\w+)\.(executeQuery|executeUpdate)\s*\(\s*"([^"]+)"\s*\+\s*([A-Za-z_]\w*)[^)]*\)',
        patched,
        flags=re.IGNORECASE,
    )
    if m2:
        stmt_obj, exec_fn, sql_prefix, user_var = m2.groups()
        clean_sql = re.sub(r"'\s*$", "", sql_prefix).rstrip() + " ?"
        replacement = (
            f'/* REMEDIATION: use PreparedStatement */\n'
            f'        PreparedStatement secureStmt = connection.prepareStatement("{clean_sql}");\n'
            f"        secureStmt.setString(1, {user_var});\n"
            f"        secureStmt.{exec_fn}()"
        )
        patched = patched.replace(m2.group(0), replacement)
    return patched


def _patch_java_cmdi(code: str) -> str:
    patched = code
    # Replace Runtime.getRuntime().exec(cmd) or exec("ping -c 1 " + host)
    m = re.search(
        r'Runtime\.getRuntime\(\)\.exec\s*\(\s*([^;]+)\)\s*;',
        patched,
    )
    if m:
        arg_expr = m.group(1).strip()
        # Try to extract command + variable if concatenated
        cm = re.match(r'"([^"]+)"\s*\+\s*([A-Za-z_]\w*)', arg_expr)
        if cm:
            base_tokens = cm.group(1).strip().split()
            var = cm.group(2)
            parts = ", ".join([f'"{t}"' for t in base_tokens] + [var])
            replacement = (
                f'if (!{var}.matches("^[a-zA-Z0-9.-]+$")) {{ throw new IllegalArgumentException("Invalid input (allowlist)"); }}\n'
                f"        new ProcessBuilder({parts}).start();"
            )
        else:
            replacement = (
                f'/* Validate against strict allowlist before execution */\n'
                f'        if (!{arg_expr}.matches("^[a-zA-Z0-9._-]+$")) {{ throw new IllegalArgumentException("Invalid input (allowlist)"); }}\n'
                f"        new ProcessBuilder({arg_expr}).start();"
            )
        patched = patched.replace(m.group(0), replacement)
        return patched

    # Replace ProcessBuilder("sh", "-c", ...) / cmd.exe
    patched = re.sub(
        r'new\s+ProcessBuilder\s*\(\s*"(?:cmd\.exe|/bin/sh|/bin/bash)"\s*,\s*"(?:/c|-c)"\s*,\s*([^)]+)\)',
        r'/* REMEDIATION: avoid shell interpreter and validate input against allowlist */\n        new ProcessBuilder(\1)',
        patched,
        flags=re.IGNORECASE,
    )
    return patched


def _patch_java_xss(code: str) -> str:
    patched = code
    # Wrap dynamic variable in response.getWriter().println(...) or out.println(...)
    def _wrap_writer(m: re.Match[str]) -> str:
        prefix = m.group(1)
        expr = m.group(2).strip()
        if "escapeHtml" in expr or "encodeForHTML" in expr or "htmlEscape" in expr:
            return m.group(0)
        return f"{prefix}org.owasp.esapi.ESAPI.encoder().encodeForHTML({expr}));"

    patched = re.sub(
        r"((?:response\.getWriter\(\)|out|writer|pw)\.(?:println|print|write)\s*\()([^;]+)\);",
        _wrap_writer,
        patched,
    )
    return patched


def apply_deterministic_patch(code: str, cwe: str, language: str) -> str:
    """Apply a verified rule-based remediation for the target CWE and language."""
    if language == "python":
        if cwe == "CWE-89":
            return _patch_python_sqli(code)
        if cwe == "CWE-78":
            return _patch_python_cmdi(code)
        if cwe == "CWE-79":
            return _patch_python_xss(code)
    else:
        if cwe == "CWE-89":
            return _patch_java_sqli(code)
        if cwe == "CWE-78":
            return _patch_java_cmdi(code)
        if cwe == "CWE-79":
            return _patch_java_xss(code)
    return code


def validate_patch_statically(
    original_code: str,
    patched_code: str,
    cwe: str,
    language: str,
    file_name: str = "snippet",
) -> Tuple[bool, List[str]]:
    """
    Validate a proposed patch without executing arbitrary untrusted commands:
      1. Ensure code actually changed.
      2. Ensure syntax validity (ast.parse for Python; brace balance for Java).
      3. Re-run SAST baseline to verify target CWE findings decreased to 0.
    """
    notes: List[str] = []
    if patched_code.strip() == original_code.strip():
        return False, ["Le code corrigé est identique au code original (aucun patch appliqué)."]

    if language == "python":
        try:
            ast.parse(patched_code)
            notes.append("Syntaxe Python valide (ast.parse OK).")
        except SyntaxError as exc:
            notes.append(f"Erreur de syntaxe Python après patch : {exc}")
            return False, notes
    else:
        if patched_code.count("{") != patched_code.count("}"):
            notes.append("Déséquilibre d'accolades Java après patch.")
            return False, notes
        notes.append("Structure Java cohérente (accolades équilibrées).")

    before = [f for f in analyze_sast_baseline(original_code, file_name=file_name, language=language) if f.cwe == cwe]
    after = [f for f in analyze_sast_baseline(patched_code, file_name=file_name, language=language) if f.cwe == cwe]
    if len(after) == 0:
        notes.append(f"SAST re-scan OK : {len(before)} finding(s) {cwe} -> 0 finding.")
        return True, notes
    if len(after) < len(before):
        notes.append(f"Amélioration partielle : {len(before)} -> {len(after)} finding(s) {cwe}.")
        return False, notes
    notes.append(f"Échec de remédiation : {len(after)} finding(s) {cwe} toujours présent(s).")
    return False, notes


def _call_ollama_explanation(
    code: str,
    cwe: str,
    evidence_citations: List[str],
    language: str,
    model_name: str,
    base_url: str = DEFAULT_OLLAMA_URL,
) -> Optional[str]:
    """Ask a local Ollama LLM for a concise French security explanation citing exact lines."""
    info = CWE_INFO.get(cwe, {})
    citations_txt = "\n".join(f"- {c}" for c in evidence_citations)
    prompt = (
        f"Tu es un assistant de revue de code sécurisé (SecureCode AI).\n"
        f"Explique en français (4 à 6 phrases concises) la vulnérabilité {cwe} ({info.get('name', cwe)}) "
        f"détectée dans ce code {language}.\n"
        f"RÈGLE STRICTE ANTI-HALLUCINATION : cite UNIQUEMENT les lignes et preuves listées ci-dessous, "
        f"n'invente aucun fichier ni vulnérabilité absente.\n\n"
        f"Preuves détectées :\n{citations_txt}\n\n"
        f"Code :\n```{language}\n{code[:2500]}\n```"
    )
    try:
        resp = requests.post(
            f"{base_url.rstrip('/')}/api/generate",
            json={"model": model_name, "prompt": prompt, "stream": False, "options": {"temperature": 0.1}},
            timeout=25,
        )
        if resp.status_code == 200:
            text = resp.json().get("response", "").strip()
            if text:
                return text
    except Exception:
        return None
    return None


def generate_patch_proposals(
    code: str,
    grouped_findings: List[FindingGroup],
    language: str,
    file_name: str = "snippet",
    ml_prediction: Optional[MLPrediction] = None,
    use_ollama: bool = True,
) -> List[PatchProposal]:
    """
    Generate evidence-backed explanations, patches, unified diffs, and static validations
    for every detected CWE group (or ML-predicted CWE if SAST missed it).
    """
    ollama_ok, ollama_model = is_ollama_available() if use_ollama else (False, None)
    proposals: List[PatchProposal] = []

    target_cwes: List[str] = [g.cwe for g in grouped_findings]
    if not target_cwes and ml_prediction and ml_prediction.predicted_label != "SAFE":
        # ML spotted a potential vulnerability that SAST baseline rules missed
        if ml_prediction.probabilities.get(ml_prediction.predicted_label, 0.0) >= 0.55:
            target_cwes.append(ml_prediction.predicted_label)

    group_map = {g.cwe: g for g in grouped_findings}

    for cwe in target_cwes:
        info = CWE_INFO.get(cwe, CWE_INFO["SAFE"])
        group = group_map.get(cwe)
        citations: List[str] = []
        target_line: Optional[int] = None

        if group:
            target_line = group.lines[0] if group.lines else None
            for f in group.findings:
                citations.append(f"Ligne {f.line_number} ({f.rule_id}) : `{f.line_content}` — {f.evidence}")
        elif ml_prediction:
            tokens_str = ", ".join(ml_prediction.top_evidence_tokens[:6]) or "motifs lexicaux/structurels"
            citations.append(
                f"Modèle ML ({ml_prediction.model_name}) : probabilité {ml_prediction.probabilities.get(cwe, 0):.1%} "
                f"pour {cwe} (tokens clés : {tokens_str})."
            )

        explanation = (
            f"**{cwe} — {info['name']}** ({info['owasp']}). "
            f"{info['summary']} "
            f"Recommandation : {info['remediation']}"
        )
        gen_mode: str = "deterministic_evidence_engine"

        if ollama_ok and ollama_model:
            llm_text = _call_ollama_explanation(
                code=code,
                cwe=cwe,
                evidence_citations=citations,
                language=language,
                model_name=ollama_model,
            )
            if llm_text:
                explanation = llm_text
                gen_mode = "ollama_llm"

        patched = apply_deterministic_patch(code, cwe=cwe, language=language)
        diff = compute_unified_diff(code, patched, file_name=file_name)
        valid, notes = validate_patch_statically(
            original_code=code,
            patched_code=patched,
            cwe=cwe,
            language=language,
            file_name=file_name,
        )

        proposals.append(
            PatchProposal(
                cwe=cwe,
                target_line=target_line,
                explanation=explanation,
                evidence_citations=citations,
                patched_code=patched,
                unified_diff=diff,
                generation_mode=gen_mode,  # type: ignore[arg-type]
                validation_passed=valid,
                validation_notes=notes,
            )
        )

    return proposals
