"""
Streamlit interactive interface for SecureCode AI (Projet 12).
Launch with: py -m streamlit run src/app.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.securecode.audit import log_audit_event, read_audit_log
from src.securecode.pipeline import SecureCodeAnalyzer
from src.securecode.remediation import is_ollama_available
from src.securecode.sandbox_runner import run_lab_security_tests
from src.securecode.schemas import CWE_INFO

ASSETS_DIR = PROJECT_ROOT / "reports_assets"
LAB_DIR = PROJECT_ROOT / "lab_project"
METRICS_PATH = ASSETS_DIR / "metrics_summary.json"

st.set_page_config(
    page_title="SecureCode AI — Assistant de revue de code",
    page_icon="🛡️",
    layout="wide",
)


@st.cache_resource
def get_analyzer() -> SecureCodeAnalyzer:
    return SecureCodeAnalyzer()


def load_presets() -> dict[str, tuple[str, str]]:
    presets: dict[str, tuple[str, str]] = {"— Saisie libre (code du jury) —": ("nouveau_test.py", "")}
    files = [
        ("Lab Python VULNÉRABLE (CWE-89, 79, 78)", LAB_DIR / "vulnerable_app.py"),
        ("Lab Python CORRIGÉ (SAFE)", LAB_DIR / "safe_app.py"),
        ("Lab Java VULNÉRABLE (CWE-89, 79, 78)", LAB_DIR / "VulnerableUserServlet.java"),
        ("Lab Java CORRIGÉ (SAFE)", LAB_DIR / "SafeUserServlet.java"),
    ]
    for label, path in files:
        if path.exists():
            presets[label] = (path.name, path.read_text(encoding="utf-8"))
    return presets


def render_diff_html(diff_text: str) -> str:
    if not diff_text.strip():
        return "<em>Aucune différence générée.</em>"
    lines_html = []
    for line in diff_text.splitlines():
        safe_line = (
            line.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )
        if line.startswith("+") and not line.startswith("+++"):
            color = "#dcfce7"
            text_color = "#166534"
        elif line.startswith("-") and not line.startswith("---"):
            color = "#fee2e2"
            text_color = "#991b1b"
        elif line.startswith("@@"):
            color = "#e0f2fe"
            text_color = "#075985"
        else:
            color = "transparent"
            text_color = "#334155"
        lines_html.append(
            f'<div style="background:{color};color:{text_color};padding:1px 6px;font-family:monospace;font-size:12px;white-space:pre-wrap;">{safe_line}</div>'
        )
    return '<div style="border:1px solid #cbd5e1;border-radius:6px;padding:6px;background:#f8fafc;overflow-x:auto;">' + "".join(lines_html) + "</div>"


analyzer = get_analyzer()
ollama_ok, ollama_model = is_ollama_available()

# ========================= SIDEBAR =========================
with st.sidebar:
    st.title("🛡️ SecureCode AI")
    st.caption("EMSI 2026–2027 · Projet 12 · IA & Cybersécurité")
    st.divider()
    st.markdown("**Statut du système**")
    if analyzer.ml_service.is_ready:
        st.success(f"Modèle ML : `{analyzer.ml_service.model_name}`")
    else:
        st.warning("Modèle ML non chargé (exécutez le notebook).")
    if ollama_ok:
        st.success(f"Ollama local actif : `{ollama_model}`")
    else:
        st.info("Ollama non détecté → moteur d'explication déterministe avec preuves actif.")

    use_ollama = st.checkbox("Utiliser Ollama local si disponible", value=ollama_ok)
    st.divider()
    st.markdown("**Périmètre CWE**")
    for cwe in ["CWE-89", "CWE-78", "CWE-79"]:
        st.markdown(f"- **{cwe}** : {CWE_INFO[cwe]['name']}")
    st.divider()
    st.warning(
        "**Limites :** outil d'assistance pédagogique limité à 3 CWE. "
        "Ne remplace pas un audit de sécurité exhaustif ni une revue humaine."
    )

# ========================= MAIN HEADER =========================
st.title("SecureCode AI — Assistant de revue de code sécurisé")
st.markdown(
    "Analyse hybride **SAST (baseline déterministe)** + **IA ML (TF-IDF code-aware)** "
    "avec **preuves citées**, **correctifs vérifiés**, **tests sûrs** et **journal d'audit**."
)

tab_review, tab_lab, tab_eval, tab_audit = st.tabs(
    [
        "🔍 Revue de code & Correctifs",
        "🧪 Mini-projet de Labo & Tests sûrs",
        "📊 Évaluation IA & Benchmarks",
        "📜 Journal d'audit",
    ]
)

# ========================= TAB 1: CODE REVIEW =========================
with tab_review:
    presets = load_presets()
    col_in1, col_in2 = st.columns([2, 1])
    with col_in1:
        selected_preset = st.selectbox(
            "Charger un exemple du laboratoire ou saisir un code nouveau :",
            list(presets.keys()),
            index=1 if len(presets) > 1 else 0,
        )
    with col_in2:
        uploaded = st.file_uploader("Ou importer un fichier (.py / .java)", type=["py", "java"])

    default_name, default_code = presets[selected_preset]
    if uploaded is not None:
        file_name = uploaded.name
        code_input = uploaded.read().decode("utf-8", errors="replace")
    else:
        file_name = st.text_input("Nom du fichier :", value=default_name)
        code_input = st.text_area("Code source à analyser :", value=default_code, height=280)

    lang_choice = st.radio(
        "Langage :",
        ["auto", "python", "java"],
        horizontal=True,
    )
    run_btn = st.button("🚀 Analyser le code", type="primary", use_container_width=True)

    if run_btn:
        if not code_input.strip():
            st.error("Veuillez fournir un extrait de code non vide.")
        else:
            with st.spinner("Analyse SAST + ML + génération de correctifs en cours..."):
                report = analyzer.analyze(
                    code=code_input,
                    file_name=file_name,
                    language=None if lang_choice == "auto" else lang_choice,
                    use_ollama=use_ollama,
                    log_event=True,
                )
            st.session_state["last_report"] = report

    report = st.session_state.get("last_report")
    if report is not None:
        st.divider()
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Verdict combiné", report.combined_verdict)
        m2.metric("Baseline SAST", report.sast_verdict, f"{len(report.findings)} finding(s)")
        if report.ml_prediction:
            ml_conf = report.ml_prediction.probabilities.get(report.ml_prediction.predicted_label, 0.0)
            m3.metric("Modèle ML", report.ml_prediction.predicted_label, f"{ml_conf:.1%}")
        else:
            m3.metric("Modèle ML", "N/A")
        m4.metric("Latence", f"{report.latency_ms:.1f} ms", f"ID: {report.analysis_id}")

        col_l, col_r = st.columns([3, 2])
        with col_l:
            st.subheader("Findings regroupés par CWE")
            if not report.grouped_findings:
                st.success(
                    "Aucun motif vulnérable détecté par la baseline SAST dans le périmètre "
                    "(CWE-78, CWE-79, CWE-89)."
                )
            else:
                for grp in report.grouped_findings:
                    badge = "🔴" if grp.severity in ("CRITICAL", "HIGH") else "🟠"
                    with st.expander(
                        f"{badge} {grp.cwe} — {grp.cwe_name} ({grp.count} finding(s), lignes {grp.lines})",
                        expanded=True,
                    ):
                        for f in grp.findings:
                            st.markdown(f"- **Ligne {f.line_number}** (`{f.rule_id}`, confiance `{f.confidence:.0%}`) : `{f.line_content}`")
                            st.caption(f"  Preuve : {f.evidence}")

        with col_r:
            st.subheader("Décision & Explicabilité ML")
            if report.ml_prediction:
                prob_df = pd.DataFrame(
                    [
                        {"Classe": k, "Probabilité": v}
                        for k, v in report.ml_prediction.probabilities.items()
                    ]
                ).set_index("Classe")
                st.bar_chart(prob_df)
                if report.ml_prediction.top_evidence_tokens:
                    st.markdown("**Tokens clés ayant influencé la prédiction :**")
                    st.write(" · ".join(f"`{t}`" for t in report.ml_prediction.top_evidence_tokens))
            else:
                st.info("Modèle ML non disponible.")

        if report.patch_proposals:
            st.subheader("Explications avec preuves & Propositions de correctifs")
            for idx, prop in enumerate(report.patch_proposals, start=1):
                status_icon = "✅ Validé statiquement" if prop.validation_passed else "⚠️ À vérifier manuellement"
                with st.expander(
                    f"Patch #{idx} — {prop.cwe} (ligne {prop.target_line or '?'}) · {status_icon} · mode: `{prop.generation_mode}`",
                    expanded=True,
                ):
                    st.markdown(prop.explanation)
                    st.markdown("**Preuves citées :**")
                    for cit in prop.evidence_citations:
                        st.markdown(f"- {cit}")
                    st.markdown("**Diff proposé (avant → après) :**")
                    st.markdown(render_diff_html(prop.unified_diff), unsafe_allow_html=True)
                    st.markdown("**Notes de validation :**")
                    for n in prop.validation_notes:
                        st.caption(f"• {n}")
                    with st.expander("Voir le code corrigé complet"):
                        st.code(prop.patched_code, language=report.language)

        st.download_button(
            "📥 Télécharger le rapport JSON",
            data=report.model_dump_json(indent=2),
            file_name=f"securecode_report_{report.analysis_id}.json",
            mime="application/json",
        )

# ========================= TAB 2: LAB TESTS =========================
with tab_lab:
    st.subheader("Démonstration DevSecOps : Avant vs Après correctif")
    st.markdown(
        "Exécute la suite de tests de sécurité `tests/test_lab_security.py` en mode sûr "
        "(base SQLite en mémoire, aucune attaque réseau ni charge destructive) sur :"
    )
    c1, c2 = st.columns(2)
    with c1:
        if st.button("🔴 Tester `lab_project/vulnerable_app.py` (Avant correctif)", use_container_width=True):
            with st.spinner("Exécution des tests sûrs sur la version vulnérable..."):
                res_vuln = run_lab_security_tests(target_mode="vulnerable")
                log_audit_event(
                    "lab_security_tests",
                    {
                        "target_mode": "vulnerable",
                        "passed": res_vuln.passed,
                        "passed_tests": res_vuln.passed_tests,
                        "failed_tests": res_vuln.failed_tests,
                        "total_tests": res_vuln.total_tests,
                    },
                )
            st.session_state["lab_vuln_res"] = res_vuln
        if "lab_vuln_res" in st.session_state:
            rv = st.session_state["lab_vuln_res"]
            if not rv.passed:
                st.error(f"Vulnérabilités confirmées : {rv.summary}")
            else:
                st.success(rv.summary)
            st.code(rv.raw_output, language="text")

    with c2:
        if st.button("🟢 Tester `lab_project/safe_app.py` (Après correctif)", use_container_width=True):
            with st.spinner("Exécution des tests sûrs sur la version corrigée..."):
                res_safe = run_lab_security_tests(target_mode="safe")
                log_audit_event(
                    "lab_security_tests",
                    {
                        "target_mode": "safe",
                        "passed": res_safe.passed,
                        "passed_tests": res_safe.passed_tests,
                        "failed_tests": res_safe.failed_tests,
                        "total_tests": res_safe.total_tests,
                    },
                )
            st.session_state["lab_safe_res"] = res_safe
        if "lab_safe_res" in st.session_state:
            rs = st.session_state["lab_safe_res"]
            if rs.passed:
                st.success(f"Tous les correctifs validés : {rs.summary}")
            else:
                st.error(rs.summary)
            st.code(rs.raw_output, language="text")

# ========================= TAB 3: EVALUATION & BENCHMARKS =========================
with tab_eval:
    st.subheader("Résultats expérimentaux (Test Set tenu à l'écart — 0 data leakage)")
    if METRICS_PATH.exists():
        metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
        st.markdown(f"**Meilleur modèle ML sélectionné (CV Macro-F1 sur train uniquement) :** `{metrics['best_model_name']}`")
        st.dataframe(pd.DataFrame(metrics["comparison"]), use_container_width=True, hide_index=True)

        col_a, col_b = st.columns(2)
        with col_a:
            st.markdown(f"**Détail par CWE — {metrics['best_model_name']}**")
            st.dataframe(pd.DataFrame(metrics["best_model_per_class"]), use_container_width=True, hide_index=True)
        with col_b:
            st.markdown("**Détail par CWE — Baseline SAST (règles)**")
            st.dataframe(pd.DataFrame(metrics["sast_per_class"]), use_container_width=True, hide_index=True)

        st.markdown("**Test de généralisation cross-dataset (Domain Shift)**")
        st.dataframe(pd.DataFrame(metrics["cross_dataset"]), use_container_width=True, hide_index=True)

        img_col1, img_col2 = st.columns(2)
        for col, fname, caption in [
            (img_col1, "model_comparison.png", "Comparaison Baseline SAST vs Modèles ML"),
            (img_col2, "confusion_matrices.png", "Matrices de confusion sur le Test Set"),
        ]:
            p = ASSETS_DIR / fname
            if p.exists():
                col.image(str(p), caption=caption, use_container_width=True)

        img_col3, img_col4 = st.columns(2)
        for col, fname, caption in [
            (img_col3, "dataset_distribution.png", "Distribution des datasets OWASP + Juliet"),
            (img_col4, "remediation_validation.png", "Taux de correctifs validés et tests labo"),
        ]:
            p = ASSETS_DIR / fname
            if p.exists():
                col.image(str(p), caption=caption, use_container_width=True)
    else:
        st.info("Exécutez d'abord le notebook `notebooks/securecode_ai_evaluation.ipynb` pour générer les métriques et graphiques.")

# ========================= TAB 4: AUDIT LOG =========================
with tab_audit:
    st.subheader("Journal d'audit et traçabilité (`logs/audit_log.jsonl`)")
    events = read_audit_log(limit=100)
    if not events:
        st.info("Aucun événement enregistré pour l'instant. Lancez une analyse ou un test.")
    else:
        st.metric("Événements tracés affichés", len(events))
        st.dataframe(pd.DataFrame(events), use_container_width=True, hide_index=True)
