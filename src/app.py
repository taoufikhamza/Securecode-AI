"""
SecureCode AI — Modern AppSec Code Review Platform (Streamlit 1.68+).
Launch with: py -m streamlit run src/app.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pandas as pd
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.securecode.audit import log_audit_event, read_audit_log
from src.securecode.pipeline import SecureCodeAnalyzer
from src.securecode.sandbox_runner import run_lab_security_tests
from src.securecode.schemas import CWE_INFO

ASSETS_DIR = PROJECT_ROOT / "reports_assets"
LAB_DIR = PROJECT_ROOT / "lab_project"
METRICS_PATH = ASSETS_DIR / "metrics_summary.json"

st.set_page_config(
    page_title="SecureCode AI — Revue de code sécurisé",
    page_icon=":material/shield:",
    layout="wide",
    initial_sidebar_state="expanded",
)


@st.cache_resource
def get_analyzer() -> SecureCodeAnalyzer:
    return SecureCodeAnalyzer()


@st.cache_data(ttl=60)
def load_metrics() -> Dict[str, Any] | None:
    if not METRICS_PATH.exists():
        return None
    return json.loads(METRICS_PATH.read_text(encoding="utf-8"))


def load_presets() -> Dict[str, Tuple[str, str]]:
    presets: Dict[str, Tuple[str, str]] = {
        "Saisie libre (nouveau code)": ("nouveau_test.py", ""),
    }
    files = [
        ("Lab Java vulnérable (CWE-89, 79, 78)", LAB_DIR / "VulnerableUserServlet.java"),
        ("Lab Java corrigé (SAFE)", LAB_DIR / "SafeUserServlet.java"),
        ("Lab Python vulnérable (CWE-89, 79, 78)", LAB_DIR / "vulnerable_app.py"),
        ("Lab Python corrigé (SAFE)", LAB_DIR / "safe_app.py"),
    ]
    for label, path in files:
        if path.exists():
            presets[label] = (path.name, path.read_text(encoding="utf-8"))
    return presets


def severity_color(severity: str) -> str:
    return {
        "CRITICAL": "red",
        "HIGH": "orange",
        "MEDIUM": "yellow",
        "LOW": "blue",
        "INFO": "green",
    }.get(severity.upper(), "gray")


def render_diff_block(diff_text: str) -> str:
    if not diff_text.strip():
        return '<div style="padding:12px;color:#64748b;font-size:13px;">Aucune différence détectée.</div>'
    rows: List[str] = []
    for line in diff_text.splitlines():
        safe_line = (
            line.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )
        if line.startswith("+") and not line.startswith("+++"):
            bg, fg, border = "#064e3b22", "#047857", "#10b981"
        elif line.startswith("-") and not line.startswith("---"):
            bg, fg, border = "#7f1d1d22", "#b91c1c", "#ef4444"
        elif line.startswith("@@"):
            bg, fg, border = "#1e3a8a1f", "#1d4ed8", "#3b82f6"
        else:
            bg, fg, border = "transparent", "inherit", "transparent"
        rows.append(
            f'<div style="background:{bg};color:{fg};border-left:3px solid {border};'
            f'padding:2px 10px;font-family:\'JetBrains Mono\',monospace;font-size:12.5px;'
            f'line-height:1.55;white-space:pre-wrap;word-break:break-word;">{safe_line}</div>'
        )
    return (
        '<div style="border:1px solid #cbd5e166;border-radius:8px;'
        'padding:8px 0;overflow-x:auto;">'
        + "".join(rows)
        + "</div>"
    )


def init_state() -> None:
    defaults: Dict[str, Any] = {
        "nav_page": "Revue de code",
        "last_report": None,
        "lab_vuln_res": None,
        "lab_safe_res": None,
        "use_ollama": True,
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v


init_state()
analyzer = get_analyzer()

# ========================= SIDEBAR (CLEAN & FOCUSED) =========================
NAV_ITEMS = [
    ("Revue de code", ":material/security:"),
    ("Tests de labo", ":material/science:"),
    ("Benchmarks IA", ":material/bar_chart:"),
    ("Journal d'audit", ":material/history:"),
]

with st.sidebar:
    st.markdown(
        "### :material/shield: SecureCode AI"
    )
    st.caption("Assistant de revue de code sécurisé")

    st.space("small")
    st.caption("NAVIGATION")
    for page_name, icon in NAV_ITEMS:
        is_active = st.session_state["nav_page"] == page_name
        if st.button(
            page_name,
            icon=icon,
            key=f"nav_{page_name}",
            type="primary" if is_active else "tertiary",
            width="stretch",
        ):
            st.session_state["nav_page"] = page_name
            st.rerun()

    st.space("medium")
    st.caption("PÉRIMÈTRE DE DÉTECTION")
    with st.container(gap="xsmall"):
        st.markdown(":material/database: **CWE-89** · Injection SQL")
        st.markdown(":material/terminal: **CWE-78** · Injection de commande")
        st.markdown(":material/code: **CWE-79** · Cross-site scripting")

    st.space("medium")
    st.caption("OPTIONS D'ANALYSE")
    st.session_state["use_ollama"] = st.toggle(
        "Assistance LLM locale",
        value=st.session_state["use_ollama"],
        help="Active la reformulation par Ollama si le service est disponible en local.",
    )

    st.space("large")
    st.caption(
        "Périmètre limité à 3 classes CWE. "
        "Cet assistant ne remplace pas un audit de sécurité complet."
    )

current_page = st.session_state["nav_page"]

# ========================= PAGE 1: REVUE DE CODE =========================
if current_page == "Revue de code":
    with st.container(horizontal=True, vertical_alignment="center"):
        st.title("Revue de code sécurisé", icon=":material/security:")
    st.caption(
        "Analysez un fichier Java ou Python, visualisez les vulnérabilités ligne par ligne, "
        "comparez le diagnostic SAST + IA et appliquez des correctifs vérifiés."
    )

    # --- STEP 1: INPUT CARD ---
    presets = load_presets()
    with st.container(border=True):
        st.subheader("1. Code à analyser", icon=":material/upload_file:")

        col_preset, col_lang = st.columns([3, 2], vertical_alignment="bottom")
        with col_preset:
            selected_preset = st.selectbox(
                "Charger un exemple ou saisir un nouveau code",
                list(presets.keys()),
                index=1 if len(presets) > 1 else 0,
                key="preset_selector",
            )
        with col_lang:
            lang_choice = st.segmented_control(
                "Langage",
                options=["Auto", "Python", "Java"],
                default="Auto",
                width="stretch",
                key="lang_selector",
            )

        default_name, default_code = presets[selected_preset]
        col_file, col_upload = st.columns([2, 3], vertical_alignment="bottom")
        with col_file:
            file_name_input = st.text_input(
                "Nom du fichier",
                value=default_name,
                key=f"fname_{selected_preset}",
            )
        with col_upload:
            uploaded = st.file_uploader(
                "Importer un fichier source (.java ou .py)",
                type=["py", "java"],
                key="code_uploader",
            )

        if uploaded is not None:
            file_name = uploaded.name
            code_input = uploaded.read().decode("utf-8", errors="replace")
        else:
            file_name = file_name_input
            code_input = st.text_area(
                "Éditeur de code source",
                value=default_code,
                height=260,
                placeholder="Collez ici un extrait de code Java ou Python...",
                key=f"editor_{selected_preset}",
            )

        col_hint, col_action = st.columns([3, 1], vertical_alignment="center")
        with col_hint:
            line_count = len(code_input.splitlines()) if code_input else 0
            st.caption(f":material/description: `{file_name}` · {line_count} ligne(s)")
        with col_action:
            run_clicked = st.button(
                "Analyser le code",
                icon=":material/play_arrow:",
                type="primary",
                width="stretch",
                key="analyze_btn",
            )

    if run_clicked:
        if not code_input.strip():
            st.error("Veuillez fournir un extrait de code non vide avant de lancer l'analyse.", icon=":material/error:")
        else:
            lang_param = None if not lang_choice or lang_choice == "Auto" else lang_choice.lower()
            with st.spinner("Analyse SAST, classification IA et vérification des correctifs..."):
                report = analyzer.analyze(
                    code=code_input,
                    file_name=file_name,
                    language=lang_param,
                    use_ollama=st.session_state["use_ollama"],
                    log_event=True,
                )
            st.session_state["last_report"] = report
            st.toast("Analyse terminée et journalisée.", icon=":material/check_circle:")

    # --- RESULTS SECTION ---
    report = st.session_state.get("last_report")
    if report is not None:
        st.space("small")
        st.subheader("2. Résultats de l'analyse", icon=":material/analytics:")

        is_safe = report.combined_verdict == "SAFE"
        verdict_delta = "Aucune faille cible" if is_safe else f"{len(report.findings)} alerte(s)"
        verdict_delta_color = "normal" if is_safe else "inverse"

        with st.grid(4):
            st.metric(
                "Verdict combiné",
                report.combined_verdict,
                verdict_delta,
                delta_color=verdict_delta_color,
                border=True,
                height="stretch",
            )
            st.metric(
                "Baseline SAST",
                report.sast_verdict,
                f"{len(report.grouped_findings)} groupe(s) CWE",
                delta_color="off",
                border=True,
                height="stretch",
            )
            if report.ml_prediction:
                ml_conf = report.ml_prediction.probabilities.get(
                    report.ml_prediction.predicted_label, 0.0
                )
                st.metric(
                    "Classification IA",
                    report.ml_prediction.predicted_label,
                    f"Confiance {ml_conf:.1%}",
                    delta_color="off",
                    border=True,
                    height="stretch",
                )
            else:
                st.metric(
                    "Classification IA",
                    "Indisponible",
                    "Modèle absent",
                    delta_color="off",
                    border=True,
                    height="stretch",
                )
            st.metric(
                "Temps d'analyse",
                f"{report.latency_ms:.1f} ms",
                f"ID {report.analysis_id}",
                delta_color="off",
                border=True,
                height="stretch",
            )

        st.space("small")
        col_findings, col_ml = st.columns([3, 2])

        with col_findings:
            with st.container(border=True, height="stretch"):
                st.markdown("#### :material/bug_report: Vulnérabilités détectées")
                if not report.grouped_findings:
                    st.success(
                        "Aucun motif vulnérable détecté dans le périmètre CWE-78, CWE-79, CWE-89.",
                        title="Code sain dans le périmètre",
                        icon=":material/verified_user:",
                    )
                else:
                    for grp in report.grouped_findings:
                        color = severity_color(grp.severity)
                        with st.container(border=True):
                            with st.container(horizontal=True, vertical_alignment="center"):
                                st.badge(grp.severity, icon=":material/warning:", color=color)
                                st.markdown(f"**{grp.cwe} — {grp.cwe_name}**")
                                st.space("stretch")
                                st.caption(f"{grp.count} alerte(s)")
                            for f in grp.findings:
                                st.markdown(
                                    f":material/subdirectory_arrow_right: **Ligne {f.line_number}** "
                                    f"(`{f.rule_id}`, confiance `{f.confidence:.0%}`)"
                                )
                                st.code(f.line_content, language=report.language)
                                st.caption(f.evidence)

        with col_ml:
            with st.container(border=True, height="stretch"):
                st.markdown("#### :material/visibility: Explicabilité IA")
                if report.ml_prediction:
                    prob_rows = [
                        {"Classe": k, "Probabilite": round(v * 100, 1)}
                        for k, v in reversed(list(report.ml_prediction.probabilities.items()))
                    ]
                    prob_df = pd.DataFrame(prob_rows)
                    chart_spec = {
                        "tooltip": {"trigger": "axis", "axisPointer": {"type": "shadow"}},
                        "grid": {"left": 70, "right": 36, "top": 14, "bottom": 28},
                        "xAxis": {
                            "type": "value",
                            "min": 0,
                            "max": 100,
                            "axisLabel": {"formatter": "{value}%"},
                        },
                        "yAxis": {"type": "category"},
                        "dataset": {"source": prob_df},
                        "series": [
                            {
                                "type": "bar",
                                "name": "Probabilité",
                                "encode": {"x": "Probabilite", "y": "Classe"},
                                "barMaxWidth": 26,
                                "itemStyle": {"borderRadius": [0, 6, 6, 0]},
                                "label": {"show": True, "position": "right", "formatter": "{@Probabilite}%"},
                            }
                        ],
                    }
                    st.echarts_chart(
                        chart_spec,
                        height=220,
                        alt="Distribution des probabilités prédites par le classificateur IA pour chaque classe CWE",
                    )

                    if report.ml_prediction.top_evidence_tokens:
                        st.markdown("**Indices lexicaux principaux**")
                        with st.container(horizontal=True, gap="xsmall"):
                            for tok in report.ml_prediction.top_evidence_tokens[:8]:
                                st.badge(tok, color="blue")
                else:
                    st.caption("Le modèle de classification n'est pas disponible.")

        if report.patch_proposals:
            st.space("small")
            st.subheader("3. Explications & correctifs vérifiés", icon=":material/auto_fix_high:")
            for idx, prop in enumerate(report.patch_proposals, start=1):
                with st.container(border=True):
                    with st.container(horizontal=True, vertical_alignment="center"):
                        st.markdown(f"**Correctif #{idx} · {prop.cwe}** (ligne {prop.target_line or '—'})")
                        st.space("stretch")
                        if prop.validation_passed:
                            st.badge("Validé statiquement", icon=":material/check_circle:", color="green")
                        else:
                            st.badge("Vérification manuelle", icon=":material/warning:", color="orange")

                    st.markdown(prop.explanation)

                    view_mode = st.segmented_control(
                        f"Vue du correctif {idx}",
                        options=["Diff", "Code corrigé", "Preuves"],
                        default="Diff",
                        label_visibility="collapsed",
                        key=f"patch_view_{report.analysis_id}_{idx}",
                    )
                    if view_mode == "Code corrigé":
                        st.code(prop.patched_code, language=report.language)
                    elif view_mode == "Preuves":
                        for cit in prop.evidence_citations:
                            st.markdown(f":material/check: {cit}")
                    else:
                        st.html(render_diff_block(prop.unified_diff))

                    if prop.validation_notes:
                        st.caption(" · ".join(prop.validation_notes))

        st.space("small")
        with st.container(horizontal=True, horizontal_alignment="right"):
            st.download_button(
                "Télécharger le rapport JSON",
                data=report.model_dump_json(indent=2),
                file_name=f"securecode_report_{report.analysis_id}.json",
                mime="application/json",
                icon=":material/download:",
            )

# ========================= PAGE 2: TESTS DE LABO =========================
elif current_page == "Tests de labo":
    st.title("Tests de sécurité en laboratoire", icon=":material/science:")
    st.caption(
        "Comparez le comportement du mini-projet Python avant et après correction. "
        "Tous les tests s'exécutent en mode sûr avec une base SQLite en mémoire."
    )

    col_before, col_after = st.columns(2)

    with col_before:
        with st.container(border=True, height="stretch"):
            with st.container(horizontal=True, vertical_alignment="center"):
                st.markdown("#### :material/error: Avant correctif")
                st.space("stretch")
                st.badge("vulnerable_app.py", color="red")
            st.caption("Contient volontairement CWE-89 (SQLi), CWE-79 (XSS) et CWE-78 (Command Injection).")
            if st.button(
                "Lancer les tests (version vulnérable)",
                icon=":material/play_arrow:",
                width="stretch",
                key="btn_test_vuln",
            ):
                with st.spinner("Exécution des tests sur la version vulnérable..."):
                    rv = run_lab_security_tests(target_mode="vulnerable")
                    log_audit_event(
                        "lab_security_tests",
                        {
                            "target_mode": "vulnerable",
                            "passed": rv.passed,
                            "passed_tests": rv.passed_tests,
                            "failed_tests": rv.failed_tests,
                            "total_tests": rv.total_tests,
                            "duration_ms": rv.duration_ms,
                        },
                    )
                st.session_state["lab_vuln_res"] = rv

            rv = st.session_state.get("lab_vuln_res")
            if rv is not None:
                st.metric(
                    "Tests réussis",
                    f"{rv.passed_tests} / {rv.total_tests}",
                    f"{rv.failed_tests} échec(s) · {rv.duration_ms:.0f} ms",
                    delta_color="inverse" if not rv.passed else "normal",
                    border=True,
                )
                if not rv.passed:
                    st.error(rv.summary, title="Vulnérabilités confirmées", icon=":material/warning:")
                with st.expander("Voir la sortie pytest", icon=":material/terminal:"):
                    st.code(rv.raw_output, language="text")

    with col_after:
        with st.container(border=True, height="stretch"):
            with st.container(horizontal=True, vertical_alignment="center"):
                st.markdown("#### :material/verified_user: Après correctif")
                st.space("stretch")
                st.badge("safe_app.py", color="green")
            st.caption("Applique les requêtes paramétrées, l'échappement HTML et la liste blanche sans shell.")
            if st.button(
                "Lancer les tests (version corrigée)",
                icon=":material/check_circle:",
                type="primary",
                width="stretch",
                key="btn_test_safe",
            ):
                with st.spinner("Exécution des tests sur la version corrigée..."):
                    rs = run_lab_security_tests(target_mode="safe")
                    log_audit_event(
                        "lab_security_tests",
                        {
                            "target_mode": "safe",
                            "passed": rs.passed,
                            "passed_tests": rs.passed_tests,
                            "failed_tests": rs.failed_tests,
                            "total_tests": rs.total_tests,
                            "duration_ms": rs.duration_ms,
                        },
                    )
                st.session_state["lab_safe_res"] = rs

            rs = st.session_state.get("lab_safe_res")
            if rs is not None:
                st.metric(
                    "Tests réussis",
                    f"{rs.passed_tests} / {rs.total_tests}",
                    f"{rs.failed_tests} échec(s) · {rs.duration_ms:.0f} ms",
                    delta_color="normal" if rs.passed else "inverse",
                    border=True,
                )
                if rs.passed:
                    st.success(rs.summary, title="Tous les correctifs validés", icon=":material/check_circle:")
                with st.expander("Voir la sortie pytest", icon=":material/terminal:"):
                    st.code(rs.raw_output, language="text")

# ========================= PAGE 3: BENCHMARKS IA =========================
elif current_page == "Benchmarks IA":
    st.title("Évaluation et benchmarks IA", icon=":material/bar_chart:")
    st.caption(
        "Comparaison sur un jeu de test tenu à l'écart (661 échantillons Java issus d'OWASP Benchmark et NIST Juliet, "
        "0 groupe et 0 doublon partagés)."
    )

    metrics = load_metrics()
    if not metrics:
        st.info(
            "Exécutez le notebook d'évaluation pour générer les métriques et visualisations.",
            icon=":material/info:",
        )
    else:
        comp_df = pd.DataFrame(metrics["comparison"])
        best_name = metrics["best_model_name"]
        best_row = comp_df[comp_df["Modèle"] == best_name].iloc[0]
        sast_row = comp_df[comp_df["Modèle"] == "Baseline SAST (règles)"].iloc[0]

        with st.grid(4):
            st.metric(
                "Meilleur Macro-F1",
                f"{best_row['Macro_F1']:.4f}",
                f"+{best_row['Macro_F1'] - sast_row['Macro_F1']:.4f} vs SAST",
                border=True,
                height="stretch",
            )
            st.metric(
                "Accuracy (test)",
                f"{best_row['Accuracy']:.1%}",
                f"+{(best_row['Accuracy'] - sast_row['Accuracy']) * 100:.1f} pts",
                border=True,
                height="stretch",
            )
            st.metric(
                "Faux positifs SAFE",
                f"{best_row['SAFE_FPR']:.1%}",
                f"{int(best_row['SAFE_False_Positives'])} vs {int(sast_row['SAFE_False_Positives'])} (SAST)",
                delta_color="inverse",
                border=True,
                height="stretch",
            )
            st.metric(
                "Correctifs validés",
                f"{metrics['patch_validation_rate']:.0%}",
                f"{metrics['lab_tests_after']['passed']}/{metrics['lab_tests_after']['total']} tests labo",
                delta_color="normal",
                border=True,
                height="stretch",
            )

        st.space("small")
        c_chart1, c_chart2 = st.columns(2)
        with c_chart1:
            with st.container(border=True, height="stretch"):
                st.markdown("#### :material/compare: Macro-F1 et Accuracy")
                perf_df = comp_df[["Modèle", "Accuracy", "Macro_F1"]].copy()
                perf_df["Accuracy"] = (perf_df["Accuracy"] * 100).round(1)
                perf_df["Macro_F1"] = (perf_df["Macro_F1"] * 100).round(1)
                perf_spec = {
                    "tooltip": {"trigger": "axis", "axisPointer": {"type": "shadow"}},
                    "legend": {"bottom": 0},
                    "grid": {"left": 45, "right": 20, "top": 20, "bottom": 60},
                    "xAxis": {"type": "category", "axisLabel": {"interval": 0, "width": 95, "overflow": "break"}},
                    "yAxis": {"type": "value", "min": 0, "max": 100, "axisLabel": {"formatter": "{value}%"}},
                    "dataset": {"source": perf_df},
                    "series": [
                        {
                            "type": "bar",
                            "name": "Accuracy",
                            "encode": {"x": "Modèle", "y": "Accuracy"},
                            "itemStyle": {"borderRadius": [6, 6, 0, 0]},
                        },
                        {
                            "type": "bar",
                            "name": "Macro-F1",
                            "encode": {"x": "Modèle", "y": "Macro_F1"},
                            "itemStyle": {"borderRadius": [6, 6, 0, 0]},
                        },
                    ],
                }
                st.echarts_chart(
                    perf_spec,
                    height=290,
                    alt="Comparaison de l'accuracy et du Macro-F1 entre la baseline SAST et les trois modèles ML",
                )

        with c_chart2:
            with st.container(border=True, height="stretch"):
                st.markdown("#### :material/report: Taux de faux positifs (SAFE)")
                fpr_df = comp_df[["Modèle", "SAFE_FPR"]].copy()
                fpr_df["SAFE_FPR_pct"] = (fpr_df["SAFE_FPR"] * 100).round(1)
                fpr_spec = {
                    "tooltip": {"trigger": "axis", "axisPointer": {"type": "shadow"}},
                    "grid": {"left": 45, "right": 20, "top": 20, "bottom": 50},
                    "xAxis": {"type": "category", "axisLabel": {"interval": 0, "width": 95, "overflow": "break"}},
                    "yAxis": {"type": "value", "min": 0, "max": 80, "axisLabel": {"formatter": "{value}%"}},
                    "dataset": {"source": fpr_df[["Modèle", "SAFE_FPR_pct"]]},
                    "series": [
                        {
                            "type": "bar",
                            "name": "FPR sur SAFE",
                            "encode": {"x": "Modèle", "y": "SAFE_FPR_pct"},
                            "barMaxWidth": 42,
                            "itemStyle": {"color": "#DC2626", "borderRadius": [6, 6, 0, 0]},
                            "label": {"show": True, "position": "top", "formatter": "{@SAFE_FPR_pct}%"},
                        }
                    ],
                }
                st.echarts_chart(
                    fpr_spec,
                    height=290,
                    alt="Taux de faux positifs sur les échantillons sains pour chaque méthode évaluée",
                )

        st.space("small")
        with st.container(border=True):
            st.markdown("#### :material/table_chart: Synthèse comparative détaillée")
            st.dataframe(
                comp_df,
                hide_index=True,
                width="stretch",
                alt="Tableau comparatif des métriques entre la baseline SAST et les trois classificateurs ML",
            )

        col_cls1, col_cls2 = st.columns(2)
        with col_cls1:
            with st.container(border=True, height="stretch"):
                st.markdown(f"#### :material/layers: Par classe — {best_name}")
                st.dataframe(
                    pd.DataFrame(metrics["best_model_per_class"]),
                    hide_index=True,
                    width="stretch",
                    alt="Précision, rappel, F1 et taux de faux positifs par classe pour le meilleur modèle ML",
                )
        with col_cls2:
            with st.container(border=True, height="stretch"):
                st.markdown("#### :material/policy: Par classe — Baseline SAST")
                st.dataframe(
                    pd.DataFrame(metrics["sast_per_class"]),
                    hide_index=True,
                    width="stretch",
                    alt="Précision, rappel, F1 et taux de faux positifs par classe pour la baseline SAST",
                )

        with st.container(border=True):
            st.markdown("#### :material/swap_horiz: Généralisation cross-dataset")
            st.dataframe(
                pd.DataFrame(metrics["cross_dataset"]),
                hide_index=True,
                width="stretch",
                alt="Résultats du transfert inter-datasets entre NIST Juliet Java et OWASP Benchmark",
            )

        g1, g2 = st.columns(2)
        cm_img = ASSETS_DIR / "confusion_matrices.png"
        dist_img = ASSETS_DIR / "dataset_distribution.png"
        if cm_img.exists():
            with g1.container(border=True):
                st.image(
                    str(cm_img),
                    caption="Matrices de confusion sur le jeu de test",
                    alt="Matrices de confusion comparant la baseline SAST et le modèle LinearSVC calibré",
                    width="stretch",
                )
        if dist_img.exists():
            with g2.container(border=True):
                st.image(
                    str(dist_img),
                    caption="Distribution des corpus OWASP et NIST Juliet",
                    alt="Histogrammes et répartitions des classes, sources et longueurs de code du dataset",
                    width="stretch",
                )

# ========================= PAGE 4: JOURNAL D'AUDIT =========================
elif current_page == "Journal d'audit":
    with st.container(horizontal=True, vertical_alignment="center"):
        st.title("Journal d'audit", icon=":material/history:")
        st.space("stretch")
        st.button("Actualiser", icon=":material/refresh:", key="refresh_audit")

    st.caption("Traçabilité complète des analyses, décisions de classification, correctifs validés et tests de laboratoire.")

    events = read_audit_log(limit=200)
    if not events:
        with st.container(border=True):
            st.info(
                "Aucun événement enregistré pour l'instant. Lancez une analyse ou un test de laboratoire.",
                icon=":material/info:",
            )
    else:
        ev_df = pd.DataFrame(events)
        analysis_events = [e for e in events if e.get("event_type") == "code_analysis"]
        avg_lat = (
            sum(float(e.get("latency_ms", 0.0)) for e in analysis_events) / len(analysis_events)
            if analysis_events
            else 0.0
        )
        total_patches = sum(int(e.get("patches_validated", 0)) for e in analysis_events)

        with st.grid(3):
            st.metric("Événements tracés", len(events), border=True, height="stretch")
            st.metric("Analyses de code", len(analysis_events), border=True, height="stretch")
            st.metric("Correctifs validés / latence moy.", f"{total_patches}", f"{avg_lat:.1f} ms moy.", delta_color="off", border=True, height="stretch")

        st.space("small")
        with st.container(border=True):
            st.dataframe(
                ev_df,
                hide_index=True,
                width="stretch",
                alt="Historique structuré des analyses, vérifications et décisions tracées dans le journal d'audit",
            )
