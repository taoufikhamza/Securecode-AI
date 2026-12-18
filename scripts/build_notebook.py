"""Generates notebooks/securecode_ai_evaluation.ipynb cleanly using nbformat."""

from pathlib import Path

import nbformat as nbf

PROJECT_ROOT = Path(__file__).resolve().parent.parent
NB_PATH = PROJECT_ROOT / "notebooks" / "securecode_ai_evaluation.ipynb"


def md(text: str):
    return nbf.v4.new_markdown_cell(text.strip() + "\n")


def code(src: str):
    return nbf.v4.new_code_cell(src.strip() + "\n")


def main() -> None:
    nb = nbf.v4.new_notebook()
    nb.metadata = {
        "kernelspec": {
            "display_name": "Python 3",
            "language": "python",
            "name": "python3",
        },
        "language_info": {"name": "python", "version": "3.13"},
    }

    cells = [
        md(
            """
# SecureCode AI — Évaluation expérimentale complète (Projet 12)

**Module :** Intelligence Artificielle pour la Cybersécurité (EMSI 2026–2027)  
**CWE ciblées :** `CWE-89` (SQL Injection), `CWE-78` (OS Command Injection), `CWE-79` (XSS) + classe `SAFE`  
**Sources officielles :**
- **OWASP Benchmark Java v1.2** (GPL-2.0) — cas servlet annotés (`expectedresults-1.2.csv`)
- **NIST SARD Juliet Java v1.3** (Domaine public) — paires vulnérables (`bad`) / corrigées (`goodG2B`, `goodB2G`)

Ce notebook respecte une méthodologie expérimentale stricte :
1. **Audit anti-data-leakage** (0 groupe partagé, 0 code dupliqué, commentaires `FLAW/FIX` et identifiants `bad/good/CWE*` neutralisés).
2. **Baseline SAST déterministe** vs **3 modèles ML** (TF-IDF token + char n-grams + LogisticRegression / LinearSVC / RandomForest).
3. **Validation croisée groupée (`StratifiedGroupKFold`)** sur `train.csv` uniquement, puis test final unique sur `test.csv` tenu à l'écart.
4. **Test de généralisation cross-dataset** (Juliet → OWASP et OWASP → Juliet).
5. **Explicabilité**, **analyse des erreurs / faux positifs**, **limites**, et **taux de correctifs validés**.
            """
        ),
        code(
            """
import json
import sys
import warnings
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
)
from sklearn.model_selection import StratifiedGroupKFold, cross_val_score

warnings.filterwarnings("ignore")
sns.set_theme(style="whitegrid", palette="muted")

PROJECT_ROOT = Path.cwd().parent if Path.cwd().name == "notebooks" else Path.cwd()
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

DATA_DIR = PROJECT_ROOT / "data" / "processed"
ASSETS_DIR = PROJECT_ROOT / "reports_assets"
MODELS_DIR = PROJECT_ROOT / "models"
ASSETS_DIR.mkdir(parents=True, exist_ok=True)
MODELS_DIR.mkdir(parents=True, exist_ok=True)

from src.securecode.ml_classifier import CWEClassifierService, build_candidate_pipelines
from src.securecode.remediation import apply_deterministic_patch, validate_patch_statically
from src.securecode.sast_baseline import classify_sample_sast_baseline
from src.securecode.sandbox_runner import run_lab_security_tests

LABELS = ["SAFE", "CWE-78", "CWE-79", "CWE-89"]
print("Project root:", PROJECT_ROOT)
            """
        ),
        md("## 1. Chargement des données et audit anti-data-leakage"),
        code(
            """
df = pd.read_csv(DATA_DIR / "dataset.csv")
df_train = pd.read_csv(DATA_DIR / "train.csv")
df_test = pd.read_csv(DATA_DIR / "test.csv")

df_train["ml_code"] = df_train["ml_code"].fillna("")
df_test["ml_code"] = df_test["ml_code"].fillna("")
df_train["display_code"] = df_train["display_code"].fillna("")
df_test["display_code"] = df_test["display_code"].fillna("")

print(f"Total unique samples : {len(df)}")
print(f"Train samples        : {len(df_train)} ({len(df_train)/len(df):.1%})")
print(f"Test samples         : {len(df_test)} ({len(df_test)/len(df):.1%})")
print(f"Groupes uniques      : {df['group_id'].nunique()}")

# Vérification stricte de fuite de données
group_overlap = set(df_train["group_id"]) & set(df_test["group_id"])
hash_overlap = set(df_train["code_hash"]) & set(df_test["code_hash"])
leak_keywords = ["/* FLAW", "/* FIX", "goodG2B", "goodB2G", "BenchmarkTest"]
keyword_hits = {
    kw: int(df["ml_code"].fillna("").str.contains(kw, regex=False).sum())
    for kw in leak_keywords
}

print("\\n--- AUDIT ANTI-DATA-LEAKAGE ---")
print("Overlap group_id train/test  :", len(group_overlap))
print("Overlap code_hash train/test :", len(hash_overlap))
print("Occurrences de marqueurs révélateurs dans ml_code :", keyword_hits)
assert len(group_overlap) == 0, "Data leakage sur group_id !"
assert len(hash_overlap) == 0, "Data leakage sur code_hash !"
display(df[["sample_id", "source", "cwe_family", "is_vulnerable", "label", "n_lines", "split"]].head(6))
            """
        ),
        md("## 2. Analyse exploratoire des données (EDA)"),
        code(
            """
fig, axes = plt.subplots(1, 3, figsize=(16, 4.5))

# 1. Distribution par classe et split
ct_split = pd.crosstab(df["label"], df["split"]).reindex(LABELS)
ct_split.plot(kind="bar", ax=axes[0], color=["#2E86AB", "#F18F01"])
axes[0].set_title("Répartition des classes (Train vs Test)")
axes[0].set_xlabel("Classe cible")
axes[0].set_ylabel("Nombre d'échantillons")
axes[0].tick_params(axis="x", rotation=0)

# 2. Distribution par source officielle
ct_src = pd.crosstab(df["label"], df["source"]).reindex(LABELS)
ct_src.plot(kind="bar", stacked=True, ax=axes[1], color=["#1B998B", "#5E548E"])
axes[1].set_title("Répartition par source officielle")
axes[1].set_xlabel("Classe cible")
axes[1].set_ylabel("Nombre d'échantillons")
axes[1].tick_params(axis="x", rotation=0)

# 3. Longueur des extraits (lignes)
for src, grp in df.groupby("source"):
    axes[2].hist(grp["n_lines"].clip(upper=140), bins=25, alpha=0.65, label=src)
axes[2].set_title("Distribution du nombre de lignes (<=140)")
axes[2].set_xlabel("Lignes de code")
axes[2].set_ylabel("Fréquence")
axes[2].legend()

plt.tight_layout()
fig.savefig(ASSETS_DIR / "dataset_distribution.png", dpi=150, bbox_inches="tight")
plt.show()
            """
        ),
        md("## 3. Helper de métriques (Precision, Recall, F1, FPR par CWE)"),
        code(
            """
def compute_security_metrics(y_true, y_pred, labels=LABELS):
    p, r, f1, sup = precision_recall_fscore_support(y_true, y_pred, labels=labels, zero_division=0)
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    per_class = []
    for idx, lbl in enumerate(labels):
        tp = cm[idx, idx]
        fp = cm[:, idx].sum() - tp
        fn = cm[idx, :].sum() - tp
        tn = cm.sum() - tp - fp - fn
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        per_class.append({
            "Classe": lbl,
            "Support": int(sup[idx]),
            "Precision": round(float(p[idx]), 4),
            "Recall": round(float(r[idx]), 4),
            "F1": round(float(f1[idx]), 4),
            "FP": int(fp),
            "FPR": round(float(fpr), 4),
        })
    # Faux positifs globaux sur les échantillons réellement SAFE (alerte à tort)
    safe_idx = labels.index("SAFE")
    safe_total = int(cm[safe_idx, :].sum())
    safe_fp = int(safe_total - cm[safe_idx, safe_idx])
    safe_fpr = safe_fp / safe_total if safe_total > 0 else 0.0

    macro_f1 = float(f1_score(y_true, y_pred, average="macro", zero_division=0))
    weighted_f1 = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))
    acc = float((np.array(y_true) == np.array(y_pred)).mean())

    summary = {
        "Accuracy": round(acc, 4),
        "Macro_F1": round(macro_f1, 4),
        "Weighted_F1": round(weighted_f1, 4),
        "SAFE_False_Positives": safe_fp,
        "SAFE_FPR": round(safe_fpr, 4),
    }
    return summary, pd.DataFrame(per_class), cm
            """
        ),
        md("## 4. Baseline : règles SAST déterministes (sur le Test Set)"),
        code(
            """
import time

t0 = time.perf_counter()
y_test = df_test["label"].tolist()
y_pred_sast = [
    classify_sample_sast_baseline(c, language="java")
    for c in df_test["display_code"]
]
sast_ms = (time.perf_counter() - t0) * 1000 / len(df_test)

sast_summary, sast_per_class, sast_cm = compute_security_metrics(y_test, y_pred_sast)
sast_summary["Latency_ms_per_sample"] = round(sast_ms, 3)

print("=== BASELINE SAST (Test set tenu à l'écart) ===")
print(json.dumps(sast_summary, indent=2))
display(sast_per_class)
            """
        ),
        md(
            """
## 5. Approches IA (ML) : TF-IDF code-aware + comparaison de 3 classificateurs

On compare **strictement sur le même `train.csv` / `test.csv`** :
- `TF-IDF + LogisticRegression`
- `TF-IDF + LinearSVC (calibrated)`
- `TF-IDF + RandomForest`

D'abord en **validation croisée `StratifiedGroupKFold(n_splits=5)`** sur `train.csv` uniquement, puis sur le **test set final tenu à l'écart**.
            """
        ),
        code(
            """
X_train = df_train["ml_code"].tolist()
y_train = df_train["label"].tolist()
groups_train = df_train["group_id"].tolist()
X_test = df_test["ml_code"].tolist()

pipelines = build_candidate_pipelines(random_state=42)
cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)

comparison_rows = [
    {
        "Modèle": "Baseline SAST (règles)",
        "CV_Macro_F1_mean": np.nan,
        "CV_Macro_F1_std": np.nan,
        **sast_summary,
    }
]
model_predictions = {"Baseline SAST (règles)": y_pred_sast}
model_cms = {"Baseline SAST (règles)": sast_cm}
model_per_class = {"Baseline SAST (règles)": sast_per_class}
trained_models = {}

for name, pipe in pipelines.items():
    cv_scores = cross_val_score(
        pipe, X_train, y_train, groups=groups_train, cv=cv, scoring="f1_macro", n_jobs=-1
    )
    pipe.fit(X_train, y_train)
    t0 = time.perf_counter()
    preds = pipe.predict(X_test)
    lat_ms = (time.perf_counter() - t0) * 1000 / len(X_test)

    summ, per_cls, cm = compute_security_metrics(y_test, preds)
    summ["Latency_ms_per_sample"] = round(lat_ms, 3)

    comparison_rows.append({
        "Modèle": name,
        "CV_Macro_F1_mean": round(float(cv_scores.mean()), 4),
        "CV_Macro_F1_std": round(float(cv_scores.std()), 4),
        **summ,
    })
    model_predictions[name] = list(preds)
    model_cms[name] = cm
    model_per_class[name] = per_cls
    trained_models[name] = pipe
    print(f"[{name}] CV Macro-F1 = {cv_scores.mean():.4f} ± {cv_scores.std():.4f} | Test Macro-F1 = {summ['Macro_F1']:.4f} | SAFE FPR = {summ['SAFE_FPR']:.4f}")

comparison_df = pd.DataFrame(comparison_rows)
display(comparison_df)
            """
        ),
        md("### Visualisation comparative : Baseline SAST vs Modèles ML"),
        code(
            """
fig, axes = plt.subplots(1, 2, figsize=(14, 4.8))

# Macro-F1 & Accuracy
plot_df = comparison_df.set_index("Modèle")[["Accuracy", "Macro_F1", "Weighted_F1"]]
plot_df.plot(kind="bar", ax=axes[0], color=["#2E86AB", "#1B998B", "#7A5195"])
axes[0].set_title("Performances globales sur le Test Set (661 échantillons)")
axes[0].set_ylim(0, 1.05)
axes[0].set_ylabel("Score")
axes[0].tick_params(axis="x", rotation=20)
for container in axes[0].containers:
    axes[0].bar_label(container, fmt="%.2f", fontsize=8, padding=2)

# Faux positifs sur code SAFE (FPR)
colors = ["#D62828" if i == 0 else "#F77F00" for i in range(len(comparison_df))]
axes[1].bar(comparison_df["Modèle"], comparison_df["SAFE_FPR"], color=colors)
axes[1].set_title("Taux de faux positifs sur les échantillons SAFE (plus bas = mieux)")
axes[1].set_ylabel("Faux positifs / Total SAFE (FPR)")
axes[1].set_ylim(0, max(0.35, comparison_df["SAFE_FPR"].max() * 1.25))
axes[1].tick_params(axis="x", rotation=20)
for i, v in enumerate(comparison_df["SAFE_FPR"]):
    axes[1].text(i, v + 0.01, f"{v:.1%}", ha="center", fontsize=9)

plt.tight_layout()
fig.savefig(ASSETS_DIR / "model_comparison.png", dpi=150, bbox_inches="tight")
plt.show()
            """
        ),
        md("### Matrices de confusion côte à côte (Baseline SAST vs Meilleur Modèle ML)"),
        code(
            """
# Sélection du meilleur modèle ML selon Macro-F1 CV (sans fuite via le test set !)
ml_only = comparison_df[comparison_df["Modèle"] != "Baseline SAST (règles)"].copy()
best_model_name = ml_only.sort_values("CV_Macro_F1_mean", ascending=False).iloc[0]["Modèle"]
print("Meilleur modèle ML sélectionné (critère CV Macro-F1 sur train) :", best_model_name)

fig, axes = plt.subplots(1, 2, figsize=(13, 5))
for ax, title in [(axes[0], "Baseline SAST (règles)"), (axes[1], best_model_name)]:
    sns.heatmap(
        model_cms[title],
        annot=True,
        fmt="d",
        cmap="Blues",
        xticklabels=LABELS,
        yticklabels=LABELS,
        ax=ax,
    )
    ax.set_title(f"Matrice de confusion — {title}")
    ax.set_xlabel("Classe prédite")
    ax.set_ylabel("Classe réelle")

plt.tight_layout()
fig.savefig(ASSETS_DIR / "confusion_matrices.png", dpi=150, bbox_inches="tight")
plt.show()

print(f"\\n--- Détail par classe ({best_model_name}) ---")
display(model_per_class[best_model_name])
            """
        ),
        md("## 6. Évaluation par source et test de généralisation cross-dataset"),
        code(
            """
best_pipe = trained_models[best_model_name]

# 6a. Performance du meilleur modèle sur chaque source dans le Test Set
print("=== Performance par source (Test Set tenu à l'écart) ===")
for src in sorted(df_test["source"].unique()):
    sub = df_test[df_test["source"] == src]
    pred_sast_sub = [classify_sample_sast_baseline(c, language="java") for c in sub["display_code"]]
    pred_ml_sub = best_pipe.predict(sub["ml_code"].tolist())
    s_sast, _, _ = compute_security_metrics(sub["label"], pred_sast_sub)
    s_ml, _, _ = compute_security_metrics(sub["label"], pred_ml_sub)
    print(f"  {src:20s} (n={len(sub):3d}) | SAST Macro-F1={s_sast['Macro_F1']:.4f} (FPR={s_sast['SAFE_FPR']:.3f}) | ML Macro-F1={s_ml['Macro_F1']:.4f} (FPR={s_ml['SAFE_FPR']:.3f})")

# 6b. Test cross-dataset (domain shift réel !)
print("\\n=== Généralisation cross-dataset (Domain Shift) ===")
cross_rows = []
for train_src, test_src in [
    ("nist_juliet_java", "owasp_benchmark"),
    ("owasp_benchmark", "nist_juliet_java"),
]:
    tr = df[df["source"] == train_src]
    te = df[df["source"] == test_src]
    cross_pipe = build_candidate_pipelines(random_state=42)[best_model_name]
    cross_pipe.fit(tr["ml_code"].fillna("").tolist(), tr["label"].tolist())
    preds_cross = cross_pipe.predict(te["ml_code"].fillna("").tolist())
    summ_cross, _, _ = compute_security_metrics(te["label"], preds_cross)
    cross_rows.append({
        "Train source": train_src,
        "Test source": test_src,
        "Test n": len(te),
        **summ_cross,
    })

cross_df = pd.DataFrame(cross_rows)
display(cross_df)
            """
        ),
        md(
            """
> **Observation clé (honnêteté scientifique) :**  
> En évaluation *in-domain* (train et test contenant des groupes distincts des deux corpus), les modèles ML surpassent nettement la baseline SAST. En revanche, lors d'un **transfert cross-dataset strict** (`Juliet → OWASP` ou `OWASP → Juliet`), les performances chutent fortement à cause des différences de style de code et d'APIs (ex. servlets OWASP vs méthodes autonomes Juliet). C'est précisément pour cela que **SecureCode AI combine SAST + ML** et documente explicitement ses limites de généralisation !
            """
        ),
        md("## 7. Explicabilité IA : tokens les plus discriminants appris par le modèle"),
        code(
            """
# Inspection des coefficients du modèle LogisticRegression (toujours entraîné dans trained_models)
lr_pipe = trained_models["TF-IDF + LogisticRegression"]
word_vec = lr_pipe.named_steps["features"].transformer_list[0][1]
clf_lr = lr_pipe.named_steps["clf"]
feat_names = np.array(word_vec.get_feature_names_out())
n_word = len(feat_names)

top_tokens_by_class = {}
for idx, cls in enumerate(clf_lr.classes_):
    coefs = clf_lr.coef_[idx, :n_word]
    top_idx = np.argsort(coefs)[::-1][:10]
    top_tokens_by_class[str(cls)] = [
        (str(feat_names[i]), round(float(coefs[i]), 3)) for i in top_idx
    ]
    print(f"Top tokens pour {cls:6s}: {[t for t, _ in top_tokens_by_class[str(cls)]]}")
            """
        ),
        md("## 8. Analyse des erreurs et faux positifs"),
        code(
            """
err_df = df_test[["sample_id", "source", "label", "n_lines", "display_code"]].copy()
err_df["sast_pred"] = y_pred_sast
err_df["ml_pred"] = model_predictions[best_model_name]

ml_errors = err_df[err_df["label"] != err_df["ml_pred"]]
sast_errors = err_df[err_df["label"] != err_df["sast_pred"]]
print(f"Erreurs Baseline SAST : {len(sast_errors)} / {len(df_test)} ({len(sast_errors)/len(df_test):.1%})")
print(f"Erreurs Meilleur ML   : {len(ml_errors)} / {len(df_test)} ({len(ml_errors)/len(df_test):.1%})")

print("\\nExemples d'erreurs du meilleur modèle ML (confusions principales) :")
display(
    ml_errors.groupby(["label", "ml_pred"]).size().reset_index(name="count").sort_values("count", ascending=False).head(10)
)

print("\\nExemples de faux positifs SAFE -> vulnérable (ML) :")
fp_examples = ml_errors[ml_errors["label"] == "SAFE"].head(3)
for _, row in fp_examples.iterrows():
    snippet = "\\n".join(row["display_code"].splitlines()[:6])
    print(f"--- {row['sample_id']} ({row['source']}) | réel=SAFE | prédit={row['ml_pred']} ---\\n{snippet}\\n")
            """
        ),
        md("## 9. Taux de correctifs validés (Java + Python lab benchmark)"),
        code(
            """
# Banc de 6 cas réalistes de laboratoire (3 Python + 3 Java) couvrant CWE-89, CWE-78, CWE-79
patch_benchmark = [
    ("py_sqli.py", "python", "CWE-89",
     'def find(conn, user):\\n    cur = conn.cursor()\\n    cur.execute(f"SELECT * FROM users WHERE username = \\'{user}\\'")\\n    return cur.fetchall()\\n'),
    ("py_xss.py", "python", "CWE-79",
     'def greet(name):\\n    return f"<h1>Bonjour {name}</h1>"\\n'),
    ("py_cmdi.py", "python", "CWE-78",
     'import os\\ndef ping(host):\\n    return os.system(f"ping -c 1 {host}")\\n'),
    ("JavaSqli.java", "java", "CWE-89",
     'public class A {\\n    void q(String user) throws Exception {\\n        String sql = "SELECT * FROM users WHERE name = \\'" + user;\\n        stmt.executeQuery(sql);\\n    }\\n}\\n'),
    ("JavaXss.java", "java", "CWE-79",
     'public class B {\\n    void w(String name) throws Exception {\\n        response.getWriter().println("<h1>" + name + "</h1>");\\n    }\\n}\\n'),
    ("JavaCmdi.java", "java", "CWE-78",
     'public class C {\\n    void r(String host) throws Exception {\\n        Runtime.getRuntime().exec("ping -c 1 " + host);\\n    }\\n}\\n'),
]

patch_rows = []
for fname, lang, cwe, vuln_code in patch_benchmark:
    patched = apply_deterministic_patch(vuln_code, cwe=cwe, language=lang)
    ok, notes = validate_patch_statically(vuln_code, patched, cwe=cwe, language=lang, file_name=fname)
    patch_rows.append({"Fichier": fname, "Langage": lang, "CWE": cwe, "Validé": ok, "Détails": " | ".join(notes)})

patch_df = pd.DataFrame(patch_rows)
display(patch_df)
patch_rate = float(patch_df["Validé"].mean())
print(f"\\nTaux de correctifs validés (re-scan SAST + syntaxe) : {patch_df['Validé'].sum()}/{len(patch_df)} ({patch_rate:.1%})")

# Test bout-en-bout sur le mini-projet Python vulnérable vs corrigé
lab_vuln = run_lab_security_tests(target_mode="vulnerable")
lab_safe = run_lab_security_tests(target_mode="safe")
print(f"\\nPytest lab vulnérable : {lab_vuln.summary}")
print(f"Pytest lab corrigé    : {lab_safe.summary}")

# Graphique récapitulatif remédiation
fig, ax = plt.subplots(figsize=(7, 3.8))
bars = ["Correctifs statiques validés", "Tests lab (avant patch)", "Tests lab (après patch)"]
vals = [
    patch_rate * 100,
    (lab_vuln.passed_tests / max(1, lab_vuln.total_tests)) * 100,
    (lab_safe.passed_tests / max(1, lab_safe.total_tests)) * 100,
]
b = ax.bar(bars, vals, color=["#2E86AB", "#D62828", "#1B998B"])
ax.set_ylim(0, 115)
ax.set_ylabel("Taux de réussite (%)")
ax.set_title("Validation des correctifs et des tests de sécurité de laboratoire")
ax.bar_label(b, fmt="%.0f%%", padding=3)
plt.tight_layout()
fig.savefig(ASSETS_DIR / "remediation_validation.png", dpi=150, bbox_inches="tight")
plt.show()
            """
        ),
        md("## 10. Sauvegarde du meilleur modèle et des métriques expérimentales"),
        code(
            """
service = CWEClassifierService(model_path=MODELS_DIR / "cwe_classifier.joblib")
metadata = {
    "selected_by": "CV Macro-F1 (StratifiedGroupKFold k=5 on train.csv)",
    "n_train": int(len(df_train)),
    "n_test": int(len(df_test)),
    "group_overlap": 0,
    "hash_overlap": 0,
    "labels": LABELS,
    "best_model_metrics": comparison_df[comparison_df["Modèle"] == best_model_name].iloc[0].to_dict(),
    "baseline_sast_metrics": comparison_df[comparison_df["Modèle"] == "Baseline SAST (règles)"].iloc[0].to_dict(),
}
saved_path = service.save(trained_models[best_model_name], model_name=best_model_name, metadata=metadata)
print(f"Modèle sauvegardé dans : {saved_path}")

metrics_out = {
    "best_model_name": best_model_name,
    "comparison": comparison_df.replace({np.nan: None}).to_dict(orient="records"),
    "best_model_per_class": model_per_class[best_model_name].to_dict(orient="records"),
    "sast_per_class": model_per_class["Baseline SAST (règles)"].to_dict(orient="records"),
    "cross_dataset": cross_df.to_dict(orient="records"),
    "top_tokens_lr": top_tokens_by_class,
    "patch_validation_rate": round(patch_rate, 4),
    "lab_tests_before": {"passed": lab_vuln.passed_tests, "total": lab_vuln.total_tests},
    "lab_tests_after": {"passed": lab_safe.passed_tests, "total": lab_safe.total_tests},
}
metrics_path = ASSETS_DIR / "metrics_summary.json"
metrics_path.write_text(json.dumps(metrics_out, indent=2, ensure_ascii=False), encoding="utf-8")
print(f"Métriques exportées dans : {metrics_path}")
            """
        ),
    ]

    nb.cells = cells
    NB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(NB_PATH, "w", encoding="utf-8") as f:
        nbf.write(nb, f)
    print(f"[OK] Generated notebook: {NB_PATH}")


if __name__ == "__main__":
    main()
