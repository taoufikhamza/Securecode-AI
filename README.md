# SecureCode AI — Assistant de revue de code sécurisé

**EMSI 2026–2027 · Module Intelligence Artificielle pour la Cybersécurité · Projet 12**

Application fonctionnelle d'assistance à la revue de code sécurisé ciblant **3 vulnérabilités critiques** :
- **CWE-89** — SQL Injection
- **CWE-78** — OS Command Injection
- **CWE-79** — Cross-Site Scripting (XSS)

Le système combine :
1. **Baseline SAST déterministe** (`src/securecode/sast_baseline.py`) : règles statiques Java/Python, suppression de contextes protégés, localisation à la ligne exacte et regroupement des findings par CWE.
2. **Modèle IA (ML)** (`src/securecode/ml_classifier.py`) : TF-IDF *code-aware* (token + char n-grams) + comparaison `LogisticRegression`, `LinearSVC (calibrated)` et `RandomForest`, entraîné sans data leakage sur **OWASP Benchmark Java** et **NIST SARD Juliet Java v1.3**.
3. **Explication avec preuves & Correctifs vérifiés** (`src/securecode/remediation.py`) : utilise **Ollama local** si disponible (avec règles strictes anti-hallucination et citations exactes de lignes), ou un moteur déterministe reproductible avec preuves citées, diff unifié et re-scan statique automatique.
4. **Tests de sécurité sûrs** (`src/securecode/sandbox_runner.py` & `tests/test_lab_security.py`) : prouve l'échec avant correctif et la réussite après correctif sur un mini-projet de laboratoire.
5. **Traçabilité complète** (`src/securecode/audit.py`) : journal d'audit JSONL (`logs/audit_log.jsonl`) avec horodatage, SHA-256, verdicts, mode de génération, validation des patches et latence.
6. **Interfaces** : **Streamlit** (`src/app.py`) et **FastAPI** (`src/api.py`).

---

## Structure du dépôt

```text
├── data/
│   ├── DATASET_CARD.md               # Sources, licences, schéma, prévention du data leakage
│   └── processed/                    # dataset.csv, train.csv, test.csv, dataset_summary.json
├── lab_project/                      # Mini-projet de laboratoire (données fictives)
│   ├── vulnerable_app.py             # Python vulnérable (CWE-89, CWE-79, CWE-78)
│   ├── safe_app.py                   # Python corrigé (SAFE)
│   ├── VulnerableUserServlet.java    # Java vulnérable (CWE-89, CWE-79, CWE-78)
│   └── SafeUserServlet.java          # Java corrigé (SAFE)
├── models/
│   └── cwe_classifier.joblib         # Meilleur modèle ML entraîné sur train.csv uniquement
├── notebooks/
│   └── securecode_ai_evaluation.ipynb # Notebook complet exécuté (EDA, CV, tests, erreurs)
├── reports_assets/                   # Graphiques PNG et metrics_summary.json
├── scripts/
│   ├── prepare_data.py               # Téléchargement et préparation reproductible
│   ├── build_notebook.py             # Générateur du notebook d'évaluation
│   └── run_demo.ps1                  # Script de lancement rapide (Windows PowerShell)
├── src/
│   ├── api.py                        # API REST FastAPI
│   ├── app.py                        # Interface Web Streamlit
│   └── securecode/                   # Moteur modulaire (SAST, ML, remediation, sandbox, audit)
├── tests/
│   ├── test_lab_security.py          # Tests de sécurité avant/après correctif
│   └── test_securecode_engine.py     # Tests unitaires et d'intégration
└── requirements.txt
```

---

## Installation et exécution

### 1. Installer les dépendances
```bash
py -m pip install -r requirements.txt
```

### 2. Reproduire le dataset (OWASP Benchmark Java + NIST Juliet Java)
```bash
py scripts/prepare_data.py
```
Voir [data/DATASET_CARD.md](data/DATASET_CARD.md) pour les liens officiels, licences et la preuve d'absence de data leakage (`0` groupe partagé, `0` doublon).

### 3. Lancer le notebook d'évaluation
```bash
py -m nbconvert --to notebook --execute --inplace notebooks/securecode_ai_evaluation.ipynb
```

### 4. Lancer les tests
```bash
py -m pytest tests/test_securecode_engine.py -v
```

### 5. Lancer l'interface Streamlit (démonstration)
```bash
py -m streamlit run src/app.py
```
*(Ou via PowerShell : `.\scripts\run_demo.ps1 -Mode ui`)*

### 6. Lancer l'API FastAPI (optionnel)
```bash
py -m uvicorn src.api:app --reload --port 8000
```
Documentation interactive : `http://127.0.0.1:8000/docs`

### 7. Optionnel : activer un LLM local avec Ollama
Si [Ollama](https://ollama.com/) est installé localement :
```bash
ollama pull qwen2.5-coder:7b
ollama serve
```
L'application détecte automatiquement Ollama et génère des explications en français citant les lignes détectées. Sans Ollama, le moteur déterministe avec preuves prend automatiquement le relais sans erreur.

---

## Résultats expérimentaux principaux (Test Set : 661 échantillons, 0 data leakage)

| Modèle | CV Macro-F1 (train) | Accuracy (test) | Macro-F1 (test) | Faux positifs SAFE | FPR (SAFE) | Latence / extrait |
|---|---:|---:|---:|---:|---:|---:|
| **Baseline SAST (règles)** | — | 67,62 % | 0,6809 | 184 / 274 | 67,15 % | 1,19 ms |
| TF-IDF + LogisticRegression | 0,9149 ± 0,0378 | 93,04 % | 0,9283 | 44 / 274 | 16,06 % | 1,46 ms |
| **TF-IDF + LinearSVC (calibrated)** ★ | **0,9374 ± 0,0383** | **96,22 %** | **0,9666** | **18 / 274** | **6,57 %** | 1,51 ms |
| TF-IDF + RandomForest | 0,8987 ± 0,0546 | 93,34 % | 0,9372 | 41 / 274 | 14,96 % | 1,65 ms |

- **Généralisation cross-dataset (domain shift)** :
  - `OWASP Benchmark → NIST Juliet` : Macro-F1 = **0,7551** (`SAFE FPR = 52,08 %`)
  - `NIST Juliet → OWASP Benchmark` : Macro-F1 = **0,2104** (`SAFE FPR = 61,77 %`)
- **Validation des correctifs** : **6 / 6 (100 %)** sur le banc Java + Python (`re-scan SAST` + syntaxe).
- **Tests sûrs `pytest` sur le mini-projet Python** : **1 / 4** avant correctif (failles confirmées) → **4 / 4** après correctif.

---

## Limites assumées

- Périmètre volontairement limité à **3 classes** (`CWE-78`, `CWE-79`, `CWE-89`) et aux extraits **Java / Python** de laboratoire.
- Le classificateur ML est entraîné sur des corpus **Java** (OWASP Benchmark + NIST Juliet) ; le transfert cross-dataset et vers du code Python arbitraire est documenté dans le notebook.
- La baseline SAST repose sur des motifs statiques locaux et ne remplace pas une analyse interprocédurale complète de flot de données (taint analysis).
- **SecureCode AI est un assistant de revue de code, pas un audit de sécurité exhaustif.**
