# SecureCode AI

**Assistant hybride de revue de code sécurisé (Java & Python)**  
Détection, catégorisation, explication avec preuves, remédiation vérifiée, tests sûrs et traçabilité pour trois vulnérabilités critiques de la catégorie **OWASP A03:2021 — Injection** :

| Catégorie | Vulnérabilité | Sévérité | Remédiation principale |
|---|---|---|---|
| **CWE-89** | SQL Injection | HIGH | Requêtes paramétrées (`PreparedStatement`, `?`) |
| **CWE-78** | OS Command Injection | CRITICAL | Liste blanche stricte + exécution sans shell (`ProcessBuilder`, `shell=False`) |
| **CWE-79** | Cross-Site Scripting (XSS) | HIGH | Encodage contextuel HTML (`ESAPI.encodeForHTML`, `html.escape`) |
| **SAFE** | Aucun motif cible détecté | INFO | Maintien de la revue de code et des tests en CI/CD |

---

## Sommaire

1. [Fonctionnalités principales](#fonctionnalités-principales)
2. [Architecture](#architecture)
3. [Structure du dépôt](#structure-du-dépôt)
4. [Installation rapide](#installation-rapide)
5. [Utilisation](#utilisation)
6. [Jeux de données et méthodologie](#jeux-de-données-et-méthodologie)
7. [Résultats expérimentaux](#résultats-expérimentaux)
8. [API REST (FastAPI)](#api-rest-fastapi)
9. [Tests automatisés](#tests-automatisés)
10. [Limites assumées](#limites-assumées)

---

## Fonctionnalités principales

- **Analyse statique déterministe (baseline SAST)** : 17 règles compilées (11 Java, 6 Python) avec localisation exacte à la ligne, suppression des contextes déjà protégés et regroupement des alertes par CWE.
- **Classification supervisée (ML)** : pipeline `TF-IDF code-aware` (n-grammes lexicaux `word (1,2)` + caractères `char_wb (3,5)`) et comparaison de 3 modèles (`LogisticRegression`, `LinearSVC` calibré, `RandomForest`) avec probabilités calibrées et indices lexicaux explicatifs.
- **Décision hybride conservatrice** : priorité à la baseline SAST en cas d'alerte ; sinon prise en compte du modèle ML si sa probabilité dépasse 55 %.
- **Explications fondées sur des preuves & correctifs** :
  - mode **LLM local (Ollama)** optionnel (consigne stricte citant uniquement les lignes et preuves détectées) ;
  - mode **déterministe avec preuves** toujours disponible sans GPU (diff unifié + code corrigé).
- **Validation statique automatique** : vérification de la syntaxe (`ast.parse` en Python, équilibre des accolades en Java) et re-scan SAST confirmant la disparition de la faille.
- **Tests de sécurité sûrs (`pytest`)** : démonstration *avant / après* correction sur un mini-projet fictif de laboratoire avec base SQLite en mémoire (`shell=False`, timeout 20 s).
- **Journal d'audit (`logs/audit_log.jsonl`)** : traçabilité horodatée (UTC), `analysis_id`, empreinte SHA-256 du code, verdicts SAST/ML, patchs validés et latence.
- **Interfaces** : application web **Streamlit** (4 vues, graphiques interactifs ECharts, thème clair/sombre) et API REST **FastAPI**.

---

## Architecture

```text
Code source (.java / .py ou saisie libre)
              │
              ▼
┌──────────────────────────────────────────────────────────┐
│                 SecureCodeAnalyzer                        │
│                 (src/securecode/pipeline.py)              │
├──────────────────────────────────────────────────────────┤
│  1. Détection langage (Java / Python) + hash SHA-256      │
│  2. Baseline SAST (17 règles) ──► lignes + groupes CWE    │
│  3. Modèle ML (LinearSVC cal.) ─► probas + tokens clés    │
│  4. Fusion conservatrice (SAST prioritaire, ML >= 0.55)   │
│  5. Remédiation (Ollama opt. / moteur déterministe)       │
│     ──► explications citées + diff + validation statique  │
│  6. Journalisation JSONL (logs/audit_log.jsonl)           │
└──────────────────────────────────────────────────────────┘
       │                         │                         │
       ▼                         ▼                         ▼
 Interface Streamlit        API REST FastAPI         Tests sûrs pytest
    (src/app.py)              (src/api.py)         (sandbox_runner.py)
```

---

## Structure du dépôt

```text
Securecode-AI/
├── .streamlit/
│   └── config.toml                    # Thème clair/sombre de l'interface Streamlit
├── data/
│   ├── DATASET_CARD.md                # Sources, licences, schéma et protocole anti-leakage
│   └── processed/                     # dataset.csv, train.csv, test.csv, dataset_summary.json
├── lab_project/                       # Mini-projet fictif de laboratoire (avant / après)
│   ├── VulnerableUserServlet.java     # Java vulnérable (CWE-89, CWE-79, CWE-78)
│   ├── SafeUserServlet.java           # Java corrigé (SAFE)
│   ├── vulnerable_app.py              # Python vulnérable (CWE-89, CWE-79, CWE-78)
│   └── safe_app.py                    # Python corrigé (SAFE)
├── models/
│   └── cwe_classifier.joblib          # Modèle retenu (TF-IDF + LinearSVC calibré)
├── notebooks/
│   └── securecode_ai_evaluation.ipynb # Notebook complet exécuté (EDA, CV, test, erreurs)
├── reports_assets/                    # Graphiques PNG et metrics_summary.json
├── scripts/
│   ├── prepare_data.py                # Téléchargement, nettoyage et split reproductibles
│   ├── build_notebook.py              # Générateur du notebook d'évaluation
│   └── run_demo.ps1                   # Script de lancement rapide (Windows PowerShell)
├── src/
│   ├── api.py                         # API REST FastAPI (5 endpoints)
│   ├── app.py                         # Interface web Streamlit (4 vues)
│   └── securecode/
│       ├── schemas.py                 # Modèles Pydantic et métadonnées CWE
│       ├── sast_baseline.py           # 17 règles SAST Java/Python et regroupement
│       ├── ml_classifier.py           # FeatureUnion TF-IDF, entraînement et inférence
│       ├── remediation.py             # Explications, patchs, diffs et validation statique
│       ├── sandbox_runner.py          # Exécuteur pytest isolé et sûr
│       ├── audit.py                   # Journal d'audit JSONL
│       └── pipeline.py                # Orchestrateur SecureCodeAnalyzer
├── tests/
│   ├── test_lab_security.py           # Tests de sécurité avant / après sur le labo Python
│   └── test_securecode_engine.py      # Tests unitaires et d'intégration du moteur
├── Presentation_SecureCode_AI_corrigee.pptx # Présentation de soutenance
├── rapport_securecode_ai.pdf                # Rapport final du projet
├── requirements.txt
└── README.md
```

---

## Installation rapide

### Prérequis
- **Python 3.11+** (testé sous Python 3.13.2)
- **Git**

### 1. Cloner le dépôt
```bash
git clone https://github.com/taoufikhamza/Securecode-AI.git
cd Securecode-AI
```

### 2. Créer un environnement virtuel et installer les dépendances
**Windows (PowerShell) :**
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Linux / macOS :**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

> Les fichiers traités (`data/processed/`) et le modèle entraîné (`models/cwe_classifier.joblib`) sont déjà inclus : l'application peut être lancée immédiatement après l'installation des dépendances.

---

## Utilisation

### Lancer l'interface web Streamlit
```bash
streamlit run src/app.py
```
Ouvrir `http://localhost:8501`. L'application propose 4 vues :
1. **Revue de code** : importer un fichier `.java` / `.py`, coller un extrait neuf ou charger un fichier de `lab_project/` ; consulter les alertes par CWE, les probabilités ML, les correctifs (`Diff` / `Code corrigé` / `Preuves`) et exporter le rapport JSON.
2. **Tests de labo** : exécuter en un clic la suite `pytest` sur `vulnerable_app.py` (avant correction) puis `safe_app.py` (après correction).
3. **Benchmarks IA** : explorer les métriques comparatives, matrices de confusion et résultats cross-dataset.
4. **Journal d'audit** : consulter l'historique complet des analyses et décisions tracées.

### Lancer l'API REST FastAPI
```bash
uvicorn src.api:app --reload --port 8000
```
Documentation interactive Swagger UI : `http://127.0.0.1:8000/docs`.

### Script rapide Windows (PowerShell)
```powershell
.\scripts\run_demo.ps1 -Mode ui        # Interface Streamlit
.\scripts\run_demo.ps1 -Mode api       # API FastAPI
.\scripts\run_demo.ps1 -Mode test      # Tests moteur + labo (safe & vulnerable)
.\scripts\run_demo.ps1 -Mode notebook  # Ré-exécution du notebook d'évaluation
```

### Activer Ollama localement (optionnel)
Sans Ollama, le moteur d'explication déterministe avec preuves fonctionne automatiquement. Pour activer la reformulation par LLM local :
```bash
ollama pull qwen2.5-coder:7b
ollama serve
```
Variables d'environnement configurables : `OLLAMA_HOST` (défaut `http://127.0.0.1:11434`) et `OLLAMA_MODEL` (défaut `qwen2.5-coder:7b`).

---

## Jeux de données et méthodologie

Les données proviennent exclusivement de **deux sources publiques officielles** :
- **[OWASP Benchmark Java v1.2](https://github.com/OWASP-Benchmark/BenchmarkJava)** (GPL-2.0) — `1 209` cas servlets annotés.
- **[NIST SARD — Juliet Test Suite for Java v1.3](https://samate.nist.gov/SARD/test-suites/111)** (domaine public) — `1 434` méthodes appariées (`CWE-80`, `CWE-81`, `CWE-83` regroupées sous leur catégorie parente `CWE-79`).

**Total unique après déduplication : `2 643` échantillons** (`1 982` train / `661` test, `1 311` groupes).

### Prévention du data leakage
- Suppression complète des commentaires Java (retrait des indices `FLAW:` / `FIX:`).
- Neutralisation des identifiants révélateurs (`bad`, `good`, `goodG2B`, `goodB2G`, `CWE*`, `BenchmarkTest*`, visibilité `public void` / `private void`).
- Masquage des chaînes synthétiques propres aux benchmarks.
- Déduplication exacte sur `code_hash` et partition **`StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=42)`** garantissant **`0` groupe** et **`0` hash** partagés entre train et test.

Pour régénérer intégralement le dataset depuis les sources officielles :
```bash
python scripts/prepare_data.py
```
Voir [`data/DATASET_CARD.md`](data/DATASET_CARD.md) pour le schéma détaillé et les licences.

---

## Résultats expérimentaux

Évaluation effectuée sur le jeu de test tenu à l'écart (`n = 661`, `0` overlap) via [`notebooks/securecode_ai_evaluation.ipynb`](notebooks/securecode_ai_evaluation.ipynb).

### Comparaison globale (Baseline SAST vs modèles ML)

| Modèle | CV Macro-F1 (train, k=5) | Accuracy (test) | Macro-F1 (test) | Weighted-F1 | Faux positifs SAFE | FPR (SAFE) | Latence / extrait |
|---|---:|---:|---:|---:|---:|---:|---:|
| Baseline SAST (règles) | — | 67,62 % | 0,6809 | 0,6418 | 184 / 274 | 67,15 % | 1,217 ms |
| TF-IDF + LogisticRegression | 0,9149 ± 0,0378 | 93,04 % | 0,9283 | 0,9305 | 44 / 274 | 16,06 % | 1,367 ms |
| **TF-IDF + LinearSVC (calibrated)** ★ | **0,9374 ± 0,0383** | **96,22 %** | **0,9666** | **0,9624** | **18 / 274** | **6,57 %** | 1,429 ms |
| TF-IDF + RandomForest | 0,8987 ± 0,0546 | 93,34 % | 0,9372 | 0,9326 | 41 / 274 | 14,96 % | 3,163 ms |

- Réduction des erreurs totales : **`214 / 661` (32,4 %)** pour la baseline SAST → **`25 / 661` (3,8 %)** pour `LinearSVC` calibré.
- Faux positifs sur le code sain (`SAFE`) divisés par **10,2** (`184 → 18`).

<p align="center">
  <img src="reports_assets/model_comparison.png" width="49%" alt="Comparaison des modèles" />
  <img src="reports_assets/confusion_matrices.png" width="49%" alt="Matrices de confusion" />
</p>

### Détail par classe (`TF-IDF + LinearSVC calibrated`)

| Classe | Support | Precision | Recall | F1 | FP | FPR |
|---|---:|---:|---:|---:|---:|---:|
| **SAFE** | 274 | 0,9734 | 0,9343 | 0,9534 | 7 | 0,0181 |
| **CWE-78** | 82 | 0,9877 | 0,9756 | 0,9816 | 1 | 0,0017 |
| **CWE-79** | 149 | 1,0000 | 0,9732 | 0,9864 | 0 | 0,0000 |
| **CWE-89** | 156 | 0,9012 | 0,9936 | 0,9451 | 17 | 0,0337 |

### Généralisation cross-dataset (domain shift)

| Train | Test | `n` | Accuracy | Macro-F1 | FPR SAFE |
|---|---|---:|---:|---:|---:|
| OWASP Benchmark | NIST Juliet Java | 1 434 | 71,34 % | **0,7551** | 52,08 % |
| NIST Juliet Java | OWASP Benchmark | 1 209 | 34,74 % | **0,2104** | 61,77 % |

Cette chute hors distribution confirme l'intérêt de conserver une architecture hybride combinant règles SAST explicites et classificateur ML.

### Validation des correctifs et tests sûrs

| Vérification | Résultat |
|---|---|
| Banc de correctifs Java + Python (`3 CWE × 2 langages`) | **6 / 6 (100 %)** validés statiquement |
| Tests labo avant correction (`lab_project/vulnerable_app.py`) | **1 / 4** (`FAIL`, failles confirmées en 606 ms) |
| Tests labo après correction (`lab_project/safe_app.py`) | **4 / 4** (`PASS`, failles bloquées en 550 ms) |
| Tests unitaires et d'intégration moteur (`tests/test_securecode_engine.py`) | **8 / 8** (`PASS` en 3,77 s) |

<p align="center">
  <img src="reports_assets/dataset_distribution.png" width="56%" alt="Distribution des datasets" />
  <img src="reports_assets/remediation_validation.png" width="41%" alt="Validation des correctifs" />
</p>

---

## API REST (FastAPI)

| Méthode | Route | Description |
|---|---|---|
| `GET` | `/health` | Statut de l'API, modèle ML chargé, disponibilité Ollama et CWE supportées |
| `POST` | `/analyze` | Analyse d'un extrait (`code`, `file_name`, `language`, `use_ollama`) + journalisation |
| `POST` | `/run-lab-tests` | Exécution sûre de `pytest` (`target_mode`: `"vulnerable"` ou `"safe"`) |
| `GET` | `/metrics` | Retourne le fichier `reports_assets/metrics_summary.json` |
| `GET` | `/audit-logs?limit=50` | Consulte les derniers événements du journal d'audit (1 à 500) |

---

## Tests automatisés

```bash
# Tests unitaires et d'intégration du moteur
pytest tests/test_securecode_engine.py -v

# Tests de sécurité sur la version corrigée (attendu : 4/4 PASS)
SECURECODE_LAB_MODE=safe pytest tests/test_lab_security.py -v

# Tests de sécurité sur la version vulnérable (attendu : FAIL pour prouver les failles)
SECURECODE_LAB_MODE=vulnerable pytest tests/test_lab_security.py -v
```

---

## Limites assumées

- Périmètre volontairement restreint à **3 classes** (`CWE-78`, `CWE-79`, `CWE-89`) et à des extraits Java/Python de laboratoire.
- Le classificateur ML est entraîné sur des corpus **Java** ; sur du code **Python**, la baseline SAST assure la détection.
- Sensibilité au changement de domaine (*domain shift*) documentée dans l'évaluation cross-dataset.
- Les règles SAST sont locales et ne remplacent pas une analyse interprocédurale complète de flot de données (*taint analysis*).
- Les tests dynamiques automatisés portent sur le mini-projet Python ; les correctifs Java sont validés statiquement (structure + re-scan SAST).
- **Cet outil est une aide à la revue de code et ne remplace pas un audit de sécurité complet.**
