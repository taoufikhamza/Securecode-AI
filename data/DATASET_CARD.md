# Dataset Card — SecureCode AI (Projet 12)

## 1. Sources officielles et licences

| Source | Version | Lien officiel | Licence / Conditions d'utilisation | Rôle |
|---|---|---|---|---|
| **OWASP Benchmark Java** | v1.2 (`master`) | https://github.com/OWASP-Benchmark/BenchmarkJava | GPL-2.0 | Cas Java servlet annotés vulnérables et sains (`expectedresults-1.2.csv`) |
| **NIST SARD — Juliet Test Suite for Java** | v1.3 (`2017-10-01`) | https://samate.nist.gov/SARD/test-suites/111 | Domaine public (U.S. Government / NIST) | Méthodes Java appariées vulnérables (`bad`) / corrigées (`goodG2B`, `goodB2G`) |

> **Mapping CWE documenté :** dans NIST Juliet Java v1.3, les variantes XSS sont classées dans les sous-faiblesses MITRE `CWE-80` (Basic XSS), `CWE-81` (XSS in Error Message) et `CWE-83` (XSS in Attribute). Elles sont regroupées sous leur catégorie parente **`CWE-79`** pour correspondre à la taxonomie OWASP Benchmark.

## 2. Classes cibles (3 CWE + SAFE)

- **`SAFE`** (`1 095` échantillons — 41,4 %) : implémentations corrigées ou protégées (non vulnérables)
- **`CWE-89`** (`622` échantillons — 23,5 %) : SQL Injection
- **`CWE-79`** (`596` échantillons — 22,5 %) : Cross-Site Scripting (XSS)
- **`CWE-78`** (`330` échantillons — 12,5 %) : OS Command Injection

**Total unique après déduplication :** `2 643` échantillons (`1 434` Juliet Java + `1 209` OWASP Benchmark).

## 3. Schéma des fichiers traités (`data/processed/*.csv`)

| Colonne | Type | Description |
|---|---|---|
| `sample_id` | string | Identifiant unique (`owasp_BenchmarkTestXXXXX` ou `juliet_<stem>_<method>`) |
| `source` | string | `owasp_benchmark` ou `nist_juliet_java` |
| `language` | string | `java` |
| `cwe_family` | string | Famille CWE d'origine (`CWE-78`, `CWE-79`, `CWE-89`) |
| `is_vulnerable` | int | `1` = vulnérable, `0` = sain / corrigé |
| `label` | string | Classe cible finale (`SAFE`, `CWE-78`, `CWE-79`, `CWE-89`) |
| `group_id` | string | Identifiant de famille/squelette utilisé pour empêcher le data leakage |
| `code_hash` | string | Empreinte SHA-256 tronquée du code normalisé (`ml_code`) |
| `file_name` | string | Nom de fichier / méthode d'origine |
| `ml_code` | string | Code nettoyé pour l'entraînement ML (commentaires et identifiants révélateurs neutralisés) |
| `display_code` | string | Code source conservé pour l'analyse SAST et la revue humaine |
| `n_lines` | int | Nombre de lignes de `display_code` |
| `split` | string | `train` (`1 982` — 75 %) ou `test` (`661` — 25 %) |

## 4. Prévention du Data Leakage et méthode de partition

1. **Suppression des commentaires** (`/* ... */`, `// ...`) : élimine les marqueurs `FLAW:`, `FIX:`, `POTENTIAL FLAW:` présents dans Juliet Java.
2. **Neutralisation des identifiants révélateurs** dans `ml_code` : `bad`, `good`, `goodG2B`, `goodB2G`, `CWE89_*`, `BenchmarkTest*`, `privateFive`, etc. sont remplacés par des tokens neutres (`handlerMethod`, `SampleCase`, `SampleTest`, `controlFlag`).
3. **Déduplication exacte** sur `code_hash` (code normalisé).
4. **Partition `StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=42)`** sur `group_id` :
   - Toutes les variantes de contrôle de flux (`_01`..`_17`) et les paires vulnérable/corrigée d'un même modèle Juliet partagent le même `group_id`.
   - Les squelettes structurels OWASP (littéraux masqués) sont également regroupés.
   - **Vérification automatique :** `group_overlap_train_test = 0` et `hash_overlap_train_test = 0`.

## 5. Reproduction

```bash
py scripts/prepare_data.py
```

Les fichiers bruts (`data/raw/*.zip`) sont exclus de Git pour garder le dépôt léger, et automatiquement retéléchargés par le script reproductible.
