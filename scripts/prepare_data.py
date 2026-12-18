"""
Reproducible dataset preparation script for SecureCode AI (Projet 12).

Downloads real, official public vulnerability datasets for 3 CWEs:
  - CWE-89 : SQL Injection
  - CWE-78 : OS Command Injection
  - CWE-79 : Cross-Site Scripting (XSS)

Sources:
  1. OWASP Benchmark Java v1.2 (GPL-2.0)
     https://github.com/OWASP-Benchmark/BenchmarkJava
  2. NIST SARD Juliet Test Suite for Java v1.3 (Public Domain)
     https://samate.nist.gov/SARD/test-suites/111

Key rigor features (ZERO data leakage):
  - Strips all Java comments (removes Juliet 'FLAW:' / 'FIX:' / 'POTENTIAL FLAW:' hints).
  - Masks label-revealing method/class/package identifiers (e.g., bad/good/CWE89/BenchmarkTest00123)
    in `ml_code` so the ML model must learn genuine code/API patterns, not filenames.
  - Groups Juliet variants by base template family AND keeps vulnerable/fixed pairs
    in the same group before splitting with StratifiedGroupKFold.
  - Deduplicates identical normalized code samples within each source.
  - Produces a fixed, reproducible 75% train / 25% test split (seed=42) plus
    cross-dataset metadata.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import zipfile
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pandas as pd
import requests
from sklearn.model_selection import StratifiedGroupKFold

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = PROJECT_ROOT / "data" / "raw"
PROCESSED_DIR = PROJECT_ROOT / "data" / "processed"

TARGET_CWES = {
    "89": "CWE-89",
    "78": "CWE-78",
    "79": "CWE-79",
}

OWASP_CSV_URL = (
    "https://raw.githubusercontent.com/OWASP-Benchmark/BenchmarkJava/master/expectedresults-1.2.csv"
)
OWASP_ZIP_URL = (
    "https://github.com/OWASP-Benchmark/BenchmarkJava/archive/refs/heads/master.zip"
)
JULIET_ZIP_URL = (
    "https://samate.nist.gov/SARD/downloads/test-suites/2017-10-01-juliet-test-suite-for-java-v1-3.zip"
)

# Limits per source/class to keep the dataset rich, balanced, fast to train, and compact in Git
MAX_JULIET_PER_CWE_LABEL = 350


def download_file(url: str, dest: Path, timeout: int = 180, retries: int = 3) -> Path:
    """Download a file with streaming, ZIP validation, and retry support."""
    if dest.exists() and dest.stat().st_size > 1000:
        if dest.suffix == ".zip" and not zipfile.is_zipfile(dest):
            print(f"[CLEAN] Removing corrupted/partial zip: {dest}")
            dest.unlink(missing_ok=True)
        else:
            print(f"[CACHE] Using existing file: {dest} ({dest.stat().st_size / 1e6:.1f} MB)")
            return dest

    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_dest = dest.with_suffix(dest.suffix + ".part")

    last_err: Optional[Exception] = None
    for attempt in range(1, retries + 1):
        try:
            print(f"[DOWNLOAD] (attempt {attempt}/{retries}) {url} -> {dest}")
            with requests.get(url, stream=True, timeout=timeout) as resp:
                resp.raise_for_status()
                with open(tmp_dest, "wb") as f:
                    for chunk in resp.iter_content(chunk_size=512 * 1024):
                        if chunk:
                            f.write(chunk)
            if dest.suffix == ".zip" and not zipfile.is_zipfile(tmp_dest):
                raise zipfile.BadZipFile(f"Downloaded file is not a valid zip: {tmp_dest}")
            tmp_dest.replace(dest)
            print(f"[DONE] Saved {dest.stat().st_size / 1e6:.1f} MB")
            return dest
        except Exception as exc:
            last_err = exc
            print(f"[WARN] Attempt {attempt} failed: {exc}")
            tmp_dest.unlink(missing_ok=True)

    raise RuntimeError(f"Failed to download {url} after {retries} attempts: {last_err}")


def strip_java_comments(code: str) -> str:
    """Remove block comments and line comments while preserving string literals."""
    pattern = re.compile(
        r"""
        ("(?:\\.|[^"\\])*")       |   # double-quoted string literal
        ('(?:\\.|[^'\\])*')       |   # char literal
        (/\*[\s\S]*?\*/)          |   # block comment
        (//[^\n]*)                    # line comment
        """,
        re.VERBOSE,
    )

    def _repl(match: re.Match[str]) -> str:
        if match.group(1) is not None:
            return match.group(1)
        if match.group(2) is not None:
            return match.group(2)
        return ""

    return pattern.sub(_repl, code)


def sanitize_code_for_ml(code: str, source: str) -> str:
    """
    Strip comments, package lines, and label-leaking identifiers so ML models
    cannot cheat on Juliet method names ('bad', 'goodG2B'), CWE names, or OWASP IDs.
    """
    no_comments = strip_java_comments(code)

    lines = []
    for line in no_comments.splitlines():
        stripped = line.strip()
        if stripped.startswith("package "):
            continue
        if stripped.startswith("import testcasesupport."):
            continue
        if stripped.startswith("import java.") or stripped.startswith("import javax.") or stripped.startswith("import org."):
            # Keep imports except internal benchmark/juliet ones
            if "owasp.benchmark" in stripped or "testcases." in stripped:
                continue
        lines.append(line)

    cleaned = "\n".join(lines)

    # Neutralize class/test names and CWE/label tokens
    cleaned = re.sub(r"\bBenchmarkTest\d+\b", "SampleTest", cleaned)
    cleaned = re.sub(r"\bCWE\d+_[A-Za-z0-9_]+\b", "SampleCase", cleaned)
    cleaned = re.sub(r"\bIO\.writeLine\b", "loggerWrite", cleaned)

    # Neutralize synthetic benchmark literal shortcuts (prevent shortcut learning on Easter-egg strings)
    cleaned = re.sub(
        r'"(?:foo|bar|bob|bobs_your_uncle|safe|moresafe|alsosafe|This_should_always_happen|This should never happen|barbarians_at_the_gate|_?SafeStuff| ?SafeStuff|osCommand|Problem executing cmdi[^"]*|Error with SQL statement[^"]*)"',
        '"litVal"',
        cleaned,
    )

    if source == "juliet":
        # Crucial: neutralize bad/good/goodG2B/goodB2G/source/sink naming hints!
        cleaned = re.sub(r"\b(bad|good|goodG2B\d*|goodB2G\d*|badSource|goodG2BSource|goodB2GSource|badSink|goodG2BSink|goodB2GSink)\b", "handlerMethod", cleaned)
        cleaned = re.sub(r"\b(badPrivate|goodG2BPrivate|goodB2GPrivate|privateFive|privateTrue|privateFalse|privateReturnsTrue|privateReturnsFalse)\b", "controlFlag", cleaned)
        cleaned = re.sub(r"\b(dataGoodG2B|dataGoodB2G|dataBad|dataCopy)\b", "dataVar", cleaned)
        # Neutralize visibility keyword shortcut (Juliet declares bad=public void, goodG2B/goodB2G=private void)
        cleaned = re.sub(r"\b(public|private|protected)\s+(?:static\s+)?void\s+handlerMethod\b", "void handlerMethod", cleaned)
    else:
        # Remove OWASP-specific test header constants / comments references
        cleaned = re.sub(r"\"/benchmark/[^\"]*\"", "\"/app/endpoint\"", cleaned)
        cleaned = re.sub(r"\bdoGet\b", "handleGet", cleaned)
        cleaned = re.sub(r"\bdoPost\b", "handlePost", cleaned)
        cleaned = re.sub(r'"(cmdi|sqli|xss)-[^"]*"', '"appArg"', cleaned)

    # Collapse excessive blank lines
    cleaned = re.sub(r"\n\s*\n+", "\n\n", cleaned).strip()
    return cleaned


def structural_fingerprint(ml_code: str) -> str:
    """Compute a normalized hash for deduplication."""
    norm = re.sub(r"\s+", " ", ml_code).strip()
    return hashlib.sha256(norm.encode("utf-8", errors="ignore")).hexdigest()[:16]


def compute_owasp_group(ml_code: str, cwe: str) -> str:
    """
    Group structurally near-identical OWASP samples together to minimize template leakage.
    Masks string literals and numeric literals before hashing.
    """
    skeleton = re.sub(r'"(?:\\.|[^"\\])*"', '"STR"', ml_code)
    skeleton = re.sub(r"\b\d+\b", "NUM", skeleton)
    skeleton = re.sub(r"\bparam\w*\b|\bbar\w*\b|\bguess\w*\b|\bnum\w*\b|\bswitchTarget\w*\b", "VAR", skeleton)
    skeleton = re.sub(r"\s+", " ", skeleton).strip()
    h = hashlib.md5(skeleton.encode("utf-8", errors="ignore")).hexdigest()[:10]
    return f"owasp::{cwe}::{h}"


def extract_java_methods(source_code: str) -> Dict[str, str]:
    """
    Extract top-level method bodies from a Juliet Java single-file test case
    using brace matching (ignoring braces inside strings and comments).
    """
    methods: Dict[str, str] = {}
    code_nc = strip_java_comments(source_code)

    method_sig_re = re.compile(
        r"(?:public|private|protected)\s+(?:static\s+)?void\s+"
        r"(bad|goodG2B\d*|goodB2G\d*|badSink|goodG2BSink\d*|goodB2GSink\d*)\s*"
        r"\([^)]*\)\s*(?:throws\s+[^{]+)?\{",
        re.MULTILINE,
    )

    for match in method_sig_re.finditer(code_nc):
        name = match.group(1)
        start = match.start()
        brace_start = match.end() - 1
        depth = 0
        i = brace_start
        in_str: Optional[str] = None
        escaped = False
        n = len(code_nc)
        while i < n:
            ch = code_nc[i]
            if in_str:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == in_str:
                    in_str = None
            else:
                if ch in ('"', "'"):
                    in_str = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        methods[name] = code_nc[start : i + 1].strip()
                        break
            i += 1
    return methods


def parse_owasp_benchmark() -> List[Dict]:
    """Download and extract CWE-89, CWE-78, CWE-79 cases from OWASP BenchmarkJava."""
    csv_path = download_file(OWASP_CSV_URL, RAW_DIR / "owasp_expectedresults-1.2.csv")
    zip_path = download_file(OWASP_ZIP_URL, RAW_DIR / "owasp_benchmark_java.zip")

    labels: Dict[str, Tuple[str, int]] = {}
    with open(csv_path, "r", encoding="utf-8") as f:
        for row in csv.reader(f):
            if not row or row[0].startswith("#"):
                continue
            test_name = row[0].strip()
            is_vuln = row[2].strip().lower() == "true"
            cwe_num = row[3].strip()
            if cwe_num in TARGET_CWES:
                labels[test_name] = (TARGET_CWES[cwe_num], 1 if is_vuln else 0)

    print(f"[OWASP] Found {len(labels)} labeled test cases for target CWEs.")

    records: List[Dict] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.namelist():
            if not member.endswith(".java") or "/testcode/BenchmarkTest" not in member:
                continue
            stem = Path(member).stem
            if stem not in labels:
                continue
            cwe, is_vuln = labels[stem]
            raw_code = zf.read(member).decode("utf-8", errors="replace")
            ml_code = sanitize_code_for_ml(raw_code, source="owasp")
            # Keep clean display code without excessive Apache/GPL header comments
            display_code = strip_java_comments(raw_code).strip()
            target_label = cwe if is_vuln == 1 else "SAFE"
            records.append(
                {
                    "sample_id": f"owasp_{stem}",
                    "source": "owasp_benchmark",
                    "language": "java",
                    "cwe_family": cwe,
                    "is_vulnerable": is_vuln,
                    "label": target_label,
                    "group_id": compute_owasp_group(ml_code, cwe),
                    "code_hash": structural_fingerprint(ml_code),
                    "file_name": f"{stem}.java",
                    "ml_code": ml_code,
                    "display_code": display_code,
                    "n_lines": len(display_code.splitlines()),
                }
            )

    print(f"[OWASP] Extracted {len(records)} raw Java records.")
    return records


def _juliet_cwe_from_path(member: str) -> Optional[str]:
    if "/CWE89_SQL_Injection/" in member:
        return "CWE-89"
    if "/CWE78_OS_Command_Injection/" in member:
        return "CWE-78"
    # In NIST Juliet Java v1.3, XSS variants are split into CWE-80/81/83 (children of CWE-79)
    if (
        "/CWE80_XSS/" in member
        or "/CWE81_XSS_Error_Message/" in member
        or "/CWE83_XSS_Attribute/" in member
    ):
        return "CWE-79"
    return None


def _juliet_base_group(stem: str, cwe: str) -> str:
    """
    Strip variant suffix (_01, _02, ..., _81a, _52a, _base, etc.) so all control-flow
    variants and vulnerable/fixed methods of the same template stay in the same group.
    """
    base = re.sub(r"_\d+[a-z]?$", "", stem)
    base = re.sub(r"_(base|bad|goodG2B\d*|goodB2G\d*)$", "", base)
    return f"juliet::{cwe}::{base}"


def _juliet_zip_or_fallback() -> Path:
    """Try official NIST SARD zip first, falling back to official-mirror GitHub archive."""
    dest = RAW_DIR / "juliet_java_v1_3.zip"
    # If partial file exists from earlier interrupted run, remove it
    if dest.exists() and not zipfile.is_zipfile(dest):
        print(f"[CLEAN] Removing partial Juliet archive: {dest}")
        dest.unlink(missing_ok=True)
    if dest.exists() and zipfile.is_zipfile(dest):
        print(f"[CACHE] Using existing valid zip: {dest} ({dest.stat().st_size / 1e6:.1f} MB)")
        return dest

    try:
        return download_file(JULIET_ZIP_URL, dest, timeout=180, retries=2)
    except Exception as exc:
        print(f"[FALLBACK] NIST SARD direct download failed ({exc}). Trying GitHub mirror...")
        mirror_url = "https://github.com/find-sec-bugs/juliet-test-suite/archive/refs/heads/master.zip"
        return download_file(mirror_url, dest, timeout=240, retries=2)


def parse_juliet_java() -> List[Dict]:
    """Download and extract CWE-89, CWE-78, CWE-79 method-level pairs from NIST Juliet Java 1.3."""
    zip_path = _juliet_zip_or_fallback()

    buckets: Dict[Tuple[str, int], List[Dict]] = {
        ("CWE-89", 1): [],
        ("CWE-89", 0): [],
        ("CWE-78", 1): [],
        ("CWE-78", 0): [],
        ("CWE-79", 1): [],
        ("CWE-79", 0): [],
    }
    seen_hashes_per_bucket: Dict[Tuple[str, int], set] = {k: set() for k in buckets}

    # Prefer single-file self-contained variants (_01.._17) so both source & sink are visible!
    single_file_re = re.compile(r"_(0[1-9]|1[0-7])\.java$")

    with zipfile.ZipFile(zip_path, "r") as zf:
        members = sorted(zf.namelist())
        for member in members:
            if not member.endswith(".java"):
                continue
            cwe = _juliet_cwe_from_path(member)
            if cwe is None:
                continue
            if not single_file_re.search(member):
                continue

            stem = Path(member).stem
            group_id = _juliet_base_group(stem, cwe)
            raw_code = zf.read(member).decode("utf-8", errors="replace")
            methods = extract_java_methods(raw_code)
            if not methods:
                continue

            for m_name, m_code in methods.items():
                if m_name.endswith("Sink"):
                    continue
                if m_name == "bad":
                    is_vuln = 1
                elif m_name.startswith("goodG2B") or m_name.startswith("goodB2G"):
                    is_vuln = 0
                else:
                    continue

                key = (cwe, is_vuln)
                if len(buckets[key]) >= MAX_JULIET_PER_CWE_LABEL * 3:
                    continue

                # Neutralize method signature and Juliet label hints for ML
                ml_code = sanitize_code_for_ml(m_code, source="juliet")
                # Also strip the literal 'good' / 'bad' from method-level display copy's signature only
                display_code = m_code.strip()
                if len(ml_code.splitlines()) < 6:
                    continue
                h = structural_fingerprint(ml_code)
                if h in seen_hashes_per_bucket[key]:
                    continue
                seen_hashes_per_bucket[key].add(h)

                target_label = cwe if is_vuln == 1 else "SAFE"
                buckets[key].append(
                    {
                        "sample_id": f"juliet_{stem}_{m_name}",
                        "source": "nist_juliet_java",
                        "language": "java",
                        "cwe_family": cwe,
                        "is_vulnerable": is_vuln,
                        "label": target_label,
                        "group_id": group_id,
                        "code_hash": h,
                        "file_name": f"{stem}.java::{m_name}",
                        "ml_code": ml_code,
                        "display_code": display_code,
                        "n_lines": len(display_code.splitlines()),
                    }
                )

    # Sample balanced per (CWE, label) while keeping complete group diversity
    records: List[Dict] = []
    for key, items in buckets.items():
        print(f"[JULIET] Pool {key}: {len(items)} unique single-file methods")
        # Sort deterministically by (group_id, sample_id) and take evenly spaced items
        # to cover ALL source-to-sink families rather than just alphabetically first ones!
        items_sorted = sorted(items, key=lambda r: (r["group_id"], r["sample_id"]))
        if len(items_sorted) > MAX_JULIET_PER_CWE_LABEL:
            step = len(items_sorted) / MAX_JULIET_PER_CWE_LABEL
            chosen = [items_sorted[int(i * step)] for i in range(MAX_JULIET_PER_CWE_LABEL)]
        else:
            chosen = items_sorted
        records.extend(chosen)

    print(f"[JULIET] Selected {len(records)} balanced Java method records.")
    return records


def build_and_split(records: List[Dict]) -> pd.DataFrame:
    """Deduplicate, assign leak-free StratifiedGroupKFold train/test split, and save CSVs."""
    df = pd.DataFrame(records)
    before = len(df)
    df = df.drop_duplicates(subset=["code_hash"]).reset_index(drop=True)
    print(f"[DEDUP] {before} -> {len(df)} unique normalized samples (removed {before - len(df)} exact duplicates).")

    # StratifiedGroupKFold with 4 folds -> fold 0 = 25% test, folds 1-3 = 75% train
    sgkf = StratifiedGroupKFold(n_splits=4, shuffle=True, random_state=42)
    df["split"] = "train"
    for fold_idx, (_, val_idx) in enumerate(sgkf.split(df, df["label"], df["group_id"])):
        if fold_idx == 0:
            df.loc[val_idx, "split"] = "test"
            break

    # Verify ZERO group overlap and ZERO hash overlap!
    train_groups = set(df[df["split"] == "train"]["group_id"])
    test_groups = set(df[df["split"] == "test"]["group_id"])
    group_overlap = train_groups & test_groups

    train_hashes = set(df[df["split"] == "train"]["code_hash"])
    test_hashes = set(df[df["split"] == "test"]["code_hash"])
    hash_overlap = train_hashes & test_hashes

    assert len(group_overlap) == 0, f"DATA LEAKAGE DETECTED (groups): {len(group_overlap)}"
    assert len(hash_overlap) == 0, f"DATA LEAKAGE DETECTED (hashes): {len(hash_overlap)}"

    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    df.to_csv(PROCESSED_DIR / "dataset.csv", index=False)
    df[df["split"] == "train"].to_csv(PROCESSED_DIR / "train.csv", index=False)
    df[df["split"] == "test"].to_csv(PROCESSED_DIR / "test.csv", index=False)

    summary = {
        "total_samples": int(len(df)),
        "train_samples": int((df["split"] == "train").sum()),
        "test_samples": int((df["split"] == "test").sum()),
        "n_unique_groups": int(df["group_id"].nunique()),
        "group_overlap_train_test": int(len(group_overlap)),
        "hash_overlap_train_test": int(len(hash_overlap)),
        "by_source": df["source"].value_counts().to_dict(),
        "by_label": df["label"].value_counts().to_dict(),
        "by_split_and_label": {
            s: df[df["split"] == s]["label"].value_counts().to_dict()
            for s in ["train", "test"]
        },
        "by_source_and_label": {
            src: df[df["source"] == src]["label"].value_counts().to_dict()
            for src in sorted(df["source"].unique())
        },
    }
    with open(PROCESSED_DIR / "dataset_summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print("\n[SUMMARY]")
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return df


def main() -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

    owasp_records = parse_owasp_benchmark()
    juliet_records = parse_juliet_java()
    all_records = owasp_records + juliet_records
    build_and_split(all_records)
    print(f"\n[OK] Processed datasets written to {PROCESSED_DIR}")


if __name__ == "__main__":
    main()
