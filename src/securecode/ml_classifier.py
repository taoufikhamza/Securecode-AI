"""
ML CWE Classifier for SecureCode AI (Projet 12).

Uses code-aware TF-IDF (word + char_wb n-grams) combined with scikit-learn
classifiers trained strictly on the leak-free `train.csv` split:
  - LogisticRegression (balanced)
  - LinearSVC (calibrated for class probabilities)
  - RandomForestClassifier (balanced)

Also extracts top contributing tokens as explainable evidence for each prediction.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.svm import LinearSVC

from .schemas import CWE_LABELS, MLPrediction

DEFAULT_MODEL_PATH = Path(__file__).resolve().parent.parent.parent / "models" / "cwe_classifier.joblib"

# Code-aware token regex preserving identifiers, dotted API calls, SQL/HTML/shell symbols
CODE_TOKEN_PATTERN = r"[A-Za-z_][A-Za-z0-9_]*|[(){}\[\];,.+=<>!?%&|/\\:-]+"


def strip_comments_generic(code: str, language: str = "java") -> str:
    """Remove comments before ML feature extraction (keeps string literals)."""
    if language == "python":
        return re.sub(r"(?m)^\s*#.*$", "", code)
    pattern = re.compile(
        r'("(?:\\.|[^"\\])*")|(\'(?:\\.|[^\'\\])*\')|(/\*[\s\S]*?\*/)|(//[^\n]*)',
        re.VERBOSE,
    )
    return pattern.sub(lambda m: m.group(1) or m.group(2) or "", code)


def sanitize_for_inference(code: str, language: str = "java") -> str:
    """Mirror the training-time sanitization so inference matches training distribution."""
    cleaned = strip_comments_generic(code, language=language)
    lines = [
        ln
        for ln in cleaned.splitlines()
        if not ln.strip().startswith("package ")
        and not ln.strip().startswith("import testcasesupport.")
    ]
    cleaned = "\n".join(lines)
    cleaned = re.sub(r"\bBenchmarkTest\d+\b", "SampleTest", cleaned)
    cleaned = re.sub(r"\bCWE\d+_[A-Za-z0-9_]+\b", "SampleCase", cleaned)
    cleaned = re.sub(r"\bIO\.writeLine\b", "loggerWrite", cleaned)
    cleaned = re.sub(
        r"\b(bad|good|goodG2B\d*|goodB2G\d*|badSource|goodG2BSource|goodB2GSource|badSink|goodG2BSink|goodB2GSink)\b",
        "handlerMethod",
        cleaned,
    )
    cleaned = re.sub(
        r"\b(public|private|protected)\s+(?:static\s+)?void\s+handlerMethod\b",
        "void handlerMethod",
        cleaned,
    )
    cleaned = re.sub(
        r'"(?:foo|bar|bob|bobs_your_uncle|safe|moresafe|alsosafe|This_should_always_happen|This should never happen|barbarians_at_the_gate|_?SafeStuff| ?SafeStuff|osCommand|Problem executing cmdi[^"]*|Error with SQL statement[^"]*)"',
        '"litVal"',
        cleaned,
    )
    cleaned = re.sub(r'"(cmdi|sqli|xss)-[^"]*"', '"appArg"', cleaned)
    return re.sub(r"\n\s*\n+", "\n\n", cleaned).strip()


def build_feature_union() -> FeatureUnion:
    """Combine code token n-grams and character n-grams for robust vulnerability detection."""
    word_vec = TfidfVectorizer(
        token_pattern=CODE_TOKEN_PATTERN,
        lowercase=False,
        ngram_range=(1, 2),
        min_df=2,
        max_features=8000,
        sublinear_tf=True,
    )
    char_vec = TfidfVectorizer(
        analyzer="char_wb",
        lowercase=True,
        ngram_range=(3, 5),
        min_df=3,
        max_features=12000,
        sublinear_tf=True,
    )
    return FeatureUnion([("word", word_vec), ("char", char_vec)])


def build_candidate_pipelines(random_state: int = 42) -> Dict[str, Pipeline]:
    """Construct the candidate ML pipelines to compare against the SAST baseline."""
    return {
        "TF-IDF + LogisticRegression": Pipeline(
            [
                ("features", build_feature_union()),
                (
                    "clf",
                    LogisticRegression(
                        C=3.0,
                        max_iter=1500,
                        class_weight="balanced",
                        random_state=random_state,
                    ),
                ),
            ]
        ),
        "TF-IDF + LinearSVC (calibrated)": Pipeline(
            [
                ("features", build_feature_union()),
                (
                    "clf",
                    CalibratedClassifierCV(
                        estimator=LinearSVC(
                            C=1.0,
                            class_weight="balanced",
                            random_state=random_state,
                            max_iter=3000,
                        ),
                        cv=3,
                        method="sigmoid",
                    ),
                ),
            ]
        ),
        "TF-IDF + RandomForest": Pipeline(
            [
                ("features", build_feature_union()),
                (
                    "clf",
                    RandomForestClassifier(
                        n_estimators=250,
                        max_depth=30,
                        min_samples_leaf=2,
                        class_weight="balanced",
                        random_state=random_state,
                        n_jobs=-1,
                    ),
                ),
            ]
        ),
    }


def extract_top_tokens(
    pipeline: Pipeline,
    ml_code: str,
    predicted_label: str,
    top_k: int = 8,
) -> List[str]:
    """
    Extract the most influential word tokens supporting the predicted class.
    Works directly for LogisticRegression; falls back to TF-IDF salience for other models.
    """
    try:
        features: FeatureUnion = pipeline.named_steps["features"]
        clf = pipeline.named_steps["clf"]
        word_vec: TfidfVectorizer = features.transformer_list[0][1]
        X_word = word_vec.transform([ml_code])
        feature_names = np.array(word_vec.get_feature_names_out())
        nz_idx = X_word.nonzero()[1]
        if len(nz_idx) == 0:
            return []

        if isinstance(clf, LogisticRegression) and hasattr(clf, "coef_"):
            classes = list(clf.classes_)
            cls_idx = classes.index(predicted_label)
            word_coef = clf.coef_[cls_idx, : len(feature_names)]
            scores = X_word.toarray()[0, nz_idx] * word_coef[nz_idx]
            order = np.argsort(scores)[::-1]
            # Filter out tiny punctuation tokens unless informative
            tokens = [
                str(feature_names[nz_idx[i]])
                for i in order
                if scores[i] > 0 and re.search(r"[A-Za-z0-9]", str(feature_names[nz_idx[i]]))
            ]
            return tokens[:top_k]

        # Generic TF-IDF salience fallback
        weights = X_word.toarray()[0, nz_idx]
        order = np.argsort(weights)[::-1]
        tokens = [
            str(feature_names[nz_idx[i]])
            for i in order
            if re.search(r"[A-Za-z]{2,}", str(feature_names[nz_idx[i]]))
        ]
        return tokens[:top_k]
    except Exception:
        return []


class CWEClassifierService:
    """Wrapper around a trained scikit-learn Pipeline saved with joblib."""

    def __init__(self, model_path: Path = DEFAULT_MODEL_PATH) -> None:
        self.model_path = Path(model_path)
        self.pipeline: Optional[Pipeline] = None
        self.model_name: str = "not_loaded"
        self.classes: List[str] = list(CWE_LABELS)
        self.metadata: Dict[str, Any] = {}
        if self.model_path.exists():
            self.load(self.model_path)

    def load(self, path: Optional[Path] = None) -> None:
        target = Path(path) if path else self.model_path
        artifact = joblib.load(target)
        if isinstance(artifact, dict) and "pipeline" in artifact:
            self.pipeline = artifact["pipeline"]
            self.model_name = artifact.get("model_name", "unknown")
            self.classes = list(artifact.get("classes", CWE_LABELS))
            self.metadata = artifact.get("metadata", {})
        else:
            self.pipeline = artifact
            self.model_name = type(artifact).__name__
            self.classes = list(getattr(artifact, "classes_", CWE_LABELS))

    def save(
        self,
        pipeline: Pipeline,
        model_name: str,
        metadata: Optional[Dict[str, Any]] = None,
        path: Optional[Path] = None,
    ) -> Path:
        target = Path(path) if path else self.model_path
        target.parent.mkdir(parents=True, exist_ok=True)
        classes = list(pipeline.classes_) if hasattr(pipeline, "classes_") else list(CWE_LABELS)
        joblib.dump(
            {
                "pipeline": pipeline,
                "model_name": model_name,
                "classes": classes,
                "metadata": metadata or {},
            },
            target,
        )
        self.pipeline = pipeline
        self.model_name = model_name
        self.classes = classes
        self.metadata = metadata or {}
        return target

    @property
    def is_ready(self) -> bool:
        return self.pipeline is not None

    def predict(self, code: str, language: str = "java", already_sanitized: bool = False) -> MLPrediction:
        if self.pipeline is None:
            raise RuntimeError("ML model is not trained/loaded yet. Run the notebook or scripts/train_model.py.")
        ml_text = code if already_sanitized else sanitize_for_inference(code, language=language)
        pred_label = str(self.pipeline.predict([ml_text])[0])

        probs: Dict[str, float] = {lbl: 0.0 for lbl in self.classes}
        if hasattr(self.pipeline, "predict_proba"):
            raw_probs = self.pipeline.predict_proba([ml_text])[0]
            for cls, p in zip(self.pipeline.classes_, raw_probs):
                probs[str(cls)] = round(float(p), 4)
        else:
            probs[pred_label] = 1.0

        top_tokens = extract_top_tokens(self.pipeline, ml_text, pred_label, top_k=8)
        return MLPrediction(
            predicted_label=pred_label,
            probabilities=dict(sorted(probs.items(), key=lambda kv: kv[1], reverse=True)),
            top_evidence_tokens=top_tokens,
            model_name=self.model_name,
        )


def train_and_save_best(
    train_csv: Path,
    model_path: Path = DEFAULT_MODEL_PATH,
    random_state: int = 42,
) -> Tuple[str, Dict[str, Any]]:
    """Quick CLI helper to train the default best pipeline on train.csv only."""
    df_train = pd.read_csv(train_csv)
    pipelines = build_candidate_pipelines(random_state=random_state)
    name = "TF-IDF + LogisticRegression"
    pipe = pipelines[name]
    pipe.fit(df_train["ml_code"].fillna(""), df_train["label"])
    service = CWEClassifierService(model_path=model_path)
    meta = {
        "n_train": int(len(df_train)),
        "label_counts": df_train["label"].value_counts().to_dict(),
    }
    service.save(pipe, model_name=name, metadata=meta, path=model_path)
    return name, meta
