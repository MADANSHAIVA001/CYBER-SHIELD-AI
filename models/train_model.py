"""Train the two NLP classifiers used by CyberShield AI.

  1. message_model.joblib  - binary: legitimate vs phishing/scam
  2. category_model.joblib - multi-class: legitimate / phishing /
                             digital_arrest / prize_job_scam

Pipeline: clean_text -> TF-IDF (1-2 grams) -> Logistic Regression.

Run from the project folder:   python models/train_model.py
"""
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:          # lets `python models/train_model.py` import `models.*`
    sys.path.insert(0, str(ROOT))

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline

from models.text_utils import clean_text

MODEL_DIR = ROOT / "models"
DATASET = MODEL_DIR / "dataset.csv"
BINARY_PATH = MODEL_DIR / "message_model.joblib"
CATEGORY_PATH = MODEL_DIR / "category_model.joblib"
METRICS_PATH = MODEL_DIR / "metrics.json"


def load_dataset():
    texts, categories = [], []
    with open(DATASET, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if row["text"].strip() and row["category"].strip():
                texts.append(row["text"].strip())
                categories.append(row["category"].strip())
    return np.array(texts), np.array(categories)


def build_pipeline():
    return Pipeline([
        ("tfidf", TfidfVectorizer(preprocessor=clean_text, ngram_range=(1, 2),
                                  sublinear_tf=True)),
        ("clf", LogisticRegression(max_iter=2000, C=5.0, class_weight="balanced")),
    ])


def evaluate_and_fit(X, y, save_path, name):
    """Hold-out test + 5-fold CV for honest metrics, then refit on all data."""
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.25, stratify=y, random_state=42)
    pipe = build_pipeline().fit(X_tr, y_tr)
    report = classification_report(y_te, pipe.predict(X_te), output_dict=True, zero_division=0)
    cv = cross_val_score(build_pipeline(), X, y, cv=StratifiedKFold(5, shuffle=True, random_state=42))

    print(f"\n=== {name} ===")
    print(classification_report(y_te, pipe.predict(X_te), zero_division=0))
    print(f"5-fold CV accuracy: {cv.mean():.3f} (+/- {cv.std():.3f})")

    final = build_pipeline().fit(X, y)
    joblib.dump(final, save_path)
    return {
        "test_accuracy": round(report["accuracy"], 3),
        "weighted_f1": round(report["weighted avg"]["f1-score"], 3),
        "cv_accuracy_mean": round(float(cv.mean()), 3),
        "cv_accuracy_std": round(float(cv.std()), 3),
    }


def train_and_save():
    X, categories = load_dataset()
    binary = np.where(categories == "legitimate", "legitimate", "phishing")
    metrics = {
        "samples": int(len(X)),
        "class_counts": {c: int((categories == c).sum()) for c in sorted(set(categories))},
        "binary": evaluate_and_fit(X, binary, BINARY_PATH, "Binary: legitimate vs phishing/scam"),
        "category": evaluate_and_fit(X, categories, CATEGORY_PATH, "Multi-class: scam category"),
    }
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(f"\nSaved models and metrics to {MODEL_DIR}")
    return metrics


if __name__ == "__main__":
    train_and_save()
