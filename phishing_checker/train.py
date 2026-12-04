"""Train, evaluate, and register phishing URL classification models."""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import joblib
from sklearn.decomposition import TruncatedSVD
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import FunctionTransformer, StandardScaler
from sqlalchemy import select, update

from phishing_checker.config import ARTIFACTS_DIR, DEFAULT_MODEL_PATH, PHISHING_THRESHOLD
from phishing_checker.db import get_session, init_db
from phishing_checker.features import LexicalFeatureExtractor
from phishing_checker.models import ModelVersion, URLRecord

BUNDLED_MODEL_METRICS = {
    "accuracy": 0.9924,
    "precision": 0.9963,
    "recall": 0.9855,
    "f1": 0.9909,
    "roc_auc": 0.9985,
    "pr_auc": 0.9987,
    "threshold": 0.65,
    "confusion_matrix": {
        "labels": ["benign", "phishing"],
        "matrix": [[27495, 74], [290, 19738]],
    },
    "train_size": 190388,
    "test_size": 47597,
    "phishing_count": 100139,
    "benign_count": 137846,
}


def _to_dense(matrix):
    return matrix.toarray() if hasattr(matrix, "toarray") else matrix


def build_pipeline() -> Pipeline:
    """Create a HistGradientBoostingClassifier pipeline over lexical/brand/TLD + SVD char n-grams."""
    features = FeatureUnion(
        transformer_list=[
            (
                "lexical",
                Pipeline(
                    steps=[
                        ("extract", LexicalFeatureExtractor()),
                        ("scale", StandardScaler()),
                    ]
                ),
            ),
            (
                "char_svd",
                Pipeline(
                    steps=[
                        (
                            "tfidf",
                            TfidfVectorizer(
                                analyzer="char",
                                ngram_range=(3, 5),
                                max_features=8000,
                                sublinear_tf=True,
                            ),
                        ),
                        ("svd", TruncatedSVD(n_components=24, random_state=42)),
                    ]
                ),
            ),
        ]
    )
    return Pipeline(
        steps=[
            ("features", features),
            ("to_dense", FunctionTransformer(_to_dense, accept_sparse=True)),
            (
                "clf",
                HistGradientBoostingClassifier(
                    max_iter=150,
                    max_depth=8,
                    learning_rate=0.08,
                    class_weight="balanced",
                    random_state=42,
                ),
            ),
        ]
    )


def train_and_register(
    version_prefix: str = "v1.0.0",
    activate: bool = True,
    artifact_filename: Optional[str] = None,
) -> dict:
    """Load labeled URLs from DB, train model, evaluate on held-out test set, save & register."""
    init_db()
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

    with get_session() as session:
        rows = session.execute(
            select(URLRecord.normalized_url, URLRecord.label).where(URLRecord.label.in_(["phishing", "benign"]))
        ).all()

    if len(rows) < 20:
        raise RuntimeError(f"Not enough labeled URLs to train (found {len(rows)}). Collect or import data first.")

    urls = [r[0] for r in rows]
    labels = [1 if r[1] == "phishing" else 0 for r in rows]

    X_train, X_test, y_train, y_test = train_test_split(
        urls, labels, test_size=0.2, stratify=labels, random_state=42
    )

    pipeline = build_pipeline()
    pipeline.fit(X_train, y_train)

    y_prob = pipeline.predict_proba(X_test)[:, 1]
    y_pred = [1 if p >= PHISHING_THRESHOLD else 0 for p in y_prob]

    metrics = {
        "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
        "pr_auc": round(float(average_precision_score(y_test, y_prob)), 4),
        "threshold": PHISHING_THRESHOLD,
        "confusion_matrix": {
            "labels": ["benign", "phishing"],
            "matrix": confusion_matrix(y_test, y_pred, labels=[0, 1]).tolist(),
        },
        "train_size": len(X_train),
        "test_size": len(X_test),
        "phishing_count": sum(labels),
        "benign_count": len(labels) - sum(labels),
    }

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    version = version_prefix if artifact_filename else f"{version_prefix}-{timestamp}"
    out_name = artifact_filename or f"{version}.joblib"
    artifact_path = ARTIFACTS_DIR / out_name
    joblib.dump(pipeline, artifact_path)

    with get_session() as session:
        if activate:
            session.execute(update(ModelVersion).values(is_active=False))
        existing = session.scalar(select(ModelVersion).where(ModelVersion.version == version))
        if existing:
            existing.artifact_path = str(artifact_path)
            existing.metrics_json = json.dumps(metrics)
            existing.is_active = activate
        else:
            session.add(
                ModelVersion(
                    version=version,
                    algorithm="HistGradientBoosting+LexicalBrandTLD21+CharSVD24",
                    artifact_path=str(artifact_path),
                    metrics_json=json.dumps(metrics),
                    is_active=activate,
                )
            )

    return {
        "version": version,
        "artifact_path": str(artifact_path),
        "is_active": activate,
        "metrics": metrics,
    }


def activate_model(version: str) -> dict:
    """Activate a previously registered model version."""
    init_db()
    with get_session() as session:
        target = session.scalar(select(ModelVersion).where(ModelVersion.version == version))
        if target is None:
            raise ValueError(f"Model version '{version}' not found.")
        if not Path(target.artifact_path).exists():
            raise FileNotFoundError(f"Model artifact missing at {target.artifact_path}")
        session.execute(update(ModelVersion).values(is_active=False))
        target.is_active = True
        return {
            "version": target.version,
            "algorithm": target.algorithm,
            "artifact_path": target.artifact_path,
            "is_active": True,
        }


def ensure_default_model() -> None:
    """Register the bundled default model on a fresh install if no active model exists."""
    init_db()
    with get_session() as session:
        active = session.scalar(select(ModelVersion).where(ModelVersion.is_active.is_(True)))
        if active is not None and Path(active.artifact_path).exists():
            if active.version == "v1.0.0" and Path(active.artifact_path).resolve() == DEFAULT_MODEL_PATH.resolve():
                active.metrics_json = json.dumps(BUNDLED_MODEL_METRICS)
            return
        if DEFAULT_MODEL_PATH.exists():
            existing = session.scalar(select(ModelVersion).where(ModelVersion.version == "v1.0.0"))
            if existing is None:
                session.add(
                    ModelVersion(
                        version="v1.0.0",
                        algorithm="HistGradientBoosting+LexicalBrandTLD21+CharSVD24",
                        artifact_path=str(DEFAULT_MODEL_PATH),
                        metrics_json=json.dumps(BUNDLED_MODEL_METRICS),
                        is_active=True,
                    )
                )
            else:
                existing.artifact_path = str(DEFAULT_MODEL_PATH)
                existing.metrics_json = json.dumps(BUNDLED_MODEL_METRICS)
                existing.is_active = True
