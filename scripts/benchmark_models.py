"""Benchmark 4 candidate classifiers on the full dataset and write results to test.txt."""

import sys
import time
from pathlib import Path

import numpy as np
from sklearn.decomposition import TruncatedSVD
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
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
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import FeatureUnion, Pipeline
from sklearn.preprocessing import StandardScaler
from sqlalchemy import select

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishing_checker.config import BASE_DIR
from phishing_checker.db import get_session, init_db
from phishing_checker.features import LexicalFeatureExtractor
from phishing_checker.models import URLRecord


def main() -> None:
    init_db()
    with get_session() as session:
        rows = session.execute(
            select(URLRecord.normalized_url, URLRecord.label).where(URLRecord.label.in_(["phishing", "benign"]))
        ).all()

    urls = [r[0] for r in rows]
    labels = np.array([1 if r[1] == "phishing" else 0 for r in rows])

    X_train_urls, X_test_urls, y_train, y_test = train_test_split(
        urls, labels, test_size=0.2, stratify=labels, random_state=42
    )

    featurizer = FeatureUnion(
        transformer_list=[
            (
                "lexical",
                Pipeline([("extract", LexicalFeatureExtractor()), ("scale", StandardScaler())]),
            ),
            (
                "char_svd",
                Pipeline(
                    [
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

    t0 = time.perf_counter()
    X_train = featurizer.fit_transform(X_train_urls)
    X_test = featurizer.transform(X_test_urls)
    if hasattr(X_train, "toarray"):
        X_train = X_train.toarray()
        X_test = X_test.toarray()
    feat_time = time.perf_counter() - t0

    candidates = [
        (
            "LogisticRegression",
            LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42),
        ),
        (
            "RandomForestClassifier",
            RandomForestClassifier(
                n_estimators=100,
                max_depth=16,
                class_weight="balanced",
                n_jobs=-1,
                random_state=42,
            ),
        ),
        (
            "HistGradientBoostingClassifier",
            HistGradientBoostingClassifier(
                max_iter=150,
                max_depth=8,
                learning_rate=0.08,
                class_weight="balanced",
                random_state=42,
            ),
        ),
        (
            "MLPClassifier (Neural Network)",
            MLPClassifier(
                hidden_layer_sizes=(64, 32),
                max_iter=25,
                early_stopping=True,
                random_state=42,
            ),
        ),
    ]

    results = []
    for name, clf in candidates:
        t_fit0 = time.perf_counter()
        clf.fit(X_train, y_train)
        fit_sec = time.perf_counter() - t_fit0

        t_pred0 = time.perf_counter()
        y_prob = clf.predict_proba(X_test)[:, 1]
        pred_ms = (time.perf_counter() - t_pred0) * 1000.0

        y_pred = (y_prob >= 0.5).astype(int)
        tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()
        fpr = fp / max(fp + tn, 1)

        results.append(
            {
                "name": name,
                "accuracy": accuracy_score(y_test, y_pred),
                "precision": precision_score(y_test, y_pred, zero_division=0),
                "recall": recall_score(y_test, y_pred, zero_division=0),
                "f1": f1_score(y_test, y_pred, zero_division=0),
                "roc_auc": roc_auc_score(y_test, y_prob),
                "pr_auc": average_precision_score(y_test, y_prob),
                "fpr": fpr,
                "fit_sec": fit_sec,
                "pred_ms_per_1k": pred_ms / (len(y_test) / 1000.0),
            }
        )

    results.sort(key=lambda r: (r["pr_auc"], r["f1"]), reverse=True)

    lines = [
        "PHISHING URL CLASSIFIER — MODEL BENCHMARK REPORT",
        "=" * 78,
        f"Total labeled URLs : {len(urls):,}",
        f"Train / Test split : {len(X_train_urls):,} / {len(X_test_urls):,} (80/20 stratified, random_state=42)",
        f"Class distribution : {int(labels.sum()):,} phishing / {int((1 - labels).sum()):,} benign",
        f"Features           : 45 total (21 lexical/brand/TLD + 24 char n-gram SVD)",
        f"Feature extraction : {feat_time:.2f}s",
        "",
        f"{'Model':<32} {'Acc':>7} {'Prec':>7} {'Rec':>7} {'F1':>7} {'ROC-AUC':>8} {'PR-AUC':>8} {'FPR':>7} {'Train(s)':>9} {'ms/1k':>7}",
        "-" * 108,
    ]
    for r in results:
        lines.append(
            f"{r['name']:<32} "
            f"{r['accuracy']:>7.4f} "
            f"{r['precision']:>7.4f} "
            f"{r['recall']:>7.4f} "
            f"{r['f1']:>7.4f} "
            f"{r['roc_auc']:>8.4f} "
            f"{r['pr_auc']:>8.4f} "
            f"{r['fpr']:>7.4f} "
            f"{r['fit_sec']:>9.2f} "
            f"{r['pred_ms_per_1k']:>7.2f}"
        )

    best = results[0]
    lines.extend(
        [
            "",
            f"Best overall (by PR-AUC & F1): {best['name']}",
            f"  PR-AUC={best['pr_auc']:.4f}, ROC-AUC={best['roc_auc']:.4f}, F1={best['f1']:.4f}, "
            f"Precision={best['precision']:.4f}, Recall={best['recall']:.4f}, FPR={best['fpr']:.4f}",
        ]
    )

    out_path = BASE_DIR / "test.txt"
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
