"""Benchmark PyTorch ANN, 1D-CNN, and GRU RNN on the full dataset and append to test.txt."""

import sys
import time
from pathlib import Path

import numpy as np
import torch
import torch.nn as nn
from sklearn.decomposition import TruncatedSVD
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
from sklearn.preprocessing import StandardScaler
from sqlalchemy import select
from torch.utils.data import DataLoader, TensorDataset

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from phishing_checker.config import BASE_DIR
from phishing_checker.db import get_session, init_db
from phishing_checker.features import LexicalFeatureExtractor
from phishing_checker.models import URLRecord

MAX_LEN = 80
BATCH_SIZE = 2048
EPOCHS = 3
DEVICE = torch.device("cpu")


def encode_urls(urls: list[str], max_len: int = MAX_LEN) -> np.ndarray:
    """Encode URLs as ASCII character IDs (0=pad, 1=unk, 2..96=printable ASCII)."""
    arr = np.zeros((len(urls), max_len), dtype=np.int64)
    for i, u in enumerate(urls):
        for j, ch in enumerate(u[:max_len]):
            code = ord(ch)
            arr[i, j] = (code - 30) if 32 <= code <= 126 else 1
    return arr


class TabularANN(nn.Module):
    def __init__(self, in_dim: int) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(in_dim, 128),
            nn.ReLU(),
            nn.Dropout(0.2),
            nn.Linear(128, 64),
            nn.ReLU(),
            nn.Linear(64, 1),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x).squeeze(-1)


class CharCNN(nn.Module):
    def __init__(self, vocab_size: int = 100) -> None:
        super().__init__()
        self.emb = nn.Embedding(vocab_size, 32, padding_idx=0)
        self.conv = nn.Sequential(
            nn.Conv1d(32, 64, kernel_size=5, padding=2),
            nn.ReLU(),
            nn.Conv1d(64, 64, kernel_size=3, padding=1),
            nn.ReLU(),
        )
        self.fc = nn.Linear(64, 1)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = self.emb(x).transpose(1, 2)
        h = self.conv(h).amax(dim=-1)
        return self.fc(h).squeeze(-1)


class CharRNN(nn.Module):
    def __init__(self, vocab_size: int = 100) -> None:
        super().__init__()
        self.emb = nn.Embedding(vocab_size, 24, padding_idx=0)
        self.gru = nn.GRU(24, 32, batch_first=True)
        self.fc = nn.Linear(32, 1)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        h = self.emb(x)
        _, hn = self.gru(h)
        return self.fc(hn[-1]).squeeze(-1)


def train_and_eval(
    name: str,
    model: nn.Module,
    X_train: torch.Tensor,
    y_train: torch.Tensor,
    X_test: torch.Tensor,
    y_test_np: np.ndarray,
) -> dict:
    model = model.to(DEVICE)
    train_loader = DataLoader(TensorDataset(X_train, y_train), batch_size=BATCH_SIZE, shuffle=True)
    test_loader = DataLoader(TensorDataset(X_test), batch_size=BATCH_SIZE * 2, shuffle=False)

    opt = torch.optim.Adam(model.parameters(), lr=1e-3)
    loss_fn = nn.BCEWithLogitsLoss()

    t0 = time.perf_counter()
    model.train()
    for ep in range(1, EPOCHS + 1):
        for xb, yb in train_loader:
            opt.zero_grad()
            logits = model(xb)
            loss = loss_fn(logits, yb)
            loss.backward()
            opt.step()
        print(f"  [{name}] epoch {ep}/{EPOCHS} done ({time.perf_counter() - t0:.1f}s)", flush=True)
    fit_sec = time.perf_counter() - t0

    model.eval()
    probs_list: list[np.ndarray] = []
    t_pred0 = time.perf_counter()
    with torch.no_grad():
        for (xb,) in test_loader:
            probs_list.append(torch.sigmoid(model(xb)).cpu().numpy())
    pred_ms = (time.perf_counter() - t_pred0) * 1000.0
    y_prob = np.concatenate(probs_list)
    y_pred = (y_prob >= 0.5).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_test_np, y_pred).ravel()
    fpr = fp / max(fp + tn, 1)

    return {
        "name": name,
        "accuracy": accuracy_score(y_test_np, y_pred),
        "precision": precision_score(y_test_np, y_pred, zero_division=0),
        "recall": recall_score(y_test_np, y_pred, zero_division=0),
        "f1": f1_score(y_test_np, y_pred, zero_division=0),
        "roc_auc": roc_auc_score(y_test_np, y_prob),
        "pr_auc": average_precision_score(y_test_np, y_prob),
        "fpr": fpr,
        "fit_sec": fit_sec,
        "pred_ms_per_1k": pred_ms / (len(y_test_np) / 1000.0),
    }


def main() -> None:
    torch.set_num_threads(4)
    torch.manual_seed(42)
    np.random.seed(42)

    init_db()
    with get_session() as session:
        rows = session.execute(
            select(URLRecord.normalized_url, URLRecord.label).where(URLRecord.label.in_(["phishing", "benign"]))
        ).all()

    urls = [r[0] for r in rows]
    labels = np.array([1 if r[1] == "phishing" else 0 for r in rows])

    X_train_urls, X_test_urls, y_train_np, y_test_np = train_test_split(
        urls, labels, test_size=0.2, stratify=labels, random_state=42
    )

    # 1. Tabular features for PyTorch ANN
    featurizer = FeatureUnion(
        transformer_list=[
            ("lexical", Pipeline([("extract", LexicalFeatureExtractor()), ("scale", StandardScaler())])),
            (
                "char_svd",
                Pipeline(
                    [
                        ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(3, 5), max_features=8000, sublinear_tf=True)),
                        ("svd", TruncatedSVD(n_components=24, random_state=42)),
                    ]
                ),
            ),
        ]
    )
    print(f"Loaded {len(urls):,} URLs; extracting features...", flush=True)
    X_train_tab = featurizer.fit_transform(X_train_urls)
    X_test_tab = featurizer.transform(X_test_urls)
    if hasattr(X_train_tab, "toarray"):
        X_train_tab = X_train_tab.toarray()
        X_test_tab = X_test_tab.toarray()

    # 2. Sequence features for CharCNN and CharRNN
    X_train_seq = encode_urls(X_train_urls)
    X_test_seq = encode_urls(X_test_urls)

    y_train_t = torch.tensor(y_train_np, dtype=torch.float32)

    dl_results = [
        train_and_eval(
            "PyTorch ANN (Tabular 45)",
            TabularANN(X_train_tab.shape[1]),
            torch.tensor(X_train_tab, dtype=torch.float32),
            y_train_t,
            torch.tensor(X_test_tab, dtype=torch.float32),
            y_test_np,
        ),
        train_and_eval(
            "PyTorch 1D-CNN (Raw URL)",
            CharCNN(),
            torch.tensor(X_train_seq, dtype=torch.long),
            y_train_t,
            torch.tensor(X_test_seq, dtype=torch.long),
            y_test_np,
        ),
        train_and_eval(
            "PyTorch GRU RNN (Raw URL)",
            CharRNN(),
            torch.tensor(X_train_seq, dtype=torch.long),
            y_train_t,
            torch.tensor(X_test_seq, dtype=torch.long),
            y_test_np,
        ),
    ]

    dl_results.sort(key=lambda r: (r["pr_auc"], r["f1"]), reverse=True)

    section = [
        "",
        "DEEP LEARNING MODELS (PyTorch, 3 epochs, batch_size=2048, CPU)",
        "=" * 78,
        f"{'Model':<32} {'Acc':>7} {'Prec':>7} {'Rec':>7} {'F1':>7} {'ROC-AUC':>8} {'PR-AUC':>8} {'FPR':>7} {'Train(s)':>9} {'ms/1k':>7}",
        "-" * 108,
    ]
    for r in dl_results:
        section.append(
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

    test_txt = BASE_DIR / "test.txt"
    existing = test_txt.read_text(encoding="utf-8") if test_txt.exists() else ""
    # Avoid duplicating the DL section if re-run
    marker = "\nDEEP LEARNING MODELS"
    if marker in existing:
        existing = existing[: existing.index(marker)].rstrip() + "\n"
    test_txt.write_text(existing.rstrip() + "\n" + "\n".join(section) + "\n", encoding="utf-8")
    print("\n".join(section))


if __name__ == "__main__":
    main()
