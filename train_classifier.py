# train_classifier.py
"""Train a simple document classification model for the project.

- Loads all files from ``academic_document_dataset_proper/train`` and optional ``public_datasets``.
- Uses the immediate parent folder name as the class label.
- Supports ``.txt``, ``.pdf``, ``.docx`` and ``.xlsx`` (via pandas when available).
- Performs an 80/20 stratified split, trains a multinomial Naive Bayes classifier (pure Python, no scikit‑learn),
  evaluates accuracy, macro‑F1, per‑class precision/recall/F1 and a confusion matrix.
- Saves the trained model to ``model.pkl`` (pickle) in the project root.

Run with:
    python train_classifier.py
"""

import os
import numpy as np
import time
import math
import zipfile
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

# Optional imports
try:
    import pandas as pd
except Exception:
    pd = None

try:
    import pdfplumber
except Exception:
    pdfplumber = None

try:
    from pypdf import PdfReader
except Exception:
    PdfReader = None

try:
    import docx2txt
except Exception:
    docx2txt = None

# ---------- Helper functions -------------------------------------------------

def _extract_docx_zip(path: str) -> str:
    """Very simple .docx text extractor using zipfile and XML.
    Returns concatenated text from <w:t> elements.
    """
    try:
        with zipfile.ZipFile(path) as z:
            with z.open('word/document.xml') as f:
                tree = ET.parse(f)
                root = tree.getroot()
                texts = []
                for node in root.iter():
                    tag = node.tag.split('}', 1)[-1] if '}' in node.tag else node.tag
                    if tag == 't' and node.text:
                        texts.append(node.text)
                return " ".join(texts)
    except Exception:
        return ""

def extract_text(file_path: Path) -> str:
    """Extract raw text from a file based on its suffix.
    Returns an empty string if the format is unsupported.
    """
    suffix = file_path.suffix.lower()
    if suffix == ".txt":
        try:
            return file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return ""
    if suffix == ".pdf":
        if pdfplumber:
            try:
                with pdfplumber.open(file_path) as pdf:
                    return "\n".join(p.extract_text() or "" for p in pdf.pages)
            except Exception:
                pass
        if PdfReader:
            try:
                reader = PdfReader(str(file_path))
                return "\n".join(p.extract_text() or "" for p in reader.pages)
            except Exception:
                pass
        return ""
    if suffix in {".docx", ".doc"}:
        if docx2txt:
            try:
                return docx2txt.process(str(file_path)) or ""
            except Exception:
                return ""
        return _extract_docx_zip(str(file_path))
    if suffix in {".xlsx", ".xls"} and pd is not None:
        try:
            df = pd.read_excel(file_path, engine="openpyxl")
            return df.astype(str).apply(lambda row: " ".join(row.values), axis=1).str.cat(sep=" ")
        except Exception:
            return file_path.stem
    return ""

def load_dataset(root: Path):
    # Map folder names to security levels (adjust as needed)
    label_map = {
        "excel": "sensitive",
        "word": "public",
        "resumes": "critical",
        # add more mappings if you create explicit folders named public/sensitive/critical
    }
    texts, labels = [], []
    for class_dir in root.iterdir():
        if not class_dir.is_dir():
            continue
        raw_label = class_dir.name
        label = label_map.get(raw_label, raw_label)  # fallback to original name
        for fp in class_dir.rglob("*.*"):
            txt = extract_text(fp)
            if txt:
                texts.append(txt)
                labels.append(label)
    return texts, labels

# ---------- Naive Bayes implementation -------------------------------------

def train_nb(X_train, y_train):
    """Train a multinomial Naive Bayes classifier.
    Returns a dict model.
    """
    classes = set(y_train)
    class_counts = Counter(y_train)
    total_docs = len(y_train)
    class_log_prior = {c: math.log(class_counts[c] / total_docs) for c in classes}
    term_counts = {c: Counter() for c in classes}
    for text, label in zip(X_train, y_train):
        words = text.split()
        term_counts[label].update(words)
    class_term_totals = {c: sum(cnts.values()) for c, cnts in term_counts.items()}
    vocab = set()
    for cnts in term_counts.values():
        vocab.update(cnts.keys())
    vocab_size = len(vocab)
    term_log_prob = {c: {} for c in classes}
    for c in classes:
        for term in vocab:
            count = term_counts[c][term]
            prob = (count + 1) / (class_term_totals[c] + vocab_size)  # Laplace smoothing
            term_log_prob[c][term] = math.log(prob)
    model = {
        "classes": classes,
        "class_log_prior": class_log_prior,
        "term_log_prob": term_log_prob,
        "vocab": vocab,
        "vocab_size": vocab_size,
        "class_term_totals": class_term_totals,
    }
    return model

def predict_nb(model, texts):
    preds = []
    for text in texts:
        words = text.split()
        scores = {}
        for c in model["classes"]:
            score = model["class_log_prior"][c]
            for w in words:
                if w in model["vocab"]:
                    score += model["term_log_prob"][c].get(w, math.log(1 / (model["class_term_totals"][c] + model["vocab_size"])))
            scores[c] = score
        preds.append(max(scores, key=scores.get))
    return preds

def classification_metrics(y_true, y_pred, classes):
    class_list = sorted(classes)
    idx = {c: i for i, c in enumerate(class_list)}
    cm = [[0] * len(class_list) for _ in class_list]
    for yt, yp in zip(y_true, y_pred):
        i, j = idx[yt], idx[yp]
        cm[i][j] += 1
    # per‑class metrics
    precision, recall, f1 = {}, {}, {}
    for c in class_list:
        i = idx[c]
        tp = cm[i][i]
        fp = sum(cm[r][i] for r in range(len(class_list)) if r != i)
        fn = sum(cm[i][c2] for c2 in range(len(class_list)) if c2 != i)
        precision[c] = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall[c] = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1[c] = (2 * precision[c] * recall[c] / (precision[c] + recall[c])) if (precision[c] + recall[c]) > 0 else 0.0
    accuracy = sum(cm[i][i] for i in range(len(class_list))) / sum(sum(row) for row in cm)
    macro_f1 = sum(f1.values()) / len(f1) if f1 else 0.0
    return accuracy, precision, recall, f1, macro_f1, cm

# ---------- Main ------------------------------------------------------------

def main():
    DATA_ROOT = Path(__file__).parent / "academic_document_dataset_proper" / "train"
def main():
    DATA_ROOT = Path(__file__).parent / "academic_document_dataset_proper" / "train"
    PUBLIC_ROOT = Path(__file__).parent / "public_datasets"
    print("Loading custom dataset …")
    X, y = load_dataset(DATA_ROOT)
    if PUBLIC_ROOT.exists():
        print("Loading public dataset …")
        X_pub, y_pub = load_dataset(PUBLIC_ROOT)
        X.extend(X_pub)
        y.extend(y_pub)
    if not X:
        print("No documents found – aborting.")
        return
    unique_labels = set(y)
    if len(unique_labels) < 2:
        print(f"Only one class found ({unique_labels}). Need at least two classes for training. Aborting.")
        return
    # Stratified split (custom implementation)
    def stratified_split(X, y, test_ratio=0.2, seed=42, min_train_per_class=1):
        """Return X_train, X_test, y_train, y_test maintaining class proportions.
        Guarantees at least `min_train_per_class` samples per class in the training set.
        """
        rng = np.random.default_rng(seed)
        X = np.array(X)
        y = np.array(y)
        train_idxs, test_idxs = [], []
        for cls in np.unique(y):
            cls_idxs = np.where(y == cls)[0]
            rng.shuffle(cls_idxs)
            split_point = max(min_train_per_class, int(len(cls_idxs) * (1 - test_ratio)))
            train_idxs.extend(cls_idxs[:split_point])
            test_idxs.extend(cls_idxs[split_point:])
        return X[train_idxs], X[test_idxs], y[train_idxs], y[test_idxs]

    X_train, X_test, y_train, y_test = stratified_split(X, y, test_ratio=0.2, seed=42)

    print("Training Naive Bayes model …")
    model = train_nb(X_train, y_train)
    print("Evaluating …")
    start = time.time()
    y_pred = predict_nb(model, X_test)
    latency = (time.time() - start) / len(X_test) * 1000  # ms per sample
    print(f"Average inference latency: {latency:.2f} ms")
    acc, precision, recall, f1, macro_f1, cm = classification_metrics(y_test, y_pred, model["classes"])
    print("\n--- Evaluation Results ---")
    print(f"Accuracy: {acc:.3f}")
    print(f"Macro‑F1: {macro_f1:.3f}\n")
    print("Per‑class metrics:")
    for c in sorted(model["classes"]):
        print(f"{c}: Precision={precision[c]:.3f}  Recall={recall[c]:.3f}  F1={f1[c]:.3f}")
    print("\nConfusion Matrix:")
    for row in cm:
        print(row)
    # Save model (pickle fallback)
    model_path = Path(__file__).parent / "model.pkl"
    try:
        import joblib
        joblib.dump(model, model_path)
    except Exception:
        import pickle
        with open(model_path, "wb") as f:
            pickle.dump(model, f)
    print(f"\nTrained model saved to {model_path}")

if __name__ == "__main__":
    main()
