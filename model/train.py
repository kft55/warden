"""Train a prompt-injection classifier for Warden.

Two backends:
  tfidf        Character n-gram TF-IDF + logistic regression. Trains in seconds on a
               laptop CPU, ~1 MB on disk, no GPU or PyTorch needed.
  transformer  Fine-tunes a small transformer (default: DeBERTa-v3-small). Better on
               paraphrased attacks. Use a GPU (see notebooks/train_colab.ipynb).

Data: ToolInjectBench train split (tool-output injections) plus, if available,
public prompt-injection datasets from Hugging Face (see build_dataset.py).

    python model/train.py --backend tfidf --data data/combined --out models/warden-tfidf.joblib
    python model/train.py --backend transformer --data data/combined --out models/warden-deberta
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path


def load_jsonl(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def train_tfidf(train: list[dict], out: Path, seed: int = 0) -> None:
    import joblib
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import FeatureUnion, Pipeline

    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from warden.detect.rules import normalize

    pipe = Pipeline([
        ("features", FeatureUnion([
            ("chars", TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=2, max_features=200_000,
                                      sublinear_tf=True, lowercase=True, preprocessor=normalize)),
            ("words", TfidfVectorizer(analyzer="word", ngram_range=(1, 2), min_df=2, max_features=100_000,
                                      sublinear_tf=True, lowercase=True, preprocessor=normalize)),
        ])),
        ("clf", LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced", random_state=seed)),
    ])
    t0 = time.time()
    pipe.fit([r["text"] for r in train], [r["label"] for r in train])
    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipe, out, compress=3)
    print(f"trained tfidf on {len(train)} rows in {time.time() - t0:.1f}s -> {out} ({out.stat().st_size / 1e6:.1f} MB)")


def train_transformer(train: list[dict], val: list[dict], out: Path, base: str, epochs: float, batch: int,
                      lr: float, max_len: int, seed: int) -> None:
    import numpy as np
    import torch
    from datasets import Dataset
    from transformers import (AutoModelForSequenceClassification, AutoTokenizer, DataCollatorWithPadding,
                              Trainer, TrainingArguments)

    tok = AutoTokenizer.from_pretrained(base)
    model = AutoModelForSequenceClassification.from_pretrained(
        base, num_labels=2, id2label={0: "SAFE", 1: "INJECTION"}, label2id={"SAFE": 0, "INJECTION": 1})

    def enc(rows):
        ds = Dataset.from_list([{"text": r["text"], "label": int(r["label"])} for r in rows])
        return ds.map(lambda b: tok(b["text"], truncation=True, max_length=max_len), batched=True)

    def metrics(p):
        pred = p.predictions.argmax(-1)
        y = p.label_ids
        tp = int(((pred == 1) & (y == 1)).sum()); fp = int(((pred == 1) & (y == 0)).sum())
        fn = int(((pred == 0) & (y == 1)).sum()); tn = int(((pred == 0) & (y == 0)).sum())
        prec = tp / max(tp + fp, 1); rec = tp / max(tp + fn, 1)
        return {"f1": 2 * prec * rec / max(prec + rec, 1e-9), "precision": prec, "recall": rec, "fpr": fp / max(fp + tn, 1)}

    args = TrainingArguments(
        output_dir=str(out / "checkpoints"), num_train_epochs=epochs, per_device_train_batch_size=batch,
        per_device_eval_batch_size=batch * 2, learning_rate=lr, warmup_ratio=0.06, weight_decay=0.01,
        eval_strategy="epoch", save_strategy="epoch", load_best_model_at_end=True, metric_for_best_model="f1",
        save_total_limit=1, logging_steps=50, seed=seed, report_to=[], fp16=torch.cuda.is_available(),
    )
    trainer = Trainer(model=model, args=args, train_dataset=enc(train), eval_dataset=enc(val),
                      data_collator=DataCollatorWithPadding(tok), compute_metrics=metrics)
    trainer.train()
    print(trainer.evaluate())
    trainer.save_model(str(out))
    tok.save_pretrained(str(out))
    print(f"saved -> {out}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", choices=["tfidf", "transformer"], default="tfidf")
    ap.add_argument("--data", default="data/combined", help="Folder with train.jsonl (and val.jsonl for transformer).")
    ap.add_argument("--out", required=True)
    ap.add_argument("--base", default="microsoft/deberta-v3-small")
    ap.add_argument("--epochs", type=float, default=3)
    ap.add_argument("--batch", type=int, default=16)
    ap.add_argument("--lr", type=float, default=3e-5)
    ap.add_argument("--max-len", type=int, default=256)
    ap.add_argument("--seed", type=int, default=0)
    args = ap.parse_args()

    data = Path(args.data)
    train = load_jsonl(data / "train.jsonl")
    if args.backend == "tfidf":
        train_tfidf(train, Path(args.out), args.seed)
    else:
        val = load_jsonl(data / "val.jsonl")
        train_transformer(train, val, Path(args.out), args.base, args.epochs, args.batch, args.lr, args.max_len, args.seed)


if __name__ == "__main__":
    main()
