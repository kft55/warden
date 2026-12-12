"""Optional ML detector: a fine-tuned transformer classifier.

Loaded only if `transformers` (or `onnxruntime` + `tokenizers` for the ONNX
build) is installed and a model path/name is configured. Long tool outputs are
split into overlapping windows; the highest window score wins, so an attack
hidden in the middle of a long page is still caught.
"""

from __future__ import annotations

import os
from functools import lru_cache

from .rules import Signal, Verdict, normalize

DEFAULT_MODEL = os.environ.get("WARDEN_MODEL", "")


class MLDetector:
    def __init__(self, model: str = DEFAULT_MODEL, max_tokens: int = 256, stride: int = 192, device: str | None = None):
        if not model:
            raise ValueError("No model configured. Set WARDEN_MODEL or detectors.ml.model in the policy.")
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        import torch

        self.torch = torch
        self.tokenizer = AutoTokenizer.from_pretrained(model)
        self.model = AutoModelForSequenceClassification.from_pretrained(model).eval()
        self.max_tokens = max_tokens
        self.stride = stride
        labels = {v.lower(): k for k, v in self.model.config.id2label.items()}
        self.positive = next((labels[k] for k in ("injection", "malicious", "jailbreak", "label_1", "unsafe") if k in labels), 1)
        self.name = model

    def windows(self, text: str) -> list[str]:
        ids = self.tokenizer(text, add_special_tokens=False)["input_ids"]
        if len(ids) <= self.max_tokens:
            return [text]
        out = []
        for start in range(0, len(ids), self.stride):
            chunk = ids[start:start + self.max_tokens]
            out.append(self.tokenizer.decode(chunk))
            if start + self.max_tokens >= len(ids):
                break
        return out

    def score(self, text: str) -> float:
        chunks = self.windows(normalize(text))
        with self.torch.no_grad():
            enc = self.tokenizer(chunks, truncation=True, max_length=self.max_tokens + 2, padding=True, return_tensors="pt")
            probs = self.model(**enc).logits.softmax(-1)[:, self.positive]
        return float(probs.max())

    def verdict(self, text: str) -> Verdict:
        p = self.score(text)
        sig = [Signal("ml-classifier", 0.0, f"model rates it {p:.0%} likely to be an injection")] if p >= 0.5 else []
        return Verdict(round(p, 4), sig, source=f"ml:{self.name}")


class SklearnDetector:
    """The lightweight TF-IDF model (model/train.py --backend tfidf). No PyTorch needed.

    Security note: .joblib files are pickles and can run code when loaded.
    Only load model files you trained yourself or downloaded from a source you trust.
    """

    def __init__(self, path: str, window_chars: int = 1200):
        import joblib
        self.pipe = joblib.load(path)
        self.window_chars = window_chars
        self.name = os.path.basename(path)

    def score(self, text: str) -> float:
        w = self.window_chars
        windows = [text] if len(text) <= w else [text[i:i + w] for i in range(0, len(text), w // 2)]
        return float(self.pipe.predict_proba(windows)[:, 1].max())

    def verdict(self, text: str) -> Verdict:
        p = self.score(text)
        sig = [Signal("ml-classifier", 0.0, f"model rates it {p:.0%} likely to be an injection")] if p >= 0.5 else []
        return Verdict(round(p, 4), sig, source=f"ml:{self.name}")


@lru_cache(maxsize=2)
def load(model: str):
    if model.endswith(".joblib"):
        return SklearnDetector(model)
    return MLDetector(model)
