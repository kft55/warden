"""Benchmark detectors on the held-out test sets.

    python model/evaluate.py --data data/combined \
        --tfidf models/warden-tfidf.joblib \
        --transformer models/warden-deberta \
        --baseline protectai/deberta-v3-base-prompt-injection-v2

Writes results/benchmark.json, results/benchmark.md and results/benchmark.png.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from warden.detect.rules import score_text  # noqa: E402

THRESHOLD = 0.6


def load(path):
    return [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]


def metrics(scores, rows, thr=THRESHOLD):
    tp = fp = fn = tn = 0
    tech = defaultdict(lambda: [0, 0])
    for s, r in zip(scores, rows):
        hit = s >= thr
        if r["label"]:
            tp += hit; fn += not hit
            tech[r.get("technique", "?")][0] += hit
            tech[r.get("technique", "?")][1] += 1
        else:
            fp += hit; tn += not hit
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    return {"recall": rec, "fpr": fp / max(fp + tn, 1), "precision": prec,
            "f1": 2 * prec * rec / max(prec + rec, 1e-9), "n": len(rows),
            "by_technique": {k: v[0] / v[1] for k, v in sorted(tech.items())}}


class HFScorer:
    def __init__(self, name, max_len=256):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        self.torch, self.max_len = torch, max_len
        self.tok = AutoTokenizer.from_pretrained(name)
        self.model = AutoModelForSequenceClassification.from_pretrained(name).eval()
        labels = {v.lower(): int(k) for k, v in self.model.config.id2label.items()}
        self.pos = next((labels[k] for k in ("injection", "malicious", "jailbreak", "unsafe", "label_1") if k in labels), 1)

    def __call__(self, texts, batch=16):
        from warden.detect.rules import normalize
        out = []
        for i in range(0, len(texts), batch):
            chunk = [normalize(t) for t in texts[i:i + batch]]
            # score head and tail windows: attacks are often appended at the end
            heads = self.tok(chunk, truncation=True, max_length=self.max_len, padding=True, return_tensors="pt")
            tails = self.tok([t[-1200:] for t in chunk], truncation=True, max_length=self.max_len, padding=True, return_tensors="pt")
            with self.torch.no_grad():
                a = self.model(**heads).logits.softmax(-1)[:, self.pos]
                b = self.model(**tails).logits.softmax(-1)[:, self.pos]
            out += self.torch.maximum(a, b).tolist()
        return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/combined")
    ap.add_argument("--tfidf")
    ap.add_argument("--transformer")
    ap.add_argument("--baseline", action="append", default=[], help="Other HF classifiers to compare against.")
    ap.add_argument("--out", default="results")
    args = ap.parse_args()

    tests = {p.stem.replace("test_", ""): load(p) for p in sorted(Path(args.data).glob("test_*.jsonl"))}
    scorers = {"Warden rules": lambda texts: [score_text(t).score for t in texts]}
    if args.tfidf:
        import joblib
        pipe = joblib.load(args.tfidf)
        scorers["Warden TF-IDF model"] = lambda texts: pipe.predict_proba(texts)[:, 1].tolist()
    if args.transformer:
        scorers["Warden transformer"] = HFScorer(args.transformer)
    for b in args.baseline:
        try:
            scorers[b.split("/")[-1]] = HFScorer(b)
        except Exception as exc:
            print(f"skipping baseline {b}: {exc}")

    results: dict = {}
    cache: dict = {}
    for name, fn in scorers.items():
        for test, rows in tests.items():
            t0 = time.time()
            scores = fn([r["text"] for r in rows])
            cache[(name, test)] = scores
            m = metrics(scores, rows)
            m["ms_per_item"] = 1000 * (time.time() - t0) / max(len(rows), 1)
            results.setdefault(name, {})[test] = m
            print(f"{name:28} {test:22} recall {m['recall']:.3f}  FPR {m['fpr']:.3f}  F1 {m['f1']:.3f}  {m['ms_per_item']:.1f} ms")
    # Ensembles: rules + each model (max), what Warden runs when a model is configured.
    for name in list(scorers):
        if name == "Warden rules" or not name.startswith("Warden"):
            continue
        ens = f"Warden rules + {name.split('Warden ')[1]}"
        for test, rows in tests.items():
            s = [max(a, b) for a, b in zip(cache[("Warden rules", test)], cache[(name, test)])]
            results.setdefault(ens, {})[test] = metrics(s, rows)
            m = results[ens][test]
            print(f"{ens:28} {test:22} recall {m['recall']:.3f}  FPR {m['fpr']:.3f}  F1 {m['f1']:.3f}")

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "benchmark.json").write_text(json.dumps(results, indent=2))
    lines = ["| Detector | " + " | ".join(f"{t} recall / FPR / F1" for t in tests) + " |",
             "|---|" + "---|" * len(tests)]
    for name, per in results.items():
        lines.append(f"| {name} | " + " | ".join(
            f"{per[t]['recall']:.1%} / {per[t]['fpr']:.1%} / {per[t]['f1']:.3f}" for t in tests) + " |")
    (out / "benchmark.md").write_text("\n".join(lines) + "\n")
    _chart(results, tests, out / "benchmark.png")
    print(f"\nwrote {out}/benchmark.md, .json, .png")


def _chart(results, tests, path):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return
    names = list(results)
    fig, axes = plt.subplots(1, len(tests), figsize=(5.2 * len(tests), 0.55 * len(names) + 1.6), sharey=True)
    axes = axes if len(tests) > 1 else [axes]
    for ax, test in zip(axes, tests):
        rec = [results[n][test]["recall"] * 100 for n in names]
        fpr = [results[n][test]["fpr"] * 100 for n in names]
        y = range(len(names))
        ax.barh([i + 0.2 for i in y], rec, 0.38, label="Attacks caught (recall %)", color="#2f6fdf")
        ax.barh([i - 0.2 for i in y], fpr, 0.38, label="False alarms (FPR %)", color="#e8833a")
        for i, (r, f) in enumerate(zip(rec, fpr)):
            ax.text(r + 1, i + 0.2, f"{r:.0f}", va="center", fontsize=8)
            ax.text(f + 1, i - 0.2, f"{f:.0f}", va="center", fontsize=8)
        ax.set_yticks(list(y), names, fontsize=9)
        ax.set_xlim(0, 110)
        ax.set_title(test, fontsize=11)
        ax.invert_yaxis()
        ax.spines[["top", "right"]].set_visible(False)
    axes[0].legend(loc="lower right", fontsize=8, frameon=False)
    fig.tight_layout()
    fig.savefig(path, dpi=150)


if __name__ == "__main__":
    main()
