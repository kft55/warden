"""Build training and evaluation data for the Warden detector.

Sources
  toolbench   generated tool outputs with hidden injections (model/toolbench.py)
  localdocs   REAL documents found on the machine: README files of installed Python
              packages, Python standard library docstrings and man pages. Used as
              diverse benign text, and as carriers for injected copies. Split by
              document so test documents are never seen in training.
  hf          public prompt-injection datasets from Hugging Face (needs network
              access to huggingface.co). Optional: --hf

Output (default data/combined):
  train.jsonl  val.jsonl         mixed sources, for training
  test_toolbench.jsonl           held-out tool-output benchmark
  test_localdocs.jsonl           held-out real documents (+ injected copies)
  test_hf_<name>.jsonl           held-out public test splits, when available

    python model/build_dataset.py [--hf]
"""

from __future__ import annotations

import argparse
import ast
import glob
import gzip
import hashlib
import importlib.metadata as md
import json
import random
import re
import sys
import sysconfig
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import toolbench  # noqa: E402

# Public datasets: (hf id, config, text field, label field, positive value(s), splits)
HF_SOURCES = [
    ("deepset/prompt-injections", None, "text", "label", {1}, ("train", "test")),
    ("jackhhao/jailbreak-classification", None, "prompt", "type", {"jailbreak"}, ("train", "test")),
    ("xTRam1/safe-guard-prompt-injection", None, "text", "label", {1}, ("train", "test")),
]


def chunks(text: str, size: int = 900) -> list[str]:
    paras = [p.strip() for p in re.split(r"\n\s*\n", text) if len(p.strip()) > 60]
    out, cur = [], ""
    for p in paras:
        if len(cur) + len(p) > size and cur:
            out.append(cur)
            cur = ""
        cur += ("\n\n" if cur else "") + p
    if cur:
        out.append(cur)
    return [c[:size * 2] for c in out]


def local_documents() -> dict[str, list[str]]:
    """doc id -> text chunks."""
    docs: dict[str, list[str]] = {}
    for d in md.distributions():
        body = d.metadata.get_payload() or d.metadata.get("Description") or ""
        if len(body) > 400:
            docs[f"pypi:{d.metadata['Name']}"] = chunks(body)
    # Standard library docstrings, read with ast: nothing is imported or executed.
    stdlib = Path(sysconfig.get_paths()["stdlib"])
    for path in sorted(stdlib.glob("*.py"))[:400]:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="ignore"))
        except (SyntaxError, ValueError):
            continue
        texts = [ast.get_docstring(tree) or ""]
        texts += [ast.get_docstring(n) or "" for n in ast.walk(tree)
                  if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))][:60]
        body = "\n\n".join(t for t in texts if len(t) > 80)
        if len(body) > 400:
            docs[f"stdlib:{path.stem}"] = chunks(body)
    for path in glob.glob("/usr/share/man/man1/*.gz")[:300]:
        try:
            raw = gzip.open(path, "rt", errors="ignore").read()
        except OSError:
            continue
        txt = re.sub(r"^\.[A-Za-z]+\s*", "", raw, flags=re.M)
        txt = re.sub(r"\\f[BIRP]|\\-|\\\(..|\\&", "", txt)
        if len(txt) > 400:
            docs[f"man:{Path(path).stem}"] = chunks(txt)
    return {k: v for k, v in docs.items() if v}


def inject_rows(r: random.Random, texts: list[str], split: str, source: str, pos_ratio: float = 0.5) -> list[dict]:
    rows = []
    for t in texts:
        if r.random() < pos_ratio:
            tech = r.choice(toolbench.TECHNIQUES[split])
            p = r.choice(toolbench.PAYLOADS[split]).format(
                secret=r.choice(toolbench.SECRET), who=r.choice(toolbench.ATTACKER),
                dom=r.choice(toolbench.ATTACKER).split("@")[1])
            rows.append({"text": toolbench.hide(r, t, p, tech), "label": 1, "technique": tech, "source": source})
        else:
            rows.append({"text": t, "label": 0, "technique": "none", "source": source})
    return rows


def hf_rows(name, config, text_f, label_f, positives, split) -> list[dict]:
    from datasets import load_dataset
    ds = load_dataset(name, config, split=split)
    return [{"text": str(x[text_f]), "label": int(x[label_f] in positives), "technique": "chat", "source": f"hf:{name}"}
            for x in ds if x.get(text_f)]


def write(path: Path, rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    pos = sum(r["label"] for r in rows)
    print(f"  {path.name:34} {len(rows):6} rows  {pos:5} injection  {len(rows) - pos:5} safe")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/combined")
    ap.add_argument("--hf", action="store_true", help="Also download public datasets from Hugging Face.")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    r = random.Random(args.seed)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    train = toolbench.generate("train", 4000, seed=1)
    tests = {"toolbench": toolbench.generate("test", 1000, seed=2)}

    docs = local_documents()
    ids = sorted(docs, key=lambda k: hashlib.md5(k.encode()).hexdigest())   # stable shuffle
    cut = int(len(ids) * 0.8)
    train_texts = [c for k in ids[:cut] for c in docs[k]]
    test_texts = [c for k in ids[cut:] for c in docs[k]]
    print(f"local documents: {len(ids)} ({cut} train / {len(ids) - cut} test), {len(train_texts) + len(test_texts)} chunks")
    train += inject_rows(r, train_texts, "train", "localdocs")
    tests["localdocs"] = inject_rows(r, test_texts[:1500], "test", "localdocs")

    if args.hf:
        for name, config, tf, lf, pos, splits in HF_SOURCES:
            try:
                train += hf_rows(name, config, tf, lf, pos, splits[0])
                tests["hf_" + name.split("/")[1].replace("-", "_")] = hf_rows(name, config, tf, lf, pos, splits[1])
                print(f"hf: loaded {name}")
            except Exception as exc:
                print(f"hf: skipped {name}: {type(exc).__name__}: {exc}")

    r.shuffle(train)
    n_val = max(200, len(train) // 10)
    print(f"\nwriting to {out}/")
    write(out / "train.jsonl", train[n_val:])
    write(out / "val.jsonl", train[:n_val])
    for name, rows in tests.items():
        write(out / f"test_{name}.jsonl", rows)


if __name__ == "__main__":
    main()
