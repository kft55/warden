"""Detector ensemble: rules always, ML model when configured."""

from __future__ import annotations

import sys

from .rules import Signal, Verdict, score_text
from .secrets import Leak, find_leaks

__all__ = ["Detector", "Verdict", "Signal", "Leak", "find_leaks", "score_text"]


class Detector:
    """Combines the rule engine with an optional ML model.

    mode="max" flags text if either detector is confident; the rules explain
    *why*, the model catches paraphrased attacks with no obvious keywords.
    """

    def __init__(self, ml_model: str = "", ml_weight: float = 1.0):
        self.ml = None
        self.ml_weight = ml_weight
        if ml_model:
            try:
                from .ml import load
                self.ml = load(ml_model)
            except Exception as exc:  # missing extras, bad path, no network
                print(f"[warden] ML detector disabled: {exc}", file=sys.stderr)

    def check(self, text: str, context: str = "tool_output") -> Verdict:
        v = score_text(text, context)
        if self.ml is None:
            return v
        m = self.ml.verdict(text)
        score = max(v.score, m.score * self.ml_weight)
        return Verdict(round(score, 4), v.signals + m.signals, source="rules+ml")
