"""A small statistical model that scores one HTTP request target.

Logistic regression over character n-grams. It is linear on purpose: the score is exactly the sum of
the contribution of each n-gram, so an explanation is the real arithmetic behind that one prediction
and not an approximation. For a linear model with independent features this equals the SHAP value,
measured against an empty request. Weights are plain JSON, so loading a model cannot run code.
"""
from __future__ import annotations

import gzip
import json
import math
import re
from pathlib import Path

from threatmapx.normalize import MAX_LENGTH, canonical, decode

DEFAULT_PATH = Path(__file__).parent / "data" / "request_model.json.gz"
MAX_CHARS = 2000
MIN_CHARS = 8  # shorter than any useful payload, and too little text to judge
_DIGITS = re.compile(r"\d")
_PLAIN_SEGMENT = re.compile(r"[\w .~\-]*")


def inputs(target: str) -> list[str]:
    """The pieces of a raw request target that a visitor can fill freely, each scored on its own.

    These are the parameter values, plus path segments with unusual characters. Paths and parameter
    names are left out because earlier versions of this model learned them as shortcuts: first that
    "/scripts/" means attack (the scanner behind the training data probed that folder), then that
    "?page=" does (its benign examples had no query at all). See "What went wrong first" in docs/detection.md.
    """
    path, _, query = target[:MAX_LENGTH].partition("?")
    # Split before decoding, so an encoded & inside a payload does not cut the payload in two.
    values = [pair.partition("=")[2] if "=" in pair else pair for pair in query.split("&")]
    pieces = [canonical(decode(value.replace("+", " "))) for value in values if value]
    pieces += [s for s in canonical(decode(path)).split("/") if not _PLAIN_SEGMENT.fullmatch(s)]
    return [p[:MAX_CHARS] for p in pieces if len(p.strip()) >= MIN_CHARS]


def prepare(text: str) -> str:
    """Every digit becomes 0, so the model cannot memorise ids. Length is unchanged for explanations."""
    return _DIGITS.sub("0", text)


class RequestModel:
    def __init__(self, path: Path = DEFAULT_PATH) -> None:
        with gzip.open(path, "rt", encoding="utf-8") as f:
            data = json.load(f)
        self.sizes: tuple[int, ...] = tuple(data["ngram_sizes"])
        self.bias: float = data["bias"]
        self.threshold: float = data["threshold"]
        self.weights: dict[str, tuple[float, float]] = {g: (idf, w) for g, idf, w in data["ngrams"]}
        self.info: dict = data["info"]

    def _contributions(self, text: str) -> tuple[float, list[tuple[int, int, float]]]:
        """Return the raw score and (start, end, contribution) for every n-gram occurrence."""
        counts: dict[str, int] = {}
        places: list[tuple[int, int, str]] = []
        for n in self.sizes:
            for i in range(len(text) - n + 1):
                gram = text[i:i + n]
                if gram in self.weights:
                    counts[gram] = counts.get(gram, 0) + 1
                    places.append((i, i + n, gram))
        # Same maths as scikit-learn's TfidfVectorizer(sublinear_tf=True, norm="l2").
        tfidf = {g: (1.0 + math.log(c)) * self.weights[g][0] for g, c in counts.items()}
        norm = math.sqrt(sum(v * v for v in tfidf.values())) or 1.0
        share = {g: v / norm * self.weights[g][1] for g, v in tfidf.items()}
        raw = self.bias + sum(share.values())
        return raw, [(s, e, share[g] / counts[g]) for s, e, g in places]

    @staticmethod
    def _probability(raw: float) -> float:
        return 1.0 / (1.0 + math.exp(-max(-60.0, min(60.0, raw))))

    def score(self, target: str) -> tuple[float, str]:
        """Score a raw request target. Returns the highest score of its pieces, and that piece."""
        best = (0.0, "")
        for piece in inputs(target):
            raw, _ = self._contributions(prepare(piece))
            best = max(best, (self._probability(raw), piece))
        return best

    def explain(self, piece: str) -> dict:
        """Spread each n-gram's contribution over its characters, to show which text raised the score."""
        text = prepare(piece)
        raw, places = self._contributions(text)
        heat = [0.0] * len(text)
        for start, end, value in places:
            for i in range(start, end):
                heat[i] += value / (end - start)
        return {"text": piece, "score": self._probability(raw), "bias": self.bias, "heat": [round(h, 3) for h in heat]}
