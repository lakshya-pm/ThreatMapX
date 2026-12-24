"""Train the request model and measure it. Run from backend/: python -m ml.train

The headline test is "leave one source out": train on one dataset and test on a different one that was
collected by other people with other tools. A random split of a single dataset gives nearly perfect
numbers here because its payloads are near-duplicates of each other, and those numbers mean little.
"""
from __future__ import annotations

import gzip
import json
import random
import re
from datetime import UTC, datetime
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.feature_selection import SelectKBest, chi2
from sklearn.linear_model import LogisticRegression

from ml.datasets import fetch, load
from threatmapx.model import DEFAULT_PATH, RequestModel, inputs, prepare
from threatmapx.normalize import canonical, decode
from threatmapx.parsers import parse_access
from threatmapx.rules import match

SIZES = (1, 2, 3, 4)
KEEP = 20_000
TARGET_FPR = 0.001
RESULTS = Path(__file__).parent / "results.json"
_ORDINARY_VALUE = re.compile(r"[\w .@\-]*")

Rows = list[tuple[str, int]]


def rule_hit(target: str) -> bool:
    return bool(match(canonical(decode(target))))


def usable(source: str, rows: Rows) -> Rows:
    """Drop rows the model never sees, and mislabelled rows of FWAF.

    The FWAF "good" file also contains remote-file-include scans. The ones a rule recognises are
    dropped, which makes the rules look perfect on FWAF's benign rows by construction. Their false
    positives are therefore only reported on the other datasets.
    """
    rows = [(t, y) for t, y in rows if inputs(t)]
    return [(t, y) for t, y in rows if y or not rule_hit(t)] if source == "fwaf" else rows


def pieces(rows: Rows) -> tuple[list[str], np.ndarray]:
    """Training examples: single values. An attack request also carries ordinary values, so skip those."""
    labels: dict[str, set[int]] = {}
    for target, y in rows:
        for piece in inputs(target):
            if y == 0 or not _ORDINARY_VALUE.fullmatch(piece):
                labels.setdefault(prepare(piece), set()).add(y)
    items = [(t, next(iter(ys))) for t, ys in labels.items() if len(ys) == 1]
    return [t for t, _ in items], np.array([y for _, y in items])


def fit(rows: Rows):
    texts, y = pieces(rows)
    options = {"analyzer": "char", "ngram_range": (SIZES[0], SIZES[-1]), "lowercase": False, "sublinear_tf": True}
    vectorizer = TfidfVectorizer(min_df=3, max_features=200_000, **options)
    x = vectorizer.fit_transform(texts)
    keep = SelectKBest(chi2, k=min(KEEP, x.shape[1])).fit(x, y).get_support(indices=True)
    names = vectorizer.get_feature_names_out()[keep]
    # Refit on the kept n-grams only, so the L2 norm in training equals the one used when scoring.
    vectorizer = TfidfVectorizer(vocabulary=sorted(names), **options)
    model = LogisticRegression(C=10.0, class_weight="balanced", max_iter=2000)
    return vectorizer, model.fit(vectorizer.fit_transform(texts), y), (int(y.sum()), int((y == 0).sum()))


def scores(fitted, targets: list[str]) -> np.ndarray:
    """Highest score over the pieces of each request."""
    vectorizer, model, _ = fitted
    owner, texts = [], []
    for i, target in enumerate(targets):
        for piece in inputs(target):
            owner.append(i)
            texts.append(prepare(piece))
    out = np.zeros(len(targets))
    if texts:
        np.maximum.at(out, owner, model.predict_proba(vectorizer.transform(texts))[:, 1])
    return out


def threshold_for(fitted, rows: Rows) -> float:
    """Lowest threshold that flags at most TARGET_FPR of benign validation requests, never under 0.95."""
    benign = scores(fitted, [t for t, y in rows if y == 0])
    return float(max(0.95, np.quantile(benign, 1 - TARGET_FPR)))


def split(rows: Rows, share: float, seed: int) -> tuple[Rows, Rows]:
    rows = rows[:]
    random.Random(seed).shuffle(rows)
    cut = int(len(rows) * share)
    return rows[cut:], rows[:cut]


def report(fitted, rows: Rows, threshold: float, rules_fp: bool = True) -> dict:
    targets, y = [t for t, _ in rows], np.array([v for _, v in rows])
    by_rule = np.array([rule_hit(t) for t in targets])
    by_model = scores(fitted, targets) >= threshold
    attack, benign = y == 1, y == 0
    ways = {"rules": by_rule, "model": by_model, "both": by_rule | by_model}
    return {
        "attacks": int(attack.sum()), "benign": int(benign.sum()),
        "recall": {k: round(float(v[attack].mean()), 4) for k, v in ways.items()},
        "false_positives": {k: int(v[benign].sum()) for k, v in ways.items() if rules_fp or k == "model"},
        "share_of_rule_misses_found_by_model": round(float(by_model[attack & ~by_rule].mean()), 4),
    }


def main() -> None:
    data = {name: usable(name, rows) for name, rows in load().items()}
    results: dict = {"target_false_positive_rate": TARGET_FPR, "cross_source": {}}

    text_train, text_test = split(data["text"], 0.4, seed=7)
    for train_name, test_name in (("httpparams", "fwaf"), ("fwaf", "httpparams")):
        train, val = split(data[train_name] + text_train, 0.2, seed=7)
        fitted = fit(train)
        results["cross_source"][f"train {train_name}, test {test_name}"] = report(
            fitted, data[test_name], threshold_for(fitted, val), rules_fp=test_name != "fwaf")

    rest, test = split(data["httpparams"] + data["fwaf"] + text_train, 0.15, seed=7)
    train, val = split(rest, 0.15, seed=8)
    fitted = fit(train)
    limit = threshold_for(fitted, val)
    results["random_split"] = report(fitted, test, limit, rules_fp=False)
    results["csic2010_unseen"] = report(fitted, data["csic"], limit)

    flags = scores(fitted, [t for t, _ in text_test]) >= limit
    results["ordinary_text_unseen"] = {"texts": len(text_test), "model_false_positives": int(flags.sum()),
                                       "rules_false_positives": sum(rule_hit(t) for t, _ in text_test)}

    site = [r.target for line in fetch("real_site.log").open(encoding="utf-8", errors="replace")
            if (r := parse_access(line))]
    flagged = [t for t, s in zip(site, scores(fitted, site)) if s >= limit]
    results["real_site"] = {
        "requests": len(site), "distinct_targets": len(set(site)),
        "requests_scored_by_model": sum(bool(inputs(t)) for t in site),
        "model_flagged": len(flagged), "flagged_targets": sorted({decode(t)[:160] for t in flagged}),
    }

    vectorizer, model, sizes = fitted
    payload = {
        "ngram_sizes": SIZES, "bias": round(float(model.intercept_[0]), 5), "threshold": round(limit, 5),
        "ngrams": [[g, round(float(i), 4), round(float(w), 4)] for g, i, w in
                   zip(vectorizer.get_feature_names_out(), vectorizer.idf_, model.coef_[0])],
        "info": {
            "kind": "logistic regression over character n-grams",
            "trained_at": datetime.now(UTC).strftime("%Y-%m-%d"),
            "attack_examples": sizes[0], "benign_examples": sizes[1],
            "sources": ["HttpParamsDataset", "FWAF", "AG News"], "ngrams": len(vectorizer.vocabulary_),
        },
    }
    DEFAULT_PATH.parent.mkdir(exist_ok=True)
    with gzip.GzipFile(DEFAULT_PATH, "wb", mtime=0) as f:
        f.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode())

    # The app scores with its own small implementation. Prove it agrees with scikit-learn.
    ours, sample = RequestModel(), [t for t, _ in test[:500]]
    gap = max(abs(ours.score(t)[0] - s) for t, s in zip(sample, scores(fitted, sample)))
    assert gap < 0.01, f"scores differ by {gap}"
    results |= {"max_gap_to_scikit_learn": round(float(gap), 5), "threshold": payload["threshold"], "model": payload["info"]}
    RESULTS.write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(results, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
