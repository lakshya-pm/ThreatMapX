"""Download and read the public datasets used to train and test the request model.

Files are fetched on demand into ml/.cache and checked against a SHA-256, so a changed upstream file
is noticed instead of silently changing the results.
"""
from __future__ import annotations

import csv
import hashlib
import html
import random
import re
import urllib.request
from pathlib import Path
from urllib.parse import quote_plus

CACHE = Path(__file__).parent / ".cache"
_RAW = "https://raw.githubusercontent.com"
SOURCES: dict[str, tuple[str, str]] = {
    # HTTP CSIC 2010: requests to a Spanish e-commerce application, normal and anomalous.
    "csic_normal.txt": (f"{_RAW}/Monkey-D-Groot/Machine-Learning-on-CSIC-2010/HEAD/normalTrafficTraining.txt", "d3344377d4721b03b906ca232ab44bfd81b9c1356f967ec9d348532ec420f000"),
    "csic_attack.txt": (f"{_RAW}/Monkey-D-Groot/Machine-Learning-on-CSIC-2010/HEAD/anomalousTrafficTest.txt", "ec77d784966896330869c5b596ede6a716101c14b5f139144915bb10822a03e1"),
    # HttpParamsDataset (MIT): parameter values, benign and four attack types.
    "httpparams.csv": (f"{_RAW}/Morzeux/HttpParamsDataset/master/payload_full.csv", "a4e62ba13435ad3dd583c5790db2175629020fc41c56e1b26baa02a9ae45f03d"),
    # FWAF: request paths seen by a real server, and requests from vulnerability scanners.
    "fwaf_good.txt": (f"{_RAW}/faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall/master/goodqueries.txt", "4779cd9b2b1e995c40ea81ad86edaec8e405e5143e001c31625c7de4e83cb3d6"),
    "fwaf_bad.txt": (f"{_RAW}/faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall/master/badqueries.txt", "f2252eb0fe6f4e26c31387f49647c146f0c54f0c9473ca6271507cb7ba7ae98b"),
    # AG News test split: English titles and sentences, as an example of what people type into search boxes.
    "news_text.csv": (f"{_RAW}/mhjabreel/CharCnn_Keras/master/data/ag_news_csv/test.csv", "521465c2428ed7f02f8d6db6ffdd4b5447c1c701962353eb2c40d548c3c85699"),
    # Real access log of a public website, 17 to 20 May 2015 (elastic/examples, Apache-2.0). Never trained on.
    "real_site.log": (f"{_RAW}/elastic/examples/master/Common%20Data%20Formats/apache_logs/apache_logs", "f15c31e905f86c7b4b6ab44aee74d0a2086dce89f010187d983edea7ef0364ef"),
    # Real sshd log with password guessing (Loghub, research use, https://github.com/logpai/loghub).
    "openssh.log": (f"{_RAW}/logpai/loghub/master/OpenSSH/OpenSSH_2k.log", "1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f"),
}


def readable(text: str) -> str:
    """AG News lost the & of its HTML entities, so "it's" arrives as "it #39;s"."""
    return html.unescape(re.sub(r" ?(#\d{2,4};)", r"&\1", re.sub(r" (amp|quot|lt|gt);", r"&\1;", text))).replace("\\", " ")


def fetch(name: str) -> Path:
    url, expected = SOURCES[name]
    path = CACHE / name
    if not path.exists():
        CACHE.mkdir(parents=True, exist_ok=True)
        print(f"downloading {name}")
        with urllib.request.urlopen(url, timeout=120) as response:
            path.write_bytes(response.read())
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected:
        raise SystemExit(f"{name}: SHA-256 is {actual}, expected {expected}. The upstream file changed.")
    return path


def _csic(name: str) -> list[str]:
    """Request targets. A POST body is appended as a query so its payload is part of the example."""
    text = fetch(name).read_text(encoding="utf-8", errors="replace")
    targets = []
    for block in re.split(r"(?m)^(?=(?:GET|POST|PUT) http)", text):
        if not block.strip():
            continue
        head, _, body = block.replace("\r\n", "\n").partition("\n\n")
        url = head.split(" ", 2)[1]
        target = "/" + url.split("/", 3)[-1]
        body = body.strip()
        if body:
            target += ("&" if "?" in target else "?") + body
        targets.append(target)
    return targets


def load(seed: int = 7) -> dict[str, list[tuple[str, int]]]:
    """Return {source: [(request target, is_attack)]} with exact duplicates removed inside each source."""
    rng = random.Random(seed)
    csic = [(t, 0) for t in _csic("csic_normal.txt")] + [(t, 1) for t in _csic("csic_attack.txt")]

    params = []
    with fetch("httpparams.csv").open(encoding="utf-8", errors="replace", newline="") as f:
        for row in csv.DictReader(f):
            # The payload column is already decoded, so protect characters that decoding would change.
            value = row["payload"].replace("%", "%25").replace("+", "%2B").replace("&", "%26")
            params.append((f"/?q={value}", int(row["label"] == "anom")))

    # Punctuation in ordinary writing (it's, "quoted", a & b) is rare in the other benign sets. Without
    # these, the model took every apostrophe for the start of an SQL injection.
    text = []
    with fetch("news_text.csv").open(encoding="utf-8", newline="") as f:
        for _, title, body in csv.reader(f):
            for part in (title, body[:90]):
                text.append((f"/search?q={quote_plus(readable(part))}", 0))

    def lines(name: str, count: int) -> list[str]:
        rows = [r for r in fetch(name).read_text(encoding="utf-8", errors="replace").splitlines() if r]
        rng.shuffle(rows)
        return rows[:count]

    fwaf = [(t, 0) for t in lines("fwaf_good.txt", 60_000)] + [(t, 1) for t in lines("fwaf_bad.txt", 60_000)]
    out = {}
    for name, rows in (("csic", csic), ("httpparams", params), ("fwaf", fwaf), ("text", text)):
        unique = sorted(set(rows))
        rng.shuffle(unique)
        out[name] = unique
    return out
