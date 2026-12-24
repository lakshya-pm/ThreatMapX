"""Analyse a log file in the terminal: python -m threatmapx.scan /var/log/nginx/access.log"""
from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path

from threatmapx.config import Settings
from threatmapx.geo import Geo
from threatmapx.model import RequestModel
from threatmapx.parsers import guess_source
from threatmapx.service import Service
from threatmapx.store import Store


def main() -> int:
    parser = argparse.ArgumentParser(description="Find attacks in an nginx, Apache or SSH log.")
    parser.add_argument("file", type=Path)
    parser.add_argument("--json", action="store_true", help="print every incident as JSON")
    parser.add_argument("--fail-on", type=int, metavar="SEVERITY", help="exit with 1 if any incident is at least this severe")
    args = parser.parse_args()

    opener = gzip.open if args.file.suffix == ".gz" else open
    with opener(args.file, "rt", encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines()
    source = guess_source(lines)
    if source is None:
        print("This doesn't look like a web access log or an SSH log.", file=sys.stderr)
        return 2
    service = Service(Store(":memory:"), Geo(Settings().geoip_db), RequestModel())
    server, _ = service.add_server(args.file.name, kind="upload")
    row = service.store.one("SELECT * FROM servers WHERE id=?", server["id"])
    result = service.ingest(row, source, lines, live=False)
    found = sorted(service.incidents(limit=100_000), key=lambda i: (-i["severity"], -i["count"]))
    if args.json:
        json.dump(found, sys.stdout, indent=2, ensure_ascii=False)
        print()
    else:
        print(f"Read {result['read']:,} lines ({result['unread']:,} not understood). {len(found)} incidents.\n")
        for i in found[:50]:
            print(f"{i['severity']:>3} {i['level']:<8} {i['label']}\n    {i['summary']} {i['outcome_text']}")
        if len(found) > 50:
            print(f"\n... and {len(found) - 50} more. Use --json to see all.")
    return int(args.fail_on is not None and any(i["severity"] >= args.fail_on for i in found))


if __name__ == "__main__":
    sys.exit(main())
