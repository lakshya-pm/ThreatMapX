"""Build public/sample.json, which the dashboard shows when no server is connected.

    python -m ml.make_sample --geoip geoip/country.mmdb

Nothing in it is written by hand: the detector reads two public log files and the lab capture, and the
incidents it finds are saved. The last part of real addresses is hidden, because addresses change owner.
"""
from __future__ import annotations

import argparse
import datetime as dt
import gzip
import json
import re
from pathlib import Path

from ml.datasets import fetch
from threatmapx.geo import Geo
from threatmapx.model import RequestModel
from threatmapx.service import Service
from threatmapx.store import Store

ROOT = Path(__file__).resolve().parents[2]
CAPTURE = ROOT / "lab" / "capture"
# The country is only used to draw the arcs on the globe.
SITE = {"country": "US", "name": "Real website, May 2015", "url": "https://github.com/elastic/examples",
        "about": "10,000 requests to a public website, 17 to 20 May 2015, published by Elastic (Apache-2.0). "
                 "Nobody recorded where the server stood, so it is drawn in the United States."}
SSH = {"country": "HK", "name": "Real SSH server", "url": "https://github.com/logpai/loghub",
       "about": "2,000 lines from an SSH server that strangers attacked on 10 December, from the Loghub research "
                "collection (Zhu et al., ISSRE 2023). The log has no year, so 2016 is assumed. "
                "It is drawn in Hong Kong, where the authors' laboratory is."}
LAB = {"country": None, "name": "Test lab", "url": "https://github.com/lakshya-pm/ThreatMapX/tree/main/lab",
       "about": "A shop with deliberate security holes, attacked with nikto, sqlmap, gobuster and hydra on a closed network."}


class LabAwareGeo(Geo):
    def country(self, ip: str) -> str | None:
        return None if ip.startswith("11.22.33.") else super().country(ip)  # lab addresses are made up


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--geoip", type=Path, required=True)
    service = Service(Store(":memory:"), LabAwareGeo(parser.parse_args().geoip), RequestModel())

    ssh_lines = []
    for line in fetch("openssh.log").read_text(encoding="utf-8").splitlines():
        stamp = dt.datetime.strptime("2016 " + line[:15], "%Y %b %d %H:%M:%S")
        ssh_lines.append(f"{stamp.isoformat()}+00:00{line[15:]}")
    capture = {name: gzip.decompress((CAPTURE / f"{name}.log.gz").read_bytes()).decode(errors="replace").splitlines()
               for name in ("access", "auth")}
    site_lines = fetch("real_site.log").read_text(encoding="utf-8", errors="replace").splitlines()

    servers = []
    for about, batches in ((SITE, [("web", site_lines)]), (SSH, [("ssh", ssh_lines)]),
                           (LAB, [("web", capture["access"]), ("ssh", capture["auth"])])):
        server, _ = service.add_server(about["name"], kind="upload", country=about["country"])
        for source, lines in batches:
            service.ingest(server, source, lines, live=False)
        servers.append(service.server_view(service.store.one("SELECT * FROM servers WHERE id=?", server["id"])))
    site = servers[0]["id"]

    # The three logs are years apart, so the chart shows one of them: the worst day of the real website.
    traffic = {r["hour"]: r for r in service.store.all("SELECT * FROM traffic WHERE server_id=?", site)}
    start = max(range(min(traffic), max(traffic) - 22), key=lambda h: sum(traffic.get(h + k, {}).get("flagged", 0) for k in range(24)))
    hours = [{"hour": h * 3600, "lines": traffic.get(h, {}).get("lines", 0), "flagged": traffic.get(h, {}).get("flagged", 0)}
             for h in range(start, start + 24)]

    incidents = service.incidents(limit=1000)
    heat = {}
    for incident in incidents:
        if "model" in incident["how"]:
            pieces = [service.model.explain(e["piece"]) for e in incident["evidence"] if e.get("piece")]
            heat[incident["id"]] = pieces[:3]
        for evidence in incident["evidence"]:
            evidence.pop("raw", None)
            evidence.pop("agent", None)
    text = json.dumps({"overview": service.overview() | {"hours": hours}, "incidents": incidents, "servers": servers,
                       "heat": heat, "sources": [{k: about[k] for k in ("name", "about", "url")} for about in (SITE, SSH, LAB)]}, ensure_ascii=False, separators=(",", ":"))
    hidden: dict[str, str] = {}
    for ip in sorted({i["ip"] for i in incidents if not i["ip"].startswith("11.22.33.")}):
        short = ip.rpartition(".")[0] + ".x"
        while short in hidden.values():
            short += "x"
        hidden[ip] = short
    for ip, short in hidden.items():
        text = re.sub(rf"(?<![\d.]){re.escape(ip)}(?![\d])", short, text)
    (ROOT / "public" / "sample.json").write_text(text + "\n", encoding="utf-8")
    print(f"{len(incidents)} incidents, {len(text) // 1024} KB")


if __name__ == "__main__":
    main()
