#!/usr/bin/env python3
"""Attack the lab server with real tools, then report what ThreatMapX saw. Needs Docker and Python 3.11.

    docker compose -f lab/docker-compose.yml up -d --build
    python3 lab/run.py

Every tool uses its own address, so the address tells which tool caused each log line. That is the
ground truth: a line from a tool should be part of an incident, a line from a visitor should not.
"""
import gzip
import json
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.cookiejar import CookieJar
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "backend"))
from threatmapx.detector import Detector  # noqa: E402
from threatmapx.model import RequestModel  # noqa: E402
from threatmapx.parsers import parse_access, parse_ssh  # noqa: E402

MONITOR = "http://localhost:8000"
COMPOSE = ["docker", "compose", "-f", str(HERE / "docker-compose.yml")]
TOOLS = {"nikto": 101, "sqlmap": 102, "gobuster": 103, "hydra-ssh": 104, "ssh-breakin": 105, "hydra-web": 106, "flood": 107, "by-hand": 108}
SEEN_AS = {"hydra-ssh": "ssh_bruteforce", "ssh-breakin": "ssh_login_after_guessing", "hydra-web": "web_bruteforce", "flood": "http_flood",
           "gobuster": "content_scan", "nikto": "scanner", "sqlmap": "sqli", "by-hand": "sqli"}
VISITORS = {f"11.22.33.{n}" for n in range(201, 213)}
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))


def call(path, body=None, method=None):
    request = urllib.request.Request(MONITOR + path, None if body is None else json.dumps(body).encode(),
                                     {"Content-Type": "application/json"}, method=method)
    data = opener.open(request, timeout=30).read()
    return json.loads(data) if data else None


def inside(service, *command, check=True):
    return subprocess.run([*COMPOSE, "exec", "-T", service, *command], capture_output=True, text=True, errors="replace", check=check).stdout


def attack(name, *extra):
    start = time.time()
    inside("attacker", "bash", "/lab/attack.sh", name, *extra, check=False)
    print(f"  {name:<12} {time.time() - start:5.0f} s", flush=True)


def lines_in_incidents(path, parse, method):
    """Replay a log and return, per address, (lines, lines that were part of an incident)."""
    detector = Detector(0, RequestModel())
    seen = {}
    for line in inside("victim", "cat", path).splitlines():
        event = parse(line)
        if event:
            row = seen.setdefault(event.ip, [0, 0])
            row[0] += 1
            row[1] += bool(getattr(detector, method)(event))
    return seen


def main():
    call("/api/login", {"password": "lab"})
    if not inside("victim", "sh", "-c", "cat /shared/token 2>/dev/null || true").strip():
        token = call("/api/servers", {"name": "Lab shop", "country": "IN", "test": True})["token"]
        inside("victim", "sh", "-c", f"echo {token} > /shared/token")
        time.sleep(3)

    print("Attacking, while 12 visitors browse the shop:")
    with ThreadPoolExecutor(2) as pool:
        visitors = pool.submit(attack, "visitors", "100")
        for name in TOOLS:
            attack(name)
        visitors.result()
    time.sleep(4)

    web = lines_in_incidents("/var/log/nginx/access.log", parse_access, "web")
    ssh = lines_in_incidents("/var/log/auth.log", parse_ssh, "ssh")
    for name, path in (("access.log", "/var/log/nginx/access.log"), ("auth.log", "/var/log/auth.log")):
        # Kept in the repository, so the result can be checked again without Docker.
        (HERE / "capture").mkdir(exist_ok=True)
        (HERE / "capture" / f"{name}.gz").write_bytes(gzip.compress(inside("victim", "cat", path).encode(errors="replace"), mtime=0))
    incidents = call("/api/incidents?limit=500")
    result = {"date": time.strftime("%Y-%m-%d"), "tools": {}, "visitors": {}}
    print(f"\n{'Source':<13}{'Log lines':>10}{'In an incident':>16}   Reported as")
    for name, number in TOOLS.items():
        ip = f"11.22.33.{number}"
        total, hit = (ssh if name in ("hydra-ssh", "ssh-breakin") else web).get(ip, (0, 0))
        found = sorted({i["category"] for i in incidents if i["ip"] == ip})
        ok = SEEN_AS[name] in found
        result["tools"][name] = {"lines": total, "lines_in_incident": hit, "categories": found, "recognised": ok}
        print(f"{name:<13}{total:>10,}{hit:>16,}   {'' if ok else 'NOT AS EXPECTED: '}{', '.join(found) or 'nothing'}")
    lines, wrong = (sum(web.get(ip, (0, 0))[k] for ip in VISITORS) for k in (0, 1))
    blamed = sorted({(i["ip"], i["category"]) for i in incidents if i["ip"] in VISITORS})
    result["visitors"] = {"addresses": len(VISITORS), "lines": lines, "lines_in_incident": wrong, "incidents": len(blamed)}
    print(f"{'visitors':<13}{lines:>10,}{wrong:>16,}   {blamed or 'nothing, as it should be'}")
    (HERE / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    return 0 if not blamed and all(t["recognised"] for t in result["tools"].values()) else 1


if __name__ == "__main__":
    sys.exit(main())
