#!/usr/bin/env python3
"""Check blocking end to end: attack the shop, get blocked by the firewall, then get unblocked.

Run it after `docker compose -f lab/docker-compose.yml up -d --build` and `python3 lab/run.py`.
"""
import json
import sys
import time

from run import HERE, call, inside

ATTACKER, VISITOR = "11.22.33.151", "11.22.33.201"
ATTACK = "/product?id=1%27%20UNION%20SELECT%20name,password%20FROM%20users--%20"


def reaches(ip, target="/", port=80):
    """Can this address still open a connection to the server?"""
    script = (f"ip addr replace {ip}/24 dev eth0; ip route replace 11.22.33.10 dev eth0 src {ip}; "
              f"curl -s -m 2 -o /dev/null -w '%{{time_connect}}' 'telnet://11.22.33.10:{port}' </dev/null" if port != 80 else
              f"ip addr replace {ip}/24 dev eth0; curl -s -m 2 --interface {ip} -o /dev/null -w '%{{http_code}}' 'http://11.22.33.10{target}'")
    answer = inside("attacker", "bash", "-c", script, check=False).strip()
    return answer not in ("000", "") and float(answer) > 0


def wait_until(condition, seconds=30):
    start = time.time()
    while time.time() - start < seconds:
        if condition():
            return round(time.time() - start, 1)
        time.sleep(0.3)
    raise SystemExit("Gave up waiting.")


def main():
    call("/api/login", {"password": "lab"})
    policy = {k: v for k, v in call("/api/policy").items() if k != "your_address"}
    for block in call("/api/blocks"):
        call(f"/api/blocks/{block['id']}", method="DELETE")
    checks = {}
    try:
        call("/api/policy", policy | {"auto_block": True, "min_severity": 60, "never_block": []}, "PUT")
        checks["attacker reaches the shop before the attack"] = reaches(ATTACKER)
        checks["attacker reaches SSH before the attack"] = reaches(ATTACKER, port=22)
        reaches(ATTACKER, ATTACK)
        checks["seconds from the attack to the firewall block"] = wait_until(lambda: not reaches(ATTACKER))
        checks["blocked attacker cannot reach SSH either"] = not reaches(ATTACKER, port=22)
        checks["visitor still reaches the shop"] = reaches(VISITOR)
        wait_until(lambda: any(b["ip"] == ATTACKER and b["active_on"] for b in call("/api/blocks")))
        checks["the server confirms the block"] = True
        block = next(b for b in call("/api/blocks") if b["ip"] == ATTACKER)
        call(f"/api/blocks/{block['id']}", method="DELETE")
        checks["seconds from unblocking to being let in"] = wait_until(lambda: reaches(ATTACKER))
        call("/api/policy", policy | {"auto_block": True, "min_severity": 60, "never_block": [ATTACKER]}, "PUT")
        reaches(ATTACKER, ATTACK)
        time.sleep(8)
        checks["an address on the never-block list stays reachable"] = reaches(ATTACKER)
    finally:
        call("/api/policy", policy, "PUT")
    for name, value in checks.items():
        print(f"{value!s:>6}  {name}")
    (HERE / "block-results.json").write_text(json.dumps(checks, indent=2) + "\n")
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
