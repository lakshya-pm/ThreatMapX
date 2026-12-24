# Attack lab

A closed network with a deliberately vulnerable shop, a set of real attack tools, twelve ordinary visitors, and ThreatMapX watching. It answers one question: what does the monitor catch, and what does it wrongly flag?

```bash
docker compose -f lab/docker-compose.yml up -d --build
python3 lab/run.py      # attacks the shop for about 100 seconds, then prints the table
python3 lab/block.py    # checks blocking with the real firewall
docker compose -f lab/docker-compose.yml down -v
```

While it runs, the dashboard is at http://localhost:8000 with the password `lab`. `run.py` needs Python 3.11 or newer.

## Result, 23 December 2026

Every tool has its own address, so the address says which tool wrote each log line. That is the ground truth.

| Source | Log lines | Part of an incident | Recognised as |
|---|---:|---:|---|
| nikto | 6,258 | 6,258 | scanner, and 10 other kinds |
| sqlmap | 59 | 51 | SQL injection |
| gobuster | 162 | 140 | page guessing, looking for secrets |
| hydra on SSH | 33 | 25 | SSH password guessing |
| guessed SSH password, then login | 6 | 3 | SSH login after password guessing |
| hydra on the login page | 48 | 48 | login page guessing |
| ApacheBench, 3,000 requests | 3,000 | 2,701 | flood |
| 23 hand-written payloads, most of them disguised | 23 | 23 | SQL injection, XSS, commands, private files |
| 12 visitors | 1,694 | **0** | nothing |

Every attack was recognised. Most of the lines outside an incident are the first ones, before a limit is reached: the first 299 requests of the flood, for example.

Blocking, from `block-results.json`: with automatic blocking on, the attacker was cut off **6.3 seconds** after sending one SQL injection. SSH was closed to them too, a visitor could still use the shop, and unblocking let them back in after 7.4 seconds. The agent collects its block list every 10 seconds, so a block can take about that long.

`capture/` holds the logs of this run, so the detection can be repeated without Docker.

## What this does not prove

- The lab was built by the same person as the detector. An earlier run missed one payload (`/*!50000UnIoN*/`) and flagged 27 visitor requests such as "what's new?". Both were fixed, so this result is not an untouched test. The [public datasets](../docs/detection.md#results) are the more independent check.
- Twelve scripted visitors are far more regular than real ones.
- Attack payloads sent in a POST body never reach an access log, so no log-based tool can see them.

## Safety

The network is marked `internal`, so nothing in it can reach the internet. It uses `11.22.33.0/24`, a public range, only because ThreatMapX refuses to block private addresses. Never point these tools at a server you don't own.
