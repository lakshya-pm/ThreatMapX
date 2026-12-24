# ThreatMapX

**See who is attacking your server, understand it in plain words, and block them.**

ThreatMapX reads the logs your server already writes, finds the attacks in them, and shows them on a live globe. Every attack comes with an explanation, the exact log lines behind it, and a button that blocks the attacker in the server's firewall.

[![ThreatMapX: attack lines on a globe, one attacker's details, one country, and a replay](https://raw.githubusercontent.com/lakshya-pm/ThreatMapX/real-detection/docs/media/demo.webp)](https://github.com/lakshya-pm/ThreatMapX/blob/real-detection/docs/media/demo.mp4)

*[Watch the full video](https://github.com/lakshya-pm/ThreatMapX/blob/real-detection/docs/media/demo.mp4) (28 seconds). It shows recorded sample data: attacks found in two public log files and in the test lab.*

> [!NOTE]
> This page describes the new version, which is ready in [pull request 1](https://github.com/lakshya-pm/ThreatMapX/pull/1) but not merged yet. The code on `main` is still the earlier version, a dashboard that shows randomly generated traffic. To see the new code, open the [`real-detection` branch](https://github.com/lakshya-pm/ThreatMapX/tree/real-detection).

**[What it does](#what-it-does) · [Start it](#start-it) · [How well it works](#how-well-it-works) · [How it is built](#how-it-is-built)**

## What it does

| | |
|---|---|
| **Finds attacks in web requests** | SQL injection, cross-site scripting, reading private files, running commands, known exploits, and searches for secret files such as `.env`. Disguised payloads are decoded first. |
| **Finds attacks in behaviour** | Floods, page guessing, and password guessing on SSH and login pages. It raises an alarm when an SSH login works after many failures. |
| **Shows them on a globe you can use** | Each line runs from the attacker's country to your server. Click a line or a country, filter by kind, or replay the last 24 hours. Places are approximate, because an address only shows its country. |
| **Explains them** | What the attack is, whether it seems to have worked, and what to do. It says so when a log can't answer that. |
| **Blocks them** | By hand or automatically, for an hour or forever. The dashboard shows a block as active only after the server's firewall confirms it. |
| **Protects you from yourself** | It refuses to block private addresses, Cloudflare, and your own never-block list. SSH can keep a second port that no block applies to. |
| **Keeps honest totals** | Days running, attacks, blocks and false alarms. Only real traffic counts, never sample or test data. |

It reads nginx, Apache and Caddy access logs, and OpenSSH logs.

![An attack opened in the dashboard: what happened, whether it worked, what to do, and the log lines](https://raw.githubusercontent.com/lakshya-pm/ThreatMapX/real-detection/Screenshot.png)

## Start it

### On a new server

One command on a fresh Ubuntu server sets up everything: your website with HTTPS, the dashboard, blocking, and SSH with keys only.

This command works once pull request 1 is merged.

```bash
curl -fsSL https://raw.githubusercontent.com/lakshya-pm/ThreatMapX/main/deploy/install.sh | sudo bash -s -- --domain example.com
```

[Step by step, with free and cheap servers](https://github.com/lakshya-pm/ThreatMapX/blob/real-detection/docs/run-on-a-server.md)

### On your own computer, or next to a website you already run

You need Docker.

```bash
git clone -b real-detection https://github.com/lakshya-pm/ThreatMapX.git
cd ThreatMapX
docker compose up -d --build
docker compose logs threatmapx | grep password
```

Open http://localhost:8000 and log in with that password. Then either:

- **Check a log file you have.** Choose *Check a log file* and pick a web or SSH log.
- **Watch a server live.** Choose *Servers*, *Connect a server*, and run the command it gives you on that server. It installs a small Python program with no dependencies as a background service.

To watch another machine, ThreatMapX needs a public HTTPS address. Put a reverse proxy such as Caddy in front, and set `THREATMAPX_SECURE_COOKIES=true` and `THREATMAPX_TRUSTED_PROXIES=1`.

<details>
<summary>All settings</summary>

| Variable | Meaning | Default |
|---|---|---|
| `THREATMAPX_PASSWORD` | Dashboard password | random, printed at the first start |
| `THREATMAPX_SECURE_COOKIES` | Set to `true` behind HTTPS | `false` |
| `THREATMAPX_TRUSTED_PROXIES` | Number of reverse proxies in front | `0` |
| `THREATMAPX_ALERT_WEBHOOK` | Slack or Discord webhook for serious attacks | off |
| `THREATMAPX_RETENTION_DAYS` | Days to keep incidents | `90` |

To remove the agent from a server: `sudo python3 threatmapx_agent.py uninstall`. This also lifts every block.

</details>

## How well it works

Measured, with the method and the weak spots in [docs/detection.md](https://github.com/lakshya-pm/ThreatMapX/blob/real-detection/docs/detection.md).

| Test | Result |
|---|---|
| [Attack lab](https://github.com/lakshya-pm/ThreatMapX/blob/real-detection/lab/README.md): nikto, sqlmap, gobuster, hydra, a flood and hand-written payloads against a vulnerable shop | All 8 attacks recognised |
| Same lab, 1,694 requests from 12 scripted visitors | 0 false alarms |
| Time from an attack to the firewall block | about 6 s, up to about 10 s |
| 37,656 attack requests from a dataset the model never saw (FWAF) | 81.5% found |
| 11,728 attack values from a dataset the model never saw (HttpParams) | 99.9% found |
| 61,462 lines of real web logs | 2 wrong incidents, 34 correct ones |

It can't see attacks in POST bodies, network floods such as SYN floods, or guessing spread thinly over many addresses. [Why, and what to use instead.](https://github.com/lakshya-pm/ThreatMapX/blob/real-detection/docs/detection.md#what-it-cant-see)

## How it is built

```mermaid
flowchart LR
  subgraph server["Your server"]
    logs["nginx, Apache, Caddy, sshd"] -->|logs| agent["Agent"]
    agent --> nft["Firewall (nftables)"]
  end
  subgraph app["ThreatMapX, one container"]
    parse["Parse and decode"] --> detect["Rules, model, behaviour"]
    detect --> store[("Incidents (SQLite)")]
    store -->|WebSocket| dash["Dashboard with globe"]
  end
  agent -->|"new lines over HTTPS"| parse
  store -->|"block list"| agent
```

| Folder | Contents |
|---|---|
| `backend/threatmapx` | Detection, API and storage (Python, FastAPI, SQLite) |
| `backend/ml` | Training and testing the request model |
| `agent` | The program that runs on your server (Python standard library only) |
| `app`, `components`, `lib` | Dashboard (Next.js, TypeScript, react-globe.gl) |
| `deploy` | One-command install for a server |
| `lab` | Vulnerable shop, attack tools and end-to-end checks |
| `research/cic-ddos2019` | Earlier DDoS flow classifier, a separate experiment that the monitor doesn't use |

Some decisions worth knowing:

- **Rules first, model second.** Rules are precise and easy to check. The model only looks at what they missed, and its hits are hints that never block anyone automatically.
- **No language model writes the explanations.** Attackers write the log lines, so they could give it instructions.
- **The agent asks, ThreatMapX never connects in.** The agent collects the block list itself, so no port has to be opened on your server.
- **Attackers' addresses are not sent to a lookup service.** Countries come from a local database file.

## Work on it

```bash
# Dashboard, needs Node 20.9 or newer
npm ci && npm run build          # the backend serves the result from out/

# Backend, needs Python 3.11 or newer
cd backend
pip install -r requirements-dev.txt
pytest && ruff check .
python -m threatmapx.fetch_geoip geoip/country.mmdb
uvicorn threatmapx.app:app --port 8000

# Check one log file without the dashboard
python -m threatmapx.scan /var/log/nginx/access.log

# Train and measure the model again
pip install -r requirements-ml.txt && python -m ml.train
```

`/wallpaper` shows only the globe, for a spare screen. On Windows, `wallpaper-startup.bat` serves it at http://localhost:4200/wallpaper/ after `npm run build`.

## Credits

Address to country data: [ip-location-db](https://github.com/sapics/ip-location-db) (CC0). Country shapes: [Natural Earth](https://www.naturalearthdata.com/) (public domain), in the edition with India's official borders, built by `scripts/make-countries.sh`. Log data and attack datasets: listed in [docs/detection.md](https://github.com/lakshya-pm/ThreatMapX/blob/real-detection/docs/detection.md#data). Earth and sky pictures: [three-globe](https://github.com/vasturiano/three-globe) example images.
