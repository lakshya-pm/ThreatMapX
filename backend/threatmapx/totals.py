"""Lifetime totals from real traffic: figures the owner can show to someone else.

Counted: attacks on a connected server, after it was connected. Never counted: uploaded files, servers
marked as a test, older lines read from a log's history, and addresses on the never-block list, which are
the owner's own. A block counts once a server has confirmed that its firewall holds it.

Old incidents and blocks are pruned, and servers can be removed. Their figures are added to the tables
"totals" and "total_ips" first, so the totals never shrink.
"""
from __future__ import annotations

import time

from threatmapx import blocking
from threatmapx.catalog import CATEGORIES
from threatmapx.store import Store

COUNTED = "SELECT i.ip, i.status, i.category FROM incidents i JOIN servers s ON s.id=i.server_id WHERE s.kind='agent' AND s.test=0 AND i.last_seen>=CAST(s.created AS INTEGER)"


def _summary(store: Store, where: str = "", *args) -> tuple[dict[str, int], set[str]]:
    never = store.policy()["never_block"]
    own: dict[str, bool] = {}
    sums: dict[str, int] = {}
    attackers = set()
    for row in store.all(f"{COUNTED} {where}", *args):
        ip = row["ip"]
        if ip not in own:
            own[ip] = blocking.on_list(ip, never)
        if own[ip]:
            continue
        keys = []
        if row["status"] == "false_alarm":
            keys += ["false_alarms", "reviewed"]
        else:
            attackers.add(ip)
            keys += ["attacks", "kind:" + row["category"]] + (["reviewed"] if row["status"] == "handled" else [])
        for key in keys:
            sums[key] = sums.get(key, 0) + 1
    return sums, attackers


def _add(store: Store, sums: dict[str, int], attackers: set[str]) -> None:
    with store.write() as db:
        db.executemany("INSERT INTO totals(key,n) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET n=n+excluded.n", sums.items())
        db.executemany("INSERT INTO total_ips(ip,attacked) VALUES(?,1) ON CONFLICT(ip) DO UPDATE SET attacked=1", [(ip,) for ip in attackers])


def keep_incidents(store: Store, where: str, *args) -> None:
    """Call this right before deleting the same incidents, in the same transaction."""
    _add(store, *_summary(store, where, *args))


def keep_server(store: Store, server_id: int) -> None:
    keep_incidents(store, "AND i.server_id=?", server_id)
    row = store.one("SELECT lines FROM servers WHERE id=? AND kind='agent' AND test=0", server_id)
    if row:
        _add(store, {"lines": row["lines"]}, set())


def prune(store: Store, retention_days: int) -> None:
    old = time.time() - retention_days * 86400
    with store.write():
        keep_incidents(store, "AND i.last_seen<?", old)
        store.prune(old)


def note_contact(store: Store, server: dict, applied: list[str]) -> None:
    """A real server checked in: remember the hour, and which blocks its firewall holds."""
    if server["test"]:
        return
    now = time.time()
    with store.write() as db:
        db.execute("INSERT OR IGNORE INTO watched_hours VALUES(?)", (int(now // 3600),))
        waiting = {b["ip"] for b in store.active_blocks(now) if b["confirmed"] is None} & set(applied)
        for ip in waiting:
            db.execute("UPDATE blocks SET confirmed=? WHERE ip=? AND removed IS NULL", (now, ip))
            db.execute("INSERT INTO total_ips(ip,blocked) VALUES(?,1) ON CONFLICT(ip) DO UPDATE SET blocked=1", (ip,))


def view(store: Store) -> dict:
    with store.lock:
        sums, attackers = _summary(store)
        for row in store.all("SELECT key, n FROM totals"):
            sums[row["key"]] = sums.get(row["key"], 0) + row["n"]
        never = store.policy()["never_block"]
        ips = [r for r in store.all("SELECT ip, attacked, blocked FROM total_ips") if not blocking.on_list(r["ip"], never)]
        hours = store.one("SELECT COUNT(*) AS n, COUNT(DISTINCT hour/24) AS days, MIN(hour) AS first FROM watched_hours")
        lines = store.one("SELECT COALESCE(SUM(lines),0) AS n FROM servers WHERE kind='agent' AND test=0")["n"]
    attackers |= {r["ip"] for r in ips if r["attacked"]}
    kinds = [{"label": CATEGORIES[k[5:]].label, "count": n} for k, n in sums.items() if k.startswith("kind:") and k[5:] in CATEGORIES]
    return {
        "since": hours["first"] * 3600 if hours["first"] else None, "days": hours["days"], "hours": hours["n"],
        "attacks": sums.get("attacks", 0), "attackers": len(attackers), "blocked": sum(r["blocked"] for r in ips),
        "reviewed": sums.get("reviewed", 0), "false_alarms": sums.get("false_alarms", 0),
        "lines": lines + sums.get("lines", 0), "kinds": sorted(kinds, key=lambda k: -k["count"]),
    }
