"""Everything between the HTTP API and the detector: ingest, storage, policy and views."""
from __future__ import annotations

import json
import logging
import secrets
import threading
import time
from collections.abc import Callable, Iterable

from threatmapx import blocking, geo, totals
from threatmapx.catalog import CATEGORIES, level
from threatmapx.detector import INCIDENT_GAP, Detector, Incident
from threatmapx.explain import explain
from threatmapx.model import RequestModel
from threatmapx.parsers import client_key, parse_access, parse_ssh
from threatmapx.store import Store, digest

log = logging.getLogger("threatmapx")


class Service:
    def __init__(self, store: Store, geo_db: geo.Geo, model: RequestModel | None = None,
                 publish: Callable[[dict], None] = lambda message: None,
                 alert: Callable[[dict], None] = lambda incident: None) -> None:
        self.store, self.geo, self.model = store, geo_db, model
        self.publish, self.alert = publish, alert
        self.detectors: dict[int, Detector] = {}
        self.lock = threading.RLock()  # one batch at a time, so detection sees lines in order

    # ── Servers ──
    def add_server(self, name: str, kind: str = "agent", country: str | None = None, test: bool = False) -> tuple[dict, str]:
        token = "tmx_" + secrets.token_urlsafe(32)
        with self.store.write() as db:
            cursor = db.execute("INSERT INTO servers(name,kind,token_hash,created,country,test) VALUES(?,?,?,?,?,?)",
                                (name, kind, digest(token) if kind == "agent" else None, time.time(), country, int(test)))
        return self.server_view(self.store.one("SELECT * FROM servers WHERE id=?", cursor.lastrowid)), token

    def server_by_token(self, token: str) -> dict | None:
        return self.store.one("SELECT * FROM servers WHERE token_hash=?", digest(token)) if token else None

    def delete_server(self, server_id: int) -> None:
        with self.lock, self.store.write() as db:
            totals.keep_server(self.store, server_id)
            db.execute("DELETE FROM traffic WHERE server_id=?", (server_id,))
            db.execute("DELETE FROM batches WHERE server_id=?", (server_id,))
            db.execute("DELETE FROM servers WHERE id=?", (server_id,))
            self.detectors.pop(server_id, None)

    @staticmethod
    def server_view(row: dict) -> dict:
        online = bool(row["last_seen"] and time.time() - row["last_seen"] < 90)
        return {k: row[k] for k in ("id", "name", "kind", "created", "last_seen", "agent_version", "blocking",
                                    "blocking_detail", "lines", "unread_lines")} | {"online": online, "test": bool(row["test"]), "place": geo.place(row["country"])}

    # ── Ingest ──
    def _detector(self, server_id: int) -> Detector:
        detector = self.detectors.get(server_id)
        if detector is None:
            detector = self.detectors[server_id] = Detector(server_id, self.model)
            rows = self.store.all("SELECT * FROM incidents WHERE server_id=? AND last_seen > ?", server_id, time.time() - INCIDENT_GAP)
            detector.restore(self.store.to_incident(r) for r in rows)
        return detector

    def ingest(self, server: dict, source: str, lines: Iterable[str], tz_offset: int = 0, batch: str | None = None,
               live: bool = True) -> dict:
        """Read log lines, update incidents, apply the block policy and tell open dashboards."""
        server_id = server["id"]
        with self.lock:
            try:
                return self._ingest(server_id, source, lines, tz_offset, batch, live)
            except BaseException:
                # The transaction rolled back but the detector already counted these lines.
                # Dropping it loses short-term counts, which beats counting the resent batch twice.
                self.detectors.pop(server_id, None)
                raise

    def _ingest(self, server_id: int, source: str, lines: Iterable[str], tz_offset: int, batch: str | None, live: bool) -> dict:
        changed: dict[int, Incident] = {}
        hours: dict[int, list[int]] = {}
        read = unread = 0
        blocks: list[dict] = []
        alerts: list[dict] = []
        with self.store.write() as db:
            if batch and db.execute("INSERT OR IGNORE INTO batches VALUES(?,?,?)", (server_id, batch, time.time())).rowcount == 0:
                return {"read": 0, "unread": 0, "incidents": 0, "duplicate": True}
            detector = self._detector(server_id)
            for line in lines:
                line = line.rstrip("\r\n")
                if not line:
                    continue
                read += 1
                if source == "web":
                    event = parse_access(line)
                    hits = detector.web(event) if event else []
                    if event is None:
                        unread += 1
                else:
                    event = parse_ssh(line, tz_offset)
                    hits = detector.ssh(event) if event else []
                    if event and event.kind == "accepted" and not hits:
                        db.execute("INSERT INTO known_logins VALUES(?,?) ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen",
                                   (event.ip, event.ts))
                if event:
                    bucket = hours.setdefault(int(event.ts // 3600), [0, 0])
                    bucket[0] += 1
                    bucket[1] += bool(hits)
                for incident in hits:
                    changed[id(incident)] = incident
            for incident in changed.values():
                self.store.save_incident(incident, self.geo.country(incident.ip))
            for hour, (count, flagged) in hours.items():
                db.execute("INSERT INTO traffic VALUES(?,?,?,?) ON CONFLICT(server_id,hour) DO UPDATE SET "
                           "lines=lines+excluded.lines, flagged=flagged+excluded.flagged", (server_id, hour, count, flagged))
            db.execute("UPDATE servers SET lines=lines+?, unread_lines=unread_lines+?, last_seen=? WHERE id=?",
                       (read, unread, time.time(), server_id))
            if live:
                blocks = self._auto_block(changed.values())
                for incident in changed.values():
                    if incident.severity >= 60 and db.execute(
                            "UPDATE incidents SET alerted=1 WHERE id=? AND alerted=0 AND status!='false_alarm'", (incident.id,)).rowcount:
                        alerts.append(self.incident(incident.id))
        for block in blocks:
            self.publish({"type": "block", "block": self.block_view(block)})
        if live:
            for incident in changed.values():
                self.publish({"type": "incident", "incident": self.incident(incident.id)})
        for incident in alerts:
            self.alert(incident)
        return {"read": read, "unread": unread, "incidents": len(changed)}

    def _auto_block(self, incidents: Iterable[Incident]) -> list[dict]:
        policy = self.store.policy()
        if not policy["auto_block"]:
            return []
        made, active = [], {b["ip"] for b in self.store.active_blocks()}
        for incident in incidents:
            row = self.store.one("SELECT status FROM incidents WHERE id=?", incident.id)
            if (incident.severity < policy["min_severity"] or not CATEGORIES[incident.category].auto_block
                    or incident.ip in active or row["status"] == "false_alarm"
                    # Someone who logged in over SSH before is probably the owner mistyping a password.
                    or self.store.one("SELECT 1 FROM known_logins WHERE ip=?", incident.ip)
                    or blocking.refuse_reason(incident.ip, policy["never_block"])):
                continue
            made.append(self.store.add_block(incident.ip, CATEGORIES[incident.category].label, "policy", policy["hours"], incident.id))
            active.add(incident.ip)
        return made

    # ── Blocks ──
    def block(self, ip: str, reason: str, hours: float | None, incident_id: int | None = None) -> dict:
        ip = client_key(ip.partition("/")[0]) or ip
        problem = blocking.refuse_reason(ip, self.store.policy()["never_block"])
        if problem:
            raise ValueError(problem)
        view = self.block_view(self.store.add_block(ip, reason, "you", hours, incident_id))
        self.publish({"type": "block", "block": view})
        return view

    def unblock(self, block_id: int) -> None:
        with self.store.write() as db:
            db.execute("UPDATE blocks SET removed=? WHERE id=? AND removed IS NULL", (time.time(), block_id))
        self.publish({"type": "unblock", "id": block_id})

    def block_view(self, row: dict) -> dict:
        """Say where a block is really in force, as reported by each agent, not where it was asked for."""
        servers = self.store.all("SELECT name, blocking, applied FROM servers WHERE kind='agent'")
        active = [s["name"] for s in servers if s["blocking"] == "active" and row["ip"] in json.loads(s["applied"])]
        waiting = [s["name"] for s in servers if s["blocking"] == "active" and s["name"] not in active]
        return {k: row[k] for k in ("id", "ip", "reason", "made_by", "created", "expires", "incident_id")} | {
            "active_on": active, "waiting_on": waiting, "place": geo.place(self.geo.country(row["ip"]))}

    def sync(self, server: dict, version: str, state: str, detail: str, applied: list[str]) -> dict:
        """An agent reports what its firewall holds and receives what it should hold."""
        with self.store.write() as db:
            db.execute("UPDATE servers SET last_seen=?, agent_version=?, blocking=?, blocking_detail=?, applied=? WHERE id=?",
                       (time.time(), version, state, detail, json.dumps(applied), server["id"]))
            totals.note_contact(self.store, server, applied)
        if state != server["blocking"] or applied != json.loads(server["applied"] or "[]"):
            self.publish({"type": "servers"})
        return {"blocks": [{"ip": b["ip"], "expires": b["expires"]} for b in self.store.active_blocks()],
                "never_block": self.store.policy()["never_block"]}

    # ── Views ──
    def incident(self, incident_id: int) -> dict | None:
        row = self.store.one("SELECT * FROM incidents WHERE id=?", incident_id)
        return self._incident_view(row) if row else None

    def _incident_view(self, row: dict) -> dict:
        incident, category, where = self.store.to_incident(row), CATEGORIES[row["category"]], geo.place(row["country"])
        return {
            "id": row["id"], "server_id": row["server_id"], "ip": row["ip"], "category": row["category"],
            "label": category.label, "group": category.group, "severity": row["severity"], "level": level(row["severity"]),
            "status": row["status"], "first_seen": row["first_seen"], "last_seen": row["last_seen"], "count": row["count"],
            "place": where, "how": sorted(incident.how), "reasons": incident.reasons, "statuses": incident.statuses,
            "users": incident.users, "evidence": sorted(incident.evidence, key=lambda e: e["ts"]),
            "mitre": {"id": category.mitre_id, "name": category.mitre_name},
            "refuse_block": blocking.refuse_reason(row["ip"], self.store.policy()["never_block"]),
        } | explain(incident, where["country"])

    def incidents(self, limit: int = 200, before: float | None = None, server_id: int | None = None,
                  ip: str | None = None, status: str | None = None) -> list[dict]:
        where, args = ["1=1"], []
        for column, value, op in (("last_seen", before, "<"), ("server_id", server_id, "="), ("ip", ip, "="), ("status", status, "=")):
            if value is not None:
                where.append(f"{column} {op} ?")
                args.append(value)
        rows = self.store.all(f"SELECT * FROM incidents WHERE {' AND '.join(where)} ORDER BY last_seen DESC LIMIT ?", *args, limit)
        return [self._incident_view(r) for r in rows]

    def set_status(self, incident_id: int, status: str) -> dict | None:
        with self.lock, self.store.write() as db:
            db.execute("UPDATE incidents SET status=? WHERE id=?", (status, incident_id))
        view = self.incident(incident_id)
        if view:
            self.publish({"type": "incident", "incident": view})
        return view

    def overview(self) -> dict:
        now = time.time()
        latest = self.store.one("SELECT MAX(hour) AS h FROM traffic")["h"]
        end = max(latest or 0, 0) if not self.store.one("SELECT 1 FROM servers WHERE kind='agent'") else int(now // 3600)
        rows = {r["hour"]: r for r in self.store.all(
            "SELECT hour, SUM(lines) AS lines, SUM(flagged) AS flagged FROM traffic WHERE hour > ? AND hour <= ? GROUP BY hour", end - 24, end)}
        totals = self.store.one("SELECT COUNT(*) AS open, COUNT(DISTINCT ip) AS attackers, COALESCE(SUM(severity>=60),0) AS serious "
                                "FROM incidents WHERE status='open'")
        lines = self.store.one("SELECT COALESCE(SUM(lines),0) AS n, COALESCE(SUM(unread_lines),0) AS unread FROM servers")
        return {
            "open": totals["open"], "attackers": totals["attackers"], "serious": totals["serious"],
            "blocked": len(self.store.active_blocks()), "lines": lines["n"], "unread_lines": lines["unread"],
            "hours": [{"hour": h * 3600, "lines": rows.get(h, {}).get("lines", 0), "flagged": rows.get(h, {}).get("flagged", 0)}
                      for h in range(end - 23, end + 1)],
        }
