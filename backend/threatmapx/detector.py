"""Turns parsed log events into findings, and findings into incidents.

A finding is one piece of evidence: a rule hit, a model hit, or a behaviour that crossed a limit.
Findings from one address, on one server, in one category, belong to the same incident until that
address has been quiet for INCIDENT_GAP seconds. All timing uses the time in the log, not the clock,
so an old log file gives the same result as live traffic.
"""
from __future__ import annotations

import re
from collections import OrderedDict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field

from threatmapx import rules
from threatmapx.catalog import CATEGORIES, level
from threatmapx.model import RequestModel
from threatmapx.normalize import canonical, decode
from threatmapx.parsers import HttpRequest, SshEvent

INCIDENT_GAP = 30 * 60
MAX_CLIENTS = 50_000  # memory limit: the least recently seen address is forgotten first
MAX_EVIDENCE = 8


@dataclass
class Limits:
    """Behaviour limits. The defaults and the reason for each are in docs/detection.md."""
    flood_requests: int = 300
    flood_window: int = 10
    missing_pages: int = 20
    missing_window: int = 300
    web_logins: int = 10
    web_login_window: int = 300
    ssh_failures: int = 5
    ssh_window: int = 600
    ssh_slow_failures: int = 20
    ssh_slow_window: int = 24 * 3600


@dataclass
class Finding:
    category: str
    severity: int
    reason: str
    how: str  # rule | behaviour | model
    count: int = 1
    evidence: dict | None = None


@dataclass
class Incident:
    server_id: int
    ip: str
    category: str
    first_seen: float
    last_seen: float
    count: int = 0
    severity: int = 0
    reasons: dict[str, int] = field(default_factory=dict)
    how: set[str] = field(default_factory=set)
    statuses: dict[str, int] = field(default_factory=dict)
    users: list[str] = field(default_factory=list)
    evidence: list[dict] = field(default_factory=list)
    exposed: list[str] = field(default_factory=list)
    id: int | None = None
    dirty: bool = True

    @property
    def level(self) -> str:
        return level(self.severity)


class Window:
    """Counts events in the last `seconds`. Stores (time, count) pairs and drops old ones."""
    __slots__ = ("items", "seconds", "total")

    def __init__(self, seconds: int) -> None:
        self.seconds, self.total = seconds, 0
        self.items: deque[tuple[float, int]] = deque(maxlen=5000)

    def add(self, ts: float, count: int = 1) -> int:
        if len(self.items) == self.items.maxlen:
            self.total -= self.items[0][1]
        self.items.append((ts, count))
        self.total += count
        while self.items and self.items[0][0] < ts - self.seconds:
            self.total -= self.items.popleft()[1]
        return self.total


class Client:
    """Everything remembered about one address on one server."""
    __slots__ = ("flood", "missing", "missing_paths", "ok", "ssh_fast", "ssh_slow", "ssh_users", "web_login")

    def __init__(self, limits: Limits) -> None:
        self.flood = Window(limits.flood_window)
        self.missing = Window(limits.missing_window)
        self.missing_paths: OrderedDict[str, float] = OrderedDict()
        self.ok = Window(limits.missing_window)
        self.web_login = Window(limits.web_login_window)
        self.ssh_fast = Window(limits.ssh_window)
        self.ssh_slow = Window(limits.ssh_slow_window)
        self.ssh_users: OrderedDict[str, None] = OrderedDict()


_LOGIN_PATH = re.compile(
    r"/(?:wp-login\.php|xmlrpc\.php|(?:[\w\-/]{0,60}/)?(?:log-?in|sign-?in|auth|authenticate|session|sessions|token)(?:\.\w{2,4})?)/?$")


def _clean(text: str, limit: int = 600) -> str:
    """Make log text safe to store and show: control characters become visible symbols."""
    return "".join(c if c.isprintable() else "\N{SYMBOL FOR NEWLINE}" if c == "\n" else "\N{REPLACEMENT CHARACTER}"
                   for c in text[:limit])


class Detector:
    """Detection state for one server."""

    def __init__(self, server_id: int, model: RequestModel | None = None, limits: Limits | None = None) -> None:
        self.server_id = server_id
        self.model = model
        self.limits = limits or Limits()
        self.clients: OrderedDict[str, Client] = OrderedDict()
        self.incidents: OrderedDict[tuple[str, str], Incident] = OrderedDict()
        self._home_sizes: deque[int] = deque(maxlen=8)
        self._secret_sizes: OrderedDict[int, set[str]] = OrderedDict()
        self._ssh_pids: OrderedDict[int, bool] = OrderedDict()

    # ── Public API ──
    def web(self, request: HttpRequest) -> list[Incident]:
        return self._apply(request.ip, request.ts, self._web_findings(request), status=request.status)

    def ssh(self, event: SshEvent) -> list[Incident]:
        return self._apply(event.ip, event.ts, self._ssh_findings(event), user=event.user)

    def restore(self, incidents: Iterable[Incident]) -> None:
        """Continue open incidents after a restart instead of opening duplicates."""
        for incident in incidents:
            self.incidents[(incident.ip, incident.category)] = incident

    # ── Web requests ──
    def _web_findings(self, r: HttpRequest) -> list[Finding]:
        limits, client, found = self.limits, self._client(r.ip), []
        decoded = decode(r.target)
        text = canonical(decoded)
        path = text.partition("?")[0]
        agent = r.user_agent.lower()
        if path == "/" and r.status == 200 and r.size:
            self._home_sizes.append(r.size)

        hits = rules.match(text, agent, canonical(decode(r.referer)) if len(r.referer) > 1 else "")
        by_category: dict[str, rules.Match] = {}
        for hit in hits:
            best = by_category.get(hit.rule.category)
            if best is None or hit.rule.severity > best.rule.severity:
                by_category[hit.rule.category] = hit
        for category, hit in by_category.items():
            severity, note = hit.rule.severity, ""
            if category == "sensitive_file" and self._was_served(path, r):
                severity, note = 90, "exposed"
            elif category == "recon" and r.status in (401, 403, 404):
                severity = 10
            evidence = self._evidence(r, decoded, hit.text, note)
            found.append(Finding(category, severity, hit.rule.title, "rule", evidence=evidence))

        if self.model and not {"sqli", "xss", "path_traversal", "command_injection", "known_exploit"} & by_category.keys():
            score, piece = self.model.score(r.target)
            if score >= self.model.threshold:
                evidence = self._evidence(r, decoded, "", "") | {"model_score": round(score, 3), "piece": _clean(piece, 300)}
                found.append(Finding("suspicious_request", 30, "Looks like an attack to the model", "model", evidence=evidence))

        requests = client.flood.add(r.ts)
        if requests >= limits.flood_requests:
            new = requests if requests == limits.flood_requests else 1
            found.append(Finding("http_flood", 65, f"{limits.flood_requests}+ requests in {limits.flood_window} seconds",
                                 "behaviour", new, self._evidence(r, decoded, "", "")))

        if r.status in (400, 403, 404, 405):
            if path not in client.missing_paths:
                client.missing.add(r.ts)
            client.missing_paths[path] = r.ts
            client.missing_paths.move_to_end(path)
            while len(client.missing_paths) > 500:
                client.missing_paths.popitem(last=False)
            # A broken page of your own also causes 404s, so most of this client's traffic must be misses.
            if client.missing.total >= limits.missing_pages and client.missing.total > client.ok.total:
                new = client.missing.total if client.missing.total == limits.missing_pages else 1
                found.append(Finding("content_scan", 40, f"{limits.missing_pages}+ different missing pages in "
                                     f"{limits.missing_window // 60} minutes", "behaviour", new,
                                     self._evidence(r, decoded, "", "")))
        elif r.status < 400:
            client.ok.add(r.ts)

        if (r.method == "POST" and _LOGIN_PATH.search(path)) or r.status == 401:
            tries = client.web_login.add(r.ts)
            if tries >= limits.web_logins:
                new = tries if tries == limits.web_logins else 1
                found.append(Finding("web_bruteforce", 60, f"{limits.web_logins}+ login attempts in "
                                     f"{limits.web_login_window // 60} minutes", "behaviour", new,
                                     self._evidence(r, decoded, "", "")))
        return found

    def _was_served(self, path: str, r: HttpRequest) -> bool:
        """Did the server really hand over the file?

        Many sites answer every unknown address with their home page and status 200. So a 200 only
        counts when its size differs from the home page and from what other secret paths returned.
        """
        if r.method == "HEAD" or r.status not in (200, 206) or r.size == 0:
            return False
        seen = self._secret_sizes.setdefault(r.size, set())
        if len(seen) < 10:
            seen.add(path)
        while len(self._secret_sizes) > 200:
            self._secret_sizes.popitem(last=False)
        return r.size not in self._home_sizes and len(seen) == 1

    @staticmethod
    def _evidence(r: HttpRequest, decoded: str, matched: str, note: str) -> dict:
        return {"ts": r.ts, "method": r.method or "?", "request": _clean(decoded), "raw": _clean(r.target),
                "status": r.status, "size": r.size, "agent": _clean(r.user_agent, 200), "matched": _clean(matched, 200),
                "note": note}

    # ── SSH ──
    def _ssh_findings(self, e: SshEvent) -> list[Finding]:
        limits, client = self.limits, self._client(e.ip)
        if e.kind == "accepted":
            failures = client.ssh_slow.add(e.ts, 0)
            if failures < limits.ssh_failures or e.method == "publickey":
                return []
            guessing = self._open((e.ip, "ssh_bruteforce"), e.ts)
            if guessing:
                guessing.statuses["accepted"] = guessing.statuses.get("accepted", 0) + 1
            line = {"ts": e.ts, "request": f"Login accepted for {_clean(e.user)} ({e.method}) after {failures} failures"}
            return [Finding("ssh_login_after_guessing", 90, "Login accepted after repeated failures", "behaviour", evidence=line)]

        # One failed login writes several lines. "Invalid user" and "Connection closed" are weak hints
        # that count only when the same sshd process logs no "Failed password" line of its own.
        count = e.count
        if e.kind == "weak":
            if e.pid in self._ssh_pids:
                return []
            self._ssh_pids[e.pid] = True
        elif self._ssh_pids.get(e.pid):
            self._ssh_pids[e.pid] = False
            count -= 1
        else:
            self._ssh_pids[e.pid] = False
        while len(self._ssh_pids) > 5000:
            self._ssh_pids.popitem(last=False)
        client.ssh_users[e.user] = None
        while len(client.ssh_users) > 200:
            client.ssh_users.popitem(last=False)
        if count <= 0:
            return []

        fast, slow = client.ssh_fast.add(e.ts, count), client.ssh_slow.add(e.ts, count)
        open_incident = self._open((e.ip, "ssh_bruteforce"), e.ts) is not None
        if fast < limits.ssh_failures and slow < limits.ssh_slow_failures and not open_incident:
            return []
        reason = (f"{limits.ssh_failures}+ failed logins in {limits.ssh_window // 60} minutes"
                  if fast >= limits.ssh_failures or slow < limits.ssh_slow_failures
                  else f"{limits.ssh_slow_failures}+ failed logins in a day")
        severity = 50 + (10 if slow >= 50 else 0) + (5 if len(client.ssh_users) >= 5 else 0)
        line = {"ts": e.ts, "request": f"Failed login as {_clean(e.user) or '(empty name)'}"}
        return [Finding("ssh_bruteforce", severity, reason, "behaviour", count if open_incident else slow, line)]

    # ── Incidents ──
    def _client(self, ip: str) -> Client:
        client = self.clients.get(ip)
        if client is None:
            client = self.clients[ip] = Client(self.limits)
            if len(self.clients) > MAX_CLIENTS:
                self.clients.popitem(last=False)
        else:
            self.clients.move_to_end(ip)
        return client

    def _open(self, key: tuple[str, str], ts: float) -> Incident | None:
        incident = self.incidents.get(key)
        return incident if incident and ts - incident.last_seen <= INCIDENT_GAP else None

    def _apply(self, ip: str, ts: float, findings: list[Finding], status: int | None = None,
               user: str | None = None) -> list[Incident]:
        changed = []
        for f in findings:
            key = (ip, f.category)
            incident = self._open(key, ts)
            if incident is None:
                incident = self.incidents[key] = Incident(self.server_id, ip, f.category, ts, ts)
                while len(self.incidents) > MAX_CLIENTS:
                    self.incidents.popitem(last=False)
            self.incidents.move_to_end(key)
            incident.first_seen, incident.last_seen = min(incident.first_seen, ts), max(incident.last_seen, ts)
            incident.count += f.count
            incident.reasons[f.reason] = incident.reasons.get(f.reason, 0) + f.count
            incident.how.add(f.how)
            if status is not None:
                incident.statuses[str(status)] = incident.statuses.get(str(status), 0) + 1
            if f.category == "ssh_bruteforce":
                incident.users = list(self._client(ip).ssh_users)[:50]
            elif user is not None and user not in incident.users:
                incident.users.append(user)
            if f.evidence:
                self._keep_evidence(incident, f)
            # Persistence is worth a little on top of the most serious single finding.
            volume = 10 if incident.count >= 100 else 5 if incident.count >= 10 else 0
            incident.severity = min(100, max(incident.severity, f.severity + volume))
            incident.dirty = True
            changed.append(incident)
        return changed

    @staticmethod
    def _keep_evidence(incident: Incident, f: Finding) -> None:
        item = f.evidence | {"reason": f.reason}
        if item.get("note") == "exposed":
            if item["request"] not in incident.exposed and len(incident.exposed) < 20:
                incident.exposed.append(item["request"])
            incident.evidence.insert(0, item)
        elif item["request"] not in {e["request"] for e in incident.evidence}:
            incident.evidence.append(item)
        # Keep the first ones and always the newest.
        if len(incident.evidence) > MAX_EVIDENCE:
            del incident.evidence[-2]


assert all(rule.category in CATEGORIES for rule in rules.RULES)
