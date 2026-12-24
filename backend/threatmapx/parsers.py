"""Turn raw log lines into typed events. Unknown lines return None and are only counted."""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone


@dataclass(slots=True)
class HttpRequest:
    ts: float
    ip: str
    method: str
    target: str
    status: int
    size: int
    referer: str
    user_agent: str


@dataclass(slots=True)
class SshEvent:
    ts: float
    ip: str
    user: str
    kind: str  # "failed", "weak" (a hint of a failed login) or "accepted"
    pid: int
    count: int = 1
    method: str = ""


def client_key(raw: str) -> str | None:
    """Canonical client address. IPv6 is grouped by /64, the block one customer normally controls."""
    try:
        ip = ipaddress.ip_address(raw.strip("[]"))
    except ValueError:
        return None
    if ip.version == 6:
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


# ── Web access logs: common and combined format with an optional vhost in front, or Caddy's JSON ───────────────
_QUOTED = r'"((?:[^"\\]|\\.)*)"'
_ACCESS = re.compile(
    r"^(?:[\w.\-]+(?::\d+)? )?"
    r"(?P<ip>[0-9a-fA-F:.]+) \S+ .{0,256}?\[(?P<ts>\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] "
    + _QUOTED.replace("(", "(?P<req>", 1)
    + r" (?P<status>\d{3}) (?P<size>\d+|-)"
    + r"(?: " + _QUOTED.replace("(", "(?P<ref>", 1) + " " + _QUOTED.replace("(", "(?P<ua>", 1) + ")?"
)
_MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def _access_time(text: str) -> float:
    # Hand-rolled because strptime dominates the cost of parsing a line.
    offset = (int(text[22:24]) * 60 + int(text[24:26])) * (-1 if text[21] == "-" else 1)
    return datetime(
        int(text[7:11]), _MONTHS[text[3:6]], int(text[0:2]),
        int(text[12:14]), int(text[15:17]), int(text[18:20]),
        tzinfo=timezone(timedelta(minutes=offset)),
    ).timestamp()


def _parse_caddy(line: str) -> HttpRequest | None:
    """Caddy writes one JSON object per request."""
    try:
        entry = json.loads(line)
        request = entry["request"]
        ip = client_key(request.get("client_ip") or request["remote_ip"])
        if ip is None:
            return None
        headers = request.get("headers") or {}
        return HttpRequest(
            ts=float(entry["ts"]), ip=ip, method=str(request["method"]).upper(), target=str(request["uri"]),
            status=int(entry["status"]), size=int(entry["size"]), referer=str((headers.get("Referer") or [""])[0]),
            user_agent=str((headers.get("User-Agent") or [""])[0]))
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
        return None


def parse_access(line: str) -> HttpRequest | None:
    if line.startswith("{"):
        return _parse_caddy(line)
    m = _ACCESS.match(line)
    if not m:
        return None
    ip = client_key(m["ip"])
    if ip is None:
        return None
    try:
        ts = _access_time(m["ts"])
    except (ValueError, KeyError):
        return None
    request = m["req"]
    method, _, rest = request.partition(" ")
    target, _, protocol = rest.rpartition(" ")
    if not protocol.startswith("HTTP/"):
        target = rest
    if not method.isalpha() or not target:  # TLS bytes or other junk sent to the HTTP port
        method, target = "", request
    size = m["size"]
    return HttpRequest(
        ts=ts, ip=ip, method=method.upper(), target=target, status=int(m["status"]),
        size=0 if size == "-" else int(size), referer=m["ref"] or "", user_agent=m["ua"] or "",
    )


# ── OpenSSH ───────────────────────────────────────────────────────────────────────────────────
# OpenSSH 9.8 moved the per-connection process to "sshd-session"; 10.0 added "sshd-auth".
_SYSLOG = re.compile(
    r"^(?:(?P<iso>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d))"
    r"|(?P<bsd>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d)) \S+ sshd(?:-session|-auth)?\[(?P<pid>\d+)\]: (?P<msg>.*)$"
)
# The user name is chosen by the attacker and may itself contain "from 8.8.8.8 port 22".
# The greedy user group plus the end anchor always picks the address that sshd wrote last.
_FAILED = re.compile(
    r"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2)?(?:: .*)?$"
)
_ACCEPTED = re.compile(r"^Accepted (?P<method>\S+) for (?P<user>.*) from (?P<ip>\S+) port \d+(?: ssh2)?(?:: .*)?$")
_INVALID = re.compile(r"^Invalid user (?P<user>.*) from (?P<ip>\S+?)(?: port \d+)?$")
_CLOSED = re.compile(
    r"^(?:Connection (?:closed|reset) by|Disconnected from) "
    r"(?:authenticating|invalid) user (?P<user>.*) (?P<ip>\S+) port \d+ \[preauth\]$"
)
_REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[ ?(?P<msg>.*)\]$")


def _syslog_time(m: re.Match[str], tz_offset_minutes: int, now: float | None) -> float | None:
    if m["iso"]:
        return datetime.fromisoformat(m["iso"].replace(",", ".")).timestamp()
    # Classic syslog stamps have neither year nor zone: use the sender's zone and the latest past year.
    tz = timezone(timedelta(minutes=tz_offset_minutes))
    current = datetime.fromtimestamp(now, tz) if now is not None else datetime.now(tz)
    text = m["bsd"]
    for year in (current.year, current.year - 1):
        try:
            stamp = datetime(year, _MONTHS[text[0:3]], int(text[4:6]), int(text[7:9]),
                             int(text[10:12]), int(text[13:15]), tzinfo=tz)
        except (ValueError, KeyError):
            continue
        if stamp <= current + timedelta(days=1):
            return stamp.timestamp()
    return None


def parse_ssh(line: str, tz_offset_minutes: int = 0, now: float | None = None) -> SshEvent | None:
    m = _SYSLOG.match(line)
    if not m:
        return None
    msg, count = m["msg"].rstrip(), 1
    if repeated := _REPEATED.match(msg):
        msg, count = repeated["msg"], min(int(repeated["n"]), 1000)
    for pattern, kind in ((_FAILED, "failed"), (_ACCEPTED, "accepted"), (_INVALID, "weak"), (_CLOSED, "weak")):
        hit = pattern.match(msg)
        if not hit:
            continue
        groups = hit.groupdict()
        if groups.get("method") == "none":  # the client only asked which methods exist
            return None
        ip = client_key(groups["ip"])
        ts = _syslog_time(m, tz_offset_minutes, now)
        if ip is None or ts is None:
            return None
        return SshEvent(ts, ip, groups["user"][:64], kind, int(m["pid"]), count, groups.get("method") or "")
    return None


def guess_source(lines: list[str]) -> str | None:
    """Work out what kind of log an uploaded file is, from its first lines."""
    sample = [line for line in lines[:200] if line.strip()]
    access = sum(parse_access(line) is not None for line in sample)
    ssh = sum(_SYSLOG.match(line) is not None for line in sample)
    if max(access, ssh) == 0:
        return None
    return "web" if access >= ssh else "ssh"
