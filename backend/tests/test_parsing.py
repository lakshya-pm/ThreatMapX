import json
from datetime import UTC, datetime

import pytest

from threatmapx.normalize import canonical, decode
from threatmapx.parsers import client_key, guess_source, parse_access, parse_ssh

NOW = datetime(2026, 12, 23, tzinfo=UTC).timestamp()


def access(request, ip="45.155.0.9", status=404, agent="Mozilla/5.0"):
    return f'{ip} - - [23/Dec/2026:10:00:00 +0530] "{request}" {status} 153 "-" "{agent}"'


def test_combined_log_line():
    r = parse_access(access("GET /a?b=1 HTTP/1.1"))
    assert (r.ip, r.method, r.target, r.status, r.size, r.user_agent) == ("45.155.0.9", "GET", "/a?b=1", 404, 153, "Mozilla/5.0")
    assert datetime.fromtimestamp(r.ts, UTC).isoformat() == "2026-12-23T04:30:00+00:00"


def test_common_format_and_vhost_prefix():
    assert parse_access('45.1.1.1 - bob [23/Dec/2026:10:00:00 +0000] "GET / HTTP/1.0" 200 -').size == 0
    assert parse_access('example.com:443 ' + access("GET / HTTP/1.1")).ip == "45.155.0.9"


def test_escaped_quotes_cannot_forge_a_status_code():
    r = parse_access(access(r'GET /\" 200 1 \"x\" \"y\" HTTP/1.1'))
    assert r.status == 404


def test_junk_on_the_http_port_is_kept_as_a_request():
    r = parse_access(access(r"\x16\x03\x01\x00"))
    assert r.method == "" and r.target == r"\x16\x03\x01\x00"


@pytest.mark.parametrize("line", ["", "hello", "GET / HTTP/1.1", '999.1.1.1 - - [23/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1',
                                  '1.1.1.1 - - [99/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1'])
def test_unreadable_lines_return_none(line):
    assert parse_access(line) is None


def test_ipv6_is_grouped_by_64():
    assert client_key("2a01:4f8:1:2:aaaa::1") == client_key("2a01:4f8:1:2:bbbb::9") == "2a01:4f8:1:2::/64"
    assert client_key("::ffff:45.1.1.1") == "45.1.1.1"


def ssh(message, process="sshd"):
    return parse_ssh(f"Dec 10 06:55:46 host {process}[24200]: {message}", now=NOW)


def test_ssh_messages():
    e = ssh("Failed password for invalid user web master from 45.1.1.1 port 38926 ssh2")
    assert (e.kind, e.user, e.ip, e.pid) == ("failed", "web master", "45.1.1.1", 24200)
    assert ssh("Accepted publickey for bob from 45.1.1.1 port 1 ssh2: ED25519 SHA256:abc").method == "publickey"
    assert ssh("message repeated 5 times: [ Failed password for root from 45.1.1.1 port 1 ssh2]").count == 5
    assert ssh("Connection closed by authenticating user root 45.1.1.1 port 22 [preauth]").kind == "weak"
    assert ssh("Server listening on 0.0.0.0 port 22.") is None


def test_ssh_user_name_cannot_frame_another_address():
    """Anyone can log in as the user "x from 8.8.8.8 port 22 ssh2". sshd writes the real address last."""
    e = ssh("Failed password for invalid user x from 8.8.8.8 port 22 ssh2 from 45.1.1.1 port 5555 ssh2")
    assert e.ip == "45.1.1.1"
    assert ssh("Invalid user x from 8.8.8.8 port 22 from 45.1.1.1 port 5555").ip == "45.1.1.1"


def test_new_openssh_process_name_and_iso_time():
    e = parse_ssh("2026-12-23T10:00:00.123456+05:30 host sshd-session[7]: Failed password for root from 45.1.1.1 port 1 ssh2")
    assert datetime.fromtimestamp(e.ts, UTC).hour == 4
    assert ssh("Failed password for root from 45.1.1.1 port 1 ssh2", "sshd-session").ip == "45.1.1.1"


def test_syslog_time_without_year_uses_last_december():
    january = datetime(2027, 1, 2, tzinfo=UTC).timestamp()
    e = parse_ssh("Dec 31 23:00:00 host sshd[1]: Failed password for root from 45.1.1.1 port 1 ssh2", 330, january)
    assert datetime.fromtimestamp(e.ts, UTC).isoformat() == "2026-12-31T17:30:00+00:00"


@pytest.mark.parametrize("hidden", [
    "/?q=1+union+select+2", "/?q=1%20UNION%20SELECT%202", "/?q=1%2520union%2520select%25202", "/?q=1/**/union/*x*/select/**/2",
    "/?q=1%u0020union%u0020select%u00202", "/?q=1%09union%0bselect%0c2", r"/?q=1\x20union\x20select\x202", "/?q=1&#32;union&#32;select&#32;2",
])
def test_every_hiding_trick_gives_the_same_text(hidden):
    assert canonical(decode(hidden)) == "/?q=1 union select 2"


def test_plus_is_a_space_only_in_the_query():
    assert decode("/c++/x?q=a+b") == "/c++/x?q=a b"


def test_guess_source():
    assert guess_source([access("GET / HTTP/1.1")]) == "web"
    assert guess_source(["Dec 10 06:55:46 host sshd[1]: hello"]) == "ssh"
    assert guess_source(["a,b,c", "1,2,3"]) is None


CADDY = {
    "level": "info", "ts": 1766520000.25, "logger": "http.log.access.log0", "msg": "handled request",
    "request": {"remote_ip": "198.51.100.7", "remote_port": "41342", "client_ip": "45.155.0.9", "proto": "HTTP/2.0", "method": "GET",
                "host": "example.com", "uri": "/?id=1%27%20or%201=1--", "headers": {"User-Agent": ["curl/8"], "Referer": ["https://a.example/"]}},
    "bytes_read": 0, "user_id": "", "duration": 0.0009, "size": 10900, "status": 200, "resp_headers": {"Server": ["Caddy"]}}


def test_caddy_access_log():
    r = parse_access(json.dumps(CADDY))
    assert (r.ip, r.target, r.status, r.size, r.user_agent, r.ts) == ("45.155.0.9", "/?id=1%27%20or%201=1--", 200, 10900, "curl/8", 1766520000.25)
    assert guess_source([json.dumps(CADDY)]) == "web"


@pytest.mark.parametrize("line", ['{"level":"info","msg":"started"}', "{", '{"a":' * 3000, '{"request": 3}', json.dumps(CADDY | {"ts": "x"}), json.dumps(CADDY | {"status": None})])
def test_other_caddy_lines_are_skipped(line):
    assert parse_access(line) is None
