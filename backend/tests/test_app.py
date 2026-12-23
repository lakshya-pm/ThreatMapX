import gzip

import pytest
from fastapi.testclient import TestClient
from helpers import ATTACKER, attack, failed_login, policy

from threatmapx.app import create_app
from threatmapx.blocking import refuse_reason
from threatmapx.config import Settings


# ── Access ──
@pytest.mark.parametrize("method, path", [
    ("GET", "/api/overview"), ("GET", "/api/totals"), ("GET", "/api/incidents"), ("PATCH", "/api/incidents/1"), ("GET", "/api/incidents/1/model"), ("GET", "/api/servers"),
    ("POST", "/api/servers"), ("DELETE", "/api/servers/1"), ("POST", "/api/upload"), ("GET", "/api/blocks"), ("POST", "/api/blocks"),
    ("DELETE", "/api/blocks/1"), ("GET", "/api/policy"), ("PUT", "/api/policy"), ("GET", "/api/news"), ("GET", "/api/model"), ("POST", "/api/logout"),
    ("POST", "/api/agent/logs"), ("POST", "/api/agent/sync"),
])
def test_nothing_works_without_logging_in(app, method, path):
    with TestClient(app) as c:
        assert c.request(method, path, json={}).status_code == 401


def test_password_guessing_is_limited(app):
    with TestClient(app) as c:
        codes = [c.post("/api/login", json={"password": "no"}).status_code for _ in range(11)]
        assert codes == [401] * 10 + [429]
        assert c.post("/api/login", json={"password": "correct horse"}).status_code == 429


def test_another_website_cannot_use_the_session(client):
    body = {"ip": ATTACKER}
    assert client.post("/api/blocks", json=body, headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.post("/api/blocks", json=body, headers={"Origin": "http://testserver"}).status_code == 201


def test_live_updates_need_a_session_and_deliver_incidents(app, client, agent):
    from starlette.websockets import WebSocketDisconnect
    with pytest.raises(WebSocketDisconnect), TestClient(app).websocket_connect("/api/live") as ws:
        ws.receive_json()
    with client.websocket_connect("/api/live") as ws:
        agent.logs(attack())
        message = ws.receive_json()
        assert message["type"] == "incident" and message["incident"]["category"] == "sqli"


def test_first_start_makes_a_password_that_survives_a_restart(tmp_path):
    settings = Settings(data_dir=tmp_path, password="", geoip_db=tmp_path / "none", frontend_dir=tmp_path / "none")
    password = create_app(settings).state.auth.new_password
    again = create_app(settings).state.auth
    assert again.new_password is None and again.login(password, "x")


# ── Ingest ──
def test_logs_become_an_incident(client, agent):
    assert agent.logs(attack(), attack(), "nonsense").json() == {"read": 3, "unread": 1, "incidents": 1}
    (incident,) = client.get("/api/incidents").json()
    assert incident["count"] == 2 and incident["level"] == "high" and "2 requests" in incident["summary"]
    assert incident["evidence"][0]["matched"] == "union select"
    assert client.get("/api/overview").json()["lines"] == 3


def test_a_resent_batch_is_counted_once(client, agent):
    agent.logs(attack(), batch="same-batch-id")
    assert agent.logs(attack(), batch="same-batch-id").json()["duplicate"]
    assert client.get("/api/incidents").json()[0]["count"] == 1


def test_a_restart_continues_the_same_incident(client, agent, app):
    agent.logs(attack())
    app.state.service.detectors.clear()
    agent.logs(attack())
    (incident,) = client.get("/api/incidents").json()
    assert incident["count"] == 2


def test_failed_batch_leaves_nothing_behind(app, agent, monkeypatch):
    service = app.state.service
    monkeypatch.setattr(service.store, "save_incident", lambda *a: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        agent.logs(attack(), batch="broken-batch")
    monkeypatch.undo()
    assert agent.logs(attack(), batch="broken-batch").json()["incidents"] == 1


def test_upload(client):
    lines = "\n".join([attack()] * 3).encode()
    for name, data in (("a.log", lines), ("a.log.gz", gzip.compress(lines))):
        result = client.post(f"/api/upload?name={name}", content=data).json()
        assert result["source"] == "web" and result["incidents"] == 1
    assert client.post("/api/upload", content=b"a,b\n1,2\n").status_code == 422
    bomb = gzip.compress(b"0" * (65 * 1024 * 1024))
    assert len(bomb) < 100_000 and client.post("/api/upload", content=bomb).status_code == 413


def test_status_changes(client, agent):
    agent.logs(attack())
    key = client.get("/api/incidents").json()[0]["id"]
    client.patch(f"/api/incidents/{key}", json={"status": "handled"})
    agent.logs(attack())
    assert client.get("/api/incidents").json()[0]["status"] == "open"
    client.patch(f"/api/incidents/{key}", json={"status": "false_alarm"})
    agent.logs(attack())
    assert client.get("/api/incidents").json()[0]["status"] == "false_alarm"


# ── Blocking ──
def test_block_is_active_only_when_an_agent_says_so(client, agent):
    agent.sync()
    block = client.post("/api/blocks", json={"ip": ATTACKER, "hours": 1}).json()
    assert block["active_on"] == [] and block["waiting_on"] == ["web-1"]
    assert agent.sync()["blocks"][0]["ip"] == ATTACKER
    agent.sync(applied=[ATTACKER])
    assert client.get("/api/blocks").json()[0]["active_on"] == ["web-1"]
    client.delete(f"/api/blocks/{block['id']}")
    assert agent.sync()["blocks"] == []


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.168.1.1", "::1", "fe80::1", "169.254.169.254", "104.16.0.1", "2606:4700::1",
                                "0.0.0.0/0", "45.0.0.0/8", "nonsense", ""])
def test_addresses_that_must_never_be_blocked(ip, client):
    assert client.post("/api/blocks", json={"ip": ip}).status_code == 422 or refuse_reason(ip, [])


def test_never_block_list(client, agent):
    client.post("/api/blocks", json={"ip": ATTACKER})
    assert policy(client, never_block=["45.155.0.0/24"]).status_code == 200
    assert agent.sync()["blocks"] == []
    assert client.post("/api/blocks", json={"ip": ATTACKER}).status_code == 422
    assert policy(client, never_block=["home"]).status_code == 422


def test_automatic_blocking_is_off_until_turned_on(client, agent):
    agent.logs(attack())
    assert client.get("/api/blocks").json() == []
    policy(client)
    agent.logs(attack("45.155.0.10"))
    (block,) = client.get("/api/blocks").json()
    assert block["ip"] == "45.155.0.10" and block["made_by"] == "policy"


def test_owner_who_mistypes_a_password_is_not_locked_out(client, agent):
    policy(client, min_severity=35)
    agent.logs(failed_login(kind="Accepted", pid=99), source="ssh")
    agent.logs(*[failed_login(pid=i) for i in range(8)], source="ssh")
    assert client.get("/api/incidents").json()[0]["category"] == "ssh_bruteforce"
    assert client.get("/api/blocks").json() == []
    agent.logs(*[failed_login("45.155.0.77", pid=100 + i) for i in range(8)], source="ssh")
    assert [b["ip"] for b in client.get("/api/blocks").json()] == ["45.155.0.77"]


def test_deleting_a_server_removes_its_data_and_token(client, agent):
    agent.logs(attack())
    key = client.get("/api/servers").json()[0]["id"]
    client.delete(f"/api/servers/{key}")
    assert client.get("/api/incidents").json() == [] and agent.logs(attack()).status_code == 401


def test_you_cannot_block_the_address_you_are_using(tmp_path):
    settings = Settings(data_dir=tmp_path, password="x", trusted_proxies=1, geoip_db=tmp_path / "none", frontend_dir=tmp_path / "none")
    with TestClient(create_app(settings), headers={"X-Forwarded-For": ATTACKER}) as c:
        c.post("/api/login", json={"password": "x"})
        assert "using now" in c.post("/api/blocks", json={"ip": ATTACKER}).json()["detail"]
        assert c.post("/api/blocks", json={"ip": "45.155.0.10"}).status_code == 201
