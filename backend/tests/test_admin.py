import pytest
from fastapi.testclient import TestClient
from helpers import ATTACKER, attack, policy

from threatmapx import admin
from threatmapx.app import create_app
from threatmapx.config import Settings


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("THREATMAPX_DATA_DIR", str(tmp_path))

    def call(*args):
        capsys.readouterr()
        admin.main(list(args))
        return capsys.readouterr().out.strip()
    return call


def test_a_new_password_works_at_once_and_ends_sessions(run, tmp_path):
    with TestClient(create_app(Settings(data_dir=tmp_path, password="", geoip_db=tmp_path / "none", frontend_dir=tmp_path / "none"))) as c:
        first, second = run("password"), run("password")
        assert c.post("/api/login", json={"password": first}).status_code == 401
        assert c.post("/api/login", json={"password": second}).status_code == 200
        run("password")
        assert c.get("/api/overview").status_code == 401


def test_a_token_from_the_command_line_works(run, app):
    with TestClient(app) as c:
        token = run("add-server", "This server")
        assert c.post("/api/agent/sync", json={"version": "3", "blocking": "off"}, headers={"Authorization": f"Bearer {token}"}).status_code == 200


def test_getting_back_in(run, client, agent):
    policy(client)
    agent.logs(attack(), attack("45.155.0.10"))
    assert len(agent.sync()["blocks"]) == 2
    run("protect", ATTACKER)
    assert [b["ip"] for b in agent.sync()["blocks"]] == ["45.155.0.10"]
    assert agent.sync()["never_block"] == [f"{ATTACKER}/32"]
    assert "Blocks lifted: 1" in run("unblock-all")
    assert agent.sync()["blocks"] == [] and not client.get("/api/policy").json()["auto_block"]
    assert "Attacks detected     1 from 1 addresses" in run("totals")
    with pytest.raises(SystemExit):
        run("protect", "nonsense")
