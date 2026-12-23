import sqlite3
import time

from helpers import ATTACKER, Agent, attack, policy, stamp

from threatmapx import totals
from threatmapx.store import Store


def get(client):
    return client.get("/api/totals").json()


def test_a_real_attack_counts_and_a_block_counts_once_confirmed(client, agent):
    policy(client)
    agent.logs(attack(), attack("45.155.0.10"))
    agent.sync()
    t = get(client)
    assert (t["attacks"], t["attackers"], t["blocked"], t["days"], t["hours"], t["lines"]) == (2, 2, 0, 1, 1, 2)
    agent.sync(applied=[ATTACKER])
    agent.sync(applied=[ATTACKER])
    assert get(client)["blocked"] == 1


def test_uploads_test_servers_old_lines_and_own_addresses_do_not_count(client, agent):
    client.post("/api/upload?name=a.log", content=attack())
    lab = Agent(client, test=True)
    client.post("/api/blocks", json={"ip": ATTACKER})
    lab.logs(attack())
    lab.sync(applied=[ATTACKER])
    agent.logs(attack("45.155.0.11").replace(stamp(), stamp(time.time() - 86400)))
    policy(client, never_block=["45.155.0.12"])
    agent.logs(attack("45.155.0.12"))
    t = get(client)
    assert (t["attacks"], t["attackers"], t["blocked"], t["days"], t["since"]) == (0, 0, 0, 0, None)


def test_a_false_alarm_is_counted_apart(client, agent):
    agent.logs(attack(), attack("45.155.0.10"), attack("45.155.0.11"))
    first, second, _ = client.get("/api/incidents").json()
    client.patch(f"/api/incidents/{first['id']}", json={"status": "false_alarm"})
    client.patch(f"/api/incidents/{second['id']}", json={"status": "handled"})
    t = get(client)
    assert (t["attacks"], t["reviewed"], t["false_alarms"]) == (2, 2, 1)


def test_totals_survive_pruning_and_removing_the_server(client, agent, app):
    policy(client)
    agent.logs(attack(), attack("45.155.0.10"))
    agent.sync(applied=[ATTACKER])
    client.patch(f"/api/incidents/{client.get('/api/incidents').json()[0]['id']}", json={"status": "false_alarm"})
    before = get(client)
    totals.prune(app.state.service.store, 0)
    assert client.get("/api/incidents").json() == [] and get(client) == before
    totals.prune(app.state.service.store, 0)
    client.delete(f"/api/servers/{client.get('/api/servers').json()[0]['id']}")
    assert get(client) == before


def test_a_database_from_an_earlier_version_is_upgraded(tmp_path):
    db = sqlite3.connect(tmp_path / "old.db")
    db.execute("CREATE TABLE servers(id INTEGER PRIMARY KEY, name TEXT, kind TEXT, token_hash TEXT, created REAL, country TEXT, last_seen REAL, "
               "agent_version TEXT, blocking TEXT, blocking_detail TEXT, applied TEXT, lines INTEGER, unread_lines INTEGER)")
    db.execute("CREATE TABLE blocks(id INTEGER PRIMARY KEY, ip TEXT, reason TEXT, made_by TEXT, incident_id INTEGER, created REAL, expires REAL, removed REAL)")
    db.close()
    assert totals.view(Store(tmp_path / "old.db"))["attacks"] == 0
