import os

import threatmapx_agent as agent


def drain(source):
    lines = []
    while item := source.read():
        lines += item[1]
        source.sent()
    return lines


def test_reads_only_new_and_complete_lines(tmp_path):
    path = tmp_path / "access.log"
    path.write_text("old\n")
    source = agent.FileSource("web", str(path), {}, history=False)
    assert source.read() is None
    with path.open("a") as f:
        f.write("one\ntw")
        f.flush()
        assert drain(source) == ["one"]
        f.write("o\n")
        f.flush()
        assert drain(source) == ["two"]


def test_rotation_loses_nothing(tmp_path):
    path = tmp_path / "access.log"
    path.write_text("a\n")
    source = agent.FileSource("web", str(path), {}, history=True)
    assert drain(source) == ["a"]
    with path.open("a") as f:
        f.write("written just before rotation\n")
    os.rename(path, tmp_path / "access.log.1")
    path.write_text("first line of the new file\n")
    assert drain(source) == ["written just before rotation"]
    assert drain(source) == ["first line of the new file"]


def test_copytruncate_rotation(tmp_path):
    path = tmp_path / "access.log"
    path.write_text("a long line here\n")
    source = agent.FileSource("web", str(path), {}, history=True)
    drain(source)
    with path.open("r+") as f:
        f.truncate(0)
        f.write("new\n")
    assert drain(source) == ["new"]


def test_crash_after_sending_repeats_the_same_batch_id(tmp_path):
    path, state = tmp_path / "access.log", {}
    path.write_text("a\nb\n")
    first = agent.FileSource("web", str(path), state, history=True).read()
    with path.open("a") as f:
        f.write("c\n")
    source = agent.FileSource("web", str(path), state, history=True)  # started again before sent()
    assert source.read() == first
    source.sent()
    assert drain(source) == ["c"]


def test_large_file_is_sent_in_batches(tmp_path):
    path = tmp_path / "access.log"
    path.write_text("".join(f"{i}\n" for i in range(5001)))
    source = agent.FileSource("web", str(path), {}, history=True)
    assert len(source.read()[1]) == agent.MAX_LINES
    source.sent()
    assert len(drain(source)) == 5001 - agent.MAX_LINES


def test_firewall_refuses_dangerous_addresses(monkeypatch):
    scripts = []
    monkeypatch.setattr(agent.shutil, "which", lambda _: "/usr/sbin/nft")
    monkeypatch.setattr(agent.subprocess, "run", lambda *a, **k: scripts.append(k["input"].decode()) or type("R", (), {"returncode": 0}))
    firewall = agent.Firewall(True, protected=["45.9.9.9"])
    block = [{"ip": ip, "expires": None} for ip in
             ("127.0.0.1", "10.0.0.1", "45.9.9.9", "45.7.7.7", "45.155.0.9", "x; flush ruleset", "2a01:4f8:1:2::/64")]
    firewall.apply(block, never_block=["45.7.0.0/16"])
    assert "{ 45.155.0.9 }" in scripts[0] and "{ 2a01:4f8:1:2::/64 }" in scripts[0]
    assert "127.0.0.1" not in scripts[0] and "45.9.9.9" not in scripts[0] and "45.7.7.7" not in scripts[0] and "flush" not in scripts[0]
    firewall.apply(block, never_block=["45.7.0.0/16"])
    assert len(scripts) == 1  # nothing changed, so nothing is rewritten


def test_rescue_port_is_let_through_before_any_block(monkeypatch):
    scripts = []
    monkeypatch.setattr(agent.shutil, "which", lambda _: "/usr/sbin/nft")
    monkeypatch.setattr(agent.subprocess, "run", lambda *a, **k: scripts.append(k["input"].decode()) or type("R", (), {"returncode": 0}))
    agent.Firewall(True, [], rescue_port=2222, ssh_port=22).apply([{"ip": "45.155.0.9", "expires": None}], [])
    assert scripts[0].index("tcp dport 2222 accept") < scripts[0].index("@v4 counter drop") and "tcp dport 2222 redirect to :22" in scripts[0]
