#!/usr/bin/env python3
"""ThreatMapX agent: sends new log lines to your ThreatMapX server and applies its block list.

One file, Python 3.8 or newer, no packages to install. It only makes outgoing connections.

  Try it:      python3 threatmapx_agent.py run --server https://monitor.example.com --token tmx_... \\
                   --web /var/log/nginx/access.log --ssh /var/log/auth.log
  Keep it on:  sudo python3 threatmapx_agent.py install (same options)   creates a systemd service
  Remove it:   sudo python3 threatmapx_agent.py uninstall
"""
import argparse
import glob
import grp
import hashlib
import ipaddress
import json
import os
import queue
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "3.1.0"
MAX_LINES = 2000
MAX_READ = 2 * 1024 * 1024
MAX_LINE = 16000
SYNC_SECONDS = 10
TABLE = "threatmapx"
UNIT = "/etc/systemd/system/threatmapx-agent.service"
CONFIG = "/etc/threatmapx/agent.json"
SECRET = "/etc/threatmapx/token.env"
STATE_LINK = "/var/lib/threatmapx-agent"
PROGRAM = "/usr/local/lib/threatmapx/threatmapx_agent.py"


def log(message):
    print(message, flush=True)


# ── Talking to the server ─────────────────────────────────────────────────────────────────────
class Api:
    def __init__(self, server, token):
        self.server, self.token = server.rstrip("/"), token

    def post(self, path, body):
        request = urllib.request.Request(
            self.server + path, json.dumps(body).encode(), method="POST",
            headers={"Content-Type": "application/json", "Authorization": "Bearer " + self.token,
                     "User-Agent": "threatmapx-agent/" + VERSION})
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read())


def timezone_offset():
    """Minutes east of UTC. Classic SSH log lines carry local time without saying which zone."""
    return int(-(time.altzone if time.localtime().tm_isdst > 0 else time.timezone) / 60)


# ── Following log files ───────────────────────────────────────────────────────────────────────
class FileSource:
    """Follows one file through log rotation, and remembers its position across restarts.

    The end of a batch is saved before it is sent. After a crash the same bytes are sent again with the
    same batch id, and the server ignores a batch it has already counted.
    """

    def __init__(self, kind, path, state, history):
        self.kind, self.path = kind, path
        self.state = state.setdefault(path, {})
        self.handle = None
        self.history = history
        self.batch_end = None

    def _open(self):
        try:
            handle = open(self.path, "rb")
        except OSError as error:
            if self.state.get("warned") != str(error):
                log("cannot read %s: %s" % (self.path, error))
                self.state["warned"] = str(error)
            return False
        info = os.fstat(handle.fileno())
        self.state.pop("warned", None)
        if self.state.get("inode") != info.st_ino:
            known = "inode" in self.state  # a new file after rotation is read from its start
            self.state.update(inode=info.st_ino, offset=0 if known or self.history else info.st_size, pending=None)
        self.handle = handle
        return True

    def read(self):
        """Return (batch id, lines) or None when there is nothing new."""
        if self.handle is None and not self._open():
            return None
        size = os.fstat(self.handle.fileno()).st_size
        if size < self.state["offset"]:  # truncated in place (logrotate copytruncate)
            self.state.update(offset=0, pending=None)
        start, pending = self.state["offset"], self.state.get("pending")
        self.handle.seek(start)
        data = self.handle.read(pending - start if pending else MAX_READ)
        if not pending:
            end = data.rfind(b"\n") + 1
            if end == 0 and len(data) == MAX_READ:
                end = len(data)  # a single absurdly long line: skip over it
            data = data[:end]
            lines = data.split(b"\n")
            if len(lines) > MAX_LINES:
                data = b"\n".join(lines[:MAX_LINES]) + b"\n"
        if not data:
            self._follow_rotation()
            return None
        self.batch_end = self.state["pending"] = start + len(data)
        name = "%s|%s|%s|" % (self.path, self.state["inode"], start)
        batch = hashlib.sha256(name.encode() + data).hexdigest()[:40]
        lines = [line.decode("utf-8", "replace")[:MAX_LINE] for line in data.split(b"\n") if line.strip()]
        return batch, lines

    def sent(self):
        self.state.update(offset=self.batch_end, pending=None)

    def _follow_rotation(self):
        """Move to the new file only after the old one has been read to its end."""
        try:
            if os.stat(self.path).st_ino == self.state["inode"]:
                return
        except OSError:
            return
        self.handle.close()
        self.handle = None


class JournalSource:
    """Follows the systemd journal, for servers that have no /var/log/auth.log."""
    kind, path = "ssh", "journal"

    def __init__(self, history):
        since = ["--since", "-1day"] if history else ["-n", "0"]
        command = ["journalctl", "-f", "-o", "short-iso", "--no-pager", "-t", "sshd", "-t", "sshd-session", "-t", "sshd-auth"]
        self.lines, self.waiting = queue.Queue(20000), None
        self.process = subprocess.Popen(command + since, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        for line in self.process.stdout:
            self.lines.put(line.decode("utf-8", "replace").rstrip("\n")[:MAX_LINE])
        log("journalctl stopped")
        os.kill(os.getpid(), signal.SIGTERM)  # let systemd start the agent again

    def read(self):
        if self.waiting is None:
            lines = []
            while len(lines) < MAX_LINES and not self.lines.empty():
                lines.append(self.lines.get())
            if not lines:
                return None
            self.waiting = (hashlib.sha256(os.urandom(16)).hexdigest()[:40], lines)
        return self.waiting

    def sent(self):
        self.waiting = None


# ── Blocking ──────────────────────────────────────────────────────────────────────────────────
class Firewall:
    """Keeps blocked addresses in our own nftables table. No other firewall rule is touched.

    The rule sits in the prerouting hook, before Docker forwards packets to published ports. A rule in
    the usual input chain would never see traffic to a container.

    The rescue port is a second way in to SSH that no block applies to, so a wrong block can't lock you out.
    """

    def __init__(self, enabled, protected, rescue_port=None, ssh_port=22):
        self.enabled, self.protected = enabled, protected
        self.rescue_port, self.ssh_port = rescue_port, ssh_port
        self.state, self.detail = ("active" if enabled else "off"), ""
        self.current = None
        if enabled and not shutil.which("nft"):
            self.state, self.detail = "error", "nftables is not installed (try: apt install nftables)"

    def _allowed(self, network, never_block):
        # The server checks this too. Checking again here means a mistake there can't lock you out.
        if not network.network_address.is_global:
            return False
        for entry in list(never_block) + self.protected:
            other = ipaddress.ip_network(entry, strict=False)
            if other.version == network.version and other.overlaps(network):
                return False
        return True

    def apply(self, blocks, never_block):
        if not self.enabled or not shutil.which("nft"):
            return
        now, v4, v6, wanted = time.time(), [], [], set()
        for block in blocks:
            try:
                network = ipaddress.ip_network(block["ip"], strict=False)
            except ValueError:
                continue
            if not self._allowed(network, never_block):
                continue
            seconds = int(block["expires"] - now) if block["expires"] else None
            if seconds is not None and seconds <= 0:
                continue
            address = str(network.network_address) if network.version == 4 else str(network)
            # The kernel drops each entry at its end time by itself, even if this agent has stopped.
            (v4 if network.version == 4 else v6).append(address + (" timeout %ds" % seconds if seconds else ""))
            wanted.add((block["ip"], block["expires"]))
        if wanted == self.current:
            return

        def named_set(name, kind, flags, items):
            elements = " elements = { %s }" % ", ".join(items) if items else ""
            return "  set %s { type %s; flags %s;%s }\n" % (name, kind, flags, elements)

        open_door = "    tcp dport %d accept\n" % self.rescue_port if self.rescue_port else ""
        rescue = ("  chain rescue { type nat hook prerouting priority dstnat; policy accept;\n"
                  "    tcp dport %d redirect to :%d\n  }\n" % (self.rescue_port, self.ssh_port)) if self.rescue_port else ""
        script = (
            "table inet {t} {{}}\ndelete table inet {t}\ntable inet {t} {{\n".format(t=TABLE)
            + named_set("v4", "ipv4_addr", "timeout", v4) + named_set("v6", "ipv6_addr", "interval, timeout", v6)
            + "  chain guard { type filter hook prerouting priority raw; policy accept;\n"
            + open_door + "    ip saddr @v4 counter drop\n    ip6 saddr @v6 counter drop\n  }\n" + rescue + "}\n")
        done = subprocess.run(["nft", "-f", "-"], input=script.encode(), stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if done.returncode:
            reason = done.stdout.decode("utf-8", "replace").strip().splitlines()[:1]
            self.state, self.detail = "error", (reason or ["nft failed"])[0][:200]
            log("could not update the firewall: " + self.detail)
        else:
            self.state, self.detail, self.current = "active", "", wanted
            log("firewall updated: %d blocked" % len(wanted))

    def applied(self):
        """Ask the kernel what is really blocked, instead of trusting our own memory."""
        if self.state != "active" or self.current is None:
            return []
        found = []
        for name in ("v4", "v6"):
            done = subprocess.run(["nft", "-j", "list", "set", "inet", TABLE, name], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            if done.returncode:
                self.current = None  # someone flushed the ruleset, so write it again on the next sync
                return []
            for item in json.loads(done.stdout)["nftables"]:
                for element in item.get("set", {}).get("elem", []):
                    value = element.get("elem", {}).get("val", element) if isinstance(element, dict) else element
                    if isinstance(value, dict) and "prefix" in value:
                        value = "%s/%d" % (value["prefix"]["addr"], value["prefix"]["len"])
                    if isinstance(value, str):
                        found.append(value)
        return found


# ── Main loop ─────────────────────────────────────────────────────────────────────────────────
def load_state(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(path, state):
    if not path:
        return
    temporary = path + ".tmp"
    with open(temporary, "w") as f:
        json.dump(state, f)
    os.replace(temporary, path)


def server_addresses(server):
    host = urllib.parse.urlsplit(server).hostname
    try:
        return sorted({info[4][0].partition("%")[0] for info in socket.getaddrinfo(host, None)})
    except OSError:
        return []


def run(options):
    api = Api(options["server"], options["token"])
    state_path = options.get("state")
    state = load_state(state_path) if state_path else {}
    history = options.get("history", False)
    sources = []
    for path in options.get("web", []):
        matches = glob.glob(path) or [path]
        sources += [FileSource("web", match, state, history) for match in matches]
    for path in options.get("ssh", []):
        sources.append(JournalSource(history) if path == "journal" else FileSource("ssh", path, state, history))
    firewall = Firewall(options.get("block", False), server_addresses(options["server"]) + options.get("never_block", []),
                        options.get("rescue_port"), options.get("ssh_port") or 22)
    stop = threading.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda *_: stop.set())
    log("watching %s, blocking %s" % (", ".join(s.path for s in sources), firewall.state))

    next_sync, wait, trouble = 0.0, 1.0, None
    while not stop.is_set():
        busy = False
        try:
            if time.time() >= next_sync:
                body = {"version": VERSION, "blocking": firewall.state, "detail": firewall.detail, "applied": firewall.applied()}
                answer = api.post("/api/agent/sync", body)
                before = firewall.current
                firewall.apply(answer["blocks"], answer["never_block"])
                # Report a change straight away, so the dashboard shows it as active within a second.
                next_sync = time.time() + (0.5 if firewall.current != before else SYNC_SECONDS)
            for source in sources:
                item = source.read()
                if item is None:
                    continue
                save_state(state_path, state)
                api.post("/api/agent/logs", {"batch": item[0], "source": source.kind, "lines": item[1], "tz_offset": timezone_offset()})
                source.sent()
                save_state(state_path, state)
                busy = True
            if trouble:
                log("connected again")
            wait, trouble = 1.0, None
        except urllib.error.HTTPError as error:
            message = "the server refused: %s %s" % (error.code, error.read(300).decode("utf-8", "replace"))
            if error.code == 401:
                message = "the server does not know this token. Add the server again in the dashboard."
            if message != trouble:
                log(message)
            trouble, wait = message, min(wait * 2, 60)
        except (OSError, ValueError) as error:
            if trouble is None:
                log("cannot reach %s: %s. Trying again." % (options["server"], error))
            trouble, wait = str(error), min(wait * 2, 60)
        if not busy:
            stop.wait(wait)
    save_state(state_path, state)


def install(options):
    if os.geteuid() != 0:
        sys.exit("Run install with sudo.")
    os.umask(0o022)  # nobody else may write to these folders, whatever the shell is set to
    os.makedirs(os.path.dirname(PROGRAM), exist_ok=True)
    if os.path.abspath(__file__) != PROGRAM:
        shutil.copyfile(os.path.abspath(__file__), PROGRAM)
    os.chmod(PROGRAM, 0o755)
    os.makedirs(os.path.dirname(CONFIG), exist_ok=True)
    settings = {k: v for k, v in options.items() if k != "token"}
    settings["state"] = "/var/lib/threatmapx-agent/state.json"
    with open(CONFIG, "w") as f:
        json.dump(settings, f, indent=2)
    os.chmod(CONFIG, 0o644)
    # The token is a secret, so it has its own file that only root can read. systemd hands it to the agent.
    if os.path.exists(SECRET):
        os.remove(SECRET)
    with os.fdopen(os.open(SECRET, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write("THREATMAPX_TOKEN=%s\n" % options["token"])
    names = {g.gr_name for g in grp.getgrall()}
    groups = [g for g in ("adm", "systemd-journal") if g in names]
    capabilities = (["CAP_NET_ADMIN"] if options["block"] else []) + ([] if "adm" in names else ["CAP_DAC_READ_SEARCH"])
    unit = f"""[Unit]
Description=ThreatMapX agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart={sys.executable} {PROGRAM} run --config {CONFIG}
EnvironmentFile={SECRET}
Restart=always
RestartSec=5
# Runs as its own user, not as root. It can read logs{" and change the firewall" if options["block"] else ""}, nothing more.
DynamicUser=yes
SupplementaryGroups={" ".join(groups)}
StateDirectory=threatmapx-agent
AmbientCapabilities={" ".join(capabilities)}
CapabilityBoundingSet={" ".join(capabilities)}
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
"""
    with open(UNIT, "w") as f:
        f.write(unit)
    subprocess.run(["systemctl", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "enable", "threatmapx-agent"], check=True)
    subprocess.run(["systemctl", "restart", "threatmapx-agent"], check=True)
    log("Installed. See what it does with: journalctl -u threatmapx-agent -f")


def uninstall():
    if os.geteuid() != 0:
        sys.exit("Run uninstall with sudo.")
    subprocess.run(["systemctl", "disable", "--now", "threatmapx-agent"])
    if shutil.which("nft"):
        subprocess.run(["nft", "delete", "table", "inet", TABLE], stderr=subprocess.DEVNULL)
    for path in (UNIT, CONFIG, SECRET, PROGRAM, STATE_LINK):
        if os.path.lexists(path) and (os.path.islink(path) or not os.path.isdir(path)):
            os.remove(path)
    shutil.rmtree("/var/lib/private/threatmapx-agent", ignore_errors=True)
    for folder in (os.path.dirname(CONFIG), os.path.dirname(PROGRAM)):
        if os.path.isdir(folder) and not os.listdir(folder):
            os.rmdir(folder)
    subprocess.run(["systemctl", "daemon-reload"])
    log("Removed. Every address it blocked is allowed again.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=("run", "install", "uninstall"))
    parser.add_argument("--config", help="read all options from this JSON file")
    parser.add_argument("--server", help="address of your ThreatMapX server")
    parser.add_argument("--token", default=os.environ.get("THREATMAPX_TOKEN"), help="token shown when you added this server")
    parser.add_argument("--web", action="append", default=[], metavar="FILE", help="nginx, Apache or Caddy access log (repeatable, wildcards allowed)")
    parser.add_argument("--ssh", action="append", default=[], metavar="FILE", help="SSH log file, or 'journal' for the systemd journal")
    parser.add_argument("--block", action="store_true", help="apply the block list with nftables (needs root)")
    parser.add_argument("--never-block", action="append", default=[], metavar="ADDRESS", help="address or range this agent must never block")
    parser.add_argument("--rescue-port", type=int, metavar="PORT", help="second port for SSH that no block applies to. Use it only if SSH accepts keys and no passwords")
    parser.add_argument("--ssh-port", type=int, default=22, metavar="PORT", help="port your SSH server listens on")
    parser.add_argument("--history", action="store_true", help="also read what is already in the log files")
    parser.add_argument("--state", help="file that remembers the position in each log")
    parser.add_argument("--allow-http", action="store_true", help="allow an unencrypted connection to another machine")
    arguments = parser.parse_args()
    if arguments.command == "uninstall":
        return uninstall()
    options = {k: v for k, v in vars(arguments).items() if k not in ("command", "config")}
    if arguments.config:
        with open(arguments.config) as f:
            options.update(json.load(f))
    if not options["server"] or not options["token"]:
        parser.error("--server and --token are required")
    if not options["web"] and not options["ssh"]:
        parser.error("name at least one log with --web or --ssh")
    address = urllib.parse.urlsplit(options["server"])
    if address.scheme not in ("http", "https"):
        parser.error("--server must start with https:// or http://")
    if address.scheme == "http" and address.hostname not in ("localhost", "127.0.0.1", "::1") and not options["allow_http"]:
        parser.error("your log lines and token would travel unencrypted. Use https://, or add --allow-http on a private network.")
    for entry in options["never_block"]:
        ipaddress.ip_network(entry, strict=False)
    return install(options) if arguments.command == "install" else run(options)


if __name__ == "__main__":
    main()
