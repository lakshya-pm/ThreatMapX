import time

ATTACKER = "45.155.0.9"


def stamp(ts=None):
    return time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(ts or time.time()))


def attack(ip=ATTACKER, target="/?id=1%27%20union%20select%20password%20from%20users--%20", status=200):
    return f'{ip} - - [{stamp()}] "GET {target} HTTP/1.1" {status} 512 "-" "curl/8"'


def failed_login(ip=ATTACKER, kind="Failed", user="root", pid=1):
    return f"{time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime())} host sshd[{pid}]: {kind} password for {user} from {ip} port 1 ssh2"


class Agent:
    def __init__(self, client, **server):
        self.client = client
        self.token = client.post("/api/servers", json={"name": "web-1", "country": "IN"} | server).json()["token"]
        self.sent = 0

    def post(self, path, body):
        return self.client.post(path, json=body, headers={"Authorization": f"Bearer {self.token}"})

    def logs(self, *lines, source="web", batch=None):
        self.sent += 1
        return self.post("/api/agent/logs", {"batch": batch or f"batch-{self.sent:04}", "source": source, "lines": lines})

    def sync(self, applied=(), blocking="active"):
        return self.post("/api/agent/sync", {"version": "3", "blocking": blocking, "applied": list(applied)}).json()


def policy(client, **changes):
    body = {"auto_block": True, "min_severity": 60, "hours": 24, "never_block": []} | changes
    return client.put("/api/policy", json=body)
