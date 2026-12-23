"""Dashboard login. One owner, one password, random session tokens."""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from collections import deque

from threatmapx.store import Store, digest

SESSION_SECONDS = 14 * 86400
COOKIE = "threatmapx_session"


def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


class Auth:
    MAX_FAILURES, WINDOW = 10, 300

    def __init__(self, store: Store, password: str) -> None:
        self.store = store
        self.failures: dict[str, deque[float]] = {}
        self.new_password: str | None = None
        saved = store.setting("password")
        if password:
            self.salt = secrets.token_bytes(16)
            self.hash = _scrypt(password, self.salt)
        elif saved:
            self.salt, self.hash = bytes.fromhex(saved["salt"]), bytes.fromhex(saved["hash"])
        else:
            self.new_password = secrets.token_urlsafe(12)
            self.salt = secrets.token_bytes(16)
            self.hash = _scrypt(self.new_password, self.salt)
            store.set_setting("password", {"salt": self.salt.hex(), "hash": self.hash.hex()})

    def allowed(self, client: str) -> bool:
        recent = self.failures.get(client)
        while recent and recent[0] < time.time() - self.WINDOW:
            recent.popleft()
        return not recent or len(recent) < self.MAX_FAILURES

    def login(self, password: str, client: str) -> str | None:
        if not hmac.compare_digest(_scrypt(password[:200], self.salt), self.hash):
            if len(self.failures) > 10_000:
                self.failures.clear()
            self.failures.setdefault(client, deque(maxlen=self.MAX_FAILURES)).append(time.time())
            return None
        self.failures.pop(client, None)
        token = secrets.token_urlsafe(32)
        with self.store.write() as db:
            db.execute("INSERT INTO sessions VALUES(?,?)", (digest(token), time.time() + SESSION_SECONDS))
        return token

    def valid(self, token: str | None) -> bool:
        return bool(token) and self.store.one(
            "SELECT 1 FROM sessions WHERE token_hash=? AND expires>?", digest(token), time.time()) is not None

    def logout(self, token: str | None) -> None:
        if token:
            with self.store.write() as db:
                db.execute("DELETE FROM sessions WHERE token_hash=?", (digest(token),))
