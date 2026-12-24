"""Browser sessions for the signed-in owner. They live in memory and end when Hilait restarts."""

from __future__ import annotations

import hashlib
import secrets
import threading
import time

SESSION_SECONDS = 12 * 60 * 60


class AdminAuth:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.sessions: dict[str, float] = {}

    @staticmethod
    def key(token: str) -> str:
        """What is kept of a session token, and what passkey checks are bound to."""
        return hashlib.sha256(token.encode()).hexdigest()

    def create(self) -> str:
        """Start a session. Call this only after a passkey has been verified."""
        token = secrets.token_urlsafe(40)
        now = time.time()
        with self.lock:
            self.sessions = {key: expires for key, expires in self.sessions.items() if expires > now}
            self.sessions[self.key(token)] = now + SESSION_SECONDS
        return token

    def valid(self, token: str) -> bool:
        if not token:
            return False
        digest = self.key(token)
        with self.lock:
            if self.sessions.get(digest, 0) > time.time():
                return True
            self.sessions.pop(digest, None)
            return False

    def logout(self, token: str) -> None:
        with self.lock:
            self.sessions.pop(self.key(token), None)

    def end_all(self, keep: str | None = None) -> None:
        with self.lock:
            self.sessions = {key: expires for key, expires in self.sessions.items() if key == keep}
