"""Short-lived, human-approved enrollment for remote agent identities.

The requesting agent gets a six-digit code to read out to its user. The owner must type that code to
approve, so a request can be approved only by someone who heard from the agent that sent it. The code
is never shown in Hilait, in notifications or in the activity log.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import threading
import time
import uuid
from collections import defaultdict, deque

from .storage import Audit, Store, utc_now

REQUEST_SECONDS = 10 * 60
# After approval the token can be collected for this long, then the saved copy is erased.
COLLECT_SECONDS = 60 * 60
MAX_PENDING = 20
MAX_PER_ADDRESS = 5


class AgentEnrollment:
    def __init__(self, store: Store, audit: Audit) -> None:
        self.store = store
        self.audit = audit
        self.lock = threading.RLock()
        self.requests: dict[str, dict] = {}
        self.attempts: dict[str, deque[float]] = defaultdict(deque)

    def load(self) -> None:
        """Read saved requests once Hilait is unlocked."""
        with self.lock:
            self.requests = self.store.read_secure("agent-enrollment.enc", {})

    def _save(self) -> None:
        self.store.write_secure("agent-enrollment.enc", self.requests)

    def _expire(self) -> None:
        now = time.monotonic()
        changed = False
        for item in self.requests.values():
            if item["state"] == "Pending" and (now >= item["deadline"] or time.time() >= item["deadline_utc"]):
                item["state"] = "Expired"
                self.audit.write("agent_token_request_expired", {"request": item["id"]})
                changed = True
        for item in self.requests.values():
            if item["state"] != "Pending" and item.pop("code", None):
                changed = True
            if item["token"] and time.time() >= item["deadline_utc"] + COLLECT_SECONDS:
                item["token"] = None
                changed = True
        for request_id, item in list(self.requests.items()):
            if item["state"] != "Pending" and time.time() >= item["deadline_utc"] + 86400:
                del self.requests[request_id]
                changed = True
        if changed:
            self._save()

    @staticmethod
    def public(item: dict) -> dict:
        return {key: item[key] for key in ("id", "name", "reason", "created_utc", "state")}

    def pending(self) -> list[dict]:
        with self.lock:
            self._expire()
            return [self.public(item) for item in self.requests.values() if item["state"] == "Pending"]

    def create(self, name: str, reason: str, address: str) -> dict:
        name, reason = name.strip(), reason.strip()
        if not 1 <= len(name) <= 120 or not 20 <= len(reason) <= 1000:
            raise ValueError("Provide an agent name and a reason of 20–1000 characters.")
        with self.lock:
            self._expire()
            now = time.monotonic()
            attempts = self.attempts[address]
            while attempts and attempts[0] <= now - REQUEST_SECONDS:
                attempts.popleft()
            if len(attempts) >= MAX_PER_ADDRESS or len(self.pending()) >= MAX_PENDING:
                raise PermissionError("Too many token requests. Try again later.")
            attempts.append(now)
            claim = secrets.token_urlsafe(32)
            in_use = {item.get("code") for item in self.requests.values()}
            code = next(code for code in iter(lambda: f"{secrets.randbelow(10 ** 6):06d}", None) if code not in in_use)
            item = {"id": str(uuid.uuid4()), "name": name, "reason": reason,
                    "created_utc": utc_now(), "deadline": now + REQUEST_SECONDS,
                    "deadline_utc": time.time() + REQUEST_SECONDS,
                    "claim_hash": hashlib.sha256(claim.encode()).hexdigest(),
                    "state": "Pending", "token": None, "code": code}
            self.requests[item["id"]] = item
            self._save()
            self.audit.write("agent_token_requested", {"request": item["id"]},
                             {"name": name, "reason": reason})
            return {**self.public(item), "claim": claim, "code": code, "expires_in_seconds": REQUEST_SECONDS}

    def status(self, request_id: str, claim: str) -> dict:
        with self.lock:
            self._expire()
            item = self.requests.get(request_id)
            digest = hashlib.sha256(claim.encode()).hexdigest()
            if not item or not secrets.compare_digest(item["claim_hash"], digest):
                raise KeyError("Token request")
            if item["state"] == "Approved":
                if not item["token"]:
                    return {"id": item["id"], "state": "Expired"}
                return {"id": item["id"], "state": "Approved", "token": item["token"]}
            return {"id": item["id"], "state": item["state"]}

    def check_code(self, request_id: str, code: str) -> None:
        """Raise unless `code` is the one the agent behind this pending request was given."""
        with self.lock:
            self._expire()
            item = self.requests.get(request_id)
            if not item or item["state"] != "Pending":
                raise ValueError("Pending token request not found.")
            digits = "".join(str(code).split())
            if not re.fullmatch(r"[0-9]{6}", digits):
                raise ValueError("Type the six-digit code your agent gave you.")
            if not secrets.compare_digest(item.get("code", ""), digits):
                raise ValueError("That code does not belong to this request. Check the code your agent gave you, "
                                 "and that you are approving the right request.")

    def decide(self, request_id: str, approved: bool, token: str | None = None) -> dict:
        with self.lock:
            self._expire()
            item = self.requests.get(request_id)
            if not item or item["state"] != "Pending":
                raise ValueError("Pending token request not found.")
            item["state"] = "Approved" if approved else "Denied"
            item["token"] = token if approved else None
            item.pop("code", None)
            item["deadline_utc"] = time.time()
            self._save()
            self.audit.write("agent_token_request_approved" if approved else "agent_token_request_denied",
                             {"request": request_id}, {"name": item["name"]})
            return self.public(item)
