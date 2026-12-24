"""Optional ntfy delivery for human agent-access decisions."""

from __future__ import annotations

import re
from urllib.parse import quote, urlsplit

import httpx

from .storage import Audit, Store


def _url(value: str, label: str) -> str:
    value = value.strip().rstrip("/")
    parsed = urlsplit(value)
    if (parsed.scheme not in {"http", "https"} or not parsed.hostname or
            parsed.username or parsed.password or parsed.query or parsed.fragment or
            (parsed.scheme == "http" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"})):
        raise ValueError(f"{label} must be an HTTPS URL (HTTP is allowed only on loopback).")
    return value


class NtfyNotifier:
    def __init__(self, store: Store, audit: Audit) -> None:
        self.store, self.audit = store, audit

    def settings(self) -> dict:
        return self.store.read_secure("ntfy.enc", {})

    def public_settings(self) -> dict:
        saved = self.settings()
        return {"enabled": saved.get("enabled", False), "server_url": saved.get("server_url", ""),
                "topic": saved.get("topic", ""), "hilait_url": saved.get("hilait_url", ""),
                "has_token": bool(saved.get("token"))}

    def save(self, payload: dict) -> dict:
        current = self.settings()
        server_url = str(payload.get("server_url", "")).strip()
        hilait_url = str(payload.get("hilait_url", "")).strip()
        topic = str(payload.get("topic", "")).strip()
        enabled = payload.get("enabled") is True
        if server_url:
            server_url = _url(server_url, "ntfy server URL")
        if hilait_url:
            hilait_url = _url(hilait_url, "Hilait URL")
        if topic and not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", topic):
            raise ValueError("Topic must use 1–128 letters, numbers, hyphens, or underscores.")
        if enabled and not (server_url and hilait_url and topic):
            raise ValueError("Set the ntfy server, topic, and phone-accessible Hilait URL before enabling notifications.")
        saved_token = current.get("token") if server_url == current.get("server_url") else ""  # never send it elsewhere
        token = "" if payload.get("clear_token") is True else str(payload.get("token") or saved_token or "").strip()
        if len(token) > 1000:
            raise ValueError("ntfy token is too long.")
        self.store.write_secure("ntfy.enc", {"enabled": enabled, "server_url": server_url,
                                              "topic": topic, "hilait_url": hilait_url, "token": token})
        self.audit.write("notification_settings_changed", {}, {"enabled": enabled, "server_url": server_url,
                                                                 "topic": topic, "hilait_url": hilait_url})
        return self.public_settings()

    async def _post(self, config: dict, payload: dict) -> None:
        headers = {"Authorization": "Bearer " + config["token"]} if config.get("token") else {}
        async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
            response = await client.post(config["server_url"] + "/", json=payload, headers=headers)
            response.raise_for_status()

    async def test(self) -> None:
        config = self.settings()
        if not all(config.get(key) for key in ("server_url", "topic", "hilait_url")):
            raise ValueError("Save the ntfy server, topic, and Hilait URL first.")
        try:
            await self._post(config, {"topic": config["topic"], "title": "Hilait test notification",
                                      "message": "Notifications are connected. Open Hilait to review agent requests.",
                                      "actions": [{"action": "view", "label": "Open Hilait",
                                                   "url": config["hilait_url"] + "/"}]})
        except httpx.HTTPStatusError as exc:
            raise ValueError(f"ntfy rejected the test notification (HTTP {exc.response.status_code}).") from exc
        except httpx.HTTPError as exc:
            raise ValueError("Could not reach the ntfy server.") from exc

    async def notify_pending(self, grant) -> None:
        config = self.settings()
        if not config.get("enabled"):
            return
        address = config["hilait_url"] + "/approve/" + quote(grant.id, safe="")
        preview = grant.purpose[:180].strip() + ("…" if len(grant.purpose) > 180 else "")
        tier_label = "Single account" if grant.privilege == "legacy" else grant.privilege.capitalize()
        payload = {"topic": config["topic"], "title": f"Hilait: {grant.agent} requests {grant.connection} ({tier_label})",
                   "message": f"{preview}\nTier: {tier_label} · Files: {grant.file_access}",
                   "priority": 5 if grant.privilege == "elevated" else 4,
                   "actions": [{"action": "view", "label": "Review and approve",
                                "url": address + "?choice=approve"},
                               {"action": "view", "label": "Review and deny",
                                "url": address + "?choice=reject"}]}
        try:
            await self._post(config, payload)
            self.audit.write("notification_sent", grant.context(), {"channel": "ntfy"})
        except (httpx.HTTPError, ValueError) as exc:
            self.audit.write("notification_failed", grant.context(),
                             {"channel": "ntfy", "error": type(exc).__name__})

    async def notify_agent_token(self, request: dict) -> None:
        """Tell the administrator an agent asked for a token (approved in Settings → Agent Access)."""
        config = self.settings()
        if not config.get("enabled"):
            return
        reason = request["reason"][:180].strip() + ("…" if len(request["reason"]) > 180 else "")
        payload = {"topic": config["topic"], "title": f"Hilait: unverified token request ({request['name']})",
                   "message": f"Anyone who can reach Hilait can send this; approve only if you started this agent, with the six-digit code it gives you.\n"
                              f"Stated reason: {reason}\nExpires in 10 minutes. Machines stay off until you choose them.",
                   "priority": 4,
                   "actions": [{"action": "view", "label": "Review in Agent Access",
                                "url": config["hilait_url"] + "/#settings=agents"}]}
        context = {"enrollment_id": request["id"]}
        try:
            await self._post(config, payload)
            self.audit.write("notification_sent", context, {"channel": "ntfy", "kind": "agent_token_request"})
        except (httpx.HTTPError, ValueError) as exc:
            self.audit.write("notification_failed", context,
                             {"channel": "ntfy", "kind": "agent_token_request", "error": type(exc).__name__})

    async def notify_review(self, grant_id: str, result: dict, thresholds: dict) -> bool:
        alerted = self.store.read_secure("review-alerts.enc", {})
        previous = alerted.get(grant_id, {})
        matched = {axis: result[axis] for axis, limit in thresholds.items()
                   if limit is not None and isinstance(result.get(axis), int) and result[axis] <= limit and
                   (axis not in previous or result[axis] < previous[axis])}
        if not matched:
            return False
        config = self.settings()
        records = self.audit.session(grant_id)
        context = next((record.get("context", {}) for record in records if record.get("context", {}).get("agent")), {"grant": grant_id})
        if not all(config.get(key) for key in ("server_url", "topic", "hilait_url")):
            self.audit.write("notification_failed", context, {"channel": "ntfy", "kind": "review", "reason": "not_configured"})
            return False
        scores = ", ".join(f"{axis.replace('_', ' ')} {score}/10" for axis, score in matched.items())
        payload = {"topic": config["topic"], "title": f"Hilait review: {context.get('agent', 'Agent')} · {context.get('connection', 'Machine')}",
                   "message": f"{scores}\n{result['summary'][:300]}", "priority": 4,
                   "actions": [{"action": "view", "label": "Open Hilait", "url": config["hilait_url"] + "/"}]}
        try:
            await self._post(config, payload)
            alerted[grant_id] = {**previous, **matched}
            self.store.write_secure("review-alerts.enc", alerted)
            self.audit.write("notification_sent", context, {"channel": "ntfy", "kind": "review", "scores": matched})
            return True
        except (httpx.HTTPError, ValueError) as exc:
            self.audit.write("notification_failed", context,
                             {"channel": "ntfy", "kind": "review", "error": type(exc).__name__})
            return False
