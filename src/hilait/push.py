"""Browser (Web Push) notifications for the installed Hilait app.

Each device that turns notifications on registers a push subscription (an HTTPS endpoint run by the
browser vendor plus two keys). Hilait signs requests with its own VAPID key (RFC 8292) and encrypts
every payload for that device (RFC 8291, aes128gcm), so the push service relays only ciphertext.
Endpoints are limited to the known browser push services so the subscription API cannot be used to
make Hilait send requests to arbitrary hosts.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import struct
import time
from urllib.parse import urlsplit

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .encoding import b64url, unb64url
from .storage import Audit, Store, utc_now

# Not encrypted with the data key: Hilait must be able to say "I restarted, unlock me" while it is locked.
# It holds only push addresses and the key that signs notifications; nothing here opens Hilait.
PUSH_FILE = "push.json"
ALERTS_FILE = "push-review-alerts.enc"
RESTART_RETRIES = (0, 15, 60, 300, 900)  # the network may not be up yet right after a boot
MAX_SUBSCRIPTIONS = 20
RECORD_SIZE = 4096
# Push services used by Chrome/Edge/Android (FCM), Firefox, Safari/iOS and Windows.
PUSH_HOST_SUFFIXES = ("fcm.googleapis.com", "android.googleapis.com", "push.services.mozilla.com",
                      "push.apple.com", "notify.windows.com")
VAPID_SUBJECT = "https://github.com/germanespinosa/Hilait"


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _point(public_key: ec.EllipticCurvePublicKey) -> bytes:
    return public_key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def encrypt(payload: bytes, ua_public: bytes, auth_secret: bytes, *, salt: bytes | None = None,
            server_key: ec.EllipticCurvePrivateKey | None = None) -> bytes:
    """Encrypt one push message for a subscription (RFC 8291 / RFC 8188 aes128gcm, single record)."""
    salt = salt or secrets.token_bytes(16)
    server_key = server_key or ec.generate_private_key(ec.SECP256R1())
    as_public = _point(server_key.public_key())
    shared = server_key.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_public))
    prk_key = _hmac(auth_secret, shared)
    ikm = _hmac(prk_key, b"WebPush: info\x00" + ua_public + as_public + b"\x01")
    prk = _hmac(salt, ikm)
    cek = _hmac(prk, b"Content-Encoding: aes128gcm\x00\x01")[:16]
    nonce = _hmac(prk, b"Content-Encoding: nonce\x00\x01")[:12]
    if len(payload) + 1 + 16 > RECORD_SIZE:
        raise ValueError("Push payload is too large.")
    body = AESGCM(cek).encrypt(nonce, payload + b"\x02", None)
    return salt + struct.pack("!IB", RECORD_SIZE, len(as_public)) + as_public + body


def endpoint_allowed(endpoint: str) -> bool:
    parts = urlsplit(endpoint)
    host = (parts.hostname or "").lower()
    return (parts.scheme == "https" and parts.port in (None, 443) and not parts.username
            and any(host == suffix or host.endswith("." + suffix) for suffix in PUSH_HOST_SUFFIXES))


class WebPush:
    def __init__(self, store: Store, audit: Audit, client_factory=None) -> None:
        self.store = store
        self.audit = audit
        self.client_factory = client_factory or (lambda: httpx.AsyncClient(timeout=10, follow_redirects=False))

    # -- storage -------------------------------------------------------------------------------
    def _data(self) -> dict:
        data = self.store.read(PUSH_FILE, {})
        if not data.get("vapid_private"):
            key = ec.generate_private_key(ec.SECP256R1())
            data["vapid_private"] = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                      serialization.NoEncryption()).decode()
            data.setdefault("subscriptions", [])
            self.store.write(PUSH_FILE, data)
        return data

    def _key(self, data: dict) -> ec.EllipticCurvePrivateKey:
        return serialization.load_pem_private_key(data["vapid_private"].encode(), password=None)

    def public_key(self) -> str:
        return b64url(_point(self._key(self._data()).public_key()))

    def public_settings(self) -> dict:
        data = self._data()
        return {"publicKey": b64url(_point(self._key(data).public_key())),
                "devices": [{"id": item["id"], "name": item["name"], "created_utc": item["created_utc"],
                             "service": urlsplit(item["endpoint"]).hostname, "last_sent_utc": item.get("last_sent_utc")}
                            for item in data.get("subscriptions", [])]}

    def subscribe(self, payload: dict) -> dict:
        endpoint = str(payload.get("endpoint") or "")
        keys = payload.get("keys") or {}
        if len(endpoint) > 2048 or not endpoint_allowed(endpoint):
            raise ValueError("This browser's push service is not supported.")
        try:
            p256dh, auth = unb64url(str(keys.get("p256dh", ""))), unb64url(str(keys.get("auth", "")))
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), p256dh)
        except (ValueError, TypeError) as exc:
            raise ValueError("The browser sent an invalid push subscription.") from exc
        if len(p256dh) != 65 or len(auth) != 16:
            raise ValueError("The browser sent an invalid push subscription.")
        name = " ".join(str(payload.get("name") or "Browser").split())[:60] or "Browser"
        data = self._data()
        subscriptions = [item for item in data.get("subscriptions", []) if item["endpoint"] != endpoint]
        if len(subscriptions) >= MAX_SUBSCRIPTIONS:
            raise ValueError(f"At most {MAX_SUBSCRIPTIONS} devices can receive notifications.")
        item = {"id": secrets.token_hex(8), "name": name, "endpoint": endpoint, "p256dh": b64url(p256dh),
                "auth": b64url(auth), "created_utc": utc_now()}
        data["subscriptions"] = subscriptions + [item]
        self.store.write(PUSH_FILE, data)
        self.audit.write("push_device_added", {"device": item["id"]}, {"name": name, "service": urlsplit(endpoint).hostname})
        return {"id": item["id"]}

    def remove(self, device_id: str, reason: str = "removed") -> bool:
        data = self._data()
        kept = [item for item in data.get("subscriptions", []) if item["id"] != device_id]
        if len(kept) == len(data.get("subscriptions", [])):
            return False
        data["subscriptions"] = kept
        self.store.write(PUSH_FILE, data)
        self.audit.write("push_device_removed", {"device": device_id}, {"reason": reason})
        return True

    def remove_endpoint(self, endpoint: str) -> bool:
        match = next((item for item in self._data().get("subscriptions", []) if item["endpoint"] == endpoint), None)
        return bool(match) and self.remove(match["id"])

    # -- sending -------------------------------------------------------------------------------
    def _vapid_header(self, key: ec.EllipticCurvePrivateKey, endpoint: str) -> str:
        parts = urlsplit(endpoint)
        header = b64url(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode())
        claims = b64url(json.dumps({"aud": f"{parts.scheme}://{parts.netloc}", "exp": int(time.time()) + 12 * 3600,
                                    "sub": VAPID_SUBJECT}, separators=(",", ":")).encode())
        r, s = decode_dss_signature(key.sign(f"{header}.{claims}".encode(), ec.ECDSA(hashes.SHA256())))
        token = f"{header}.{claims}.{b64url(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"
        return f"vapid t={token}, k={b64url(_point(key.public_key()))}"

    async def _send(self, client, key, item: dict, message: dict, urgency: str, ttl: int) -> str:
        body = encrypt(json.dumps(message, separators=(",", ":")).encode(), unb64url(item["p256dh"]), unb64url(item["auth"]))
        headers = {"Authorization": self._vapid_header(key, item["endpoint"]), "Content-Encoding": "aes128gcm",
                   "Content-Type": "application/octet-stream", "TTL": str(ttl), "Urgency": urgency}
        try:
            response = await client.post(item["endpoint"], content=body, headers=headers)
        except httpx.HTTPError as exc:
            return type(exc).__name__
        if response.status_code in (404, 410):  # the browser dropped this subscription
            self.remove(item["id"], reason=f"push service answered {response.status_code}")
            return "expired"
        return "ok" if response.is_success else f"HTTP {response.status_code}"

    async def notify(self, kind: str, context: dict, *, title: str, body: str, url: str, tag: str,
                     urgency: str = "high", ttl: int = 600, only: str | None = None) -> dict:
        """Send one notification to every registered device (or one device); returns per-device results."""
        data = self._data()
        targets = [item for item in data.get("subscriptions", []) if only in (None, item["id"])]
        if not targets:
            return {}
        key = self._key(data)
        message = {"title": title[:120], "body": body[:400], "url": url, "tag": tag}
        async with self.client_factory() as client:
            results = await asyncio.gather(*(self._send(client, key, item, message, urgency, ttl) for item in targets))
        outcome = {item["id"]: result for item, result in zip(targets, results, strict=True)}
        sent = [device for device, result in outcome.items() if result == "ok"]
        if sent:
            data = self._data()
            for item in data.get("subscriptions", []):
                if item["id"] in sent:
                    item["last_sent_utc"] = utc_now()
            self.store.write(PUSH_FILE, data)
        self.audit.write("notification_sent" if sent else "notification_failed", context,
                         {"channel": "web_push", "kind": kind, "devices": len(targets), "delivered": len(sent),
                          **({"errors": sorted({r for r in outcome.values() if r != "ok"})} if len(sent) < len(targets) else {})})
        return outcome

    async def test(self, device_id: str) -> None:
        if not any(item["id"] == device_id for item in self._data().get("subscriptions", [])):
            raise KeyError("Unknown device.")
        result = (await self.notify("test", {"device": device_id}, title="Hilait test notification",
                                    body="Notifications work on this device.", url="/", tag="hilait-test",
                                    urgency="normal", only=device_id)).get(device_id)
        if result != "ok":
            raise ValueError("The push service did not accept the test notification"
                             + (" and the device was removed; turn notifications on again." if result == "expired"
                                else f" ({result})."))

    # -- events --------------------------------------------------------------------------------
    async def notify_restarted(self) -> None:
        """Ask the owner to unlock Hilait. Says nothing private: it is sent while everything is locked."""
        for delay in RESTART_RETRIES:
            await asyncio.sleep(delay)
            if self.store.unlocked or not self._data().get("subscriptions"):
                return
            outcome = await self.notify("restarted", {}, title="Hilait restarted and is locked",
                                        body="Sign in with your passkey to unlock it. Agents cannot connect until then.",
                                        url="/", tag="hilait-locked", ttl=86400)
            if any(result in {"ok", "expired"} for result in outcome.values()):
                return

    async def notify_pending(self, grant) -> None:
        tier = "Single account" if grant.privilege == "legacy" else grant.privilege.capitalize()
        preview = grant.purpose[:180].strip() + ("…" if len(grant.purpose) > 180 else "")
        await self.notify("access_request", grant.context(), title=f"{grant.agent} requests {grant.connection} ({tier})",
                          body=f"{preview}\nFiles: {grant.file_access}", url=f"/approve/{grant.id}", tag=f"request-{grant.id}")

    async def notify_agent_token(self, request: dict) -> None:
        reason = request["reason"][:160].strip() + ("…" if len(request["reason"]) > 160 else "")
        await self.notify("agent_token_request", {"enrollment_id": request["id"]},
                          title=f"Unverified token request: {request['name']}",
                          body=f"Approve only if you started this agent, with the code it gives you. Reason: {reason}",
                          url="/#settings=agents", tag=f"token-{request['id']}")

    async def notify_sudo(self, item: dict) -> None:
        command = item.get("command", "")
        await self.notify("sudo_request", {"grant": item.get("access"), "agent": item.get("agent"),
                                           "connection": item.get("connection")},
                          title=f"Sudo approval: {item.get('agent', 'Agent')} on {item.get('connection', 'machine')}",
                          body=(command[:200] + ("…" if len(command) > 200 else "")) + (f"\n{item['reason'][:160]}" if item.get("reason") else ""),
                          url="/", tag=f"sudo-{item.get('id')}")

    async def notify_review(self, grant_id: str, result: dict, thresholds: dict, context: dict) -> None:
        data = self._data()
        alerted = self.store.read_secure(ALERTS_FILE, {})
        previous = alerted.get(grant_id, {})
        matched = {axis: result[axis] for axis, limit in thresholds.items()
                   if limit is not None and isinstance(result.get(axis), int) and result[axis] <= limit
                   and (axis not in previous or result[axis] < previous[axis])}
        if not matched or not data.get("subscriptions"):
            return
        scores = ", ".join(f"{axis.replace('_', ' ')} {score}/10" for axis, score in matched.items())
        outcome = await self.notify("review", context, title=f"Review: {context.get('agent', 'Agent')} · {context.get('connection', 'machine')}",
                                    body=f"{scores}\n{result.get('summary', '')[:240]}", url="/", tag=f"review-{grant_id}",
                                    urgency="normal", ttl=86400)
        if "ok" in outcome.values():
            alerted[grant_id] = {**previous, **matched}
            self.store.write_secure(ALERTS_FILE, alerted)
