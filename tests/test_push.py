"""Browser (Web Push) notifications: subscription checks, RFC 8291 encryption, VAPID signing, delivery."""
import asyncio
import hashlib
import hmac
import json
import struct

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from hilait.push import b64url, encrypt, endpoint_allowed, unb64url
from hilait.server import create_app


class Browser:
    """A subscribed browser: holds the private key and decrypts what the push service delivers."""
    def __init__(self, endpoint="https://fcm.googleapis.com/fcm/send/abc123"):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.auth = b"0123456789abcdef"
        self.endpoint = endpoint
        self.public = self.key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)

    def subscription(self, **extra):
        return {"endpoint": self.endpoint, "keys": {"p256dh": b64url(self.public), "auth": b64url(self.auth)}, **extra}

    def decrypt(self, blob: bytes) -> bytes:
        salt, (rs, idlen) = blob[:16], struct.unpack("!IB", blob[16:21])
        as_public, body = blob[21:21 + idlen], blob[21 + idlen:]
        mac = lambda k, d: hmac.new(k, d, hashlib.sha256).digest()
        shared = self.key.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), as_public))
        ikm = mac(mac(self.auth, shared), b"WebPush: info\x00" + self.public + as_public + b"\x01")
        prk = mac(salt, ikm)
        plain = AESGCM(mac(prk, b"Content-Encoding: aes128gcm\x00\x01")[:16]).decrypt(
            mac(prk, b"Content-Encoding: nonce\x00\x01")[:12], body, None)
        assert rs == 4096 and plain.endswith(b"\x02")
        return plain[:-1]


def verify_vapid(header: str, endpoint: str):
    """Check the Authorization header the way a push service does."""
    params = dict(part.strip().split("=", 1) for part in header[len("vapid "):].split(","))
    head, claims, signature = params["t"].split(".")
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), unb64url(params["k"]))
    raw = unb64url(signature)
    key.verify(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")),
               f"{head}.{claims}".encode(), ec.ECDSA(hashes.SHA256()))
    data = json.loads(unb64url(claims))
    assert data["aud"] == "https://fcm.googleapis.com" and data["sub"].startswith("https://")
    return params["k"]


class PushService:
    def __init__(self, status=201):
        self.status, self.requests = status, []

    def __call__(self):
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handle))

    def handle(self, request):
        self.requests.append(request)
        return httpx.Response(self.status)


def test_endpoint_allowlist_blocks_other_hosts():
    assert endpoint_allowed("https://fcm.googleapis.com/fcm/send/x")
    assert endpoint_allowed("https://web.push.apple.com/QAbc")
    assert endpoint_allowed("https://updates.push.services.mozilla.com/wpush/v2/x")
    for bad in ("http://fcm.googleapis.com/x", "https://evil.com/fcm.googleapis.com", "https://fcm.googleapis.com.evil.com/x",
                "https://127.0.0.1/x", "https://fcm.googleapis.com:8443/x", "https://user@fcm.googleapis.com/x"):
        assert not endpoint_allowed(bad), bad


def test_encryption_round_trips_like_a_browser():
    browser = Browser()
    assert browser.decrypt(encrypt(b'{"title":"hi"}', browser.public, browser.auth)) == b'{"title":"hi"}'
    with pytest.raises(ValueError, match="too large"):
        encrypt(b"x" * 5000, browser.public, browser.auth)


async def test_subscribe_send_and_expire(tmp_path, unlock):
    app = create_app(tmp_path)
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    service = PushService()
    runtime.push.client_factory = service
    browser = Browser()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        info = (await client.get("/api/push", headers=headers)).json()
        assert len(unb64url(info["publicKey"])) == 65 and info["devices"] == []
        bad = await client.post("/api/push/devices", headers=headers, json={**browser.subscription(), "endpoint": "https://example.com/x"})
        assert bad.status_code == 400 and "not supported" in bad.json()["error"]
        bad_keys = await client.post("/api/push/devices", headers=headers, json={"endpoint": browser.endpoint, "keys": {"p256dh": "AAAA", "auth": "AAAA"}})
        assert bad_keys.status_code == 400
        added = await client.post("/api/push/devices", headers=headers, json=browser.subscription(name="iPhone · Hilait app"))
        assert added.status_code == 200, added.text
        device = added.json()["id"]
        # Re-subscribing the same browser replaces its entry rather than adding a second device.
        again = await client.post("/api/push/devices", headers=headers, json=browser.subscription(name="iPhone · Hilait app"))
        listed = (await client.get("/api/push", headers=headers)).json()["devices"]
        assert [d["id"] for d in listed] == [again.json()["id"]] and listed[0]["service"] == "fcm.googleapis.com"
        assert "endpoint" not in listed[0] and "p256dh" not in json.dumps(listed)
        device = again.json()["id"]

        tested = await client.post(f"/api/push/devices/{device}/test", headers=headers)
        assert tested.status_code == 200, tested.text
        request = service.requests[-1]
        assert str(request.url) == browser.endpoint and request.headers["Content-Encoding"] == "aes128gcm"
        assert verify_vapid(request.headers["Authorization"], browser.endpoint) == info["publicKey"]
        message = json.loads(browser.decrypt(request.content))
        assert message == {"title": "Hilait test notification", "body": "Notifications work on this device.", "url": "/", "tag": "hilait-test"}

        service.status = 410  # the browser unsubscribed: Hilait forgets the device
        gone = await client.post(f"/api/push/devices/{device}/test", headers=headers)
        assert gone.status_code == 400 and "removed" in gone.json()["error"]
        assert (await client.get("/api/push", headers=headers)).json()["devices"] == []
    assert any(r["kind"] == "push_device_removed" for r in runtime.audit.records())


async def test_pending_access_request_is_pushed(tmp_path, unlock):
    runtime = create_app(tmp_path).state.runtime
    unlock(runtime)
    service = PushService()
    runtime.push.client_factory = service
    browser = Browser()
    runtime.push.subscribe(browser.subscription(name="Phone"))
    runtime.store.save_profiles([{"id": "box", "name": "AlfredBackup", "host": "localhost", "username": "ada"}])
    agent, _ = runtime.store.create_agent("Claude")
    grant = await runtime.agents.request(agent, "box", "Check the saved machine's state and report what is available, without changing anything at all.")
    for _ in range(50):  # on_pending runs as a background task
        if service.requests:
            break
        await asyncio.sleep(0.02)
    message = json.loads(browser.decrypt(service.requests[-1].content))
    assert message["title"] == "Claude requests AlfredBackup (Single account)"
    assert message["url"] == f"/approve/{grant.id}" and "Files: None" in message["body"]
    assert service.requests[-1].headers["Urgency"] == "high"
    for _ in range(100):  # recorded just after the push service has answered
        sent = [r for r in runtime.audit.records() if r["kind"] == "notification_sent" and r["data"].get("channel") == "web_push"]
        if sent:
            break
        await asyncio.sleep(0.02)
    assert sent and sent[-1]["data"]["kind"] == "access_request"


async def test_review_alerts_are_not_repeated(tmp_path, unlock):
    runtime = create_app(tmp_path).state.runtime
    unlock(runtime)
    service = PushService()
    runtime.push.client_factory = service
    runtime.push.subscribe(Browser().subscription())
    context = {"agent": "Claude", "connection": "vbox1"}
    result = {"safety": 3, "purpose_alignment": 9, "summary": "Changed a firewall rule outside the stated purpose."}
    await runtime.push.notify_review("g1", result, {"safety": 5, "purpose_alignment": 5}, context)
    await runtime.push.notify_review("g1", result, {"safety": 5, "purpose_alignment": 5}, context)
    assert len(service.requests) == 1
    await runtime.push.notify_review("g1", {**result, "safety": 2}, {"safety": 5}, context)  # worse again: alert
    assert len(service.requests) == 2


async def test_app_shell_is_installable(tmp_path):
    app = create_app(tmp_path)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        worker = await client.get("/sw.js")
        assert worker.status_code == 200 and worker.headers["content-type"].startswith("text/javascript")
        assert "showNotification" in worker.text and "notificationclick" in worker.text
        manifest = await client.get("/manifest.webmanifest")
        data = manifest.json()
        assert manifest.headers["content-type"].startswith("application/manifest+json")
        assert data["display"] == "standalone" and data["start_url"] == "/" and "{{VERSION}}" not in manifest.text
        for icon in data["icons"]:
            assert (await client.get(icon["src"])).status_code == 200
        page = (await client.get("/")).text
        assert 'rel="manifest"' in page and 'rel="apple-touch-icon"' in page
