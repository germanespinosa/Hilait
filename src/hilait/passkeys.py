"""Passkeys (WebAuthn): the only way to sign in, unlock Hilait and confirm sensitive actions.

Only the parts of WebAuthn Hilait needs are implemented here, on top of the `cryptography` package:
attestation is not requested ("none"), user verification is always required, and ES256, RS256 and
Ed25519 credentials are accepted. The PRF extension supplies the value that opens the vault.

* **Adding a passkey** needs a one-time invitation: the setup link printed when nothing is configured, or
  one created by the signed-in owner. The passkey is created, then used once, before it is saved.
* **Sign-in challenges** are signed instead of stored, so flooding the public endpoint cannot push out
  the owner's own challenge.
* **Step-up challenges** are random, single-use, expire after two minutes, and are bound to the browser
  session, the action, and the target.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import struct
import threading
import time
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from .encoding import b64url, unb64url
from .storage import Audit, Store, utc_now
from .vault import Vault, prf_value

SETTINGS_FILE = "passkey-settings.enc"
CHALLENGE_SECONDS = 120
INVITE_SECONDS = 15 * 60
MAX_PASSKEYS = 10
FAILURES_RECORDED = 20  # failed sign-ins written to the activity log per hour; the rest are counted
POLICIES = ("off", "elevated", "all")
# Approvals ask for a passkey according to the policy. Rejecting, pausing, and revoking never ask.
APPROVALS = {"grant_approve", "sudo_approve", "authorization_create", "authorization_extend",
             "authorization_file_access"}
# These always ask: they expose credentials, change who can sign in, let in a new agent, or replace the running code.
ALWAYS = {"hilait_update", "sudo_password", "passkey_add", "passkey_delete", "passkey_policy", "connection_address",
          "backup_create", "agent_token_approve", "activity_export"}
ALG_ES256, ALG_EDDSA, ALG_RS256 = -7, -8, -257
FLAG_UP, FLAG_UV, FLAG_AT = 0x01, 0x04, 0x40


class _Cbor:
    """Minimal definite-length CBOR decoder for authenticator data."""

    def __init__(self, data: bytes) -> None:
        self.data, self.offset = data, 0

    def _take(self, count: int) -> bytes:
        if count < 0 or self.offset + count > len(self.data):
            raise ValueError("Truncated passkey data.")
        chunk = self.data[self.offset:self.offset + count]
        self.offset += count
        return chunk

    def _argument(self, info: int) -> int:
        if info < 24:
            return info
        sizes = {24: 1, 25: 2, 26: 4, 27: 8}
        if info not in sizes:
            raise ValueError("Unsupported passkey encoding.")
        return int.from_bytes(self._take(sizes[info]), "big")

    def item(self, depth: int = 0):
        if depth > 16:
            raise ValueError("Passkey data nests too deeply.")
        initial = self._take(1)[0]
        major, info = initial >> 5, initial & 31
        if major == 7:
            simple = {20: False, 21: True, 22: None}
            if info in simple:
                return simple[info]
            raise ValueError("Unsupported passkey encoding.")
        value = self._argument(info)
        if major == 0:
            return value
        if major == 1:
            return -1 - value
        if major == 2:
            return self._take(value)
        if major == 3:
            return self._take(value).decode("utf-8")
        if major == 4:
            if value > 1024:
                raise ValueError("Passkey data is too large.")
            return [self.item(depth + 1) for _ in range(value)]
        if major == 5:
            if value > 1024:
                raise ValueError("Passkey data is too large.")
            result = {}
            for _ in range(value):
                key = self.item(depth + 1)
                if isinstance(key, (list, dict)):
                    raise ValueError("Unsupported passkey encoding.")
                result[key] = self.item(depth + 1)
            return result
        raise ValueError("Unsupported passkey encoding.")


def cbor_decode(data: bytes, *, partial: bool = False):
    decoder = _Cbor(data)
    value = decoder.item()
    if partial:
        return value, decoder.offset
    if decoder.offset != len(data):
        raise ValueError("Unexpected trailing passkey data.")
    return value


def _public_key(cose: dict):
    kty, alg = cose.get(1), cose.get(3)
    if kty == 2 and alg == ALG_ES256 and cose.get(-1) == 1:
        x, y = cose.get(-2), cose.get(-3)
        if not (isinstance(x, bytes) and isinstance(y, bytes) and len(x) == len(y) == 32):
            raise ValueError("Invalid passkey public key.")
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x04" + x + y), alg
    if kty == 3 and alg == ALG_RS256:
        n, e = cose.get(-1), cose.get(-2)
        if not (isinstance(n, bytes) and isinstance(e, bytes)) or len(n) < 256:
            raise ValueError("Invalid passkey public key.")
        return rsa.RSAPublicNumbers(int.from_bytes(e, "big"), int.from_bytes(n, "big")).public_key(), alg
    if kty == 1 and alg == ALG_EDDSA and cose.get(-1) == 6:
        x = cose.get(-2)
        if not isinstance(x, bytes) or len(x) != 32:
            raise ValueError("Invalid passkey public key.")
        return ed25519.Ed25519PublicKey.from_public_bytes(x), alg
    raise ValueError("This passkey type is not supported. Use a fingerprint or device passkey.")


def parse_authenticator_data(data: bytes) -> dict:
    if len(data) < 37:
        raise ValueError("Invalid passkey response.")
    flags = data[32]
    result = {"rp_id_hash": data[:32], "flags": flags, "sign_count": struct.unpack(">I", data[33:37])[0]}
    if flags & FLAG_AT:
        if len(data) < 55:
            raise ValueError("Invalid passkey response.")
        length = struct.unpack(">H", data[53:55])[0]
        credential_id = data[55:55 + length]
        if len(credential_id) != length or not 16 <= length <= 1023:
            raise ValueError("Invalid passkey credential.")
        cose, used = cbor_decode(data[55 + length:], partial=True)
        if not isinstance(cose, dict):
            raise ValueError("Invalid passkey public key.")
        result["credential_id"], result["cose"] = credential_id, cose
    return result


def _verify_signature(public_key, alg: int, signature: bytes, signed: bytes) -> None:
    try:
        if alg == ALG_ES256:
            public_key.verify(signature, signed, ec.ECDSA(hashes.SHA256()))
        elif alg == ALG_RS256:
            public_key.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
        else:
            public_key.verify(signature, signed)
    except InvalidSignature as exc:
        raise PermissionError("Passkey verification failed.") from exc


def origin_settings(origin: str) -> tuple[str, str]:
    if not isinstance(origin, str) or len(origin) > 300:
        raise ValueError("Enter the HTTPS address you open Hilait at, such as https://hilait.example.com.")
    parts = urlsplit(origin.strip().rstrip("/"))
    host = (parts.hostname or "").lower()
    if parts.path or parts.query or parts.fragment or parts.username or not host:
        raise ValueError("Enter only the address, such as https://hilait.example.com, without a path.")
    try:
        ipaddress.ip_address(host.strip("[]"))
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        raise ValueError("Passkeys need a domain name; browsers do not allow them on an IP address. Open Hilait at "
                         "its domain, or at http://localhost on the server itself.")
    if parts.scheme != "https" and host != "localhost":
        raise ValueError("Passkeys need HTTPS with a trusted certificate.")
    if host != "localhost" and "." not in host:
        raise ValueError("Use the full domain name you open Hilait at.")
    port = f":{parts.port}" if parts.port and parts.port != (443 if parts.scheme == "https" else 80) else ""
    return f"{parts.scheme}://{host}{port}", host


class Passkeys:
    def __init__(self, store: Store, audit: Audit) -> None:
        self.store, self.audit = store, audit
        self.vault = Vault(store)
        self.lock = threading.RLock()
        self.challenges: dict[str, dict] = {}
        self.invites: dict[str, dict] = {}
        self._login_secret = secrets.token_bytes(32)
        self._used_logins: dict[str, float] = {}
        self._failures: list[float] = []
        self._failures_skipped = 0

    @property
    def configured(self) -> bool:
        return self.vault.configured

    def status(self) -> dict:
        return {"policy": self.policy(),
                "passkeys": [{"id": item["id"], "name": item["name"], "origin": item["origin"],
                              "created_utc": item["created_utc"], "last_used_utc": item.get("last_used_utc")}
                             for item in self.vault.passkeys()]}

    def origins(self) -> list[str]:
        return sorted({item["origin"] for item in self.vault.passkeys()})

    def policy(self) -> str:
        policy = self.store.read_secure(SETTINGS_FILE, {}).get("policy", "elevated")
        return policy if policy in POLICIES else "elevated"

    def set_policy(self, policy: str) -> dict:
        if policy not in POLICIES:
            raise ValueError("Choose when to require a passkey.")
        self.store.write_secure(SETTINGS_FILE, {"policy": policy})
        self.audit.write("passkey_policy_changed", {}, {"policy": policy})
        return self.status()

    def delete(self, credential_id: str) -> dict:
        removed = self.vault.remove(credential_id)
        self.audit.write("passkey_removed", {}, {"id": credential_id, "name": removed["name"]})
        return self.status()

    # -- invitations: the only way to add a passkey -----------------------------------
    def invite(self) -> dict:
        """A one-time link token. The caller has checked that nothing is configured or that the owner confirmed."""
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self.lock:
            self.invites = {key: item for key, item in self.invites.items() if item["expires"] > now}
            self.invites[hashlib.sha256(token.encode()).hexdigest()] = {
                "expires": now + INVITE_SECONDS, "first": not self.configured}
        return {"token": token, "expires_in_seconds": INVITE_SECONDS}

    def _invited(self, token: str) -> tuple[str, dict]:
        key = hashlib.sha256(str(token or "").encode()).hexdigest()
        with self.lock:
            item = self.invites.get(key)
            if not item or item["expires"] < time.time() or item["first"] == self.configured:
                self.invites.pop(key, None)
                raise PermissionError("This link has expired or was already used. " + (
                    "Create a new one in Settings → Passkeys." if self.configured
                    else "Restart Hilait on the server to get a new setup link."))
        if not item["first"]:
            self.store.cipher  # adding to a locked vault is impossible: say so before creating a passkey
        return key, item

    def register_options(self, token: str, origin: str, name: str) -> dict:
        key, item = self._invited(token)
        origin, rp_id = origin_settings(origin)
        name = " ".join(str(name or "").split())
        if not 1 <= len(name) <= 60:
            raise ValueError("Name the passkey, such as \"My phone\".")
        existing = self.vault.passkeys()
        if len(existing) >= MAX_PASSKEYS:
            raise ValueError(f"At most {MAX_PASSKEYS} passkeys can be registered.")
        with self.lock:
            item.update(origin=origin, rp_id=rp_id, name=name, pending=None)
        return {"challenge": self._challenge(key, "register"),
                "rp": {"id": rp_id, "name": "Hilait"},
                # A new user ID each time: password managers replace a passkey that has the same site and user ID.
                "user": {"id": b64url(secrets.token_bytes(16)), "name": f"Hilait ({name})", "displayName": f"Hilait ({name})"},
                "pubKeyCredParams": [{"type": "public-key", "alg": alg} for alg in (ALG_ES256, ALG_EDDSA, ALG_RS256)],
                "timeout": CHALLENGE_SECONDS * 1000, "attestation": "none",
                "authenticatorSelection": {"residentKey": "preferred", "userVerification": "required"},
                "excludeCredentials": [{"type": "public-key", "id": entry["id"]} for entry in existing if entry["rp_id"] == rp_id],
                "extensions": {"prf": {"eval": {"first": self.vault.salt()}}}}

    def register(self, token: str, credential: dict) -> dict:
        """Check the new passkey and ask for it once more: only a real use proves that it can unlock Hilait."""
        key, item = self._invited(token)
        if not item.get("origin"):
            raise PermissionError("Start adding the passkey again.")
        response = (credential or {}).get("response") or {}
        client, _ = self._client_data(response.get("clientDataJSON", ""), "webauthn.create", item["origin"])
        self._consume(str(client.get("challenge", "")), key, "register")
        attestation = cbor_decode(unb64url(response.get("attestationObject", "")))
        if not isinstance(attestation, dict) or not isinstance(attestation.get("authData"), bytes):
            raise ValueError("Invalid passkey response.")
        auth = parse_authenticator_data(attestation["authData"])
        self._check_flags(auth, item["rp_id"])
        if "credential_id" not in auth:
            raise ValueError("Invalid passkey response.")
        public_key, alg = _public_key(auth["cose"])
        credential_id = b64url(auth["credential_id"])
        if credential.get("id") not in (None, credential_id):
            raise ValueError("Invalid passkey response.")
        if any(entry["id"] == credential_id for entry in self.vault.passkeys()):
            raise ValueError("This passkey is already registered.")
        der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        with self.lock:
            item["pending"] = {"id": credential_id, "name": item["name"], "alg": alg, "public_key": b64url(der),
                               "origin": item["origin"], "rp_id": item["rp_id"], "sign_count": auth["sign_count"],
                               "created_utc": utc_now(), "last_used_utc": None}
        return self._request_options(self._challenge(key, "confirm"), item["rp_id"], [credential_id])

    def register_finish(self, token: str, assertion: dict, prf: str) -> dict:
        key, item = self._invited(token)
        pending = item.get("pending")
        if not pending:
            raise PermissionError("Start adding the passkey again.")
        count = self._check_assertion(pending, assertion, lambda challenge: self._consume(challenge, key, "confirm"))
        value = prf_value(prf)
        with self.lock:
            self._invited(token)  # still valid: two browsers may have opened the same link
            self.vault.add({**pending, "sign_count": count, "last_used_utc": utc_now()}, value)
            self.invites.pop(key, None)
        self.audit.write("passkey_registered", {}, {"id": pending["id"], "name": pending["name"],
                                                    "origin": pending["origin"], "first": item["first"]})
        return pending

    # -- challenges ---------------------------------------------------------------------
    def _challenge(self, session: str, purpose: str, action: str = "", target: str = "") -> str:
        now = time.time()
        with self.lock:
            self.challenges = {key: item for key, item in self.challenges.items() if item["expires"] >= now}
            if len(self.challenges) > 200:
                raise PermissionError("Too many passkey checks in progress. Try again shortly.")
            challenge = b64url(secrets.token_bytes(32))
            self.challenges[challenge] = {"session": session, "purpose": purpose, "action": action,
                                          "target": target, "expires": now + CHALLENGE_SECONDS}
            return challenge

    def _consume(self, challenge: str, session: str, purpose: str, action: str = "", target: str = "") -> None:
        with self.lock:
            item = self.challenges.pop(challenge, None)
        if (not item or item["expires"] < time.time() or item["session"] != session or item["purpose"] != purpose
                or item["action"] != action or item["target"] != target):
            raise PermissionError("Passkey check expired or does not match this action. Try again.")

    def _login_mac(self, body: bytes) -> bytes:
        return hmac.new(self._login_secret, b"login" + body, hashlib.sha256).digest()

    def _check_login_challenge(self, challenge: str) -> None:
        raw = unb64url(challenge)
        body, mac = raw[:24], raw[24:]
        if (len(raw) != 56 or not hmac.compare_digest(mac, self._login_mac(body))
                or struct.unpack(">Q", body[:8])[0] < time.time() or challenge in self._used_logins):
            raise PermissionError("Passkey check expired or does not match this action. Try again.")

    @staticmethod
    def _client_data(encoded: str, kind: str, origin: str) -> tuple[dict, bytes]:
        raw = unb64url(encoded)
        try:
            data = json.loads(raw)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("Invalid passkey response.") from exc
        if not isinstance(data, dict) or data.get("type") != kind:
            raise ValueError("Invalid passkey response.")
        if data.get("origin") != origin:
            raise PermissionError(f"This passkey works only at {origin}.")
        if data.get("crossOrigin") is True:
            raise PermissionError("Passkey checks cannot come from another site.")
        return data, raw

    @staticmethod
    def _check_flags(auth: dict, rp_id: str) -> None:
        if auth["rp_id_hash"] != hashlib.sha256(rp_id.encode()).digest():
            raise PermissionError("This passkey was made for a different site.")
        if not auth["flags"] & FLAG_UP or not auth["flags"] & FLAG_UV:
            raise PermissionError("The passkey must verify you with a fingerprint, face, or device PIN.")

    def _request_options(self, challenge: str, rp_id: str, ids: list[str], *, prf: bool = True) -> dict:
        return {"challenge": challenge, "rpId": rp_id, "timeout": CHALLENGE_SECONDS * 1000,
                "userVerification": "required", "allowCredentials": [{"type": "public-key", "id": item} for item in ids],
                **({"extensions": {"prf": {"eval": {"first": self.vault.salt()}}}} if prf else {})}

    def _check_assertion(self, passkey: dict, assertion: dict | None, check_challenge) -> int:
        """Verify a passkey response against one stored passkey; returns its new signature counter."""
        if not isinstance(assertion, dict) or not isinstance(assertion.get("response"), dict):
            raise ValueError("Invalid passkey response.")
        response = assertion["response"]
        client, client_raw = self._client_data(response.get("clientDataJSON", ""), "webauthn.get", passkey["origin"])
        check_challenge(str(client.get("challenge", "")))
        if (assertion.get("id") or assertion.get("rawId")) != passkey["id"]:
            raise PermissionError("This passkey is not registered with Hilait.")
        auth_raw = unb64url(response.get("authenticatorData", ""))
        auth = parse_authenticator_data(auth_raw)
        self._check_flags(auth, passkey["rp_id"])
        public_key = serialization.load_der_public_key(unb64url(passkey["public_key"]))
        _verify_signature(public_key, passkey["alg"], unb64url(response.get("signature", "")),
                          auth_raw + hashlib.sha256(client_raw).digest())
        if (auth["sign_count"] or passkey["sign_count"]) and auth["sign_count"] <= passkey["sign_count"]:
            raise PermissionError("Passkey counter went backwards; it may have been cloned.")
        return auth["sign_count"]

    def _stored(self, assertion: dict | None) -> dict:
        wanted = (assertion or {}).get("id") if isinstance(assertion, dict) else None
        stored = next((item for item in self.vault.passkeys() if item["id"] == wanted), None)
        if stored is None:
            raise PermissionError("This passkey is not registered with Hilait.")
        return stored

    # -- step-up verification ---------------------------------------------------------------
    def required(self, action: str, *, elevated: bool) -> bool:
        if action in ALWAYS:
            return True
        if action not in APPROVALS:
            raise ValueError("Unknown passkey action.")
        policy = self.policy()
        return policy == "all" or (policy == "elevated" and elevated)

    def assertion_options(self, session: str, action: str, target: str, origin: str, *, elevated: bool) -> dict:
        if not self.required(action, elevated=elevated):
            return {"required": False}
        rp_id, ids = self._here(origin)
        return {"required": True, "options": self._request_options(
            self._challenge(session, "assert", action, target or ""), rp_id, ids, prf=False)}

    def verify(self, session: str, action: str, target: str, assertion: dict | None, *, elevated: bool) -> None:
        """Raise unless the policy is satisfied for this action and target."""
        if not self.required(action, elevated=elevated):
            return
        if not isinstance(assertion, dict) or not isinstance(assertion.get("response"), dict):
            raise PermissionError("Verify with your passkey (fingerprint) to confirm this.")
        with self.lock:
            stored = self._stored(assertion)
            count = self._check_assertion(stored, assertion,
                                          lambda challenge: self._consume(challenge, session, "assert", action, target or ""))
            if not self.vault.genuine(stored):
                raise PermissionError("This passkey was not added by Hilait.")
            self.vault.update(stored["id"], sign_count=count, last_used_utc=utc_now())
        self.audit.write("passkey_verified", {}, {"action": action, "target": target, "passkey": stored["name"]})

    # -- sign-in ------------------------------------------------------------------------------
    def _here(self, origin: str) -> tuple[str, list[str]]:
        items = [item for item in self.vault.passkeys() if item["origin"] == origin]
        if not items:
            known = " or ".join(self.origins())
            raise PermissionError(f"No passkey is registered for this address. Open Hilait at {known}." if known
                                  else "Hilait is not set up yet. Open the setup link printed on the server.")
        return items[0]["rp_id"], [item["id"] for item in items]

    def login_options(self, origin: str) -> dict:
        rp_id, ids = self._here(origin)
        body = struct.pack(">Q", int(time.time()) + CHALLENGE_SECONDS) + secrets.token_bytes(16)
        return self._request_options(b64url(body + self._login_mac(body)), rp_id, ids)

    def login(self, assertion: dict | None, prf: str) -> dict:
        """Verify a sign-in and open the vault with it. Returns the passkey and whether this unlocked Hilait."""
        with self.lock:
            try:
                stored = self._stored(assertion)
                challenges = []
                def check(challenge: str) -> None:
                    self._check_login_challenge(challenge)
                    challenges.append(challenge)
                count = self._check_assertion(stored, assertion, check)
            except (PermissionError, ValueError) as exc:
                self._record_failure(str(exc))
                raise
            now = time.time()
            self._used_logins = {key: expires for key, expires in self._used_logins.items() if expires > now}
            self._used_logins[challenges[0]] = now + CHALLENGE_SECONDS
            value = prf_value(prf)
            was_locked = not self.store.unlocked
            matches = self.vault.unlock(stored["id"], value)
            if not self.store.unlocked:
                raise PermissionError("Your passkey is correct, but on this device it gives a different unlock value. "
                                      "Sign in once with another device or passkey, then try here again: Hilait will "
                                      "remember this device.")
            if not self.vault.genuine(stored):
                if was_locked:
                    self.vault.lock()
                raise PermissionError("This passkey was not added by Hilait.")
            if not matches:
                self.vault.add_device(stored["id"], value)
                self.audit.write("passkey_device_added", {}, {"passkey": stored["name"]})
            self.vault.update(stored["id"], sign_count=count, last_used_utc=utc_now())
        self.audit.write("signed_in", {}, {"passkey": stored["name"], "unlocked": was_locked})
        return {"name": stored["name"], "unlocked": was_locked}

    def _record_failure(self, reason: str) -> None:
        # Anyone can send bad sign-ins, so only the first few each hour are written individually.
        now = time.time()
        self._failures = [moment for moment in self._failures if moment > now - 3600]
        if len(self._failures) >= FAILURES_RECORDED:
            self._failures_skipped += 1
            return
        self._failures.append(now)
        skipped, self._failures_skipped = self._failures_skipped, 0
        self.audit.write("sign_in_failed", {}, {"reason": reason, **({"others_not_recorded": skipped} if skipped else {})})
