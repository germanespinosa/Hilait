"""The vault: data keys that only a registered passkey can release.

``vault.json`` holds what is needed *before* sign-in, so it is not encrypted: passkey public keys, one
random PRF salt, and sealed copies of the data keys. It contains nothing that opens the data by itself.

How a sealed copy works:

* The WebAuthn PRF extension gives each passkey a secret 32-byte value for Hilait's salt.
* An X25519 key pair is derived from that value. Only its public half is stored.
* The data keys are encrypted to that public key (ephemeral X25519, HKDF-SHA256, AES-256-GCM).

Because sealing needs only public keys, removing a passkey can switch every remaining passkey to a new
data key without asking for each of them. Older data keys are kept (sealed) so existing data stays readable.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .encoding import b64url, unb64url
from .storage import Store, utc_now

VAULT_FILE = "vault.json"
PRF_BYTES = 32
MAX_DEVICES = 8  # sealed copies kept per passkey (one unless its devices disagree on the PRF value)


def _derive(secret: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(secret)


def _raw(key: X25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def prf_value(value) -> bytes:
    """The passkey's PRF result as sent by the browser."""
    data = unb64url(value) if isinstance(value, str) else b""
    if len(data) != PRF_BYTES:
        raise ValueError("This passkey cannot unlock Hilait: it did not return an encryption value (the WebAuthn "
                         "PRF extension). Use another passkey provider, browser or device.")
    return data


class Vault:
    def __init__(self, store: Store) -> None:
        self.store = store
        self._keys: list[str] | None = None

    def data(self) -> dict:
        data = self.store.read(VAULT_FILE, None)
        return data or {"version": 1, "prf_salt": "", "passkeys": []}

    def passkeys(self) -> list[dict]:
        return self.data()["passkeys"]

    @property
    def configured(self) -> bool:
        return bool(self.passkeys())

    def salt(self) -> str:
        """The PRF salt, created before the first passkey so setup can use it."""
        with self.store.lock:
            data = self.data()
            if not data["prf_salt"]:
                data["prf_salt"] = b64url(secrets.token_bytes(32))
                self.store.write(VAULT_FILE, data)
            return data["prf_salt"]

    # -- sealing ----------------------------------------------------------------
    @staticmethod
    def _device_key(prf: bytes, salt: str, credential_id: str) -> X25519PrivateKey:
        return X25519PrivateKey.from_private_bytes(
            _derive(prf, unb64url(salt), b"hilait vault device key v1\0" + credential_id.encode()))

    @staticmethod
    def _seal(keys: list[str], public: bytes, credential_id: str) -> dict:
        ephemeral = X25519PrivateKey.generate()
        sender = _raw(ephemeral.public_key())
        shared = ephemeral.exchange(X25519PublicKey.from_public_bytes(public))
        context = b"hilait vault seal v1\0" + sender + public + credential_id.encode()
        nonce = secrets.token_bytes(12)
        sealed = AESGCM(_derive(shared, nonce, context)).encrypt(nonce, json.dumps(keys).encode(), context)
        return {"public": b64url(public), "ephemeral": b64url(sender), "nonce": b64url(nonce), "sealed": b64url(sealed)}

    @staticmethod
    def _open(device: dict, private: X25519PrivateKey, credential_id: str) -> list[str] | None:
        public = _raw(private.public_key())
        if not secrets.compare_digest(device["public"], b64url(public)):
            return None
        sender, nonce = unb64url(device["ephemeral"]), unb64url(device["nonce"])
        context = b"hilait vault seal v1\0" + sender + public + credential_id.encode()
        shared = private.exchange(X25519PublicKey.from_public_bytes(sender))
        try:
            return json.loads(AESGCM(_derive(shared, nonce, context)).decrypt(nonce, unb64url(device["sealed"]), context))
        except InvalidTag:
            return None

    def _proof(self, passkey: dict, key: str) -> str:
        fields = [passkey["id"], passkey["public_key"], str(passkey["alg"]), passkey["origin"], passkey["rp_id"]]
        return hmac.new(_derive(key.encode(), b"", b"hilait vault passkey proof v1"),
                        json.dumps(fields).encode(), hashlib.sha256).hexdigest()

    def genuine(self, passkey: dict) -> bool:
        """Whether this entry was added by Hilait while unlocked, not written into vault.json by someone else."""
        return any(secrets.compare_digest(passkey.get("proof", ""), self._proof(passkey, key)) for key in self._keys or [])

    # -- use ----------------------------------------------------------------------
    def add(self, passkey: dict, prf: bytes) -> None:
        """Register a verified passkey. The first one creates the data key; later ones need the vault unlocked."""
        with self.store.lock:
            data = self.data()
            if any(item["id"] == passkey["id"] for item in data["passkeys"]):
                raise ValueError("This passkey is already registered.")
            keys = self._keys
            if not data["passkeys"]:
                keys = [Fernet.generate_key().decode()]
            elif keys is None:
                self.store.cipher  # raises LockedError
            public = _raw(self._device_key(prf, data["prf_salt"], passkey["id"]).public_key())
            data["passkeys"].append({**passkey, "proof": self._proof(passkey, keys[0]),
                                     "devices": [{**self._seal(keys, public, passkey["id"]), "added_utc": utc_now()}]})
            self.store.write(VAULT_FILE, data)
            self._keys = keys
            self.store.use_keys(keys)

    def unlock(self, credential_id: str, prf: bytes) -> bool:
        """Release the data keys with this passkey's value. False when no sealed copy matches it."""
        with self.store.lock:
            data = self.data()
            passkey = next(item for item in data["passkeys"] if item["id"] == credential_id)
            private = self._device_key(prf, data["prf_salt"], credential_id)
            for device in passkey["devices"]:
                keys = self._open(device, private, credential_id)
                if keys:
                    if self._keys is None:
                        self._keys = keys
                        self.store.use_keys(keys)
                    return True
            return False

    def lock(self) -> None:
        self._keys = None
        self.store.use_keys(None)

    def add_device(self, credential_id: str, prf: bytes) -> None:
        """Seal another copy for a passkey whose value differs on this device (seen with some synced passkeys)."""
        with self.store.lock:
            self.store.cipher  # raises LockedError
            data = self.data()
            passkey = next(item for item in data["passkeys"] if item["id"] == credential_id)
            public = _raw(self._device_key(prf, data["prf_salt"], credential_id).public_key())
            passkey["devices"] = passkey["devices"][-(MAX_DEVICES - 1):] + [
                {**self._seal(self._keys, public, credential_id), "added_utc": utc_now()}]
            self.store.write(VAULT_FILE, data)

    def update(self, credential_id: str, **changes) -> None:
        with self.store.lock:
            data = self.data()
            next(item for item in data["passkeys"] if item["id"] == credential_id).update(changes)
            self.store.write(VAULT_FILE, data)

    def remove(self, credential_id: str) -> dict:
        """Forget a passkey and move the others to a new data key, so its sealed copy opens nothing written later."""
        with self.store.lock:
            self.store.cipher  # raises LockedError
            data = self.data()
            removed = next((item for item in data["passkeys"] if item["id"] == credential_id), None)
            if removed is None:
                raise KeyError("Passkey not found.")
            if len(data["passkeys"]) == 1:
                raise ValueError("This is the only passkey. Add another one before removing it.")
            keys = [Fernet.generate_key().decode(), *self._keys]
            kept = [item for item in data["passkeys"] if item["id"] != credential_id]
            for item in kept:
                item["devices"] = [{**self._seal(keys, unb64url(device["public"]), item["id"]),
                                    "added_utc": device["added_utc"]} for device in item["devices"]]
            data["passkeys"] = kept
            self.store.write(VAULT_FILE, data)
            self._keys = keys
            self.store.use_keys(keys)
            return removed
