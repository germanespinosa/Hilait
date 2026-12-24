"""Encrypted backups: everything needed to rebuild this Hilait on a new server, in one small file.

The activity log and its reviews are not included; log_export.py exports them. Backups made by 1.0.0 to 1.0.2
may contain them, and `restore` still brings them back.

The file is made and opened in memory only; no unencrypted copy ever reaches the disk. It is locked with a
passphrase, not with a passkey, because it must open on a server that has never seen the old passkeys.
Whoever holds the file can try passphrases offline, so long ones are required and every try is made slow
and memory-hungry (scrypt, 128 MiB).

Passkeys are deliberately not included: a new server gets its own passkey first, and restored data is
encrypted under that server's new key.
"""

from __future__ import annotations

import gzip
import io
import json
import secrets
import threading
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import __version__
from .storage import SECRET_FIELDS, Audit, Store, utc_now

MAGIC = b"HILAIT-BACKUP-1\n"
MIN_PASSPHRASE = 20
MAX_FILE = 256 * 1024 * 1024
MAX_CONTENT = 2 * 1024 * 1024 * 1024
BACKED_UP = ("known-hosts.json", "authorizations.json", "ntfy.enc", "passkey-settings.enc")
# Restored when an older backup has them.
PLAIN_FILES = ("review-revocations.json",)
SECURE_FILES = BACKED_UP + ("reviews.enc", "review-alerts.enc", "push-review-alerts.enc")
_one_at_a_time = threading.Lock()  # each key derivation uses 128 MiB


def _key(passphrase: str, salt: bytes) -> bytes:
    text = unicodedata.normalize("NFKC", passphrase).strip()
    with _one_at_a_time:
        return Scrypt(salt=salt, length=32, n=2 ** 17, r=8, p=1).derive(text.encode())


def check_passphrase(passphrase) -> str:
    if not isinstance(passphrase, str) or len(passphrase.strip()) < MIN_PASSPHRASE or len(set(passphrase)) < 8:
        raise ValueError(f"Use a long passphrase: at least {MIN_PASSPHRASE} characters, such as five or six random words. "
                         "Anyone who gets the file can guess at it for as long as they like.")
    return passphrase


def seal(content: dict, passphrase: str) -> bytes:
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    packed = gzip.compress(json.dumps(content, ensure_ascii=False, separators=(",", ":")).encode(), 6)
    header = MAGIC + salt + nonce
    if len(packed) + len(header) + 16 > MAX_FILE:
        raise ValueError("The backup is too large.")
    return header + AESGCM(_key(passphrase, salt)).encrypt(nonce, packed, header)


def unseal(blob: bytes, passphrase: str) -> dict:
    size = len(MAGIC) + 28
    if not blob.startswith(MAGIC) or len(blob) <= size:
        raise ValueError("That is not a Hilait backup file.")
    header = blob[:size]
    salt, nonce = header[len(MAGIC):-12], header[-12:]
    try:
        packed = AESGCM(_key(str(passphrase or ""), salt)).decrypt(nonce, blob[size:], header)
    except InvalidTag:
        raise ValueError("The passphrase is wrong, or the backup file is damaged.") from None
    with gzip.GzipFile(fileobj=io.BytesIO(packed)) as stream:
        data = stream.read(MAX_CONTENT + 1)
    if len(data) > MAX_CONTENT:
        raise ValueError("The backup is too large.")
    return json.loads(data)


def _swap(item: dict, names: tuple[str, ...], change) -> dict:
    return {**item, **{name: change(item[name]) for name in names if item.get(name)}}


def create(store: Store, audit: Audit, passphrase: str) -> bytes:
    """Collect everything except the activity log and return the encrypted file."""
    check_passphrase(passphrase)
    review = store.read("review-settings.json", {})
    content = {
        "format": 1, "version": __version__, "created_utc": utc_now(),
        "connections": [_swap(item, SECRET_FIELDS, store.decrypt) for item in store.profiles()],
        "agents": [_swap(item, ("token",), store.decrypt) for item in store.agents()],
        "review": _swap(review, ("api_key",), store.decrypt),
        "push": store.read("push.json", {}),
        "retention_days": audit.retention_days,
        "plain": {},
        "secure": {name: store.read_secure(name, None) for name in BACKED_UP},
        "activity": None,
    }
    return seal(content, passphrase)


def is_fresh(store: Store) -> bool:
    """Restoring replaces everything, so it is offered only while there is nothing to lose."""
    return not store.profiles() and not store.agents()


def restore(store: Store, audit: Audit, blob: bytes, passphrase: str) -> dict:
    """Load a backup into a new installation, encrypted under this installation's own key."""
    if not is_fresh(store):
        raise ValueError("A backup can be restored only on a new installation, before any connection or agent is added.")
    content = unseal(blob, passphrase)
    if content.get("format") != 1:
        raise ValueError("This backup was made by a newer Hilait. Update Hilait first.")
    # Read everything before writing anything, so an unusable file changes nothing.
    try:
        connections = [_swap(item, SECRET_FIELDS, store.encrypt) for item in content["connections"]]
        agents = [_swap(item, ("token",), store.encrypt) for item in content["agents"]]
        review = _swap(content["review"], ("api_key",), store.encrypt)
        plain = {name: content["plain"].get(name) for name in PLAIN_FILES}
        secure = {name: content["secure"].get(name) for name in SECURE_FILES}
        push, activity, retention = content["push"], content["activity"], Audit._retention(content["retention_days"])
        names = [item["id"] + item["name"] + item["host"] for item in connections] + [item["token_hash"] for item in agents]
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("The backup file is incomplete.") from exc
    del names
    if review:
        store.write("review-settings.json", review)
    if push.get("subscriptions"):
        store.write("push.json", push)
    for name, value in plain.items():
        if value is not None:
            store.write(name, value)
    for name, value in secure.items():
        if value is not None:
            store.write_secure(name, value)
    store.write("agents.json", agents)
    if activity:
        audit.replace(activity)
    audit.update_settings(str(audit.path), retention)
    store.save_profiles(connections)
    summary = {"connections": len(connections), "agents": len(agents), "activity": len(activity or []),
               "created_utc": content["created_utc"], "version": content["version"]}
    audit.write("backup_restored", {}, summary)
    return summary
