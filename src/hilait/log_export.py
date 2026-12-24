"""Exporting the activity log, separately from backups.

The log can be gigabytes, so it is read, converted and sent one record at a time: neither memory use nor
disk use grows with its size. The result is JSON Lines (one JSON object per line, each with a `kind`),
either as it is, for use with other software, or locked with a passphrase.

Encrypted file: MAGIC, 16-byte salt, then frames of `4-byte length + AES-256-GCM ciphertext` holding a
gzip stream. The key comes from scrypt over a fresh salt, so the frame number serves as the nonce. The
associated data marks the last frame, which makes a cut-off file fail to open.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import secrets
import zlib
from datetime import datetime, timedelta, timezone
from typing import Any, BinaryIO, Iterable, Iterator

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import __version__
from .backup import _key
from .storage import Audit, utc_now

MAGIC = b"HILAIT-LOG-1\n"
FRAME = 1024 * 1024
PIECE = 256 * 1024


def _readable(value: Any) -> Any:
    """Replace `base64` with `text` wherever the bytes are valid UTF-8, so other software can read them."""
    if isinstance(value, list):
        return [_readable(item) for item in value]
    if not isinstance(value, dict):
        return value
    result = {}
    for name, item in value.items():
        if name == "base64" and isinstance(item, str) and "text" not in value:
            try:
                result["text"] = base64.b64decode(item, validate=True).decode("utf-8")
                continue
            except (binascii.Error, UnicodeDecodeError, ValueError):
                pass
        result[name] = _readable(item)
    return result


def _records(audit: Audit, reviews: dict, since: datetime | None) -> Iterator[dict]:
    last, count, problems, grants = audit.sequence, 0, 0, set()
    yield {"kind": "export_started", "utc": utc_now(), "hilait": __version__,
           "since": since.isoformat() if since else None}
    for sequence in range(1, last + 1):
        try:
            line = audit._record_path(sequence).read_bytes()
            record = audit._decode(line)
            digest = record["hash"] if record.get("deleted") else hashlib.sha256(line).hexdigest()
            if record["sequence"] != sequence or digest != audit._hashes[sequence - 1]:
                raise ValueError
        except Exception:
            problems += 1
            yield {"kind": "export_problem", "sequence": sequence, "problem": "missing or damaged"}
            continue
        if record.get("deleted") or (since and datetime.fromisoformat(record["utc"]) < since):
            continue
        count += 1
        grants.add((record.get("context") or {}).get("grant"))
        yield {"sequence": sequence, "utc": record["utc"], "kind": record["kind"],
               "context": record["context"], "data": _readable(record["data"])}
    for grant, review in reviews.items():
        if grant in grants:
            yield {"kind": "review_result", "context": {"grant": grant}, "data": review}
    # Without this line the file is incomplete.
    yield {"kind": "export_finished", "utc": utc_now(), "records": count, "problems": problems}


def export(audit: Audit, reviews: dict, days: int | None = None) -> Iterator[bytes]:
    """The log as JSON Lines, in pieces."""
    since = datetime.now(timezone.utc) - timedelta(days=days) if days else None
    piece = bytearray()
    for record in _records(audit, reviews, since):
        piece += json.dumps(record, ensure_ascii=False).encode("utf-8", "replace") + b"\n"
        if len(piece) >= PIECE:
            yield bytes(piece)
            piece.clear()
    yield bytes(piece)


def seal(pieces: Iterable[bytes], passphrase: str) -> Iterator[bytes]:
    """Compress and encrypt a stream."""
    header = MAGIC + secrets.token_bytes(16)
    cipher, packer = AESGCM(_key(passphrase, header[len(MAGIC):])), zlib.compressobj(6, zlib.DEFLATED, 31)
    number = 0

    def frame(content: bytes, last: bool) -> bytes:
        nonlocal number
        sealed = cipher.encrypt(number.to_bytes(12, "big"), content, header + bytes([last]))
        number += 1
        return len(sealed).to_bytes(4, "big") + sealed

    yield header
    waiting = bytearray()
    for piece in pieces:
        waiting += packer.compress(piece)
        while len(waiting) > FRAME:
            yield frame(bytes(waiting[:FRAME]), False)
            del waiting[:FRAME]
    waiting += packer.flush()
    while len(waiting) > FRAME:
        yield frame(bytes(waiting[:FRAME]), False)
        del waiting[:FRAME]
    yield frame(bytes(waiting), True)


def unseal(source: BinaryIO, passphrase: str) -> Iterator[bytes]:
    """Decrypt a stream made by `seal`. Raises ValueError if it is damaged or cut off."""
    header = source.read(len(MAGIC) + 16)
    if not header.startswith(MAGIC) or len(header) != len(MAGIC) + 16:
        raise ValueError("That is not an encrypted Hilait activity log.")
    cipher, unpacker = AESGCM(_key(passphrase, header[len(MAGIC):])), zlib.decompressobj(31)
    number, size = 0, source.read(4)
    while True:
        length = int.from_bytes(size, "big")
        if len(size) != 4 or not 16 <= length <= FRAME + 16:
            raise ValueError("The file is damaged or incomplete.")
        sealed, size = source.read(length), source.read(4)
        last = not size
        try:
            content = cipher.decrypt(number.to_bytes(12, "big"), sealed, header + bytes([last]))
        except InvalidTag:
            raise ValueError("The file is damaged or incomplete." if number else
                             "The passphrase is wrong, or the file is damaged.") from None
        number += 1
        while content:
            yield unpacker.decompress(content, FRAME)
            content = unpacker.unconsumed_tail
        if last:
            yield unpacker.flush()
            return
