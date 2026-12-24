"""Small, atomic local stores. Secrets and audit contents are encrypted at rest.

Private data is encrypted with data keys that exist only in memory. They are released by a passkey
(see ``vault.py``), so after every start the store is *locked*: anything private raises ``LockedError``
until someone signs in. Ordinary settings (folders, retention, review thresholds) stay readable.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import stat
import tempfile
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from platformdirs import user_data_path


class LockedError(PermissionError):
    """Private data was needed before a passkey unlocked it (HTTP 423)."""

    def __init__(self, message: str = "Hilait is locked. Its owner must sign in with a passkey to unlock it.") -> None:
        super().__init__(message)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


# Always encrypted, whichever accessor is used: they map the owner's network.
PRIVATE_FILES = {"connections.json", "known-hosts.json", "authorizations.json"}
# Fields of a saved connection that are additionally encrypted on their own and never leave the server.
SECRET_FIELDS = ("secret", "sudo_secret", "elevated_secret", "elevated_sudo_secret",
                 "private_key_data", "elevated_private_key_data")

def _private_file(path: Path) -> None:
    """Reject redirected or shared secret files before reading them."""
    details = path.lstat()
    if not stat.S_ISREG(details.st_mode) or details.st_nlink != 1:
        raise PermissionError(f"Hilait secret must be a regular, unlinked file: {path}")
    if os.name != "nt":
        if details.st_uid != os.geteuid() or details.st_mode & 0o077:
            raise PermissionError(f"Hilait secret must be owned by this account and mode 0600: {path}")


def _private_directory(path: Path) -> None:
    details = path.lstat()
    if not stat.S_ISDIR(details.st_mode):
        raise PermissionError(f"Hilait data directory must not be a symlink: {path}")
    if os.name != "nt":
        if details.st_uid != os.geteuid() or details.st_mode & 0o077:
            raise PermissionError(f"Hilait data directory must be owned by this account and mode 0700: {path}")


def _sync_directory(path: Path) -> None:
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _atomic_bytes(path: Path, value: bytes, *, sync: bool = True) -> None:
    if path.is_symlink():
        raise PermissionError(f"Hilait secret must not be a symlink: {path}")
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(value)
            stream.flush()
            if sync:
                os.fsync(stream.fileno())
        os.replace(temporary, path)
        if os.name != "nt":
            path.chmod(0o600)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2, ensure_ascii=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp, path)
        if os.name != "nt":
            path.chmod(0o600)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


class Store:
    def __init__(self, root: Path | None = None) -> None:
        configured_root = os.environ.get("HILAIT_DATA_DIR") if root is None else None
        if configured_root and not Path(configured_root).is_absolute():
            raise ValueError("HILAIT_DATA_DIR must be an absolute path.")
        self.root = Path(root or configured_root or user_data_path("Hilait", "Hilait"))
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        _private_directory(self.root)
        self.files = self.root / "data"
        self.files.mkdir(exist_ok=True, mode=0o700)
        _private_directory(self.files)
        self.lock = threading.RLock()
        self._cipher: MultiFernet | None = None

    # -- data keys (memory only) ----------------------------------------------
    @property
    def unlocked(self) -> bool:
        return self._cipher is not None

    def use_keys(self, keys: list[str] | None) -> None:
        """Hold the data keys: the first encrypts, all of them decrypt. None locks the store."""
        self._cipher = MultiFernet([Fernet(key) for key in keys]) if keys else None

    @property
    def cipher(self) -> MultiFernet:
        if self._cipher is None:
            raise LockedError()
        return self._cipher

    def encrypt(self, text: str) -> str:
        return self.cipher.encrypt(text.encode()).decode("ascii")

    def decrypt(self, value: str | None) -> str:
        return self.cipher.decrypt(value.encode()).decode() if value else ""

    # -- files ------------------------------------------------------------------
    def path(self, name: str) -> Path:
        return self.files / name

    def _checked(self, name: str) -> Path:
        path = self.path(name)
        if path.exists() or path.is_symlink():
            _private_file(path)
        return path

    def read(self, name: str, default: Any) -> Any:
        if name in PRIVATE_FILES:
            return self.read_secure(name, default)
        with self.lock:
            path = self._checked(name)
            return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default

    def write(self, name: str, value: Any) -> None:
        if name in PRIVATE_FILES:
            self.write_secure(name, value)
            return
        with self.lock:
            atomic_json(self._checked(name), value)

    def read_secure(self, name: str, default: Any) -> Any:
        with self.lock:
            cipher = self.cipher  # refuse while locked even when the file does not exist
            path = self._checked(name)
            if not path.exists():
                return default
            try:
                return json.loads(cipher.decrypt(path.read_bytes()))
            except InvalidToken as exc:
                raise ValueError(f"Saved data in {name} is damaged or was encrypted with another key.") from exc

    def write_secure(self, name: str, value: Any) -> None:
        with self.lock:
            data = self.cipher.encrypt(json.dumps(value, ensure_ascii=False).encode())
            _atomic_bytes(self._checked(name), data)

    def profiles(self) -> list[dict]:
        return self.read("connections.json", [])

    def save_profiles(self, profiles: list[dict]) -> None:
        self.write("connections.json", profiles)

    def public_profile(self, profile: dict, *, agent: bool = False) -> dict:
        if agent:
            return {
                "id": profile["id"], "name": profile["name"],
                "platform": profile.get("platform", "unix"),
                "capabilities": ["terminal", "files"] + ([] if profile.get("platform") == "windows" else ["sudo", "chmod", "symlink"]),
            }
        hidden = {*SECRET_FIELDS, "setup_password_hash", "elevated_setup_password_hash"}
        return {**{k: v for k, v in profile.items() if k not in hidden},
                "has_saved_secret": bool(profile.get("secret")),
                "has_uploaded_key": bool(profile.get("private_key_data")),
                "has_uploaded_elevated_key": bool(profile.get("elevated_private_key_data")),
                "has_saved_sudo_secret": bool(profile.get("sudo_secret")),
                "has_saved_elevated_secret": bool(profile.get("elevated_secret")),
                "has_saved_elevated_sudo_secret": bool(profile.get("elevated_sudo_secret"))}

    def profile(self, profile_id: str) -> dict:
        return next((p for p in self.profiles() if p["id"] == profile_id), None) or _missing("Connection")

    def agents(self) -> list[dict]:
        return self.read("agents.json", [])

    def agent_for_token(self, token: str) -> dict:
        digest = hashlib.sha256(token.encode()).hexdigest()
        agent = next((a for a in self.agents() if secrets.compare_digest(a["token_hash"], digest) and a["active"]), None)
        return agent or _missing("Active agent token")

    def create_agent(self, name: str) -> tuple[dict, str]:
        name = name.strip()
        if not 1 <= len(name) <= 120:
            raise ValueError("Agent name must be 1–120 characters.")
        token = secrets.token_hex(32)
        agent = {"id": str(uuid.uuid4()), "name": name, "active": True,
                 "token_hash": hashlib.sha256(token.encode()).hexdigest(),
                 "token": self.encrypt(token), "created_utc": utc_now()}
        with self.lock:
            agents = self.agents()
            agents.append(agent)
            self.write("agents.json", agents)
        return agent, token

    def agent_config(self, agent_id: str, server_url: str) -> dict:
        """Ready-to-use MCP setups for one agent at the address the administrator uses."""
        agent = next((a for a in self.agents() if a["id"] == agent_id and a["active"]), None) or _missing("Agent")
        token = self.decrypt(agent["token"])
        hosted = server_url.rstrip("/") + "/mcp"
        return {
            "url": hosted,
            "claude_code": f'claude mcp add --scope user --transport http hilait {hosted} '
                           f'--header "Authorization: Bearer {token}"',
            "mcpServers": {"hilait": {"type": "http", "url": hosted,
                                      "headers": {"Authorization": f"Bearer {token}"}}},
            "bridge": {"mcpServers": {"hilait": {"command": "hilait",
                                                 "args": ["mcp", "--server", server_url.rstrip("/")],
                                                 "env": {"HILAIT_AGENT_TOKEN": token}}}},
        }


def _missing(what: str) -> Any:
    raise KeyError(f"{what} not found.")


class Audit:
    """Encrypted append-only records with a checked hash chain.

    Every record names the SHA-256 of the record before it, and an encrypted head file names the newest
    one. Deleting a session replaces each of its records with a small encrypted marker that keeps the
    chain verifiable, so deletions stay visible. Damaged or missing records are reported, never fatal.

    While Hilait is locked nothing can be encrypted: records are held in memory and written on unlock.
    """

    HELD_LIMIT = 500

    def __init__(self, store: Store) -> None:
        self.store = store
        saved = store.read("activity-settings.json", {})
        self.path = self._directory(saved.get("directory", str(store.files / "activity-records")))
        self.retention_days = self._retention(saved.get("retention_days"))
        self.lock = threading.RLock()
        self.path.mkdir(mode=0o700, exist_ok=True)
        _private_directory(self.path)
        self.ready = False
        self.problems: list[str] = []
        self._held: list[tuple[str, str, dict, Any]] = []
        self._held_lock = threading.Lock()  # so events do not wait for a long log to load
        self._held_dropped = 0
        self._reset_index()
        if store.unlocked:
            self.open()

    def _reset_index(self) -> None:
        self.sequence, self.previous = 0, ""
        self._hashes: list[str | None] = []
        self._grants: dict[str, list[int]] = {}
        self._summaries: dict[str, dict] = {}
        self._grant_last: dict[str, datetime] = {}
        self._global: list[tuple[datetime, int]] = []

    def open(self) -> None:
        """Verify and index the stored records, then write what was held while locked."""
        with self.lock:
            if self.ready:
                return
            self._reset_index()
            head = self.store.read_secure("activity-head", {})
            found: list[str] = []
            for sequence, record, digest, problem in self._scan():
                if problem:
                    found.append(f"record {sequence}: {problem}")
                self._hashes.append(digest)
                if record and not record.get("deleted"):
                    self._index_record(record)
            self.sequence = len(self._hashes)
            expected = int(head.get("sequence", 0))
            if expected > self.sequence:
                found.append(f"records {self.sequence + 1}-{expected}: missing from the end of the log")
                self._hashes.extend([None] * (expected - self.sequence))
                self._hashes[-1] = head.get("hash")
                self.sequence = expected
            self.previous = (self._hashes[-1] or "") if self._hashes else ""
            self.problems = found[:50]
            with self._held_lock:
                held, self._held = self._held, []
                self.ready = True
            if found and found[:50] != head.get("problems", []):
                self.write("activity_log_damaged", {}, {"problems": found[:50], "count": len(found)})
            for utc, kind, context, data in held:
                self._append(utc, kind, context, data)
            if self._held_dropped:
                self.write("activity_not_recorded", {}, {"reason": "Too many events while Hilait was locked.",
                                                         "count": self._held_dropped})
                self._held_dropped = 0

    def _directory(self, value: str) -> Path:
        if not isinstance(value, str) or not value.strip() or not Path(value).is_absolute():
            raise ValueError("Use an absolute activity storage folder.")
        if Path(value).is_symlink():
            raise PermissionError("The activity storage folder cannot be a symlink.")
        path = Path(value).resolve()
        for root in (self.store.root.resolve(), self.store.files.resolve()):
            if path == root or path in root.parents:
                raise ValueError("Choose a dedicated activity folder, not the Hilait data directory or its parent.")
        return path

    @staticmethod
    def _retention(value: int | None) -> int | None:
        if value is not None and (type(value) is not int or not 1 <= value <= 3650):
            raise ValueError("Keep activity forever or choose 1–3650 days.")
        return value

    def settings(self) -> dict:
        return {"directory": str(self.path), "retention_days": self.retention_days}

    @staticmethod
    def _fingerprints(folder: Path) -> dict[str, str]:
        return {path.relative_to(folder).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                for path in folder.rglob("*") if path.is_file()}

    def update_settings(self, directory: str, retention_days: int | None) -> dict:
        target = self._directory(directory)
        retention_days = self._retention(retention_days)
        with self.lock:
            old_directory_retained = None
            if target != self.path:
                old = self.path
                if old in target.parents or target in old.parents:
                    raise ValueError("Choose a separate activity folder outside the current one.")
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.exists():
                    _private_directory(target)
                    if any(target.iterdir()):
                        raise ValueError("The new activity folder must be empty.")
                stage = target.with_name(f".{target.name}.hilait-{uuid.uuid4().hex}")
                moved = False
                try:
                    shutil.copytree(old, stage)
                    if self._fingerprints(old) != self._fingerprints(stage):
                        raise ValueError("Copied activity failed verification.")
                    if target.exists():
                        target.rmdir()
                    os.replace(stage, target)
                    moved = True
                    self.store.write("activity-settings.json", {"directory": str(target),
                                                                 "retention_days": retention_days})
                except Exception:
                    if stage.exists():
                        shutil.rmtree(stage)
                    if moved:
                        shutil.rmtree(target)
                    raise
                self.path = target
                self.retention_days = retention_days
                try:
                    shutil.rmtree(old)
                except OSError:
                    old_directory_retained = str(old)
            elif retention_days != self.retention_days:
                self.store.write("activity-settings.json", {"directory": str(target),
                                                             "retention_days": retention_days})
                self.retention_days = retention_days
            result = self.settings()
            if old_directory_retained:
                result["old_directory_retained"] = old_directory_retained
            return result

    # -- record files -------------------------------------------------------------
    def _record_path(self, sequence: int) -> Path:
        return self.path / f"{(sequence - 1) // 1000:08d}" / f"{sequence:016d}.audit"

    def _encode(self, record: dict) -> bytes:
        return base64.b64encode(self.store.cipher.encrypt(json.dumps(record, ensure_ascii=False).encode()))

    def _decode(self, line: bytes) -> dict:
        return json.loads(self.store.cipher.decrypt(base64.b64decode(line, validate=True)))

    def _put_line(self, sequence: int, line: bytes) -> None:
        destination = self._record_path(sequence)
        new_shard = not destination.parent.exists()
        destination.parent.mkdir(mode=0o700, exist_ok=True)
        _private_directory(destination.parent)
        if new_shard:
            _sync_directory(destination.parent.parent)
        fd, temporary = tempfile.mkstemp(prefix=".record-", dir=destination.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
            os.link(temporary, destination)
            _sync_directory(destination.parent)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def _scan(self) -> Iterator[tuple[int, dict | None, str | None, str | None]]:
        """Yield (sequence, record, hash of the original record, problem) for every position in the log."""
        files: dict[int, Path] = {}
        for shard in sorted(self.path.iterdir()):
            if not shard.is_dir() or shard.is_symlink():
                continue
            for path in shard.iterdir():
                if path.name.startswith(".record-"):
                    path.unlink(missing_ok=True)
                elif path.suffix == ".audit" and path.stem.isdigit():
                    files[int(path.stem)] = path
        previous: str | None = ""
        for sequence in range(1, max(files, default=0) + 1):
            path, record, problem = files.get(sequence), None, None
            digest: str | None = None
            if path is None:
                problem = "missing"
            else:
                try:
                    if path != self._record_path(sequence):
                        raise ValueError
                    _private_file(path)
                    line = path.read_bytes()
                    record = self._decode(line)
                    if record["sequence"] != sequence:
                        raise ValueError
                    digest = record["hash"] if record.get("deleted") else hashlib.sha256(line).hexdigest()
                except (InvalidToken, ValueError, KeyError, TypeError, OSError):
                    record, digest, problem = None, None, "damaged"
                else:
                    if previous is not None and record["previous"] != previous:
                        problem = "does not follow the record before it"
            yield sequence, record, digest, problem
            previous = digest

    def _index_record(self, record: dict) -> None:
        context = record.get("context") or {}
        grant = context.get("grant")
        timestamp = datetime.fromisoformat(record["utc"])
        if not grant:
            self._global.append((timestamp, record["sequence"]))
            return
        self._grant_last[grant] = max(self._grant_last.get(grant, timestamp), timestamp)
        self._grants.setdefault(grant, []).append(record["sequence"])
        self._summaries[grant] = {
            "grant": grant, "agent": context.get("agent"), "agentId": context.get("agentId"),
            "connection": context.get("connection"), "purpose": context.get("purpose"),
            "privilege": context.get("privilege", "legacy"),
            "lastUtc": record["utc"],
        }

    # -- reading --------------------------------------------------------------------
    def grant_ids(self) -> list[str]:
        with self.lock:
            return list(self._grants)

    def grant_version(self, grant_id: str) -> tuple[str, int]:
        with self.lock:
            sequences = self._grants.get(grant_id, [])
            return str(len(sequences)), sequences[-1] if sequences else 0

    def log_summaries(self) -> list[dict]:
        with self.lock:
            return [dict(summary) for summary in self._summaries.values()]

    def records(self) -> list[dict]:
        """Every kept record, refusing a log whose chain does not verify."""
        with self.lock:
            output = []
            for _, record, digest, problem in self._scan():
                if problem:
                    raise ValueError("Audit record chain is damaged.")
                if not record.get("deleted"):
                    output.append({**record, "_hash": digest})
            return output

    def session(self, grant_id: str) -> list[dict]:
        with self.lock:
            output = []
            for sequence in self._grants.get(grant_id, []):
                path = self._record_path(sequence)
                _private_file(path)
                line = path.read_bytes()
                if hashlib.sha256(line).hexdigest() != self._hashes[sequence - 1]:
                    raise ValueError("Audit record chain is damaged.")
                record = self._decode(line)
                if record["sequence"] != sequence or (record.get("context") or {}).get("grant") != grant_id:
                    raise ValueError("Audit record chain is damaged.")
                output.append(record)
            return output

    # -- backups ----------------------------------------------------------------------
    def export(self) -> list[list | None]:
        """Every position in the log: its content, or None where a record was deleted or is damaged."""
        with self.lock:
            return [[record["utc"], record["kind"], record["context"], record["data"]]
                    if record and not record.get("deleted") else None for _, record, _, _ in self._scan()]

    def replace(self, entries: list[list | None]) -> None:
        """Start the log from a backup, keeping record numbers, then add what this installation recorded so far."""
        with self.lock:
            own = [entry for entry in self.export() if entry]
            for shard in list(self.path.iterdir()):
                shutil.rmtree(shard)
            self._reset_index()
            self.problems = []
            for entry in entries:
                if entry is None:
                    self._append_marker()
                else:
                    self._append(*entry)
            for entry in own:
                self._append(*entry)

    def _append_marker(self) -> None:
        sequence = self.sequence + 1
        gone = hashlib.sha256(b"not in backup" + str(sequence).encode()).hexdigest()
        self._put_line(sequence, self._encode({"sequence": sequence, "deleted": True, "hash": gone, "previous": self.previous}))
        self.sequence, self.previous = sequence, gone
        self._hashes.append(gone)

    # -- writing --------------------------------------------------------------------
    def write(self, kind: str, context: dict, data: Any = None) -> dict:
        with self._held_lock:
            if not self.ready:
                if len(self._held) < self.HELD_LIMIT:
                    self._held.append((utc_now(), kind, context, data))
                else:
                    self._held_dropped += 1
                return {"kind": kind, "context": context, "data": data}
        with self.lock:
            return self._append(utc_now(), kind, context, data)

    def _append(self, utc: str, kind: str, context: dict, data: Any) -> dict:
        record = {"sequence": self.sequence + 1, "utc": utc, "kind": kind,
                  "context": context, "data": data, "previous": self.previous}
        line = self._encode(record)
        self._put_line(self.sequence + 1, line)
        self.sequence += 1
        self.previous = hashlib.sha256(line).hexdigest()
        self._hashes.append(self.previous)
        self._index_record(record)
        self._write_head()
        return record

    def _write_head(self) -> None:
        # Not synced: after a power cut the head may lag behind the records, which is harmless.
        head = {"sequence": self.sequence, "hash": self.previous, "problems": self.problems}
        _atomic_bytes(self.store.path("activity-head"),
                      self.store.cipher.encrypt(json.dumps(head).encode()), sync=False)

    def _erase(self, sequences: list[int]) -> None:
        """Replace records with markers that keep their place and hash in the chain."""
        for start in range(0, len(sequences), 100):
            with self.lock:  # released between batches so other activity keeps flowing
                shards = set()
                for sequence in sequences[start:start + 100]:
                    path = self._record_path(sequence)
                    marker = {"sequence": sequence, "deleted": True, "hash": self._hashes[sequence - 1],
                              "previous": (self._hashes[sequence - 2] or "") if sequence > 1 else ""}
                    _atomic_bytes(path, self._encode(marker), sync=False)
                    shards.add(path.parent)
                for shard in shards:
                    _sync_directory(shard)

    def _forget(self, grant_id: str) -> list[int]:
        self._summaries.pop(grant_id, None)
        self._grant_last.pop(grant_id, None)
        return self._grants.pop(grant_id, [])

    def delete_session(self, grant_id: str) -> None:
        with self.lock:
            summary = self._summaries.get(grant_id, {})
            sequences = self._forget(grant_id)
        if not sequences:
            return
        self._erase(sequences)
        self.write("session_log_deleted", {}, {
            "session": grant_id, "agent": summary.get("agent"), "connection": summary.get("connection"),
            "last_activity": summary.get("lastUtc"), "records": len(sequences)})

    def prune(self, active_grants: set[str] | None = None, *, now: datetime | None = None) -> set[str]:
        if self.retention_days is None or not self.ready:
            return set()
        cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=self.retention_days)
        with self.lock:
            expired = {grant for grant, timestamp in self._grant_last.items()
                       if timestamp < cutoff and grant not in (active_grants or set())}
            sequences = [sequence for timestamp, sequence in self._global if timestamp < cutoff]
            if not expired and not sequences:
                return set()
            self._global = [item for item in self._global if item[0] >= cutoff]
            for grant in expired:
                sequences.extend(self._forget(grant))
        self._erase(sorted(sequences))
        self.write("activity_retention_applied", {}, {"retention_days": self.retention_days,
                                                      "sessions_deleted": len(expired),
                                                      "records_deleted": len(sequences)})
        return expired
