"""Small, atomic local stores. Secrets and audit contents are encrypted at rest."""

from __future__ import annotations

import base64
import hashlib
import hmac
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
from typing import Any

from cryptography.fernet import Fernet, InvalidToken
from platformdirs import user_data_path


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


CONNECTION_FILES = {"connections.json", "known-hosts.json", "authorizations.json"}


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


def _atomic_bytes(path: Path, value: bytes) -> None:
    if path.is_symlink():
        raise PermissionError(f"Hilait secret must not be a symlink: {path}")
    fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(value)
            stream.flush()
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
        self.lock = threading.RLock()
        credential_directory = os.environ.get("CREDENTIALS_DIRECTORY")
        external_key = os.environ.get("HILAIT_MASTER_KEY_FILE")
        if not external_key and credential_directory:
            external_key = str(Path(credential_directory) / "master.key")
        if external_key and not Path(external_key).is_absolute():
            raise ValueError("The external Hilait master-key path must be absolute.")
        key_path = Path(external_key) if external_key else self.root / "master.key"
        if external_key and (self.root / "master.key").exists():
            raise PermissionError("Remove the old data-directory master.key after securely moving it to the credential source.")
        if not external_key and not key_path.exists():
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(Fernet.generate_key())
        _private_file(key_path)
        self.master_key = key_path.read_bytes()
        self.cipher = Fernet(self.master_key)
        self.token_path = self.root / "admin.token"
        if not self.token_path.exists():
            _atomic_bytes(self.token_path, self.cipher.encrypt(secrets.token_urlsafe(40).encode("ascii")))
        else:
            _private_file(self.token_path)
            stored = self.token_path.read_bytes().strip()
            if not stored.startswith(b"gAAAA"):
                _atomic_bytes(self.token_path, self.cipher.encrypt(stored))

    @property
    def admin_token(self) -> str:
        _private_file(self.token_path)
        return self.cipher.decrypt(self.token_path.read_bytes()).decode("ascii")

    def encrypt(self, text: str) -> str:
        return self.cipher.encrypt(text.encode()).decode("ascii")

    def decrypt(self, value: str | None) -> str:
        return self.cipher.decrypt(value.encode()).decode() if value else ""

    def tls_password(self) -> str:
        """Domain-separated password for the LAN TLS private key."""
        raw = base64.urlsafe_b64decode(self.master_key)
        return base64.urlsafe_b64encode(hmac.new(raw, b"Hilait LAN TLS private key v1", hashlib.sha256).digest()).decode("ascii")

    def read(self, name: str, default: Any) -> Any:
        with self.lock:
            path = self.root / name
            if path.exists() or path.is_symlink():
                _private_file(path)
            if name in CONNECTION_FILES:
                seed = self.read_secure("admin-otp.json", {}).get("seed")
                if not seed or not path.exists():
                    return default
                data = path.read_bytes()
                if data.lstrip().startswith((b"[", b"{")):
                    value = json.loads(data)
                    self.write(name, value)
                    return value
                try:
                    return json.loads(self._connection_cipher(seed).decrypt(data))
                except InvalidToken as exc:
                    raise ValueError("Saved connection data cannot be opened with the current authenticator key.") from exc
            return json.loads(path.read_text(encoding="utf-8")) if path.exists() else default

    def write(self, name: str, value: Any) -> None:
        with self.lock:
            path = self.root / name
            if path.exists() or path.is_symlink():
                _private_file(path)
            if name in CONNECTION_FILES:
                seed = self.read_secure("admin-otp.json", {}).get("seed")
                if not seed:
                    raise PermissionError("Set up an authenticator before saving connections.")
                data = self._connection_cipher(seed).encrypt(json.dumps(value, ensure_ascii=False).encode())
                self._write_connection_bytes(name, data)
                return
            atomic_json(path, value)

    def read_secure(self, name: str, default: Any) -> Any:
        with self.lock:
            path = self.root / name
            if path.exists() or path.is_symlink():
                _private_file(path)
            return json.loads(self.cipher.decrypt(path.read_bytes())) if path.exists() else default

    def write_secure(self, name: str, value: Any) -> None:
        with self.lock:
            path = self.root / name
            if path.exists() or path.is_symlink():
                _private_file(path)
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(self.cipher.encrypt(json.dumps(value, ensure_ascii=False).encode()))
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, path)
                if os.name != "nt":
                    path.chmod(0o600)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)

    def profiles(self) -> list[dict]:
        return self.read("connections.json", [])

    def save_profiles(self, profiles: list[dict]) -> None:
        self.write("connections.json", profiles)

    @staticmethod
    def _connection_cipher(seed: str) -> Fernet:
        raw = base64.b32decode(seed.upper() + "=" * (-len(seed) % 8))
        key = hashlib.sha256(b"Hilait connection records v1\0" + raw).digest()
        return Fernet(base64.urlsafe_b64encode(key))

    def _write_connection_bytes(self, name: str, data: bytes) -> None:
        path = self.root / name
        if path.exists() or path.is_symlink():
            _private_file(path)
        fd, temporary = tempfile.mkstemp(prefix=name + ".", dir=self.root)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            if os.name != "nt":
                path.chmod(0o600)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def replace_connection_key(self, new_seed: str, *, first_setup: bool) -> None:
        """Migrate legacy connections on first setup; discard them on key replacement."""
        with self.lock:
            defaults = {"connections.json": [], "known-hosts.json": {}, "authorizations.json": []}
            cipher = self._connection_cipher(new_seed)
            for name, default in defaults.items():
                path = self.root / name
                existing = path.read_bytes() if path.exists() else b""
                legacy = json.loads(existing) if first_setup and existing.lstrip().startswith((b"[", b"{")) else default
                self._write_connection_bytes(name, cipher.encrypt(json.dumps(legacy, ensure_ascii=False).encode()))

    def discard_connections(self) -> None:
        with self.lock:
            for name in CONNECTION_FILES:
                (self.root / name).unlink(missing_ok=True)

    def public_profile(self, profile: dict, *, agent: bool = False) -> dict:
        if agent:
            return {
                "id": profile["id"], "name": profile["name"],
                "platform": profile.get("platform", "unix"),
                "capabilities": ["terminal", "files"] + ([] if profile.get("platform") == "windows" else ["sudo", "chmod", "symlink"]),
            }
        return {**{k: v for k, v in profile.items() if k not in {"secret", "sudo_secret", "elevated_secret", "elevated_sudo_secret",
                                                                 "private_key_data", "elevated_private_key_data",
                                                                 "setup_password_hash", "elevated_setup_password_hash"}},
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
    """Encrypted append-only records with a checked hash chain."""

    def __init__(self, store: Store) -> None:
        self.store = store
        self.legacy_path = store.root / "activity.audit"
        saved = store.read("activity-settings.json", {})
        self.path = self._directory(saved.get("directory", str(store.root / "activity-records")))
        self.retention_days = self._retention(saved.get("retention_days"))
        self.index_path = store.root / "activity-records.current"
        self.lock = threading.RLock()
        self.path.mkdir(mode=0o700, exist_ok=True)
        _private_directory(self.path)
        if self.index_path.exists() or self.index_path.is_symlink():
            _private_file(self.index_path)
            self.generation = self.index_path.read_text(encoding="ascii").strip()
            if not self.generation.isascii() or len(self.generation) != 32 or any(c not in "0123456789abcdef" for c in self.generation):
                raise ValueError("Audit record index is damaged.")
            _private_directory(self.path / self.generation)
        else:
            self.generation = self._new_generation()
            if self.legacy_path.exists() or self.legacy_path.is_symlink():
                _private_file(self.legacy_path)
                self._migrate_legacy()
            else:
                self._activate(self.generation)
        records = self.records()
        self.sequence = len(records)
        self.previous = records[-1]["_hash"] if records else ""
        self._index_records(records)
        # A crash after activating the new layout can leave the verified old file.
        if self.legacy_path.exists() or self.legacy_path.is_symlink():
            _private_file(self.legacy_path)
            if self._legacy_matches(records):
                self.legacy_path.unlink()
        self._clean_orphan_generations()

    def _directory(self, value: str) -> Path:
        if not isinstance(value, str) or not value.strip() or not Path(value).is_absolute():
            raise ValueError("Use an absolute activity storage folder.")
        if Path(value).is_symlink():
            raise PermissionError("The activity storage folder cannot be a symlink.")
        path = Path(value).resolve()
        root = self.store.root.resolve()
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
                    self.path = stage
                    try:
                        self._read_generation(self.generation)
                    finally:
                        self.path = old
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
                    _private_directory(old / self.generation)
                    shutil.rmtree(old / self.generation)
                    old.rmdir()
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

    def _new_generation(self) -> str:
        generation = uuid.uuid4().hex
        (self.path / generation).mkdir(mode=0o700)
        return generation

    def _clean_orphan_generations(self) -> None:
        for candidate in self.path.iterdir():
            name = candidate.name
            if (name != self.generation and len(name) == 32 and
                    all(c in "0123456789abcdef" for c in name)):
                _private_directory(candidate)
                shutil.rmtree(candidate)

    def _activate(self, generation: str) -> None:
        _atomic_bytes(self.index_path, generation.encode("ascii"))
        _sync_directory(self.store.root)
        self.generation = generation

    def _record_path(self, sequence: int, generation: str | None = None) -> Path:
        return self.path / (generation or self.generation) / f"{(sequence - 1) // 1000:08d}" / f"{sequence:016d}.audit"

    def _put_line(self, sequence: int, line: bytes, generation: str | None = None) -> None:
        destination = self._record_path(sequence, generation)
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

    def _read_generation(self, generation: str) -> list[dict]:
        root = self.path / generation
        _private_directory(root)
        output: list[dict] = []
        previous = ""
        for shard in sorted(root.iterdir()):
            _private_directory(shard)
            for path in sorted(shard.iterdir()):
                if path.name.startswith(".record-"):
                    _private_file(path)
                    path.unlink()
                    continue
                if path.suffix != ".audit":
                    raise ValueError("Unexpected audit record file.")
                _private_file(path)
                sequence = len(output) + 1
                if path != self._record_path(sequence, generation):
                    raise ValueError("Audit record chain is damaged.")
                line = path.read_bytes()
                record = json.loads(self.store.cipher.decrypt(base64.b64decode(line, validate=True)))
                if record["sequence"] != sequence or record["previous"] != previous:
                    raise ValueError("Audit record chain is damaged.")
                previous = hashlib.sha256(line).hexdigest()
                record["_hash"] = previous
                output.append(record)
        return output

    def _migrate_legacy(self) -> None:
        previous = ""
        sequence = 0
        with self.legacy_path.open("rb") as source:
            for raw in source:
                line = raw.rstrip(b"\r\n")
                record = json.loads(self.store.cipher.decrypt(base64.b64decode(line, validate=True)))
                sequence += 1
                if record["sequence"] != sequence or record["previous"] != previous:
                    raise ValueError("Audit chain is damaged.")
                self._put_line(sequence, line)
                previous = hashlib.sha256(line).hexdigest()
        self._activate(self.generation)

    def _legacy_matches(self, records: list[dict]) -> bool:
        count = 0
        with self.legacy_path.open("rb") as source:
            for sequence, raw in enumerate(source, 1):
                count = sequence
                if sequence > len(records):
                    return False
                if hashlib.sha256(raw.rstrip(b"\r\n")).hexdigest() != records[sequence - 1]["_hash"]:
                    return False
        return count == len(records)

    def _index_records(self, records: list[dict]) -> None:
        self._hashes = [record["_hash"] for record in records]
        self._grants: dict[str, list[int]] = {}
        self._summaries: dict[str, dict] = {}
        self._grant_last: dict[str, datetime] = {}
        self._global_oldest: datetime | None = None
        for record in records:
            self._index_record(record)

    def _index_record(self, record: dict) -> None:
        context = record.get("context") or {}
        grant = context.get("grant")
        timestamp = datetime.fromisoformat(record["utc"])
        if not grant:
            self._global_oldest = min(self._global_oldest or timestamp, timestamp)
            return
        self._grant_last[grant] = max(self._grant_last.get(grant, timestamp), timestamp)
        self._grants.setdefault(grant, []).append(record["sequence"])
        self._summaries[grant] = {
            "grant": grant, "agent": context.get("agent"), "agentId": context.get("agentId"),
            "connection": context.get("connection"), "purpose": context.get("purpose"),
            "privilege": context.get("privilege", "legacy"),
            "lastUtc": record["utc"],
        }

    def grant_ids(self) -> list[str]:
        with self.lock:
            return list(self._grants)

    def grant_version(self, grant_id: str) -> tuple[str, int]:
        with self.lock:
            sequences = self._grants.get(grant_id, [])
            return self.generation, sequences[-1] if sequences else 0

    def log_summaries(self) -> list[dict]:
        with self.lock:
            return [dict(summary) for summary in self._summaries.values()]

    def records(self) -> list[dict]:
        with self.lock:
            return self._read_generation(self.generation)

    def write(self, kind: str, context: dict, data: Any = None) -> dict:
        with self.lock:
            record = {"sequence": self.sequence + 1, "utc": utc_now(), "kind": kind,
                      "context": context, "data": data, "previous": self.previous}
            line = base64.b64encode(self.store.cipher.encrypt(json.dumps(record, ensure_ascii=False).encode()))
            self._put_line(self.sequence + 1, line)
            self.sequence += 1
            self.previous = hashlib.sha256(line).hexdigest()
            self._hashes.append(self.previous)
            self._index_record(record)
            return record

    def session(self, grant_id: str) -> list[dict]:
        with self.lock:
            output = []
            for sequence in self._grants.get(grant_id, []):
                path = self._record_path(sequence)
                _private_file(path)
                line = path.read_bytes()
                if hashlib.sha256(line).hexdigest() != self._hashes[sequence - 1]:
                    raise ValueError("Audit record chain is damaged.")
                record = json.loads(self.store.cipher.decrypt(base64.b64decode(line, validate=True)))
                if (record["sequence"] != sequence or
                        record["previous"] != (self._hashes[sequence - 2] if sequence > 1 else "") or
                        record.get("context", {}).get("grant") != grant_id):
                    raise ValueError("Audit record chain is damaged.")
                output.append(record)
            return output

    def delete_session(self, grant_id: str) -> None:
        with self.lock:
            kept = [record for record in self.records() if record.get("context", {}).get("grant") != grant_id]
            self._replace_records(kept, "session_log_deleted", {"note": "A user deleted one ended session log."})

    def _replace_records(self, kept: list[dict], kind: str, data: dict) -> None:
        previous = ""
        generation = self._new_generation()
        try:
            for sequence, record in enumerate(kept, 1):
                record = {k: v for k, v in record.items() if k != "_hash"}
                record["sequence"] = sequence
                record["previous"] = previous
                line = base64.b64encode(self.store.cipher.encrypt(json.dumps(record, ensure_ascii=False).encode()))
                self._put_line(sequence, line, generation)
                previous = hashlib.sha256(line).hexdigest()
            old_generation = self.generation
            self._activate(generation)
        except Exception:
            shutil.rmtree(self.path / generation)
            raise
        self.sequence = len(kept)
        self.previous = previous
        self._index_records(self._read_generation(generation))
        try:
            self.write(kind, {}, data)
        finally:
            shutil.rmtree(self.path / old_generation)

    def prune(self, active_grants: set[str] | None = None, *, now: datetime | None = None) -> set[str]:
        if self.retention_days is None:
            return set()
        cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=self.retention_days)
        with self.lock:
            expired = {grant for grant, timestamp in self._grant_last.items()
                       if timestamp < cutoff and grant not in (active_grants or set())}
            if not expired and (self._global_oldest is None or self._global_oldest >= cutoff):
                return set()
            records = self.records()
            kept = [record for record in records
                    if ((record.get("context") or {}).get("grant") not in expired
                        and ((record.get("context") or {}).get("grant")
                             or datetime.fromisoformat(record["utc"]) >= cutoff))]
            if len(kept) != len(records):
                self._replace_records(kept, "activity_retention_applied",
                                      {"retention_days": self.retention_days,
                                       "sessions_deleted": len(expired), "records_deleted": len(records) - len(kept)})
            return expired
