"""Small, atomic local stores. Secrets and audit contents are encrypted at rest.

Private data is encrypted with data keys that exist only in memory. They are released by a passkey
(see ``vault.py``), so after every start the store is *locked*: anything private raises ``LockedError``
until someone signs in. Ordinary settings (folders, retention, review thresholds) stay readable.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import secrets
import shutil
import stat
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from platformdirs import user_data_path

from .clients import client_setups

LOG = logging.getLogger(__name__)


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
            "clients": client_setups(hosted, token),
            "bridge": {"mcpServers": {"hilait": {"command": "hilait",
                                                 "args": ["mcp", "--server", server_url.rstrip("/")],
                                                 "env": {"HILAIT_AGENT_TOKEN": token}}}},
        }


def _missing(what: str) -> Any:
    raise KeyError(f"{what} not found.")


ABOUT_SESSIONS = {"activity_reviewed", "review_access_revoked"}
INDEX_VERSION = 3  # raise it when _summarize changes; summaries are then made again from a few records each

# What an agent does in a session. Without any of these there is nothing to review.
AGENT_ACTIONS = {"terminal_input_sent", "sudo_requested", "file_request", "copy_completed"}
STATS_VERSION = 2  # raise it when _tally changes: every record is then counted again in the background
STATS = ("actions", "commands", "output", "reads", "looks", "changes", "copies", "sudo", "sudoFailed", "errors", "takeovers")


class ActivityLoading(RuntimeError):
    """The activity log is still being read after a start (HTTP 503)."""


class Audit:
    """Encrypted append-only records with a checked hash chain.

    Every record names the SHA-256 of the record before it, and an encrypted head file names the newest
    one. Deleting a session replaces each of its records with a small encrypted marker that keeps the
    chain verifiable, so deletions stay visible. Damaged or missing records are reported, never fatal.

    While Hilait is locked nothing can be encrypted: records are held in memory and written on unlock.
    Unlocking does not read the log; see `open`. A record is checked against the index whenever it is read.
    """

    HELD_LIMIT = 500
    INLINE = 500  # records read while unlocking; more are read in the background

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
        self._global: list[tuple[datetime, int]] = []
        self._gaps: list[list] = []  # what is not indexed yet: [first, last, hash the last must have]
        self._begun: set[str] = set()  # sessions indexed from their first record, although older gaps remain
        self._after_tail: set[str] = set()
        self._stale = False  # summaries come from an earlier version
        self._uncounted: list[list[int]] = []  # indexed records whose statistics are not counted yet: [first, last]
        self._saved = self._saved_unread = 0  # what the saved index covers
        self.problems = []

    def open(self) -> None:
        """Start recording, and index the stored records.

        Unlocking must never wait for a long log. A saved index (`activity-index`) means that normally only the
        records since the last checkpoint need reading. What is not indexed yet is kept as `_gaps`, read newest
        first: up to INLINE records here, more in the background while Hilait, recent sessions included, is
        already in use. New records are indexed as they are written.
        """
        with self.lock:
            if self.ready:
                return
            self._reset_index()
            head = self.store.read_secure("activity-head", {})
            newest = self._newest()
            expected = int(head.get("sequence", 0))
            last = max(newest, expected)
            self._load_index(newest, last)
            covered = len(self._hashes)
            self._hashes.extend([None] * (last - covered))
            if expected > newest:
                self._problem(f"records {newest + 1}-{expected}: missing from the end of the log")
                self._hashes[-1] = head.get("hash")
            if newest > covered:
                # Known sessions may go on in these records, so they are complete only once these are read.
                self._after_tail = self._begun if self._gaps else set(self._grants)
                self._begun = set()
                self._gaps.insert(0, [covered + 1, newest, None])
            self._saved_unread = self.unread
            self.sequence = last
            self.previous = (head.get("hash") if expected > newest else self._digest(newest) if newest else "") or ""
            background = self.unread + self.uncounted > self.INLINE or self._stale
            if not background:
                self._read_gaps()
                self._count_statistics()
            with self._held_lock:
                held, self._held = self._held, []
                self.ready = True
            if not background:
                self._report_problems(head)
            for utc, kind, context, data in held:
                self._append(utc, kind, context, data)
            if self._held_dropped:
                self.write("activity_not_recorded", {}, {"reason": "Too many events while Hilait was locked.",
                                                         "count": self._held_dropped})
                self._held_dropped = 0
        if background:
            threading.Thread(target=self._index_in_background, args=(head,), name="hilait-activity-index",
                             daemon=True).start()

    @property
    def unread(self) -> int:
        """How many records are not indexed yet."""
        return sum(high - low + 1 for low, high, _ in self._gaps)

    @property
    def uncounted(self) -> int:
        """How many indexed records the statistics do not cover yet."""
        return sum(high - low + 1 for low, high in self._uncounted)

    @property
    def indexed(self) -> bool:
        return self.ready and not self._gaps

    def _problem(self, text: str) -> None:
        if text not in self.problems and len(self.problems) < 50:
            self.problems = [*self.problems, text]

    def _read_gaps(self, *, pause: bool = False) -> None:
        """Verify and index the records in `_gaps`, newest first. A gap is [first, last, hash its last must have]."""
        while self._gaps:
            with self.lock:
                for _ in range(20):
                    if not self._gaps:
                        break
                    low, high, wanted = self._gaps[0]
                    record, digest, problem = self._check(high)
                    if problem:
                        self._problem(f"record {high}: {problem}")
                    elif wanted is not None and digest != wanted:
                        self._problem(f"record {high + 1}: does not follow the record before it")
                    self._hashes[high - 1] = digest
                    if record and not record.get("deleted"):
                        self._index_record(record)
                    if high > low:
                        self._gaps[0] = [low, high - 1, record["previous"] if record else None]
                        continue
                    before = self._hashes[low - 2] if low > 1 else ""
                    if record and before is not None and record["previous"] != before:
                        self._problem(f"record {low}: does not follow the record before it")
                    self._gaps.pop(0)
                    self._begun |= self._after_tail
                    self._after_tail = set()
            if pause:
                time.sleep(0.004)  # leave most of the processor to whoever is using Hilait
                if self._saved_unread - self.unread >= 20_000:
                    self.checkpoint()  # a restart goes on from here
        with self.lock:
            for sequences in self._grants.values():
                sequences.sort()
            self._global.sort()
            self._begun = set()

    def _index_in_background(self, head: dict) -> None:
        try:
            self._read_gaps(pause=True)
            self._report_problems(head)
            if self._stale:
                self._summarize_again()
            self.checkpoint(force=True)
            if self._uncounted:
                self._count_statistics(pause=True)
                self.checkpoint(force=True)
        except Exception:
            LOG.exception("The activity log could not be indexed")
            self._problem("The log could not be read completely; see the server's own log. New activity is still recorded.")

    def _count_statistics(self, *, pause: bool = False) -> None:
        """Count records that were indexed before there were statistics (or by an older STATS_VERSION), newest first."""
        done = 0
        while self._uncounted:
            with self.lock:
                for _ in range(20):
                    if not self._uncounted:
                        break
                    low, high = self._uncounted[-1]
                    record, _, _ = self._check(high)
                    if record and not record.get("deleted"):
                        self._tally(record)
                    if high > low:
                        self._uncounted[-1] = [low, high - 1]
                    else:
                        self._uncounted.pop()
                    done += 1
            if pause:
                time.sleep(0.004)
                if done >= 20_000:
                    self.checkpoint(force=True)  # a restart goes on from here
                    done = 0

    def _summarize_again(self) -> None:
        """An index saved by an earlier version is right about which record belongs to which session, but its
        summaries may not be. Take them from the first and last records of each session; the old ones serve meanwhile."""
        for grant in list(self._grants):
            sequences = list(self._grants.get(grant, []))
            fresh: dict[str, dict] = {}
            for sequence in reversed(sequences):
                record, _, _ = self._check(sequence)
                if record and not record.get("deleted"):
                    self._summarize(fresh, record)
                    if fresh[grant]["lastUtc"]:
                        break
            first, _, _ = self._check(sequences[0])  # it names the session
            if first and not first.get("deleted"):
                self._summarize(fresh, first)
            with self.lock:
                if grant not in self._grants or grant not in fresh:
                    continue
                for sequence in self._grants[grant][len(sequences):]:  # recorded in the meantime
                    record, _, _ = self._check(sequence)
                    if record:
                        self._summarize(fresh, record)
                if "stats" in self._summaries[grant]:
                    fresh[grant]["stats"] = self._summaries[grant]["stats"]
                self._summaries[grant] = fresh[grant]
            time.sleep(0.001)
        self._stale = False

    def _report_problems(self, head: dict) -> None:
        if self.problems and self.problems != head.get("problems", []):
            self.write("activity_log_damaged", {}, {"problems": self.problems, "count": len(self.problems)})

    def require_index(self) -> None:
        if self.ready and not self.indexed:
            raise ActivityLoading(f"Older activity is still being read ({self.sequence - self.unread:,} of {self.sequence:,} "
                                  "records). Recent sessions already work; try this again in a few minutes.")

    def _newest(self) -> int:
        """The highest record number on disk."""
        for shard in sorted((item for item in self.path.iterdir() if item.name.isdigit() and item.is_dir()), reverse=True):
            if not self.ready:
                for path in shard.glob(".record-*"):  # left by a crash
                    path.unlink(missing_ok=True)
            numbers = [int(path.stem) for path in shard.iterdir() if path.suffix == ".audit" and path.stem.isdigit()]
            if numbers:
                return max(numbers)
        return 0

    def _digest(self, sequence: int) -> str | None:
        """The hash of one stored record, or None if it cannot be read."""
        return self._check(sequence)[1]

    def _check(self, sequence: int) -> tuple[dict | None, str | None, str | None]:
        """(record, hash of the original record, problem) for one position."""
        path = self._record_path(sequence)
        try:
            _private_file(path)
            line = path.read_bytes()
            record = self._decode(line)
            if record["sequence"] != sequence:
                raise ValueError
            return record, record["hash"] if record.get("deleted") else hashlib.sha256(line).hexdigest(), None
        except FileNotFoundError:
            return None, None, "missing"
        except (InvalidToken, ValueError, KeyError, TypeError, OSError):
            return None, None, "damaged"

    # -- the saved index ------------------------------------------------------------
    def checkpoint(self, *, force: bool = False) -> None:
        """Save the index if enough changed since the last time, so the next start need not read the log."""
        with self.lock:
            changed = self.sequence - self._saved >= self.INLINE or self._saved_unread - self.unread >= self.INLINE
            if not self.ready or not (force or changed):
                return
            self.store.write_secure("activity-index", {
                "version": 0 if self._stale else INDEX_VERSION, "sequence": self.sequence, "problems": self.problems,
                "hashes": base64.b64encode(b"".join(bytes.fromhex(item or "00" * 32) for item in self._hashes)).decode(),
                "gaps": self._gaps, "begun": sorted(self._begun),
                "statsVersion": STATS_VERSION, "uncounted": self._uncounted,
                "grants": self._grants, "summaries": self._summaries,
                "global": [[moment.isoformat(), sequence] for moment, sequence in self._global]})
            self._saved, self._saved_unread = self.sequence, self.unread

    def _drop_index(self) -> None:
        """Before records are deleted: an index that still lists them must not survive a crash."""
        self.store.path("activity-index").unlink(missing_ok=True)
        self._saved = self._saved_unread = 0

    def _load_index(self, newest: int, last: int) -> None:
        try:
            saved = self.store.read_secure("activity-index", None)
            if not saved:
                return
            raw, count = base64.b64decode(saved["hashes"]), int(saved["sequence"])
            hashes = [raw[start:start + 32].hex() for start in range(0, len(raw), 32)]
            hashes = [None if item == "00" * 32 else item for item in hashes]
            if len(hashes) != count or count > last or (0 < count <= newest and self._digest(count) != hashes[-1]):
                return
            other = [(datetime.fromisoformat(moment), sequence) for moment, sequence in saved["global"]]
            gaps = [[int(low), int(high), wanted] for low, high, wanted in saved.get("gaps", [])]
            self._grants, self._summaries = saved["grants"], saved["summaries"]
            self._hashes, self._global, self._gaps, self._begun = hashes, other, gaps, set(saved.get("begun", []))
            self.problems, self._saved, self._saved_unread = saved["problems"], count, self.unread
            self._stale = saved.get("version") != INDEX_VERSION
            if saved.get("statsVersion") == STATS_VERSION:
                self._uncounted = [[int(low), int(high)] for low, high in saved["uncounted"]]
            else:
                for summary in self._summaries.values():
                    summary.pop("stats", None)
                start = 1  # everything but the gaps: those are counted when they are read
                for low, high, _ in sorted(gaps, key=lambda gap: gap[0]):
                    if low > start:
                        self._uncounted.append([start, low - 1])
                    start = high + 1
                if start <= count:
                    self._uncounted.append([start, count])
        except (InvalidToken, ValueError, KeyError, TypeError, AttributeError, OSError):
            self._reset_index()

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
                self.require_index()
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
        previous: str | None = ""
        for sequence in range(1, self._newest() + 1):
            record, digest, problem = self._check(sequence)
            if record and previous is not None and record["previous"] != previous:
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
        self._grants.setdefault(grant, []).append(record["sequence"])
        self._summarize(self._summaries, record)
        self._tally(record)
        if self._gaps and record["kind"] == "access_requested":
            self._begun.add(grant)

    @staticmethod
    def _summarize(summaries: dict[str, dict], record: dict) -> None:
        """Add one record to its session's summary. Records may come in any order."""
        context = record["context"]
        grant = context["grant"]
        summary = summaries.setdefault(grant, {
            "grant": grant, "agent": None, "agentId": None, "connection": None, "purpose": None, "privilege": None,
            "lastUtc": None, "lastSequence": 0, "notedUtc": None})
        for name in ("agent", "agentId", "connection", "purpose", "privilege"):
            if summary[name] is None:
                summary[name] = context.get(name)
        # Reviews and notifications are recorded about a session later. They are not its activity.
        if record["kind"] in ABOUT_SESSIONS or record["kind"].startswith("notification_"):
            summary["notedUtc"] = max(summary.get("notedUtc") or "", record["utc"])
        else:
            summary["lastUtc"] = max(summary["lastUtc"] or "", record["utc"])
            summary["lastSequence"] = max(summary.get("lastSequence") or 0, record["sequence"])

    def _tally(self, record: dict) -> None:
        """Count one record for the reports. Each record exactly once, in any order; only numbers and times are kept."""
        summary = self._summaries.get((record.get("context") or {}).get("grant"))
        if summary is None:
            return
        stats = summary.setdefault("stats", {name: 0 for name in STATS} | {"start": None, "opened": None, "end": None})
        kind, utc = record["kind"], record["utc"]
        data = record["data"] if isinstance(record["data"], dict) else {}
        stats["actions"] += kind in AGENT_ACTIONS
        if kind == "access_requested":
            stats["start"] = utc
        elif kind == "session_opened":
            stats["opened"] = min(stats["opened"] or utc, utc)
        elif kind == "terminal_input_sent":
            sent = base64.b64decode(data.get("base64") or "")
            stats["commands"] += sent.count(b"\r") + sent.count(b"\n") - sent.count(b"\r\n")
        elif kind == "terminal_output":
            stats["output"] += len(data.get("base64") or "") * 3 // 4
        elif kind == "file_request":
            action = data.get("action")
            if not data.get("offset"):  # a long file arrives in several pieces
                stats["reads" if action == "read" else "looks" if action in {"list", "stat"} else "changes"] += 1
        elif kind == "copy_completed":
            stats["copies"] += 1
        elif kind == "sudo_requested":
            stats["sudo"] += 1
        elif kind == "sudo_output":
            stats["sudoFailed"] += bool(data.get("exitCode"))
        elif kind in {"file_error", "session_error"}:
            stats["errors"] += 1
        elif kind == "agent_idle_timeout":
            stats["end"] = "idle"
        elif kind == "access_state_changed":
            state, reason = data.get("state"), data.get("reason") or ""
            if reason == "Human took over terminal":
                stats["takeovers"] += 1
            end = {"Denied": "denied", "Expired": "expired", "Closed": "closed",
                   "Revoked": "finished" if reason.startswith("Agent released") else "revoked"}.get(state)
            if end and stats["end"] != "idle":
                stats["end"] = end

    def _counted(self, grant_id: str) -> bool:
        """Whether every record of the session is in its counts."""
        if self._gaps and grant_id not in self._begun:
            return False
        return not self._uncounted or min(self._grants[grant_id]) > self._uncounted[-1][1]

    def unused(self, grant_id: str) -> bool:
        """The agent did nothing in this session, as far as is known without reading it (False while it is being counted)."""
        with self.lock:
            stats = self._summaries.get(grant_id, {}).get("stats")
            return bool(stats) and not stats["actions"] and self._counted(grant_id)

    def statistics(self) -> dict:
        """Counts per session for the reports, without reading any record. Sessions not counted completely are left out."""
        with self.lock:
            sessions = []
            for grant, summary in self._summaries.items():
                stats, last = summary.get("stats"), summary.get("lastUtc")
                if not stats or not last:
                    continue
                if not self._counted(grant):
                    continue
                sessions.append({**stats, "grant": grant, "agent": summary.get("agent"), "connection": summary.get("connection"),
                                 "start": stats["start"] or stats["opened"] or last, "last": last})
            left = self.unread + self.uncounted
            return {"sessions": sessions, "loading": {"read": self.sequence - left, "total": self.sequence} if left else None}

    @staticmethod
    def _last_activity(summary: dict) -> str:
        return summary.get("lastUtc") or summary.get("notedUtc")

    # -- reading --------------------------------------------------------------------
    def grant_ids(self) -> list[str]:
        self.require_index()
        with self.lock:
            return list(self._grants)

    def grant_version(self, grant_id: str) -> tuple[str, int]:
        with self.lock:
            sequences = self._grants.get(grant_id, [])
            return str(len(sequences)), max(sequences, default=0)

    def last_sequence(self, grant_id: str) -> int:
        """The session's newest record that is its own activity, not a review of it."""
        with self.lock:
            return self._summaries.get(grant_id, {}).get("lastSequence") or self.grant_version(grant_id)[1]

    def log_summaries(self) -> list[dict]:
        """The sessions known so far. While older records are being read, the newest sessions are already here."""
        with self.lock:
            return [{name: summary.get(name) for name in ("grant", "agent", "agentId", "connection", "purpose")}
                    | {"privilege": summary.get("privilege") or "legacy", "lastUtc": self._last_activity(summary)}
                    for summary in self._summaries.values() if not self._gaps or summary.get("lastUtc")]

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
            return list(self.iter_session(grant_id))

    def iter_session(self, grant_id: str) -> Iterator[dict]:
        """The records of one session, one at a time: a session can be larger than the server's memory."""
        if grant_id not in self._begun:
            self.require_index()
        with self.lock:
            sequences = sorted(self._grants.get(grant_id, []))
        for sequence in sequences:
            with self.lock:
                path = self._record_path(sequence)
                _private_file(path)
                line = path.read_bytes()
                if hashlib.sha256(line).hexdigest() != self._hashes[sequence - 1]:
                    raise ValueError("Audit record chain is damaged.")
                record = self._decode(line)
                if record["sequence"] != sequence or (record.get("context") or {}).get("grant") != grant_id:
                    raise ValueError("Audit record chain is damaged.")
            yield record

    # -- backups ----------------------------------------------------------------------
    def export(self) -> list[list | None]:
        """Every position in the log: its content, or None where a record was deleted or is damaged."""
        with self.lock:
            return [[record["utc"], record["kind"], record["context"], record["data"]]
                    if record and not record.get("deleted") else None for _, record, _, _ in self._scan()]

    def replace(self, entries: list[list | None]) -> None:
        """Start the log from a backup, keeping record numbers, then add what this installation recorded so far."""
        with self.lock:
            self.require_index()
            own = [entry for entry in self.export() if entry]
            self._drop_index()
            for shard in list(self.path.iterdir()):
                shutil.rmtree(shard)
            self._reset_index()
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
        return self._grants.pop(grant_id, [])

    def delete_session(self, grant_id: str) -> None:
        self.require_index()
        with self.lock:
            summary = self._summaries.get(grant_id, {})
            sequences = self._forget(grant_id)
            if not sequences:
                return
            self._drop_index()
        self._erase(sequences)
        self.write("session_log_deleted", {}, {
            "session": grant_id, "agent": summary.get("agent"), "connection": summary.get("connection"),
            "last_activity": self._last_activity(summary), "records": len(sequences)})
        self.checkpoint()

    def prune(self, active_grants: set[str] | None = None, *, now: datetime | None = None) -> set[str]:
        if self.retention_days is None or not self.ready or not self.indexed:
            return set()
        cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=self.retention_days)
        with self.lock:
            expired = {grant for grant, summary in self._summaries.items()
                       if datetime.fromisoformat(self._last_activity(summary)) < cutoff and grant not in (active_grants or set())}
            sequences = [sequence for timestamp, sequence in self._global if timestamp < cutoff]
            if not expired and not sequences:
                return set()
            self._drop_index()
            self._global = [item for item in self._global if item[0] >= cutoff]
            for grant in expired:
                sequences.extend(self._forget(grant))
        self._erase(sorted(sequences))
        self.write("activity_retention_applied", {}, {"retention_days": self.retention_days,
                                                      "sessions_deleted": len(expired),
                                                      "records_deleted": len(sequences)})
        self.checkpoint()
        return expired
