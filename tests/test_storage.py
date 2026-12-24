from datetime import datetime, timedelta, timezone

import pytest

from hilait.files import local_path, remote_path
from hilait.storage import Audit, LockedError, Store
from soft_authenticator import TEST_KEY, open_store


def test_nothing_private_is_readable_or_writable_while_locked(tmp_path):
    store = Store(tmp_path)
    for attempt in (lambda: store.save_profiles([]), store.profiles, lambda: store.read("known-hosts.json", {}),
                    lambda: store.write_secure("x.enc", 1), lambda: store.encrypt("secret"), lambda: store.create_agent("A")):
        with pytest.raises(LockedError):
            attempt()
    store.write("transfer-settings.json", {"directory": "/srv"})  # ordinary settings stay available
    assert store.read("transfer-settings.json", {}) == {"directory": "/srv"}


def test_encrypted_storage_and_deletion_markers(tmp_path):
    store = open_store(tmp_path)
    store.save_profiles([{"id": "one", "name": "Fixture", "secret": store.encrypt("unique-private-password")}])
    store.write("known-hosts.json", {"private.example:22": "fingerprint"})
    store.write("authorizations.json", [{"connection": "Fixture", "profile_id": "one"}])
    store.write_secure("reviews.enc", {"g1": {"rationale": "sensitive session finding"}})
    everything = b"".join(path.read_bytes() for path in tmp_path.rglob("*") if path.is_file())
    for private in (b"unique-private-password", b"Fixture", b"private.example", b"sensitive session finding"):
        assert private not in everything
    assert store.decrypt(store.profiles()[0]["secret"]) == "unique-private-password"
    assert store.read("known-hosts.json", {}) == {"private.example:22": "fingerprint"}

    audit = Audit(store)
    audit.write("access_requested", {"grant": "g1", "agent": "Ada", "connection": "Box"}, {"purpose": "test"})
    audit.write("terminal_output", {"grant": "g2"}, {"base64": "YWJj"})
    assert b"access_requested" not in audit._record_path(1).read_bytes()
    before = audit._record_path(2).read_bytes()
    audit.delete_session("g1")
    assert audit.session("g1") == [] and "g1" not in audit.grant_ids()
    assert audit._record_path(2).read_bytes() == before  # other records are untouched
    entry = audit.records()[-1]
    assert entry["kind"] == "session_log_deleted"
    assert entry["data"]["session"] == "g1" and entry["data"]["agent"] == "Ada" and entry["data"]["records"] == 1
    reopened = Audit(open_store(tmp_path))
    assert reopened.problems == [] and [r["sequence"] for r in reopened.records()] == [2, 3]


def test_damaged_and_missing_records_are_reported_not_fatal(tmp_path):
    audit = Audit(open_store(tmp_path))
    for number in range(6):
        audit.write("event", {"grant": "g1"}, {"number": number})
    audit._record_path(2).write_bytes(b"")
    audit._record_path(3).write_bytes(audit._record_path(1).read_bytes())
    audit._record_path(5).unlink()
    audit._record_path(6).unlink()
    reopened = Audit(open_store(tmp_path))
    text = " ".join(reopened.problems)
    assert "record 2: damaged" in text and "record 3: damaged" in text and "records 5-6: missing" in text
    kinds = [reopened._decode(reopened._record_path(7).read_bytes())["kind"]]
    assert kinds == ["activity_log_damaged"]
    with pytest.raises(ValueError, match="chain"):
        reopened.records()
    assert [r["data"]["number"] for r in reopened.session("g1")] == [0, 3]  # what is left stays readable
    reopened.write("event", {"grant": "g1"}, {"number": 7})
    assert Audit(open_store(tmp_path)).session("g1")[-1]["data"]["number"] == 7


def test_events_while_locked_are_kept_and_written_on_unlock(tmp_path):
    store = Store(tmp_path)
    audit = Audit(store)
    audit.HELD_LIMIT = 3
    for number in range(5):
        audit.write("sign_in_failed", {}, {"number": number})
    assert not list(audit.path.rglob("*.audit"))
    store.use_keys([TEST_KEY])
    audit.open()
    records = audit.records()
    assert [r["kind"] for r in records] == ["sign_in_failed"] * 3 + ["activity_not_recorded"]
    assert records[-1]["data"]["count"] == 2


def test_session_index_avoids_full_scan_and_tracks_new_records(tmp_path, monkeypatch):
    audit = Audit(open_store(tmp_path))
    audit.write("access_requested", {"grant": "g1", "purpose": "One"})
    audit.write("access_requested", {"grant": "g2", "purpose": "Two"})
    version = audit.grant_version("g1")
    monkeypatch.setattr(audit, "_scan", lambda: pytest.fail("unexpected full audit scan"))
    assert [record["sequence"] for record in audit.session("g1")] == [1]
    assert {item["grant"] for item in audit.log_summaries()} == {"g1", "g2"}
    audit.write("terminal_output", {"grant": "g1"}, {"base64": "YWJj"})
    assert audit.grant_version("g1") != version
    assert [record["sequence"] for record in audit.session("g1")] == [1, 3]
    assert [record["sequence"] for record in audit.session("g2")] == [2]


def test_activity_folder_move_preserves_chain_and_rejects_nonempty_target(tmp_path):
    root = tmp_path / "data"
    audit = Audit(open_store(root))
    audit.write("access_requested", {"grant": "g1"}, {"purpose": "Preserve this"})
    audit.write("terminal_output", {"grant": "g1"}, {"base64": "YWJj"})
    original = audit.path
    occupied = tmp_path / "occupied"
    occupied.mkdir(mode=0o700)
    (occupied / "unrelated.txt").write_text("keep")
    with pytest.raises(ValueError, match="empty"):
        audit.update_settings(str(occupied), 30)
    with pytest.raises(ValueError, match="dedicated"):
        audit.update_settings(str(root), 30)
    assert (occupied / "unrelated.txt").read_text() == "keep"

    destination = tmp_path / "other-disk" / "activity"
    settings = audit.update_settings(str(destination), 30)
    assert settings == {"directory": str(destination), "retention_days": 30}
    assert not original.exists()
    assert len(audit.session("g1")) == 2
    reopened = Audit(open_store(root))
    assert reopened.path == destination
    assert [record["kind"] for record in reopened.session("g1")] == ["access_requested", "terminal_output"]
    reopened.write("session_closed", {"grant": "g1"}, {})
    assert len(Audit(open_store(root)).session("g1")) == 3


def test_failed_activity_move_keeps_original_records(tmp_path, monkeypatch):
    root = tmp_path / "data"
    audit = Audit(open_store(root))
    audit.write("access_requested", {"grant": "g1"}, {})
    original = audit.path
    fingerprints = audit._fingerprints
    monkeypatch.setattr(audit, "_fingerprints",
                        lambda folder: fingerprints(folder) if folder == original else {"changed": "copy"})
    with pytest.raises(ValueError, match="verification"):
        audit.update_settings(str(tmp_path / "new-records"), 30)
    assert audit.path == original
    assert len(audit.session("g1")) == 1
    assert Audit(open_store(root)).path == original


def test_activity_retention_keeps_complete_recent_and_active_sessions(tmp_path, monkeypatch):
    audit = Audit(open_store(tmp_path))
    audit.update_settings(str(audit.path), 30)
    now = datetime.now(timezone.utc)
    old = (now - timedelta(days=40)).isoformat()
    recent = (now - timedelta(days=2)).isoformat()
    monkeypatch.setattr("hilait.storage.utc_now", lambda: old)
    audit.write("access_requested", {"grant": "expired"}, {})
    audit.write("access_requested", {"grant": "recent"}, {})
    audit.write("access_requested", {"grant": "active"}, {})
    audit.write("old_setting", {}, {})
    monkeypatch.setattr("hilait.storage.utc_now", lambda: recent)
    audit.write("session_closed", {"grant": "recent"}, {})
    audit.write("new_setting", {}, {})
    monkeypatch.setattr("hilait.storage.utc_now", lambda: now.isoformat())

    assert audit.prune({"active"}, now=now) == {"expired"}
    assert audit.session("expired") == []
    assert len(audit.session("recent")) == 2
    assert len(audit.session("active")) == 1
    assert "old_setting" not in [record["kind"] for record in audit.records()]
    applied = audit.records()[-1]
    assert applied["kind"] == "activity_retention_applied" and applied["data"]["records_deleted"] == 2
    assert audit.prune({"active"}, now=now) == set()
    assert [record["kind"] for record in Audit(open_store(tmp_path)).session("recent")] == ["access_requested", "session_closed"]


def test_activity_retention_skips_full_scan_when_nothing_is_due(tmp_path, monkeypatch):
    audit = Audit(open_store(tmp_path))
    audit.update_settings(str(audit.path), 30)
    audit.write("access_requested", {"grant": "recent"}, {})
    monkeypatch.setattr(audit, "_scan", lambda: pytest.fail("unexpected full audit scan"))
    assert audit.prune() == set()


def test_agent_tokens_are_distinct_and_concealed(tmp_path):
    store = open_store(tmp_path)
    first, token = store.create_agent("Test agent")
    second, other = store.create_agent("Another agent")
    assert token != other
    assert store.agent_for_token(token)["id"] == first["id"]
    with pytest.raises(KeyError):
        store.agent_for_token("invalid")
    assert token not in store.path("agents.json").read_text()
    config = store.agent_config(first["id"], "https://hilait.example.com/")
    assert config["bridge"]["mcpServers"]["hilait"]["env"]["HILAIT_AGENT_TOKEN"] == token
    # The local bridge config names the server; without it the bridge would try 127.0.0.1.
    assert config["bridge"]["mcpServers"]["hilait"]["args"] == ["mcp", "--server", "https://hilait.example.com"]
    assert config["mcpServers"]["hilait"] == {"type": "http", "url": "https://hilait.example.com/mcp",
                                             "headers": {"Authorization": "Bearer " + token}}
    assert config["claude_code"] == ("claude mcp add --scope user --transport http hilait https://hilait.example.com/mcp "
                                     f'--header "Authorization: Bearer {token}"')


def test_remote_and_local_paths_are_bounded(tmp_path):
    assert remote_path(r"C:\Users\Ada", windows=True) == "/C:/Users/Ada"
    with pytest.raises(ValueError):
        remote_path("/tmp/../secret")
    with pytest.raises(ValueError):
        remote_path("/C:/CON.txt", windows=True)
    folder = tmp_path / "allowed"
    folder.mkdir()
    assert local_path(str(folder), "file.txt") == folder / "file.txt"
    with pytest.raises(PermissionError):
        local_path(str(folder), "../outside.txt")
