"""A long activity log never delays unlocking: it is indexed in the background and the index is saved."""
import time

import httpx
import pytest

from hilait import storage
from hilait.server import create_app
from hilait.storage import ActivityLoading, Audit, Store
from soft_authenticator import sign_in
from test_storage import open_store


@pytest.fixture(autouse=True)
def short_logs_count_as_long(monkeypatch):
    monkeypatch.setattr(Audit, "INLINE", 20)


def fill(audit, count, start=0):
    for number in range(start, start + count):
        audit.write("event", {"grant": f"g{number % 5}"} if number % 7 else {}, {"number": number})


def indexed(audit):
    until = time.monotonic() + 20
    while not audit.indexed:
        assert time.monotonic() < until
        time.sleep(0.01)
    return audit


def reads(monkeypatch):
    """Count the records that opening a log decrypts."""
    seen = []
    original = Audit._decode
    monkeypatch.setattr(Audit, "_decode", lambda self, line: seen.append(1) or original(self, line))
    return seen


def test_opening_does_not_wait_and_recording_goes_on(tmp_path, monkeypatch):
    audit = Audit(open_store(tmp_path))
    fill(audit, 200)
    gate = storage.threading.Event()
    build = Audit._read_records
    monkeypatch.setattr(Audit, "_read_records", lambda self, *a, **k: (gate.wait(10), build(self, *a, **k)))
    opened = Audit(open_store(tmp_path))
    assert opened.ready and not opened.indexed
    with pytest.raises(ActivityLoading, match="still being read"):
        opened.session("g1")
    assert opened.prune() == set()
    fill(opened, 30, 200)  # while the older records are still being read
    gate.set()
    numbers = [r["data"]["number"] for r in indexed(opened).session("g1")]
    assert numbers == [n for n in range(230) if n % 5 == 1 and n % 7]
    assert opened.problems == [] and len(opened.records()) == 230


def test_saved_index_spares_the_next_start(tmp_path, monkeypatch):
    first = Audit(open_store(tmp_path))
    fill(first, 100)
    first.checkpoint()
    assert b"event" not in (first.store.path("activity-index")).read_bytes()  # encrypted
    fill(first, 10, 100)  # recorded after the checkpoint
    seen = reads(monkeypatch)
    again = Audit(open_store(tmp_path))
    assert again.indexed and len(seen) <= 12
    for grant in ("g0", "g1", "g4"):
        assert again.session(grant) == first.session(grant)
    assert again.log_summaries() == first.log_summaries() and again.problems == []
    assert again._global == first._global and again._grant_last == first._grant_last
    fill(again, 1, 110)
    assert len(again.records()) == 111


def test_an_index_that_does_not_fit_the_log_is_ignored(tmp_path):
    audit = Audit(open_store(tmp_path))
    fill(audit, 60)
    audit.checkpoint()
    path, good = audit.store.path("activity-index"), audit.store.path("activity-index").read_bytes()
    path.write_bytes(good[:-40])
    assert len(indexed(Audit(open_store(tmp_path))).session("g1")) == len(audit.session("g1"))
    # The record the index ends with was changed: read everything again and report it.
    path.write_bytes(good)
    audit._record_path(60).write_bytes(audit._record_path(59).read_bytes())
    assert any("record 60" in problem for problem in indexed(Audit(open_store(tmp_path))).problems)


def test_changes_are_still_noticed(tmp_path):
    audit = Audit(open_store(tmp_path))
    fill(audit, 60)
    audit.checkpoint()
    changed = audit._grants["g1"][0]
    audit._record_path(changed).write_bytes(audit._record_path(changed + 1).read_bytes())
    for number in (58, 59, 60):
        audit._record_path(number).unlink()
    again = indexed(Audit(open_store(tmp_path)))
    assert "records 58-60: missing from the end of the log" in again.problems
    with pytest.raises(ValueError, match="chain"):
        again.session("g1")  # an altered older record is refused when it is read
    again.write("event", {}, {})
    assert again._record_path(61).exists()  # never reuses a number


def test_deleted_sessions_stay_deleted_after_a_crash(tmp_path, monkeypatch):
    audit = Audit(open_store(tmp_path))
    fill(audit, 80)
    audit.checkpoint()
    monkeypatch.setattr(audit, "checkpoint", lambda **k: None)  # stopped before the new index was saved
    audit.delete_session("g1")
    again = indexed(Audit(open_store(tmp_path)))
    assert "g1" not in again.grant_ids() and "g2" in again.grant_ids() and again.problems == []
    again.delete_session("g2")
    assert "g2" not in Audit(open_store(tmp_path)).grant_ids()


async def test_signing_in_does_not_wait_for_the_log(tmp_path, unlock, monkeypatch):
    runtime = create_app(tmp_path).state.runtime
    unlock(runtime)
    fill(runtime.audit, 100)
    runtime.store.write_secure("reviews.enc", {"g1": {"safety": 9}})
    runtime.audit.update_settings(str(runtime.audit.path), 30)
    gate = storage.threading.Event()
    build = Audit._read_records
    monkeypatch.setattr(Audit, "_read_records", lambda self, *a, **k: (gate.wait(10), build(self, *a, **k)))
    app = create_app(tmp_path)
    restarted = app.state.runtime
    sign_in(restarted.passkeys, runtime.authenticator)
    restarted.load_unlocked()
    assert restarted.ready and not restarted.audit.indexed
    headers = {"Authorization": "Bearer " + restarted.auth.create()}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        assert (await client.get("/api/state", headers=headers)).status_code == 200
        waiting = await client.get("/api/logs", headers=headers)
        assert waiting.status_code == 503 and "Everything else works" in waiting.json()["error"]
        assert restarted.prune_activity() == {"sessions_deleted": 0}
        assert restarted.reviewer.results() == {"g1": {"safety": 9}}  # not mistaken for leftovers
        gate.set()
        indexed(restarted.audit)
        assert (await client.get("/api/logs", headers=headers)).status_code == 200


def test_locked_store_has_no_index(tmp_path):
    audit = Audit(Store(tmp_path))
    audit.checkpoint(force=True)
    assert not audit.indexed and not audit.store.path("activity-index").exists()


def test_a_review_does_not_rename_or_move_the_session(tmp_path):
    audit = Audit(open_store(tmp_path))
    context = {"grant": "g1", "agent": "Ada", "agentId": "a", "connection": "Box", "purpose": "Look", "privilege": "normal"}
    audit._append("2026-01-01T00:00:00+00:00", "access_requested", context, {})
    before, last = audit.log_summaries(), dict(audit._grant_last)
    audit.write("activity_reviewed", {"grant": "g1"}, {"safety": 9})
    audit.write("notification_sent", {"grant": "g1"}, {})
    assert audit.log_summaries() == before and audit._grant_last == last
    assert len(audit.session("g1")) == 3  # still part of its log, and deleted with it
    audit._append("2026-01-02T00:00:00+00:00", "terminal_output", context, {})
    assert audit.log_summaries()[0]["lastUtc"].startswith("2026-01-02")


def test_an_index_saved_by_an_older_version_is_built_again(tmp_path):
    audit = Audit(open_store(tmp_path))
    fill(audit, 60)
    audit.checkpoint()
    saved = audit.store.read_secure("activity-index", {})
    saved["version"], saved["summaries"]["g1"]["agent"] = 1, "wrong"
    audit.store.write_secure("activity-index", saved)
    again = indexed(Audit(open_store(tmp_path)))
    assert again.log_summaries() == audit.log_summaries()
