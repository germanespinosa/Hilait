"""A long activity log never delays unlocking: it is indexed in the background and the index is saved."""
import threading
import time

import httpx
import pytest

from hilait import storage
from hilait.server import create_app
from hilait.storage import ActivityLoading, Audit, Store
from soft_authenticator import sign_in
from test_storage import open_store

REAL_SLEEP = time.sleep


@pytest.fixture(autouse=True)
def short_logs_count_as_long(monkeypatch):
    monkeypatch.setattr(Audit, "INLINE", 20)


def fill(audit, count, start=0):
    for number in range(start, start + count):
        audit.write("terminal_input_sent", {"grant": f"g{number % 5}"} if number % 7 else {}, {"number": number})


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


def paused(monkeypatch):
    """Stop the background reading after every 20 records; each call of the result lets it go on once."""
    gate = storage.threading.Semaphore(0)
    monkeypatch.setattr(storage.time, "sleep", lambda seconds: gate.acquire(timeout=10) if seconds == 0.004 else REAL_SLEEP(seconds))
    return lambda times=1: [gate.release() for _ in range(times)]


def settle(audit, unread):
    until = time.monotonic() + 10
    while audit.unread > unread:
        assert time.monotonic() < until
        threading.Event().wait(0.01)


def session(audit, number):
    context = {"grant": f"s{number}", "agent": "Ada", "connection": f"Box {number}"}
    audit.write("access_requested", context, {"purpose": f"job {number}"})
    for part in range(8):
        audit.write("terminal_output" if part else "terminal_input_sent", context, {"part": part})
    audit.write("session_closed", context, {})


def test_newest_sessions_are_there_first(tmp_path, monkeypatch):
    audit = Audit(open_store(tmp_path))
    for number in range(20):  # ten records each
        session(audit, number)
    go = paused(monkeypatch)
    opened = Audit(open_store(tmp_path))
    settle(opened, 180)
    assert opened.ready and not opened.indexed
    assert {item["grant"] for item in opened.log_summaries()} == {"s18", "s19"}
    assert opened.session("s19") == audit.session("s19")  # complete, so it can be opened already
    with pytest.raises(ActivityLoading, match="still being read"):
        opened.session("s3")
    with pytest.raises(ActivityLoading):
        opened.delete_session("s19")
    assert opened.prune() == set()
    session(opened, 20)  # goes on being recorded, and can be opened, meanwhile
    assert len(opened.session("s20")) == 10
    go(20)
    indexed(opened)
    assert opened.problems == [] and len(opened.records()) == 210
    assert opened.session("s3") == audit.session("s3")
    assert {item["grant"]: item for item in audit.log_summaries()}.items() <= {
        item["grant"]: item for item in opened.log_summaries()}.items()


def test_an_interrupted_reading_goes_on_where_it_stopped(tmp_path, monkeypatch):
    audit = Audit(open_store(tmp_path))
    for number in range(20):
        session(audit, number)
    go = paused(monkeypatch)
    opened = Audit(open_store(tmp_path))
    go(4)
    settle(opened, 100)
    opened.checkpoint()  # as a shutdown does
    index = opened.store.path("activity-index")
    stopped = index.read_bytes()
    for number in (20, 21, 22):
        session(opened, number)
    go(20)
    indexed(opened)
    while any(thread.name == "hilait-activity-index" for thread in threading.enumerate()):
        threading.Event().wait(0.01)
    index.write_bytes(stopped)
    go = paused(monkeypatch)
    seen = reads(monkeypatch)
    again = Audit(open_store(tmp_path))
    settle(again, 110)
    with pytest.raises(ActivityLoading):
        again.session("s15")  # known, but it might go on in records that are not read yet
    go(1)
    settle(again, 90)
    assert len(again.session("s15")) == 10
    go(20)
    indexed(again)
    assert again.problems == [] and len(again.grant_ids()) == 23
    assert len(seen) < 160  # not all 230 again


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
    assert again._global == first._global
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
    go = paused(monkeypatch)
    app = create_app(tmp_path)
    restarted = app.state.runtime
    sign_in(restarted.passkeys, runtime.authenticator)
    restarted.load_unlocked()
    assert restarted.ready and not restarted.audit.indexed
    headers = {"Authorization": "Bearer " + restarted.auth.create()}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        assert (await client.get("/api/state", headers=headers)).status_code == 200
        page = (await client.get("/api/logs", headers=headers)).json()
        assert page["loading"]["read"] < page["loading"]["total"] and page["pending"] is None
        waiting = await client.post("/api/review-all", headers=headers)
        assert waiting.status_code == 503 and "Recent sessions already work" in waiting.json()["error"]
        assert restarted.prune_activity() == {"sessions_deleted": 0}
        assert restarted.reviewer.results() == {"g1": {"safety": 9}}  # not mistaken for leftovers
        go(20)
        indexed(restarted.audit)
        page = (await client.get("/api/logs", headers=headers)).json()
        assert page["loading"] is None and page["pending"] == 5


async def test_logs_come_in_pages(tmp_path, unlock, monkeypatch):
    app = create_app(tmp_path)
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    for number in range(30):
        session(runtime.audit, number)
    runtime.reviewer.save_settings({"provider": "openai", "model": "m", "api_key": "k"})
    settings = runtime.reviewer.settings()
    runtime.store.write_secure("reviews.enc", {"s29": {
        "safety": 9, "level": settings["review_level"], "provider": "openai", "model": "m", "evidence_hash": "x",
        "through": runtime.audit.last_sequence("s29")}})
    runtime.audit.write("activity_reviewed", {"grant": "s29"}, {})
    seen = reads(monkeypatch)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=headers) as client:
        first = (await client.get("/api/logs?limit=12")).json()
        assert [item["grant"] for item in first["sessions"]] == [f"s{n}" for n in range(29, 17, -1)]
        assert first["total"] == 30 and first["pending"] == 29
        assert first["sessions"][0]["review"]["safety"] == 9 and not first["sessions"][0]["needsReview"]
        assert seen == []  # showing the list reads no records at all
        got, cursor = [], first["next"]
        while cursor:
            page = (await client.get("/api/logs", params={"limit": 12, "before": cursor})).json()
            got += [item["grant"] for item in page["sessions"]]
            cursor = page["next"]
        assert got == [f"s{n}" for n in range(17, -1, -1)]
        runtime.audit.write("terminal_output", {"grant": "s29", "agent": "Ada"}, {})
        assert (await client.get("/api/logs?limit=1")).json()["sessions"][0]["needsReview"]  # went on after its review


def test_locked_store_has_no_index(tmp_path):
    audit = Audit(Store(tmp_path))
    audit.checkpoint(force=True)
    assert not audit.indexed and not audit.store.path("activity-index").exists()


def test_a_review_does_not_rename_or_move_the_session(tmp_path):
    audit = Audit(open_store(tmp_path))
    context = {"grant": "g1", "agent": "Ada", "agentId": "a", "connection": "Box", "purpose": "Look", "privilege": "normal"}
    audit._append("2026-01-01T00:00:00+00:00", "access_requested", context, {})
    before = audit.log_summaries()
    audit.write("activity_reviewed", {"grant": "g1"}, {"safety": 9})
    audit.write("notification_sent", {"grant": "g1"}, {})
    assert audit.log_summaries() == before
    assert len(audit.session("g1")) == 3  # still part of its log, and deleted with it
    audit._append("2026-01-02T00:00:00+00:00", "terminal_output", context, {})
    assert audit.log_summaries()[0]["lastUtc"].startswith("2026-01-02")


def test_an_index_of_an_older_version_is_used_while_it_is_renewed(tmp_path, monkeypatch):
    audit = Audit(open_store(tmp_path))
    for number in range(12):
        session(audit, number)
    audit.write("activity_reviewed", {"grant": "s3"}, {})
    audit.checkpoint()
    saved = audit.store.read_secure("activity-index", {})
    saved["version"], saved["last"] = 1, {}
    del saved["gaps"], saved["begun"]
    for summary in saved["summaries"].values():
        del summary["lastSequence"], summary["notedUtc"]
    saved["summaries"]["s3"].update(agent=None, connection=None, lastUtc="2030-01-01T00:00:00+00:00")
    audit.store.write_secure("activity-index", saved)
    seen = reads(monkeypatch)
    again = Audit(open_store(tmp_path))
    assert again.indexed and len(again.session("s5")) == 10  # nothing has to wait
    until = time.monotonic() + 10
    while again._stale:
        assert time.monotonic() < until
        time.sleep(0.01)
    assert again.log_summaries() == audit.log_summaries() and again.last_sequence("s3") == audit.last_sequence("s3")
    assert len(seen) < 60  # a few records per session, not all 121
