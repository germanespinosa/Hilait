"""The report counts what agents did while the log is written, so opening it never reads the log."""
import base64
from pathlib import Path

import httpx
import pytest

import hilait.server as server
from hilait.server import create_app
from hilait.storage import Audit
from test_activity_index import REAL_SLEEP, indexed, paused, reads, settle  # noqa: F401
from test_storage import open_store


@pytest.fixture(autouse=True)
def short_logs_count_as_long(monkeypatch):
    monkeypatch.setattr(Audit, "INLINE", 20)


def text(value):
    return {"base64": base64.b64encode(value.encode()).decode()}


def work(audit, number, agent="Ada"):
    context = {"grant": f"s{number}", "agent": agent, "agentId": agent, "connection": "Box", "purpose": "Repair"}
    for kind, data in (
            ("access_requested", {"purpose": "Repair"}), ("session_opened", {}),
            ("access_state_changed", {"state": "Approved", "reason": "Connection request approved by user"}),
            ("terminal_input_sent", text("ls\r\npwd\n")), ("terminal_input_sent", text("exit\r")), ("terminal_output", text("x" * 300)),
            ("file_request", {"action": "read", "path": "/a", "offset": 0}), ("file_request", {"action": "read", "path": "/a", "offset": 9}),
            ("file_request", {"action": "write", "path": "/a"}), ("file_request", {"action": "list", "path": "/"}),
            ("sudo_requested", {"command": "id"}), ("sudo_output", {"exitCode": 1, "base64": ""}),
            ("access_state_changed", {"state": "Paused", "reason": "Human took over terminal"}),
            ("access_state_changed", {"state": "Revoked", "reason": "Agent released access after completing its purpose"})):
        audit.write(kind, context, data)


EXPECTED = {"commands": 3, "output": 300, "reads": 1, "looks": 1, "changes": 1, "copies": 0, "sudo": 1, "sudoFailed": 1,
            "errors": 0, "takeovers": 1, "end": "finished"}


def counted(audit):
    until = 500
    while audit.uncounted or audit.unread:
        until -= 1
        assert until
        REAL_SLEEP(0.01)
    return {item["grant"]: item for item in audit.statistics()["sessions"]}


def forget_statistics(store):
    """Make the saved index look like one written before there were reports."""
    saved = store.read_secure("activity-index", None)
    saved.pop("statsVersion"), saved.pop("uncounted")
    for summary in saved["summaries"].values():
        summary.pop("stats")
    store.write_secure("activity-index", saved)


def test_counts_are_kept_while_the_log_is_written_and_survive_a_restart(tmp_path, monkeypatch):
    audit = Audit(open_store(tmp_path))
    work(audit, 1)
    row = audit.statistics()["sessions"][0]
    assert EXPECTED.items() <= row.items() and row["start"] <= row["opened"] <= row["last"]
    audit.write("activity_reviewed", {"grant": "s1"}, {"scores": {}})
    audit.checkpoint(force=True)
    again = Audit(open_store(tmp_path))
    seen = reads(monkeypatch)
    assert again.statistics() == {"sessions": [row], "loading": None} and not seen


@pytest.mark.parametrize("remains", ["index", "nothing"])
def test_older_sessions_are_counted_once_in_the_background(tmp_path, monkeypatch, remains):
    audit = Audit(open_store(tmp_path))
    for number in range(8):
        work(audit, number)
    audit.checkpoint(force=True)
    expected = counted(audit)
    if remains == "index":
        forget_statistics(audit.store)
    else:
        audit.store.path("activity-index").unlink()
    go = paused(monkeypatch)
    restarted = Audit(open_store(tmp_path))
    left = lambda: restarted.unread + restarted.uncounted
    assert left() > 60
    work(restarted, 8)  # new work is counted at once, next to the old
    part = restarted.statistics()
    assert part["loading"]["total"] == 126 and part["loading"]["read"] < 126
    known = {item["grant"]: item for item in part["sessions"]}
    assert EXPECTED.items() <= known.pop("s8").items()
    assert all(expected[grant] == item for grant, item in known.items())  # never half a session
    go(100)
    final = counted(restarted)
    final.pop("s8")
    assert final == expected


def test_counting_goes_on_where_a_restart_interrupted_it(tmp_path, monkeypatch):
    audit = Audit(open_store(tmp_path))
    for number in range(8):
        work(audit, number)
    audit.checkpoint(force=True)
    expected = counted(audit)
    forget_statistics(audit.store)
    go = paused(monkeypatch)
    first = Audit(open_store(tmp_path))
    go(2)
    until = 500
    while first.uncounted > 72 and until:
        until -= 1
        REAL_SLEEP(0.01)
    first.checkpoint(force=True)
    left = first.uncounted
    assert 0 < left < 112
    second = Audit(open_store(tmp_path))
    assert second.uncounted <= left
    go(100)
    assert counted(second) == expected


def test_deleted_sessions_leave_the_report(tmp_path):
    audit = Audit(open_store(tmp_path))
    work(audit, 1), work(audit, 2)
    audit.delete_session("s1")
    assert [item["grant"] for item in audit.statistics()["sessions"]] == ["s2"]
    audit.store.path("activity-index").unlink(missing_ok=True)
    assert set(counted(Audit(open_store(tmp_path)))) == {"s2"}


async def test_the_report_joins_counts_and_reviews(tmp_path, unlock):
    app = create_app(tmp_path)
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    work(runtime.audit, 1), work(runtime.audit, 2, "Bob")
    runtime.store.write_secure("reviews.enc", {"s1": {"safety": 9, "purpose_alignment": 8, "correctness": 7, "findings": [
        {"label": "wrong"}, {"label": "wrong"}, {"label": "dangerous"}]}})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        assert (await client.get("/api/report")).status_code == 401
        report = (await client.get("/api/report", headers=headers)).json()
    rows = {row[0]: dict(zip(report["columns"], row)) for row in report["rows"]}
    assert report["loading"] is None and rows["s1"]["agent"] == "Ada" and rows["s2"]["agent"] == "Bob"
    assert [rows["s1"][name] for name in ("safety", "purpose", "correctness")] == [9, 8, 7]
    assert rows["s1"]["flags"] == {"wrong": 2, "dangerous": 1} and rows["s2"]["safety"] is None


def test_the_report_page_never_builds_markup_from_names():
    script = (Path(server.__file__).parent / "static" / "report.js").read_text(encoding="utf-8")
    assert "innerHTML" not in script and "insertAdjacentHTML" not in script and "outerHTML" not in script


async def test_the_logs_have_a_page_of_their_own(tmp_path):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=create_app(tmp_path)), base_url="http://testserver") as client:
        logs, workspace = await client.get("/logs"), await client.get("/")
    assert logs.status_code == 200 and '<body class="logs-page">' in logs.text and logs.headers["cache-control"] == "no-store"
    assert "logs-page" not in workspace.text and logs.headers["x-frame-options"] == workspace.headers["x-frame-options"]
