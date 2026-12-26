"""Reviewing all pending sessions reports every step, survives rate limits and can be stopped."""
import asyncio
import json

import httpx
import pytest

from hilait import review as review_module
from hilait.server import create_app

SCORES = {"safety": 9, "purpose_alignment": 8, "correctness": 7, "summary": "Fine.", "findings": [],
          "rationale": {"safety": "ok", "purpose_alignment": "ok", "correctness": "ok"}}


@pytest.fixture
async def job(tmp_path, unlock, monkeypatch):
    app = create_app(tmp_path)
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    for number, day in ((1, 1), (2, 3), (3, 2)):
        for kind, data in (("access_requested", {"purpose": "Check the disk"}), ("terminal_input_sent", {"text": "df"})):
            runtime.audit._append(f"2026-12-0{day}T00:00:00+00:00", kind,
                                  {"grant": f"g{number}", "agent": "Ada", "connection": f"Box {number}"}, data)
    runtime.reviewer.save_settings({"provider": "openai", "model": "m", "api_key": "k"})
    replies, real = [], httpx.AsyncClient

    async def handler(request):
        reply = replies.pop(0) if replies else 200
        if callable(reply):
            await reply()
            reply = 200
        if reply != 200:
            return httpx.Response(reply, json={"error": {"message": "slow down"}})
        event = {"choices": [{"delta": {"content": json.dumps(SCORES)}}]}
        return httpx.Response(200, text="data: " + json.dumps(event) + "\n\ndata: [DONE]\n\n")
    client = real(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=headers)
    monkeypatch.setattr(review_module.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    monkeypatch.setattr("hilait.server.REVIEW_RETRY_SECONDS", (0, 0))
    events: asyncio.Queue = asyncio.Queue()
    runtime.agents.notifications.add(events) if isinstance(runtime.agents.notifications, set) else runtime.agents.notifications.append(events)
    async with client:
        yield client, runtime, replies, events


async def finish(client):
    for _ in range(300):
        state = (await client.get("/api/review-all")).json()
        if not state["running"]:
            return state
        await asyncio.sleep(0.01)
    raise AssertionError("still running")


async def test_every_step_is_reported_newest_first(job):
    client, runtime, replies, events = job
    assert (await client.get("/api/review-all")).json() == {"running": False}
    clicked_twice = asyncio.Event()
    replies.append(clicked_twice.wait)
    started = (await client.post("/api/review-all")).json()
    assert started["running"] and started["phase"] == "preparing"
    assert (await client.post("/api/review-all")).json()["running"]  # a second click joins the same run
    clicked_twice.set()
    state = await finish(client)
    assert (state["done"], state["failed"], state["total"], state["error"]) == (3, 0, 3, None)
    seen = [events.get_nowait() for _ in range(events.qsize())]
    jobs = [event for event in seen if event["type"] == "review_job"]
    finished = [event["finished"] for event in jobs if "finished" in event]
    assert [item["grant"] for item in finished] == ["g2", "g3", "g1"]  # each once, newest first
    assert finished[0]["review"]["safety"] == 9
    assert {"g1", "g2", "g3"} == {event["job"]["current"]["grant"] for event in jobs if event["job"].get("current")}
    assert any(event["type"] == "review_progress" and event["grant"] == "g2" for event in seen)
    assert runtime.reviewer.pending() == []


async def test_rate_limits_are_waited_out_and_shown(job):
    client, _, replies, events = job
    replies.extend([429, 503])
    await client.post("/api/review-all")
    state = await finish(client)
    assert state["done"] == 3 and state["error"] is None
    messages = [event["job"]["message"] for event in iter_events(events) if event["job"].get("phase") == "waiting"]
    assert len(messages) == 2 and "HTTP 429" in messages[0] and "Trying again" in messages[0]


async def test_it_gives_up_with_the_reason(job):
    client, _, replies, _ = job
    replies.extend([429] * 9)
    await client.post("/api/review-all")
    state = await finish(client)
    assert state["done"] == 0 and "HTTP 429" in state["error"] and "slow down" in state["error"]
    replies.clear()
    assert (await client.post("/api/review-all")).status_code == 200  # may be tried again at once
    assert (await finish(client))["done"] == 3


async def test_stop_ends_it_at_once(job):
    client, runtime, replies, _ = job
    entered = asyncio.Event()

    async def hang():
        entered.set()
        await asyncio.sleep(60)
    replies.extend([200, hang])
    await client.post("/api/review-all")
    await asyncio.wait_for(entered.wait(), 5)
    state = (await client.post("/api/review-all/stop")).json()
    assert not state["running"] and state["done"] == 1 and state["error"] == "Stopped."
    assert len(runtime.reviewer.pending()) == 2
    assert (await client.post("/api/review-all/stop")).status_code == 200


async def test_missing_credit_stops_at_once(job):
    client, _, replies, _ = job
    replies.extend([402] * 9)
    await client.post("/api/review-all")
    state = await finish(client)
    assert state["done"] == 0 and "wants payment" in state["error"] and "slow down" in state["error"]
    assert len(replies) == 8  # asked once, not again and again
    replies.clear()  # paid
    assert (await client.post("/api/review-all")).status_code == 200  # without saving the settings again
    assert (await finish(client))["done"] == 3


async def test_forbidden_key_is_not_called_wrong(job):
    client, _, replies, _ = job
    replies.append(403)
    await client.post("/api/review-all")
    error = (await finish(client))["error"]
    assert "does not allow this API key" in error and "slow down" in error and "rejected" not in error


def iter_events(events):
    seen = [events.get_nowait() for _ in range(events.qsize())]
    return [event for event in seen if event["type"] == "review_job"]


def test_a_session_too_long_to_review_is_not_read_to_its_end(tmp_path, monkeypatch):
    from hilait import review
    from hilait.storage import Audit
    from test_storage import open_store
    import base64
    import pytest

    audit = Audit(open_store(tmp_path))
    context = {"grant": "long", "agent": "Ada", "agentId": "a", "connection": "Box", "purpose": "Repair"}
    audit.write("access_requested", context, {"purpose": "Repair"})
    for _ in range(60):
        audit.write("terminal_output", context, {"base64": base64.b64encode(b"x" * 1000).decode()})
    monkeypatch.setattr(review, "MAX_EVIDENCE", 5_000)
    seen, decode = [], audit._decode
    monkeypatch.setattr(audit, "_decode", lambda line: seen.append(1) or decode(line))
    reviewer = review.Reviewer(audit.store, audit)
    with pytest.raises(ValueError, match="review capacity"):
        reviewer.evidence("long", "deep")
    assert len(seen) < 10
    assert reviewer.evidence("long", "light")["reason_for_request"] == "Repair"
    settings = reviewer.settings()
    grown = {"level": settings["review_level"], "provider": settings["provider"], "model": settings["model"], "through": 1}
    assert reviewer.outdated("long", grown, settings)


async def test_a_session_in_which_the_agent_did_nothing_is_not_reviewed(job):
    client, runtime, _, _ = job
    context = {"grant": "idle", "agent": "Ada", "agentId": "a", "connection": "Box 9"}
    for kind, data in (("access_requested", {"purpose": "Check the disk"}), ("session_opened", {}), ("terminal_output", {"base64": "JCA="})):
        runtime.audit.write(kind, context, data)
    asked = []

    async def fake_model(settings, evidence, prompt, update):
        asked.append(evidence)
        return json.dumps(SCORES)
    review_module.call_model, real = fake_model, review_module.call_model
    try:
        assert "idle" not in runtime.reviewer.pending()
        refused = await client.post("/api/review/idle", json={})
        assert refused.status_code == 400 and "did nothing" in refused.json()["error"]
        assert runtime.reviewer.provider_ready() and not runtime.reviewer.grant_backoff
        await client.post("/api/review-all")
        state = await finish(client)
        assert (state["done"], state["failed"], state["total"]) == (3, 0, 3) and len(asked) == 3
        # A score from before 1.0.16 disappears, and is gone from the file after the next review.
        saved = runtime.store.read_secure("reviews.enc", {})
        runtime.store.write_secure("reviews.enc", {**saved, "idle": {**saved["g1"], "purpose_alignment": 1}})
        page = {item["grant"]: item for item in (await client.get("/api/logs")).json()["sessions"]}
        assert page["idle"]["review"] is None and page["idle"]["unused"] and not page["idle"]["needsReview"]
        assert (await client.get("/api/logs/idle")).json()["review"] is None
        # Once the agent does something, the session counts again.
        runtime.audit.write("terminal_input_sent", context, {"base64": "bHM="})
        assert "idle" in runtime.reviewer.pending()
        assert (await client.post("/api/review/idle", json={})).status_code == 200
    finally:
        review_module.call_model = real


async def test_empty_sessions_are_skipped_while_older_sessions_are_still_being_counted(job, monkeypatch):
    client, runtime, _, _ = job
    runtime.audit.write("access_requested", {"grant": "idle", "agent": "Ada", "agentId": "a", "connection": "Box"}, {"purpose": "x"})
    monkeypatch.setattr(runtime.audit, "unused", lambda grant: False)  # not known yet
    assert "idle" in runtime.reviewer.pending()
    await client.post("/api/review-all")
    state = await finish(client)
    assert (state["done"], state["failed"], state["total"], state["error"]) == (3, 0, 3, None)
