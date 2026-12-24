import httpx
import pytest

from hilait.server import create_app

PURPOSE = "Inspect the fixture machine and report its state without changing any files or services."


async def _approved(tmp_path, monkeypatch, activate_otp):
    app = create_app(tmp_path)
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + activate_otp(runtime)}
    agent, _ = runtime.store.create_agent("Revoke fixture")
    runtime.store.save_profiles([{"id": "m1", "name": "Machine", "host": "localhost", "port": 22,
                                  "username": "fixture", "platform": "unix", "allowed_agent_ids": None}])
    grant = await runtime.agents.request(agent, "m1", PURPOSE)
    runtime.agents.change(grant, "Approved", "Test approval")
    grant.session_id = "session"
    runtime.sessions.sessions["session"] = object()

    async def close(session_id, _reason):
        runtime.sessions.sessions.pop(session_id)

    monkeypatch.setattr(runtime.sessions, "close", close)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver", headers=headers)
    return runtime, agent, grant, client


@pytest.mark.parametrize("permanent", [False, True])
async def test_revoke_reports_the_authorization_that_would_let_the_agent_back_in(
        tmp_path, monkeypatch, activate_otp, permanent):
    runtime, agent, grant, client = await _approved(tmp_path, monkeypatch, activate_otp)
    saved = runtime.agents.create_authorization(agent["id"], "m1", None if permanent else 1, "None", permanent=permanent)
    async with client:
        result = (await client.post(f"/api/grants/{grant.id}/revoke", json={})).json()
        assert result["state"] == "Revoked" and "session" not in runtime.sessions.sessions
        assert result["authorization"] == {"id": saved["id"], "expires_utc": saved["expires_utc"], "permanent": permanent}
        assert runtime.agents.active_authorization(agent["id"], "m1")
        # Following the offer closes that way in: the next request waits for a person.
        assert (await client.post(f"/api/authorizations/{saved['id']}/revoke", json={})).status_code == 200
    assert (await runtime.agents.request(agent, "m1", PURPOSE)).state == "Pending"


async def test_revoke_reports_nothing_without_a_matching_authorization(tmp_path, monkeypatch, activate_otp):
    runtime, agent, grant, client = await _approved(tmp_path, monkeypatch, activate_otp)
    other, _ = runtime.store.create_agent("Another agent")
    runtime.agents.create_authorization(other["id"], "m1", 1, "None")
    async with client:
        result = (await client.post(f"/api/grants/{grant.id}/revoke", json={})).json()
    assert result["state"] == "Revoked" and result["authorization"] is None
