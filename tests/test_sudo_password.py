"""Typing a saved sudo password into your own terminal (needed for passwords only Hilait knows)."""
import asyncio
import sys
from pathlib import Path

import httpx
import pytest

from hilait.admin_auth import totp
from hilait.server import create_app


@pytest.fixture
async def fixture_port(tmp_path):
    process = await asyncio.create_subprocess_exec(sys.executable, str(Path(__file__).parent / "ssh_fixture.py"),
                                                    str(tmp_path / "remote"), stdout=asyncio.subprocess.PIPE)
    port = int((await asyncio.wait_for(process.stdout.readline(), 15)).decode())
    try:
        yield port
    finally:
        process.terminate()
        await asyncio.wait_for(process.wait(), 10)


async def wait_for(runtime, session_id, text, seconds=5):
    for _ in range(int(seconds / 0.05)):
        if text in runtime.sessions.get(session_id).read()["text"]:
            return
        await asyncio.sleep(0.05)
    raise AssertionError(f"{text!r} not in {runtime.sessions.get(session_id).read()['text']!r}")


async def test_sudo_password_is_typed_only_at_a_prompt_in_your_own_session(tmp_path, fixture_port, activate_otp):
    app = create_app(tmp_path / "data")
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + activate_otp(runtime)}
    seed = runtime.store.read_secure("admin-otp.json", {})["seed"]
    code = lambda: totp(seed, __import__("time").time() + 30)  # next step: never the one used to log in
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        saved = await client.post("/api/profiles", headers=headers, json={
            "name": "Box", "host": "127.0.0.1", "port": fixture_port, "username": "harbor-test", "platform": "unix",
            "auth_method": "password", "secret": "loopback-fixture-only", "sudo_secret": "fixture-sudo-secret"})
        profile = saved.json()["id"]
        first = await client.post("/api/sessions", headers=headers, json={"profile": profile})
        await client.post("/api/hosts/trust", headers=headers, json={"host": first.json()["host"], "fingerprint": first.json()["fingerprint"]})
        session = (await client.post("/api/sessions", headers=headers, json={"profile": profile})).json()["session"]
        state = (await client.get("/api/state", headers=headers)).json()
        assert next(s for s in state["sessions"] if s["id"] == session)["sudoPassword"] is True
        await wait_for(runtime, session, "Harbor fixture")
        url = f"/api/sessions/{session}/sudo-password"

        # No prompt on screen: refused, nothing typed.
        status = (await client.get(url, headers=headers)).json()
        assert status == {"available": True, "confirm": "code", "prompt": False}
        refused = await client.post(url, headers=headers, json={"code": code()})
        assert refused.status_code == 400 and "Run the command with sudo first" in refused.json()["error"]

        await runtime.sessions.write(session, b"sudo id\n", human=True)
        await wait_for(runtime, session, "[sudo] password for harbor-test:")
        assert (await client.get(url, headers=headers)).json()["prompt"] is True
        wrong = await client.post(url, headers=headers, json={"code": "000000"})
        assert wrong.status_code in (400, 403, 429)
        typed = await client.post(url, headers=headers, json={"code": code()})
        assert typed.status_code == 200, typed.text
        await wait_for(runtime, session, "sudo accepted")
        assert "fixture-sudo-secret" not in runtime.sessions.get(session).read()["text"]  # not echoed
        records = runtime.audit.records()
        assert any(r["kind"] == "sudo_password_typed" for r in records)
        assert "fixture-sudo-secret" not in str(records)  # human input is recorded only as a length
        await runtime.sessions.close(session, "test done")


async def test_agent_sessions_and_accounts_without_a_saved_password_are_refused(tmp_path, activate_otp):
    app = create_app(tmp_path)
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + activate_otp(runtime)}

    class FakeSession:
        def __init__(self, grant, owner, profile):
            self.grant_id, self.owner, self.profile, self.state, self.id = grant, owner, profile, "Connected", "s1"
    runtime.sessions.sessions["s1"] = FakeSession("g1", "Claude", {"id": "p", "name": "Box", "sudo_secret": runtime.store.encrypt("x")})
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        agent = await client.get("/api/sessions/s1/sudo-password", headers=headers)
        assert agent.json()["available"] is False and "your own sessions" in agent.json()["reason"]
        assert (await client.post("/api/sessions/s1/sudo-password", headers=headers, json={})).status_code == 403
        runtime.sessions.sessions["s1"] = FakeSession(None, "You", {"id": "p", "name": "Box"})
        mine = await client.get("/api/sessions/s1/sudo-password", headers=headers)
        assert mine.json() == {"available": False, "reason": "No sudo password is saved for this account."}
    runtime.sessions.sessions.clear()
