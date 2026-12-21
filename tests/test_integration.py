import asyncio
import base64
import os
import sys
from pathlib import Path

import httpx
import pytest

from hilait.server import create_app
from hilait.sessions import HostKeyApprovalNeeded
from hilait.server import run_agent_tool


@pytest.fixture
async def fixture_server(tmp_path):
    process = await asyncio.create_subprocess_exec(sys.executable, str(Path(__file__).parent / "ssh_fixture.py"),
                                                    str(tmp_path / "remote"), stdout=asyncio.subprocess.PIPE,
                                                    stderr=asyncio.subprocess.PIPE)
    port = int((await asyncio.wait_for(process.stdout.readline(), 15)).decode())
    try:
        yield port
    finally:
        process.terminate()
        await asyncio.wait_for(process.wait(), 10)


@pytest.mark.asyncio
async def test_ssh_host_trust_terminal_sftp_and_agent_scope(tmp_path, fixture_server, activate_otp):
    app = create_app(tmp_path / "data")
    runtime = app.state.runtime
    activate_otp(runtime)
    profile = {"id":"machine-1", "name":"Loopback", "host":"127.0.0.1", "port":fixture_server,
               "username":"harbor-test", "secret":runtime.store.encrypt("loopback-fixture-only"),
               "platform":"unix", "allowed_agent_ids":None}
    runtime.store.save_profiles([profile])
    with pytest.raises(HostKeyApprovalNeeded) as warning:
        await runtime.sessions.open(profile)
    assert warning.value.fingerprint.startswith("SHA256:")
    endpoint = warning.value.host
    runtime.store.write("known-hosts.json", {endpoint:warning.value.fingerprint})
    first = await runtime.sessions.open(profile)
    second = await runtime.sessions.open(profile)
    try:
        await asyncio.sleep(.25)
        before = first.base_cursor + len(first.output)
        await runtime.sessions.write(first.id, b"hello\r")
        for _ in range(20):
            if "echo: hello" in first.read(before)["text"]:
                break
            await asyncio.sleep(.1)
        assert "echo: hello" in first.read(before)["text"]
        assert "echo: hello" not in second.read()["text"]
        assert await runtime.sessions.write(first.id, b"human\r", human=True) == {"sent": 6}
        result = await runtime.files.operate(first.id, "write", "/test.txt", base64=base64.b64encode(b"hello files").decode())
        assert result["written"] == 11
        assert base64.b64decode((await runtime.files.operate(first.id,"read","/test.txt"))["base64"]) == b"hello files"
        await runtime.files.copy(first.id,"remote","/test.txt","/copy.txt", destination_id=second.id)
        assert (tmp_path/"remote"/"copy.txt").read_bytes() == b"hello files"
        agent, token = runtime.store.create_agent("Fixture agent")
        assert runtime.agents.visible_connections(agent)[0]["name"] == "Loopback"
        assert "host" not in runtime.agents.visible_connections(agent)[0]
        purpose = "Inspect the loopback fixture, read its test file, compare the result, and report the outcome without changing unrelated data."
        pending = await runtime.agents.request(agent, profile["id"], purpose, "None")
        with pytest.raises(PermissionError):
            runtime.agents.owned(agent, pending.id, active=True)
        await runtime.agents.approve(pending.id)
        runtime.store.save_profiles([{**profile, "sudo_secret": runtime.store.encrypt("fixture-sudo-secret"), "sudo_policy": "never"}])
        sudo = await run_agent_tool(runtime, agent, "request_sudo", {"access": pending.id, "command": "true", "reason": "Check managed sudo without changing state."})
        assert sudo["exitCode"] == 0
        assert "managed sudo succeeded" in sudo["output"]
        assert pending.state == "Approved"
        with pytest.raises(PermissionError, match="file"):
            runtime.agents.owned(agent, pending.id, active=True, files=True)
        runtime.agents.change(pending,"Paused","Test pause")
        with pytest.raises(PermissionError):
            runtime.agents.owned(agent,pending.id,active=True)
        runtime.agents.change(pending,"Approved","Test resume")
        await runtime.agents.release(agent,pending.id,close_connection=True)
        assert pending.session_id not in runtime.sessions.sessions
        assert all(token not in path.read_text() for path in runtime.audit.path.rglob("*.audit"))
    finally:
        for session_id in list(runtime.sessions.sessions):
            await runtime.sessions.close(session_id)


@pytest.mark.asyncio
async def test_api_token_and_machine_authorization(tmp_path, activate_otp):
    app = create_app(tmp_path)
    runtime = app.state.runtime
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver") as client:
        home = await client.get("/")
        assert home.status_code == 200
        assert home.headers["cache-control"] == "no-store"
        assert f"/static/vendor/xterm.js?v={app.version}" in home.text
        assert f"Hilait v{app.version} · build {app.state.build}" in home.text
        approval = await client.get("/approve/00000000-0000-0000-0000-000000000000")
        assert f"Hilait v{app.version} · build {app.state.build}" in approval.text
        assert (await client.get("/static/fonts/jetbrains-mono-latin-400-normal.woff2")).status_code == 200
        assert (await client.get("/api/state")).status_code == 401
        headers = {"Authorization":"Bearer "+runtime.store.admin_token}
        blocked = await client.post("/api/profiles", headers=headers, json={"name":"One","host":"localhost","username":"ada"})
        assert blocked.status_code == 403
        headers = {"Authorization":"Bearer "+activate_otp(runtime)}
        created = await client.post("/api/profiles", headers=headers, json={"name":"One","host":"localhost","username":"ada"})
        assert created.status_code == 200, created.text
        profile = created.json()
        assert "secret" not in profile
        agent = (await client.post("/api/agents", headers=headers, json={"name":"Agent"})).json()
        token = agent["config"]["bridge"]["mcpServers"]["hilait"]["env"]["HILAIT_AGENT_TOKEN"]
        agent_headers = {"Authorization":"Bearer "+token}
        listed = await client.post("/agent/connections", headers=agent_headers, json={})
        assert listed.json()[0]["name"] == "One"
        assert "host" not in listed.json()[0]
        purpose = "Check the saved machine's state and report what is available, without changing files, services, settings, or other resources."
        request = await client.post("/agent/request_access", headers=agent_headers, json={"connection":profile["id"],"purpose":purpose,"fileAccess":"Remote"})
        assert request.status_code == 200, request.text
        assert "NO SHENANIGANS" in request.json()["warning"]
        access = request.json()["access"]
        status = await client.post("/agent/access_status", headers=agent_headers, json={"access":access})
        assert "Obfuscated" in status.json()["warning"]
        denied = await client.post("/agent/files", headers=agent_headers, json={"access":access,"action":"list","path":"/"})
        assert denied.status_code == 403
        saved = await client.post("/api/authorizations", headers=headers, json={"agent_id":agent["agent"]["id"],"profile_id":profile["id"],"hours":1,"file_access":"Remote"})
        assert saved.status_code == 200, saved.text
        listed = await client.post("/api/profiles/order", headers=headers, json={"ids":[profile["id"]]})
        assert listed.status_code == 200
        changed = await client.post("/api/profiles", headers=headers, json={**profile, "allowed_agent_ids": []})
        assert changed.status_code == 200, changed.text
        assert (await client.post("/agent/connections", headers=agent_headers, json={})).json() == []
        assert runtime.agents.active_authorization(agent["agent"]["id"], profile["id"]) is None
        refused = await client.post("/agent/request_access", headers=agent_headers,
                                    json={"connection":profile["id"],"purpose":purpose,"fileAccess":"None"})
        assert refused.status_code == 403


def test_file_write_overwrite_creates_replaces_and_continues(tmp_path):
    """overwrite=true creates a missing file, replaces a whole file at offset 0, and continues chunks later."""
    from hilait.files import FileService

    class LocalSFTP:
        def lstat(self, path):
            return (tmp_path / path.lstrip("/")).lstat()
        def open(self, path, mode):
            return open(tmp_path / path.lstrip("/"), mode)
        def close(self):
            pass

    class FakeSession:
        profile = {"platform": "unix"}
        class client:
            open_sftp = staticmethod(LocalSFTP)

    def run(path="/f.txt", **args):
        args["base64"] = base64.b64encode(args.get("base64", b"")).decode()
        return FileService._operate_sync(FakeSession(), "write", path, args)

    assert run(base64=b"0123456789", overwrite=True)["created"] is True
    assert (tmp_path / "f.txt").read_bytes() == b"0123456789"
    result = run(base64=b"short", overwrite=True)
    assert result["replaced"] is True and (tmp_path / "f.txt").read_bytes() == b"short"  # no leftover tail
    run(base64=b"-more", overwrite=True, offset=5)
    assert (tmp_path / "f.txt").read_bytes() == b"short-more"
    with pytest.raises(FileExistsError):
        run(base64=b"x")
    with pytest.raises(ValueError, match="offset 0"):
        run("/new.txt", base64=b"x", overwrite=True, offset=3)
    with pytest.raises(ValueError, match="overwrite to true"):
        run("/new2.txt", base64=b"x", offset=3)
    assert run("/plain.txt", base64=b"new")["created"] is True
