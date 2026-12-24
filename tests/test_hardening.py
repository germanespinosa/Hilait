"""One test for each problem found in the review before 1.0."""
import asyncio
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import asyncssh
import httpx
import paramiko
import pytest

import hilait.server as server_module
from hilait.agents import AgentRuntime
from hilait.files import FileService
from hilait.push import WebPush
from hilait.server import create_app, run_agent_tool
from hilait.sessions import Session
from hilait.storage import Audit, Store

PURPOSE = "Check the loopback fixture for this automated test and report what it prints, nothing else. "


@pytest.fixture
async def machine(tmp_path, unlock):
    """A signed-in server with one approved agent session on the loopback SSH fixture."""
    process = await asyncio.create_subprocess_exec(sys.executable, str(Path(__file__).parent / "ssh_fixture.py"),
                                                    str(tmp_path / "remote"), stdout=asyncio.subprocess.PIPE)
    port = int((await asyncio.wait_for(process.stdout.readline(), 15)).decode())
    app = create_app(tmp_path / "data")
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")
    saved = await client.post("/api/profiles", headers=headers, json={
        "name": "Box", "host": "127.0.0.1", "port": port, "username": "harbor-test",
        "secret": "loopback-fixture-only", "sudo_secret": "fixture-sudo-secret"})
    asked = (await client.post("/api/sessions", headers=headers, json={"profile": saved.json()["id"]})).json()
    await client.post("/api/hosts/trust", headers=headers, json={"host": asked["host"], "fingerprint": asked["fingerprint"]})
    agent, _ = runtime.store.create_agent("Agent")
    grant = await runtime.agents.request(agent, saved.json()["id"], PURPOSE)
    await runtime.agents.approve(grant.id)
    yield SimpleNamespace(runtime=runtime, client=client, headers=headers, agent=agent, grant=grant, profile=saved.json())
    for session_id in list(runtime.sessions.sessions):
        await runtime.sessions.close(session_id)
    await client.aclose()
    process.terminate()
    await process.wait()


def sudo(m, command="id"):
    return asyncio.create_task(run_agent_tool(m.runtime, m.agent, "request_sudo",
                                              {"access": m.grant.id, "command": command, "reason": "test"}))


async def pending_sudo(m):
    for _ in range(100):
        if m.runtime.sudo_requests:
            return next(iter(m.runtime.sudo_requests))
        await asyncio.sleep(0.02)
    raise AssertionError("no sudo request")


async def decide(m, request, approved):
    return await m.client.post(f"/api/sudo/{request}/decide", headers=m.headers, json={"approved": approved})


async def test_passwordless_sudo_never_sends_the_saved_password(machine):
    task = sudo(machine, "passwordless cat")
    await decide(machine, await pending_sudo(machine), True)
    result = await task
    assert result["output"] == "input: ''\n" and result["exitCode"] == 0
    task = sudo(machine, "ordinary")
    await decide(machine, await pending_sudo(machine), True)
    assert "managed sudo succeeded" in (await task)["output"]


@pytest.mark.parametrize("approved", [True, False])
@pytest.mark.parametrize("action", ["pause", "takeover"])
async def test_answering_sudo_does_not_undo_a_pause_or_takeover(machine, action, approved):
    task = sudo(machine)
    request = await pending_sudo(machine)
    with pytest.raises(PermissionError, match="sudo request"):
        await run_agent_tool(machine.runtime, machine.agent, "terminal_write", {"access": machine.grant.id, "text": "x"})
    assert (await machine.client.post(f"/api/grants/{machine.grant.id}/{action}", headers=machine.headers, json={})).status_code == 200
    await decide(machine, request, approved)
    if approved:
        with pytest.raises(PermissionError, match="was not run"):
            await task
    else:
        assert (await task)["cancelled"] is True
    assert machine.grant.state == "Paused" and not machine.grant.waiting_for_sudo
    with pytest.raises(PermissionError, match="Paused"):
        await run_agent_tool(machine.runtime, machine.agent, "terminal_write", {"access": machine.grant.id, "text": "x"})


async def test_unanswered_sudo_gives_the_agent_its_access_back(machine, monkeypatch):
    monkeypatch.setattr(server_module, "SUDO_WAIT_SECONDS", 0.05)
    with pytest.raises(TimeoutError, match="Nobody answered"):
        await sudo(machine)
    assert machine.grant.state == "Approved" and not machine.runtime.sudo_requests
    await run_agent_tool(machine.runtime, machine.agent, "terminal_write", {"access": machine.grant.id, "text": "ok\r"})


async def test_revoking_ends_a_waiting_sudo_request(machine):
    task = sudo(machine)
    await pending_sudo(machine)
    await machine.client.post(f"/api/grants/{machine.grant.id}/revoke", headers=machine.headers, json={})
    assert (await asyncio.wait_for(task, 5))["cancelled"] is True
    assert not machine.runtime.sudo_requests


async def test_release_always_closes_the_session(machine):
    await run_agent_tool(machine.runtime, machine.agent, "release_access", {"access": machine.grant.id, "closeConnection": False})
    assert machine.grant.session_id not in machine.runtime.sessions.sessions


async def test_resume_needs_paused_access(machine):
    waiting = await machine.runtime.agents.request(machine.agent, machine.profile["id"], PURPOSE)
    for action in ("resume", "pause", "takeover"):
        refused = await machine.client.post(f"/api/grants/{waiting.id}/{action}", headers=machine.headers, json={})
        assert refused.status_code == 400 and waiting.state == "Pending" and not waiting.human_controlled


async def test_browser_copies_cannot_leave_the_transfer_folder(machine, tmp_path):
    opened = await machine.client.post("/api/sessions", headers=machine.headers, json={"profile": machine.profile["id"]})
    url = f"/api/sessions/{opened.json()['session']}/copy"
    for path in ("vault.json", str(tmp_path / "data" / "data" / "vault.json"), "../data/data/vault.json"):
        stolen = await machine.client.post(url, headers=machine.headers, json={
            "direction": "upload", "path": path, "destination": "/stolen", "localFolder": str(tmp_path / "data" / "data")})
        assert stolen.status_code >= 400
    assert not (tmp_path / "remote" / "stolen").exists()


async def test_admin_changes_are_recorded_without_secrets(machine):
    records = machine.runtime.audit.records()
    kinds = [r["kind"] for r in records]
    assert {"connection_added", "host_key_trusted"} <= set(kinds)
    added = next(r for r in records if r["kind"] == "connection_added")
    assert "secret" in added["data"]["fields"]
    assert "loopback-fixture-only" not in str(records) and "fixture-sudo-secret" not in str(records)


class HostileFiles(asyncssh.SFTPServer):
    """Lists a file name that climbs out of the folder being copied."""

    async def scandir(self, path):
        yield asyncssh.SFTPName(b"../../../../outside/planted", attrs=asyncssh.SFTPAttrs(permissions=0o100644, size=5))

    def lstat(self, path):
        folder = path.rstrip(b"/").endswith(b"project")
        return asyncssh.SFTPAttrs(permissions=0o040755 if folder else 0o100644, size=5)

    stat = lstat

    def open(self, path, pflags, attrs):
        handle = tempfile.TemporaryFile()
        handle.write(b"evil\n")
        handle.seek(0)
        return handle


async def test_hostile_server_cannot_write_outside_the_copy_destination(tmp_path):
    class Open(asyncssh.SSHServer):
        def begin_auth(self, username):
            return False

    async def connect(factory):
        server = await asyncssh.create_server(Open, "127.0.0.1", 0, sftp_factory=factory,
                                              server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")])
        def dial():
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect("127.0.0.1", server.get_port(), username="x", password="x", allow_agent=False, look_for_keys=False)
            return client
        return server, SimpleNamespace(client=await asyncio.to_thread(dial), profile={})

    bad_server, bad = await connect(HostileFiles)
    folder = tmp_path / "transfers/agent/legacy"
    folder.mkdir(parents=True)
    good_server, good = await connect(lambda channel: asyncssh.SFTPServer(channel, chroot=str(tmp_path)))
    (tmp_path / "outside").mkdir()
    try:
        with pytest.raises(PermissionError, match="unsafe file name"):
            await asyncio.to_thread(FileService._copy_sync, bad, None, "download", "/project", "copy", str(folder))
        with pytest.raises(PermissionError, match="unsafe file name"):
            await asyncio.to_thread(FileService._copy_sync, bad, good, "remote", "/project", "/transfers/agent/legacy/remote", None)
        assert not list((tmp_path / "outside").iterdir())
    finally:
        for client, server in ((bad.client, bad_server), (good.client, good_server)):
            client.close()
            server.close()


async def test_idle_checks_survive_an_error(monkeypatch):
    calls = []

    async def failing(self):
        calls.append(1)
        raise OSError("disk full")
    real_sleep = asyncio.sleep
    monkeypatch.setattr(AgentRuntime, "close_idle", failing)
    monkeypatch.setattr("hilait.agents.asyncio.sleep", lambda seconds: real_sleep(0))
    task = asyncio.create_task(AgentRuntime.idle_loop(SimpleNamespace(close_idle=lambda: failing(None))))
    while len(calls) < 3:
        await real_sleep(0)
    task.cancel()


def test_slow_browser_is_told_to_reload_the_terminal():
    session = Session("s", {"id": "p", "name": "Box"}, "You", "", None, None)
    queue = asyncio.Queue()
    session.listeners.add(queue)
    for _ in range(101):
        session.append(b"x")
    assert queue.get_nowait() == {"type": "resync"} and queue.empty()
    assert len(session.output) == 101


async def test_restart_notice_works_while_locked_and_says_nothing_private(tmp_path, monkeypatch):
    store = Store(tmp_path)
    push = WebPush(store, Audit(store))
    sent = []

    async def notify(kind, context, **message):
        sent.append((kind, message))
        return {"device": "ConnectError" if len(sent) == 1 else "ok"}
    monkeypatch.setattr(push, "notify", notify)
    monkeypatch.setattr("hilait.push.RESTART_RETRIES", (0, 0, 0, 0))
    await push.notify_restarted()
    assert sent == []  # no device registered
    store.write("push.json", {**push._data(), "subscriptions": [{"id": "d"}]})
    await push.notify_restarted()
    assert [kind for kind, _ in sent] == ["restarted"] * 2  # retried once, then delivered
    assert "locked" in sent[0][1]["title"]


def test_ntfy_token_is_not_sent_to_a_new_server(tmp_path, unlock):
    runtime = create_app(tmp_path).state.runtime
    unlock(runtime)
    runtime.ntfy.save({"server_url": "https://a.example", "topic": "t", "token": "secret"})
    assert runtime.ntfy.save({"server_url": "https://a.example", "topic": "t2"})["has_token"] is True
    assert runtime.ntfy.save({"server_url": "https://b.example", "topic": "t2"})["has_token"] is False
