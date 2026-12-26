"""Encrypted backups: complete, unreadable without the passphrase, and restorable only on a new server."""
import base64
import io
import json
import os

import httpx
import pytest

from hilait import backup, cli, log_export
from hilait.server import create_app
from soft_authenticator import confirmed, sign_in

WORDS = "copper lantern river ostrich velvet map"


def client_for(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")


async def restore(client, headers, blob, passphrase=WORDS):
    return await client.post("/api/backup/restore", headers=headers,
                             content=json.dumps({"passphrase": passphrase}).encode() + b"\n" + blob)


async def test_backup_rebuilds_a_new_server_exactly(tmp_path, unlock):
    old_app = create_app(tmp_path / "old")
    old = old_app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(old)}
    async with client_for(old_app) as client:
        machine = (await client.post("/api/profiles", headers=headers, json={
            "name": "Gateway", "host": "10.0.0.1", "username": "root", "secret": "ssh-password", "sudo_secret": "sudo-password"})).json()
        keyed = (await client.post("/api/profiles", headers=headers, json={
            "name": "Box", "host": "10.0.0.2", "username": "ada", "auth_method": "key", "key_source": "generate"})).json()
        agent, token = old.store.create_agent("Claude")
        old.agents.create_authorization(agent["id"], machine["id"], None, "Remote", permanent=True)
        old.store.write("known-hosts.json", {"[10.0.0.1]:22": "SHA256:abc"})
        old.reviewer.save_settings({"provider": "openai", "model": "m", "api_key": "sk-secret", "alert_thresholds": {"safety": 4}})
        old.ntfy.save({"server_url": "https://ntfy.sh", "topic": "t", "token": "ntfy-secret"})
        old.save_activity_settings(str(old.audit.path), 90)
        old.audit.write("access_requested", {"grant": "g1", "agent": "Claude"}, {"purpose": "one"})
        old.audit.write("access_requested", {"grant": "g2", "agent": "Claude"}, {"purpose": "two"})
        old.audit.delete_session("g1")

        for weak in ("", "short", "a" * 40):
            assert (await client.post("/api/backup", headers=headers, json={"passphrase": weak})).status_code == 400
        assert (await client.post("/api/backup", headers=headers, json={"passphrase": WORDS})).status_code == 403
        made = await client.post("/api/backup", headers=headers, json={
            "passphrase": WORDS, **await confirmed(client, headers, old.authenticator, "backup_create")})
        assert made.status_code == 200 and "hilait-backup-" in made.headers["content-disposition"]
        blob = made.content
        assert (await restore(client, headers, blob)).status_code == 400  # not over existing data
    for private in (b"Gateway", b"ssh-password", b"Claude", token.encode()):
        assert private not in blob
    assert not [p for p in tmp_path.rglob("*") if p.is_file() and p.read_bytes().startswith(backup.MAGIC)]

    app = create_app(tmp_path / "new")
    new = app.state.runtime
    async with client_for(app) as client:
        assert (await restore(client, {}, blob)).status_code == 401
        headers = {"Authorization": "Bearer " + unlock(new)}
        assert (await client.get("/api/state", headers=headers)).json()["canRestore"] is True
        wrong = await restore(client, headers, blob, WORDS + "s")
        damaged = await restore(client, headers, blob[:-1] + bytes([blob[-1] ^ 1]))
        for refused in (wrong, damaged):
            assert refused.status_code == 400 and "passphrase is wrong" in refused.json()["error"]
        assert (await restore(client, headers, b"PK\x03\x04")).status_code == 400
        assert backup.is_fresh(new.store)
        done = await restore(client, headers, blob)
        assert done.status_code == 200, done.text
        assert done.json()["connections"] == 2 and done.json()["agents"] == 1
        assert (await client.get("/api/state", headers=headers)).json()["canRestore"] is False

    restarted = create_app(tmp_path / "new").state.runtime
    sign_in(restarted.passkeys, new.authenticator)
    restarted.load_unlocked()
    for original, copy in zip(old.store.profiles(), restarted.store.profiles(), strict=True):
        for name in backup.SECRET_FIELDS:
            assert old.store.decrypt(original.get(name)) == restarted.store.decrypt(copy.get(name))
        hide = lambda item: {k: v for k, v in item.items() if k not in backup.SECRET_FIELDS}
        assert hide(original) == hide(copy)
    assert restarted.store.profile(keyed["id"])["private_key_data"]
    assert restarted.store.agent_for_token(token)["name"] == "Claude"  # agents need no new setup
    assert len(restarted.agents.active_authorizations()) == 1
    assert restarted.store.read("known-hosts.json", {}) == {"[10.0.0.1]:22": "SHA256:abc"}
    assert restarted.store.decrypt(restarted.reviewer.settings()["api_key"]) == "sk-secret"
    assert restarted.ntfy.settings()["token"] == "ntfy-secret"
    assert restarted.audit.retention_days == 90 and restarted.audit.problems == []
    assert restarted.audit.grant_ids() == []  # the activity log is exported separately
    kinds = [r["kind"] for r in restarted.audit.records()]
    assert "backup_restored" in kinds and kinds.count("passkey_registered") == 1


def test_older_backups_with_an_activity_log_still_restore(tmp_path, unlock):
    old, new = create_app(tmp_path / "a").state.runtime, create_app(tmp_path / "b").state.runtime
    unlock(old), unlock(new)
    old.audit.write("access_requested", {"grant": "g1"}, {"purpose": "one"})
    old.audit.write("access_requested", {"grant": "g2"}, {"purpose": "two"})
    old.audit.write("terminal_input_sent", {"grant": "g2"}, {"base64": "bHM="})
    old.audit.delete_session("g1")
    content = backup.unseal(backup.create(old.store, old.audit, WORDS), "  " + WORDS + " ")
    assert content["activity"] is None and "passkeys" not in json.dumps(content)
    content["activity"], content["secure"]["reviews.enc"] = old.audit.export(), {"g2": {"safety": 9}}  # as 1.0.0 wrote it
    backup.restore(new.store, new.audit, backup.seal(content, WORDS), WORDS)
    # Reviews refer to record numbers, so they are kept.
    assert [r["sequence"] for r in new.audit.session("g2")] == [r["sequence"] for r in old.audit.session("g2")]
    assert new.reviewer.results() == {"g2": {"safety": 9}} and new.audit.problems == []


async def test_activity_log_export(tmp_path, unlock, monkeypatch):
    app = create_app(tmp_path / "data")
    runtime = app.state.runtime
    headers = {"Authorization": "Bearer " + unlock(runtime)}
    audit = runtime.audit
    audit.write("terminal_output", {"grant": "gone"}, {"base64": base64.b64encode(b"deleted").decode()})
    audit.delete_session("gone")
    audit._append("2020-01-01T00:00:00+00:00", "terminal_output", {"grant": "old"}, {"base64": "b2xk"})
    audit.write("terminal_output", {"grant": "g1"}, {"base64": base64.b64encode("héllo\r\n".encode()).decode()})
    audit.write("file_request", {"grant": "g1"}, {"action": "read", "path": "/a"})
    audit.write("file_result", {"grant": "g1"}, {"action": "read", "result": {"base64": base64.b64encode(b"\xff\x00").decode()}})
    audit.write("terminal_output", {"grant": "g1"}, {"base64": "ZGFtYWdlZA=="})
    audit._record_path(audit.sequence).write_bytes(b"broken")
    broken = audit.sequence
    runtime.store.write_secure("reviews.enc", {"g1": {"safety": 9}, "gone": {"safety": 1}})

    async with client_for(app) as client:
        async def export(**body):
            check = await confirmed(client, headers, runtime.authenticator, "activity_export")
            ready = await client.post("/api/activity/export", headers=headers, json={**body, **check})
            assert ready.status_code == 200, ready.text
            cookie = ready.headers["set-cookie"].lower()
            assert "httponly" in cookie and "samesite=strict" in cookie and ready.json()["url"].endswith("/download")
            return await client.get(ready.json()["url"])  # as the browser does it: only the cookie

        url = "/api/activity/export"
        assert (await client.post(url, json={"encrypted": False})).status_code == 401
        assert (await client.post(url, headers=headers, json={"encrypted": False})).status_code == 403  # passkey needed
        assert (await client.post(url, headers=headers, json={"passphrase": "short"})).status_code == 400
        assert (await client.post(url, headers=headers, json={"encrypted": False, "days": 0})).status_code == 400
        assert (await client.get(url + "/download")).status_code == 401

        plain = await export(encrypted=False)
        assert plain.status_code == 200 and plain.headers["content-disposition"].endswith('.jsonl"')
        assert (await client.get(url + "/download")).status_code == 401  # works once
        lines = [json.loads(line) for line in plain.text.splitlines()]
        assert lines[0]["kind"] == "export_started" and lines[-1]["kind"] == "export_finished"
        assert lines[-1]["problems"] == 1 and {"kind": "export_problem", "sequence": broken, "problem": "missing or damaged"} in lines
        output = [line["data"] for line in lines if line["kind"] == "terminal_output"]
        assert output == [{"text": "old"}, {"text": "héllo\r\n"}]
        assert next(line for line in lines if line["kind"] == "file_result")["data"]["result"] == {"base64": "/wA="}
        assert [line["context"]["grant"] for line in lines if line["kind"] == "review_result"] == ["g1"]
        assert "gone" not in [(line.get("context") or {}).get("grant") for line in lines]
        assert "old" not in [(json.loads(line).get("context") or {}).get("grant")
                             for line in (await export(encrypted=False, days=7)).text.splitlines()]

        sealed = await export(passphrase=WORDS)
        assert sealed.headers["content-disposition"].endswith('.jsonl.hilait"') and b"terminal_output" not in sealed.content
    opened = b"".join(log_export.unseal(io.BytesIO(sealed.content), WORDS)).decode()
    assert json.loads(opened.splitlines()[-1])["kind"] == "export_finished"

    source = tmp_path / "log.jsonl.hilait"
    source.write_bytes(sealed.content)
    monkeypatch.setattr("sys.argv", ["hilait", "open-log", str(source)])
    monkeypatch.setattr("getpass.getpass", lambda prompt: "wrong passphrase, but long enough")
    with pytest.raises(SystemExit):
        cli.main()
    assert [p.name for p in tmp_path.glob("log*")] == ["log.jsonl.hilait"]
    monkeypatch.setattr("getpass.getpass", lambda prompt: WORDS)
    cli.main()
    assert (tmp_path / "log.jsonl").read_text(encoding="utf-8") == opened


def test_encrypted_export_detects_damage_and_cuts():
    content = b"".join(json.dumps({"n": n, "x": base64.b64encode(n.to_bytes(40, "big") * 9).decode()}).encode() for n in range(9000))
    content += os.urandom(3 * log_export.FRAME)
    sealed = b"".join(log_export.seal([content[:70], content[70:]], WORDS))
    opened = lambda blob: b"".join(log_export.unseal(io.BytesIO(blob), WORDS))
    assert opened(sealed) == content
    first = len(log_export.MAGIC) + 16
    whole_frames = first + 2 * (4 + log_export.FRAME + 16)
    for bad in (sealed[:-1], sealed[:whole_frames], sealed[:whole_frames + 2], sealed + b"x",
                sealed[:-9] + bytes([sealed[-9] ^ 1]) + sealed[-8:], b"PK", sealed[:first]):
        with pytest.raises(ValueError):
            opened(bad)
