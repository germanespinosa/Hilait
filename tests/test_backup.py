"""Encrypted backups: complete, unreadable without the passphrase, and restorable only on a new server."""
import json

import httpx
import pytest

from hilait import backup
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
        numbers = [r["sequence"] for r in old.audit.session("g2")]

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
    assert [r["sequence"] for r in restarted.audit.session("g2")] == numbers  # reviews refer to these numbers
    kinds = [r["kind"] for r in restarted.audit.records()]
    assert "backup_restored" in kinds and kinds.count("passkey_registered") == 2


def test_backup_without_activity_and_large_logs(tmp_path, unlock, monkeypatch):
    runtime = create_app(tmp_path / "a").state.runtime
    unlock(runtime)
    small = backup.unseal(backup.create(runtime.store, runtime.audit, WORDS, activity=False), "  " + WORDS + " ")
    assert small["activity"] is None and "passkeys" not in json.dumps(small)
    monkeypatch.setattr(backup, "MAX_FILE", 100)
    with pytest.raises(ValueError, match="Leave out the activity log"):
        backup.create(runtime.store, runtime.audit, WORDS)
