"""Passkey-only sign-in: setup, unlocking, encryption, step-up checks and what each refuses."""
import json
import time

import httpx
import pytest

from hilait.passkeys import FAILURES_RECORDED, Passkeys, cbor_decode, origin_settings
from hilait.server import create_app
from hilait.storage import Audit, LockedError, Store
from soft_authenticator import ORIGIN, RP_ID, SoftAuthenticator, cbor, confirmed, set_up, sign_in


def start(root):
    """What a (re)started server has: nothing decrypted yet."""
    store = Store(root)
    return Passkeys(store, Audit(store))


@pytest.fixture
def passkeys(tmp_path):
    return start(tmp_path)


def test_addresses_where_passkeys_can_work():
    for bad in ("", None, "http://hilait.example.com", "https://192.168.1.20:8765", "https://[::1]", "https://hilait",
                "https://hilait.example.com/path", "hilait.example.com", "http://127.0.0.1:8765"):
        with pytest.raises(ValueError):
            origin_settings(bad)
    assert origin_settings("https://Hilait.Example.com:443/") == (ORIGIN, RP_ID)
    assert origin_settings("http://localhost:8765") == ("http://localhost:8765", "localhost")


@pytest.mark.parametrize("kind", ["es256", "ed25519", "rs256"])
def test_setup_encrypts_and_only_the_passkey_unlocks(tmp_path, kind):
    first = start(tmp_path)
    phone = SoftAuthenticator(kind=kind)
    set_up(first, phone)
    first.store.write_secure("private.enc", {"value": "secret"})

    restarted = start(tmp_path)
    with pytest.raises(LockedError):
        restarted.store.read_secure("private.enc", None)
    assert sign_in(restarted, phone) == {"name": "Pixel", "unlocked": True}
    assert restarted.store.read_secure("private.enc", None) == {"value": "secret"}
    assert sign_in(restarted, phone)["unlocked"] is False


def test_disk_alone_holds_no_key(tmp_path):
    passkeys = start(tmp_path)
    phone = SoftAuthenticator()
    set_up(passkeys, phone)
    keys = passkeys.vault._keys
    for path in tmp_path.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert keys[0].encode() not in data and phone.prf_secret not in data
    # A valid signature with the wrong secret value signs in to nothing while locked.
    other = start(tmp_path)
    phone.prf_secret = b"x" * 32
    with pytest.raises(PermissionError, match="different unlock value"):
        sign_in(other, phone)
    assert not other.store.unlocked


def test_setup_link_is_single_use_expires_and_ends_with_the_first_passkey(passkeys):
    first, second = passkeys.invite()["token"], passkeys.invite()["token"]
    with pytest.raises(PermissionError, match="expired or was already used"):
        passkeys.register_options("guess", ORIGIN, "Phone")
    set_up(passkeys, SoftAuthenticator(), token=first)
    for token in (first, second):  # an unused setup link must not add a passkey to a configured server
        with pytest.raises(PermissionError, match="expired or was already used"):
            passkeys.register_options(token, ORIGIN, "Phone")
    late = passkeys.invite()["token"]
    for item in passkeys.invites.values():
        item["expires"] = time.time() - 1
    with pytest.raises(PermissionError, match="expired"):
        passkeys.register_options(late, ORIGIN, "Phone")


def test_passkeys_that_cannot_work_are_refused_before_saving(passkeys):
    def attempt(authenticator, prf=None, **create):
        token = passkeys.invite()["token"]
        created = authenticator.create(passkeys.register_options(token, ORIGIN, "Phone"), **create)
        options = passkeys.register(token, created)
        passkeys.register_finish(token, authenticator.get(options), prf)
    with pytest.raises(ValueError, match="cannot unlock Hilait"):
        attempt(SoftAuthenticator(), prf="")
    with pytest.raises(PermissionError, match="fingerprint"):
        attempt(SoftAuthenticator(user_verified=False))
    with pytest.raises(PermissionError, match="different site"):
        attempt(SoftAuthenticator(), rp_id="evil.example.com")
    with pytest.raises(PermissionError, match="only at"):
        attempt(SoftAuthenticator(), origin="https://evil.example.com")
    assert not passkeys.configured


def test_each_passkey_gets_its_own_user_id(passkeys):
    ids = {passkeys.register_options(passkeys.invite()["token"], ORIGIN, "Phone")["user"]["id"] for _ in range(5)}
    assert len(ids) == 5


def test_second_passkey_unlocks_and_removed_one_opens_nothing_new(tmp_path):
    passkeys = start(tmp_path)
    phone, laptop = SoftAuthenticator(), SoftAuthenticator()
    set_up(passkeys, phone, "Phone")
    with pytest.raises(ValueError, match="only passkey"):
        passkeys.delete(passkeys.status()["passkeys"][0]["id"])
    set_up(passkeys, laptop, "Laptop")
    passkeys.store.write_secure("old.enc", "written before")
    stolen_backup = passkeys.store.path("vault.json").read_bytes()
    phone_id = next(p["id"] for p in passkeys.status()["passkeys"] if p["name"] == "Phone")
    passkeys.delete(phone_id)
    passkeys.store.write_secure("new.enc", "written after")

    restarted = start(tmp_path)
    with pytest.raises(PermissionError, match="not registered"):
        sign_in(restarted, SoftAuthenticator()) if not restarted.configured else restarted.login(
            {"id": phone_id, "response": {}}, "")
    assert sign_in(restarted, laptop)["unlocked"]
    assert restarted.store.read_secure("old.enc", None) == "written before"
    assert restarted.store.read_secure("new.enc", None) == "written after"
    # Even with the old vault file, the removed passkey cannot read what was written later.
    restarted.store.path("vault.json").write_bytes(stolen_backup)
    attacker = start(tmp_path)
    phone.counter += 10
    assert sign_in(attacker, phone)["unlocked"]
    with pytest.raises(ValueError, match="another key"):
        attacker.store.read_secure("new.enc", None)


def test_device_with_a_different_value_is_remembered_while_unlocked(tmp_path):
    passkeys = start(tmp_path)
    phone = SoftAuthenticator()
    set_up(passkeys, phone)
    here = phone.prf_secret
    phone.prf_secret = b"synced copy gives something else"
    assert sign_in(passkeys, phone)["unlocked"] is False
    assert "passkey_device_added" in [r["kind"] for r in _records(passkeys)]
    for value in (phone.prf_secret, here):
        phone.prf_secret = value
        assert sign_in(start(tmp_path), phone)["unlocked"]


def _records(passkeys):
    passkeys.audit.open()
    return passkeys.audit.records()


def test_passkey_planted_in_the_vault_file_is_refused(tmp_path):
    passkeys = start(tmp_path)
    set_up(passkeys, SoftAuthenticator())
    elsewhere = start(tmp_path / "attacker")
    rogue = SoftAuthenticator()
    set_up(elsewhere, rogue, "Rogue")
    data = passkeys.vault.data()
    data["passkeys"] += elsewhere.vault.data()["passkeys"]
    passkeys.store.write("vault.json", data)
    with pytest.raises(PermissionError, match="not added by Hilait"):
        sign_in(passkeys, rogue)
    # Locked, it opens only its own useless key and Hilait locks again.
    restarted = start(tmp_path)
    data["prf_salt"] = elsewhere.vault.data()["prf_salt"]
    with pytest.raises(PermissionError):
        sign_in(restarted, rogue)
    assert not restarted.store.unlocked


def test_sign_in_checks(passkeys):
    phone = SoftAuthenticator()
    set_up(passkeys, phone)
    options = passkeys.login_options(ORIGIN)
    answer = phone.get(options)
    passkeys.login(answer, phone.prf(options))
    with pytest.raises(PermissionError, match="does not match"):
        passkeys.login(answer, phone.prf(options))  # replay
    for change, message in ((dict(tamper=True), "verification failed"), (dict(counter=1), "cloned"),
                            (dict(origin="https://evil.example.com"), "only at")):
        options = passkeys.login_options(ORIGIN)
        with pytest.raises(PermissionError, match=message):
            passkeys.login(phone.get(options, **change), phone.prf(options))
        phone.counter += 5
    forged = {**options, "challenge": SoftAuthenticator().prf(options)}
    with pytest.raises(PermissionError, match="does not match"):
        passkeys.login(phone.get(forged), phone.prf(options))
    with pytest.raises(PermissionError, match=f"Open Hilait at {ORIGIN}"):
        passkeys.login_options("https://other.example.com")


def test_flooding_sign_in_cannot_block_the_owner_or_fill_the_log(passkeys):
    phone = SoftAuthenticator()
    set_up(passkeys, phone)
    options = passkeys.login_options(ORIGIN)
    for _ in range(300):
        passkeys.login_options(ORIGIN)
        with pytest.raises(PermissionError):
            passkeys.login({"id": "nobody", "response": {}}, "")
    assert passkeys.login(phone.get(options), phone.prf(options))["name"] == "Pixel"
    assert [r["kind"] for r in _records(passkeys)].count("sign_in_failed") == FAILURES_RECORDED


def test_step_up_checks_are_bound_and_single_use(passkeys):
    phone = SoftAuthenticator()
    set_up(passkeys, phone)
    assert passkeys.policy() == "elevated"
    assert passkeys.assertion_options("s1", "grant_approve", "g1", ORIGIN, elevated=False) == {"required": False}
    passkeys.verify("s1", "grant_approve", "g1", None, elevated=False)
    with pytest.raises(PermissionError, match="Verify with your passkey"):
        passkeys.verify("s1", "grant_approve", "g1", None, elevated=True)
    passkeys.set_policy("off")
    for action in ("hilait_update", "sudo_password", "passkey_add", "passkey_delete", "passkey_policy", "connection_address"):
        assert passkeys.required(action, elevated=False)
    with pytest.raises(ValueError, match="Unknown"):
        passkeys.required("grant_reject", elevated=True)
    passkeys.set_policy("all")

    def ask(**kw):
        return phone.get(passkeys.assertion_options("s1", "grant_approve", "g1", ORIGIN, elevated=False)["options"], **kw)
    for session, action, target in (("s1", "grant_approve", "g2"), ("s1", "sudo_approve", "g1"), ("other", "grant_approve", "g1")):
        with pytest.raises(PermissionError, match="does not match"):
            passkeys.verify(session, action, target, ask(), elevated=False)
    answer = ask()
    passkeys.verify("s1", "grant_approve", "g1", answer, elevated=False)
    with pytest.raises(PermissionError, match="does not match"):
        passkeys.verify("s1", "grant_approve", "g1", answer, elevated=False)
    login = passkeys.login_options(ORIGIN)
    with pytest.raises(PermissionError, match="does not match"):
        passkeys.verify("s1", "grant_approve", "g1", phone.get(login), elevated=False)


def test_cbor_decoder_limits():
    assert cbor_decode(cbor({1: [b"x", -7, "a", True]})) == {1: [b"x", -7, "a", True]}
    for bad in (b"", b"\x5f", b"\x9f", b"\x42a", cbor(1) + b"\x00", b"\xa1\x80\x01", b"\x81" * 40 + b"\x01"):
        with pytest.raises(ValueError):
            cbor_decode(bad)


async def test_whole_life_over_http(tmp_path):
    app = create_app(tmp_path)
    phone, laptop = SoftAuthenticator(), SoftAuthenticator()
    here = {"Origin": ORIGIN}

    async def add(client, token, authenticator):
        options = await client.post("/api/auth/register/options", headers=here, json={"token": token, "name": "Key"})
        assert options.status_code == 200, options.text
        again = await client.post("/api/auth/register", json={"token": token, "credential": authenticator.create(options.json())})
        assert again.status_code == 200, again.text
        done = await client.post("/api/auth/register/finish", json={
            "token": token, "passkey": authenticator.get(again.json()), "prf": authenticator.prf(again.json())})
        assert done.status_code == 200, done.text
        return {"Authorization": "Bearer " + done.json()["session"]}

    async def enter(client, authenticator):
        options = (await client.post("/api/auth/passkey/options", headers=here)).json()
        return await client.post("/api/auth/passkey/verify", json={"passkey": authenticator.get(options), "prf": authenticator.prf(options)})

    def client_for(app):
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://testserver")

    async with client_for(app) as client:
        assert (await client.get("/api/auth/mode")).json() == {"configured": False, "locked": True, "origins": []}
        assert (await client.get("/api/state")).status_code == 401
        assert (await client.post("/api/auth/passkey/options", headers=here)).status_code == 403
        assert (await client.post("/api/agent-enrollment", json={"name": "A", "reason": "x" * 30})).status_code == 423
        headers = await add(client, app.state.runtime.passkeys.invite()["token"], phone)
        assert (await client.get("/api/state", headers=headers)).json()["passkeys"] == 1
        agent = (await client.post("/api/agents", headers=headers, json={"name": "Agent"})).json()
        token = agent["config"]["bridge"]["mcpServers"]["hilait"]["env"]["HILAIT_AGENT_TOKEN"]
        agent_headers = {"Authorization": "Bearer " + token}
        assert (await client.post("/agent/connections", headers=agent_headers, json={})).json() == []

        assert (await client.post("/api/passkeys/invite", headers=headers, json={})).status_code == 403
        invite = await client.post("/api/passkeys/invite", headers=headers,
                                   json=await confirmed(client, headers, phone, "passkey_add"))
        laptop_headers = await add(client, invite.json()["token"], laptop)
        listed = (await client.get("/api/passkeys", headers=headers)).json()["passkeys"]
        assert len(listed) == 2 and "public_key" not in json.dumps(listed)
        removed = await client.post(f"/api/passkeys/{listed[0]['id']}/delete", headers=laptop_headers,
                                    json=await confirmed(client, laptop_headers, laptop, "passkey_delete", listed[0]["id"]))
        assert removed.status_code == 200, removed.text
        assert (await client.get("/api/state", headers=headers)).status_code == 401  # signed out with its passkey
        assert (await client.get("/api/state", headers=laptop_headers)).status_code == 200

    restarted = create_app(tmp_path)
    async with client_for(restarted) as client:
        assert (await client.get("/health")).json()["status"] == "ready"
        assert (await client.get("/api/auth/mode")).json() == {"configured": True, "locked": True, "origins": [ORIGIN]}
        assert (await client.get("/api/state", headers=laptop_headers)).status_code == 401
        locked = await client.post("/agent/connections", headers=agent_headers, json={})
        assert locked.status_code == 423 and "locked" in locked.json()["error"]
        entered = await enter(client, laptop)
        assert entered.status_code == 200 and entered.json()["unlocked"] is True, entered.text
        session = {"Authorization": "Bearer " + entered.json()["session"]}
        assert (await client.post("/agent/connections", headers=agent_headers, json={})).status_code == 200
        assert (await client.post("/api/auth/logout", headers=session)).json() == {"signed_out": True}
        assert (await client.get("/api/state", headers=session)).status_code == 401
    kinds = [record["kind"] for record in restarted.state.runtime.audit.records()]
    for kind in ("passkey_registered", "agent_created", "passkey_removed", "signed_in", "unlocked"):
        assert kind in kinds
