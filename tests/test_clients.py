"""The setups in the Connect dialog parse as the format each client reads."""

import json
import shlex
import tomllib

from hilait.clients import client_setups

URL, TOKEN = "https://hilait.example.com/mcp", "ab" * 32
BEARER = f"Bearer {TOKEN}"
CLIENTS = {client["id"]: client for client in client_setups(URL, TOKEN)}


def test_every_setup_carries_the_address_and_token():
    assert len(CLIENTS) == len(client_setups(URL, TOKEN))
    for client in CLIENTS.values():
        assert client["name"] and client["hint"] and client["kind"] in {"command", "config"}
        assert client["text"].count(URL) == 1 and client["text"].count(BEARER) == 1


def test_commands():
    # Only double quotes, on one line, so PowerShell, cmd and POSIX shells read them the same way.
    for client in CLIENTS.values():
        if client["kind"] == "command":
            assert not set(client["text"]) & set("'\\\n$`")
    for client, program in (("claude-code", "claude"), ("gemini", "gemini")):
        assert shlex.split(CLIENTS[client]["text"]) == [
            program, "mcp", "add", "--scope", "user", "--transport", "http", "hilait", URL,
            "--header", f"Authorization: {BEARER}"]
    # OpenClaw takes headers as key=value.
    assert shlex.split(CLIENTS["openclaw"]["text"]) == [
        "openclaw", "mcp", "add", "hilait", "--url", URL, "--transport", "streamable-http",
        "--header", f"Authorization={BEARER}"]


def test_configuration_files():
    headers = {"Authorization": BEARER}
    assert tomllib.loads(CLIENTS["codex"]["text"]) == {"mcp_servers": {"hilait": {"url": URL, "http_headers": headers}}}

    def server(client):
        return json.loads(CLIENTS[client]["text"])["mcpServers"]["hilait"]
    assert server("antigravity") == {"serverUrl": URL, "headers": headers}
    assert server("cursor") == {"url": URL, "headers": headers}
    assert server("copilot") == {"type": "http", "url": URL, "headers": headers, "tools": ["*"]}
    assert server("other") == {"type": "http", "url": URL, "headers": headers}
    assert CLIENTS["hermes"]["text"].splitlines() == [
        "mcp_servers:", "  hilait:", f'    url: "{URL}"', "    headers:", f'      Authorization: "{BEARER}"']
