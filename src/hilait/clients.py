"""Ready-to-paste setups that connect agent clients to the hosted MCP endpoint."""

from __future__ import annotations

import json


def client_setups(url: str, token: str) -> list[dict]:
    """One entry per client, in the order the Connect dialog shows them.

    `hint` says where the text goes, `text` is what to copy and `check`, where the client has one, is a
    command that connects and reports the result. The token is hexadecimal, so it needs no quoting in any of these formats.
    """
    bearer = f"Bearer {token}"

    def document(root: str, **server) -> str:
        return json.dumps({root: {"hilait": server}}, indent=2)

    headers = {"Authorization": bearer}
    merge = "If the file already has servers, add only the “hilait” entry to them."
    return [
        {"id": "claude-code", "name": "Claude Code", "kind": "command",
         "hint": "Run this once on the computer where Claude Code runs (PowerShell, Terminal, or any shell).",
         "text": f'claude mcp add --scope user --transport http hilait {url} --header "Authorization: {bearer}"',
         "check": "claude mcp list"},
        {"id": "codex", "name": "Codex", "kind": "config", "file": "~/.codex/config.toml",
         "hint": "Add this at the end of the file, then restart Codex and type /mcp to see it connected. "
                 "The Codex app, CLI and IDE extension share this file.",
         "text": f'[mcp_servers.hilait]\nurl = "{url}"\nhttp_headers = {{ "Authorization" = "{bearer}" }}'},
        {"id": "antigravity", "name": "Antigravity", "kind": "config", "file": "~/.gemini/config/mcp_config.json",
         "hint": "In the IDE, open it from the agent panel: … → MCP Servers → Manage MCP Servers → View raw config. "
                 + merge,
         "text": document("mcpServers", serverUrl=url, headers=headers)},
        {"id": "cursor", "name": "Cursor", "kind": "config", "file": "~/.cursor/mcp.json",
         "hint": merge,
         "text": document("mcpServers", url=url, headers=headers)},
        {"id": "openclaw", "name": "OpenClaw", "kind": "command",
         "hint": "Run this once on the computer where OpenClaw runs. It connects to Hilait before saving.",
         "text": f'openclaw mcp add hilait --url {url} --transport streamable-http --header "Authorization={bearer}"',
         "check": "openclaw mcp probe hilait"},
        {"id": "hermes", "name": "Hermes", "kind": "config", "file": "~/.hermes/config.yaml",
         "hint": "If the file already has mcp_servers, add only the hilait block under it. Then restart Hermes.",
         "text": f'mcp_servers:\n  hilait:\n    url: "{url}"\n    headers:\n      Authorization: "{bearer}"',
         "check": "hermes mcp test hilait"},
        {"id": "gemini", "name": "Gemini CLI", "kind": "command",
         "hint": "Run this once on the computer where Gemini CLI runs. Gemini turns MCP servers off in folders you have not trusted.",
         "text": f'gemini mcp add --scope user --transport http hilait {url} --header "Authorization: {bearer}"',
         "check": "gemini mcp list"},
        {"id": "copilot", "name": "VS Code & Copilot", "kind": "config", "file": "~/.copilot/mcp-config.json",
         "hint": "GitHub Copilot in VS Code and Copilot CLI share this file. " + merge,
         "text": document("mcpServers", type="http", url=url, headers=headers, tools=["*"])},
        {"id": "other", "name": "Other", "kind": "config",
         "hint": "For any other client that supports Streamable HTTP and custom headers, such as a project .mcp.json file. "
                 "Key names differ between clients: check yours for the server address and headers.",
         "text": document("mcpServers", type="http", url=url, headers=headers)},
    ]
