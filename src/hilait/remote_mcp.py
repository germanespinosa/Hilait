"""Hilait's own MCP endpoint (Streamable HTTP at /mcp).

Agents can connect straight to the web server instead of installing the local
`hilait mcp` bridge, for example:

    claude mcp add --transport http hilait https://hilait.example.com/mcp \\
        --header "Authorization: Bearer <agent token>"

A request with a registered agent token gets the machine tools, which run
in-process for that agent through the same code path as /agent/{tool}. A
request without any token gets a separate server whose only two tools ask the
owner for one. A wrong or revoked token is always refused.
The endpoint is stateless: no MCP session outlives the request.
"""

from __future__ import annotations

import contextvars
import json
import uuid
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Awaitable, Callable

from mcp.server.mcpserver import MCPServer
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from mcp.server.mcpserver.exceptions import ToolError
from starlette.requests import Request
from starlette.types import Receive, Scope, Send

from .agents import AGENT_WARNING
from .clients import client_setups
from .mcp_server import CODE_INSTRUCTION, register_agent_tools

_current_request: contextvars.ContextVar[Request | None] = contextvars.ContextVar("hilait_remote_request", default=None)
_current_agent: contextvars.ContextVar[dict | None] = contextvars.ContextVar("hilait_remote_agent", default=None)

INSTRUCTIONS = AGENT_WARNING + (
    " This is Hilait's hosted MCP endpoint: your agent token is sent with every request, "
    "so there is no request_agent_token tool here. If your token stops working, connect to the same address "
    "without a token to request a new one."
)
ENROLL_INSTRUCTIONS = (
    "This connection has no agent token yet, so it can only ask for one. Call request_agent_token, tell your user the "
    "six-digit code it returns, and call agent_token_status. Once your user approves, add the token to this MCP "
    "server's configuration and reconnect to get the machine tools."
)
TOKEN_INSTRUCTION = (
    "Save the token in your own MCP configuration now, as the Authorization header for this server: use the entry of "
    "`setups` for the client you run in, replacing <token>. Replace the existing entry that has no token (with a "
    "command, remove that entry first). Then reconnect, or ask your user to restart you, to get the machine tools. "
    "The token works like a password: do not repeat it to your user, and store it nowhere else."
)


class RemoteMCP:
    """ASGI app: authenticate the agent token, then hand the request to the MCP transport."""

    def __init__(self, identify: Callable[[str], dict],
                 run_tool: Callable[[dict, str, dict], Awaitable[Any]]) -> None:
        self.identify = identify
        mcp = MCPServer("Hilait", instructions=INSTRUCTIONS)

        async def call(tool: str, payload: dict) -> Any:
            agent = _current_agent.get()
            if agent is None:  # pragma: no cover - the ASGI wrapper always sets it
                raise PermissionError("Registered agent token required.")
            return await run_tool(agent, tool, payload)

        register_agent_tools(mcp, call)
        self.mcp = mcp
        self.manager = _manager(mcp)
        self.enrollment = MCPServer("Hilait", instructions=ENROLL_INSTRUCTIONS)
        self.enrollment_manager = _manager(self.enrollment)

    def enroll(self, start: Callable[[str, str, Request], Awaitable[dict]], status: Callable[..., Awaitable[dict]],
               public_url: Callable[[Request], str]) -> None:
        """Register the two tools offered without a token."""
        @self.enrollment.tool(description="Ask the owner of this Hilait server for an agent token. Give your name (which AI client you are, and where you run) and why you need access (20–1000 characters). It returns a six-digit code: tell it to your user, who types it into Hilait to approve you. Keep id and claim for agent_token_status, and never show the claim. No machine access is granted automatically.")
        async def request_agent_token(name: str, reason: str) -> dict:
            try:
                result = await start(name, reason, _current_request.get())
            except (ValueError, PermissionError) as exc:
                raise ToolError(str(exc)) from exc
            return {**result, "instruction": CODE_INSTRUCTION}

        @self.enrollment.tool(description="Check your token request with the id and claim from request_agent_token; waits up to 20 seconds for a decision. Once your user approves, it returns the token and how to save it.")
        async def agent_token_status(id: str, claim: str) -> dict:
            try:
                result = await status(str(uuid.UUID(id)), claim, wait=True)
            except KeyError as exc:
                raise ToolError("Token request not found. Check the id and claim, or ask again.") from exc
            except (ValueError, PermissionError) as exc:
                raise ToolError(str(exc)) from exc
            if result["state"] == "Approved":
                url = public_url(_current_request.get()) + "/mcp"
                setups = {client["name"]: {key: client[key] for key in ("file", "hint", "text") if key in client}
                          for client in client_setups(url, "<token>")}
                return {**result, "instruction": TOKEN_INSTRUCTION, "setups": setups}
            if result["state"] == "Pending":
                return {**result, "instruction": "Your user has not approved yet. Make sure they have the six-digit code, then check again."}
            return {**result, "instruction": "No token was granted. Ask your user before requesting again."}

    @asynccontextmanager
    async def lifespan(self) -> AsyncIterator[None]:
        async with self.manager.run(), self.enrollment_manager.run():
            yield

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        headers = dict(scope.get("headers") or [])
        authorization = headers.get(b"authorization", b"").decode("latin-1")
        if not authorization:
            request = _current_request.set(Request(scope))
            try:
                await self.enrollment_manager.handle_request(scope, receive, send)
            finally:
                _current_request.reset(request)
            return
        if not authorization.startswith("Bearer ") or len(authorization) < 12:
            await _deny(send, 401, "Registered agent token required: send 'Authorization: Bearer <agent token>'.")
            return
        try:
            agent = self.identify(authorization[7:].strip())
        except KeyError:
            await _deny(send, 401, "Agent token is invalid or revoked.")
            return
        token = _current_agent.set(agent)
        try:
            await self.manager.handle_request(scope, receive, send)
        finally:
            _current_agent.reset(token)


def _manager(mcp: MCPServer) -> StreamableHTTPSessionManager:
    # DNS-rebinding protection is unnecessary: the machine tools need a secret bearer token, which a rebinding
    # page cannot know, and without one a page can only do what anyone reaching the server can: ask for a token.
    return StreamableHTTPSessionManager(
        app=mcp._lowlevel_server, stateless=True, json_response=True,
        security_settings=TransportSecuritySettings(enable_dns_rebinding_protection=False))


async def _deny(send: Send, status: int, message: str) -> None:
    body = json.dumps({"error": message}).encode()
    await send({"type": "http.response.start", "status": status, "headers": [
        (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
        (b"www-authenticate", b'Bearer realm="Hilait"'), (b"cache-control", b"no-store")]})
    await send({"type": "http.response.body", "body": body})
