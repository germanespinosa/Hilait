"""Pending access requests: agents learn the idle timeout, and stale requests expire on their own."""
import asyncio
from datetime import datetime, timedelta, timezone

from hilait.server import create_app, run_agent_tool

PURPOSE = "Check the saved machine's state and report what is available, without changing files, services, settings, or other resources."


async def test_access_results_tell_agents_the_idle_timeout(tmp_path, activate_otp):
    runtime = create_app(tmp_path).state.runtime
    activate_otp(runtime)
    runtime.store.save_profiles([{"id": "box", "name": "Box", "host": "localhost", "username": "ada",
                                  "agent_idle_timeout_minutes": 25}])
    agent, _ = runtime.store.create_agent("Agent")
    requested = await run_agent_tool(runtime, agent, "request_access", {"connection": "box", "purpose": PURPOSE})
    assert requested["state"] == "Pending" and requested["idleTimeoutMinutes"] == 25
    status = await run_agent_tool(runtime, agent, "access_status", {"access": requested["access"]})
    assert status["idleTimeoutMinutes"] == 25 and "NO SHENANIGANS" in status["warning"]


async def test_stale_pending_requests_expire_without_being_touched(tmp_path, activate_otp):
    runtime = create_app(tmp_path).state.runtime
    activate_otp(runtime)
    runtime.store.save_profiles([{"id": "box", "name": "Box", "host": "localhost", "username": "ada"}])
    agent, _ = runtime.store.create_agent("Agent")
    queue = asyncio.Queue()
    runtime.agents.notifications.add(queue)
    fresh = await runtime.agents.request(agent, "box", PURPOSE)
    stale = await runtime.agents.request(agent, "box", PURPOSE)
    stale.requested_utc = (datetime.now(timezone.utc) - timedelta(minutes=11)).isoformat()
    runtime.agents.expire_pending()
    assert stale.state == "Expired" and fresh.state == "Pending"
    events = [queue.get_nowait() for _ in range(queue.qsize())]
    assert any(e.get("type") == "access" and e["grant"]["access"] == stale.id and e["grant"]["state"] == "Expired"
               for e in events)
