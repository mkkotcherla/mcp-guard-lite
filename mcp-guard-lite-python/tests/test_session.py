import asyncio
from dataclasses import replace

import pytest

import mcp_guard_lite
from mcp_guard_lite import Config, Context, McpGuardBlockedError, create_mcp_guard

CTX = Context("app", "tenant", "server", "session")


def test_repeat_is_canonical_and_tenant_scoped():
    guard = create_mcp_guard()
    call = {"name": "lookup", "arguments": {"a": 1, "b": 2}}
    guard.inspect_tool_call(call, CTX)
    guard.inspect_tool_call({"name": "lookup", "arguments": {"b": 2, "a": 1}}, CTX)
    with pytest.raises(McpGuardBlockedError) as caught:
        guard.inspect_tool_call(call, CTX)
    assert caught.value.rule_id == "AGENT_LOOP_DETECTED"
    guard.inspect_tool_call(call, replace(CTX, tenant_id="other"))
    guard.inspect_tool_call({"name": "other"}, CTX)
    guard.inspect_tool_call(call, CTX)


def test_rate_window_total_and_reset(monkeypatch):
    now = 0
    monkeypatch.setattr(mcp_guard_lite, "perf_counter_ns", lambda: now)
    guard = create_mcp_guard(Config(max_calls_per_minute=1, max_calls_per_session=2))
    guard.inspect_tool_call({"name": "one"}, CTX)
    with pytest.raises(McpGuardBlockedError) as caught:
        guard.inspect_tool_call({"name": "two"}, CTX)
    assert caught.value.rule_id == "CALL_RATE_LIMIT"
    now = 60_000_000_000
    guard.inspect_tool_call({"name": "two"}, CTX)
    with pytest.raises(McpGuardBlockedError) as caught:
        guard.inspect_tool_call({"name": "three"}, CTX)
    assert caught.value.rule_id == "SESSION_CALL_LIMIT"
    guard.reset_session(CTX)
    guard.inspect_tool_call({"name": "three"}, CTX)


def test_session_capacity_and_expiration(monkeypatch):
    now = 0
    monkeypatch.setattr(mcp_guard_lite, "perf_counter_ns", lambda: now)
    guard = create_mcp_guard(Config(max_active_sessions=1, session_idle_ms=100))
    guard.inspect_tool_call({"name": "one"}, CTX)
    other = replace(CTX, server_id="other")
    with pytest.raises(McpGuardBlockedError) as caught:
        guard.inspect_tool_call({"name": "one"}, other)
    assert caught.value.rule_id == "SESSION_CAPACITY"
    now = 100_000_000
    guard.inspect_tool_call({"name": "one"}, other)


def test_pending_limit_releases_after_handler_error():
    async def scenario():
        guard = create_mcp_guard(Config(max_pending_requests=1))
        started = asyncio.Event()
        release = asyncio.Event()

        async def handler(hold, context):
            if hold:
                started.set()
                await release.wait()
                raise RuntimeError("handler failed")
            return 1

        wrapped = guard.wrap_tool_handler("lookup", handler)
        first = asyncio.create_task(wrapped(True, CTX))
        await started.wait()
        with pytest.raises(McpGuardBlockedError) as caught:
            await wrapped(False, CTX)
        assert caught.value.rule_id == "PENDING_CALL_LIMIT"
        release.set()
        with pytest.raises(RuntimeError, match="handler failed"):
            await first
        assert await wrapped(False, CTX) == 1

    asyncio.run(scenario())
