import asyncio
import json

import pytest

from mcp_guard_lite import CallCheck, Config, Context, McpGuardBlockedError, create_mcp_guard

CTX = Context("app", "tenant", "server", "session")
CALL = {"name": "lookup", "arguments": {"value": "synthetic"}}


def assert_block(operation, rule):
    with pytest.raises(McpGuardBlockedError) as caught:
        operation()
    assert caught.value.rule_id == rule
    return caught.value


def test_scoped_sync_check_and_private_audit():
    events = []

    def reject(request):
        assert json.loads(request["callJson"]) == CALL
        return False

    guard = create_mcp_guard(Config(call_checks=(CallCheck("company_rule", reject, ("look*",)),), on_audit=events.append))
    error = assert_block(lambda: guard.inspect_tool_call(CALL, CTX), "CUSTOM_RULE_DENIED")
    assert error.policy_rule_id == "company_rule"
    assert "synthetic" not in json.dumps(events)
    guard.inspect_tool_call({"name": "other"}, CTX)
    with pytest.raises(ValueError):
        create_mcp_guard(Config(call_checks=(CallCheck("!", reject),)))


def test_async_checks_and_mandatory_timeout():
    async def wait(request):
        await asyncio.Event().wait()
        return True

    async def allow(request):
        return True

    async def handler(args, ctx):
        return "ok"

    check = CallCheck("dns", wait, asynchronous=True)
    guard = create_mcp_guard(Config(dns_check=check, fail_mode="FAIL_OPEN", rule_timeout_ms=15))
    assert_block(lambda: guard.inspect_tool_call(CALL, CTX), "CUSTOM_RULE_ASYNC_REQUIRED")
    assert_block(lambda: asyncio.run(guard.ainspect_tool_call(CALL, CTX)), "CUSTOM_RULE_TIMEOUT")
    allowed = create_mcp_guard(Config(final_destination_check=CallCheck("destination", allow, asynchronous=True)))
    assert asyncio.run(allowed.wrap_tool_handler("lookup", handler)({}, CTX)) == "ok"


def test_optional_failed_hook_and_mutation():
    def fail(request):
        raise RuntimeError("private error")

    check = CallCheck("optional", fail, mandatory=False)
    closed = create_mcp_guard(Config(call_checks=(check,)))
    opened = create_mcp_guard(Config(call_checks=(check,), fail_mode="FAIL_OPEN"))
    assert_block(lambda: closed.inspect_tool_call(CALL, CTX), "CUSTOM_RULE_FAILED")
    opened.inspect_tool_call(CALL, CTX)
    mutable = {"name": "lookup", "arguments": {"value": "one"}}

    async def mutate(request):
        mutable["arguments"]["value"] = "two"
        return True

    guard = create_mcp_guard(Config(filesystem_check=CallCheck("path", mutate, asynchronous=True)))
    assert_block(lambda: asyncio.run(guard.ainspect_tool_call(mutable, CTX)), "CUSTOM_RULE_FAILED")


def test_rejects_mutation_during_audit_before_dispatch():
    args = {"value": "one"}

    def audit(event):
        if event["phase"] == "TOOL_CALL":
            args["value"] = "two"

    async def handler(arguments, ctx):
        raise AssertionError("handler ran")

    guard = create_mcp_guard(Config(call_checks=(CallCheck("check", lambda _: True),), on_audit=audit))
    wrapped = guard.wrap_tool_handler("lookup", handler)
    assert_block(lambda: asyncio.run(wrapped(args, CTX)), "CUSTOM_RULE_FAILED")


def test_async_rejection_and_optional_callback_failure():
    async def reject(request):
        return False

    async def fail(request):
        raise RuntimeError("private error")

    denied = create_mcp_guard(Config(call_checks=(CallCheck("deny", reject, asynchronous=True),)))
    assert_block(lambda: asyncio.run(denied.ainspect_tool_call(CALL, CTX)), "CUSTOM_RULE_DENIED")
    opened = create_mcp_guard(Config(
        call_checks=(CallCheck("check", fail, mandatory=False, asynchronous=True),), fail_mode="FAIL_OPEN",
    ))
    assert asyncio.run(opened.ainspect_tool_call(CALL, CTX)) is CALL


def test_call_check_configuration_and_invalid_async_protocol():
    with pytest.raises(ValueError):
        create_mcp_guard(Config(rule_timeout_ms=0))
    check = CallCheck("check", lambda _: True)
    with pytest.raises(ValueError):
        create_mcp_guard(Config(call_checks=(check, check)))
    bad = create_mcp_guard(Config(call_checks=(CallCheck("check", lambda _: True, asynchronous=True),)))
    assert_block(lambda: asyncio.run(bad.ainspect_tool_call(CALL, CTX)), "CUSTOM_RULE_FAILED")
