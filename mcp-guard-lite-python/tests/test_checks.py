import asyncio
import json
from pathlib import Path

import pytest

from mcp_guard_lite import Config, Context, McpGuardBlockedError, create_mcp_guard

VECTORS = json.loads((Path(__file__).resolve().parents[2] / "shared-vectors" / "check-vectors.json").read_text())
CTX = Context("app", "tenant", "server", "session")
APPROVAL_POLICY = {
    "schemaVersion": 1, "id": "test", "version": "1", "defaultAction": "allow",
    "rules": [{"id": "review", "action": "approval", "severity": "high",
               "match": {"phase": "TOOL_CALL"}, "mandatory": True}],
}


def verify(operation, rule):
    if rule is None:
        return operation()
    with pytest.raises(McpGuardBlockedError) as caught:
        operation()
    assert caught.value.rule_id == rule


def test_shared_arguments_and_tool_findings():
    for vector in VECTORS["calls"]:
        guard = create_mcp_guard()
        verify(lambda: guard.inspect_tool_call({"name": "lookup", "arguments": vector["arguments"]}, CTX), vector["rule"])
    for vector in VECTORS["tools"]:
        guard = create_mcp_guard()
        tool = {"name": vector["name"], "description": vector["description"], "inputSchema": {}}
        verify(lambda: guard.inspect_tools_list([tool], CTX), vector["rule"])


def test_shared_result_modes():
    for vector in VECTORS["results"]:
        result = vector["result"]
        verify(lambda: create_mcp_guard().inspect_tool_result("lookup", result, CTX), vector["rule"])
        replacement = vector["replacement"]
        expected = {"content": [{"type": "text", "text": replacement}]} if replacement else result
        assert create_mcp_guard(Config(mode="SANITIZE")).inspect_tool_result("lookup", result, CTX) == expected
        events = []
        shadow = create_mcp_guard(Config(mode="SHADOW_AUDIT", on_audit=events.append))
        assert shadow.inspect_tool_result("lookup", result, CTX) is result
        assert events[0].get("hypotheticalDecision") == ("BLOCK" if vector["rule"] else None)


def test_approval_is_single_invocation_and_bound_to_arguments():
    call = {"name": "lookup", "arguments": {"value": "original"}}
    approvals = 0

    async def hook(request):
        nonlocal approvals
        assert request["toolName"] == "lookup"
        assert request["serverId"] == "server"
        assert request["policyVersion"] == "1"
        assert "original" not in json.dumps(request)
        approvals += 1
        if approvals == 2:
            call["arguments"]["value"] = "changed"
        return True

    guard = create_mcp_guard(Config(policy=APPROVAL_POLICY, on_approval_required=hook))
    assert asyncio.run(guard.ainspect_tool_call(call, CTX)) is call
    verify(lambda: asyncio.run(guard.ainspect_tool_call(call, CTX)), "APPROVAL_DENIED")
    assert approvals == 2


def test_approval_deny_and_timeout():
    async def deny(request):
        return False

    async def wait(request):
        await asyncio.Event().wait()
        return True

    async def handler(args, ctx):
        raise AssertionError("unexpected handler invocation")

    blocked = create_mcp_guard(Config(policy=APPROVAL_POLICY, on_approval_required=deny))
    verify(lambda: asyncio.run(blocked.ainspect_tool_call({"name": "lookup"}, CTX)), "APPROVAL_DENIED")
    timed = create_mcp_guard(Config(policy=APPROVAL_POLICY, on_approval_required=wait, approval_timeout_ms=10))
    verify(lambda: asyncio.run(timed.wrap_tool_handler("lookup", handler)({}, CTX)), "APPROVAL_TIMEOUT")


def test_tool_globs_roots_and_opt_in_scanners():
    guard = create_mcp_guard(Config(
        allowed_tools=("read_*", "db_*", "shell_*"), denied_tools=("read_private*",),
        allowed_root_dirs=("/workspace",), allowed_hosts=("localhost",),
        sql_guard_tools=("db_*",), command_guard_tools=("shell_*",),
    ))
    for name, args, rule in (
        ("read_note", {"path": "/workspace/notes"}, None),
        ("read_note", {"url": "http://localhost:9000/"}, None),
        ("read_private_note", {}, "TOOL_DENIED"),
        ("read_note", {"path": "/other/notes"}, "PATH_DENIED"),
        ("db_read", {"query": "DELETE FROM sample"}, "SQL_RISK"),
        ("shell_read", {"command": "echo first; echo second"}, "COMMAND_RISK"),
    ):
        verify(lambda: guard.inspect_tool_call({"name": name, "arguments": args}, CTX), rule)
    sanitized = create_mcp_guard(Config(mode="SANITIZE")).inspect_tool_result(
        "lookup", {"value": "4111 1111 1111 1111"}, CTX,
    )
    assert sanitized == {"content": [{"type": "text", "text": "[REDACTED_PII]"}]}


def test_span_redaction_framing_and_non_text_fallback():
    original = {
        "content": [
            {"type": "text", "text": "Prefix sk-FAKEsyntheticValue123456789 suffix"},
            {"type": "text", "text": "A benign line"},
        ],
        "structuredContent": {"note": "Card 4111 1111 1111 1111 retained label", "ok": True},
    }
    events = []
    guard = create_mcp_guard(Config(mode="SANITIZE", output_framing="[Tool output]", on_audit=events.append))
    assert guard.inspect_tool_result("lookup", original, CTX) == {
        "content": [
            {"type": "text", "text": "[Tool output]\nPrefix [REDACTED_KEY] suffix"},
            {"type": "text", "text": "[Tool output]\nA benign line"},
        ],
        "structuredContent": {"note": "Card [REDACTED_PII] retained label", "ok": True},
    }
    assert "sk-" in original["content"][0]["text"]
    assert events[0]["decision"] == "SANITIZE"
    assert events[0]["violations"] == [
        {"ruleId": "RESULT_SECRET"}, {"ruleId": "RESULT_PII"}, {"ruleId": "OUTPUT_FRAMED"},
    ]
    unsafe_metadata = {"content": [], "extra": {"sk-FAKEsyntheticValue123456789": "value"}}
    assert guard.inspect_tool_result("lookup", unsafe_metadata, CTX) == {
        "content": [{"type": "text", "text": "[REDACTED_KEY]"}],
    }
    assert guard.inspect_tool_result("lookup", {"content": [{"type": "text", "text": "Benign"}]}, CTX) == {
        "content": [{"type": "text", "text": "[Tool output]\nBenign"}],
    }
