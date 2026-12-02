import asyncio

import pytest

from mcp_guard_lite import Config, Context, McpGuardBlockedError, canonical_json, compile_policy, create_mcp_guard

CTX = Context("app", "tenant", "server", "session")


@pytest.mark.parametrize("value", [[0] * 4097, {1: "invalid"}, {"\ud800": 1}, object(), float("inf")])
def test_rejects_unsupported_json(value):
    with pytest.raises(ValueError):
        canonical_json(value)


def test_canonical_bounds():
    nested = []
    for _ in range(34):
        nested = [nested]
    with pytest.raises(ValueError):
        canonical_json(nested)
    with pytest.raises(ValueError):
        canonical_json(None, 0)
    with pytest.raises(OverflowError):
        canonical_json("é", 3)


@pytest.mark.parametrize("options", [
    {"max_request_bytes": 0}, {"approval_timeout_ms": 0}, {"mode": "invalid"},
    {"on_audit": False}, {"denied_tools": ("",)}, {"allowed_root_dirs": ("relative",)},
])
def test_invalid_guard_config(options):
    with pytest.raises(ValueError):
        create_mcp_guard(Config(**options))


@pytest.mark.parametrize("tools, rule", [
    ({}, "INVALID_JSON"), ([None], "INVALID_JSON"),
    ([{"name": "lookup", "inputSchema": []}], "INVALID_JSON"),
    ([{"name": "blocked", "inputSchema": {}}], "TOOL_DENIED"),
])
def test_list_errors_and_audit_metadata(tools, rule):
    events = []
    guard = create_mcp_guard(Config(denied_tools=("blocked",), on_audit=events.append))
    with pytest.raises(McpGuardBlockedError) as caught:
        guard.inspect_tools_list(tools, CTX)
    assert caught.value.rule_id == rule
    assert events[0]["violations"] == [{"ruleId": rule}]


def test_policy_redaction_and_shadow_audit():
    events = []
    policy = {
        "schemaVersion": 1, "id": "test", "version": "1", "defaultAction": "allow",
        "rules": [{"id": "redact", "action": "redact", "severity": "high",
                   "match": {"phase": "TOOL_RESULT", "toolName": "private"}}],
    }
    guard = create_mcp_guard(Config(policy=policy, mode="SHADOW_AUDIT", on_audit=events.append))
    tool = {"name": "lookup", "description": "<IMPORTANT>", "inputSchema": {}}
    assert guard.inspect_tools_list([tool], CTX) == [tool]
    assert events[-1]["hypotheticalDecision"] == "BLOCK"
    assert asyncio.run(guard.ainspect_tool_result("private", {"field": "sample"}, CTX)) == {
        "content": [{"type": "text", "text": "[REDACTED_BY_POLICY]"}],
    }
    assert events[-1]["decision"] == "SANITIZE"
    guard.dispose()
    with pytest.raises(ValueError, match="trusted context"):
        guard.inspect_tool_call({"name": "lookup"}, Context("", "tenant", "server", "session"))
    with pytest.raises(McpGuardBlockedError) as caught:
        guard.inspect_tool_call({"name": "lookup", "arguments": object()}, CTX)
    assert caught.value.rule_id == "INVALID_JSON"


@pytest.mark.parametrize("override", [
    {"match": {"phase": "unknown"}}, {"match": {"tenantId": ""}},
    {"exclude": False}, {"exclude": [{}]},
])
def test_policy_selector_validation(override):
    policy = {
        "schemaVersion": 1, "id": "test", "version": "1", "defaultAction": "deny",
        "rules": [{"id": "audit", "severity": "info", "action": "audit"} | override],
    }
    with pytest.raises(ValueError):
        compile_policy(policy)


def test_non_json_policy_and_default_deny():
    with pytest.raises(ValueError):
        compile_policy(object())
    policy = compile_policy({
        "schemaVersion": 1, "id": "test", "version": "1", "defaultAction": "deny",
        "rules": [{"id": "audit", "severity": "info", "action": "audit"}],
    })
    assert policy.evaluate({
        "applicationId": "app", "tenantId": "tenant", "serverId": "server", "toolName": "lookup", "phase": "TOOL_CALL",
    }).action == "deny"


@pytest.mark.parametrize("host", ["169.254.169.254", "localhost:9000", "localhost:99999", "0x7f000001"])
def test_network_arguments_fail_closed(host):
    with pytest.raises(McpGuardBlockedError) as caught:
        create_mcp_guard().inspect_tool_call({"name": "lookup", "arguments": {"host": host}}, CTX)
    assert caught.value.rule_id == "NETWORK_DENIED"
