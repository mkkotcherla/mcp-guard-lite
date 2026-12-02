import json

import pytest

from mcp_guard_lite import AuditEvent, Config, Context, McpGuardBlockedError, create_mcp_guard

CTX = Context("app", "tenant", "server", "session")
POLICY = {
    "schemaVersion": 1, "id": "test", "version": "1", "defaultAction": "allow",
    "rules": [{"id": "log", "action": "audit", "severity": "info"}],
}


def test_events_contain_only_audit_metadata():
    events: list[AuditEvent] = []
    guard = create_mcp_guard(Config(policy=POLICY, denied_tools=("restricted",), on_audit=events.append))
    sample = "synthetic-private-value"
    guard.inspect_tools_list([{"name": "lookup", "description": sample, "inputSchema": {}}], CTX)
    with pytest.raises(McpGuardBlockedError):
        guard.inspect_tool_call({"name": "restricted", "arguments": {"value": sample}}, CTX)
    guard.inspect_tool_result(sample, {"value": sample}, CTX)
    assert [(event["phase"], event["decision"], event["violations"]) for event in events] == [
        ("TOOLS_LIST", "ALLOW", []),
        ("TOOL_CALL", "BLOCK", [{"ruleId": "TOOL_DENIED"}]),
        ("TOOL_RESULT", "ALLOW", []),
    ]
    assert len({event["auditId"] for event in events}) == 3
    assert sample not in json.dumps(events)


def test_audit_requires_a_working_hook():
    def fail(event: AuditEvent) -> None:
        raise RuntimeError("private hook error")

    missing = create_mcp_guard(Config(policy=POLICY))
    failed = create_mcp_guard(Config(policy=POLICY, denied_tools=("restricted",), on_audit=fail))
    for guard, name, rule in (
        (missing, "lookup", "POLICY_ACTION_UNAVAILABLE"),
        (failed, "lookup", "AUDIT_FAILED"),
        (failed, "restricted", "TOOL_DENIED"),
    ):
        with pytest.raises(McpGuardBlockedError) as caught:
            guard.inspect_tool_call({"name": name}, CTX)
        assert caught.value.rule_id == rule
        assert "private hook error" not in str(caught.value)


def test_audit_limit_is_checked_before_delivery():
    events: list[AuditEvent] = []
    guard = create_mcp_guard(Config(max_audit_event_bytes=32, on_audit=events.append))
    with pytest.raises(McpGuardBlockedError) as caught:
        guard.inspect_tool_call({"name": "lookup"}, CTX)
    assert caught.value.rule_id == "AUDIT_FAILED"
    assert events == []


def test_fail_open_is_limited_to_audit_delivery():
    def fail(event: AuditEvent) -> None:
        raise RuntimeError("sink unavailable")

    guard = create_mcp_guard(Config(fail_mode="FAIL_OPEN", denied_tools=("restricted",), on_audit=fail))
    guard.inspect_tool_call({"name": "lookup"}, CTX)
    with pytest.raises(McpGuardBlockedError) as caught:
        guard.inspect_tool_call({"name": "restricted"}, CTX)
    assert caught.value.rule_id == "TOOL_DENIED"
