import json
from dataclasses import replace
from pathlib import Path

import pytest

from mcp_guard_lite import Config, Context, McpGuardBlockedError, compile_policy, create_mcp_guard

VECTORS = json.loads((Path(__file__).resolve().parents[2] / "shared-vectors" / "policy-vectors.json").read_text())
CTX = Context("app", "tenant", "server", "session")


def test_portable_decisions_and_fingerprints():
    policy = compile_policy(VECTORS["policy"])
    assert policy.fingerprint == VECTORS["fingerprint"]
    for overrides, action, rule_id, mandatory in VECTORS["cases"]:
        target = dict(applicationId="app", tenantId="tenant", serverId="server", phase="TOOL_CALL", toolName="lookup")
        decision = policy.evaluate(target | overrides)
        assert (decision.action, decision.rule_id, decision.mandatory) == (action, rule_id, mandatory)
        assert decision.policy_fingerprint == VECTORS["fingerprint"]


def test_invalid_documents():
    for override in VECTORS["invalidOverrides"]:
        with pytest.raises(ValueError):
            compile_policy(VECTORS["policy"] | override)


def test_enforcement_across_inspection_phases():
    guard = create_mcp_guard(Config(policy=VECTORS["policy"], denied_tools=("restricted",)))
    lookup = {"name": "lookup", "inputSchema": {}}
    restricted = replace(CTX, tenant_id="restricted")
    assert guard.inspect_tools_list([lookup], CTX) == [lookup]
    for inspect in (
        lambda: guard.inspect_tools_list([lookup], restricted),
        lambda: guard.inspect_tool_call(lookup, restricted),
        lambda: guard.inspect_tool_result("lookup", {}, restricted),
    ):
        with pytest.raises(McpGuardBlockedError) as caught:
            inspect()
        assert caught.value.rule_id == "POLICY_DENIED"
        assert caught.value.policy_rule_id == "lookup-blocked"
    with pytest.raises(McpGuardBlockedError) as caught:
        guard.inspect_tool_call({"name": "restricted"}, replace(CTX, tenant_id="exception"))
    assert caught.value.rule_id == "TOOL_DENIED"
    with pytest.raises(McpGuardBlockedError) as caught:
        guard.inspect_tool_call({"name": "export"}, CTX)
    assert caught.value.rule_id == "POLICY_ACTION_UNAVAILABLE"
    assert caught.value.policy_rule_id == "approval"
