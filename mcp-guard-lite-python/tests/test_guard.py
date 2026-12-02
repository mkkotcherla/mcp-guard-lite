import asyncio
import json
from dataclasses import replace
from pathlib import Path

import pytest

from mcp_guard_lite import Config, Context, McpGuardBlockedError, canonical_json, create_mcp_guard, hash_tool_schema

VECTORS = json.loads((Path(__file__).resolve().parents[2] / "shared-vectors" / "mcp-vectors.json").read_text())
CONTEXT = Context("app", "tenant", "server", "session")


def test_canonical():
    for vector in VECTORS["canonical"]:
        assert canonical_json(vector["value"]) == vector["expected"]
    for value in VECTORS["unsupported"]:
        with pytest.raises(ValueError):
            canonical_json(value)


def test_calls():
    guard = create_mcp_guard(Config(denied_tools=("restricted",)))
    for vector in VECTORS["calls"]:
        if vector["rule"]:
            with pytest.raises(McpGuardBlockedError) as caught:
                guard.inspect_tool_call(vector["value"], CONTEXT)
            assert caught.value.rule_id == vector["rule"]
        else:
            assert guard.inspect_tool_call(vector["value"], CONTEXT) is vector["value"]


def test_pins():
    guard = create_mcp_guard()
    schemas = VECTORS["schemas"]
    assert hash_tool_schema(schemas["initial"]) == schemas["fingerprint"]
    guard.inspect_tools_list([schemas["initial"]], CONTEXT)
    with pytest.raises(McpGuardBlockedError) as caught:
        guard.inspect_tools_list([schemas["mutated"]], CONTEXT)
    assert caught.value.rule_id == "TOOL_SCHEMA_MUTATED"
    with pytest.raises(McpGuardBlockedError) as caught:
        guard.inspect_tool_call({"name": schemas["initial"]["name"]}, CONTEXT)
    assert caught.value.rule_id == "TOOL_SCHEMA_MUTATED"
    guard.inspect_tools_list([schemas["mutated"]], replace(CONTEXT, tenant_id="other"))
    guard.reset_session(CONTEXT)
    guard.inspect_tools_list([schemas["mutated"]], CONTEXT)


def test_wrapper():
    guard = create_mcp_guard(Config(max_result_bytes=4, denied_tools=("restricted",)))
    invocations = []

    async def handler(args, ctx):
        invocations.append(args)
        return "large"

    with pytest.raises(McpGuardBlockedError) as caught:
        asyncio.run(guard.wrap_tool_handler("restricted", handler)({}, CONTEXT))
    assert caught.value.rule_id == "TOOL_DENIED"
    assert invocations == []
    with pytest.raises(McpGuardBlockedError) as caught:
        asyncio.run(guard.wrap_tool_handler("lookup", handler)({}, CONTEXT))
    assert caught.value.rule_id == "PAYLOAD_LIMIT"
    assert invocations == [{}]
