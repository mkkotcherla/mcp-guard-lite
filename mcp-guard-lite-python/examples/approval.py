"""Run with PYTHONPATH=src python examples/approval.py from the package directory."""

import asyncio
import json

from mcp_guard_lite import ApprovalRequest, Config, Context, McpGuardBlockedError, create_mcp_guard


async def approve(request: ApprovalRequest) -> bool:
    answer = await asyncio.to_thread(input, f"Approve {request['toolName']}? [y/N] ")
    return answer.strip().lower() == "y"


async def mock_export(arguments, context):
    return {"content": [{"type": "text", "text": "Synthetic export complete"}]}


async def main():
    guard = create_mcp_guard(Config(
        policy={
            "schemaVersion": 1, "id": "example", "version": "1", "defaultAction": "allow",
            "rules": [{"id": "review", "action": "approval", "severity": "high", "mandatory": True,
                       "match": {"toolName": "mock_export", "phase": "TOOL_CALL"}}],
        },
        on_approval_required=approve,
        on_audit=lambda event: print(json.dumps(event)),
    ))
    wrapped = guard.wrap_tool_handler("mock_export", mock_export)
    try:
        print(await wrapped({"category": "demo"}, Context("demo", "local", "mock", "demo-session")))
    except McpGuardBlockedError as error:
        print(error.rule_id)


if __name__ == "__main__":
    asyncio.run(main())
