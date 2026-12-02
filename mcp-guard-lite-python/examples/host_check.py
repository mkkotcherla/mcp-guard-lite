"""Run with PYTHONPATH=src python examples/host_check.py."""

import asyncio

from mcp_guard_lite import CallCheck, CallCheckRequest, Config, Context, create_mcp_guard, parse_guard_json


async def destination_check(request: CallCheckRequest) -> bool:
    call = parse_guard_json(request["callJson"])
    if not isinstance(call, dict):
        return False
    arguments = call.get("arguments")
    return isinstance(arguments, dict) and arguments.get("destination") == "https://example.com/demo"


async def mock_fetch(arguments, ctx):
    return {"content": [{"type": "text", "text": "Mock result"}]}


async def main():
    guard = create_mcp_guard(Config(final_destination_check=CallCheck(
        "demo-destination", destination_check, tools=("mock_fetch",), asynchronous=True,
    )))
    ctx = Context("demo", "local", "mock", "demo-session")
    print(await guard.wrap_tool_handler("mock_fetch", mock_fetch)({"destination": "https://example.com/demo"}, ctx))


if __name__ == "__main__":
    asyncio.run(main())
