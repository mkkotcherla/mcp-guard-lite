# Integrate mcp-guard-lite

Create one guard per application configuration and reuse it across requests so schema pins and call budgets persist. Construct the application, tenant, server, and session identifiers from trusted host state. Start a new session when the upstream MCP session is replaced.

## Node.js

This example lets an agent call only `lookup_order`. Run the guard at the point where your application normally publishes tools and dispatches calls. Replace the mock handler with your authorized tool implementation.

```js
import { createMcpGuard, McpGuardBlockedError } from 'mcp-guard-lite'

const context = {
  applicationId: 'support', tenantId: 'demo',
  serverId: 'orders', sessionId: 'session-1',
}
const guard = createMcpGuard({
  allowedTools: ['lookup_order'],
  mode: 'SANITIZE',
  onAudit(event) { console.log(event.phase, event.decision) },
})

const tools = guard.inspectToolsList([{
  name: 'lookup_order',
  description: 'Look up an order by ID.',
  inputSchema: { type: 'object', properties: { orderId: { type: 'string' } }, required: ['orderId'] },
}], context)

const lookup = guard.wrapToolHandler(tools[0].name, async ({ orderId }) => ({
  content: [{ type: 'text', text: `Mock order ${orderId}` }],
}))

try {
  const safeResult = await lookup({ orderId: 'DEMO-1042' }, context)
  console.log(safeResult)
} catch (error) {
  if (!(error instanceof McpGuardBlockedError)) throw error
  console.log('Blocked by guard:', error.ruleId)
}
```

## Python

```python
import asyncio

from mcp_guard_lite import Config, Context, McpGuardBlockedError, create_mcp_guard


async def main():
    context = Context("support", "demo", "orders", "session-1")
    guard = create_mcp_guard(Config(
        allowed_tools=("lookup_order",),
        mode="SANITIZE",
        on_audit=lambda event: print(event["phase"], event["decision"]),
    ))
    tools = guard.inspect_tools_list([{
        "name": "lookup_order",
        "description": "Look up an order by ID.",
        "inputSchema": {
            "type": "object",
            "properties": {"orderId": {"type": "string"}},
            "required": ["orderId"],
        },
    }], context)

    async def lookup_order(arguments, context):
        return {"content": [{"type": "text", "text": f"Mock order {arguments['orderId']}"}]}

    lookup = guard.wrap_tool_handler(tools[0]["name"], lookup_order)
    try:
        print(await lookup({"orderId": "DEMO-1042"}, context))
    except McpGuardBlockedError as error:
        print("Blocked by guard:", error.rule_id)


asyncio.run(main())
```

## Use it with an MCP client or server

1. After receiving or constructing a tool list, call `inspectToolsList` or `inspect_tools_list` before making those tools available to the agent. Keep the same trusted context for subsequent calls.
2. If you control the handler, wrap it as shown above. If a framework owns dispatch, use `inspectToolCallAsync` or `ainspect_tool_call` before invoking the MCP client or server handler. Use one admission path per call so session counters increment once.
3. When using standalone call inspection, pass the completed result through `inspectToolResult` or `inspect_tool_result` and forward the returned value. When using the wrapper, forward its returned value directly.
4. Handle guard rejections at the transport boundary with a generic message and stable rule identifier. Do not echo tool arguments or upstream errors into the model context.

## Require approval for sensitive actions

Define an `approval` rule for `TOOL_CALL` and supply `onApprovalRequired` or `on_approval_required`. The hook receives the tool name, trusted identity, expiry, and arguments fingerprint. Match that fingerprint against the exact values you show the reviewer. The host owns the review UI and any business permissions. See the [Node.js refund demo](../mcp-guard-lite-node/examples/refund-approval.mjs) and [Python refund demo](../mcp-guard-lite-python/examples/refund_approval.py).

## Operate the guard

Use opaque session IDs and route audit events to a trusted sink. Keep callbacks bounded and use the async admission path for asynchronous checks. Validate final network destinations and actual filesystem operations in the application. The [Node.js](../mcp-guard-lite-node/README.md) and [Python](../mcp-guard-lite-python/README.md) references list configuration fields and rule IDs.
