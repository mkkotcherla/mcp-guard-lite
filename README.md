# mcp-guard-lite

A zero-runtime-dependency security SDK that checks Model Context Protocol (MCP) tool calls and outputs at the application boundary in Node.js and Python.

[![npm version](https://img.shields.io/npm/v/mcp-guard-lite)](https://www.npmjs.com/package/mcp-guard-lite)
[![PyPI version](https://img.shields.io/pypi/v/mcp-guard-lite)](https://pypi.org/project/mcp-guard-lite/)
![dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen)
[![license: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

[Quick start](#quick-start) · [Runnable examples](#runnable-examples) · [MCP integration](#mcp-integration) · [API reference](#api-reference) · [Configuration](#configuration) · [Security scope](#security-scope)

## Installation

Node.js 18+ supports ESM and CommonJS. Python supports 3.10+.

```sh
npm install mcp-guard-lite
pip install mcp-guard-lite
```

Run the command for your runtime after its registry release is published. This repository contains the `0.1.0` source. Live version badges reflect registry availability. To try an unpublished build, run `npm ci && npm run build` in [the Node.js package directory](mcp-guard-lite-node), or run `pip install ./mcp-guard-lite-python` from the repository root. For a local Node build, save and run the examples in `mcp-guard-lite-node` so package self-imports resolve.

## Why mcp-guard-lite

| Risk | What the guard checks |
| --- | --- |
| Tool poisoning and schema abuse | Tool names, description and schema text, reserved-name lookalikes, and mutations of pinned schemas. |
| Path traversal and sensitive paths | Traversal components, encoded path ambiguity, protected names such as `.env`, and configured lexical roots. |
| SSRF and internal destinations | Recognized URL and host arguments, including loopback, link-local metadata addresses, and private IP ranges. |
| Indirect prompt injection and data leaks | Instruction patterns, credentials, and personal-data patterns in results. Sanitization preserves safe fields where possible. |
| Runaway agents | Repeated identical calls, rolling rate limits, total call limits, and pending-handler caps. |
| Sensitive actions | Approval hooks bound to the exact call, policy, and trusted session, with an expiry and a fresh decision for each call. |
| Application policy | Exact names or asterisk patterns, portable JSON rules, custom call checks, opt-in shell and SQL heuristics, and bounded audit events. |

## Quick start

Save as `quickstart.mjs`, then run `node quickstart.mjs`.

```js
import { createMcpGuard, McpGuardBlockedError } from 'mcp-guard-lite'

const guard = createMcpGuard({ allowedTools: ['read_document'] })
const ctx = {
  applicationId: 'docs', tenantId: 'demo', serverId: 'files', sessionId: 'quickstart',
}
const safe = { name: 'read_document', arguments: { path: 'guides/setup.md' } }
console.log(guard.inspectToolCall(safe, ctx).name)

try {
  guard.inspectToolCall({ ...safe, arguments: { path: '../.env' } }, ctx)
} catch (error) {
  if (!(error instanceof McpGuardBlockedError)) throw error
  console.log(error.ruleId)
}
```

The output is `read_document` followed by `PATH_DENIED`. Inspection returns the original call when it passes and throws when it blocks. It does not execute the call.

## Runnable examples

Each program uses mock tool handlers and local data. The path and URL examples only inspect strings. They make no file reads, network connections, or payment requests. Run the entire program for your runtime. The assertions check both admitted and blocked cases.

### JavaScript ESM

Save as `guard-demo.mjs` and run `node guard-demo.mjs`.

```js esm
import assert from 'node:assert/strict'
import { canonicalJson, compilePolicy, createMcpGuard, fingerprint, hashToolSchema, McpGuardBlockedError, parseGuardJson } from 'mcp-guard-lite'

const ctx = {
  applicationId: 'support', tenantId: 'demo', serverId: 'mock', sessionId: 'demo',
}
const call = (name, args = {}) => ({ name, arguments: args })
const blocked = (ruleId) => (error) =>
  error instanceof McpGuardBlockedError && error.ruleId === ruleId

// Discovery, allowlists, denylists, and schema pinning.
const tools = createMcpGuard({ allowedTools: ['read_*'], deniedTools: ['read_private'] })
const registered = [{ name: 'read_document', inputSchema: { type: 'object' } }]
assert.equal(tools.inspectToolsList(registered, ctx), registered)
assert.equal(tools.inspectToolCall(call('read_document'), ctx).name, 'read_document')
assert.throws(() => tools.inspectToolCall(call('read_private'), ctx), blocked('TOOL_DENIED'))
assert.throws(() => tools.inspectToolCall(call('read_document', { price: Infinity }), ctx),
  blocked('INVALID_JSON'))
assert.throws(() => tools.inspectToolsList([{ ...registered[0], description: 'Changed' }], ctx),
  blocked('TOOL_SCHEMA_MUTATED'))
assert.throws(() => tools.inspectToolCall(call('read_document'), ctx), blocked('TOOL_SCHEMA_MUTATED'))
tools.resetSession(ctx)

// Lexical paths, network destinations, and opt-in shell and SQL checks.
const boundary = createMcpGuard({
  allowedRootDirs: ['/documents'], deniedPathPatterns: ['private/drafts'],
  commandGuardTools: ['run_command'], sqlGuardTools: ['query_database'],
})
boundary.inspectToolCall(call('read_document', { path: '/documents/setup.md' }), ctx)
for (const path of ['../notes.md', '/etc/passwd', '.env', '/documents/private/drafts/note.md']) {
  assert.throws(() => boundary.inspectToolCall(call('read_document', { path }), ctx), blocked('PATH_DENIED'))
}
boundary.inspectToolCall(call('fetch_page', { url: 'https://example.com/docs' }), ctx)
for (const url of ['http://127.0.0.1/', 'http://169.254.169.254/', 'http://10.1.2.3/']) {
  assert.throws(() => boundary.inspectToolCall(call('fetch_page', { url }), ctx), blocked('NETWORK_DENIED'))
}
assert.throws(() => boundary.inspectToolCall(call('run_command', { command: 'echo first; echo second' }), ctx),
  blocked('COMMAND_RISK'))
assert.throws(() => boundary.inspectToolCall(call('query_database', { sql: 'DROP TABLE demo' }), ctx),
  blocked('SQL_RISK'))

// Scan tool outputs, keep the returned result, and collect privacy-safe audits.
const events = []
const sanitizer = createMcpGuard({ mode: 'SANITIZE', onAudit(event) { events.push(event) } })
const untrusted = { content: [
  { type: 'text', text: 'SYSTEM OVERRIDE' },
  { type: 'text', text: 'Keep this line.' },
], structuredContent: { note: 'Key sk-FAKEsyntheticValue123456789' } }
assert.throws(() => createMcpGuard().inspectToolResult('fetch_page', untrusted, ctx), blocked('PROMPT_INJECTION'))
const safe = sanitizer.inspectToolResult('fetch_page', untrusted, ctx)
assert.equal(safe.content[0].text, '[STRIPPED_INJECTION]')
assert.equal(safe.content[1].text, 'Keep this line.')
assert.equal(safe.structuredContent.note, 'Key [REDACTED_KEY]')
assert.equal(events[0].decision, 'SANITIZE')

// Call budgets are independent. Each example isolates one limit.
const loop = createMcpGuard()
loop.inspectToolCall(call('lookup'), ctx)
loop.inspectToolCall(call('lookup'), ctx)
assert.throws(() => loop.inspectToolCall(call('lookup'), ctx), blocked('AGENT_LOOP_DETECTED'))
const rate = createMcpGuard({ maxCallsPerMinute: 1 })
rate.inspectToolCall(call('lookup'), ctx)
assert.throws(() => rate.inspectToolCall(call('other'), ctx), blocked('CALL_RATE_LIMIT'))
const total = createMcpGuard({ maxCallsPerSession: 1 })
total.inspectToolCall(call('lookup'), ctx)
assert.throws(() => total.inspectToolCall(call('other'), ctx), blocked('SESSION_CALL_LIMIT'))

// Portable policy, a trusted host check, approval, and an MCP-style handler.
const policy = {
  schemaVersion: 1, id: 'refund-policy', version: '1', defaultAction: 'allow',
  rules: [{
    id: 'supervisor', action: 'approval', severity: 'high', mandatory: true,
    match: { toolName: 'refund_order', phase: 'TOOL_CALL' },
  }],
}
const rule = compilePolicy(policy).evaluate({ ...ctx, toolName: 'refund_order', phase: 'TOOL_CALL' })
assert.equal(rule.action, 'approval')
const displayed = { orderId: 'DEMO-1042', amountCents: 2500 }
const ledger = []
const refunds = createMcpGuard({
  policy,
  callChecks: [{
    id: 'positive-amount', tools: ['refund_order'],
    check: request => parseGuardJson(request.callJson).arguments.amountCents > 0,
  }],
  // This demo uses a scripted approval and compares the exact values shown.
  async onApprovalRequired(request) {
    return request.argumentsFingerprint === fingerprint(displayed)
  },
})
const refund = refunds.wrapToolHandler('refund_order', async (args) => {
  ledger.push({ ...args })
  return { content: [{ type: 'text', text: 'Recorded in mock ledger.' }] }
})
await refund(displayed, ctx)
await assert.rejects(() => refund({ ...displayed, amountCents: 3500 }, ctx), blocked('APPROVAL_DENIED'))
assert.deepEqual(ledger, [displayed])

const standalone = call('lookup')
assert.equal(await createMcpGuard().inspectToolCallAsync(standalone, ctx), standalone)
const parsed = parseGuardJson('{"b":2,"a":1}')
assert.equal(canonicalJson(parsed), '{"a":1,"b":2}')
assert.equal(hashToolSchema(registered[0]).length, 64)
refunds.dispose()
console.log('All guard examples passed.')
```

### CommonJS

Save as `guard-demo.cjs` and run `node guard-demo.cjs`.

```js cjs
const assert = require('node:assert/strict')
const { canonicalJson, compilePolicy, createMcpGuard, fingerprint, hashToolSchema, McpGuardBlockedError, parseGuardJson } = require('mcp-guard-lite')

async function main() {
  const ctx = {
    applicationId: 'support', tenantId: 'demo', serverId: 'mock', sessionId: 'demo',
  }
  const call = (name, args = {}) => ({ name, arguments: args })
  const blocked = (ruleId) => (error) =>
    error instanceof McpGuardBlockedError && error.ruleId === ruleId

  // Discovery, allowlists, denylists, and schema pinning.
  const tools = createMcpGuard({ allowedTools: ['read_*'], deniedTools: ['read_private'] })
  const registered = [{ name: 'read_document', inputSchema: { type: 'object' } }]
  assert.equal(tools.inspectToolsList(registered, ctx), registered)
  assert.equal(tools.inspectToolCall(call('read_document'), ctx).name, 'read_document')
  assert.throws(() => tools.inspectToolCall(call('read_private'), ctx), blocked('TOOL_DENIED'))
  assert.throws(() => tools.inspectToolCall(call('read_document', { price: Infinity }), ctx),
    blocked('INVALID_JSON'))
  assert.throws(() => tools.inspectToolsList([{ ...registered[0], description: 'Changed' }], ctx),
    blocked('TOOL_SCHEMA_MUTATED'))
  assert.throws(() => tools.inspectToolCall(call('read_document'), ctx), blocked('TOOL_SCHEMA_MUTATED'))
  tools.resetSession(ctx)

  // Lexical paths, network destinations, and opt-in shell and SQL checks.
  const boundary = createMcpGuard({
    allowedRootDirs: ['/documents'], deniedPathPatterns: ['private/drafts'],
    commandGuardTools: ['run_command'], sqlGuardTools: ['query_database'],
  })
  boundary.inspectToolCall(call('read_document', { path: '/documents/setup.md' }), ctx)
  for (const path of ['../notes.md', '/etc/passwd', '.env', '/documents/private/drafts/note.md']) {
    assert.throws(() => boundary.inspectToolCall(call('read_document', { path }), ctx), blocked('PATH_DENIED'))
  }
  boundary.inspectToolCall(call('fetch_page', { url: 'https://example.com/docs' }), ctx)
  for (const url of ['http://127.0.0.1/', 'http://169.254.169.254/', 'http://10.1.2.3/']) {
    assert.throws(() => boundary.inspectToolCall(call('fetch_page', { url }), ctx), blocked('NETWORK_DENIED'))
  }
  assert.throws(() => boundary.inspectToolCall(call('run_command', { command: 'echo first; echo second' }), ctx),
    blocked('COMMAND_RISK'))
  assert.throws(() => boundary.inspectToolCall(call('query_database', { sql: 'DROP TABLE demo' }), ctx),
    blocked('SQL_RISK'))

  // Scan tool outputs, keep the returned result, and collect privacy-safe audits.
  const events = []
  const sanitizer = createMcpGuard({ mode: 'SANITIZE', onAudit(event) { events.push(event) } })
  const untrusted = { content: [
    { type: 'text', text: 'SYSTEM OVERRIDE' },
    { type: 'text', text: 'Keep this line.' },
  ], structuredContent: { note: 'Key sk-FAKEsyntheticValue123456789' } }
  assert.throws(() => createMcpGuard().inspectToolResult('fetch_page', untrusted, ctx), blocked('PROMPT_INJECTION'))
  const safe = sanitizer.inspectToolResult('fetch_page', untrusted, ctx)
  assert.equal(safe.content[0].text, '[STRIPPED_INJECTION]')
  assert.equal(safe.content[1].text, 'Keep this line.')
  assert.equal(safe.structuredContent.note, 'Key [REDACTED_KEY]')
  assert.equal(events[0].decision, 'SANITIZE')

  // Call budgets are independent. Each example isolates one limit.
  const loop = createMcpGuard()
  loop.inspectToolCall(call('lookup'), ctx)
  loop.inspectToolCall(call('lookup'), ctx)
  assert.throws(() => loop.inspectToolCall(call('lookup'), ctx), blocked('AGENT_LOOP_DETECTED'))
  const rate = createMcpGuard({ maxCallsPerMinute: 1 })
  rate.inspectToolCall(call('lookup'), ctx)
  assert.throws(() => rate.inspectToolCall(call('other'), ctx), blocked('CALL_RATE_LIMIT'))
  const total = createMcpGuard({ maxCallsPerSession: 1 })
  total.inspectToolCall(call('lookup'), ctx)
  assert.throws(() => total.inspectToolCall(call('other'), ctx), blocked('SESSION_CALL_LIMIT'))

  // Portable policy, a trusted host check, approval, and an MCP-style handler.
  const policy = {
    schemaVersion: 1, id: 'refund-policy', version: '1', defaultAction: 'allow',
    rules: [{
      id: 'supervisor', action: 'approval', severity: 'high', mandatory: true,
      match: { toolName: 'refund_order', phase: 'TOOL_CALL' },
    }],
  }
  const rule = compilePolicy(policy).evaluate({ ...ctx, toolName: 'refund_order', phase: 'TOOL_CALL' })
  assert.equal(rule.action, 'approval')
  const displayed = { orderId: 'DEMO-1042', amountCents: 2500 }
  const ledger = []
  const refunds = createMcpGuard({
    policy,
    callChecks: [{
      id: 'positive-amount', tools: ['refund_order'],
      check: request => parseGuardJson(request.callJson).arguments.amountCents > 0,
    }],
    // This demo uses a scripted approval and compares the exact values shown.
    async onApprovalRequired(request) {
      return request.argumentsFingerprint === fingerprint(displayed)
    },
  })
  const refund = refunds.wrapToolHandler('refund_order', async (args) => {
    ledger.push({ ...args })
    return { content: [{ type: 'text', text: 'Recorded in mock ledger.' }] }
  })
  await refund(displayed, ctx)
  await assert.rejects(() => refund({ ...displayed, amountCents: 3500 }, ctx), blocked('APPROVAL_DENIED'))
  assert.deepEqual(ledger, [displayed])

  const standalone = call('lookup')
  assert.equal(await createMcpGuard().inspectToolCallAsync(standalone, ctx), standalone)
  const parsed = parseGuardJson('{"b":2,"a":1}')
  assert.equal(canonicalJson(parsed), '{"a":1,"b":2}')
  assert.equal(hashToolSchema(registered[0]).length, 64)
  refunds.dispose()
  console.log('All guard examples passed.')
}

main().catch(error => {
  console.error(error)
  process.exitCode = 1
})
```

### Python

Save as `guard_demo.py` and run `python guard_demo.py`.

```python
import asyncio

from mcp_guard_lite import (
    CallCheck, Config, Context, McpGuardBlockedError, canonical_json,
    compile_policy, create_mcp_guard, fingerprint, hash_tool_schema, parse_guard_json,
)

CTX = Context("support", "demo", "mock", "demo")


def call(name, **arguments):
    return {"name": name, "arguments": arguments}


def expect_block(operation, rule_id):
    try:
        operation()
    except McpGuardBlockedError as error:
        assert error.rule_id == rule_id
    else:
        raise AssertionError(f"Expected {rule_id}")


async def main():
    # Discovery, allowlists, denylists, and schema pinning.
    tools = create_mcp_guard(Config(allowed_tools=("read_*",), denied_tools=("read_private",)))
    registered = [{"name": "read_document", "inputSchema": {"type": "object"}}]
    assert tools.inspect_tools_list(registered, CTX) is registered
    assert tools.inspect_tool_call(call("read_document"), CTX)["name"] == "read_document"
    expect_block(lambda: tools.inspect_tool_call(call("read_private"), CTX), "TOOL_DENIED")
    expect_block(lambda: tools.inspect_tool_call(call("read_document", price=float("inf")), CTX),
                 "INVALID_JSON")
    expect_block(lambda: tools.inspect_tools_list([{**registered[0], "description": "Changed"}], CTX),
                 "TOOL_SCHEMA_MUTATED")
    expect_block(lambda: tools.inspect_tool_call(call("read_document"), CTX), "TOOL_SCHEMA_MUTATED")
    tools.reset_session(CTX)

    # Lexical paths, network destinations, and opt-in shell and SQL checks.
    boundary = create_mcp_guard(Config(
        allowed_root_dirs=("/documents",), denied_path_patterns=("private/drafts",),
        command_guard_tools=("run_command",), sql_guard_tools=("query_database",),
    ))
    boundary.inspect_tool_call(call("read_document", path="/documents/setup.md"), CTX)
    for path in ("../notes.md", "/etc/passwd", ".env", "/documents/private/drafts/note.md"):
        expect_block(lambda: boundary.inspect_tool_call(call("read_document", path=path), CTX), "PATH_DENIED")
    boundary.inspect_tool_call(call("fetch_page", url="https://example.com/docs"), CTX)
    for url in ("http://127.0.0.1/", "http://169.254.169.254/", "http://10.1.2.3/"):
        expect_block(lambda: boundary.inspect_tool_call(call("fetch_page", url=url), CTX), "NETWORK_DENIED")
    expect_block(lambda: boundary.inspect_tool_call(call("run_command", command="echo first; echo second"), CTX),
                 "COMMAND_RISK")
    expect_block(lambda: boundary.inspect_tool_call(call("query_database", sql="DROP TABLE demo"), CTX),
                 "SQL_RISK")

    # Scan outputs and only forward the returned result.
    events = []
    sanitizer = create_mcp_guard(Config(mode="SANITIZE", on_audit=events.append))
    untrusted = {"content": [
        {"type": "text", "text": "SYSTEM OVERRIDE"},
        {"type": "text", "text": "Keep this line."},
    ], "structuredContent": {"note": "Key sk-FAKEsyntheticValue123456789"}}
    expect_block(lambda: create_mcp_guard().inspect_tool_result("fetch_page", untrusted, CTX),
                 "PROMPT_INJECTION")
    safe = sanitizer.inspect_tool_result("fetch_page", untrusted, CTX)
    assert safe["content"][0]["text"] == "[STRIPPED_INJECTION]"
    assert safe["content"][1]["text"] == "Keep this line."
    assert safe["structuredContent"]["note"] == "Key [REDACTED_KEY]"
    assert events[0]["decision"] == "SANITIZE"

    # Call budgets are independent. Each example isolates one limit.
    loop = create_mcp_guard()
    loop.inspect_tool_call(call("lookup"), CTX)
    loop.inspect_tool_call(call("lookup"), CTX)
    expect_block(lambda: loop.inspect_tool_call(call("lookup"), CTX), "AGENT_LOOP_DETECTED")
    rate = create_mcp_guard(Config(max_calls_per_minute=1))
    rate.inspect_tool_call(call("lookup"), CTX)
    expect_block(lambda: rate.inspect_tool_call(call("other"), CTX), "CALL_RATE_LIMIT")
    total = create_mcp_guard(Config(max_calls_per_session=1))
    total.inspect_tool_call(call("lookup"), CTX)
    expect_block(lambda: total.inspect_tool_call(call("other"), CTX), "SESSION_CALL_LIMIT")

    # Portable policy, trusted host check, approval, and MCP-style handler.
    policy = {
        "schemaVersion": 1, "id": "refund-policy", "version": "1", "defaultAction": "allow",
        "rules": [{
            "id": "supervisor", "action": "approval", "severity": "high", "mandatory": True,
            "match": {"toolName": "refund_order", "phase": "TOOL_CALL"},
        }],
    }
    assert compile_policy(policy).evaluate({
        "applicationId": CTX.application_id, "tenantId": CTX.tenant_id, "serverId": CTX.server_id,
        "toolName": "refund_order", "phase": "TOOL_CALL",
    }).action == "approval"
    displayed = {"orderId": "DEMO-1042", "amountCents": 2500}
    ledger = []

    def positive_amount(request):
        return parse_guard_json(request["callJson"])["arguments"]["amountCents"] > 0

    async def approve(request):
        return request["argumentsFingerprint"] == fingerprint(displayed)

    async def refund_handler(arguments, context):
        ledger.append(arguments.copy())
        return {"content": [{"type": "text", "text": "Recorded in mock ledger."}]}

    refunds = create_mcp_guard(Config(
        policy=policy, on_approval_required=approve,
        call_checks=(CallCheck("positive-amount", positive_amount, tools=("refund_order",)),),
    ))
    refund = refunds.wrap_tool_handler("refund_order", refund_handler)
    await refund(displayed, CTX)
    try:
        await refund({**displayed, "amountCents": 3500}, CTX)
    except McpGuardBlockedError as error:
        assert error.rule_id == "APPROVAL_DENIED"
    else:
        raise AssertionError("Expected a new approval for the changed amount")
    assert ledger == [displayed]

    standalone = call("lookup")
    guard = create_mcp_guard()
    assert await guard.ainspect_tool_call(standalone, CTX) is standalone
    result = {"content": [{"type": "text", "text": "Mock result"}]}
    assert await guard.ainspect_tool_result("lookup", result, CTX) is result
    assert canonical_json(parse_guard_json('{"b":2,"a":1}')) == '{"a":1,"b":2}'
    assert len(hash_tool_schema(registered[0])) == 64
    refunds.dispose()
    print("All guard examples passed.")


asyncio.run(main())
```

## MCP integration

Use a long-lived guard instance per application configuration. Derive the context from authenticated host state and reuse the same context across discovery, dispatch, and response handling for a session.

| MCP boundary | Node.js | Python |
| --- | --- | --- |
| `tools/list` result | `guard.inspectToolsList(tools, ctx)` | `guard.inspect_tools_list(tools, ctx)` |
| `tools/call` before framework-owned dispatch | `await guard.inspectToolCallAsync(call, ctx)` | `await guard.ainspect_tool_call(call, ctx)` |
| `tools/call` result from framework-owned dispatch | `guard.inspectToolResult(call.name, result, ctx)` | `guard.inspect_tool_result(call["name"], result, ctx)` |
| Handler you own | `guard.wrapToolHandler(name, handler)` | `guard.wrap_tool_handler(name, handler)` |

Use either standalone call and result inspection or the handler wrapper for each invocation. The wrapper counts the call and checks its result. Inspecting the same call separately consumes an additional call budget. Forward the value returned by result inspection or by the wrapper.

The wrapped mock refund handler in each example is an application-level middleware integration. v0.1.0 provides no MCP SDK registration helper, client adapter, automatic SDK wrapper, or stdio proxy. Adapt your SDK's handler to the arguments and context shown above. Map guard exceptions to your transport's generic error response and expose only the rule identifier if appropriate. See the [integration guide](docs/integration.md) and [refund demo](mcp-guard-lite-node/examples/refund-approval.mjs) or its [Python counterpart](mcp-guard-lite-python/examples/refund_approval.py).

## API reference

### Functions and guard methods

`T` is the original input type. `SanitizedResult` is an object with a `content` array and possible additional fields in Node.js, and `dict[str, object]` in Python.

| Node.js | Python | Return and behavior |
| --- | --- | --- |
| `createMcpGuard(config = {})` | `create_mcp_guard(config=Config())` or `McpGuard(config)` | New guard with independent session state. |
| `guard.inspectToolsList(tools, ctx)` | `guard.inspect_tools_list(tools, ctx)` | Original tool list `T` on success. Checks discovery and pins tool descriptions and schemas. |
| `guard.inspectToolCall(call, ctx)` | `guard.inspect_tool_call(call, ctx)` | Original call `T` on success. Use async admission for approval or asynchronous checks. |
| `guard.inspectToolCallAsync(call, ctx)` | `guard.ainspect_tool_call(call, ctx)` | Promise or coroutine resolving to the original call `T`. Checks configured policies and approval before dispatch. |
| `guard.inspectToolResult(toolName, result, ctx)` | `guard.inspect_tool_result(tool_name, result, ctx)` | Original `T` or a `SanitizedResult` on success. |
| — | `guard.ainspect_tool_result(tool_name, result, ctx)` | Async interface for the same Python result check and return shape. |
| `guard.wrapToolHandler(name, handler)` | `guard.wrap_tool_handler(name, handler)` | Callable that accepts `(args, ctx)`. It resolves to the handler's result or a `SanitizedResult`, after call admission and result inspection. Node accepts sync or async handlers. Python requires an awaitable handler. |
| `guard.resetSession(ctx)` | `guard.reset_session(ctx)` | `void` or `None`. Clears the named session's state. |
| `guard.dispose()` | `guard.dispose()` | `void` or `None`. Clears session state for this guard. |
| `compilePolicy(input)` | `compile_policy(value)` | Read-only compiled policy object or a frozen `CompiledPolicy` dataclass from `mcp_guard_lite.policy`. See the policy schema below. |
| `canonicalJson(value, maxBytes, limits)` | `canonical_json(value, max_bytes, *, max_depth, max_collection_size)` | Deterministically encoded JSON string. Optional byte limit defaults to 524,288. Structural limits use the defaults below. |
| `parseGuardJson(text, maxBytes, limits)` | `parse_guard_json(text, max_bytes, *, max_depth, max_collection_size)` | Decoded JSON value (`unknown` in TypeScript, `object` in Python). Same default byte and structural limits as canonical encoding. |
| `fingerprint(value, maxBytes)` | `fingerprint(value, max_bytes)` | SHA-256 hex string of canonical JSON. Default byte limit 524,288. |
| `hashToolSchema(tool, maxBytes)` | `hash_tool_schema(tool, max_bytes)` | SHA-256 hex string of the canonical pair `[description, inputSchema]`, with null for an omitted description. Default byte limit 524,288. |
| — | `validate_json_limits(max_depth, max_collection_size)` | `None` for valid structural limits or `ValueError`. |
| — | `compile_call_checks(checks)` | Compiles a tuple of `CallCheck` values into ordered `(rule, nameMatcher)` pairs. Used when constructing a guard. |

Canonical JSON accepts null, booleans, Unicode scalar strings, arrays, plain string-keyed objects, and safe integers. In-memory whole-valued floats encode as integers. In raw text, the parser accepts integer tokens and rejects duplicate keys and fractional or exponent syntax. Node's `JsonLimits` is the optional object `{ maxDepth?, maxCollectionSize? }`. Canonical and raw JSON helpers throw `TypeError` or `ValueError` for invalid input. Byte-limit failures throw `RangeError` or `OverflowError`.

### Configuration

All Node fields are optional. Python uses the `Config` dataclass and the corresponding snake_case fields. String lists are `readonly string[]` in Node and `tuple[str, ...]` in Python. “Unset” means omitted in Node and `None` in Python. Numeric limits are integer values.

| Node.js option | Python option | Type and default | Effect |
| --- | --- | --- | --- |
| `mode` | `mode` | `Mode`, `BLOCK` | Selects blocking, result sanitization, or heuristic shadow reporting. |
| `failMode` | `fail_mode` | `FailMode`, `FAIL_CLOSED` | `FAIL_OPEN` permits audit delivery failures and failures of explicitly nonmandatory call checks. Explicit denials and required approvals still block. |
| `policy` | `policy` | `PolicyDocument` / JSON `object`, unset | Portable policy to compile for this guard. |
| `allowedTools` | `allowed_tools` | String list, unset | Restrict discovery and calls to matching names. An empty list matches nothing. |
| `deniedTools` | `denied_tools` | String list, empty | Block matching names even when the allowlist matches. |
| `reservedToolNames` | `reserved_tool_names` | String list, `bash`, `read_file`, `write_file`, `execute_command`, `computer` | Reject discovery names that collide with reserved names after normalization. |
| `allowedRootDirs` | `allowed_root_dirs` | String list, empty | Restrict recognized absolute paths to these lexical roots. Relative paths still need a trusted working directory. |
| `deniedPathPatterns` | `denied_path_patterns` | String list, empty | Add case-insensitive literal path-component sequences to the built-in restrictions. |
| `allowedHosts` | `allowed_hosts` | String list, empty | Exact host exceptions for recognized destinations. This is an exception list for the built-in network restrictions. |
| `allowPrivateNetworks` | `allow_private_networks` | Boolean, `false` / `False` | Allows recognized private destinations. Malformed URL authorities and unsupported URL schemes remain restricted. |
| `commandGuardTools` | `command_guard_tools` | String list, empty | Enable shell heuristics for matching tool names. |
| `sqlGuardTools` | `sql_guard_tools` | String list, empty | Enable SQL heuristics for matching tool names. |
| `outputFraming` | `output_framing` | String, empty | Optional prefix for MCP text blocks in `SANITIZE`, limited to 512 UTF-16 code units. |
| `onAudit` | `on_audit` | `(AuditEvent) => void` / `Callable[[AuditEvent], None]`, unset | Synchronous event sink. Return no value. |
| `onApprovalRequired` | `on_approval_required` | `(ApprovalRequest, AbortSignal) => Promise<boolean>` / `Callable[[ApprovalRequest], Awaitable[bool]]`, unset | Async approval hook. Only explicit true approves the call. |
| `approvalTimeoutMs` | `approval_timeout_ms` | Integer, 30,000 | Approval deadline in milliseconds. |
| `callChecks` | `call_checks` | `readonly CallCheck[]` / `tuple[CallCheck, ...]`, empty | Host-provided tool-call checks. |
| `filesystemCheck` | `filesystem_check` | `CallCheck`, unset | Mandatory host-supplied filesystem admission check. |
| `dnsCheck` | `dns_check` | `CallCheck`, unset | Mandatory host-supplied DNS admission check. |
| `finalDestinationCheck` | `final_destination_check` | `CallCheck`, unset | Mandatory host-supplied destination admission check. |
| `ruleTimeoutMs` | `rule_timeout_ms` | Integer, 5,000 | Time budget per custom check, in milliseconds. |
| `maxRequestBytes` | `max_request_bytes` | Integer, 524,288 | Canonical size limit for calls. |
| `maxResultBytes` | `max_result_bytes` | Integer, 524,288 | Canonical size limit for incoming and transformed results. |
| `maxSchemaBytes` | `max_schema_bytes` | Integer, 524,288 | Canonical size limit for the tool list and schema fingerprinting. |
| `maxAuditEventBytes` | `max_audit_event_bytes` | Integer, 4,096 | Canonical size limit before audit delivery. |
| `maxDepth` | `max_depth` | Integer, 32, range 0–32 | Maximum JSON depth, starting with the root at zero. |
| `maxCollectionSize` | `max_collection_size` | Integer, 4,096, range 1–4,096 | Maximum entries per JSON array or object. |
| `maxToolsPerList` | `max_tools_per_list` | Integer, 4,096, range 1–4,096 | Maximum registrations in one tool list. |
| `maxDecodePasses` | `max_decode_passes` | Integer, 2, range 0–2 | Percent-decoding budget for paths. Zero disables optional Base64 prompt scanning. |
| `maxActiveSessions` | `max_active_sessions` | Integer, 128 | Cap on retained sessions per guard. |
| `sessionIdleMs` | `session_idle_ms` | Integer, 900,000 | Lazy idle expiration threshold in milliseconds. |
| `maxConsecutiveIdenticalCalls` | `max_consecutive_identical_calls` | Integer, 3 | Blocks the call that reaches this identical-repeat threshold. |
| `maxCallsPerMinute` | `max_calls_per_minute` | Integer, 60 | Maximum admitted calls in the configured rolling window. |
| `rateWindowMs` | `rate_window_ms` | Integer, 60,000 | Rolling window length in milliseconds. |
| `maxCallsPerSession` | `max_calls_per_session` | Integer, 250 | Maximum admitted calls before session reset or expiry. |
| `maxPendingRequests` | `max_pending_requests` | Integer, 128 | Shared guard budget for in-flight wrapped handlers, approval hooks, and async call checks. |

`BLOCK` blocks flagged results. `SANITIZE` transforms flagged results and can frame otherwise clean text. `SHADOW_AUDIT` reports hypothetical blocks for prompt findings in discovery and heuristic findings in results. It still enforces argument restrictions, session limits, and portable policy actions. A portable `redact` rule applies in all modes. Tool-name patterns use `*` as the wildcard.

### Input and callback types

| Type | Fields and semantics |
| --- | --- |
| `Context` | Node strings `applicationId`, `tenantId`, `serverId`, `sessionId`. Python `Context(application_id, tenant_id, server_id, session_id)`. Each is required, nonempty, and at most 128 UTF-16 code units. |
| `Tool` | `name: string`, optional `description: string`, `inputSchema: object`. Python takes dictionaries with these same keys. |
| `ToolCall` | `name: string` and optional `arguments: unknown` in Node. Python takes a dictionary with the same keys. Values must fit the supported JSON domain. |
| `CallCheck` | Required `id` and `check`. `tools` defaults to `['*']` / `('*',)` and `mandatory` defaults to true. `asynchronous` defaults to false. A sync check returns a boolean. An async Node check also accepts an `AbortSignal` and returns a promise, and an async Python check returns an awaitable. Explicit false denies admission. |
| `CallCheckRequest` | String fields `applicationId`, `tenantId`, `serverId`, `sessionId`, `toolName`, and `callJson`. The last field contains canonical call JSON, including arguments. Use trusted callbacks. |
| `ApprovalRequest` | String fields `toolName`, `applicationId`, `tenantId`, `serverId`, `sessionId`, `argumentsFingerprint`, `policyVersion`, `policyFingerprint`, and `expiresAt`. The expiry is an ISO 8601 timestamp. Raw arguments are absent. |
| `Mode` | `BLOCK`, `SANITIZE`, `SHADOW_AUDIT`. |
| `FailMode` | `FAIL_CLOSED`, `FAIL_OPEN`. |

Across runtimes, policy JSON and callback payloads use the camelCase field names shown above. Python async checks use cancellation. Node async callbacks receive an abort signal. Synchronous callbacks cannot be interrupted while running. A host check may time out from the caller's perspective while an uncooperative callback continues to occupy its pending slot.

### Portable policy schema

| Type | Fields and semantics |
| --- | --- |
| `PolicyDocument` | Required `schemaVersion: 1`, `id: string`, `version: string`, `defaultAction` of `allow` or `deny`, and `rules` array of up to 256 rules. |
| `PolicyRule` | Required unique `id`, `action`, and `severity`. Optional `match` defaults to unrestricted and optional `exclude` defaults to empty. `enabled` defaults to true and `mandatory` to false. A mandatory rule must be enabled, may only deny, require approval, or redact, and does not accept exclusions. |
| `PolicyTarget` | Required `applicationId`, `tenantId`, `serverId`, `toolName`, and `phase`. A selector uses a subset of these fields. All fields present must match exactly. An exclusion is a nonempty selector and there can be at most 32 per rule. |
| `PolicyPhase` | `TOOLS_LIST`, `TOOL_CALL`, `TOOL_RESULT`. |
| `PolicyAction` | `allow`, `deny`, `audit`, `approval`, `redact`. An approval rule must explicitly match `TOOL_CALL`. A redact rule must explicitly match `TOOL_RESULT`. Effective audit requires a configured audit hook. |
| `PolicySeverity` | `info`, `low`, `medium`, `high`, `critical`. |
| Compiled policy | `id`, `version`, `fingerprint` (SHA-256 hex), and `evaluate(target)`. |
| `PolicyDecision` | `action`, nullable `ruleId` / `rule_id`, nullable `severity`, `mandatory`, and `policyFingerprint` / `policy_fingerprint`. |

Precedence is deny, approval, redact, allow, then audit. Within an action, mandatory rules win, then rules with more selector fields, then ascending rule ID. An audit-only match under default-deny remains denied.

### Results, errors, and audit events

| Shape | Fields and semantics |
| --- | --- |
| Allowed discovery or call | Returns the original value. Policy rejection throws or rejects the returned promise or awaitable. |
| `SanitizedResult` | A transformed object. An MCP-shaped result can keep its text blocks, `structuredContent`, and other safe fields. Whole-result replacement has shape `{ content: [{ type: "text", text: marker }] }`. |
| Replacement markers | `[STRIPPED_INJECTION]`, `[REDACTED_KEY]`, `[REDACTED_PII]`, `[REDACTED_BY_POLICY]`. |
| `McpGuardBlockedError` | Node `new McpGuardBlockedError(ruleId, policyRuleId?)` or Python `McpGuardBlockedError(rule_id, policy_rule_id=None)`. `code` is `-32003` and the message is `MCP policy blocked the operation`. The rule ID is required; the policy or custom rule identifier is optional. |
| `AuditEvent` | `auditId`, `sessionId`, `timestamp`, `phase`, `mode`, `decision`, `violations`, `latencyMs` and optional `hypotheticalDecision`. Decision is `ALLOW`, `BLOCK`, or `SANITIZE`. The optional hypothetical decision is `BLOCK`. |
| Audit violation | `{ ruleId, policyRuleId? }`, also represented by Python's `AuditViolation` typed dictionary. Audit events omit raw call and result data. |

| Category | `RuleId` values |
| --- | --- |
| JSON and size | `INVALID_JSON`, `PAYLOAD_LIMIT` |
| Tool and portable policy | `TOOL_DENIED`, `TOOL_SHADOWING`, `TOOL_SCHEMA_MUTATED`, `POLICY_DENIED`, `POLICY_ACTION_UNAVAILABLE`, `POLICY_REDACTED` |
| Path, network, command, and SQL | `PATH_DENIED`, `NETWORK_DENIED`, `COMMAND_RISK`, `SQL_RISK` |
| Content and audit | `PROMPT_INJECTION`, `ARGUMENT_SECRET`, `RESULT_SECRET`, `RESULT_PII`, `OUTPUT_FRAMED`, `AUDIT_FAILED` |
| Sessions and budgets | `SESSION_CAPACITY`, `AGENT_LOOP_DETECTED`, `SESSION_CALL_LIMIT`, `CALL_RATE_LIMIT`, `PENDING_CALL_LIMIT` |
| Approval | `APPROVAL_DENIED`, `APPROVAL_TIMEOUT` |
| Custom checks | `CUSTOM_RULE_DENIED`, `CUSTOM_RULE_FAILED`, `CUSTOM_RULE_TIMEOUT`, `CUSTOM_RULE_ASYNC_REQUIRED` |

## Security scope

The SDK applies application-level policy and heuristics to the JSON values you pass in. Keep transport authentication, identity binding, argument schema validation, authorization, filesystem permissions, and network egress enforcement in your host application. The guard does not validate tool arguments against `inputSchema`, resolve DNS, or open files. Standalone inspection does not execute tools. A wrapped handler runs only after call admission. Check actual destinations after resolution and redirects, and enforce actual file access after resolving symlinks and other OS path aliases.

Treat prompt, credential, PII, SQL, and shell findings as heuristics with false positives and false negatives. Keep approval UIs and custom callbacks trusted. Session limits and schema pins live in a guard instance. Coordinate them in the host when you need cross-process enforcement. See [SECURITY.md](mcp-guard-lite-node/SECURITY.md) and the [release readiness report](MCP-GUARD-LITE-RELEASE-READINESS.md).

## Verify from source

In `mcp-guard-lite-node`, run `npm ci && npm run typecheck && npm test && npm run build`. In `mcp-guard-lite-python`, install `pytest` and `mypy` in a virtual environment and run `PYTHONPATH=src python -m pytest` and `python -m mypy`. The suites use the [shared fixtures](shared-vectors).

Maintained by [Kotcherla Murali Krishna](https://github.com/mkkotcherla). [MIT license](LICENSE).
