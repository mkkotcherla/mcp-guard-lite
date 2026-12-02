# mcp-guard-lite

A zero-dependency Model Context Protocol (MCP) security SDK for Node.js and Python. Enforce which tools an AI agent may call, require approval for sensitive actions, and redact credentials or personal data from tool results.

| Package | Runtime | Install | API reference |
| --- | --- | --- | --- |
| npm | Node.js 18+ | `npm install mcp-guard-lite` | [Node.js guide](mcp-guard-lite-node/README.md) |
| PyPI | Python 3.10+ | `python -m pip install mcp-guard-lite` | [Python guide](mcp-guard-lite-python/README.md) |

Use the [integration guide](docs/integration.md) to wire the guard into tool discovery, dispatch, and result handling. Run the [Node.js refund demo](mcp-guard-lite-node/examples/refund-approval.mjs) or [Python refund demo](mcp-guard-lite-python/examples/refund_approval.py) to see an amended refund require fresh approval.

## Where it fits

| Boundary | Guard action |
| --- | --- |
| Tool discovery | Check tool names and descriptions against policy and pin schemas for the session. |
| Tool dispatch | Check arguments, enforce session limits, and ask for approval if policy requires it. |
| Tool response | Block or sanitize supported findings before returning data to the model. |

The guard runs inside your application. It provides standalone APIs and individual handler wrappers. The host supplies trusted session identity, handles approval UI, and enforces permissions at execution time. See the [security model](mcp-guard-lite-node/SECURITY.md) and [release readiness report](MCP-GUARD-LITE-RELEASE-READINESS.md) for limits and verification results.

## Verify from source

Run `npm ci && npm run typecheck && npm test && npm run build` in `mcp-guard-lite-node`. In `mcp-guard-lite-python`, install `pytest` and `mypy` into a virtual environment, then run `PYTHONPATH=src python -m pytest` and `python -m mypy`. Both suites use the shared fixtures at the repository root.

Maintained by [Kotcherla Murali Krishna](https://github.com/mkkotcherla). [MIT license](LICENSE).
