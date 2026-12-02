# mcp-guard-lite 0.1.0 release readiness

Status as of 2 December 2026. The 0.1.0 standalone SDK and local release qualification are complete. Publishing remains at the explicit approval gate.

## Implemented scope

- Standalone registration, call, and result inspection, plus individual handler wrappers.
- Versioned JSON policy documents with fingerprints, deterministic precedence, global and scoped selectors, mandatory restrictions, default-deny, and allow, deny, audit, approval, and redact actions.
- Canonical JSON and raw parsing with duplicate-key and unsafe numeric checks, byte limits, and schema pinning.
- Exact and asterisk tool patterns, reserved-name checks, prompt and credential heuristics, lexical path and network destination rules, optional command and SQL checks, and result PII detection.
- Block, result sanitization, and heuristic shadow audit modes. Sanitization preserves safe MCP fields, supports optional trusted framing, and falls back to whole-result replacement when findings remain in unsupported fields. Mandatory restrictions remain active in shadow mode.
- Bounded tenant-scoped session state with idle expiry, reset, disposal, repeat and rolling-rate limits, total call limits, and pending-handler and approval budgets.
- Private, bounded audit events. Fail-open is available for audit delivery and explicitly nonmandatory checks. Required approvals remain fail-closed.
- Configurable JSON depth, collection size, tool-list size, decoding budget, and rate windows, plus additional literal denied path patterns.
- Scoped synchronous and asynchronous call checks, including mandatory host-supplied filesystem, DNS, and final-destination admission hooks.
- Single-use asynchronous approvals tied to exact canonical call data, trusted identity, compiled policy, session lifetime, and expiry.

## Public API

| Purpose | Node.js | Python |
| --- | --- | --- |
| Construct a guard | `createMcpGuard` | `create_mcp_guard`, `Config`, `Context`, `McpGuard` |
| Compile and evaluate policy | `compilePolicy` | `compile_policy` |
| Canonical encoding and raw parsing | `canonicalJson`, `parseGuardJson` | `canonical_json`, `parse_guard_json` |
| Fingerprints | `fingerprint`, `hashToolSchema` | `fingerprint`, `hash_tool_schema` |
| Inspect registration | `inspectToolsList` | `inspect_tools_list` |
| Define trusted call checks | `CallCheck`, `CallCheckRequest` | `CallCheck`, `CallCheckRequest` |
| Inspect call | `inspectToolCall`, `inspectToolCallAsync` | `inspect_tool_call`, `ainspect_tool_call` |
| Inspect result | `inspectToolResult` | `inspect_tool_result`, `ainspect_tool_result` |
| Wrap handler | `wrapToolHandler` | `wrap_tool_handler` |
| Manage state | `resetSession`, `dispose` | `reset_session`, `dispose` |
| Structured rejection | `McpGuardBlockedError` | `McpGuardBlockedError` |

Both source packages include an interactive approval example and a host-check example using mock tool handlers. The interactive example includes a portable policy and an audit callback. Automatic MCP SDK wrappers and the transparent stdio proxy are deferred to 0.2.0 per the architectural refinements.

The refund approval demo ships in the npm tarball and Python sdist. It demonstrates approval, denial, stale approval after an amount change, and successful execution after fresh approval. Both packaged demos passed with network access denied. The Python demo was run against the installed wheel.

## Security model and limits

The host supplies trusted identities, controls transport parsing and dispatch, and keeps accepted call data stable through execution. This SDK performs local policy checks over JSON. Heuristic findings can produce false positives or miss obfuscated content. Bounded decoding, a restricted JSON domain, and exact destination checks limit work and ambiguity but do not exhaustively recognize every input interpreted by a tool. Unicode names receive compatibility normalization and a limited Cyrillic and Greek lookalike map. Text fields containing instructions or private keys are replaced as units. Whole-result fallback can remove benign fields.

Path validation is lexical. The host must constrain actual file access and handle symlinks, junctions, mounts, and time-of-check/time-of-use races. Network checks inspect literals without DNS. Dedicated host hooks can verify the intended operation at admission. The host must still enforce the actual filesystem access or connection, including resolution, proxies, redirects, and the final destination. Runtime packages contain no HTTP clients, DNS calls, or credential access. Configured host callbacks run with the host's privileges and may perform their own I/O.

## Verification

| Check | Node.js | Python |
| --- | --- | --- |
| Tests | 30 passed | 58 passed |
| Source line coverage | 96.64% | 95.24% |
| Strict type checking | TypeScript passed | mypy passed |
| Build | ESM and CJS with both declaration formats | Wheel and sdist |
| Isolated offline install | ESM import and CJS require passed | Wheel install and API smoke passed |
| Declared minimum runtime | Node.js 18, smoke tested on 18.20.8 | Python 3.10, wheel smoke tested on 3.10.20 |
| Main verification runtime | Node.js 20.19.4 | Python 3.12.8 |

Shared vectors verified canonical bytes, schema and policy fingerprints, deterministic decisions, scanner findings, result replacements, and raw JSON parsing. Generated audit IDs, timestamps, and measured latencies are excluded from parity. Heuristic behavior outside the shared corpus remains unverified.

`publint` passed. Are the Types Wrong passed the modern Node16 profile for CJS, ESM, and bundler resolution. The strict profile rejected legacy TypeScript Node10 resolution. The isolated Python wheel exposed its PEP 561 marker. Both packages report zero runtime dependencies, and guard smoke checks and the mock host-check examples passed under a network-denied process profile.

## Benchmarks

Timings in milliseconds. Darwin x86_64, Intel Core i9-9880H, Node.js 20.19.4, and Python 3.12.8. Each workload uses 100 warmups and 1,000 timed invocations. The scripts run without callbacks or I/O in the timed section. Individual tail latencies vary by host load.

| Workload | Node p50 / p95 / p99 | Python p50 / p95 / p99 |
| --- | --- | --- |
| List of 20 tools | 0.236 / 0.571 / 0.743 | 0.829 / 1.169 / 1.513 |
| Nested tool call | 0.034 / 0.067 / 0.150 | 0.097 / 0.215 / 0.284 |
| 4 KiB text result | 0.203 / 0.329 / 0.423 | 0.257 / 0.458 / 0.618 |
| 32 KiB text result | 1.189 / 1.797 / 2.197 | 1.013 / 1.473 / 1.793 |
| 100 KiB repeated text | 3.635 / 4.499 / 5.196 | 3.137 / 3.870 / 4.292 |
| 100 KiB repeated credential near miss | 3.133 / 4.088 / 4.466 | 3.289 / 3.971 / 4.482 |

The 4 KiB p95 target of 3 ms was met on this hardware. The measured 100 KiB near miss was below 10 ms at p99 in both implementations. These workloads do not establish a worst-case latency guarantee.

## Release gate and known limits

- Executable custom checks are supplied by the host and run at tool-call admission. Registration and result inspection use declarative policy and built-in scanners.
- The supplied destination hooks run before dispatch. Hosts must enforce their decisions at execution and handle filesystem and network races.
- Prompt and credential checks are heuristic. Broader adversarial coverage, exhaustive Unicode confusable detection, and external security review remain outside this local qualification.
- Legacy TypeScript Node10 resolution is outside the verified module resolution profile. Automatic MCP SDK wrappers and the transparent process proxy are deferred to 0.2.0.

No registry publish, upload, Git push, or credential access was performed.

## Local artifacts

The package metadata contains the author name, repository and documentation links, and search keywords. The npm and Python package descriptions and READMEs are ready for their registry pages.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| mcp-guard-lite-0.1.0.tgz | 33,286 | `fef5350e57d8d1410df9629000878c4c72998009858217427fc859bc48ee68a8` |
| mcp_guard_lite-0.1.0-py3-none-any.whl | 23,004 | `c38f2f589a67eb486d78e8d391748300358ac67d582ce308357aa1420da47b49` |
| mcp_guard_lite-0.1.0.tar.gz | 23,696 | `3b2138508edeb513904706ca41f921c79e9b1d4264e9acfde43ec40952cc763f` |
