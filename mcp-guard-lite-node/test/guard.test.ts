import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { canonicalJson, createMcpGuard, hashToolSchema, McpGuardBlockedError } from '../src/index.js'
import type { Tool, ToolCall } from '../src/index.js'

const vectors = JSON.parse(readFileSync(new URL('../../shared-vectors/mcp-vectors.json', import.meta.url), 'utf8'))
const context = { applicationId: 'app', tenantId: 'tenant', serverId: 'server', sessionId: 'session' }

describe('standalone guard', () => {
  it('matches the portable JSON contract', () => {
    for (const { value, expected } of vectors.canonical) expect(canonicalJson(value)).toBe(expected)
    for (const value of vectors.unsupported) expect(() => canonicalJson(value)).toThrow(TypeError)
  })

  it('enforces exact tool denials and validates calls', () => {
    const guard = createMcpGuard({ deniedTools: ['restricted'] })
    for (const { value, rule } of vectors.calls as { value: ToolCall; rule: string | null }[]) {
      if (rule) expect(() => guard.inspectToolCall(value, context)).toThrow(expect.objectContaining({ ruleId: rule }))
      else expect(guard.inspectToolCall(value, context)).toBe(value)
    }
  })

  it('pins schemas independently per tenant', () => {
    const guard = createMcpGuard()
    const { initial, mutated, fingerprint } = vectors.schemas as { initial: Tool; mutated: Tool; fingerprint: string }
    expect(hashToolSchema(initial)).toBe(fingerprint)
    guard.inspectToolsList([initial], context)
    expect(() => guard.inspectToolsList([mutated], context)).toThrow(expect.objectContaining({ ruleId: 'TOOL_SCHEMA_MUTATED' }))
    expect(() => guard.inspectToolCall({ name: initial.name }, context)).toThrow(expect.objectContaining({ ruleId: 'TOOL_SCHEMA_MUTATED' }))
    guard.inspectToolsList([mutated], { ...context, tenantId: 'other' })
    guard.resetSession(context)
    guard.inspectToolsList([mutated], context)
  })

  it('checks a wrapped call before invoking its handler and limits results', async () => {
    const guard = createMcpGuard({ maxResultBytes: 4, deniedTools: ['restricted'] })
    let invocations = 0
    const handler = () => { invocations++; return 'large' }
    await expect(guard.wrapToolHandler('restricted', handler)({}, context)).rejects.toBeInstanceOf(McpGuardBlockedError)
    expect(invocations).toBe(0)
    await expect(guard.wrapToolHandler('lookup', handler)({}, context)).rejects.toMatchObject({ ruleId: 'PAYLOAD_LIMIT' })
    expect(invocations).toBe(1)
  })
})
