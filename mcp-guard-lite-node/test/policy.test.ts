import { readFileSync } from 'node:fs'
import { expect, it } from 'vitest'
import { compilePolicy, createMcpGuard } from '../src/index.js'

const vectors = JSON.parse(readFileSync(new URL('../../shared-vectors/policy-vectors.json', import.meta.url), 'utf8'))
const ctx = { applicationId: 'app', tenantId: 'tenant', serverId: 'server', sessionId: 'session' }

it('matches portable decisions and fingerprints', () => {
  const policy = compilePolicy(vectors.policy)
  expect(policy.fingerprint).toBe(vectors.fingerprint)
  for (const [overrides, action, ruleId, mandatory] of vectors.cases) {
    const decision = policy.evaluate({ ...ctx, phase: 'TOOL_CALL', toolName: 'lookup', ...overrides })
    expect(decision).toMatchObject({ action, ruleId, mandatory, policyFingerprint: vectors.fingerprint })
  }
})

it('rejects invalid documents before traffic is admitted', () => {
  for (const override of vectors.invalidOverrides) {
    expect(() => compilePolicy({ ...vectors.policy, ...override })).toThrow(TypeError)
  }
})

it('enforces portable policy in every inspection phase and preserves hard restrictions', () => {
  const guard = createMcpGuard({ policy: vectors.policy, deniedTools: ['restricted'] })
  const lookup = { name: 'lookup', inputSchema: {} }
  const restricted = { ...ctx, tenantId: 'restricted' }
  expect(guard.inspectToolsList([lookup], ctx)).toEqual([lookup])
  const blocked = { ruleId: 'POLICY_DENIED', policyRuleId: 'lookup-blocked' }
  expect(() => guard.inspectToolsList([lookup], restricted)).toThrow(expect.objectContaining(blocked))
  expect(() => guard.inspectToolCall(lookup, restricted)).toThrow(expect.objectContaining(blocked))
  expect(() => guard.inspectToolResult('lookup', {}, restricted)).toThrow(expect.objectContaining(blocked))
  expect(() => guard.inspectToolCall({ name: 'restricted' }, { ...ctx, tenantId: 'exception' }))
    .toThrow(expect.objectContaining({ ruleId: 'TOOL_DENIED' }))
  expect(() => guard.inspectToolCall({ name: 'export' }, ctx))
    .toThrow(expect.objectContaining({ ruleId: 'POLICY_ACTION_UNAVAILABLE', policyRuleId: 'approval' }))
})
