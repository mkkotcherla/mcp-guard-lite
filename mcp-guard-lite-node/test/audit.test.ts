import { expect, it } from 'vitest'
import { createMcpGuard } from '../src/index.js'
import type { AuditEvent, PolicyDocument } from '../src/index.js'

const ctx = { applicationId: 'app', tenantId: 'tenant', serverId: 'server', sessionId: 'session' }
const policy: PolicyDocument = {
  schemaVersion: 1, id: 'test', version: '1', defaultAction: 'allow',
  rules: [{ id: 'log', action: 'audit', severity: 'info' }],
}

it('emits bounded metadata without copying tool data', () => {
  const events: AuditEvent[] = []
  const guard = createMcpGuard({ policy, deniedTools: ['restricted'], onAudit(event) { events.push(event) } })
  const sample = 'synthetic-private-value'
  guard.inspectToolsList([{ name: 'lookup', description: sample, inputSchema: {} }], ctx)
  expect(() => guard.inspectToolCall({ name: 'restricted', arguments: { value: sample } }, ctx)).toThrow()
  guard.inspectToolResult(sample, { value: sample }, ctx)
  expect(events.map(({ phase, decision, violations }) => ({ phase, decision, violations }))).toEqual([
    { phase: 'TOOLS_LIST', decision: 'ALLOW', violations: [] },
    { phase: 'TOOL_CALL', decision: 'BLOCK', violations: [{ ruleId: 'TOOL_DENIED' }] },
    { phase: 'TOOL_RESULT', decision: 'ALLOW', violations: [] },
  ])
  expect(new Set(events.map(event => event.auditId)).size).toBe(3)
  expect(JSON.stringify(events)).not.toContain(sample)
})

it('blocks when an audit rule lacks a hook or the hook fails', () => {
  const invoke = (guard: ReturnType<typeof createMcpGuard>, name = 'lookup') =>
    () => guard.inspectToolCall({ name }, ctx)
  expect(invoke(createMcpGuard({ policy }))).toThrow(expect.objectContaining({ ruleId: 'POLICY_ACTION_UNAVAILABLE' }))
  const guard = createMcpGuard({
    policy, deniedTools: ['restricted'],
    onAudit() { throw new Error('private hook error') },
  })
  expect(invoke(guard)).toThrow(expect.objectContaining({ ruleId: 'AUDIT_FAILED' }))
  expect(invoke(guard, 'restricted')).toThrow(expect.objectContaining({ ruleId: 'TOOL_DENIED' }))
})

it('caps audit bytes before sending an event to the hook', () => {
  const events: AuditEvent[] = []
  const guard = createMcpGuard({ maxAuditEventBytes: 32, onAudit(event) { events.push(event) } })
  expect(() => guard.inspectToolCall({ name: 'lookup' }, ctx))
    .toThrow(expect.objectContaining({ ruleId: 'AUDIT_FAILED' }))
  expect(events).toEqual([])
})

it('opens on audit delivery failure only when configured, preserving enforcement', () => {
  const guard = createMcpGuard({
    failMode: 'FAIL_OPEN', deniedTools: ['restricted'],
    onAudit() { throw new Error('sink unavailable') },
  })
  expect(() => guard.inspectToolCall({ name: 'lookup' }, ctx)).not.toThrow()
  expect(() => guard.inspectToolCall({ name: 'restricted' }, ctx))
    .toThrow(expect.objectContaining({ ruleId: 'TOOL_DENIED' }))
})
