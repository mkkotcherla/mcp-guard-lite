import { expect, it } from 'vitest'
import { createMcpGuard } from '../src/index.js'
import type { AuditEvent, CallCheck } from '../src/index.js'

const ctx = { applicationId: 'app', tenantId: 'tenant', serverId: 'server', sessionId: 'session' }
const call = { name: 'lookup', arguments: { value: 'synthetic' } }

it('runs scoped sync checks and publishes only the rule identifier', () => {
  const events: AuditEvent[] = []
  const guard = createMcpGuard({
    callChecks: [{ id: 'company_rule', tools: ['look*'], check(request) {
      expect(JSON.parse(request.callJson)).toEqual(call)
      return false
    } }],
    onAudit(event) { events.push(event) },
  })
  expect(() => guard.inspectToolCall(call, ctx))
    .toThrow(expect.objectContaining({ ruleId: 'CUSTOM_RULE_DENIED', policyRuleId: 'company_rule' }))
  expect(JSON.stringify(events)).not.toContain('synthetic')
  expect(() => guard.inspectToolCall({ name: 'other' }, ctx)).not.toThrow()
  expect(() => createMcpGuard({ callChecks: [{ id: '!', check: () => true }] })).toThrow(TypeError)
})

it('awaits a scoped trusted check and fails closed on synchronous admission or timeout', async () => {
  let abort = false
  const check: CallCheck = { id: 'dns', asynchronous: true, check: async (_, signal) =>
    new Promise(resolve => signal.addEventListener('abort', () => { abort = true; resolve(true) })) }
  const guard = createMcpGuard({ dnsCheck: check, failMode: 'FAIL_OPEN', ruleTimeoutMs: 15 })
  expect(() => guard.inspectToolCall(call, ctx))
    .toThrow(expect.objectContaining({ ruleId: 'CUSTOM_RULE_ASYNC_REQUIRED' }))
  await expect(guard.inspectToolCallAsync(call, ctx)).rejects.toMatchObject({ ruleId: 'CUSTOM_RULE_TIMEOUT' })
  expect(abort).toBe(true)
  const allowed = createMcpGuard({ finalDestinationCheck: { id: 'destination', asynchronous: true, check: async () => true } })
  await expect(allowed.wrapToolHandler('lookup', () => 'ok')({}, ctx)).resolves.toBe('ok')
})

it('honors fail-open for an optional failed callback and rejects mutated calls', async () => {
  const bad = { id: 'optional', mandatory: false, check() { throw new Error('private error') } }
  const closed = createMcpGuard({ callChecks: [bad] })
  const open = createMcpGuard({ callChecks: [bad], failMode: 'FAIL_OPEN' })
  expect(() => closed.inspectToolCall(call, ctx)).toThrow(expect.objectContaining({ ruleId: 'CUSTOM_RULE_FAILED' }))
  expect(() => open.inspectToolCall(call, ctx)).not.toThrow()
  const mutable = { name: 'lookup', arguments: { value: 'one' } }
  const guard = createMcpGuard({
    filesystemCheck: { id: 'path', asynchronous: true, async check() { mutable.arguments.value = 'two'; return true } },
  })
  await expect(guard.inspectToolCallAsync(mutable, ctx)).rejects.toMatchObject({ ruleId: 'CUSTOM_RULE_FAILED' })
})

it('rejects arguments changed by the audit hook before handler dispatch', async () => {
  const args = { value: 'one' }
  const guard = createMcpGuard({
    callChecks: [{ id: 'check', check: () => true }],
    onAudit(event) { if (event.phase === 'TOOL_CALL') args.value = 'two' },
  })
  const wrapped = guard.wrapToolHandler('lookup', () => { throw new Error('handler ran') })
  await expect(wrapped(args, ctx)).rejects.toMatchObject({ ruleId: 'CUSTOM_RULE_FAILED' })
})
