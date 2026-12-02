import { expect, it } from 'vitest'
import { createMcpGuard } from '../src/index.js'

const ctx = { applicationId: 'app', tenantId: 'tenant', serverId: 'server', sessionId: 'session' }

it('blocks the third canonical repeat and isolates tenants', () => {
  const guard = createMcpGuard()
  const call = { name: 'lookup', arguments: { a: 1, b: 2 } }
  guard.inspectToolCall(call, ctx)
  guard.inspectToolCall({ name: 'lookup', arguments: { b: 2, a: 1 } }, ctx)
  expect(() => guard.inspectToolCall(call, ctx)).toThrow(expect.objectContaining({ ruleId: 'AGENT_LOOP_DETECTED' }))
  guard.inspectToolCall(call, { ...ctx, tenantId: 'other' })
  guard.inspectToolCall({ name: 'other' }, ctx)
  guard.inspectToolCall(call, ctx)
})

it('enforces separate rate and total limits and resets sessions', () => {
  const guard = createMcpGuard({ maxCallsPerMinute: 1, maxCallsPerSession: 2 })
  guard.inspectToolCall({ name: 'one' }, ctx)
  expect(() => guard.inspectToolCall({ name: 'two' }, ctx)).toThrow(expect.objectContaining({ ruleId: 'CALL_RATE_LIMIT' }))
  const capped = createMcpGuard({ maxCallsPerSession: 1 })
  capped.inspectToolCall({ name: 'one' }, ctx)
  expect(() => capped.inspectToolCall({ name: 'two' }, ctx)).toThrow(expect.objectContaining({ ruleId: 'SESSION_CALL_LIMIT' }))
  capped.resetSession(ctx)
  capped.inspectToolCall({ name: 'two' }, ctx)
})

it('expires idle sessions and refuses new sessions at capacity', async () => {
  const guard = createMcpGuard({ maxActiveSessions: 1, sessionIdleMs: 100 })
  guard.inspectToolCall({ name: 'one' }, ctx)
  const other = { ...ctx, serverId: 'other' }
  expect(() => guard.inspectToolCall({ name: 'one' }, other)).toThrow(expect.objectContaining({ ruleId: 'SESSION_CAPACITY' }))
  await new Promise(resolve => setTimeout(resolve, 125))
  guard.inspectToolCall({ name: 'one' }, other)
})

it('caps concurrent wrapped handlers and releases the slot after failure', async () => {
  const guard = createMcpGuard({ maxPendingRequests: 1 })
  let release!: () => void
  const latch = new Promise<void>(resolve => { release = resolve })
  const wrapped = guard.wrapToolHandler('lookup', async (hold: boolean) => {
    if (hold) {
      await latch
      throw new Error('handler failed')
    }
    return 1
  })
  const first = wrapped(true, ctx)
  await expect(wrapped(false, ctx)).rejects.toMatchObject({ ruleId: 'PENDING_CALL_LIMIT' })
  release()
  await expect(first).rejects.toThrow('handler failed')
  await expect(wrapped(false, ctx)).resolves.toBe(1)
})
