import { readFileSync } from 'node:fs'
import { expect, it } from 'vitest'
import { createMcpGuard } from '../src/index.js'
import type { AuditEvent, PolicyDocument } from '../src/index.js'

const vectors = JSON.parse(readFileSync(new URL('../../shared-vectors/check-vectors.json', import.meta.url), 'utf8'))
const ctx = { applicationId: 'app', tenantId: 'tenant', serverId: 'server', sessionId: 'session' }
const approvalPolicy: PolicyDocument = {
  schemaVersion: 1, id: 'test', version: '1', defaultAction: 'allow',
  rules: [{ id: 'review', action: 'approval', severity: 'high', match: { phase: 'TOOL_CALL' }, mandatory: true }],
}

it('matches shared argument and registration findings', () => {
  for (const { arguments: args, rule } of vectors.calls) {
    const guard = createMcpGuard()
    const inspect = () => guard.inspectToolCall({ name: 'lookup', arguments: args }, ctx)
    if (rule) expect(inspect).toThrow(expect.objectContaining({ ruleId: rule }))
    else expect(inspect).not.toThrow()
  }
  for (const { name, description, rule } of vectors.tools) {
    const guard = createMcpGuard()
    const inspect = () => guard.inspectToolsList([{ name, description, inputSchema: {} }], ctx)
    if (rule) expect(inspect).toThrow(expect.objectContaining({ ruleId: rule }))
    else expect(inspect).not.toThrow()
  }
})

it('blocks, sanitizes, or reports result findings according to mode', () => {
  for (const { result, rule, replacement } of vectors.results) {
    const blocked = () => createMcpGuard().inspectToolResult('lookup', result, ctx)
    if (rule) expect(blocked).toThrow(expect.objectContaining({ ruleId: rule }))
    else expect(blocked()).toBe(result)
    const sanitized = createMcpGuard({ mode: 'SANITIZE' }).inspectToolResult('lookup', result, ctx)
    expect(sanitized).toEqual(replacement ? { content: [{ type: 'text', text: replacement }] } : result)
    const events: AuditEvent[] = []
    const shadow = createMcpGuard({ mode: 'SHADOW_AUDIT', onAudit(event) { events.push(event) } })
    expect(shadow.inspectToolResult('lookup', result, ctx)).toBe(result)
    expect(events[0].hypotheticalDecision).toBe(rule ? 'BLOCK' : undefined)
  }
})

it('requests fresh approval for each invocation and rejects modified arguments', async () => {
  const call = { name: 'lookup', arguments: { value: 'original' } }
  let approvals = 0
  const guard = createMcpGuard({
    policy: approvalPolicy,
    async onApprovalRequired(request) {
      expect(request).toMatchObject({ toolName: 'lookup', serverId: 'server', policyVersion: '1' })
      expect(JSON.stringify(request)).not.toContain('original')
      approvals++
      if (approvals === 2) call.arguments.value = 'changed'
      return true
    },
  })
  await expect(guard.inspectToolCallAsync(call, ctx)).resolves.toBe(call)
  await expect(guard.inspectToolCallAsync(call, ctx)).rejects.toMatchObject({ ruleId: 'APPROVAL_DENIED' })
  expect(approvals).toBe(2)
})

it('blocks a denied or timed out approval before running a handler', async () => {
  const deny = createMcpGuard({ policy: approvalPolicy, async onApprovalRequired() { return false } })
  await expect(deny.inspectToolCallAsync({ name: 'lookup' }, ctx)).rejects.toMatchObject({ ruleId: 'APPROVAL_DENIED' })
  let aborted = false
  const guard = createMcpGuard({
    policy: approvalPolicy, approvalTimeoutMs: 10,
    async onApprovalRequired(_, signal) {
      return new Promise(resolve => signal.addEventListener('abort', () => { aborted = true; resolve(true) }))
    },
  })
  const wrapped = guard.wrapToolHandler('lookup', () => { throw new Error('unexpected handler invocation') })
  await expect(wrapped({}, ctx)).rejects.toMatchObject({ ruleId: 'APPROVAL_TIMEOUT' })
  expect(aborted).toBe(true)
})

it('enforces configured tool globs, path roots, and opt-in scanners', () => {
  const guard = createMcpGuard({
    allowedTools: ['read_*', 'db_*', 'shell_*'], deniedTools: ['read_private*'],
    allowedRootDirs: ['/workspace'], allowedHosts: ['localhost'],
    sqlGuardTools: ['db_*'], commandGuardTools: ['shell_*'],
  })
  const call = (name: string, args: object) => () => guard.inspectToolCall({ name, arguments: args }, ctx)
  expect(call('read_note', { path: '/workspace/notes' })).not.toThrow()
  expect(call('read_note', { url: 'http://localhost:9000/' })).not.toThrow()
  expect(call('read_private_note', {})).toThrow(expect.objectContaining({ ruleId: 'TOOL_DENIED' }))
  expect(call('read_note', { path: '/other/notes' })).toThrow(expect.objectContaining({ ruleId: 'PATH_DENIED' }))
  expect(call('db_read', { query: 'DELETE FROM sample' })).toThrow(expect.objectContaining({ ruleId: 'SQL_RISK' }))
  expect(call('shell_read', { command: 'echo first; echo second' })).toThrow(expect.objectContaining({ ruleId: 'COMMAND_RISK' }))
  const sanitized = createMcpGuard({ mode: 'SANITIZE' }).inspectToolResult('lookup', { value: '4111 1111 1111 1111' }, ctx)
  expect(sanitized).toEqual({ content: [{ type: 'text', text: '[REDACTED_PII]' }] })
})

it('preserves safe MCP fields, redacts spans, and applies trusted framing', () => {
  const original = {
    content: [
      { type: 'text', text: 'Prefix sk-FAKEsyntheticValue123456789 suffix' },
      { type: 'text', text: 'A benign line' },
    ],
    structuredContent: { note: 'Card 4111 1111 1111 1111 retained label', ok: true },
  }
  const events: AuditEvent[] = []
  const guard = createMcpGuard({
    mode: 'SANITIZE', outputFraming: '[Tool output]', onAudit(event) { events.push(event) },
  })
  expect(guard.inspectToolResult('lookup', original, ctx)).toEqual({
    content: [
      { type: 'text', text: '[Tool output]\nPrefix [REDACTED_KEY] suffix' },
      { type: 'text', text: '[Tool output]\nA benign line' },
    ],
    structuredContent: { note: 'Card [REDACTED_PII] retained label', ok: true },
  })
  expect(original.content[0].text).toContain('sk-')
  expect(events[0]).toMatchObject({ decision: 'SANITIZE', violations: [
    { ruleId: 'RESULT_SECRET' }, { ruleId: 'RESULT_PII' }, { ruleId: 'OUTPUT_FRAMED' },
  ] })
  const unsafeMetadata = { content: [], extra: { 'sk-FAKEsyntheticValue123456789': 'value' } }
  expect(guard.inspectToolResult('lookup', unsafeMetadata, ctx))
    .toEqual({ content: [{ type: 'text', text: '[REDACTED_KEY]' }] })
  expect(guard.inspectToolResult('lookup', { content: [{ type: 'text', text: 'Benign' }] }, ctx))
    .toEqual({ content: [{ type: 'text', text: '[Tool output]\nBenign' }] })
})
