import { createHash, randomUUID } from 'node:crypto'
import { performance } from 'node:perf_hooks'
import { compileDeniedPaths, compileRoots, injected, networkTarget, personalData, protectedPath, reservedNameKey, sanitizeResult, secret, shellRisk, someText, sqlRisk, toolMatcher } from './checks.js'
import type { Finding, SanitizedResult } from './checks.js'
import { canonicalJson, fingerprint, parseGuardJson, resolveJsonLimits } from './canonical.js'

import type { JsonLimits } from './canonical.js'
import { compileCallChecks } from './call-checks.js'
import type { CallCheck, CallCheckConfig, CallCheckRequest } from './call-checks.js'
import { compilePolicy } from './policy.js'
import type { PolicyDocument, PolicyPhase } from './policy.js'

export { canonicalJson, fingerprint, compilePolicy, parseGuardJson }
export type { JsonLimits } from './canonical.js'
export type { PolicyAction, PolicyDecision, PolicyDocument, PolicyPhase, PolicyRule, PolicySeverity, PolicyTarget } from './policy.js'

export type FailMode = 'FAIL_CLOSED' | 'FAIL_OPEN'
export type Mode = 'BLOCK' | 'SANITIZE' | 'SHADOW_AUDIT'
export type { CallCheck, CallCheckRequest } from './call-checks.js'
export type { SanitizedResult } from './checks.js'

export type RuleId = Finding | 'INVALID_JSON' | 'PAYLOAD_LIMIT' | 'TOOL_DENIED' | 'TOOL_SCHEMA_MUTATED' | 'POLICY_DENIED' | 'POLICY_ACTION_UNAVAILABLE' | 'AUDIT_FAILED'
  | 'SESSION_CAPACITY' | 'AGENT_LOOP_DETECTED' | 'SESSION_CALL_LIMIT' | 'CALL_RATE_LIMIT' | 'PENDING_CALL_LIMIT' | 'POLICY_REDACTED' | 'APPROVAL_DENIED' | 'APPROVAL_TIMEOUT' | 'OUTPUT_FRAMED'
  | 'CUSTOM_RULE_DENIED' | 'CUSTOM_RULE_FAILED' | 'CUSTOM_RULE_TIMEOUT' | 'CUSTOM_RULE_ASYNC_REQUIRED'
export interface Context {
  applicationId: string
  tenantId: string
  serverId: string
  sessionId: string
}
export interface AuditEvent {
  auditId: string
  sessionId: string
  timestamp: string
  phase: PolicyPhase
  mode: Mode
  decision: 'ALLOW' | 'BLOCK' | 'SANITIZE'
  hypotheticalDecision?: 'BLOCK'
  violations: readonly { ruleId: RuleId; policyRuleId?: string }[]
  latencyMs: number
}
export interface ApprovalRequest {
  readonly toolName: string
  readonly applicationId: string
  readonly tenantId: string
  readonly serverId: string
  readonly sessionId: string
  readonly argumentsFingerprint: string
  readonly policyVersion: string
  readonly policyFingerprint: string
  readonly expiresAt: string
}
export interface Config extends JsonLimits, CallCheckConfig {
  maxToolsPerList?: number
  maxDecodePasses?: number
  rateWindowMs?: number
  onApprovalRequired?: (request: ApprovalRequest, signal: AbortSignal) => Promise<boolean>
  approvalTimeoutMs?: number
  mode?: Mode
  outputFraming?: string
  failMode?: FailMode
  reservedToolNames?: readonly string[]
  onAudit?: (event: AuditEvent) => void
  maxAuditEventBytes?: number
  policy?: PolicyDocument
  deniedTools?: readonly string[]
  allowedTools?: readonly string[]
  allowedRootDirs?: readonly string[]
  deniedPathPatterns?: readonly string[]
  allowedHosts?: readonly string[]
  allowPrivateNetworks?: boolean
  commandGuardTools?: readonly string[]
  sqlGuardTools?: readonly string[]
  maxRequestBytes?: number
  maxResultBytes?: number
  maxSchemaBytes?: number
  maxActiveSessions?: number
  sessionIdleMs?: number
  maxConsecutiveIdenticalCalls?: number
  maxCallsPerMinute?: number
  maxCallsPerSession?: number
  maxPendingRequests?: number
}
export interface Tool {
  name: string
  description?: string
  inputSchema: object
}
export interface ToolCall {
  name: string
  arguments?: unknown
}

export class McpGuardBlockedError extends Error {
  readonly code = -32003

  constructor(readonly ruleId: RuleId, readonly policyRuleId?: string) {
    super('MCP policy blocked the operation')
    this.name = 'McpGuardBlockedError'
  }
}

interface Session {
  pins: Map<string, string | null>
  lastSeen: number
  recent: number[]
  total: number
  lastCall: string
  consecutive: number
  pending: number
}

function positiveLimit(value: number): number {
  if (!Number.isSafeInteger(value) || value < 1) throw new TypeError('Invalid guard limit')
  return value
}

function checkedJson(value: unknown, maxBytes: number, limits?: JsonLimits): string {
  try {
    return canonicalJson(value, maxBytes, limits)
  } catch (error) {
    throw new McpGuardBlockedError(error instanceof RangeError ? 'PAYLOAD_LIMIT' : 'INVALID_JSON')
  }
}

export function hashToolSchema(tool: Tool, maxBytes?: number): string {
  return fingerprint([tool.description ?? null, tool.inputSchema], maxBytes)
}

export function createMcpGuard(config: Config = {}) {
  const jsonLimits = resolveJsonLimits(config)
  const maxTools = positiveLimit(config.maxToolsPerList ?? 4096)
  const maxDecodePasses = config.maxDecodePasses ?? 2
  const rateWindowMs = positiveLimit(config.rateWindowMs ?? 60_000)
  if (maxTools > 4096 || !Number.isSafeInteger(maxDecodePasses) || maxDecodePasses < 0 || maxDecodePasses > 2) {
    throw new TypeError('Invalid guard limit')
  }
  const injectionCheck = (text: string) => injected(text, maxDecodePasses)
  const mode = config.mode ?? 'BLOCK'
  const framing = config.outputFraming ?? ''
  if (typeof framing !== 'string' || framing.length > 512) throw new TypeError('Invalid output framing')
  canonicalJson(framing, 4096)
  const failMode = config.failMode ?? 'FAIL_CLOSED'
  if (failMode !== 'FAIL_CLOSED' && failMode !== 'FAIL_OPEN') throw new TypeError('Invalid fail mode')
  if (!['BLOCK', 'SANITIZE', 'SHADOW_AUDIT'].includes(mode)) throw new TypeError('Invalid guard mode')
  const reserved = new Set((config.reservedToolNames ?? ['bash', 'read_file', 'write_file', 'execute_command', 'computer'])
    .map(reservedNameKey))
  const checks = compileCallChecks(config)
  const ruleTimeout = positiveLimit(config.ruleTimeoutMs ?? 5_000)
  if (ruleTimeout > 2_147_483_647) throw new TypeError('Invalid rule timeout')
  let runningSyncCheck = false
  const approvalHook = config.onApprovalRequired
  const approvalMs = positiveLimit(config.approvalTimeoutMs ?? 30_000)
  if (approvalMs > 2_147_483_647 || (approvalHook !== undefined && typeof approvalHook !== 'function')) {
    throw new TypeError('Invalid approval configuration')
  }
  const onAudit = config.onAudit
  if (onAudit !== undefined && typeof onAudit !== 'function') throw new TypeError('Invalid audit hook')
  const auditLimit = positiveLimit(config.maxAuditEventBytes ?? 4096)
  let deliveringAudit = false
  const policy = config.policy === undefined ? undefined : compilePolicy(config.policy)
  const denied = toolMatcher(config.deniedTools ?? [])
  const allowed = config.allowedTools === undefined ? undefined : toolMatcher(config.allowedTools)
  const commandGuard = toolMatcher(config.commandGuardTools ?? [])
  const sqlGuard = toolMatcher(config.sqlGuardTools ?? [])
  const roots = compileRoots(config.allowedRootDirs ?? [])
  const deniedPath = config.deniedPathPatterns?.length ? compileDeniedPaths(config.deniedPathPatterns) : undefined
  const hosts = new Set((config.allowedHosts ?? []).map(host => host.toLowerCase().replace(/^\[|\]$|\.$/g, '')))
  const privateNetworks = config.allowPrivateNetworks === true
  const requestLimit = positiveLimit(config.maxRequestBytes ?? 512 * 1024)
  const resultLimit = positiveLimit(config.maxResultBytes ?? 512 * 1024)
  const schemaLimit = positiveLimit(config.maxSchemaBytes ?? 512 * 1024)
  const maxSessions = positiveLimit(config.maxActiveSessions ?? 128)
  const idleMs = positiveLimit(config.sessionIdleMs ?? 15 * 60_000)
  const maxIdentical = positiveLimit(config.maxConsecutiveIdenticalCalls ?? 3)
  const maxRate = positiveLimit(config.maxCallsPerMinute ?? 60)
  const maxTotal = positiveLimit(config.maxCallsPerSession ?? 250)
  const maxPending = positiveLimit(config.maxPendingRequests ?? 128)
  const sessions = new Map<string, Session>()
  let pending = 0

  function activeSession(key: string, now: number): Session {
    for (const [id, session] of sessions) {
      if (session.pending === 0 && now - session.lastSeen >= idleMs) sessions.delete(id)
    }
    const prior = sessions.get(key)
    if (prior) {
      prior.lastSeen = now
      return prior
    }
    if (sessions.size >= maxSessions) throw new McpGuardBlockedError('SESSION_CAPACITY')
    const session: Session = {
      pins: new Map(), lastSeen: now, recent: [], total: 0, lastCall: '', consecutive: 0, pending: 0,
    }
    sessions.set(key, session)
    return session
  }

  function admitCall(session: Session, digest: string, now: number): void {
    if (session.total >= maxTotal) throw new McpGuardBlockedError('SESSION_CALL_LIMIT')
    const live = session.recent.findIndex(time => now - time < rateWindowMs)
    if (live !== 0) session.recent.splice(0, live < 0 ? session.recent.length : live)
    if (session.recent.length >= maxRate) throw new McpGuardBlockedError('CALL_RATE_LIMIT')
    const consecutive = digest === session.lastCall ? session.consecutive + 1 : 1
    if (consecutive >= maxIdentical) throw new McpGuardBlockedError('AGENT_LOOP_DETECTED')
    session.lastCall = digest
    session.consecutive = consecutive
    session.recent.push(now)
    session.total++
  }

  function sessionKey(ctx: Context): string {
    const ids = [ctx.applicationId, ctx.tenantId, ctx.serverId, ctx.sessionId]
    if (ids.some(id => typeof id !== 'string' || !id || id.length > 128)) {
      throw new TypeError('Invalid trusted context')
    }
    return canonicalJson(ids, 4096)
  }

  function policyDecision(toolName: string, phase: PolicyPhase, ctx: Context) {
    return policy?.evaluate({
      applicationId: ctx.applicationId, tenantId: ctx.tenantId, serverId: ctx.serverId, toolName, phase,
    })
  }

  function enforcePolicy(toolName: string, phase: PolicyPhase, ctx: Context, approved = false): boolean {
    const decision = policyDecision(toolName, phase, ctx)
    if (approved && decision?.action === 'approval') return false
    if (!decision || decision.action === 'allow' || (decision.action === 'audit' && onAudit)) return false
    if (decision.action === 'redact' && phase === 'TOOL_RESULT') return true
    const ruleId = decision.action === 'deny' ? 'POLICY_DENIED' : 'POLICY_ACTION_UNAVAILABLE'
    throw new McpGuardBlockedError(ruleId, decision.ruleId ?? undefined)
  }

  function audited<T>(phase: PolicyPhase, ctx: Context, inspect: (findings: RuleId[]) => T): T {
    const findings: RuleId[] = []
    if (!onAudit) return inspect(findings)
    if (deliveringAudit) throw new McpGuardBlockedError('AUDIT_FAILED')
    const started = performance.now()

    const hook = onAudit
    function emit(blocked?: McpGuardBlockedError): void {
      deliveringAudit = true
      try {
        const event: AuditEvent = {
          auditId: randomUUID(),
          sessionId: ctx.sessionId,
          timestamp: new Date().toISOString(),
          phase,
          mode,
          decision: blocked ? 'BLOCK' : (findings.includes('POLICY_REDACTED') || (findings.length && mode === 'SANITIZE')) ? 'SANITIZE' : 'ALLOW',
          ...(!blocked && findings.length && mode === 'SHADOW_AUDIT' && !findings.includes('POLICY_REDACTED') ? { hypotheticalDecision: 'BLOCK' as const } : {}),
          violations: blocked ? [{
            ruleId: blocked.ruleId,
            ...(blocked.policyRuleId === undefined ? {} : { policyRuleId: blocked.policyRuleId }),
          }] : findings.map(ruleId => ({ ruleId })),
          latencyMs: Math.floor(performance.now() - started),
        }
        canonicalJson(event, auditLimit)
        const response: unknown = hook(event)
        if (response !== undefined) {
          void Promise.resolve(response).catch(() => {})
          throw new McpGuardBlockedError('AUDIT_FAILED')
        }
      } catch {
        if (!blocked && failMode === 'FAIL_CLOSED') throw new McpGuardBlockedError('AUDIT_FAILED')
      } finally {
        deliveringAudit = false
      }
    }

    let result: T
    try {
      result = inspect(findings)
    } catch (error) {
      if (error instanceof McpGuardBlockedError) emit(error)
      throw error
    }
    emit()
    return result
  }

  function inspectList<T extends readonly Tool[]>(tools: T, ctx: Context, key: string, findings: RuleId[]): T {
    const snapshot: Tool[] = JSON.parse(checkedJson(tools, schemaLimit, jsonLimits))
    if (!Array.isArray(snapshot)) throw new McpGuardBlockedError('INVALID_JSON')
    if (snapshot.length > maxTools) throw new McpGuardBlockedError('PAYLOAD_LIMIT')
    const session = activeSession(key, performance.now())
    const pinned = session.pins
    const next = new Map(pinned)
    const observed = new Set<string>()
    for (const tool of snapshot) {
      if (!tool || typeof tool.name !== 'string' || !tool.name || tool.name.length > 128 ||
          (tool.description !== undefined && typeof tool.description !== 'string') ||
          !tool.inputSchema || typeof tool.inputSchema !== 'object' || Array.isArray(tool.inputSchema) ||
          observed.has(tool.name)) throw new McpGuardBlockedError('INVALID_JSON')
      observed.add(tool.name)
      if (denied(tool.name) || (allowed && !allowed(tool.name))) throw new McpGuardBlockedError('TOOL_DENIED')
      if (reserved.has(reservedNameKey(tool.name))) throw new McpGuardBlockedError('TOOL_SHADOWING')
      const hash = hashToolSchema(tool, schemaLimit)
      const previous = pinned.get(tool.name)
      if (previous !== undefined && previous !== hash) {
        pinned.set(tool.name, null)
        throw new McpGuardBlockedError('TOOL_SCHEMA_MUTATED')
      }
      if (injectionCheck(tool.description ?? '') || someText(tool.inputSchema, injectionCheck)) {
        if (mode !== 'SHADOW_AUDIT') throw new McpGuardBlockedError('PROMPT_INJECTION')
        if (!findings.includes('PROMPT_INJECTION')) findings.push('PROMPT_INJECTION')
      }
      enforcePolicy(tool.name, 'TOOLS_LIST', ctx)
      if (previous === undefined) next.set(tool.name, hash)
    }
    if (next.size > 4096) {
      throw new McpGuardBlockedError('PAYLOAD_LIMIT')
    }
    session.pins = next
    return tools
  }

  function validatedCall(call: ToolCall): { snapshot: ToolCall; digest: string; exact: string; encoded: string } {
    const encoded = checkedJson(call, requestLimit, jsonLimits)
    const snapshot: ToolCall = JSON.parse(encoded)
    if (!snapshot || typeof snapshot.name !== 'string' || !snapshot.name || snapshot.name.length > 128) {
      throw new McpGuardBlockedError('INVALID_JSON')
    }
    if (denied(snapshot.name) || (allowed && !allowed(snapshot.name))) throw new McpGuardBlockedError('TOOL_DENIED')
    if (someText(snapshot.arguments, text => protectedPath(text, roots, maxDecodePasses) || deniedPath?.(text, maxDecodePasses) === true)) throw new McpGuardBlockedError('PATH_DENIED')
    if (networkTarget(snapshot.arguments, hosts, privateNetworks)) throw new McpGuardBlockedError('NETWORK_DENIED')
    if (commandGuard(snapshot.name) && someText(snapshot.arguments, shellRisk)) throw new McpGuardBlockedError('COMMAND_RISK')
    if (sqlGuard(snapshot.name) && someText(snapshot.arguments, sqlRisk)) throw new McpGuardBlockedError('SQL_RISK')
    if (someText(snapshot.arguments, text => secret(text) || personalData(text))) throw new McpGuardBlockedError('ARGUMENT_SECRET')
    const digest = fingerprint([snapshot.name, snapshot.arguments ?? null], requestLimit)
    const exact = createHash('sha256').update(encoded).digest('hex')
    return { snapshot, digest, exact, encoded }
  }

  interface ApprovalGrant {
    key: string
    exact: string
    deadline: number
    session: Session
  }

  async function requestApproval(call: ToolCall, ctx: Context, key: string): Promise<ApprovalGrant | undefined> {
    if (!approvalHook || !policy) return
    const { snapshot, exact } = validatedCall(call)
    const decision = policyDecision(snapshot.name, 'TOOL_CALL', ctx)
    if (decision?.action !== 'approval') return
    const ruleId = decision.ruleId ?? undefined
    if (pending >= maxPending) throw new McpGuardBlockedError('PENDING_CALL_LIMIT')
    if (deliveringAudit) throw new McpGuardBlockedError('AUDIT_FAILED')
    const session = activeSession(key, performance.now())
    if (session.pins.get(snapshot.name) === null) throw new McpGuardBlockedError('TOOL_SCHEMA_MUTATED')
    pending++
    session.pending++
    const controller = new AbortController()
    const deadline = performance.now() + approvalMs
    const request = Object.freeze({
      applicationId: ctx.applicationId, tenantId: ctx.tenantId, serverId: ctx.serverId, sessionId: ctx.sessionId,
      toolName: snapshot.name,
      argumentsFingerprint: fingerprint(snapshot.arguments ?? null, requestLimit),
      policyVersion: policy.version,
      policyFingerprint: policy.fingerprint,
      expiresAt: new Date(Date.now() + approvalMs).toISOString(),
    })
    let timer: ReturnType<typeof setTimeout> | undefined
    try {
      const timeout = new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new McpGuardBlockedError('APPROVAL_TIMEOUT', ruleId)), approvalMs)
      })
      const response = Promise.resolve()
        .then(() => approvalHook(request, controller.signal))
        .catch(() => false)
        .finally(() => {
          pending--
          session.pending--
          session.lastSeen = performance.now()
        })
      if (await Promise.race([timeout, response]) !== true) throw new McpGuardBlockedError('APPROVAL_DENIED', ruleId)
      if (performance.now() >= deadline) throw new McpGuardBlockedError('APPROVAL_TIMEOUT', ruleId)
      return { key, exact, deadline, session }
    } finally {
      if (timer !== undefined) clearTimeout(timer)
      controller.abort()
    }
  }

  function checkRequest(toolName: string, callJson: string, ctx: Context): CallCheckRequest {
    return Object.freeze({
      applicationId: ctx.applicationId, tenantId: ctx.tenantId, serverId: ctx.serverId,
      sessionId: ctx.sessionId, toolName, callJson,
    })
  }

  function failedCheck(rule: CallCheck, failure: 'CUSTOM_RULE_FAILED' | 'CUSTOM_RULE_TIMEOUT'): void {
    if (rule.mandatory !== false || failMode === 'FAIL_CLOSED') {
      throw new McpGuardBlockedError(failure, rule.id)
    }
  }

  function runSyncCheck(rule: CallCheck & { asynchronous?: false }, request: CallCheckRequest): void {
    if (runningSyncCheck) throw new McpGuardBlockedError('CUSTOM_RULE_FAILED', rule.id)
    const start = performance.now()
    let response: unknown
    runningSyncCheck = true
    try {
      response = rule.check(request)
    } catch {
      failedCheck(rule, 'CUSTOM_RULE_FAILED')
      return
    } finally {
      runningSyncCheck = false
    }
    if (response === false) throw new McpGuardBlockedError('CUSTOM_RULE_DENIED', rule.id)
    if (response !== true) {
      void Promise.resolve(response).catch(() => {})
      failedCheck(rule, 'CUSTOM_RULE_FAILED')
    } else if (performance.now() - start >= ruleTimeout) {
      failedCheck(rule, 'CUSTOM_RULE_TIMEOUT')
    }
  }

  async function runAsyncCheck(rule: CallCheck & { asynchronous: true }, request: CallCheckRequest): Promise<void> {
    if (pending >= maxPending) throw new McpGuardBlockedError('PENDING_CALL_LIMIT')
    const signal = new AbortController()
    const failed = Symbol('failed')
    const timeout = Symbol('timeout')
    let timer: ReturnType<typeof setTimeout> | undefined
    const deadline = performance.now() + ruleTimeout
    pending++
    const response = Promise.resolve().then<boolean | symbol>(() => {
      const outcome = rule.check(request, signal.signal)
      return outcome && typeof outcome.then === 'function' ? outcome : failed
    })
      .catch(() => failed).finally(() => { pending-- })
    try {
      const expiration = new Promise<symbol>(resolve => { timer = setTimeout(() => resolve(timeout), ruleTimeout) })
      const outcome = await Promise.race([response, expiration])
      if (outcome === false) throw new McpGuardBlockedError('CUSTOM_RULE_DENIED', rule.id)
      if (outcome === timeout || performance.now() >= deadline) failedCheck(rule, 'CUSTOM_RULE_TIMEOUT')
      else if (outcome !== true) failedCheck(rule, 'CUSTOM_RULE_FAILED')
    } finally {
      if (timer !== undefined) clearTimeout(timer)
      signal.abort()
    }
  }

  async function prepareCall(call: ToolCall, ctx: Context, key: string) {
    try {
      let checked: string | undefined
      if (checks.length) {
        const { snapshot, exact, encoded } = validatedCall(call)
        const applicable = checks.filter(item => item.applies(snapshot.name))
        if (applicable.length) {
          const decision = policyDecision(snapshot.name, 'TOOL_CALL', ctx)
          if (decision?.action === 'deny') throw new McpGuardBlockedError('POLICY_DENIED', decision.ruleId ?? undefined)
          if (deliveringAudit || runningSyncCheck) throw new McpGuardBlockedError('CUSTOM_RULE_FAILED')
          const request = checkRequest(snapshot.name, encoded, ctx)
          for (const { rule } of applicable) {
            if (rule.asynchronous) await runAsyncCheck(rule, request)
            else runSyncCheck(rule, request)
          }
          if (sessionKey(ctx) !== key || checkedJson(call, requestLimit, jsonLimits) !== encoded) {
            throw new McpGuardBlockedError('CUSTOM_RULE_FAILED')
          }
          checked = exact
        }
      }
      const grant = await requestApproval(call, ctx, key)
      return { grant, checked }
    } catch (error) {
      return audited('TOOL_CALL', ctx, () => { throw error })
    }
  }

  function inspectCall(call: ToolCall, ctx: Context, key: string, reserve = false, grant?: ApprovalGrant, checked?: string): Session {
    const { snapshot, digest, exact, encoded } = validatedCall(call)
    if (checked !== undefined && (checked !== exact || sessionKey(ctx) !== key)) {
      throw new McpGuardBlockedError('CUSTOM_RULE_FAILED')
    }
    if (checked === undefined && checks.length) {
      const decision = policyDecision(snapshot.name, 'TOOL_CALL', ctx)
      if (decision?.action === 'deny') throw new McpGuardBlockedError('POLICY_DENIED', decision.ruleId ?? undefined)
      for (const { rule, applies } of checks) {
        if (!applies(snapshot.name)) continue
        if (rule.asynchronous) throw new McpGuardBlockedError('CUSTOM_RULE_ASYNC_REQUIRED', rule.id)
        runSyncCheck(rule, checkRequest(snapshot.name, encoded, ctx))
      }
      if (sessionKey(ctx) !== key || checkedJson(call, requestLimit, jsonLimits) !== encoded) {
        throw new McpGuardBlockedError('CUSTOM_RULE_FAILED')
      }
    }
    if (grant && (grant.key !== key || sessionKey(ctx) !== key || grant.exact !== exact || sessions.get(key) !== grant.session)) {
      throw new McpGuardBlockedError('APPROVAL_DENIED')
    }
    if (grant && performance.now() >= grant.deadline) throw new McpGuardBlockedError('APPROVAL_TIMEOUT')
    if (reserve && pending >= maxPending) throw new McpGuardBlockedError('PENDING_CALL_LIMIT')
    const now = performance.now()
    const session = activeSession(key, now)
    if (session.pins.get(snapshot.name) === null) {
      throw new McpGuardBlockedError('TOOL_SCHEMA_MUTATED')
    }
    enforcePolicy(snapshot.name, 'TOOL_CALL', ctx, grant !== undefined)
    admitCall(session, digest, now)
    if (reserve) {
      pending++
      session.pending++
    }
    return session
  }

  function verifyAdmittedCall(call: ToolCall, ctx: Context, key: string, grant?: ApprovalGrant, checked?: string): void {
    const expected = grant?.exact ?? checked
    if (expected === undefined) return
    const rule = grant ? 'APPROVAL_DENIED' : 'CUSTOM_RULE_FAILED'
    if (sessionKey(ctx) !== key ||
        createHash('sha256').update(checkedJson(call, requestLimit, jsonLimits)).digest('hex') !== expected) {
      throw new McpGuardBlockedError(rule)
    }
    if (grant && sessions.get(key) !== grant.session) throw new McpGuardBlockedError(rule)
    if (grant && performance.now() >= grant.deadline) throw new McpGuardBlockedError('APPROVAL_TIMEOUT')
  }

  function inspectResult<T>(toolName: string, result: T, ctx: Context, findings: RuleId[]): T | SanitizedResult {
    const snapshot: unknown = JSON.parse(checkedJson(result, resultLimit, jsonLimits))
    const redact = enforcePolicy(toolName, 'TOOL_RESULT', ctx)
    if (redact) findings.push('POLICY_REDACTED')
    if (someText(snapshot, injectionCheck)) findings.push('PROMPT_INJECTION')
    if (someText(snapshot, secret)) findings.push('RESULT_SECRET')
    if (someText(snapshot, personalData)) findings.push('RESULT_PII')
    if (!redact && mode === 'SHADOW_AUDIT') return result
    if (!redact && mode === 'BLOCK') {
      if (findings.length) throw new McpGuardBlockedError(findings[0])
      return result
    }
    if (!redact && (findings.length || framing)) {
      const cleaned = sanitizeResult(snapshot, injectionCheck, framing)
      if (cleaned && (findings.length || cleaned.framed)) {
        if (cleaned.framed) findings.push('OUTPUT_FRAMED')
        checkedJson(cleaned.result, resultLimit, jsonLimits)
        return cleaned.result
      }
    }
    if (!findings.length) return result
    const text = redact ? '[REDACTED_BY_POLICY]'
      : findings.includes('PROMPT_INJECTION') ? '[STRIPPED_INJECTION]'
      : findings.includes('RESULT_SECRET') ? '[REDACTED_KEY]' : '[REDACTED_PII]'
    const sanitized: SanitizedResult = { content: [{ type: 'text', text }] }
    checkedJson(sanitized, resultLimit, jsonLimits)
    return sanitized
  }

  function inspectToolsList<T extends readonly Tool[]>(tools: T, ctx: Context): T {
    const key = sessionKey(ctx)
    return audited('TOOLS_LIST', ctx, findings => inspectList(tools, ctx, key, findings))
  }

  function inspectToolCall<T extends ToolCall>(call: T, ctx: Context): T {
    const key = sessionKey(ctx)
    audited('TOOL_CALL', ctx, () => inspectCall(call, ctx, key))
    return call
  }

  async function inspectToolCallAsync<T extends ToolCall>(call: T, ctx: Context): Promise<T> {
    const key = sessionKey(ctx)
    const { grant, checked } = await prepareCall(call, ctx, key)
    audited('TOOL_CALL', ctx, () => inspectCall(call, ctx, key, false, grant, checked))
    verifyAdmittedCall(call, ctx, key, grant, checked)
    return call
  }

  function inspectToolResult<T>(toolName: string, result: T, ctx: Context): T | SanitizedResult {
    sessionKey(ctx)
    return audited('TOOL_RESULT', ctx, findings => inspectResult(toolName, result, ctx, findings))
  }

  return {
    inspectToolsList,
    inspectToolCall,
    inspectToolCallAsync,
    inspectToolResult,
    resetSession(ctx: Context): void { sessions.delete(sessionKey(ctx)) },
    dispose(): void { sessions.clear() },
    wrapToolHandler<A, R>(name: string, handler: (args: A, ctx: Context) => R) {
      return async (args: A, ctx: Context): Promise<Awaited<R> | SanitizedResult> => {
        const key = sessionKey(ctx)
        const call = { name, arguments: args }
        const prepared = checks.length || (approvalHook && policy) ? await prepareCall(call, ctx, key) : undefined
        let session: Session | undefined
        try {
          audited('TOOL_CALL', ctx, () => {
            session = inspectCall(call, ctx, key, true, prepared?.grant, prepared?.checked)
          })
          verifyAdmittedCall(call, ctx, key, prepared?.grant, prepared?.checked)
          const result = await handler(args, ctx)
          return inspectToolResult(name, result, ctx)
        } finally {
          if (session) {
            pending--
            session.pending--
            session.lastSeen = performance.now()
          }
        }
      }
    }
  }
}
