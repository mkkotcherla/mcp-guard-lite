import { toolMatcher } from './checks.js'

export interface CallCheckRequest {
  readonly applicationId: string
  readonly tenantId: string
  readonly serverId: string
  readonly sessionId: string
  readonly toolName: string
  readonly callJson: string
}

export type CallCheck = {
  id: string
  tools?: readonly string[]
  mandatory?: boolean
} & (
  { check: (request: CallCheckRequest) => boolean; asynchronous?: false } |
  { check: (request: CallCheckRequest, signal: AbortSignal) => Promise<boolean>; asynchronous: true }
)

export interface CallCheckConfig {
  callChecks?: readonly CallCheck[]
  filesystemCheck?: CallCheck
  dnsCheck?: CallCheck
  finalDestinationCheck?: CallCheck
  ruleTimeoutMs?: number
}

export function compileCallChecks(config: CallCheckConfig) {
  const hostChecks = [config.filesystemCheck, config.dnsCheck, config.finalDestinationCheck]
    .flatMap(rule => rule === undefined ? [] : [{ ...rule, mandatory: true as const }])
  const rules = [...(config.callChecks ?? []), ...hostChecks]
  const ids = new Set<string>()
  if (rules.length > 64) throw new TypeError('Too many call checks')
  return rules.map(rule => {
    if (typeof rule.id !== 'string' || rule.id.length > 128 || !/^[A-Za-z0-9]/.test(rule.id) ||
        /[^A-Za-z0-9_.:-]/.test(rule.id) || ids.has(rule.id) || typeof rule.check !== 'function' ||
        (rule.mandatory !== undefined && typeof rule.mandatory !== 'boolean') ||
        (rule.asynchronous !== undefined && typeof rule.asynchronous !== 'boolean')) {
      throw new TypeError('Invalid call check')
    }
    ids.add(rule.id)
    return { rule: { ...rule }, applies: toolMatcher(rule.tools ?? ['*']) }
  })
}
