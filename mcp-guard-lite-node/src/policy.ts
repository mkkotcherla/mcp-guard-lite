import { createHash } from 'node:crypto'
import { canonicalJson } from './canonical.js'

const phases = ['TOOLS_LIST', 'TOOL_CALL', 'TOOL_RESULT'] as const
const actions = ['audit', 'allow', 'redact', 'approval', 'deny'] as const
const severities = ['info', 'low', 'medium', 'high', 'critical'] as const
const selectorKeys = ['applicationId', 'tenantId', 'serverId', 'toolName', 'phase'] as const

export type PolicyPhase = typeof phases[number]
export type PolicyAction = typeof actions[number]
export type PolicySeverity = typeof severities[number]
export interface PolicyTarget {
  applicationId: string
  tenantId: string
  serverId: string
  toolName: string
  phase: PolicyPhase
}
export interface PolicyRule {
  id: string
  action: PolicyAction
  severity: PolicySeverity
  match?: Partial<PolicyTarget>
  exclude?: readonly Partial<PolicyTarget>[]
  enabled?: boolean
  mandatory?: boolean
}
export interface PolicyDocument {
  schemaVersion: 1
  id: string
  version: string
  defaultAction: 'allow' | 'deny'
  rules: readonly PolicyRule[]
}
export interface PolicyDecision {
  action: PolicyAction
  ruleId: string | null
  severity: PolicySeverity | null
  mandatory: boolean
  policyFingerprint: string
}

const invalid = (): never => { throw new TypeError('Invalid portable policy document') }

function object(value: unknown, allowed: readonly string[]): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return invalid()
  const record = value as Record<string, unknown>
  if (Object.keys(record).some(key => !allowed.includes(key))) return invalid()
  return record
}

function identifier(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 128 && /^[A-Za-z0-9]/.test(value) && !/[^A-Za-z0-9_.:-]/.test(value)
}

function selector(value: unknown): number {
  const fields = object(value, selectorKeys)
  for (const [key, entry] of Object.entries(fields)) {
    if (key === 'phase' ? !phases.some(phase => phase === entry) :
      typeof entry !== 'string' || !entry || entry.length > 128) invalid()
  }
  return Object.keys(fields).length
}

export function compilePolicy(input: unknown) {
  let encoded: string
  try {
    encoded = canonicalJson(input, 128 * 1024)
  } catch {
    return invalid()
  }
  const document = object(JSON.parse(encoded), ['schemaVersion', 'id', 'version', 'defaultAction', 'rules'])
  if (document.schemaVersion !== 1 || !identifier(document.id) || !identifier(document.version) ||
      (document.defaultAction !== 'allow' && document.defaultAction !== 'deny') ||
      !Array.isArray(document.rules) || document.rules.length > 256) return invalid()

  const ids = new Set<string>()
  const ranked = document.rules.map((entry: unknown) => {
    const rule = object(entry, ['id', 'action', 'severity', 'match', 'exclude', 'enabled', 'mandatory'])
    const { id, action, severity, match, exclude, enabled, mandatory } = rule
    if (!identifier(id) || ids.has(id) || !actions.some(item => item === action) ||
        !severities.some(item => item === severity) ||
        (enabled !== undefined && typeof enabled !== 'boolean') ||
        (mandatory !== undefined && typeof mandatory !== 'boolean') ||
        (mandatory === true && (enabled === false || exclude !== undefined || !['deny', 'approval', 'redact'].some(item => item === action)))) return invalid()
    ids.add(id)
    const specificity = match === undefined ? 0 : selector(match)
    if (exclude !== undefined) {
      if (!Array.isArray(exclude) || exclude.length > 32) return invalid()
      for (const item of exclude) if (selector(item) === 0) return invalid()
    }
    const typed = rule as unknown as PolicyRule
    if (typed.action === 'redact' && typed.match?.phase !== 'TOOL_RESULT') return invalid()
    if (typed.action === 'approval' && typed.match?.phase !== 'TOOL_CALL') return invalid()
    return { rule: typed, specificity }
  })

  ranked.sort((left, right) =>
    actions.indexOf(right.rule.action) - actions.indexOf(left.rule.action) ||
    Number(Boolean(right.rule.mandatory)) - Number(Boolean(left.rule.mandatory)) ||
    right.specificity - left.specificity ||
    (left.rule.id < right.rule.id ? -1 : 1))
  const policyFingerprint = createHash('sha256').update(encoded).digest('hex')
  const { id, version, defaultAction } = document

  function matches(match: Partial<PolicyTarget>, target: PolicyTarget): boolean {
    return selectorKeys.every(key => match[key] === undefined || match[key] === target[key])
  }

  return Object.freeze({
    id,
    version,
    fingerprint: policyFingerprint,
    evaluate(target: PolicyTarget): PolicyDecision {
      const applicable = ranked.find(({ rule }) => rule.enabled !== false &&
        matches(rule.match ?? {}, target) && !rule.exclude?.some(item => matches(item, target)))
      const winner = applicable?.rule
      const effective = winner?.action === 'audit' && defaultAction === 'deny' ? undefined : winner
      return {
        action: effective?.action ?? defaultAction,
        ruleId: effective?.id ?? null,
        severity: effective?.severity ?? null,
        mandatory: effective?.mandatory ?? false,
        policyFingerprint,
      }
    },
  })
}
