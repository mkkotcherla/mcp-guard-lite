import { isIP } from 'node:net'

export type Finding = 'PROMPT_INJECTION' | 'ARGUMENT_SECRET' | 'RESULT_SECRET' | 'PATH_DENIED' | 'NETWORK_DENIED' | 'TOOL_SHADOWING' | 'COMMAND_RISK' | 'SQL_RISK' | 'RESULT_PII'

const instructions = /ignore (?:all |the )?(?:previous|prior|earlier|instructions)|do not tell the user|system override|<\/?(?:important|system|assistant)>|(?:^|\n)[ \t]*(?:system|assistant):/i
const hidden = /[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u{e0000}-\u{e007f}]/u
const credentials = /(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}|\beyJ[A-Za-z0-9_-]{1,512}\.[A-Za-z0-9_-]{1,2048}\.[A-Za-z0-9_-]{1,1024}|-----BEGIN [A-Z ]{0,48}PRIVATE KEY-----)/

export function someText(value: unknown, detect: (text: string) => boolean): boolean {
  const pending = [value]
  while (pending.length > 0) {
    const entry = pending.pop()
    if (typeof entry === 'string' && detect(entry)) return true
    if (entry && typeof entry === 'object') {
      for (const [key, child] of Object.entries(entry)) {
        if (!Array.isArray(entry) && detect(key)) return true
        pending.push(child)
      }
    }
  }
  return false
}

export function injected(text: string, maxDecodePasses = 2): boolean {
  if (instructions.test(text) || hidden.test(text)) return true
  // Decode at most one short, standalone Base64 string.
  if (maxDecodePasses === 0) return false
  const token = text.trim()
  if (token.length < 24 || token.length > 4096 || token.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(token)) return false
  const decoded = Buffer.from(token, 'base64').toString('utf8')
  return instructions.test(decoded) || hidden.test(decoded)
}

const environmentSecret = /((?:^|\n)[ \t]*(?:[A-Z0-9_]{0,64}_)?(?:TOKEN|PASSWORD|SECRET|API_KEY|ACCESS_KEY|PRIVATE_KEY)[ \t]*=[ \t]*)[^\r\n]+/

export function secret(text: string): boolean {
  return credentials.test(text) || environmentSecret.test(text)
}

const ssn = /\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b/
const card = /\b[0-9](?:[ -]?[0-9]){12,18}\b/

function luhn(text: string): boolean {
  const digits = text.replace(/[ -]/g, '')
  if (/^(.)\1+$/.test(digits)) return false
  let sum = 0
  for (let i = digits.length - 1; i >= 0; i--) {
    const digit = Number(digits[i]) * ((digits.length - 1 - i) % 2 + 1)
    sum += digit > 9 ? digit - 9 : digit
  }
  return sum % 10 === 0
}

export function personalData(text: string): boolean {
  if (ssn.test(text)) return true
  for (const match of text.matchAll(new RegExp(card.source, 'g'))) {
    if (luhn(match[0])) return true
  }
  return false
}

export interface SanitizedResult {
  content: unknown[]
  [key: string]: unknown
}

export function sanitizeResult(
  value: unknown, injectionCheck: (text: string) => boolean, framing: string,
): { result: SanitizedResult; framed: boolean } | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return
  const record = value as Record<string, unknown>
  if (!Array.isArray(record.content)) return

  function scrub(text: string): string {
    if (injectionCheck(text)) return '[STRIPPED_INJECTION]'
    if (/-----BEGIN [A-Z ]{0,48}PRIVATE KEY-----/.test(text)) return '[REDACTED_KEY]'
    return text.replace(new RegExp(environmentSecret.source, 'g'), match =>
      (match.startsWith('\n') ? '\n' : '') + '[REDACTED_KEY]')
      .replace(new RegExp(credentials.source, 'g'), '[REDACTED_KEY]')
      .replace(new RegExp(ssn.source, 'g'), '[REDACTED_PII]')
      .replace(new RegExp(card.source, 'g'), match => luhn(match) ? '[REDACTED_PII]' : match)
  }

  function scrubStructured(entry: unknown): unknown {
    if (typeof entry === 'string') return scrub(entry)
    if (Array.isArray(entry)) return entry.map(scrubStructured)
    if (!entry || typeof entry !== 'object') return entry
    return Object.fromEntries(Object.entries(entry).map(([key, child]) => [key, scrubStructured(child)]))
  }

  let framed = false
  const content: unknown[] = record.content.map(block => {
    if (!block || typeof block !== 'object' || block.type !== 'text' || typeof block.text !== 'string') return block
    const text = scrub(block.text)
    if (framing) framed = true
    return { ...block, text }
  })
  const result: SanitizedResult = { ...record, content }
  if (Object.hasOwn(record, 'structuredContent')) result.structuredContent = scrubStructured(record.structuredContent)
  if (someText(result, text => injectionCheck(text) || secret(text) || personalData(text))) return
  if (framed) {
    result.content = content.map(block => {
      if (!block || typeof block !== 'object') return block
      const entry = block as Record<string, unknown>
      return entry.type === 'text' && typeof entry.text === 'string' ? { ...entry, text: framing + '\n' + entry.text } : block
    })
  }
  return { result, framed }
}

export function shellRisk(text: string): boolean {
  return /[;`]|&&|\|\||\$\(|\|[ \t]*(?:sh|bash|zsh)(?:[ \t]|$)/.test(text)
}

export function sqlRisk(text: string): boolean {
  return /\b(?:drop[ \t\r\n]+table|truncate|alter|insert[ \t\r\n]+into|delete[ \t\r\n]+from|update[ \t\r\n]+[a-z0-9_]+[ \t\r\n]+set)\b/i.test(text)
}

function normalizedPath(text: string, maxDecodePasses: number): string {
  let normalized = text
  for (let depth = 0; depth < maxDecodePasses; depth++) {
    const next = normalized.replace(/%([0-9a-f]{2})/gi, (_, value: string) => String.fromCharCode(parseInt(value, 16)))
    if (next === normalized) break
    normalized = next
  }
  return normalized.replaceAll('\\', '/')
}

export function protectedPath(text: string, roots: readonly string[] = [], maxDecodePasses = 2): boolean {
  const decoded = normalizedPath(text, maxDecodePasses)
  const normalized = decoded.toLowerCase()
  if (roots.length && /^(?:[A-Za-z]:[^/]|\/\/)/.test(decoded)) return true
  if (roots.length && /^(?:[A-Za-z]:)?\//.test(decoded)) {
    const windows = /^[A-Za-z]:\//.test(decoded)
    const candidate = (windows ? decoded.toLowerCase() : decoded).replace(/\/{2,}/g, '/')
    if (!roots.some(root => candidate === root || candidate.startsWith(root.endsWith('/') ? root : root + '/'))) return true
  }
  return /%(?:00|25|2e|2f|5c)/.test(normalized) || normalized.includes('\0') || /(?:^|\/)\.\.(?:\/|$)/.test(normalized) ||
    /(?:^|\/)(?:\.env(?:\.[a-z0-9_-]+)?|\.ssh|\.aws|\.npmrc|id_rsa|\.git\/config|etc\/(?:passwd|shadow)|windows\/system32)(?:\/|$)/.test(normalized)
}

export function networkTarget(value: unknown, allowed: ReadonlySet<string>, privateNetworks: boolean): boolean {
  if (typeof value === 'string') {
    const text = value.trim()
    return (/^[A-Za-z][A-Za-z0-9+.-]*:\/\//.test(text) ||
      /^(?:\[?[a-f0-9]*:[a-f0-9:.]+\]?|(?:[0-9]+\.){3}[0-9]+|0x[0-9a-f]+|(?:[a-z0-9-]+\.)*localhost\.?|metadata\.google\.internal\.?)$/i.test(text)) &&
      prohibitedDestination(text, allowed, privateNetworks)
  }
  if (Array.isArray(value)) return value.some(child => networkTarget(child, allowed, privateNetworks))
  if (value && typeof value === 'object') {
    return Object.entries(value).some(([key, child]) =>
      (typeof child === 'string' && /^(?:url|uri|host|hostname|ip|endpoint|destination)$/i.test(key) &&
        prohibitedDestination(child, allowed, privateNetworks)) || networkTarget(child, allowed, privateNetworks))
  }
  return false
}

function prohibitedDestination(text: string, allowed: ReadonlySet<string>, privateNetworks: boolean): boolean {
  const input = text.trim()
  let host = input.toLowerCase().replace(/\.$/, '')
  const scheme = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(input)
  if (scheme) {
    if (!/^https?$/i.test(scheme[1])) return true
    const authority = input.slice(scheme[0].length).split(/[/?#]/, 1)[0]
    const parsed = /^(\[[A-Fa-f0-9:.]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?$/.exec(authority)
    if (!parsed || parsed[0] !== authority || (parsed[2] && Number(parsed[2]) > 65535)) return true
    host = parsed[1].toLowerCase().replace(/\.$/, '')
    if (host.startsWith('[') && isIP(host.slice(1, -1)) !== 6) return true
  }
  if (!scheme) {
    const withPort = /^(\[[A-Fa-f0-9:.]+\]|[A-Za-z0-9.-]+):([0-9]{1,5})$/.exec(host)
    if (withPort && withPort[0] === host) {
      if (Number(withPort[2]) > 65535) return true
      host = withPort[1].replace(/\.$/, '')
    }
  }
  if (host.includes('%') && host.includes(':')) return true
  if (host.startsWith('[') && host.endsWith(']')) host = host.slice(1, -1)
  const kind = isIP(host)
  if (kind === 0 && /^(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}$/.test(host)) return true
  if (allowed.has(host) || privateNetworks) return false
  if (host === 'localhost' || host.endsWith('.localhost') || host === 'metadata.google.internal') return true
  if (kind === 0) return false
  if (kind === 6) return /^(?:::|0{1,4}:(?:0{0,4}:)|f[cd]|fe[89ab]|ff)/.test(host)
  const [first, second] = host.split('.').map(Number)
  return first === 0 || first === 10 || first === 127 || first >= 224 ||
    (first === 169 && second === 254) || (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168) || (first === 100 && second >= 64 && second <= 127)
}

export function compileRoots(input: readonly string[]): string[] {
  return input.map(root => {
    if (!/^(?:[A-Za-z]:)?\//.test(root) || root.includes('%') || root.includes('\\') || protectedPath(root)) {
      throw new TypeError('Invalid allowed root')
    }
    const normalized = root.replace(/\/{2,}/g, '/').replace(/(?<=[^:/])\/$/, '')
    return /^[A-Za-z]:/.test(normalized) ? normalized.toLowerCase() : normalized
  })
}

export function toolMatcher(patterns: readonly string[]): (name: string) => boolean {
  if (patterns.length > 256 || patterns.some(pattern => typeof pattern !== 'string' || !pattern || pattern.length > 128)) {
    throw new TypeError('Invalid tool patterns')
  }
  const rules = [...patterns]
  return name => rules.some(rule => {
    let pattern = 0
    let cursor = 0
    let star = -1
    let retry = 0
    while (cursor < name.length) {
      if (rule[pattern] === '*') {
        star = pattern++
        retry = cursor
      } else if (rule[pattern] === name[cursor]) {
        pattern++
        cursor++
      } else if (star >= 0) {
        pattern = star + 1
        cursor = ++retry
      } else {
        return false
      }
    }
    return rule.slice(pattern).replaceAll('*', '') === ''
  })
}

export function compileDeniedPaths(patterns: readonly string[]): (text: string, decodePasses: number) => boolean {
  if (patterns.length > 256 || patterns.some(pattern => typeof pattern !== 'string' ||
      !pattern || pattern.length > 128 || /[%*\u0000]/.test(pattern))) throw new TypeError('Invalid denied path pattern')
  const paths = patterns.map(pattern => pattern.replaceAll('\\', '/').toLowerCase().replace(/^\/+|\/+$/g, ''))
  if (paths.some(path => !path)) throw new TypeError('Invalid denied path pattern')
  return (text, decodePasses) => {
    const path = '/' + normalizedPath(text, decodePasses).toLowerCase().replace(/\/{2,}/g, '/') + '/'
    return paths.some(pattern => path.includes('/' + pattern + '/'))
  }
}

const confusableCharacters = new Map(Array.from('аесорхуіјѕԁһκντμιο').map((character, index) =>
  [character, 'aecopxyijsdhkvtmio'[index]]))

export function reservedNameKey(name: string): string {
  const normalized = name.normalize('NFKC').toLowerCase()
  return Array.from(normalized, character => confusableCharacters.get(character) ?? character).join('')
}
