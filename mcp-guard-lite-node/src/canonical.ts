import { createHash } from 'node:crypto'

const invalidJson = () => new TypeError('Value is outside the supported JSON domain')

function quoted(value: string): string {
  for (const character of value) {
    if (character.length === 1 && character >= '\ud800' && character <= '\udfff') {
      throw invalidJson()
    }
  }
  return JSON.stringify(value)
}

export interface JsonLimits {
  maxDepth?: number
  maxCollectionSize?: number
}

export function resolveJsonLimits(limits: JsonLimits): Required<JsonLimits> {
  const maxDepth = limits.maxDepth ?? 32
  const maxCollectionSize = limits.maxCollectionSize ?? 4096
  if (!Number.isSafeInteger(maxDepth) || maxDepth < 0 || maxDepth > 32 ||
      !Number.isSafeInteger(maxCollectionSize) || maxCollectionSize < 1 || maxCollectionSize > 4096) {
    throw invalidJson()
  }
  return { maxDepth, maxCollectionSize }
}

export function canonicalJson(value: unknown, maxBytes = 512 * 1024, limits: JsonLimits = {}): string {
  const { maxDepth, maxCollectionSize } = resolveJsonLimits(limits)
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) throw invalidJson()
  const output: string[] = []
  let remaining = maxBytes
  function append(part: string): void {
    remaining -= Buffer.byteLength(part)
    if (remaining < 0) throw new RangeError('JSON byte limit exceeded')
    output.push(part)
  }
  function appendString(value: string): void {
    if (value.length > remaining) throw new RangeError('JSON byte limit exceeded')
    append(quoted(value))
  }
  function visit(item: unknown, depth: number): void {
    if (depth > maxDepth) throw invalidJson()
    if (item === null || typeof item === 'boolean') {
      append(JSON.stringify(item))
    } else if (typeof item === 'number' && Number.isSafeInteger(item)) {
      append(String(item))
    } else if (typeof item === 'string') {
      appendString(item)
    } else if (Array.isArray(item)) {
      if (item.length > maxCollectionSize || Reflect.ownKeys(item).length !== item.length + 1) throw invalidJson()
      append('[')
      for (let i = 0; i < item.length; i++) {
        const descriptor = Object.getOwnPropertyDescriptor(item, i)
        if (!descriptor || !('value' in descriptor)) throw invalidJson()
        if (i) append(',')
        visit(descriptor.value, depth + 1)
      }
      append(']')
    } else if (typeof item === 'object' && [Object.prototype, null].includes(Object.getPrototypeOf(item))) {
      const keys = Reflect.ownKeys(item)
      if (keys.length > maxCollectionSize || !keys.every(key => typeof key === 'string')) throw invalidJson()
      keys.sort()
      append('{')
      for (const [index, key] of keys.entries()) {
        const descriptor = Object.getOwnPropertyDescriptor(item, key)
        if (!descriptor?.enumerable || !('value' in descriptor)) throw invalidJson()
        if (index) append(',')
        appendString(key)
        append(':')
        visit(descriptor.value, depth + 1)
      }
      append('}')
    } else {
      throw invalidJson()
    }
  }
  visit(value, 0)
  return output.join('')
}

export function fingerprint(value: unknown, maxBytes?: number): string {
  return createHash('sha256').update(canonicalJson(value, maxBytes)).digest('hex')
}

export function parseGuardJson(text: string, maxBytes = 512 * 1024, limits: JsonLimits = {}): unknown {
  const resolved = resolveJsonLimits(limits)
  const { maxDepth, maxCollectionSize } = resolved
  if (typeof text !== 'string' || !Number.isSafeInteger(maxBytes) || maxBytes < 1) throw invalidJson()
  if (text.length > maxBytes || Buffer.byteLength(text) > maxBytes) throw new RangeError('JSON byte limit exceeded')
  const token = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"|-?(?:0|[1-9][0-9]*)|true|false|null/y
  let cursor = 0

  function whitespace(): void {
    while (cursor < text.length && ' \t\r\n'.includes(text[cursor])) cursor++
  }

  function scalar(): string {
    token.lastIndex = cursor
    const match = token.exec(text)
    if (!match) throw invalidJson()
    cursor = token.lastIndex
    return match[0]
  }

  function visit(depth: number): void {
    if (depth > maxDepth) throw invalidJson()
    whitespace()
    const opening = text[cursor]
    if (opening !== '{' && opening !== '[') {
      scalar()
      return
    }

    cursor++
    const end = opening === '{' ? '}' : ']'
    whitespace()
    if (text[cursor] === end) {
      cursor++
      return
    }

    const keys = new Set<string>()
    for (let count = 0; count < maxCollectionSize; count++) {
      whitespace()
      if (opening === '{') {
        if (text[cursor] !== '"') throw invalidJson()
        const key: string = JSON.parse(scalar())
        if (keys.has(key)) throw invalidJson()
        keys.add(key)
        whitespace()
        if (text[cursor++] !== ':') throw invalidJson()
      }
      visit(depth + 1)
      whitespace()
      const delimiter = text[cursor++]
      if (delimiter === end) return
      if (delimiter !== ',') throw invalidJson()
    }
    throw invalidJson()
  }

  visit(0)
  whitespace()
  if (cursor !== text.length) throw invalidJson()
  const value: unknown = JSON.parse(text)
  canonicalJson(value, maxBytes, resolved)
  return value
}
