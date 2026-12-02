import { readFileSync } from 'node:fs'
import { expect, it } from 'vitest'
import { parseGuardJson } from '../src/index.js'

const vectors = JSON.parse(readFileSync(new URL('../../shared-vectors/raw-json-vectors.json', import.meta.url), 'utf8'))

it('decodes raw JSON with duplicate, numeric, and byte checks', () => {
  for (const { text, value } of vectors.valid) expect(parseGuardJson(text)).toEqual(value)
  for (const text of vectors.invalid) expect(() => parseGuardJson(text)).toThrow(TypeError)
  expect(() => parseGuardJson('"é"', 3)).toThrow(RangeError)
})
