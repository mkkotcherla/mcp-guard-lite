import { performance } from 'node:perf_hooks'
import { createMcpGuard } from '../dist/index.mjs'

const ctx = { applicationId: 'bench', tenantId: 'bench', serverId: 'mock', sessionId: 'bench' }
const guard = createMcpGuard({ maxCallsPerMinute: 5000, maxCallsPerSession: 5000 })
const tools = Array.from({ length: 20 }, (_, i) => ({ name: 'lookup_' + i, inputSchema: { type: 'object' } }))
const result = size => ({ content: [{ type: 'text', text: 'a'.repeat(size) }] })
const fast = result(4096)
const large = result(32768)
const repeated = result(100 * 1024)
const nearMiss = { content: [{ type: 'text', text: 'eyJx '.repeat(20480) }] }
const workloads = {
  list20: () => guard.inspectToolsList(tools, ctx),
  nestedCall: i => guard.inspectToolCall({ name: 'lookup', arguments: { query: { parts: ['x', i] } } }, ctx),
  result4KiB: () => guard.inspectToolResult('lookup', fast, ctx),
  result32KiB: () => guard.inspectToolResult('lookup', large, ctx),
  result100KiB: () => guard.inspectToolResult('lookup', repeated, ctx),
  nearMiss100KiB: () => guard.inspectToolResult('lookup', nearMiss, ctx),
}
for (const [name, call] of Object.entries(workloads)) {
  for (let i = 0; i < 100; i++) call(i)
  const times = []
  for (let i = 100; i < 1100; i++) {
    const start = performance.now()
    call(i)
    times.push(performance.now() - start)
  }
  times.sort((a, b) => a - b)
  const metrics = Object.fromEntries([50, 95, 99].map(p => ['p' + p, +times[Math.ceil(p * times.length / 100) - 1].toFixed(3)]))
  console.log(JSON.stringify({ name, ...metrics }))
}
