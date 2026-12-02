import { createMcpGuard, parseGuardJson } from '../dist/index.mjs'

const ctx = { applicationId: 'demo', tenantId: 'local', serverId: 'mock', sessionId: 'demo-session' }
const guard = createMcpGuard({
  finalDestinationCheck: {
    id: 'demo-destination',
    tools: ['mock_fetch'],
    asynchronous: true,
    async check(request) {
      const call = parseGuardJson(request.callJson)
      return call.arguments?.destination === 'https://example.com/demo'
    },
  },
})
const mockFetch = guard.wrapToolHandler('mock_fetch', () => ({ content: [{ type: 'text', text: 'Mock result' }] }))
console.log(await mockFetch({ destination: 'https://example.com/demo' }, ctx))
