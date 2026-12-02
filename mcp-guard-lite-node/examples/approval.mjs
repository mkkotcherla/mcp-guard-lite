import { createMcpGuard } from '../dist/index.mjs'
import { createInterface } from 'node:readline/promises'

const terminal = createInterface({ input: process.stdin, output: process.stdout })
const ctx = { applicationId: 'demo', tenantId: 'local', serverId: 'mock', sessionId: 'demo-session' }
const guard = createMcpGuard({
  policy: {
    schemaVersion: 1, id: 'example', version: '1', defaultAction: 'allow',
    rules: [{ id: 'review', action: 'approval', severity: 'high', mandatory: true,
      match: { toolName: 'mock_export', phase: 'TOOL_CALL' } }],
  },
  async onApprovalRequired(request, signal) {
    const answer = await terminal.question(`Approve ${request.toolName}? [y/N] `, { signal })
    return answer.trim().toLowerCase() === 'y'
  },
  onAudit(event) { console.log(JSON.stringify(event)) },
})
const exportTool = guard.wrapToolHandler('mock_export', () => ({
  content: [{ type: 'text', text: 'Synthetic export complete' }],
}))
try {
  console.log(await exportTool({ category: 'demo' }, ctx))
} catch (error) {
  console.log(error.ruleId)
} finally {
  terminal.close()
}
