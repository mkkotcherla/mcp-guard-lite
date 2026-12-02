import assert from 'node:assert/strict'
import { createMcpGuard, fingerprint, McpGuardBlockedError } from 'mcp-guard-lite'

const ctx = { applicationId: 'shop', tenantId: 'demo', serverId: 'mock-refunds', sessionId: 'demo' }
const policy = {
  schemaVersion: 1, id: 'refund-policy', version: '1', defaultAction: 'allow',
  rules: [{
    id: 'supervisor-approval', action: 'approval', severity: 'high', mandatory: true,
    match: { toolName: 'refund_order', phase: 'TOOL_CALL' },
  }],
}

function createDemo(votes) {
  const ledger = []
  const reviews = []
  const guard = createMcpGuard({
    policy,
    async onApprovalRequired(request) {
      const review = votes.shift()
      assert.ok(review, 'Unexpected approval request')
      assert.equal(request.argumentsFingerprint, fingerprint(review.displayed))
      reviews.push({ ...review.displayed })
      review.onReview?.()
      return review.approve
    },
  })
  const refund = guard.wrapToolHandler('refund_order', args => {
    ledger.push({ ...args })
    return { status: 'recorded_in_mock_ledger' }
  })
  return { refund, ledger, reviews }
}

const order = { orderId: 'DEMO-1042', amountCents: 2500 }
const approved = createDemo([{ displayed: { ...order }, approve: true }])
await approved.refund(order, ctx)
assert.deepEqual(approved.ledger, [order])
console.log('Approved: $25.00 recorded in the mock ledger.')

const denied = createDemo([{ displayed: { ...order }, approve: false }])
const isDenied = error => error instanceof McpGuardBlockedError && error.ruleId === 'APPROVAL_DENIED'
await assert.rejects(() => denied.refund(order, ctx), isDenied)
assert.deepEqual(denied.ledger, [])
console.log('Denied: no refund was recorded.')

const amended = { ...order }
const changed = createDemo([
  { displayed: { ...order }, approve: true, onReview() { amended.amountCents = 3500 } },
  { displayed: { ...order, amountCents: 3500 }, approve: true },
])
await assert.rejects(() => changed.refund(amended, ctx), isDenied)
assert.deepEqual(changed.ledger, [])
console.log('Changed to $35.00 during review: the $25.00 approval was rejected.')
await changed.refund(amended, ctx)
assert.deepEqual(changed.reviews.map(review => review.amountCents), [2500, 3500])
assert.deepEqual(changed.ledger, [{ ...order, amountCents: 3500 }])
console.log('Fresh approval: $35.00 recorded in the mock ledger.')
