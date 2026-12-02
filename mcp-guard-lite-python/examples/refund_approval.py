"""Run a synthetic refund approval workflow with an in-memory ledger."""

import asyncio

from mcp_guard_lite import Config, Context, McpGuardBlockedError, create_mcp_guard, fingerprint

CONTEXT = Context("shop", "demo", "mock-refunds", "demo")
POLICY = {
    "schemaVersion": 1, "id": "refund-policy", "version": "1", "defaultAction": "allow",
    "rules": [{
        "id": "supervisor-approval", "action": "approval", "severity": "high", "mandatory": True,
        "match": {"toolName": "refund_order", "phase": "TOOL_CALL"},
    }],
}


def create_demo(votes):
    ledger = []
    reviews = []
    scripted_reviews = iter(votes)

    async def approve(request):
        displayed, allow, on_review = next(scripted_reviews)
        assert request["argumentsFingerprint"] == fingerprint(displayed)
        reviews.append(displayed.copy())
        if on_review is not None:
            on_review()
        return allow

    async def refund_handler(arguments, context):
        ledger.append(arguments.copy())
        return {"status": "recorded_in_mock_ledger"}

    guard = create_mcp_guard(Config(policy=POLICY, on_approval_required=approve))
    return guard.wrap_tool_handler("refund_order", refund_handler), ledger, reviews


async def expect_denied(refund, arguments):
    try:
        await refund(arguments, CONTEXT)
    except McpGuardBlockedError as error:
        assert error.rule_id == "APPROVAL_DENIED"
    else:
        raise AssertionError("Expected the guard to deny the refund")


async def main():
    order = {"orderId": "DEMO-1042", "amountCents": 2500}
    refund, ledger, _ = create_demo([(order.copy(), True, None)])
    await refund(order, CONTEXT)
    assert ledger == [order]
    print("Approved: $25.00 recorded in the mock ledger.")

    refund, ledger, _ = create_demo([(order.copy(), False, None)])
    await expect_denied(refund, order)
    assert ledger == []
    print("Denied: no refund was recorded.")

    amended = order.copy()
    revised = {**order, "amountCents": 3500}

    def change_amount():
        amended["amountCents"] = 3500

    refund, ledger, reviews = create_demo([
        (order.copy(), True, change_amount),
        (revised.copy(), True, None),
    ])
    await expect_denied(refund, amended)
    assert ledger == []
    print("Changed to $35.00 during review: the $25.00 approval was rejected.")
    await refund(amended, CONTEXT)
    assert [review["amountCents"] for review in reviews] == [2500, 3500]
    assert ledger == [revised]
    print("Fresh approval: $35.00 recorded in the mock ledger.")


if __name__ == "__main__":
    asyncio.run(main())
