"""Run with PYTHONPATH=src python benchmarks/inspect_guard.py."""

import json
import math
from time import perf_counter_ns

from mcp_guard_lite import Config, Context, create_mcp_guard


def main():
    ctx = Context("bench", "bench", "mock", "bench")
    guard = create_mcp_guard(Config(max_calls_per_minute=5000, max_calls_per_session=5000))
    tools = [{"name": f"lookup_{i}", "inputSchema": {"type": "object"}} for i in range(20)]
    result = lambda size: {"content": [{"type": "text", "text": "a" * size}]}
    fast, large, repeated = (result(size) for size in (4096, 32768, 102400))
    near_miss = {"content": [{"type": "text", "text": "eyJx " * 20480}]}
    workloads = {
        "list20": lambda _: guard.inspect_tools_list(tools, ctx),
        "nestedCall": lambda i: guard.inspect_tool_call(
            {"name": "lookup", "arguments": {"query": {"parts": ["x", i]}}}, ctx,
        ),
        "result4KiB": lambda _: guard.inspect_tool_result("lookup", fast, ctx),
        "result32KiB": lambda _: guard.inspect_tool_result("lookup", large, ctx),
        "result100KiB": lambda _: guard.inspect_tool_result("lookup", repeated, ctx),
        "nearMiss100KiB": lambda _: guard.inspect_tool_result("lookup", near_miss, ctx),
    }
    for name, call in workloads.items():
        for i in range(100):
            call(i)
        samples = []
        for i in range(100, 1100):
            start = perf_counter_ns()
            call(i)
            samples.append((perf_counter_ns() - start) / 1e6)
        samples.sort()
        metrics = {f"p{p}": round(samples[math.ceil(p * len(samples) / 100) - 1], 3) for p in (50, 95, 99)}
        print(json.dumps({"name": name, **metrics}))


if __name__ == "__main__":
    main()
