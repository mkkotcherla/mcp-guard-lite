"""Trusted host restrictions for tool call admission."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
import re
from typing import TypedDict

from .checks import tool_matcher


class CallCheckRequest(TypedDict):
    applicationId: str
    tenantId: str
    serverId: str
    sessionId: str
    toolName: str
    callJson: str


@dataclass(frozen=True)
class CallCheck:
    id: str
    check: Callable[[CallCheckRequest], bool | Awaitable[bool]]
    tools: tuple[str, ...] = ("*",)
    mandatory: bool = True
    asynchronous: bool = False


def compile_call_checks(
    checks: tuple[CallCheck, ...],
) -> tuple[tuple[CallCheck, Callable[[str], bool]], ...]:
    if len(checks) > 64:
        raise ValueError("Too many call checks")
    ids: set[str] = set()
    compiled = []
    for rule in checks:
        if (not isinstance(rule.id, str) or len(rule.id) > 128
                or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]*", rule.id) is None
                or rule.id in ids or not callable(rule.check)
                or type(rule.mandatory) is not bool or type(rule.asynchronous) is not bool):
            raise ValueError("Invalid call check")
        ids.add(rule.id)
        compiled.append((rule, tool_matcher(rule.tools)))
    return tuple(compiled)
