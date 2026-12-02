"""Standalone MCP policy guard."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
from datetime import datetime, timedelta, timezone
from time import perf_counter_ns
from uuid import uuid4
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from threading import RLock, local
from typing import Literal, TypedDict, TypeVar, cast

from .canonical import canonical_json as canonical_json
from .canonical import fingerprint as fingerprint
from .canonical import parse_guard_json as parse_guard_json
from .canonical import validate_json_limits

from .call_checks import CallCheck as CallCheck, CallCheckRequest as CallCheckRequest, compile_call_checks
from .checks import (
    compile_denied_paths, compile_roots, injected, network_target, personal_data, protected_path, reserved_name_key, sanitize_result, secret, shell_risk,
    some_text, sql_risk, tool_matcher,
)
from .policy import PolicyDecision, PolicyPhase, compile_policy as compile_policy

RuleId = Literal["INVALID_JSON", "PAYLOAD_LIMIT", "TOOL_DENIED", "TOOL_SCHEMA_MUTATED",
                 "POLICY_DENIED", "POLICY_ACTION_UNAVAILABLE", "AUDIT_FAILED",
                 "SESSION_CAPACITY", "AGENT_LOOP_DETECTED", "SESSION_CALL_LIMIT",
                 "CALL_RATE_LIMIT", "PENDING_CALL_LIMIT", "POLICY_REDACTED",
                 "PROMPT_INJECTION", "ARGUMENT_SECRET", "RESULT_SECRET", "PATH_DENIED",
                 "NETWORK_DENIED", "TOOL_SHADOWING", "APPROVAL_DENIED", "APPROVAL_TIMEOUT",
                 "COMMAND_RISK", "SQL_RISK", "RESULT_PII", "OUTPUT_FRAMED",
                 "CUSTOM_RULE_DENIED", "CUSTOM_RULE_FAILED", "CUSTOM_RULE_TIMEOUT", "CUSTOM_RULE_ASYNC_REQUIRED"]
Mode = Literal["BLOCK", "SANITIZE", "SHADOW_AUDIT"]
FailMode = Literal["FAIL_CLOSED", "FAIL_OPEN"]


SanitizedResult = dict[str, object]


T = TypeVar("T")
A = TypeVar("A")
R = TypeVar("R")
DEFAULT_LIMIT = 512 * 1024


class AuditViolation(TypedDict, total=False):
    ruleId: RuleId
    policyRuleId: str


class _OptionalAuditEvent(TypedDict, total=False):
    hypotheticalDecision: Literal["BLOCK"]


class AuditEvent(_OptionalAuditEvent):
    auditId: str
    sessionId: str
    timestamp: str
    phase: PolicyPhase
    mode: Mode
    decision: Literal["ALLOW", "BLOCK", "SANITIZE"]
    violations: list[AuditViolation]
    latencyMs: int


@dataclass(frozen=True)
class Context:
    application_id: str
    tenant_id: str
    server_id: str
    session_id: str


class ApprovalRequest(TypedDict):
    applicationId: str
    tenantId: str
    serverId: str
    sessionId: str
    toolName: str
    argumentsFingerprint: str
    policyVersion: str
    policyFingerprint: str
    expiresAt: str


@dataclass(frozen=True)
class _ApprovalGrant:
    key: str
    exact: str
    deadline: int
    session: _Session


@dataclass(frozen=True)
class Config:
    denied_tools: tuple[str, ...] = ()
    max_request_bytes: int = DEFAULT_LIMIT
    max_result_bytes: int = DEFAULT_LIMIT
    max_schema_bytes: int = DEFAULT_LIMIT
    policy: object = None
    on_audit: Callable[[AuditEvent], None] | None = None
    max_audit_event_bytes: int = 4096
    max_depth: int = 32
    max_collection_size: int = 4096
    max_tools_per_list: int = 4096
    max_decode_passes: int = 2
    rate_window_ms: int = 60_000
    max_active_sessions: int = 128
    session_idle_ms: int = 15 * 60_000
    max_consecutive_identical_calls: int = 3
    max_calls_per_minute: int = 60
    max_calls_per_session: int = 250
    max_pending_requests: int = 128
    mode: Mode = "BLOCK"
    output_framing: str = ""
    fail_mode: FailMode = "FAIL_CLOSED"
    on_approval_required: Callable[[ApprovalRequest], Awaitable[bool]] | None = None
    approval_timeout_ms: int = 30_000
    allowed_tools: tuple[str, ...] | None = None
    allowed_root_dirs: tuple[str, ...] = ()
    denied_path_patterns: tuple[str, ...] = ()
    allowed_hosts: tuple[str, ...] = ()
    allow_private_networks: bool = False
    command_guard_tools: tuple[str, ...] = ()
    sql_guard_tools: tuple[str, ...] = ()
    call_checks: tuple[CallCheck, ...] = ()
    filesystem_check: CallCheck | None = None
    dns_check: CallCheck | None = None
    final_destination_check: CallCheck | None = None
    rule_timeout_ms: int = 5_000
    reserved_tool_names: tuple[str, ...] = ("bash", "read_file", "write_file", "execute_command", "computer")


@dataclass
class _Session:
    last_seen: int
    pins: dict[str, str | None] = field(default_factory=dict)
    recent: deque[int] = field(default_factory=deque)
    total: int = 0
    last_call: str = ""
    consecutive: int = 0
    pending: int = 0


class McpGuardBlockedError(Exception):
    code = -32003

    def __init__(self, rule_id: RuleId, policy_rule_id: str | None = None) -> None:
        super().__init__("MCP policy blocked the operation")
        self.rule_id = rule_id
        self.policy_rule_id = policy_rule_id


def _checked_json(value: object, max_bytes: int, *, max_depth: int = 32, max_collection_size: int = 4096) -> str:
    try:
        return canonical_json(value, max_bytes, max_depth=max_depth, max_collection_size=max_collection_size)
    except OverflowError:
        raise McpGuardBlockedError("PAYLOAD_LIMIT") from None
    except ValueError:
        raise McpGuardBlockedError("INVALID_JSON") from None


def hash_tool_schema(tool: dict[str, object], max_bytes: int = DEFAULT_LIMIT) -> str:
    return fingerprint([tool.get("description"), tool["inputSchema"]], max_bytes)


class McpGuard:
    def __init__(self, config: Config) -> None:
        if type(config.rule_timeout_ms) is not int or not 1 <= config.rule_timeout_ms <= 2_147_483_647:
            raise ValueError("Invalid rule timeout")
        host_checks = tuple(replace(check, mandatory=True) for check in
                            (config.filesystem_check, config.dns_check, config.final_destination_check) if check is not None)
        self._checks = compile_call_checks(config.call_checks + host_checks)
        self._check_state = local()
        if not isinstance(config.output_framing, str) or len(config.output_framing.encode("utf-16-le", "surrogatepass")) > 1024:
            raise ValueError("Invalid output framing")
        canonical_json(config.output_framing, 4096)
        validate_json_limits(config.max_depth, config.max_collection_size)
        if (type(config.max_tools_per_list) is not int or not 1 <= config.max_tools_per_list <= 4096
                or type(config.max_decode_passes) is not int or not 0 <= config.max_decode_passes <= 2):
            raise ValueError("Invalid guard limit")
        for limit in (config.max_request_bytes, config.max_result_bytes, config.max_schema_bytes,
                      config.max_audit_event_bytes, config.max_active_sessions, config.session_idle_ms,
                      config.max_consecutive_identical_calls, config.max_calls_per_minute,
                      config.max_calls_per_session, config.max_pending_requests, config.rate_window_ms):
            if type(limit) is not int or not 1 <= limit <= 2**53 - 1:
                raise ValueError("Invalid guard limit")
        if (type(config.approval_timeout_ms) is not int or not 1 <= config.approval_timeout_ms <= 2_147_483_647
                or (config.on_approval_required is not None and not callable(config.on_approval_required))):
            raise ValueError("Invalid approval configuration")
        if config.fail_mode not in ("FAIL_CLOSED", "FAIL_OPEN"):
            raise ValueError("Invalid fail mode")
        if config.mode not in ("BLOCK", "SANITIZE", "SHADOW_AUDIT"):
            raise ValueError("Invalid guard mode")
        self._reserved = frozenset(reserved_name_key(name) for name in config.reserved_tool_names)
        self._policy = None if config.policy is None else compile_policy(config.policy)
        if config.on_audit is not None and not callable(config.on_audit):
            raise ValueError("Invalid audit hook")
        self._audit_state = local()
        self._config = config
        self._denied = tool_matcher(config.denied_tools)
        self._allowed = None if config.allowed_tools is None else tool_matcher(config.allowed_tools)
        self._command_guard = tool_matcher(config.command_guard_tools)
        self._sql_guard = tool_matcher(config.sql_guard_tools)
        self._roots = compile_roots(config.allowed_root_dirs)
        self._denied_path = compile_denied_paths(config.denied_path_patterns) if config.denied_path_patterns else None
        self._hosts = frozenset(host.lower().removesuffix(".").removeprefix("[").removesuffix("]")
                                for host in config.allowed_hosts)
        self._sessions: dict[str, _Session] = {}
        self._pending = 0
        self._lock = RLock()

    def _active_session(self, key: str, now: int) -> _Session:
        idle_ns = self._config.session_idle_ms * 1_000_000
        expired = [identity for identity, session in self._sessions.items()
                   if session.pending == 0 and now - session.last_seen >= idle_ns]
        for identity in expired:
            del self._sessions[identity]
        prior = self._sessions.get(key)
        if prior is not None:
            prior.last_seen = now
            return prior
        if len(self._sessions) >= self._config.max_active_sessions:
            raise McpGuardBlockedError("SESSION_CAPACITY")
        session = _Session(now)
        self._sessions[key] = session
        return session

    def _admit_call(self, session: _Session, digest: str, now: int) -> None:
        if session.total >= self._config.max_calls_per_session:
            raise McpGuardBlockedError("SESSION_CALL_LIMIT")
        cutoff = now - self._config.rate_window_ms * 1_000_000
        while session.recent and session.recent[0] <= cutoff:
            session.recent.popleft()
        if len(session.recent) >= self._config.max_calls_per_minute:
            raise McpGuardBlockedError("CALL_RATE_LIMIT")
        consecutive = session.consecutive + 1 if digest == session.last_call else 1
        if consecutive >= self._config.max_consecutive_identical_calls:
            raise McpGuardBlockedError("AGENT_LOOP_DETECTED")
        session.last_call = digest
        session.consecutive = consecutive
        session.recent.append(now)
        session.total += 1

    @staticmethod
    def _session_key(ctx: Context) -> str:
        ids = [ctx.application_id, ctx.tenant_id, ctx.server_id, ctx.session_id]
        if any(type(value) is not str or not value or len(value.encode("utf-16-le", "surrogatepass")) > 256
               for value in ids):
            raise ValueError("Invalid trusted context")
        return canonical_json(ids, 4096)

    def _policy_decision(self, tool_name: str, phase: PolicyPhase, ctx: Context) -> PolicyDecision | None:
        if self._policy is None:
            return None
        return self._policy.evaluate({
            "applicationId": ctx.application_id, "tenantId": ctx.tenant_id,
            "serverId": ctx.server_id, "toolName": tool_name, "phase": phase,
        })
    def _enforce_policy(self, tool_name: str, phase: PolicyPhase, ctx: Context, approved: bool = False) -> bool:
        decision = self._policy_decision(tool_name, phase, ctx)
        if decision is None or (approved and decision.action == "approval"):
            return False
        if decision.action == "audit" and self._config.on_audit is not None:
            return False
        if decision.action == "redact" and phase == "TOOL_RESULT":
            return True
        if decision.action != "allow":
            rule_id: RuleId = "POLICY_DENIED" if decision.action == "deny" else "POLICY_ACTION_UNAVAILABLE"
            raise McpGuardBlockedError(rule_id, decision.rule_id)
        return False

    def _audited(self, phase: PolicyPhase, ctx: Context, operation: Callable[[list[RuleId]], T]) -> T:
        findings: list[RuleId] = []
        hook = self._config.on_audit
        if hook is None:
            return operation(findings)
        if getattr(self._audit_state, "delivering", False):
            raise McpGuardBlockedError("AUDIT_FAILED")
        started = perf_counter_ns()

        def emit(blocked: McpGuardBlockedError | None) -> None:
            violations: list[AuditViolation] = []
            if blocked is not None:
                violation: AuditViolation = {"ruleId": blocked.rule_id}
                if blocked.policy_rule_id is not None:
                    violation["policyRuleId"] = blocked.policy_rule_id
                violations.append(violation)

            mode = self._config.mode
            sanitized = "POLICY_REDACTED" in findings or (mode == "SANITIZE" and bool(findings))
            if blocked is None:
                violations.extend(cast(AuditViolation, {"ruleId": rule_id}) for rule_id in findings)
            self._audit_state.delivering = True
            try:
                event: AuditEvent = {
                    "auditId": str(uuid4()),
                    "sessionId": ctx.session_id,
                    "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                    "phase": phase,
                    "mode": mode,
                    "decision": "BLOCK" if blocked is not None else ("SANITIZE" if sanitized else "ALLOW"),
                    "violations": violations,
                    "latencyMs": (perf_counter_ns() - started) // 1_000_000,
                }
                if blocked is None and mode == "SHADOW_AUDIT" and findings and not sanitized:
                    event["hypotheticalDecision"] = "BLOCK"
                canonical_json(event, self._config.max_audit_event_bytes)
                response: object = hook(event)
                if response is not None:
                    if inspect.iscoroutine(response):
                        response.close()
                    raise McpGuardBlockedError("AUDIT_FAILED")
            except Exception:
                if blocked is None and self._config.fail_mode == "FAIL_CLOSED":
                    raise McpGuardBlockedError("AUDIT_FAILED") from None
            finally:
                self._audit_state.delivering = False

        try:
            result = operation(findings)
        except McpGuardBlockedError as blocked:
            emit(blocked)
            raise
        emit(None)
        return result

    def inspect_tools_list(self, tools: T, ctx: Context) -> T:
        key = self._session_key(ctx)
        return self._audited("TOOLS_LIST", ctx, lambda findings: self._inspect_tools_list(tools, ctx, key, findings))

    def inspect_tool_call(self, call: T, ctx: Context) -> T:
        key = self._session_key(ctx)
        self._audited("TOOL_CALL", ctx, lambda _: self._inspect_tool_call(call, ctx, key))
        return call

    def inspect_tool_result(self, tool_name: str, result: T, ctx: Context) -> T | SanitizedResult:
        self._session_key(ctx)
        return self._audited("TOOL_RESULT", ctx, lambda findings: self._inspect_tool_result(tool_name, result, ctx, findings))

    def _payload_json(self, value: object, max_bytes: int) -> str:
        return _checked_json(value, max_bytes, max_depth=self._config.max_depth,
                             max_collection_size=self._config.max_collection_size)

    def _injection_check(self, text: str) -> bool:
        return injected(text, self._config.max_decode_passes)

    def _inspect_tools_list(self, tools: T, ctx: Context, key: str, findings: list[RuleId]) -> T:
        snapshot = json.loads(self._payload_json(tools, self._config.max_schema_bytes))
        if not isinstance(snapshot, list):
            raise McpGuardBlockedError("INVALID_JSON")
        if len(snapshot) > self._config.max_tools_per_list:
            raise McpGuardBlockedError("PAYLOAD_LIMIT")
        with self._lock:
            session = self._active_session(key, perf_counter_ns())
            pinned = session.pins
            next_pins = pinned.copy()
            observed: set[str] = set()
            for tool in snapshot:
                if not isinstance(tool, dict):
                    raise McpGuardBlockedError("INVALID_JSON")
                name = tool.get("name")
                if (not isinstance(name, str) or not name or len(name.encode("utf-16-le")) > 256
                        or name in observed
                        or ("description" in tool and not isinstance(tool["description"], str))
                        or not isinstance(tool.get("inputSchema"), dict)):
                    raise McpGuardBlockedError("INVALID_JSON")
                observed.add(name)
                if self._denied(name) or (self._allowed is not None and not self._allowed(name)):
                    raise McpGuardBlockedError("TOOL_DENIED")
                if reserved_name_key(name) in self._reserved:
                    raise McpGuardBlockedError("TOOL_SHADOWING")
                digest = hash_tool_schema(tool, self._config.max_schema_bytes)
                if name in pinned and pinned[name] != digest:
                    pinned[name] = None
                    raise McpGuardBlockedError("TOOL_SCHEMA_MUTATED")
                if self._injection_check(tool.get("description", "")) or some_text(tool["inputSchema"], self._injection_check):
                    if self._config.mode != "SHADOW_AUDIT":
                        raise McpGuardBlockedError("PROMPT_INJECTION")
                    if "PROMPT_INJECTION" not in findings:
                        findings.append("PROMPT_INJECTION")
                self._enforce_policy(name, "TOOLS_LIST", ctx)
                if name not in pinned:
                    next_pins[name] = digest
            if len(next_pins) > 4096:
                raise McpGuardBlockedError("PAYLOAD_LIMIT")
            session.pins = next_pins
        return tools

    def _path_check(self, text: str) -> bool:
        depth = self._config.max_decode_passes
        return protected_path(text, self._roots, depth) or (
            self._denied_path is not None and self._denied_path(text, depth)
        )

    def _validated_call(self, call: object) -> tuple[str, object, str, str, str]:
        encoded = self._payload_json(call, self._config.max_request_bytes)
        snapshot = json.loads(encoded)
        if (not isinstance(snapshot, dict) or not isinstance(snapshot.get("name"), str)
                or not snapshot["name"] or len(snapshot["name"].encode("utf-16-le")) > 256):
            raise McpGuardBlockedError("INVALID_JSON")
        if self._denied(snapshot["name"]) or (self._allowed is not None and not self._allowed(snapshot["name"])):
            raise McpGuardBlockedError("TOOL_DENIED")
        arguments = snapshot.get("arguments")
        if some_text(arguments, self._path_check):
            raise McpGuardBlockedError("PATH_DENIED")
        if network_target(arguments, self._hosts, self._config.allow_private_networks is True):
            raise McpGuardBlockedError("NETWORK_DENIED")
        if self._command_guard(snapshot["name"]) and some_text(arguments, shell_risk):
            raise McpGuardBlockedError("COMMAND_RISK")
        if self._sql_guard(snapshot["name"]) and some_text(arguments, sql_risk):
            raise McpGuardBlockedError("SQL_RISK")
        if some_text(arguments, lambda text: secret(text) or personal_data(text)):
            raise McpGuardBlockedError("ARGUMENT_SECRET")
        digest = fingerprint([snapshot["name"], arguments], self._config.max_request_bytes)
        exact = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        return snapshot["name"], arguments, digest, exact, encoded

    async def _request_approval(self, call: object, ctx: Context, key: str) -> _ApprovalGrant | None:
        hook = self._config.on_approval_required
        policy = self._policy
        if hook is None or policy is None:
            return None
        tool_name, arguments, _, exact, _ = self._validated_call(call)
        decision = self._policy_decision(tool_name, "TOOL_CALL", ctx)
        if decision is None or decision.action != "approval":
            return None
        if getattr(self._audit_state, "delivering", False):
            raise McpGuardBlockedError("AUDIT_FAILED")
        timeout = self._config.approval_timeout_ms
        expires = datetime.now(timezone.utc) + timedelta(milliseconds=timeout)
        request: ApprovalRequest = {
            "applicationId": ctx.application_id, "tenantId": ctx.tenant_id,
            "serverId": ctx.server_id, "sessionId": ctx.session_id, "toolName": tool_name,
            "argumentsFingerprint": fingerprint(arguments, self._config.max_request_bytes),
            "policyVersion": policy.version, "policyFingerprint": policy.fingerprint,
            "expiresAt": expires.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        }
        with self._lock:
            if self._pending >= self._config.max_pending_requests:
                raise McpGuardBlockedError("PENDING_CALL_LIMIT")
            session = self._active_session(key, perf_counter_ns())
            if tool_name in session.pins and session.pins[tool_name] is None:
                raise McpGuardBlockedError("TOOL_SCHEMA_MUTATED")
            self._pending += 1
            session.pending += 1
        deadline = perf_counter_ns() + timeout * 1_000_000

        async def ask() -> bool:
            try:
                return await hook(request)
            except Exception:
                return False

        def release(_: asyncio.Task[bool]) -> None:
            with self._lock:
                self._pending -= 1
                session.pending -= 1
                session.last_seen = perf_counter_ns()

        task = asyncio.create_task(ask())
        task.add_done_callback(release)
        try:
            try:
                response = await asyncio.wait_for(asyncio.shield(task), timeout / 1000)
            except asyncio.TimeoutError:
                raise McpGuardBlockedError("APPROVAL_TIMEOUT", decision.rule_id) from None
            if response is not True:
                raise McpGuardBlockedError("APPROVAL_DENIED", decision.rule_id)
            if perf_counter_ns() >= deadline:
                raise McpGuardBlockedError("APPROVAL_TIMEOUT", decision.rule_id)
            return _ApprovalGrant(key, exact, deadline, session)
        finally:
            task.cancel()

    @staticmethod
    def _check_request(name: str, encoded: str, ctx: Context) -> CallCheckRequest:
        return {
            "applicationId": ctx.application_id, "tenantId": ctx.tenant_id,
            "serverId": ctx.server_id, "sessionId": ctx.session_id, "toolName": name, "callJson": encoded,
        }

    def _failed_check(self, rule: CallCheck, failure: Literal["CUSTOM_RULE_FAILED", "CUSTOM_RULE_TIMEOUT"]) -> None:
        if rule.mandatory or self._config.fail_mode == "FAIL_CLOSED":
            raise McpGuardBlockedError(failure, rule.id)

    def _run_sync_check(self, rule: CallCheck, request: CallCheckRequest) -> None:
        if getattr(self._check_state, "running", False):
            raise McpGuardBlockedError("CUSTOM_RULE_FAILED", rule.id)
        start = perf_counter_ns()
        self._check_state.running = True
        try:
            response: object = rule.check(request)
        except Exception:
            response = None
        finally:
            self._check_state.running = False
        if response is False:
            raise McpGuardBlockedError("CUSTOM_RULE_DENIED", rule.id)
        if response is not True:
            if inspect.iscoroutine(response):
                response.close()
            self._failed_check(rule, "CUSTOM_RULE_FAILED")
        elif perf_counter_ns() - start >= self._config.rule_timeout_ms * 1_000_000:
            self._failed_check(rule, "CUSTOM_RULE_TIMEOUT")

    async def _run_async_check(self, rule: CallCheck, request: CallCheckRequest) -> None:
        with self._lock:
            if self._pending >= self._config.max_pending_requests:
                raise McpGuardBlockedError("PENDING_CALL_LIMIT")
            self._pending += 1

        async def ask() -> object:
            try:
                response = rule.check(request)
                return await response if inspect.isawaitable(response) else None
            except Exception:
                return None

        def release(_: asyncio.Task[object]) -> None:
            with self._lock:
                self._pending -= 1

        timeout = self._config.rule_timeout_ms
        deadline = perf_counter_ns() + timeout * 1_000_000
        task = asyncio.create_task(ask())
        task.add_done_callback(release)
        try:
            try:
                outcome = await asyncio.wait_for(asyncio.shield(task), timeout / 1000)
            except asyncio.TimeoutError:
                self._failed_check(rule, "CUSTOM_RULE_TIMEOUT")
                return
            if outcome is False:
                raise McpGuardBlockedError("CUSTOM_RULE_DENIED", rule.id)
            if perf_counter_ns() >= deadline:
                self._failed_check(rule, "CUSTOM_RULE_TIMEOUT")
            elif outcome is not True:
                self._failed_check(rule, "CUSTOM_RULE_FAILED")
        finally:
            task.cancel()

    async def _prepare_call(self, call: object, ctx: Context, key: str) -> tuple[_ApprovalGrant | None, str | None]:
        try:
            checked = None
            if self._checks:
                name, _, _, exact, encoded = self._validated_call(call)
                applicable = [rule for rule, applies in self._checks if applies(name)]
                if applicable:
                    decision = self._policy_decision(name, "TOOL_CALL", ctx)
                    if decision is not None and decision.action == "deny":
                        raise McpGuardBlockedError("POLICY_DENIED", decision.rule_id)
                    if getattr(self._audit_state, "delivering", False) or getattr(self._check_state, "running", False):
                        raise McpGuardBlockedError("CUSTOM_RULE_FAILED")
                    for rule in applicable:
                        request = self._check_request(name, encoded, ctx)
                        if rule.asynchronous:
                            await self._run_async_check(rule, request)
                        else:
                            self._run_sync_check(rule, request)
                    if self._session_key(ctx) != key or self._payload_json(call, self._config.max_request_bytes) != encoded:
                        raise McpGuardBlockedError("CUSTOM_RULE_FAILED")
                    checked = exact
            grant = await self._request_approval(call, ctx, key)
            return grant, checked
        except McpGuardBlockedError as error:
            def rejected(_: list[RuleId]) -> None:
                raise error
            self._audited("TOOL_CALL", ctx, rejected)
            raise

    def _inspect_tool_call(self, call: object, ctx: Context, key: str, reserve: bool = False,
                           grant: _ApprovalGrant | None = None, checked: str | None = None) -> _Session:
        name, _, digest, exact, encoded = self._validated_call(call)
        if checked is not None and (checked != exact or self._session_key(ctx) != key):
            raise McpGuardBlockedError("CUSTOM_RULE_FAILED")
        if checked is None and self._checks:
            decision = self._policy_decision(name, "TOOL_CALL", ctx)
            if decision is not None and decision.action == "deny":
                raise McpGuardBlockedError("POLICY_DENIED", decision.rule_id)
            for rule, applies in self._checks:
                if not applies(name):
                    continue
                if rule.asynchronous:
                    raise McpGuardBlockedError("CUSTOM_RULE_ASYNC_REQUIRED", rule.id)
                self._run_sync_check(rule, self._check_request(name, encoded, ctx))
            if self._session_key(ctx) != key or self._payload_json(call, self._config.max_request_bytes) != encoded:
                raise McpGuardBlockedError("CUSTOM_RULE_FAILED")
        if grant is not None and (grant.key != key or self._session_key(ctx) != key or grant.exact != exact):
            raise McpGuardBlockedError("APPROVAL_DENIED")
        with self._lock:
            if grant is not None and self._sessions.get(key) is not grant.session:
                raise McpGuardBlockedError("APPROVAL_DENIED")
            if reserve and self._pending >= self._config.max_pending_requests:
                raise McpGuardBlockedError("PENDING_CALL_LIMIT")
            now = perf_counter_ns()
            session = self._active_session(key, now)
            if grant is not None and now >= grant.deadline:
                raise McpGuardBlockedError("APPROVAL_TIMEOUT")
            if name in session.pins and session.pins[name] is None:
                raise McpGuardBlockedError("TOOL_SCHEMA_MUTATED")
            self._enforce_policy(name, "TOOL_CALL", ctx, grant is not None)
            self._admit_call(session, digest, now)
            if reserve:
                self._pending += 1
                session.pending += 1
            return session

    def _verify_admitted_call(self, call: object, ctx: Context, key: str,
                              grant: _ApprovalGrant | None, checked: str | None) -> None:
        expected = grant.exact if grant is not None else checked
        if expected is None:
            return
        rule: RuleId = "APPROVAL_DENIED" if grant is not None else "CUSTOM_RULE_FAILED"
        encoded = self._payload_json(call, self._config.max_request_bytes)
        if self._session_key(ctx) != key or hashlib.sha256(encoded.encode("utf-8")).hexdigest() != expected:
            raise McpGuardBlockedError(rule)
        if grant is not None:
            with self._lock:
                if self._sessions.get(key) is not grant.session:
                    raise McpGuardBlockedError(rule)
            if perf_counter_ns() >= grant.deadline:
                raise McpGuardBlockedError("APPROVAL_TIMEOUT")

    def _inspect_tool_result(self, tool_name: str, result: T, ctx: Context,
                             findings: list[RuleId]) -> T | SanitizedResult:
        snapshot = json.loads(self._payload_json(result, self._config.max_result_bytes))
        redact = self._enforce_policy(tool_name, "TOOL_RESULT", ctx)
        if redact:
            findings.append("POLICY_REDACTED")
        if some_text(snapshot, self._injection_check):
            findings.append("PROMPT_INJECTION")
        if some_text(snapshot, secret):
            findings.append("RESULT_SECRET")
        if some_text(snapshot, personal_data):
            findings.append("RESULT_PII")
        mode = self._config.mode
        if not redact and mode == "SHADOW_AUDIT":
            return result
        if not redact and mode == "BLOCK":
            if findings:
                raise McpGuardBlockedError(findings[0])
            return result
        framing = self._config.output_framing
        if not redact and (findings or framing):
            cleaned = sanitize_result(snapshot, self._injection_check, framing)
            if cleaned is not None and (findings or cleaned[1]):
                if cleaned[1]:
                    findings.append("OUTPUT_FRAMED")
                self._payload_json(cleaned[0], self._config.max_result_bytes)
                return cleaned[0]
        if not findings:
            return result
        text: Literal["[STRIPPED_INJECTION]", "[REDACTED_KEY]", "[REDACTED_BY_POLICY]", "[REDACTED_PII]"]
        if redact:
            text = "[REDACTED_BY_POLICY]"
        elif "PROMPT_INJECTION" in findings:
            text = "[STRIPPED_INJECTION]"
        elif "RESULT_SECRET" in findings:
            text = "[REDACTED_KEY]"
        else:
            text = "[REDACTED_PII]"
        sanitized: SanitizedResult = {"content": [{"type": "text", "text": text}]}
        self._payload_json(sanitized, self._config.max_result_bytes)
        return sanitized

    async def ainspect_tool_call(self, call: T, ctx: Context) -> T:
        key = self._session_key(ctx)
        grant, checked = await self._prepare_call(call, ctx, key)
        self._audited("TOOL_CALL", ctx, lambda _: self._inspect_tool_call(call, ctx, key, grant=grant, checked=checked))
        self._verify_admitted_call(call, ctx, key, grant, checked)
        return call

    async def ainspect_tool_result(self, tool_name: str, result: T, ctx: Context) -> T | SanitizedResult:
        return self.inspect_tool_result(tool_name, result, ctx)

    def reset_session(self, ctx: Context) -> None:
        with self._lock:
            self._sessions.pop(self._session_key(ctx), None)

    def dispose(self) -> None:
        with self._lock:
            self._sessions.clear()

    def wrap_tool_handler(self, name: str, handler: Callable[[A, Context], Awaitable[R]]) -> Callable[[A, Context], Awaitable[R | SanitizedResult]]:
        async def wrapped(args: A, ctx: Context) -> R | SanitizedResult:
            key = self._session_key(ctx)
            call = {"name": name, "arguments": args}
            grant, checked = await self._prepare_call(call, ctx, key)
            session: _Session | None = None

            def reserve(_: list[RuleId]) -> None:
                nonlocal session
                session = self._inspect_tool_call(call, ctx, key, reserve=True, grant=grant, checked=checked)

            try:
                self._audited("TOOL_CALL", ctx, reserve)
                self._verify_admitted_call(call, ctx, key, grant, checked)
                result = await handler(args, ctx)
                return self.inspect_tool_result(name, result, ctx)
            finally:
                if session is not None:
                    with self._lock:
                        self._pending -= 1
                        session.pending -= 1
                        session.last_seen = perf_counter_ns()
        return wrapped


def create_mcp_guard(config: Config = Config()) -> McpGuard:
    return McpGuard(config)
