"""Versioned portable policy documents and deterministic evaluation."""

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Literal, TypedDict, cast

from .canonical import canonical_json

PolicyPhase = Literal["TOOLS_LIST", "TOOL_CALL", "TOOL_RESULT"]
PolicyAction = Literal["audit", "allow", "redact", "approval", "deny"]
PolicySeverity = Literal["info", "low", "medium", "high", "critical"]
PHASES = ("TOOLS_LIST", "TOOL_CALL", "TOOL_RESULT")
ACTIONS = ("audit", "allow", "redact", "approval", "deny")
SEVERITIES = ("info", "low", "medium", "high", "critical")
SELECTOR_KEYS = ("applicationId", "tenantId", "serverId", "toolName", "phase")


class PolicyTarget(TypedDict):
    applicationId: str
    tenantId: str
    serverId: str
    toolName: str
    phase: PolicyPhase


@dataclass(frozen=True)
class PolicyDecision:
    action: PolicyAction
    rule_id: str | None
    severity: PolicySeverity | None
    mandatory: bool
    policy_fingerprint: str


@dataclass(frozen=True)
class _Rule:
    id: str
    action: PolicyAction
    severity: PolicySeverity
    match: tuple[tuple[str, str], ...]
    exclude: tuple[tuple[tuple[str, str], ...], ...]
    mandatory: bool


def _invalid() -> ValueError:
    return ValueError("Invalid portable policy document")


def _object(value: object, allowed: tuple[str, ...]) -> dict[str, object]:
    if not isinstance(value, dict) or any(key not in allowed for key in value):
        raise _invalid()
    return value


def _identifier(value: object) -> bool:
    return (isinstance(value, str) and len(value) <= 128
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]*", value) is not None)


def _selector(value: object) -> tuple[tuple[str, str], ...]:
    fields = _object(value, SELECTOR_KEYS)
    for key, entry in fields.items():
        if key == "phase":
            if entry not in PHASES:
                raise _invalid()
        elif not isinstance(entry, str) or not entry or len(entry.encode("utf-16-le")) > 256:
            raise _invalid()
    return tuple(cast(dict[str, str], fields).items())


@dataclass(frozen=True)
class CompiledPolicy:
    id: str
    version: str
    fingerprint: str
    _default_action: Literal["allow", "deny"]
    _rules: tuple[_Rule, ...]

    def evaluate(self, target: PolicyTarget) -> PolicyDecision:
        fields: dict[str, object] = dict(target)

        def matches(selector: tuple[tuple[str, str], ...]) -> bool:
            return all(fields.get(key) == value for key, value in selector)

        for rule in self._rules:
            if matches(rule.match) and not any(matches(item) for item in rule.exclude):
                if rule.action == "audit" and self._default_action == "deny":
                    break
                return PolicyDecision(rule.action, rule.id, rule.severity, rule.mandatory, self.fingerprint)
        return PolicyDecision(self._default_action, None, None, False, self.fingerprint)


def compile_policy(value: object) -> CompiledPolicy:
    try:
        encoded = canonical_json(value, 128 * 1024)
    except (ValueError, OverflowError):
        raise _invalid() from None
    document = _object(json.loads(encoded), ("schemaVersion", "id", "version", "defaultAction", "rules"))
    schema = document.get("schemaVersion")
    rules = document.get("rules")
    default = document.get("defaultAction")
    if (type(schema) is not int or schema != 1 or not _identifier(document.get("id"))
            or not _identifier(document.get("version")) or default not in ("allow", "deny")
            or not isinstance(rules, list) or len(rules) > 256):
        raise _invalid()

    ids: set[str] = set()
    compiled: list[_Rule] = []
    for entry in rules:
        rule = _object(entry, ("id", "action", "severity", "match", "exclude", "enabled", "mandatory"))
        rule_id = rule.get("id")
        action = rule.get("action")
        severity = rule.get("severity")
        enabled = rule.get("enabled", True)
        mandatory = rule.get("mandatory", False)
        if (not isinstance(rule_id, str) or not _identifier(rule_id) or rule_id in ids
                or action not in ACTIONS or severity not in SEVERITIES
                or type(enabled) is not bool or type(mandatory) is not bool
                or (mandatory and (not enabled or "exclude" in rule or action not in ("deny", "approval", "redact")))):
            raise _invalid()
        ids.add(rule_id)
        match = _selector(rule.get("match", {}))
        exclusions = rule.get("exclude", [])
        if not isinstance(exclusions, list) or len(exclusions) > 32:
            raise _invalid()
        exclude = tuple(_selector(item) for item in exclusions)
        if any(not item for item in exclude):
            raise _invalid()
        phase = dict(match).get("phase")
        if (action == "redact" and phase != "TOOL_RESULT") or (action == "approval" and phase != "TOOL_CALL"):
            raise _invalid()
        if enabled:
            compiled.append(_Rule(rule_id, cast(PolicyAction, action), cast(PolicySeverity, severity),
                                  match, exclude, mandatory))

    compiled.sort(key=lambda rule: (-ACTIONS.index(rule.action), -int(rule.mandatory), -len(rule.match), rule.id))
    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    return CompiledPolicy(cast(str, document["id"]), cast(str, document["version"]), digest,
                          default, tuple(compiled))
