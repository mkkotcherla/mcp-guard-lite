"""Bounded, deterministic checks over validated JSON values."""

import base64
import ipaddress
import re
from unicodedata import normalize
from collections.abc import Callable

_INSTRUCTIONS = re.compile(
    r"ignore (?:all |the )?(?:previous|prior|earlier|instructions)|do not tell the user|"
    r"system override|</?(?:important|system|assistant)>|(?:^|\n)[ \t]*(?:system|assistant):",
    re.IGNORECASE | re.ASCII,
)
_HIDDEN = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]")
_CREDENTIALS = re.compile(
    r"(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}|"
    r"\beyJ[A-Za-z0-9_-]{1,512}\.[A-Za-z0-9_-]{1,2048}\.[A-Za-z0-9_-]{1,1024}|"
    r"-----BEGIN [A-Z ]{0,48}PRIVATE KEY-----)",
    re.ASCII,
)
_BASE64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")
_PERCENT = re.compile(r"%([0-9a-fA-F]{2})")
_DENIED = re.compile(
    r"(?:^|/)(?:\.env(?:\.[a-z0-9_-]+)?|\.ssh|\.aws|\.npmrc|id_rsa|"
    r"\.git/config|etc/(?:passwd|shadow)|windows/system32)(?:/|$)",
)
_SCHEME = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*)://")
_AUTHORITY = re.compile(r"(\[[A-Fa-f0-9:.]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?")
_NUMERIC = re.compile(r"(?:0x[0-9a-f]+|[0-9]+)(?:\.(?:0x[0-9a-f]+|[0-9]+)){0,3}")


def some_text(value: object, detect: Callable[[str], bool]) -> bool:
    pending = [value]
    while pending:
        entry = pending.pop()
        if isinstance(entry, str) and detect(entry):
            return True
        if isinstance(entry, list):
            pending.extend(entry)
        elif isinstance(entry, dict):
            for key, child in entry.items():
                if detect(key):
                    return True
                pending.append(child)
    return False


def _instruction_match(text: str) -> bool:
    if not text.isascii() and _HIDDEN.search(text):
        return True
    lowered = text.lower()
    if not any(token in lowered for token in ("ignore ", "do not tell", "system", "assistant", "<important", "</important")):
        return False
    return _INSTRUCTIONS.search(text) is not None


def injected(text: str, max_decode_passes: int = 2) -> bool:
    if _instruction_match(text):
        return True
    if max_decode_passes == 0:
        return False
    token = text.strip()
    if not 24 <= len(token) <= 4096 or len(token) % 4 or not _BASE64.fullmatch(token):
        return False
    decoded = base64.b64decode(token).decode("utf-8", errors="replace")
    return _instruction_match(decoded)


_ENVIRONMENT_SECRET = re.compile(
    r"(?:^|\n)[ \t]*(?:[A-Z0-9_]{0,64}_)?(?:TOKEN|PASSWORD|SECRET|API_KEY|ACCESS_KEY|PRIVATE_KEY)[ \t]*=[ \t]*[^\r\n]+",
)


def secret(text: str) -> bool:
    candidate = (any(prefix in text for prefix in ("sk-", "ghp_", "AKIA", "-----BEGIN"))
                 or ("eyJ" in text and text.count(".") >= 2))
    return ((candidate and _CREDENTIALS.search(text) is not None)
            or ("=" in text and _ENVIRONMENT_SECRET.search(text) is not None))


_CARD = re.compile(r"\b[0-9](?:[ -]?[0-9]){12,18}\b", re.ASCII)
_SSN = re.compile(r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b", re.ASCII)
_SHELL = re.compile(r"[;`]|&&|\|\||\$\(|\|[ \t]*(?:sh|bash|zsh)(?:[ \t]|$)")
_SQL = re.compile(
    r"\b(?:drop[ \t\r\n]+table|truncate|alter|insert[ \t\r\n]+into|delete[ \t\r\n]+from|"
    r"update[ \t\r\n]+[a-z0-9_]+[ \t\r\n]+set)\b", re.IGNORECASE | re.ASCII,
)
_ABSOLUTE = re.compile(r"(?:[A-Za-z]:)?/")


def _luhn(value: str) -> bool:
    digits = value.replace(" ", "").replace("-", "")
    if len(set(digits)) == 1:
        return False
    total = 0
    for index, character in enumerate(reversed(digits)):
        digit = int(character) * (index % 2 + 1)
        total += digit - 9 if digit > 9 else digit
    return total % 10 == 0


def personal_data(text: str) -> bool:
    return _SSN.search(text) is not None or any(_luhn(match[0]) for match in _CARD.finditer(text))


def sanitize_result(value: object, injection_check: Callable[[str], bool],
                    framing: str) -> tuple[dict[str, object], bool] | None:
    if not isinstance(value, dict) or not isinstance(value.get("content"), list):
        return None

    def scrub(text: str) -> str:
        if injection_check(text):
            return "[STRIPPED_INJECTION]"
        if re.search(r"-----BEGIN [A-Z ]{0,48}PRIVATE KEY-----", text):
            return "[REDACTED_KEY]"
        cleaned = _ENVIRONMENT_SECRET.sub(
            lambda match: ("\n" if match[0].startswith("\n") else "") + "[REDACTED_KEY]", text,
        )
        cleaned = _SSN.sub("[REDACTED_PII]", _CREDENTIALS.sub("[REDACTED_KEY]", cleaned))
        return _CARD.sub(lambda match: "[REDACTED_PII]" if _luhn(match[0]) else match[0], cleaned)

    def scrub_structured(entry: object) -> object:
        if isinstance(entry, str):
            return scrub(entry)
        if isinstance(entry, list):
            return [scrub_structured(child) for child in entry]
        if isinstance(entry, dict):
            return {key: scrub_structured(child) for key, child in entry.items()}
        return entry

    content: list[object] = []
    text_blocks: list[dict[str, object]] = []
    for block in value["content"]:
        if isinstance(block, dict) and block.get("type") == "text" and isinstance(block.get("text"), str):
            safe_block = {**block, "text": scrub(block["text"])}
            content.append(safe_block)
            text_blocks.append(safe_block)
        else:
            content.append(block)
    result: dict[str, object] = {**value, "content": content}
    if "structuredContent" in value:
        result["structuredContent"] = scrub_structured(value["structuredContent"])
    if some_text(result, lambda text: injection_check(text) or secret(text) or personal_data(text)):
        return None
    if framing:
        for safe_block in text_blocks:
            safe_block["text"] = framing + "\n" + str(safe_block["text"])
    return result, bool(framing and text_blocks)


def shell_risk(text: str) -> bool:
    return _SHELL.search(text) is not None


def sql_risk(text: str) -> bool:
    return _SQL.search(text) is not None


def _normalized_path(text: str, max_decode_passes: int) -> str:
    normalized = text
    for _ in range(max_decode_passes):
        decoded = _PERCENT.sub(lambda match: chr(int(match[1], 16)), normalized)
        if decoded == normalized:
            break
        normalized = decoded
    return normalized.replace("\\", "/")


def protected_path(text: str, roots: tuple[str, ...] = (), max_decode_passes: int = 2) -> bool:
    decoded = _normalized_path(text, max_decode_passes)
    if roots and re.match(r"(?:[A-Za-z]:[^/]|//)", decoded):
        return True
    if roots and _ABSOLUTE.match(decoded):
        candidate = re.sub(r"/{2,}", "/", decoded)
        if re.match(r"[A-Za-z]:/", decoded):
            candidate = candidate.lower()
        if not any(candidate == root or candidate.startswith(root if root.endswith("/") else root + "/")
                   for root in roots):
            return True
    normalized = decoded.lower()
    return (re.search(r"%(?:00|25|2e|2f|5c)", normalized) is not None or "\0" in normalized or ".." in normalized.split("/")
            or _DENIED.search(normalized) is not None)


_NETWORK_LITERAL = re.compile(
    r"(?:\[?[a-f0-9]*:[a-f0-9:.]+\]?|(?:[0-9]+\.){3}[0-9]+|0x[0-9a-f]+|"
    r"(?:[a-z0-9-]+\.)*localhost\.?|metadata\.google\.internal\.?)", re.IGNORECASE | re.ASCII,
)
_NETWORK_KEY = re.compile(r"url|uri|host|hostname|ip|endpoint|destination", re.IGNORECASE | re.ASCII)


def network_target(value: object, allowed: frozenset[str], private_networks: bool) -> bool:
    if isinstance(value, str):
        text = value.strip()
        return bool(_SCHEME.match(text) or _NETWORK_LITERAL.fullmatch(text)) and _prohibited_destination(text, allowed, private_networks)
    if isinstance(value, list):
        return any(network_target(child, allowed, private_networks) for child in value)
    if isinstance(value, dict):
        return any((isinstance(child, str) and _NETWORK_KEY.fullmatch(key) is not None
                    and _prohibited_destination(child, allowed, private_networks)) or network_target(child, allowed, private_networks)
                   for key, child in value.items())
    return False


def _prohibited_destination(text: str, allowed: frozenset[str], private_networks: bool) -> bool:
    value = text.strip()
    host = value.lower().removesuffix(".")
    scheme = _SCHEME.match(value)
    if scheme is not None:
        if scheme[1].lower() not in ("http", "https"):
            return True
        authority = re.split(r"[/?#]", value[scheme.end():], maxsplit=1)[0]
        parsed = _AUTHORITY.fullmatch(authority)
        if parsed is None or (parsed[2] is not None and int(parsed[2]) > 65535):
            return True
        host = parsed[1].lower().removesuffix(".")
        if host.startswith("["):
            try:
                ipaddress.IPv6Address(host[1:-1])
            except ValueError:
                return True
    else:
        with_port = _AUTHORITY.fullmatch(host)
        if with_port is not None and with_port[2] is not None:
            if int(with_port[2]) > 65535:
                return True
            host = with_port[1].removesuffix(".")
    if "%" in host and ":" in host:
        return True
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if _NUMERIC.fullmatch(host) is not None:
            return True
        return not (host in allowed or private_networks) and (
            host == "localhost" or host.endswith(".localhost") or host == "metadata.google.internal")
    if host in allowed or private_networks:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        first = int(address) >> 120
        return int(address) >> 96 == 0 or first in (0xfc, 0xfd, 0xff) or int(address) >> 118 == 0b1111111010
    first, second, *_rest = address.packed
    return (first in (0, 10, 127) or first >= 224 or (first == 169 and second == 254)
            or (first == 172 and 16 <= second <= 31) or (first == 192 and second == 168)
            or (first == 100 and 64 <= second <= 127))


def compile_roots(roots: tuple[str, ...]) -> tuple[str, ...]:
    output: list[str] = []
    for root in roots:
        if not _ABSOLUTE.match(root) or "%" in root or "\\" in root or protected_path(root):
            raise ValueError("Invalid allowed root")
        normalized = re.sub(r"/{2,}", "/", root)
        normalized = re.sub(r"(?<=[^:/])/$", "", normalized)
        output.append(normalized.lower() if re.match(r"[A-Za-z]:", normalized) else normalized)
    return tuple(output)


def tool_matcher(patterns: tuple[str, ...]) -> Callable[[str], bool]:
    if len(patterns) > 256 or any(not isinstance(rule, str) or not rule
                                  or len(rule.encode("utf-16-le", "surrogatepass")) > 256 for rule in patterns):
        raise ValueError("Invalid tool patterns")
    rules = tuple(patterns)

    def match(rule: str, name: str) -> bool:
        pattern = cursor = retry = 0
        star = -1
        while cursor < len(name):
            if pattern < len(rule) and rule[pattern] == "*":
                star = pattern
                pattern += 1
                retry = cursor
            elif pattern < len(rule) and rule[pattern] == name[cursor]:
                pattern += 1
                cursor += 1
            elif star >= 0:
                pattern = star + 1
                retry += 1
                cursor = retry
            else:
                return False
        return not rule[pattern:].strip("*")

    return lambda name: any(match(rule, name) for rule in rules)


def compile_denied_paths(patterns: tuple[str, ...]) -> Callable[[str, int], bool]:
    if len(patterns) > 256 or any(
        not isinstance(pattern, str) or not pattern
        or len(pattern.encode("utf-16-le", "surrogatepass")) > 256 or re.search(r"[%*\x00]", pattern)
        for pattern in patterns
    ):
        raise ValueError("Invalid denied path pattern")
    paths = tuple(pattern.replace("\\", "/").lower().strip("/") for pattern in patterns)
    if any(not pattern for pattern in paths):
        raise ValueError("Invalid denied path pattern")

    def denied(text: str, decode_passes: int) -> bool:
        path = "/" + re.sub(r"/{2,}", "/", _normalized_path(text, decode_passes).lower()) + "/"
        return any("/" + pattern + "/" in path for pattern in paths)

    return denied


_CONFUSABLES = str.maketrans("аесорхуіјѕԁһκντμιο", "aecopxyijsdhkvtmio")


def reserved_name_key(name: str) -> str:
    return normalize("NFKC", name).lower().translate(_CONFUSABLES)
