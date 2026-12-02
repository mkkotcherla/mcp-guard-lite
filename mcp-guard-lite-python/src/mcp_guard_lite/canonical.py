"""Canonical encoding for the portable restricted JSON domain."""

import hashlib
import json


def validate_json_limits(max_depth: int, max_collection_size: int) -> None:
    if (type(max_depth) is not int or not 0 <= max_depth <= 32
            or type(max_collection_size) is not int or not 1 <= max_collection_size <= 4096):
        raise ValueError("Value is outside the supported JSON domain")


def canonical_json(value: object, max_bytes: int = 512 * 1024, *,
                   max_depth: int = 32, max_collection_size: int = 4096) -> str:
    validate_json_limits(max_depth, max_collection_size)
    if type(max_bytes) is not int or not 1 <= max_bytes <= 2**53 - 1:
        raise ValueError("Value is outside the supported JSON domain")
    output: list[str] = []
    remaining = max_bytes

    def append(part: str) -> None:
        nonlocal remaining
        try:
            remaining -= len(part.encode("utf-8"))
        except UnicodeEncodeError:
            raise ValueError("Value is outside the supported JSON domain") from None
        if remaining < 0:
            raise OverflowError("JSON byte limit exceeded")
        output.append(part)

    def append_string(value: str) -> None:
        if len(value) > remaining:
            raise OverflowError("JSON byte limit exceeded")
        append(json.dumps(value, ensure_ascii=False))

    def visit(item: object, depth: int) -> None:
        if depth > max_depth:
            raise ValueError("Value is outside the supported JSON domain")
        if item is None or type(item) is bool:
            append(json.dumps(item))
        elif type(item) in (int, float) and isinstance(item, (int, float)):
            if not -(2**53 - 1) <= item <= 2**53 - 1 or item != int(item):
                raise ValueError("Value is outside the supported JSON domain")
            append(str(int(item)))
        elif type(item) is str:
            append_string(item)
        elif type(item) is list:
            if len(item) > max_collection_size:
                raise ValueError("Value is outside the supported JSON domain")
            append("[")
            for index, child in enumerate(item):
                if index:
                    append(",")
                visit(child, depth + 1)
            append("]")
        elif type(item) is dict:
            if len(item) > max_collection_size or any(type(key) is not str for key in item):
                raise ValueError("Value is outside the supported JSON domain")
            try:
                keys = sorted(item, key=lambda key: key.encode("utf-16-be"))
            except UnicodeEncodeError:
                raise ValueError("Value is outside the supported JSON domain") from None
            append("{")
            for index, key in enumerate(keys):
                if index:
                    append(",")
                append_string(key)
                append(":")
                visit(item[key], depth + 1)
            append("}")
        else:
            raise ValueError("Value is outside the supported JSON domain")

    visit(value, 0)
    return "".join(output)


def fingerprint(value: object, max_bytes: int = 512 * 1024) -> str:
    return hashlib.sha256(canonical_json(value, max_bytes).encode("utf-8")).hexdigest()


def parse_guard_json(text: str, max_bytes: int = 512 * 1024, *,
                     max_depth: int = 32, max_collection_size: int = 4096) -> object:
    """Parse raw JSON within the portable integer and duplicate-key contract."""
    validate_json_limits(max_depth, max_collection_size)
    if type(text) is not str or type(max_bytes) is not int or not 1 <= max_bytes <= 2**53 - 1:
        raise ValueError("Value is outside the supported JSON domain")
    if len(text) > max_bytes:
        raise OverflowError("JSON byte limit exceeded")

    def pairs(entries: list[tuple[str, object]]) -> dict[str, object]:
        if len(entries) > max_collection_size:
            raise ValueError("Value is outside the supported JSON domain")
        result: dict[str, object] = {}
        for key, value in entries:
            if key in result:
                raise ValueError("Value is outside the supported JSON domain")
            result[key] = value
        return result

    def integer(number: str) -> int:
        if len(number) > 17:
            raise ValueError("Value is outside the supported JSON domain")
        return int(number)

    def unsupported_number(_: str) -> object:
        raise ValueError("Value is outside the supported JSON domain")

    try:
        if len(text.encode("utf-8")) > max_bytes:
            raise OverflowError("JSON byte limit exceeded")
        value: object = json.loads(text, object_pairs_hook=pairs, parse_int=integer,
                                   parse_float=unsupported_number, parse_constant=unsupported_number)
        canonical_json(value, max_bytes, max_depth=max_depth, max_collection_size=max_collection_size)
    except (ValueError, RecursionError):
        raise ValueError("Value is outside the supported JSON domain") from None
    return value
