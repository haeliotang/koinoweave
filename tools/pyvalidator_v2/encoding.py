# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Strict JSON input and KW-CJ output (docs/protocols/canonical-encoding-0.2.md)."""

from __future__ import annotations

import base64
import binascii
import datetime
import re
from typing import Any

import errors
from errors import KwError

I64_MIN = -(2**63)
U64_MAX = 2**64 - 1
MAX_DEPTH = 32

_NUMBER = re.compile(r"-?[0-9][0-9.eE+-]*|-")
_INTEGER = re.compile(r"(?:0|-?[1-9][0-9]*)\Z")
_PLAIN = re.compile(r'[^"\\\x00-\x1f]*')
_HEX4 = re.compile(r"[0-9a-fA-F]{4}")
_ESCAPE_IN = {'"': '"', "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}


def _refuse(detail: str) -> KwError:
    return KwError(errors.STRUCTURE, "strict JSON: " + detail)


class _Scanner:
    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0

    def space(self) -> None:
        while self.pos < len(self.text) and self.text[self.pos] in " \t\n\r":
            self.pos += 1

    def peek(self) -> str:
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def expect(self, char: str) -> None:
        if self.peek() != char:
            raise _refuse("expected %r at %d" % (char, self.pos))
        self.pos += 1

    def value(self, depth: int) -> Any:
        """Read one value; ``depth`` is the depth a container here would have."""
        char = self.peek()
        if char == '"':
            return self.string()
        if char == "{" or char == "[":
            if depth > MAX_DEPTH:
                raise _refuse("nested deeper than %d" % MAX_DEPTH)
            return self.object(depth) if char == "{" else self.array(depth)
        for word, result in (("true", True), ("false", False), ("null", None)):
            if self.text.startswith(word, self.pos):
                self.pos += len(word)
                return result
        return self.number()

    def object(self, depth: int) -> dict[str, Any]:
        result: dict[str, Any] = {}
        self.pos += 1
        self.space()
        if self.peek() == "}":
            self.pos += 1
            return result
        while True:
            self.space()
            name = self.string()
            if name in result:
                raise _refuse("duplicate member name %r" % name)
            self.space()
            self.expect(":")
            self.space()
            result[name] = self.value(depth + 1)
            self.space()
            if self.peek() == ",":
                self.pos += 1
                continue
            self.expect("}")
            return result

    def array(self, depth: int) -> list[Any]:
        result: list[Any] = []
        self.pos += 1
        self.space()
        if self.peek() == "]":
            self.pos += 1
            return result
        while True:
            self.space()
            result.append(self.value(depth + 1))
            self.space()
            if self.peek() == ",":
                self.pos += 1
                continue
            self.expect("]")
            return result

    def number(self) -> int:
        match = _NUMBER.match(self.text, self.pos)
        if match is None:
            raise _refuse("no value at %d" % self.pos)
        token = match.group()
        if len(token) > 20 or not _INTEGER.match(token):
            raise _refuse("number %.40r is not a permitted integer" % token)
        number = int(token)
        if not I64_MIN <= number <= U64_MAX:
            raise _refuse("integer out of range")
        self.pos = match.end()
        return number

    def _unit(self) -> int:
        match = _HEX4.match(self.text, self.pos)
        if match is None:
            raise _refuse("bad \\u escape")
        self.pos = match.end()
        return int(match.group(), 16)

    def string(self) -> str:
        self.expect('"')
        parts: list[str] = []
        while True:
            match = _PLAIN.match(self.text, self.pos)
            assert match is not None
            parts.append(match.group())
            self.pos = match.end()
            char = self.peek()
            if char == '"':
                self.pos += 1
                return "".join(parts)
            if char != "\\":
                raise _refuse("unterminated string or raw control character")
            self.pos += 1
            escape = self.peek()
            self.pos += 1
            if escape in _ESCAPE_IN and escape:
                parts.append(_ESCAPE_IN[escape])
            elif escape == "u":
                unit = self._unit()
                if 0xD800 <= unit <= 0xDBFF:
                    if not self.text.startswith("\\u", self.pos):
                        raise _refuse("unpaired surrogate")
                    self.pos += 2
                    low = self._unit()
                    if not 0xDC00 <= low <= 0xDFFF:
                        raise _refuse("unpaired surrogate")
                    unit = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                elif 0xDC00 <= unit <= 0xDFFF:
                    raise _refuse("unpaired surrogate")
                parts.append(chr(unit))
            else:
                raise _refuse("unknown escape")


def parse_strict(raw: bytes, limit: int, top: type = dict) -> Any:
    """Parse ``raw`` under every rule of section 1; any violation is KW-1001."""
    if len(raw) > limit:
        raise KwError(errors.STRUCTURE, "%d bytes, limit %d" % (len(raw), limit))
    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise _refuse("not UTF-8") from exc
    scanner = _Scanner(text)  # a byte-order mark is no JSON whitespace, so it is refused below
    scanner.space()
    value = scanner.value(1)
    scanner.space()
    if scanner.pos != len(text):
        raise _refuse("bytes after the value")
    if type(value) is not top:
        raise _refuse("wrong top-level type")
    return value


_ESCAPE_OUT = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r"}
_ESCAPE_OUT.update({chr(c): "\\u%04x" % c for c in range(0x20) if chr(c) not in _ESCAPE_OUT})
_NEEDS_ESCAPE = re.compile(r'["\\\x00-\x1f]')


def _text_out(value: str) -> str:
    return '"' + _NEEDS_ESCAPE.sub(lambda m: _ESCAPE_OUT[m.group()], value) + '"'


def _canonical_text(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return _text_out(value)
    if isinstance(value, int):
        if not I64_MIN <= value <= U64_MAX:
            raise KwError(errors.CANONICAL, "integer out of range")
        return str(value)
    if isinstance(value, list):
        return "[" + ",".join(map(_canonical_text, value)) + "]"
    if isinstance(value, dict):
        if not all(isinstance(name, str) for name in value):
            raise KwError(errors.CANONICAL, "member name is not a string")
        names = sorted(value, key=lambda name: name.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_text_out(n) + ":" + _canonical_text(value[n]) for n in names) + "}"
    raise KwError(errors.CANONICAL, "no canonical form for %s" % type(value).__name__)


def canonicalize(value: Any) -> bytes:
    """KW-CJ v1. A value it cannot represent is KW-1004."""
    try:
        return _canonical_text(value).encode("utf-8", "strict")
    except (UnicodeEncodeError, RecursionError) as exc:
        raise KwError(errors.CANONICAL, "value has no canonical form") from exc


def b64decode(text: str) -> bytes:
    """Section 2 base64; any other form is KW-1001."""
    try:
        data = base64.b64decode(text.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise KwError(errors.STRUCTURE, "base64") from exc
    if base64.b64encode(data).decode("ascii") != text:
        raise KwError(errors.STRUCTURE, "non-canonical base64")
    return data


def b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


_TIMESTAMP = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z\Z"
)


def parse_timestamp(text: str) -> tuple[datetime.datetime, int]:
    """Return an ordered (second, nanosecond) instant; KW-1001 if it is not a real one."""
    match = _TIMESTAMP.match(text)
    if match is None:
        raise KwError(errors.STRUCTURE, "timestamp form")
    try:
        # datetime refuses year 0, impossible dates, hour 24 and second 60.
        instant = datetime.datetime(*(int(part) for part in match.groups()[:6]))
    except ValueError as exc:
        raise KwError(errors.STRUCTURE, "timestamp is no calendar instant") from exc
    return instant, int((match.group(7) or "").ljust(9, "0"))
