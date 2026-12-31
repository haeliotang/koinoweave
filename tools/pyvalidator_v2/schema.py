# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Draft 2020-12 schema checks with whole-string patterns and calendar-valid timestamps."""

from __future__ import annotations

import functools
import json
import re
from pathlib import Path
from typing import Any, Iterator

import jsonschema

import encoding
import errors
from errors import KwError

SPECS = Path(__file__).resolve().parents[2] / "specs"
SCHEMAS = {
    "capability": "kw001-capability/0.2.0",
    "receipt": "kw002-receipt/0.2.0",
    "identity-record": "kw004-identity-record/0.2.0",
    "ledger-checkpoint": "kw005-ledger-checkpoint/0.2.0",
    "interop-key-binding": "kw-interop-key-binding/0.2.0",
    "receipt-bundle": "kw-receipt-bundle/2",
    "identity-records": "kw-identity-records/1",
    "recovery-key": "kw-recovery-key/1",
}


@functools.lru_cache(maxsize=None)
def _whole(pattern: str) -> re.Pattern[str]:
    if not (pattern.startswith("^") and pattern.endswith("$")):
        raise ValueError("schema pattern is not anchored: %r" % pattern)
    # "$" would also match before a trailing newline.
    return re.compile(pattern[1:-1])


def _pattern(_validator: Any, pattern: str, instance: Any, _schema: Any) -> Iterator[Any]:
    if isinstance(instance, str) and _whole(pattern).fullmatch(instance) is None:
        yield jsonschema.ValidationError("%.60r does not match %r" % (instance, pattern))


_Validator = jsonschema.validators.extend(jsonschema.Draft202012Validator, {"pattern": _pattern})


@functools.lru_cache(maxsize=None)
def _validator(kind: str) -> Any:
    document = json.loads((SPECS / SCHEMAS[kind] / "schema.json").read_text("utf-8"))
    _Validator.check_schema(document)
    return _Validator(document)


def check_schema(kind: str, document: Any, code: str = errors.STRUCTURE) -> None:
    for error in _validator(kind).iter_errors(document):
        path = "/".join(str(part) for part in error.absolute_path)
        raise KwError(code, "schema at /%s: %.200s" % (path, error.message))


def check_timestamps(*values: str) -> None:
    for value in values:
        encoding.parse_timestamp(value)
