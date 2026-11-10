#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Generate ``fixtures/contract/canonicalization.json`` (KW-CJ v1 vectors).

The vectors are the cross-implementation agreement surface for
``docs/protocols/canonical-encoding.md``: the independent Python canonicalizer
(``tools/pyvalidator/kwcj.py``) and the Rust implementation must both produce
byte-identical ``canonical`` strings and the same ``canonical_sha256`` bytes.

Each vector is declared with a *hand-written* expected canonical string, then
:func:`build_document` proves that ``kwcj.canonicalize_text(value)`` reproduces
it exactly and that the expected string parses back to the same JSON value.
That keeps the vectors as a real test of the canonicalizer instead of a
snapshot of its own output.

The serialized file uses ASCII-only JSON (``ensure_ascii=True``): non-ASCII
vector values are represented with JSON ``\\uXXXX`` escapes (including surrogate
pairs for non-BMP code points), so the file is portable and diff-stable while
still defining the exact Unicode values both implementations must agree on.

Run from the repository root::

    python3 tools/pyvalidator/canonical_vectors.py
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

_PYVALIDATOR_DIR = Path(__file__).resolve().parent
if str(_PYVALIDATOR_DIR) not in sys.path:
    sys.path.insert(0, str(_PYVALIDATOR_DIR))

import kwcj

__all__ = [
    "DEFAULT_OUTPUT",
    "FORMAT",
    "VECTORS",
    "build_document",
    "render",
    "write_document",
]

FORMAT = "kw-canonical-vectors/1"

REPO_ROOT = _PYVALIDATOR_DIR.parents[1]
DEFAULT_OUTPUT = REPO_ROOT / "fixtures" / "contract" / "canonicalization.json"

# Explicit ECMAScript escapes for U+0000-U+001F, in code-point order, written
# out by hand (not derived from kwcj) so the vectors test the escaping rule.
_CONTROL_ESCAPES = (
    "\\u0000\\u0001\\u0002\\u0003\\u0004\\u0005\\u0006\\u0007"
    "\\b\\t\\n\\u000b\\f\\r"
    "\\u000e\\u000f\\u0010\\u0011\\u0012\\u0013\\u0014\\u0015"
    "\\u0016\\u0017\\u0018\\u0019\\u001a\\u001b\\u001c\\u001d"
    "\\u001e\\u001f"
)

# (id, value, expected canonical string). Values are JSON values that are
# representable under KW-CJ v1; all numeric values are integers.
VECTORS: tuple[tuple[str, Any, str], ...] = (
    (
        "canonical-001",
        {},
        "{}",
    ),
    (
        "canonical-002",
        {"a": []},
        '{"a":[]}',
    ),
    (
        "canonical-003",
        {"b": {"z": 1, "a": 2}, "a": {}},
        '{"a":{},"b":{"a":2,"z":1}}',
    ),
    (
        # Member ordering: "" < "A" < "_x" < "a" < "aB" < "aa" < "b".
        "canonical-004",
        {"b": 1, "a": 2, "A": 3, "aa": 4, "aB": 5, "_x": 6, "": 7},
        '{"":7,"A":3,"_x":6,"a":2,"aB":5,"aa":4,"b":1}',
    ),
    (
        # Integer bounds: signed 64-bit minimum / maximum.
        "canonical-005",
        {
            "max_i64": 9223372036854775807,
            "min_i64": -9223372036854775808,
            "zero": 0,
        },
        '{"max_i64":9223372036854775807,'
        '"min_i64":-9223372036854775808,"zero":0}',
    ),
    (
        # Integer bounds: unsigned 64-bit maximum.
        "canonical-006",
        {"max_u64": 18446744073709551615, "one": 1},
        '{"max_u64":18446744073709551615,"one":1}',
    ),
    (
        "canonical-007",
        {"a": True, "b": False, "c": None, "d": [True, False, None]},
        '{"a":true,"b":false,"c":null,"d":[true,false,null]}',
    ),
    (
        # Quote and backslash escapes inside an otherwise literal string.
        "canonical-008",
        {"s": 'quote:" backslash:\\ slash:/'},
        '{"s":"quote:\\" backslash:\\\\ slash:/"}',
    ),
    (
        # All U+0000-U+001F escapes, including \b \t \n \f \r.
        "canonical-009",
        {"s": "".join(chr(code_point) for code_point in range(0x20))},
        '{"s":"' + _CONTROL_ESCAPES + '"}',
    ),
    (
        # U+007F DEL is *not* a control character under KW-CJ v1 rule 5 and is
        # emitted literally; non-ASCII is also literal UTF-8.
        "canonical-010",
        {"del": "\x7f", "s": "\u00e9"},
        '{"del":"\x7f","s":"\u00e9"}',
    ),
    (
        # BMP and non-BMP values are emitted as literal UTF-8.
        "canonical-011",
        {"cpp": "h\u00e9llo", "emoji": "\U0001f600\U0001f680"},
        '{"cpp":"h\u00e9llo","emoji":"\U0001f600\U0001f680"}',
    ),
    (
        # U+2028 / U+2029 are emitted literally (ECMAScript JSON.stringify
        # behavior), not \u-escaped.
        "canonical-012",
        {
            "cmp": "na\u00efve caf\u00e9",
            "sep": "line\u2028sep\u2029end",
        },
        '{"cmp":"na\u00efve caf\u00e9","sep":"line\u2028sep\u2029end"}',
    ),
    (
        # UTF-16 code-unit ordering: U+1F600 starts with the high surrogate
        # 0xD83D, which sorts before U+E000. Plain code-point ordering would
        # wrongly put U+E000 first.
        "canonical-013",
        {"\ue000": 1, "\U0001f600": 2},
        '{"\U0001f600":2,"\ue000":1}',
    ),
    (
        # UTF-16 ordering across BMP ranges: U+D7FF < 0xD83D (non-BMP) < U+FFFF.
        "canonical-014",
        {
            "\ud7ff": 3,
            "\U0001f600": 2,
            "\uffff": 1,
        },
        '{"' + "\ud7ff" + '":3,"\U0001f600":2,"' + "\uffff" + '":1}',
    ),
    (
        # Pretty-printed/whitespace wire input normalizes to compact output;
        # spaces inside strings are preserved.
        "canonical-015",
        {"a": " spaced ", "z": [1, 2, {"y": 3, "x": 4}]},
        '{"a":" spaced ","z":[1,2,{"x":4,"y":3}]}',
    ),
    (
        "canonical-016",
        {"outer": {"inner": [{"b": False, "a": None}]}},
        '{"outer":{"inner":[{"a":null,"b":false}]}}',
    ),
    (
        "canonical-017",
        {
            "neg": -1,
            "neg_max": -9223372036854775808,
            "pos": 1,
            "zero": 0,
        },
        '{"neg":-1,"neg_max":-9223372036854775808,"pos":1,"zero":0}',
    ),
    (
        # Escaping applies to member names as well as string values.
        "canonical-018",
        {'a"b': 1, "c\\d": 2, "e\tf": 3},
        '{"a\\"b":1,"c\\\\d":2,"e\\tf":3}',
    ),
    (
        # Mixed BMP/non-BMP member ordering under UTF-16 code-unit comparison:
        # "Z" (0x005A) < "a" (0x0061) < "\u00e9" < "\U0001f600" (0xD83D...).
        "canonical-019",
        {"\u00e9": 1, "a": 2, "Z": 3, "\U0001f600": 4},
        '{"Z":3,"a":2,"\u00e9":1,"\U0001f600":4}',
    ),
    (
        # Arrays recurse with the same rules and keep element order.
        "canonical-020",
        {
            "arr": [
                0,
                -1,
                "",
                "x",
                True,
                None,
                [],
                {},
                [1, [2]],
            ]
        },
        '{"arr":[0,-1,"","x",true,null,[],{},[1,[2]]]}',
    ),
)


def _canonical_sha256(canonical: str) -> str:
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_document() -> dict[str, Any]:
    """Build and self-check the ``kw-canonical-vectors/1`` document."""
    vectors: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for vector_id, value, expected in VECTORS:
        if vector_id in seen_ids:
            raise SystemExit("canonical vector id %r is duplicated" % vector_id)
        seen_ids.add(vector_id)
        if not isinstance(value, dict):
            raise SystemExit(
                "canonical vector %r: top-level value must be an object "
                "(KW-CJ v1 rule 2)" % vector_id
            )
        actual = kwcj.canonicalize_text(value)
        if actual != expected:
            raise SystemExit(
                "canonical vector %r: kwcj.py disagrees with the hand-written "
                "expectation\n  expected: %r\n  actual:   %r"
                % (vector_id, expected, actual)
            )
        try:
            reparsed = json.loads(expected)
        except json.JSONDecodeError as exc:
            raise SystemExit(
                "canonical vector %r: expected canonical string is not valid "
                "JSON: %s" % (vector_id, exc)
            ) from exc
        if reparsed != value:
            raise SystemExit(
                "canonical vector %r: expected canonical string does not parse "
                "back to the declared value" % vector_id
            )
        vectors.append(
            {
                "id": vector_id,
                "value": value,
                "canonical": actual,
                "canonical_sha256": _canonical_sha256(actual),
            }
        )
    return {"format": FORMAT, "vectors": vectors}


def render(document: dict[str, Any] | None = None) -> str:
    """Serialize the vector document deterministically (ASCII-only JSON)."""
    if document is None:
        document = build_document()
    return json.dumps(document, indent=2, ensure_ascii=True) + "\n"


def write_document(path: str | Path = DEFAULT_OUTPUT) -> Path:
    """Write the vector document to ``path`` and return that path."""
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render(), encoding="utf-8")
    return output


def main(argv: list[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) > 1:
        print(
            "usage: python3 tools/pyvalidator/canonical_vectors.py [OUTPUT_PATH]",
            file=sys.stderr,
        )
        return 2
    output = Path(arguments[0]) if arguments else DEFAULT_OUTPUT
    document = build_document()
    write_document(output)
    print(
        "wrote %d canonical vectors (%s) -> %s"
        % (len(document["vectors"]), FORMAT, output)
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
