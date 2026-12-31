# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: Apache-2.0

"""Failure type and result codes of the independent 0.2 validator."""


class KwError(Exception):
    """A refusal with a KW code. ``detail`` is for humans and never compared."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__("%s: %s" % (code, detail) if detail else code)
        self.code = code
        self.detail = detail


STRUCTURE = "KW-1001"
PROTOCOL = "KW-1002"
VERSION = "KW-1003"
CANONICAL = "KW-1004"
SIGNATURE = "KW-1005"
KEY_UNKNOWN = "KW-1006"
WITNESS_SET = "KW-1011"
IDENTITY_MISMATCH = "KW-1211"
RECOVERY_OPEN = "KW-4004"
CHECKPOINT = "KW-4006"
CARRIER = "KW-5007"
SUITE_UNKNOWN = "KW-8001"
POLICY = "KW-8002"
PUBLIC_KEY = "KW-8003"
KEY_MISMATCH = "KW-8004"
SECRET_KEY = "KW-8006"
RECORD = "KW-8007"
PURPOSE = "KW-8011"
