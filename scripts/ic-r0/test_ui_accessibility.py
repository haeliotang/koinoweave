#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Static accessibility checks for the local IC-R0 visual prototype.

These are structural checks, not a WCAG conformance audit and not a substitute
for testing with disabled users.
"""
from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAGE = ROOT / "docs/research/ic-r0/prototype/index.html"
CSS = ROOT / "docs/research/ic-r0/prototype/style.css"



def relative_luminance(color: str) -> float:
    value = color.lstrip("#")
    channels = [int(value[index:index + 2], 16) / 255 for index in (0, 2, 4)]

    def linear(channel: float) -> float:
        return channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4

    red, green, blue = (linear(channel) for channel in channels)
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def contrast_ratio(foreground: str, background: str) -> float:
    first, second = sorted(
        (relative_luminance(foreground), relative_luminance(background)), reverse=True
    )
    return (first + 0.05) / (second + 0.05)

class Audit(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str]]] = []
        self.text_by_id: dict[str, str] = {}
        self.controls: list[dict[str, str]] = []
        self.labels: list[dict[str, str]] = []
        self.buttons: list[dict[str, str]] = []
        self._current_id: str | None = None
        self._current_tag: str | None = None
        self._buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key: (value or "") for key, value in attrs}
        self.tags.append((tag, values))
        if tag in {"select", "input", "textarea"}:
            self.controls.append(values)
        if tag == "label":
            self.labels.append(values)
        if tag == "button":
            self.buttons.append(values)
        if values.get("id"):
            self._current_id = values["id"]
            self._current_tag = tag
            self._buf = []

    def handle_data(self, data: str) -> None:
        if self._current_id:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._current_id and tag == self._current_tag:
            self.text_by_id[self._current_id] = " ".join(part.strip() for part in self._buf if part.strip())
            self._current_id = None
            self._current_tag = None


def main() -> int:
    audit = Audit()
    audit.feed(PAGE.read_text())
    tags = audit.tags
    by_tag: dict[str, list[dict[str, str]]] = {}
    for tag, attrs in tags:
        by_tag.setdefault(tag, []).append(attrs)

    ids = [attrs["id"] for _, attrs in tags if attrs.get("id")]
    assert len(ids) == len(set(ids)), f"duplicate ids: {sorted({item for item in ids if ids.count(item) > 1})}"
    assert any(attrs.get("lang") for attrs in by_tag.get("html", [])), "html must have lang"
    assert len(by_tag.get("main", [])) == 1, "exactly one main landmark"
    assert by_tag.get("header"), "header landmark required"
    assert by_tag.get("footer"), "footer landmark required"
    assert len(by_tag.get("h2", [])) >= 5, "expected section headings"
    assert by_tag.get("title"), "title is required"
    assert len(by_tag.get("h1", [])) == 1, "exactly one h1"
    assert len(by_tag.get("h2", [])) >= 3, "section headings required"
    assert any(attrs.get("name") == "viewport" for attrs in by_tag.get("meta", [])), "viewport meta required"

    label_for = {attrs.get("for") for attrs in audit.labels if attrs.get("for")}
    control_ids = {attrs.get("id") for attrs in audit.controls if attrs.get("id")}
    assert control_ids <= label_for, f"unlabelled controls: {control_ids - label_for}"
    for button in audit.buttons:
        assert button.get("type") == "button", f"button missing type: {button}"
    button_names = []
    for button in audit.buttons:
        button_id = button.get("id")
        if button_id:
            name = audit.text_by_id.get(button_id)
            assert name, f"button has no text: {button_id}"
            button_names.append(name)
    assert len(button_names) == len(set(button_names)), "button names should be unique"

    radios = [attrs for attrs in by_tag.get("input", []) if attrs.get("type") == "radio"]
    assert radios, "radio group required for conflict decision"
    assert len({attrs.get("name") for attrs in radios}) == 1, "radios must share one name"
    assert sum(1 for attrs in radios if "checked" in attrs) == 1, "exactly one radio checked"
    assert by_tag.get("fieldset"), "radio group needs fieldset"
    assert by_tag.get("legend"), "radio group needs legend"
    live = {attrs.get("id"): attrs for _, attrs in tags if attrs.get("aria-live")}
    assert live.get("result", {}).get("aria-live") == "polite", "result must be an aria-live region"
    assert live.get("event-log", {}).get("aria-live") == "polite", "event log must be an aria-live region"
    assert live.get("result", {}).get("role") == "status", "result must expose role=status"
    assert live.get("conflicts-list", {}).get("aria-live") == "polite", "conflicts must announce"
    assert live.get("conflicts-list", {}).get("role") == "status", "conflicts must be a status region"
    assert live.get("federation-status", {}).get("aria-live") == "polite", "federation must announce"

    for attrs in by_tag.get("a", []):
        href = attrs.get("href", "")
        assert not href.startswith(("http://", "https://")), f"external link is not allowed: {href}"
    for attrs in by_tag.get("script", []):
        src = attrs.get("src", "")
        assert not src.startswith(("http://", "https://", "//")), f"external script is not allowed: {src}"
    for _, attrs in tags:
        if attrs.get("tabindex", "").startswith("-"):
            continue
        if attrs.get("tabindex", "").isdigit() and int(attrs["tabindex"]) > 0:
            raise AssertionError(f"positive tabindex is discouraged: {attrs}")
        assert "autofocus" not in attrs, "autofocus is not allowed"
    css = CSS.read_text()
    assert ":focus-visible" in css, "focus-visible style required"
    assert "outline: none" not in css, "focus outline must not be suppressed"
    assert "outline-offset" in css, "focus outline needs offset"
    variables = dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})", css))
    pairs = [
        ("ink", "bg"), ("ink", "panel"), ("ink", "panel-2"),
        ("muted", "bg"), ("muted", "panel"), ("muted", "panel-2"),
        ("accent", "bg"), ("danger", "panel"), ("ok", "panel"),
    ]
    for foreground, background in pairs:
        ratio = contrast_ratio(variables[foreground], variables[background])
        assert ratio >= 4.5, f"contrast too low for {foreground}/{background}: {ratio:.2f}"
    assert contrast_ratio(variables["warn"], "#2a2312") >= 4.5, "warning contrast too low"
    print(f"IC-R0 accessibility checks OK: {len(audit.controls)} controls, {len(audit.buttons)} buttons")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
