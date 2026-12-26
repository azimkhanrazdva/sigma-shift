"""Reports."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable

from sigma_shift.compare import Change, Example

KINDS = {
    "narrower": "loses events",
    "changed": "loses some events and gains others",
    "removed": "removed",
    "unclear": "no difference found, but not everything was tried",
    "wider": "gains events",
    "added": "new",
    "same": "no difference found",
}


def sort(changes: Iterable[Change]) -> list[Change]:
    order = list(KINDS)
    return sorted(changes, key=lambda change: (order.index(change.kind), change.rule.path))


def to_text(changes: list[Change]) -> str:
    lines = []
    for change in changes:
        if change.kind == "same" and not change.notes:
            continue
        lines += [f"{change.rule.path}: {KINDS[change.kind]}", f"  {change.rule.title}"]
        lines += [f"  {note}" for note in change.notes]
        for word, examples in (("no longer caught", change.lost), ("newly caught", change.gained)):
            for example in examples:
                lines.append(f"  {word}{', ' if example.reason else ''}{_plain(example.reason)}")
                lines += [f"      {name or '(text)'} = {_plain(value)}" for name, value in example.event]
        lines.append("")
    return "\n".join([*lines, summary(changes)])


def _plain(text: str) -> str:
    """Rules can hold control characters. They must not reach a terminal or break a table."""
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in text)


def summary(changes: list[Change]) -> str:
    counts = Counter(change.kind for change in changes)
    parts = [f"{counts[kind]} {text}" for kind, text in KINDS.items() if counts[kind]]
    number = "1 rule" if len(changes) == 1 else f"{len(changes)} rules"
    return f"{number}: {', '.join(parts)}" if changes else "No rule has changed"


def to_markdown(changes: list[Change]) -> str:
    lines = ["# What the changed rules catch", "", summary(changes), ""]
    for change in changes:
        if change.kind == "same" and not change.notes:
            continue
        lines += [f"## {_escape(change.rule.title) or 'Rule'}", "", f"`{change.rule.path}` {KINDS[change.kind]}", ""]
        lines += [f"- {_escape(note)}" for note in change.notes]
        lines += [""] * bool(change.notes)
        rows = [("no longer", e) for e in change.lost] + [("newly", e) for e in change.gained]
        if rows:
            lines += ["| Caught | Example event | Why |", "|---|---|---|"]
        for word, example in rows:
            event = "<br>".join(f"{_escape(name or '(text)')} = {_code(value)}" for name, value in example.event)
            lines.append(f"| {word} | {event} | {_escape(example.reason)} |")
        lines += [""] * bool(rows)
    return "\n".join(lines).rstrip() + "\n"


def _escape(text: str) -> str:
    text = _plain(text)
    for char in "\\`*_[]<>|":
        text = text.replace(char, "\\" + char)
    return text


def _code(text: str) -> str:
    text = _plain(text).replace("|", "\\|")
    return f"`` {text} ``" if "`" in text or not text.strip() else f"`{text}`"


def to_json(changes: list[Change]) -> str:
    def examples(found: tuple[Example, ...]) -> list[dict[str, object]]:
        return [{"event": dict(example.event), "reason": example.reason} for example in found]

    data = [
        {
            "path": change.rule.path,
            "id": change.rule.rule_id,
            "title": change.rule.title,
            "change": change.kind,
            "notes": list(change.notes),
            "lost": examples(change.lost),
            "gained": examples(change.gained),
        }
        for change in changes
    ]
    return json.dumps(data, ensure_ascii=False, indent=2)
