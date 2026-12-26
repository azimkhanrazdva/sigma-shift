"""Conditions as trees of tests on one field, and what they say about an event."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from dataclasses import field as setting
from functools import lru_cache
from typing import TypeAlias

MANY, ONE = "*", "?"
ASSUMED = "(assumed)"
"""The value for a test that cannot be evaluated, but should be true. Its name in the event is the test itself."""
Event: TypeAlias = Mapping[str, str]
"""Values by field name. The field "" is the text of the event for keywords."""


@dataclass(frozen=True)
class Atom:
    """A test of one field."""

    field: str
    op: str
    """like, re, cidr, lt, lte, gt, gte, null, exists, or other for everything that cannot be evaluated."""
    value: tuple[str | None, ...] = ()
    """For like the parts of the pattern, see `pattern`. For re the expression and its flags. Otherwise one text."""
    cased: bool = False
    shown: str = setting(default="", compare=False)
    raw: tuple[str | None, ...] = setting(default=(), compare=False)
    """The pattern with its capital letters."""

    def __str__(self) -> str:
        return self.shown or f"{self.field} {self.op}"


@dataclass(frozen=True)
class Node:
    """All or any of the parts, or the opposite of the only part."""

    kind: str
    """and, or, not."""
    parts: tuple[Tree, ...]


Tree: TypeAlias = Atom | Node


def pattern(text: str) -> tuple[str | None, ...]:
    """Split a Sigma value: texts at even places, and between them None for "*" or "" for "?"."""
    pieces: list[str | None] = [""]
    position = 0
    while position < len(text):
        char = text[position]
        if char == "\\" and text[position + 1 : position + 2] in ("*", "?", "\\"):
            position += 1
            pieces[-1] = f"{pieces[-1]}{text[position]}"
        elif char in (MANY, ONE):
            if not (char == MANY and len(pieces) > 1 and pieces[-2] is None and not pieces[-1]):  # ** is *
                pieces += [None if char == MANY else "", ""]
        else:
            pieces[-1] = f"{pieces[-1]}{char}"
        position += 1
    return tuple(pieces)


def around(pieces: tuple[str | None, ...], *, left: bool = False, right: bool = False) -> tuple[str | None, ...]:
    """The pattern with "*" before or after it."""
    if left and not (len(pieces) > 1 and pieces[0] == "" and pieces[1] is None):
        pieces = ("", None, *pieces)
    if right and not (len(pieces) > 1 and pieces[-1] == "" and pieces[-2] is None):
        pieces = (*pieces, None, "")
    return pieces


def lower(pieces: tuple[str | None, ...]) -> tuple[str | None, ...]:
    return tuple(piece and piece.lower() for piece in pieces)


@lru_cache(maxsize=100_000)
def _regex(atom: Atom) -> re.Pattern[str]:
    if atom.op == "re":
        flags = 0
        for letter in atom.value[1] or "":
            flags |= {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL}[letter]
        return re.compile(atom.value[0] or "", flags)
    text = ""
    for number, piece in enumerate(atom.value):
        text += re.escape(piece or "") if number % 2 == 0 else ".*" if piece is None else "."
    return re.compile(text, re.DOTALL if atom.cased else re.DOTALL | re.IGNORECASE)


def test(atom: Atom, event: Event) -> bool:
    """Whether the event passes one test. Tests that cannot be evaluated are true if the event says so."""
    if atom.op == "other":
        return str(atom) in event
    if atom.op == "null":
        return atom.field not in event
    if atom.op == "exists":
        return atom.field in event
    if not atom.field:
        return any(_regex(atom).search(value) if atom.op == "re" else matches(atom, value) for value in event.values())
    return atom.field in event and matches(atom, event[atom.field])


def matches(atom: Atom, value: str) -> bool:
    if atom.op == "like":
        return _regex(atom).fullmatch(value) is not None
    if atom.op == "re":
        return _regex(atom).search(value) is not None
    wanted = atom.value[0] or ""
    try:
        if atom.op == "cidr":
            return ipaddress.ip_address(value) in ipaddress.ip_network(wanted, strict=False)
        left, right = float(value), float(wanted)
    except ValueError:
        return False
    return {"lt": left < right, "lte": left <= right, "gt": left > right, "gte": left >= right}[atom.op]


def holds(tree: Tree, event: Event, flipped: Atom | None = None) -> bool:
    """Whether the event fits the condition. The result of the test `flipped` is turned around."""
    if isinstance(tree, Atom):
        return test(tree, event) != (tree == flipped)
    if tree.kind == "not":
        return not holds(tree.parts[0], event, flipped)
    return (all if tree.kind == "and" else any)(holds(part, event, flipped) for part in tree.parts)


def atoms(tree: Tree) -> Iterator[Atom]:
    if isinstance(tree, Atom):
        yield tree
    else:
        for part in tree.parts:
            yield from atoms(part)


def simplify(tree: Tree, negate: bool = False) -> Tree:
    """The same condition with "not" only in front of tests, without nesting and repetition, in a fixed order."""
    if isinstance(tree, Atom):
        return Node("not", (tree,)) if negate else tree
    if tree.kind == "not":
        return simplify(tree.parts[0], not negate)
    kind = tree.kind if not negate else "or" if tree.kind == "and" else "and"
    parts: dict[Tree, None] = {}
    for part in tree.parts:
        simple = simplify(part, negate)
        inner = simple.parts if isinstance(simple, Node) and simple.kind == kind else (simple,)
        parts.update(dict.fromkeys(inner))
    for part in list(parts):  # a or (a and b) is a, a and (a or b) is a
        if isinstance(part, Node) and part.kind != "not" and any(inner in parts for inner in part.parts):
            del parts[part]
    if len(parts) == 1:
        return next(iter(parts))
    return Node(kind, tuple(sorted(parts, key=_order)))


def _order(tree: Tree) -> tuple[int, str]:
    if isinstance(tree, Atom):
        return 0, repr((tree.field, tree.op, tree.value, tree.cased))
    return 1, repr((tree.kind, [_order(part) for part in tree.parts]))
