"""Make up field values that pass some tests and fail others."""

from __future__ import annotations

import ipaddress
import itertools
import re
from collections.abc import Iterable, Iterator
from functools import lru_cache
from typing import Any, TypeAlias

from sigma_shift.logic import Atom, matches

Literal: TypeAlias = tuple[Atom, bool]
"""A test and the result it must have."""


class Impossible(Exception):
    """No value was found."""


@lru_cache(maxsize=200_000)
def value_for(literals: frozenset[Literal]) -> str | None:
    """A value for one field, None if the field must or may be missing. Every value is checked against all tests."""
    needs = [atom for atom, wanted in literals if wanted and atom.op not in ("null", "exists")]
    avoid = [atom for atom, wanted in literals if not wanted and atom.op not in ("null", "exists")]
    missing = {wanted == (atom.op == "null") for atom, wanted in literals if atom.op in ("null", "exists")}
    if len(missing) == 2 or (True in missing and needs):
        raise Impossible
    if True in missing or (not needs and not missing):
        return None
    needs.sort(key=lambda atom: atom.shown)
    candidates: Iterable[str] = itertools.islice(_candidates(needs, avoid), 3000)
    if any(atom.cased or atom.op == "re" for atom, _ in literals):
        candidates = (variant for text in candidates for variant in dict.fromkeys((text, text.upper(), text.lower())))
    for value in candidates:
        if all(matches(atom, value) for atom in needs) and not any(matches(atom, value) for atom in avoid):
            return value
    raise Impossible


def _candidates(needs: list[Atom], avoid: list[Atom]) -> Iterator[str]:
    kinds = {atom.op for atom in needs}
    likes = [atom for atom in needs if atom.op == "like"]
    if "cidr" in kinds:
        yield from _addresses(needs, avoid)
    elif kinds & {"lt", "lte", "gt", "gte"}:
        yield from _numbers([*needs, *avoid])
    elif "re" in kinds:
        samples = [list(regex_samples(atom.value[0] or "")) for atom in needs if atom.op == "re"]
        yield from itertools.chain.from_iterable(samples)
        built = list(itertools.islice(_texts(likes), 12)) if likes else []
        for parts in itertools.islice(itertools.product(*samples), 40):
            yield " ".join(parts)
            for text in built:
                yield from (f"{text} {' '.join(parts)}", f"{' '.join(parts)} {text}", text + "".join(parts))
                yield from ("".join(parts) + text, text)
    elif likes:
        yield from _texts(likes)
    else:
        yield from ("x", "other", "0", "1", "", "C:\\x\\y.z", "192.0.2.1")


def _addresses(needs: list[Atom], avoid: list[Atom]) -> Iterator[str]:
    networks = [ipaddress.ip_network(atom.value[0] or "", strict=False) for atom in needs if atom.op == "cidr"]
    smallest = max(networks, key=lambda network: network.prefixlen)
    first, last = int(smallest.network_address), int(smallest.broadcast_address)
    edges = {first + 1, first + 10, first, last, last - 1, (first + last) // 2}
    for atom in avoid:
        if atom.op == "cidr":
            hole = ipaddress.ip_network(atom.value[0] or "", strict=False)
            edges |= {int(hole.network_address) - 1, int(hole.broadcast_address) + 1}
    make = type(smallest.network_address)
    yield from (str(make(number)) for number in sorted(edges) if first <= number <= last)


def _numbers(limits: Iterable[Atom]) -> Iterator[str]:
    for atom in limits:
        try:
            number = float((atom.value[0] or "") if atom.value else "")
        except ValueError:
            continue
        for near in (number, number + 1, number - 1, number * 2):
            yield str(int(near)) if near == int(near) else str(near)


def _texts(needs: list[Atom]) -> Iterator[str]:
    """Join the texts of several patterns: beginnings, middles in any order, endings."""
    patterns = [_split(atom) for atom in needs]
    for parts in patterns:
        if len(parts) == 1:
            yield parts[0]
            return
    start = max((parts[0] for parts in patterns), key=len)
    end = max((parts[-1] for parts in patterns), key=len)
    middles = [parts[1:-1] for parts in patterns if any(parts[1:-1])]
    orders: Iterable[tuple[list[str], ...]] = (
        itertools.permutations(middles) if len(middles) <= 4 else (tuple(middles), tuple(reversed(middles)))
    )
    for order in orders:
        for gap in (None, "", " ", "x"):
            text = start
            for middle in order:
                position = 0
                for piece in middle:
                    found = (text + end).lower().find(piece.lower(), position)
                    if found < 0:
                        text += _gap(text, piece, gap) + piece
                        found = len(text) - len(piece)
                    position = found + len(piece)
            for joined in _join(text, end, gap):
                yield from _with_surroundings(joined, bool(start), bool(end))


def _gap(left: str, right: str, gap: str | None) -> str:
    """Without a given gap a space between two words, and nothing at other places."""
    if not left or not right:
        return ""
    return gap if gap is not None else " " if left[-1].isalnum() and right[0].isalnum() else ""


def _join(text: str, end: str, gap: str | None) -> Iterator[str]:
    r"""C:\Windows\ and \cmd.exe make C:\Windows\cmd.exe."""
    for size in range(min(len(text), len(end)), 0, -1):
        if text.lower().endswith(end[:size].lower()):
            yield text + end[size:]
            break
    if text.endswith(("\\", "/")) and end.startswith("."):
        yield f"{text}x{end}"
    yield text + _gap(text, end, gap) + end


_BEFORE = {"\\": ["C:", "", "C:\\x", "x", "y"], ".": ["x", "", "y"], "/": ["", "/x", "x", "y"]}


def _with_surroundings(text: str, fixed_start: bool, fixed_end: bool) -> Iterator[str]:
    before = [""] if fixed_start else _BEFORE.get(text[:1], ["", "x", "x ", "y"])
    after = [""] if fixed_end else ["", "x", " x", "y"]
    yield from (left + text + right for right in after for left in before)


def _split(atom: Atom) -> list[str]:
    """The texts between the "*" of a pattern."""
    parts = [""]
    for number, piece in enumerate(atom.raw or atom.value):
        if number % 2 == 0:
            parts[-1] += piece or ""
        elif piece is None:
            parts.append("")
        else:
            parts[-1] += "x"
    return parts


def regex_samples(expression: str) -> Iterator[str]:
    """Some texts that a regular expression probably finds. Looking around is ignored, so check them."""
    try:
        parsed = re._parser.parse(expression)  # type: ignore[attr-defined]
    except (re.error, RecursionError):
        return
    seen = set()
    for variant in range(12):
        text = _sample(parsed, variant, {})
        if text not in seen:
            seen.add(text)
            yield text


def _sample(parsed: Any, variant: int, groups: dict[int, str]) -> str:
    text = ""
    for code, value in parsed:
        name = str(code)
        if name == "LITERAL":
            text += chr(value)
        elif name == "NOT_LITERAL":
            text += next(char for char in "x0 " if ord(char) != value)
        elif name == "ANY":
            text += "x"
        elif name == "IN":
            text += _from_set(value, variant)
        elif name == "BRANCH":
            text += _sample(value[1][variant % len(value[1])], variant // len(value[1]), groups)
        elif name == "SUBPATTERN":
            groups[value[0]] = _sample(value[3], variant, groups)
            text += groups[value[0]]
        elif name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            low, high, inner = value
            times = low if variant % 2 == 0 else min(int(high), low + 1)
            text += "".join(_sample(inner, variant // 2 + turn, groups) for turn in range(min(times, 2000)))
        elif name == "ATOMIC_GROUP":
            text += _sample(value, variant, groups)
        elif name == "GROUPREF":
            text += groups.get(value, "")
    return text


_CATEGORIES = {
    "CATEGORY_DIGIT": "1",
    "CATEGORY_SPACE": " ",
    "CATEGORY_WORD": "a",
    "CATEGORY_NOT_DIGIT": "x",
    "CATEGORY_NOT_SPACE": "x",
    "CATEGORY_NOT_WORD": "-",
}


def _from_set(items: Any, variant: int) -> str:
    negated = str(items[0][0]) == "NEGATE"
    if negated:
        expression = "".join(_set_item(item) for item in items[1:])
        return next((char for char in "x0 -_/\\.\u00e9" if not re.match(f"[{expression}]", char)), "\u20ac")
    code, value = items[variant % len(items)]
    if str(code) == "LITERAL":
        return chr(value)
    if str(code) == "RANGE":
        return chr(min(value[0] + variant // len(items), value[1]))
    return _CATEGORIES.get(str(value), "x")


def _set_item(item: Any) -> str:
    code, value = item
    if str(code) == "LITERAL":
        return re.escape(chr(value))
    if str(code) == "RANGE":
        return f"{re.escape(chr(value[0]))}-{re.escape(chr(value[1]))}"
    return {"DIGIT": r"\d", "SPACE": r"\s", "WORD": r"\w", "NOT_DIGIT": r"\D", "NOT_SPACE": r"\S", "NOT_WORD": r"\W"}[
        str(value).removeprefix("CATEGORY_")
    ]
