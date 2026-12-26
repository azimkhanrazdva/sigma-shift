"""Read Sigma rules and turn their detections into trees of tests."""

from __future__ import annotations

import base64
import itertools
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any

import yaml

from sigma_shift.logic import Atom, Node, Tree, around, lower, pattern

_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_DASHES = "-/\u2013\u2014\u2015"
_COMPARISONS = ("lt", "lte", "gt", "gte")


class RuleError(ValueError):
    """The rule cannot be read."""


@dataclass(frozen=True)
class Rule:
    path: str
    title: str
    rule_id: str
    logsource: str
    level: str
    status: str
    detection: Tree


def read_rules(text: str, path: str = "") -> Iterator[Rule]:
    """The rules in one file. Documents without a detection, such as correlations, are left out."""
    try:
        documents = list(yaml.load_all(text.removeprefix("\ufeff"), Loader=_LOADER))  # noqa: S506
    except yaml.YAMLError as error:
        raise RuleError(f"{path}: {' '.join(str(error).split())}") from error
    for document in documents:
        if not isinstance(document, dict) or not isinstance(document.get("detection"), dict):
            continue
        source = document.get("logsource") or {}
        try:
            detection = _detection(dict(document["detection"]))
        except RuleError as error:
            raise RuleError(f"{path}: {error}") from error
        yield Rule(
            path,
            str(document.get("title", "")),
            str(document.get("id", "")),
            ", ".join(f"{key} {source[key]}" for key in ("product", "category", "service") if source.get(key)),
            str(document.get("level", "")),
            str(document.get("status", "")),
            detection,
        )


def _detection(detection: dict[str, Any]) -> Tree:
    condition = detection.pop("condition", None)
    if condition is None:
        raise RuleError("the detection has no condition")
    timeframe = detection.pop("timeframe", None)
    selections = {str(name): _selection(value) for name, value in detection.items()}
    ways: list[Tree] = []
    for text in condition if isinstance(condition, list) else [condition]:
        logic, _, count = str(text).partition("|")
        way = _Condition(logic, selections).parse()
        if count:
            count = " ".join(count.split()) + (f" in {timeframe}" if timeframe else "")
            way = Node("and", (way, _other("", count)))
        ways.append(way)
    return Node("or", tuple(ways))


def _selection(value: Any) -> Tree:
    if isinstance(value, dict):
        return Node("and", tuple(_field(str(key), values) for key, values in value.items()))
    if isinstance(value, list) and any(isinstance(item, dict) for item in value):
        return Node("or", tuple(_selection(item) for item in value))
    return _field("", value)


def _other(name: str, text: str) -> Atom:
    return Atom(name, "other", (text,), shown=f"{name} {text}".strip())


def _field(key: str, values: Any) -> Tree:
    name, *modifiers = key.split("|")
    items = values if isinstance(values, list) else [values]
    every = "all" in modifiers
    negate = "neq" in modifiers
    rest = [modifier for modifier in modifiers if modifier not in ("all", "neq")]
    parts = tuple(_value(name, rest, item) for item in items)
    tree: Tree = parts[0] if len(parts) == 1 else Node("and" if every else "or", parts)
    return Node("not", (tree,)) if negate else tree


def _value(name: str, modifiers: list[str], value: Any) -> Tree:
    if isinstance(value, bool):
        value = str(value).lower()
    if "exists" in modifiers:
        found = Atom(name, "exists", shown=f"{name} exists")
        return found if value in ("true", "yes") else Node("not", (found,))
    if value is None:
        return Atom(name, "null", shown=f"{name} is empty")
    text = str(value)
    if "expand" in modifiers:
        if "%" in text:
            return _other(name, f"{' '.join(m for m in modifiers if m != 'expand') or 'is'} {text}")
        modifiers = [modifier for modifier in modifiers if modifier != "expand"]
    if modifiers and modifiers[0] in _COMPARISONS:
        sign = {"lt": "<", "lte": "<=", "gt": ">", "gte": ">="}[modifiers[0]]
        return Atom(name, modifiers[0], (text,), shown=f"{name} {sign} {text}")
    if modifiers == ["cidr"]:
        return Atom(name, "cidr", (text,), shown=f"{name} in {text}")
    if modifiers and modifiers[0] == "re" and set(modifiers[1:]) <= {"i", "m", "s"}:
        try:
            re.compile(text)
        except re.error:
            return _other(name, f"matches {text}")
        return Atom(name, "re", (text, "".join(sorted(modifiers[1:]))), shown=f"{name or 'text'} matches {text}")
    return _like(name, modifiers, text)


def _like(name: str, modifiers: list[str], text: str) -> Tree:
    texts, plain, words = [text], False, ["is"]
    left = right = not name  # a keyword is somewhere in the event
    for modifier in modifiers:
        if modifier in ("contains", "startswith", "endswith"):
            left, right, words = modifier != "startswith", modifier != "endswith", [modifier]
        elif modifier == "windash":
            texts = [variant for item in texts for variant in _windash(item)]
        elif modifier in ("wide", "utf16le", "utf16be", "utf16", "base64", "base64offset"):
            texts, plain = _encoded(texts, modifier), True
        elif modifier != "cased":
            return _other(name, f"{'|'.join(modifiers)} {text}")
    parts = []
    for item in texts:
        pieces = around((item,) if plain else pattern(item), left=left, right=right)
        cased = "cased" in modifiers
        shown = f"{name or 'text'} {'contains' if not name else words[0]} {item!r}".replace("\\\\", "\\")
        parts.append(Atom(name, "like", pieces if cased else lower(pieces), cased, shown, pieces))
    return parts[0] if len(parts) == 1 else Node("or", tuple(parts))


def _windash(text: str) -> list[str]:
    places = [match.start() for match in re.finditer(r"\B[-/]\b", text)]
    if len(places) > 2:  # one kind of dash per command is enough
        return ["".join(dash if n in places else char for n, char in enumerate(text)) for dash in _DASHES]
    variants = []
    for dashes in itertools.product(_DASHES, repeat=len(places)):
        chars = list(text)
        for place, dash in zip(places, dashes, strict=True):
            chars[place] = dash
        variants.append("".join(chars))
    return variants


def _encoded(texts: list[str], modifier: str) -> list[str]:
    """Encodings are kept as text with one character for each byte."""
    if modifier.startswith("base64"):
        raw = [text.encode("latin-1") if max(map(ord, text), default=0) < 256 else text.encode() for text in texts]
        if modifier == "base64":
            return [base64.b64encode(data).decode() for data in raw]
        starts, ends = (0, 2, 3), (None, -3, -2)
        return [
            base64.b64encode(b" " * offset + data).decode()[starts[offset] : ends[(len(data) + offset) % 3]]
            for data in raw
            for offset in range(3)
        ]
    codec = "utf-16-be" if modifier == "utf16be" else "utf-16-le"
    mark = b"\xff\xfe" if modifier == "utf16" else b""
    return [(mark + text.encode(codec)).decode("latin-1") for text in texts]


class _Condition:
    def __init__(self, text: str, selections: dict[str, Tree]) -> None:
        self.text = text.strip()
        self.selections = selections
        self.tokens: list[str] = re.findall(r"\(|\)|[^\s()]+", text)
        self.position = 0

    def parse(self) -> Tree:
        tree = self.chain("or", lambda: self.chain("and", self.single))
        if self.position != len(self.tokens):
            raise self.error()
        return tree

    def error(self) -> RuleError:
        return RuleError(f"cannot read the condition {self.text!r}")

    def peek(self) -> str:
        return self.tokens[self.position].lower() if self.position < len(self.tokens) else ""

    def take(self) -> str:
        if self.position >= len(self.tokens):
            raise self.error()
        self.position += 1
        return self.tokens[self.position - 1]

    def chain(self, word: str, part: Callable[[], Tree]) -> Tree:
        parts = [part()]
        while self.peek() == word:
            self.take()
            parts.append(part())
        return parts[0] if len(parts) == 1 else Node(word, tuple(parts))

    def single(self) -> Tree:
        token = self.take()
        if token.lower() == "not":
            return Node("not", (self.single(),))
        if token == "(":  # noqa: S105
            tree = self.chain("or", lambda: self.chain("and", self.single))
            if self.take() != ")":
                raise self.error()
            return tree
        if self.peek() == "of" and (token.lower() in ("all", "any") or token.isdigit()):
            self.take()
            return self.some(token.lower(), self.take())
        if token not in self.selections:
            raise RuleError(f"nothing is called {token!r}")
        return self.selections[token]

    def some(self, number: str, name: str) -> Tree:
        """ "1 of x*", "all of them" and the rare "2 of x*"."""
        everything = name.lower() == "them"
        trees = [
            tree
            for key, tree in self.selections.items()
            if (not key.startswith("_") if everything else fnmatchcase(key, name))
        ]
        if not trees:
            raise RuleError(f"nothing is called {name!r}")
        if number in ("all", "any", "1"):
            return Node("and" if number == "all" else "or", tuple(trees))
        groups = itertools.combinations(trees, int(number))
        return Node("or", tuple(Node("and", group) for group in itertools.islice(groups, 500)))
