"""Find an event for which a condition is true."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from sigma_shift.logic import ASSUMED, Atom, Node, Tree, holds
from sigma_shift.samples import Impossible, value_for


class GaveUp(Exception):
    """There were too many ways to try."""


class Solver:
    """Chooses results for the tests one after another, and takes a choice back when no field value fits it."""

    def __init__(self, condition: Tree, steps: int = 3000, total: int = 10_000) -> None:
        """The condition must be simplified. There are at most `steps` for one search and `total` for all of them."""
        self.condition = condition
        self.steps = steps
        self.total = total

    def solve(self, given: Mapping[Atom, bool] | None = None) -> dict[str, str] | None:
        """An event, or None if there is none that this search can find."""
        self.left = min(self.steps, self.total)
        known: dict[Atom, bool] = {}
        start: list[Tree] = [atom if wanted else Node("not", (atom,)) for atom, wanted in (given or {}).items()]
        return self._search([*start, self.condition], known)

    def _search(self, todo: list[Tree], known: dict[Atom, bool]) -> dict[str, str] | None:
        self.left -= 1
        self.total -= 1
        if self.left < 0:
            raise GaveUp
        choices = self._reduce(todo, known)
        if choices is None:
            return None
        if not choices:
            event = _event(known)
            return event if event is not None and holds(self.condition, event) else None
        choice = min(choices, key=len)
        rest: list[Tree] = [Node("or", tuple(other)) for other in choices if other is not choice]
        for part in sorted(choice, key=_wanted):  # prefer events with little in them
            if (event := self._search([part, *rest], dict(known))) is not None:
                return event
        return None

    def _reduce(self, todo: Iterable[Tree], known: dict[Atom, bool]) -> list[list[Tree]] | None:
        """Take over everything that has no choice. What is left are lists of possible parts."""
        waiting = list(todo)
        while True:
            choices: list[list[Tree]] = []
            learned: set[str] = set()
            while waiting:
                tree = waiting.pop()
                result = _result(tree, known)
                if result is False:
                    return None
                if result:
                    continue
                if isinstance(tree, Node) and tree.kind == "and":
                    waiting += tree.parts
                elif isinstance(tree, Node) and tree.kind == "or":
                    open_parts = [part for part in tree.parts if _result(part, known) is not False]
                    if len(open_parts) == 1:
                        waiting += open_parts
                    else:
                        choices.append(open_parts)
                else:
                    atom, wanted = (tree, True) if isinstance(tree, Atom) else (tree.parts[0], False)
                    assert isinstance(atom, Atom)  # noqa: S101
                    known[atom] = wanted
                    learned.add(atom.field)
            if not all(_possible(name, known) for name in learned):
                return None
            if not learned:
                return choices
            waiting = [Node("or", tuple(parts)) for parts in choices]


def _wanted(tree: Tree) -> int:
    """How many tests must be true for this part."""
    if isinstance(tree, Atom):
        return 1
    if tree.kind == "not":
        return 0
    return sum(map(_wanted, tree.parts)) if tree.kind == "and" else min(map(_wanted, tree.parts), default=0)


def _result(tree: Tree, known: Mapping[Atom, bool]) -> bool | None:
    if isinstance(tree, Atom):
        return known.get(tree)
    if tree.kind == "not":
        result = _result(tree.parts[0], known)
        return None if result is None else not result
    results = {_result(part, known) for part in tree.parts}
    if tree.kind == "and":
        return False if False in results else None if None in results else True
    return True if True in results else None if None in results else False


def _possible(name: str, known: Mapping[Atom, bool]) -> bool:
    try:
        value_for(_of_field(name, known))
    except Impossible:
        return False
    return True


def _of_field(name: str, known: Mapping[Atom, bool]) -> frozenset[tuple[Atom, bool]]:
    return frozenset((atom, result) for atom, result in known.items() if atom.field == name and atom.op != "other")


def _event(known: Mapping[Atom, bool]) -> dict[str, str] | None:
    event = {str(atom): ASSUMED for atom, wanted in known.items() if atom.op == "other" and wanted}
    for name in dict.fromkeys(atom.field for atom in known if atom.op != "other"):
        try:
            value = value_for(_of_field(name, known))
        except Impossible:
            return None
        if value is not None:
            event[name] = value
    return event
