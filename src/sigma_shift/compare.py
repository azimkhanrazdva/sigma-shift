"""Compare two versions of a rule."""

from __future__ import annotations

from dataclasses import dataclass

from sigma_shift.logic import Atom, Event, Node, Tree, atoms, holds, simplify, test
from sigma_shift.rules import Rule
from sigma_shift.solve import GaveUp, Solver

_MOST_TESTS = 80


@dataclass(frozen=True)
class Example:
    """An event that only one version catches."""

    event: tuple[tuple[str, str], ...]
    reason: str
    """The test that makes the difference, such as "now excluded: user is 'x'". Empty if it takes more than one."""


@dataclass(frozen=True)
class Change:
    old: Rule | None
    new: Rule | None
    lost: tuple[Example, ...] = ()
    """Events that only the old version catches."""
    gained: tuple[Example, ...] = ()
    complete: bool = True
    """False if there were too many combinations to try them all."""
    notes: tuple[str, ...] = ()

    @property
    def rule(self) -> Rule:
        rule = self.new or self.old
        assert rule  # noqa: S101
        return rule

    @property
    def kind(self) -> str:
        if self.old is None or self.new is None:
            return "added" if self.old is None else "removed"
        if self.lost or self.gained:
            return "changed" if self.lost and self.gained else "narrower" if self.lost else "wider"
        return "same" if self.complete else "unclear"


def compare(old: Rule, new: Rule, examples: int = 3) -> Change:
    """Look for events that only one of the versions catches, at most `examples` for each."""
    before, after = simplify(old.detection), simplify(new.detection)
    notes = [
        f"{what}: {one or 'none'} -> {two or 'none'}"
        for what, one, two in (
            ("log source", old.logsource, new.logsource),
            ("level", old.level, new.level),
            ("status", old.status, new.status),
        )
        if one != two
    ]
    if before == after:
        return Change(old, new, notes=tuple(notes))
    lost, lost_all = _only(before, after, examples, first_is_new=False)
    gained, gained_all = _only(after, before, examples, first_is_new=True)
    return Change(old, new, lost, gained, bool(lost_all and gained_all), tuple(notes))


def _only(first: Tree, second: Tree, limit: int, first_is_new: bool) -> tuple[tuple[Example, ...], bool]:
    """Events that the first condition catches and the second does not, and whether the search was complete."""
    solver = Solver(simplify(Node("and", (first, Node("not", (second,))))))
    mine, other = dict.fromkeys(atoms(first)), dict.fromkeys(atoms(second))
    only_mine = [atom for atom in mine if atom not in other]
    only_other = [atom for atom in other if atom not in mine]
    # Start from the tests that differ: each one shows another part of the change.
    starts: list[dict[Atom, bool]] = [{atom: True} for atom in only_mine[:_MOST_TESTS]]
    starts += [{atom: wanted} for wanted in (True, False) for atom in only_other[:_MOST_TESTS]]
    found: dict[str, Example] = {}
    complete = True
    for given in [*starts, {}]:
        if len(found) >= limit or (found and not given):
            break
        try:
            event = solver.solve(given)
        except GaveUp:
            complete = False
            continue
        if event is None or holds(second, event):
            continue
        for name in list(event):  # what is not needed is left out
            smaller = {key: value for key, value in event.items() if key != name}
            if holds(first, smaller) and not holds(second, smaller):
                event = smaller
        reason = _reason(first, second, event, only_mine, only_other, first_is_new)
        found.setdefault(reason, Example(tuple(sorted(event.items())), reason))
    return tuple(found.values()), complete or bool(found)


def _reason(first: Tree, second: Tree, event: Event, mine: list[Atom], other: list[Atom], first_is_new: bool) -> str:
    """The one test without which there would be no difference."""
    here, there = ("now", "no longer") if first_is_new else ("no longer", "now")
    decisive = [atom for atom in other if holds(second, event, atom)]
    for atom in decisive:
        if test(atom, event):
            return f"{there} excluded: {atom}"
    for atom in mine:
        if test(atom, event) and not holds(first, event, atom):
            return f"{here} looked for: {atom}"
    return f"{there} required: {decisive[0]}" if decisive else ""
