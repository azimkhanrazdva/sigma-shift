"""Collect the two versions of the rules from files, folders or git."""

from __future__ import annotations

import subprocess
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from sigma_shift.rules import Rule, RuleError, read_rules

_ENDINGS = (".yml", ".yaml")


@dataclass
class Rules:
    """One version of all rules."""

    rules: list[Rule] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def add(self, text: str, path: str) -> None:
        try:
            self.rules += read_rules(text, path)
        except RuleError as error:
            self.errors.append(str(error))


def from_path(root: Path) -> Rules:
    found = Rules()
    if root.is_file():
        found.add(root.read_text(encoding="utf-8"), root.name)
        return found
    if not root.is_dir():
        raise RuleError(f"{root} does not exist")
    for path in sorted(root.rglob("*")):
        if path.suffix in _ENDINGS and path.is_file():
            name = path.relative_to(root).as_posix()
            try:
                found.add(path.read_text(encoding="utf-8"), name)
            except (OSError, UnicodeDecodeError) as error:
                found.errors.append(f"{name}: {error}")
    return found


def from_git(old: str, new: str, paths: list[str]) -> tuple[Rules, Rules]:
    """The rules in files that differ. `old` may be a branch: only what `new` changed since it left the branch counts.

    An empty `new` stands for the files in the working folder.
    """
    base = _git("merge-base", old, new or "HEAD").strip()
    names = _git("diff", "--name-only", "--no-renames", "-z", base, *([new] if new else []), "--", *(paths or ["."]))
    before, after = Rules(), Rules()
    top = Path(_git("rev-parse", "--show-toplevel").strip())
    for name in filter(None, names.split("\0")):
        if not name.endswith(_ENDINGS):
            continue
        if (text := _show(base, name)) is not None:
            before.add(text, name)
        if new:
            text = _show(new, name)
        else:
            text = (top / name).read_text(encoding="utf-8") if (top / name).is_file() else None
        if text is not None:
            after.add(text, name)
    return before, after


def _show(commit: str, name: str) -> str | None:
    if not _git("ls-tree", "--full-tree", "--name-only", commit, "--", name):
        return None
    return _git("show", f"{commit}:{name}")


def _git(*arguments: str) -> str:
    try:
        done = subprocess.run(["git", *arguments], capture_output=True, check=False)  # noqa: S603, S607
    except OSError as error:
        raise RuleError(f"cannot run git: {error}") from error
    if done.returncode:
        raise RuleError(done.stderr.decode("utf-8", "replace").strip() or f"git {arguments[0]} failed")
    return done.stdout.decode("utf-8", "replace")


def pairs(before: Rules, after: Rules) -> Iterator[tuple[Rule | None, Rule | None]]:
    """The versions of each rule: with the same id, or without one in the same file with the same title."""
    olds = {rule.rule_id or (rule.path, rule.title): rule for rule in before.rules}
    news = {rule.rule_id or (rule.path, rule.title): rule for rule in after.rules}
    if len(olds) == len(news) == 1 and len(before.rules) == len(after.rules) == 1:  # two files: they belong together
        yield before.rules[0], after.rules[0]
        return
    for key in dict.fromkeys([*news, *olds]):
        yield olds.get(key), news.get(key)
