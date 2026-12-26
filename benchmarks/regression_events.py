"""Check the evaluation of rules against the recorded events in a checkout of SigmaHQ/sigma.

Every event in regression_data comes from an attack that the rule of the same file name must catch.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from sigma_shift import RuleError, read_rules
from sigma_shift.logic import holds


def events(text: str) -> Iterator[dict[str, str]]:
    decoder = json.JSONDecoder()
    while text := text.strip():
        document, end = decoder.raw_decode(text)
        text = text[end:]
        for item in document if isinstance(document, list) else [document]:
            yield dict(flat(item))


def flat(value: Any, name: str = "") -> Iterator[tuple[str, str]]:
    """Fields by their last name, as Sigma uses them for Windows events."""
    if isinstance(value, dict):
        for key, inner in value.items():
            yield from flat(inner, name if key in ("#attributes", "#text") else key)
    elif isinstance(value, list):
        yield name, " ".join(map(str, value))
    elif value is not None:
        yield name, str(value)


def main() -> None:
    root = Path(sys.argv[1])
    rules = {}
    for folder in root.glob("rules*"):
        for path in folder.rglob("*.yml"):
            try:
                rules.update({rule.rule_id: rule for rule in read_rules(path.read_text(encoding="utf-8"), path.name)})
            except RuleError as error:
                print(error)
    caught, missed, unreadable = 0, [], 0
    for path in sorted((root / "regression_data").rglob("*.json")):
        info = (path.parent / "info.yml").read_text(encoding="utf-8")
        rule = next((rules[key] for key in rules if key and f"id: {key}" in info), None)
        try:
            recorded = list(events(path.read_text(encoding="utf-8-sig")))
        except (OSError, ValueError):  # some antivirus programs do not let anyone read the attack scripts
            unreadable += 1
            continue
        if rule is None:
            unreadable += 1
        elif any(holds(rule.detection, event) for event in recorded):
            caught += 1
        else:
            missed.append(rule.path)
    print(f"{caught} of {caught + len(missed)} rules catch their recorded event, {unreadable} files not used")
    print("\n".join(missed))


if __name__ == "__main__":
    main()
