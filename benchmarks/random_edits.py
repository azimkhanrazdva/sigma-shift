"""Remove one random value from a list in each of many rules and see whether an example event is found.

    python benchmarks/random_edits.py SIGMA_CHECKOUT

Some values are not needed, because another one covers them. Those edits change nothing, and none may be reported.
"""

from __future__ import annotations

import copy
import random
import sys
from collections import Counter
from collections.abc import Iterator
from multiprocessing import Pool
from pathlib import Path
from typing import Any

import yaml

from sigma_shift import compare, read_rules


def lists(value: Any) -> Iterator[list[Any]]:
    if isinstance(value, dict):
        for inner in value.values():
            yield from lists(inner)
    elif isinstance(value, list):
        if len(value) > 1:
            yield value
        for inner in value:
            yield from lists(inner)


def edit(job: tuple[int, Path]) -> tuple[str, str]:
    number, path = job
    rng = random.Random(number)
    document = yaml.safe_load(path.read_text(encoding="utf-8").split("\n---")[0])
    changed = copy.deepcopy(document)
    places = list(lists({key: value for key, value in changed["detection"].items() if key != "condition"}))
    if not places:
        return "", ""
    values = rng.choice(places)
    removed = values.pop(rng.randrange(len(values)))
    old, new = (next(read_rules(yaml.safe_dump(version), path.name)) for version in (document, changed))
    change = compare(old, new, examples=1)
    return change.kind, f"{path.name}: {str(removed)[:100]}"


def main() -> None:
    paths = sorted(path for folder in Path(sys.argv[1]).glob("rules*") for path in folder.rglob("*.yml"))
    random.Random(1).shuffle(paths)
    kinds: Counter[str] = Counter()
    with Pool(4) as pool:
        for kind, text in pool.imap_unordered(edit, enumerate(paths[:1000])):
            kinds[kind] += bool(kind)
            if kind in ("same", "unclear"):
                print(f"{kind}: {text}")
    print(f"{kinds.total()} edits: {dict(kinds)}")


if __name__ == "__main__":
    main()
