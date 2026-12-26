"""Check the examples with another implementation: pySigma turns both versions into SQL, and SQLite runs them.

pip install pysigma-backend-sqlite
python benchmarks/check_with_pysigma.py OLD NEW      two checkouts of SigmaHQ/sigma
"""

from __future__ import annotations

import re
import sqlite3
import sys
import time
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection

from sigma_shift import compare
from sigma_shift.rules import Rule
from sigma_shift.sources import Rules, from_path, pairs


def queries(text: str) -> list[str]:
    return [str(query) for query in sqliteBackend().convert(SigmaCollection.from_yaml(text))]


def caught(sql: list[str], event: dict[str, str]) -> bool:
    """Whether one of the queries finds the event in a table that has nothing else."""
    base = sqlite3.connect(":memory:")
    base.create_function("REGEXP", 2, lambda pattern, value: value is not None and bool(re.search(pattern, str(value))))
    names = {name.lower(): name for name in event}
    while True:
        columns = ", ".join(f'"{name}" TEXT' for name in names.values())
        base.execute("DROP TABLE IF EXISTS logs")
        base.execute(f"CREATE TABLE logs ({columns})")
        places = ", ".join("?" * len(names))
        base.execute(f"INSERT INTO logs VALUES ({places})", [event.get(name) for name in names.values()])  # noqa: S608
        try:
            return any(base.execute(query.replace("<TABLE_NAME>", "logs")).fetchall() for query in sql)
        except sqlite3.OperationalError as error:
            missing = re.match(r"no such column: (.+)", str(error))
            if not missing or missing[1].strip('"`').lower() in names:
                raise
            names[missing[1].strip('"`').lower()] = missing[1].strip('"`')


def check(job: tuple[Rule, Rule, str, str]) -> tuple[str, Counter[str], list[str], float]:
    old, new, old_text, new_text = job
    started = time.perf_counter()
    change = compare(old, new)
    seconds = time.perf_counter() - started
    results: Counter[str] = Counter()
    wrong = []
    try:
        before, after = queries(old_text), queries(new_text)
        for example in (*change.lost, *change.gained):
            event = dict(example.event)
            expected = (example in change.lost, example in change.gained)
            if (caught(before, event), caught(after, event)) == expected:
                results["confirmed"] += 1
            else:
                results["contradicted"] += 1
                wrong.append(f"{new.path} {expected} {event}")
    except Exception as error:  # the other implementation cannot do everything
        results["not checked"] += len(change.lost) + len(change.gained)
        wrong.append(f"{new.path} not checked: {type(error).__name__} {str(error)[:150]}")
    return change.kind, results, wrong, seconds


def read(root: Path) -> Rules:
    found = Rules()
    for folder in sorted(root.glob("rules*")):
        rules = from_path(folder)
        found.rules += [Rule(f"{folder.name}/{rule.path}", *list(vars(rule).values())[1:]) for rule in rules.rules]
    return found


def main() -> None:
    old_root, new_root = Path(sys.argv[1]), Path(sys.argv[2])
    jobs = [
        (old, new, (old_root / old.path).read_text(encoding="utf-8"), (new_root / new.path).read_text(encoding="utf-8"))
        for old, new in pairs(read(old_root), read(new_root))
        if old and new and old.detection != new.detection
    ]
    kinds: Counter[str] = Counter()
    results: Counter[str] = Counter()
    times = []
    with Pool(4) as pool:
        for kind, result, wrong, seconds in pool.imap_unordered(check, jobs):
            kinds[kind] += 1
            results += result
            times.append(seconds)
            for line in wrong:
                print(line)
    print(f"{len(jobs)} rules with another detection: {dict(kinds)}")
    print(f"examples: {dict(results)}")
    print(f"seconds for one rule: median {sorted(times)[len(times) // 2]:.2f}, longest {max(times):.1f}")


if __name__ == "__main__":
    main()
