from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

from sigma_shift import Change, Rule, RuleError, compare, read_rules
from sigma_shift.cli import main
from sigma_shift.logic import atoms, holds, pattern, simplify
from sigma_shift.output import to_json, to_markdown, to_text
from sigma_shift.samples import regex_samples

EXAMPLES = Path(__file__).parents[1] / "examples"


def rule(detection: str, **more: str) -> Rule:
    """A rule from the lines of its detection."""
    body = "".join(f"  {line}\n" for line in detection.strip("\n").split("\n"))
    head = "".join(f"{key}: {value}\n" for key, value in {"title": "T", "id": "1", "level": "high", **more}.items())
    (found,) = read_rules(f"{head}logsource: {{product: windows}}\ndetection:\n{body}", "t.yml")
    return found


def simple(line: str) -> Rule:
    return rule(f"s:\n  {line}\ncondition: s")


def change(old: str, new: str) -> Change:
    return compare(rule(old), rule(new))


@pytest.mark.parametrize(
    ("line", "field", "yes", "no"),
    [
        ("a: x", "a", ["x", "X"], ["xx", ""]),
        ("a: 'x*z?'", "a", ["xyz1", "xz1"], ["xz", "axz1"]),
        (r"a: 'x\*'", "a", ["x*"], ["xy"]),
        (r"a: '\\\\srv\\c$'", "a", [r"\\srv\c$"], [r"\srv\c$"]),
        ("a: 5", "a", ["5"], ["55"]),
        ("a: ''", "a", [""], ["x"]),
        ("a|contains: b", "a", ["abc", "b"], ["ac"]),
        ("a|startswith: b", "a", ["bc"], ["ab"]),
        ("a|endswith: [b, c]", "a", ["ab", "ac"], ["ba"]),
        ("a|contains|all: [b, c]", "a", ["cb"], ["b"]),
        ("a|cased: Bc", "a", ["Bc"], ["bc"]),
        ("a|contains|cased: Bc", "a", ["aBc"], ["abc"]),
        ("a|re: '^b\\d+$'", "a", ["b12"], ["B12", "b"]),
        ("a|re|i: '^b'", "a", ["Bx"], ["ab"]),
        ("a|cidr: 10.0.0.0/8", "a", ["10.1.2.3"], ["11.0.0.1", "x"]),
        ("a|cidr: 'fe80::/10'", "a", ["fe80::1"], ["10.0.0.1"]),
        ("a|gt: 5", "a", ["6", "5.5"], ["5", "x"]),
        ("a|lte: 5", "a", ["5"], ["6"]),
        ("a|neq: 5", "a", ["6"], ["5"]),
        ("a|exists: true", "a", ["", "x"], []),
        ("a|windash|contains: ' -x '", "a", ["b -x y", "b /x y", "b \u2013x y"], ["b x y"]),
        ("a|base64: abc", "a", ["YWJj"], ["abc"]),
        ("a|base64offset|contains: abcdef", "a", ["YWJjZGVm", "eWFiY2RlZg==", "eHlhYmNkZWY="], ["abcdef"]),
        ("a|wide|base64: ab", "a", ["YQBiAA=="], ["YWI="]),
    ],
)
def test_values(line: str, field: str, yes: list[str], no: list[str]) -> None:
    detection = simple(line).detection
    assert [holds(detection, {field: value}) for value in yes] == [True] * len(yes)
    assert [holds(detection, {field: value}) for value in no] == [False] * len(no)


def test_missing_fields() -> None:
    assert holds(simple("a: null").detection, {"b": "x"})
    assert not holds(simple("a: null").detection, {"a": "x"})
    assert holds(simple("a|exists: false").detection, {})
    assert not holds(simple("a|contains: ''").detection, {})


def test_keywords_are_searched_everywhere() -> None:
    keywords = rule("k: [one, 't?o']\ncondition: k").detection
    assert holds(keywords, {"": "xx one"}) and holds(keywords, {"message": "a two"})
    assert not holds(keywords, {"": "three"})
    assert holds(rule("k:\n  '|all': [a, b]\ncondition: k").detection, {"": "b a"})


@pytest.mark.parametrize(
    ("condition", "events"),
    [
        ("a and b", "ab abc"),
        ("a or b and c", "a ab ac abc bc"),
        ("(a or b) and not c", "a b ab"),
        ("1 of them", "a b c ab ac bc abc"),
        ("all of them", "abc"),
        ("2 of them", "ab ac bc abc"),
        ("a and not 1 of [bc]", "a"),
        ("NOT a AND b", "b bc"),
        ("[a, b]", "a b ab ac bc abc"),
    ],
)
def test_conditions(condition: str, events: str) -> None:
    detection = rule("a: {a: 1}\nb: {b: 1}\nc: {c: 1}\ncondition: " + condition).detection
    everything = ["", "a", "b", "c", "ab", "ac", "bc", "abc"]
    assert {e for e in everything if holds(detection, dict.fromkeys(e, "1"))} == set(events.split())
    simpler = simplify(detection)
    assert all(holds(detection, event) == holds(simpler, event) for e in everything if (event := dict.fromkeys(e, "1")))


@pytest.mark.parametrize(
    "text",
    [
        "condition: x",
        "a: {b: 1}",
        "a: {b: 1}\ncondition: a and",
        "a: {b: 1}\ncondition: (a",
        "a: 1\ncondition: 1 of b*",
    ],
)
def test_broken_rules(text: str) -> None:
    with pytest.raises(RuleError):
        rule(text)


def test_other_documents_are_left_out() -> None:
    assert list(read_rules("title: x\ncorrelation: {type: event_count}\n---\n- 1\n")) == []
    with pytest.raises(RuleError):
        list(read_rules("a: [", "x.yml"))


def test_a_new_filter_loses_events() -> None:
    old = "s:\n  Image|endswith: '\\certutil.exe'\n  CommandLine|contains: urlcache\n"
    new = old + "f:\n  CommandLine|contains: .corp.example\ncondition: s and not f"
    found = change(old + "condition: s", new)
    assert (found.kind, found.gained) == ("narrower", ())
    (example,) = found.lost
    event = dict(example.event)
    assert event["Image"].endswith(r"\certutil.exe")
    assert "urlcache" in event["CommandLine"] and ".corp.example" in event["CommandLine"]
    assert example.reason == "now excluded: CommandLine contains '.corp.example'"


def test_a_removed_value_loses_events_and_an_added_one_gains() -> None:
    old, new = "s: {a: [x, y]}\ncondition: s", "s: {a: [x, z]}\ncondition: s"
    found = change(old, new)
    assert found.kind == "changed"
    assert [(dict(e.event), e.reason) for e in found.lost] == [({"a": "y"}, "no longer looked for: a is 'y'")]
    assert [(dict(e.event), e.reason) for e in found.gained] == [({"a": "z"}, "now looked for: a is 'z'")]


def test_reasons_for_conditions() -> None:
    old, new = "s: {a: x}\ncondition: s", "s: {a: x}\nt: {b: y}\ncondition: s and t"
    assert [(dict(e.event), e.reason) for e in change(old, new).lost] == [({"a": "x"}, "now required: b is 'y'")]
    assert [e.reason for e in change(new, old).gained] == ["no longer required: b is 'y'"]
    new = new.replace("and t", "and not t")
    assert [e.reason for e in change(new, old).gained] == ["no longer excluded: b is 'y'"]


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("s: {a: x, b: y}\ncondition: s", "t: {b: Y}\nu: {a: X}\ncondition: t and u"),
        ("s: {a: [x, y]}\ncondition: s", "s: {a: [y, x, x]}\ncondition: s"),
        ("s: {a: 1}\nt: {b: 1}\ncondition: not s and not t", "s: {a: 1}\nt: {b: 1}\ncondition: not (t or s)"),
        ("s: {a|contains: x}\ncondition: s", "s: {a: '*x*'}\ncondition: s"),
        ("s: {a|contains: [x, xy]}\ncondition: s", "s: {a|contains: x}\ncondition: s"),
        ("s: {a|cidr: [10.0.0.0/8, 10.1.0.0/16]}\ncondition: s", "s: {a|cidr: 10.0.0.0/8}\ncondition: s"),
    ],
)
def test_the_same_in_other_words(old: str, new: str) -> None:
    assert change(old, new).kind == change(new, old).kind == "same"


@pytest.mark.parametrize(
    ("old", "new", "kind"),
    [
        ("a|contains: x", "a|startswith: x", "narrower"),
        ("a|startswith: x", "a: x", "narrower"),
        ("a: x", "a: 'x*'", "wider"),
        ("a: 'x'", "a|cased: 'x'", "narrower"),
        ("a|re: 'ab+c'", "a|re|i: 'ab+c'", "wider"),
        ("a|re: '^(cmd|powershell)\\.exe$'", "a|re: '^cmd\\.exe$'", "narrower"),
        ("a|re: 'x[0-9]{3}'", "a|re: 'x[0-9]{4}'", "narrower"),
        ("a|gt: 10", "a|gte: 10", "wider"),
        ("a|cidr: 10.0.0.0/8", "a|cidr: 10.0.0.0/9", "narrower"),
        ("a: 1", "b: 1", "changed"),
        ("a: 1", "{a: 1, b: null}", "narrower"),
        ("a|windash|contains: ' -x '", "a|contains: ' -x '", "narrower"),
        ("a|fieldref: b", "a|fieldref: c", "changed"),
        ("a|contains|all: [x, y]", "a|contains: [x, y]", "wider"),
    ],
)
def test_changed_values(old: str, new: str, kind: str) -> None:
    old, new = (line if line.startswith("{") else f"{{{line}}}" for line in (old, new))
    found = change(f"s: {old}\ncondition: s", f"s: {new}\ncondition: s")
    assert found.kind == kind
    first, second = (rule(f"s: {line}\ncondition: s").detection for line in (old, new))
    assert all(holds(first, dict(e.event)) and not holds(second, dict(e.event)) for e in found.lost)
    assert all(holds(second, dict(e.event)) and not holds(first, dict(e.event)) for e in found.gained)


def test_the_number_of_examples() -> None:
    old, new = f"s: {{a: {list('abcdefgh')}}}\ncondition: s", "s: {a: a}\ncondition: s"
    assert len(compare(rule(old), rule(new)).lost) == 3
    assert len(compare(rule(old), rule(new), examples=99).lost) == 7


def test_counting_and_the_rest_of_a_rule_are_notes_or_unknown_tests() -> None:
    old = rule("s: {a: 1}\ntimeframe: 5m\ncondition: s | count() by b > 5")
    assert "count() by b > 5 in 5m" in {str(atom) for atom in atoms(old.detection)}
    new = rule("s: {a: 1}\ntimeframe: 5m\ncondition: s | count() by b > 9", level="low", status="test")
    found = compare(old, new)
    assert found.kind == "changed"
    assert found.notes == ("level: high -> low", "status: none -> test")


def test_placeholders_and_other_fields_are_assumed() -> None:
    old = "s: {user|endswith: $, user|expand: '%dcs%'}\ncondition: s"
    (example,) = change(old, "s: {user|endswith: $}\nf: {user|expand: '%dcs%'}\ncondition: s and not f").lost
    assert dict(example.event) == {"user": "$", "user is %dcs%": "(assumed)"}
    assert simplify(simple("a|expand: x").detection) == simplify(simple("a: x").detection)


def test_too_much_to_try() -> None:
    parts = "".join(f"s{n}: {{a{n}|re: '^(?!x)x'}}\nt{n}: {{b{n}|re: '^(?!x)x'}}\n" for n in range(16))
    ways = " and ".join(f"(s{n} or t{n})" for n in range(16))
    found = change(f"{parts}condition: {ways}", f"{parts}condition: s0 and not s0")
    assert found.kind in ("unclear", "same")


@pytest.mark.parametrize(
    "expression",
    [
        r"^a{2,}b?[^c]\d\s\w+(x|y)$",
        r"(a)\1",
        r"[A-F0-9]{8}-\W",
        "(?i)abc",
        r"\bfoo\b",
        r"[^\w\s]",
        r"a(?=b)b",
        "(?>ab)c",
    ],
)
def test_regex_samples(expression: str) -> None:
    assert any(re.search(expression, text) for text in regex_samples(expression))


def test_pattern() -> None:
    assert pattern("a**b?") == ("a", None, "b", "", "")
    assert pattern(r"a\\b\c") == (r"a\b\c",)


def save(folder: Path, **rules: str) -> Path:
    folder.mkdir(exist_ok=True)
    for name, value in rules.items():
        text = f"title: {name}\nid: {name}\ndetection:\n  s: {{a: {value}}}\n  condition: s\n"
        (folder / f"{name}.yml").write_text(text, encoding="utf-8")
    return folder


def test_folders_and_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    old = save(tmp_path / "old", kept="x", wide="x", gone="x")
    new = save(tmp_path / "new", kept="x", wide="[x, y]", fresh="x")
    assert main([str(old), str(new)]) == 1
    out = capsys.readouterr().out
    assert "3 rules: 1 removed, 1 gains events, 1 new" in out
    assert "gone.yml: removed" in out and "kept" not in out
    (old / "gone.yml").unlink()
    assert main([str(old), str(new)]) == 0
    assert main([str(new / "wide.yml"), str(old / "wide.yml")]) == 1
    assert main([str(new / "wide.yml"), str(old / "wide.yml"), "--allow-lost"]) == 0
    assert main([str(tmp_path / "none"), str(new)]) == 2
    (new / "bad.yml").write_text("a: [", encoding="utf-8")
    assert main([str(old), str(new)]) == 2
    assert "bad.yml" in capsys.readouterr().err
    (tmp_path / "empty").mkdir()
    assert main([str(tmp_path / "empty"), str(tmp_path / "empty")]) == 2
    with pytest.raises(SystemExit):
        main([str(old)])


def git(folder: Path, *arguments: str) -> None:
    who = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", *who, *arguments], cwd=folder, check=True, capture_output=True)  # noqa: S607


def test_git(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    git(tmp_path, "init", "-q", "-b", "main")
    rules = save(tmp_path / "rules", one="[x, y]", two="x", three="x")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "1")
    git(tmp_path, "checkout", "-qb", "work")
    (rules / "one.yml").rename(rules / "moved.yml")
    text = (rules / "moved.yml").read_text(encoding="utf-8")
    (rules / "moved.yml").write_text(text.replace("[x, y]", "x"), encoding="utf-8")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "2")
    git(tmp_path, "checkout", "-q", "main")
    save(rules, two="[x, z]")
    git(tmp_path, "commit", "-qam", "3")
    monkeypatch.chdir(tmp_path)
    assert main(["--git", "main", "work", "--format", "json"]) == 1
    (only,) = json.loads(capsys.readouterr().out)  # what main did meanwhile does not count
    assert (only["path"], only["change"], only["lost"][0]["event"]) == ("rules/moved.yml", "narrower", {"a": "y"})
    git(tmp_path, "checkout", "-q", "work")
    save(rules, three="[x, y]")
    assert main(["--git", "work"]) == 0
    assert "three.yml: gains events" in capsys.readouterr().out
    (rules / "three.yml").unlink()
    assert main(["--git", "HEAD", "--path", "rules"]) == 1
    assert main(["--git", "no-such-branch"]) == 2


def test_reports_hold_no_control_characters_or_broken_tables() -> None:
    old = simple(r"""a|contains: ["\e[31m|`x`"]""")
    changes = [compare(old, simple("a: y"))]
    assert "\x1b" not in to_text(changes) + to_markdown(changes)
    row = next(line for line in to_markdown(changes).split("\n") if line.startswith("| no longer"))
    assert row.replace("\\|", "").count("|") == 4
    assert json.loads(to_json(changes))[0]["lost"]


def test_example(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    versions = [str(EXAMPLES / "old.yml"), str(EXAMPLES / "new.yml")]
    assert main(versions) == 1
    out = capsys.readouterr().out
    assert "no longer caught, now excluded: CommandLine contains 'updates.example.com'" in out
    assert main([*versions, "--format", "markdown", "-o", str(tmp_path / "r.md")]) == 1
    assert "| no longer |" in (tmp_path / "r.md").read_text(encoding="utf-8")
