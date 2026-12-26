"""Show which events a changed Sigma rule no longer catches, with an example event for each."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from sigma_shift import __version__
from sigma_shift.compare import Change, compare
from sigma_shift.output import sort, summary, to_json, to_markdown, to_text
from sigma_shift.rules import RuleError
from sigma_shift.sources import from_git, from_path, pairs

_FORMATS = {"text": to_text, "markdown": to_markdown, "json": to_json}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sigma-shift",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        usage="sigma-shift [options] OLD NEW\n       sigma-shift [options] --git BASE [HEAD] [-- PATH ...]",
        epilog="""\
examples:
  sigma-shift old/rule.yml rule.yml      two files or folders
  sigma-shift --git main                 your working folder against the branch main
  sigma-shift --git main feature         two branches, tags or commits

exit codes:
  0  no rule loses events
  1  a rule loses events or was removed
  2  something could not be read""",
    )
    parser.add_argument("versions", nargs="+", metavar="OLD NEW", help="files, folders, or with --git commits")
    parser.add_argument("--git", action="store_true", help="compare commits of the repository in this folder")
    parser.add_argument("--path", action="append", default=[], help="with --git: only this file or folder, repeatable")
    parser.add_argument("--examples", type=_count, default=3, metavar="N", help="example events for each direction (3)")
    parser.add_argument("--format", choices=_FORMATS, default="text")
    parser.add_argument("-o", "--output", type=Path, help="write the report to this file")
    parser.add_argument("--allow-lost", action="store_true", help="exit with 0 even if a rule loses events")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _count(text: str) -> int:
    if not text.isdigit() or not int(text):
        raise argparse.ArgumentTypeError("must be a number above 0")
    return int(text)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    if len(args.versions) != 2 and not (args.git and len(args.versions) == 1):
        parser.error("give two versions to compare" + (", or one with --git" if not args.git else ""))
    try:
        if args.git:
            before, after = from_git(args.versions[0], "".join(args.versions[1:]), args.path)
        else:
            before, after = (from_path(Path(version)) for version in args.versions)
    except (RuleError, OSError, UnicodeDecodeError) as error:
        print(f"sigma-shift: {error}", file=sys.stderr)
        return 2
    for error_text in after.errors:
        print(f"sigma-shift: {error_text}", file=sys.stderr)
    if not before.rules and not after.rules and not args.git:
        print("sigma-shift: there are no rules", file=sys.stderr)
        return 2
    changes = []
    for old, new in pairs(before, after):
        if old and new:
            change = compare(old, new, args.examples)
            if args.git or change.kind != "same" or change.notes:
                changes.append(change)
        else:
            changes.append(Change(old, new))
    report = _FORMATS[args.format](sort(changes))
    if args.output:
        args.output.write_text(report.rstrip("\n") + "\n", encoding="utf-8", newline="\n")
        print(summary(changes))
    else:
        print(report.rstrip("\n"))
    if after.errors:
        return 2
    lost = any(change.lost or change.kind == "removed" for change in changes)
    return int(lost and not args.allow_lost)
