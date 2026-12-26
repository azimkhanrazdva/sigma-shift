# sigma-shift

[![CI](https://github.com/azimkhanrazdva/sigma-shift/actions/workflows/ci.yml/badge.svg)](https://github.com/azimkhanrazdva/sigma-shift/actions/workflows/ci.yml)

Shows what a changed Sigma rule no longer catches. A text diff shows that a line has changed. sigma-shift gives you an
event that the old version catches and the new one misses, and says which test makes the difference.

It works from the rules alone: no logs, no SIEM, no recorded attacks. Python 3.11+, needs only PyYAML.
[Кратко по-русски](#кратко-по-русски)

```console
$ pip install git+https://github.com/azimkhanrazdva/sigma-shift
$ sigma-shift examples/old.yml examples/new.yml
new.yml: loses some events and gains others
  File Download With Certutil
  no longer caught, no longer looked for: CommandLine contains 'urlcache'
      CommandLine = urlcache
      Image = C:\certutil.exe
  no longer caught, now excluded: CommandLine contains 'updates.example.com'
      CommandLine = updates.example.com urlcache 
      Image = C:\certutil.exe
  newly caught, now looked for: CommandLine contains 'urlcache '
      CommandLine = urlcache 
      OriginalFileName = CertUtil.exe
  newly caught, now looked for: OriginalFileName is 'CertUtil.exe'
      CommandLine = verifyctl
      OriginalFileName = CertUtil.exe

1 rule: 1 loses some events and gains others
```

The author wanted to add renamed copies of the program and one filter. The space after `urlcache` came along unnoticed,
and so did a way around the rule: put `updates.example.com` somewhere in the command.

## In a pull request

```yaml
on: pull_request
jobs:
  sigma-shift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - run: pip install git+https://github.com/azimkhanrazdva/sigma-shift
      - run: sigma-shift --git "origin/$GITHUB_BASE_REF" --format markdown --allow-lost >> "$GITHUB_STEP_SUMMARY"
```

Without `--allow-lost` the job fails when a rule loses events. On your computer:

```bash
sigma-shift --git main                     # your uncommitted changes and your branch against main
sigma-shift --git v1.2 v1.3 --path rules   # two tags, one folder
sigma-shift old/ new/ --format json        # two folders
```

Rules are matched by `id`, so moving or renaming a file does not matter. Changes of the level, the status and the log
source are listed too.

Exit codes: 0 no rule loses events, 1 a rule loses events or was removed, 2 something could not be read.

## How it works

Both versions become logical conditions. A search then looks for field values that make "old and not new" true, starting
from the tests that differ. Every example is evaluated against both versions before it is shown, so an example is never a
guess. Renamed selections, another order or a value that another one covers are recognized as no change.

Supported: wildcards, `contains`, `startswith`, `endswith`, `all`, `re`, `cased`, `cidr`, `windash`, `base64`,
`base64offset`, `wide`, `utf16`, `exists`, `neq`, number comparisons, keywords, and conditions such as `1 of selection_*`.

## Does it work?

Measured on [SigmaHQ](https://github.com/SigmaHQ/sigma), release r2026-07-01 against the state of 22 December 2026:

- 210 rules got another detection. **147 of them miss events that they caught before**: often a wanted filter, but also
  `?` that is now a question mark and not any character. 62 only gain events, and for one the search stopped undecided.
- **Another implementation agrees.** pySigma turned both versions into SQL and SQLite ran them on the examples: 413 of
  418 results were the same. In four of the other five a field name only changed its case, which SQLite ignores, and one
  rule uses `fieldref`. Another 28 examples could not be converted.
- **It does not overlook edits.** One random value was removed from each of 716 rules. 708 edits were found with an
  example. The other 8 values were not needed, for example `.pptx` next to `.ppt`.
- **It reads rules correctly.** 468 of 472 rules match the attack event that SigmaHQ has recorded for them.

```bash
python benchmarks/check_with_pysigma.py OLD_SIGMA NEW_SIGMA     # needs pysigma-backend-sqlite
python benchmarks/random_edits.py SIGMA
python benchmarks/regression_events.py SIGMA
```

Most rules take a hundredth of a second, the longest ones with hundreds of values several seconds.

## Limits

- "No difference found" is the result of a search and not a proof. If there were too many combinations, the report says so.
- Placeholders (`expand`), `fieldref` and counting (`| count() > 5`) are not evaluated. Such a test is shown as
  "(assumed)" in the event.
- Correlation rules are skipped.
- Whether a lost event matters is your decision. An example is the simplest event, not a likely one.

[sigma-holes](https://github.com/azimkhanrazdva/sigma-holes) looks at the exclusions of a single version and shows which
ones an attacker can satisfy.

## Related tools

- [sigma-review](https://github.com/azimkhanrazdva/sigma-review): sigma-shift, sigma-holes and sigma-overlap together as a GitHub Action
- [sigma-holes](https://github.com/azimkhanrazdva/sigma-holes): exclusions in Sigma rules that an attacker can use
- [sigma-overlap](https://github.com/azimkhanrazdva/sigma-overlap): Sigma rules that are completely inside another rule

## Кратко по-русски

Инструмент сравнивает две версии Sigma-правила по смыслу. Он показывает пример события, которое старая версия ловила, а
новая пропускает, и называет условие, из-за которого это произошло. Логи и SIEM не нужны: пример строится из самих правил
и проверяется на обеих версиях. Работает с файлами, папками и git (`sigma-shift --git main`), удобно запускать в
pull request. На двух версиях SigmaHQ 147 из 210 изменённых правил перестали ловить часть событий.

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check . && ruff format --check . && mypy
```

Apache-2.0
