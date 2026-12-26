# Plan

**Goal:** a reviewer of a changed Sigma rule sees which events it stops catching, without having logs.

- [x] **1. Rules as logic** (`rules.py`, `logic.py`): selections, modifiers and conditions become trees of tests that can
  be evaluated on an event.
- [x] **2. Values** (`samples.py`): one text that passes some tests and fails others, also for regular expressions,
  networks and numbers. Each value is checked.
- [x] **3. Search** (`solve.py`): an event for "old and not new", with a limit on the steps.
- [x] **4. Comparison** (`compare.py`): one example for each reason, without fields that are not needed.
- [x] **5. Command** (`cli.py`, `sources.py`, `output.py`): files, folders, git; text, Markdown, JSON.
- [x] **6. Measurement**: two versions of SigmaHQ, pySigma with SQLite as a second opinion, random edits.

## Later

- `fieldref` as an equality between two fields.
- Likely values from a file of field samples in place of the simplest ones.
- A release with an action for GitHub.
