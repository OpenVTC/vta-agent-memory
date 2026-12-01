#!/usr/bin/env python3
"""The plugin's release gate (agent-connect plan §3.13, D16, step 10b / 7.15).

Fails until a native reader of French and of Brazilian Portuguese has approved the fixed reply's wording, with the
reader's name and the date recorded in RELEASE-CHECKLIST.md, and the wording they approved is the one in
src/connect/others/messages.json.

Usage: scripts/release-gate.py [--structure-only] [--checklist PATH] [--messages PATH]

--structure-only checks only that the table is well formed and its wording matches messages.json, not that it has
been approved; that is what every pull request runs, so the gate does not block ordinary CI.

Exit status: 0 when the gate passes, 1 when it does not, 2 on a usage error. Standard library only.
"""

import argparse
import datetime
import json
import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCALES = ("fr", "pt-br")
BEGIN = "<!-- release-gate:readers:begin -->"
END = "<!-- release-gate:readers:end -->"
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def read_rows(text):
    """The readers table's rows, as {locale: (reader, approved, wording)}, and any problems with its shape."""
    problems = []
    if text.count(BEGIN) != 1 or text.count(END) != 1 or text.index(BEGIN) > text.index(END):
        return {}, [f"the readers table must sit once between {BEGIN} and {END}"]
    body = text[text.index(BEGIN) + len(BEGIN) : text.index(END)]
    rows = {}
    for line in body.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) < 4:
            problems.append(f"a row with fewer than four cells: {line}")
            continue
        # The wording is the last column, so a `|` inside it stays part of it.
        locale, reader, approved, wording = cells[0], cells[1], cells[2], "|".join(cells[3:]).strip()
        if locale.lower() == "locale" or set(locale) <= set("-: "):
            continue  # the header and the separator row
        if locale in rows:
            problems.append(f"{locale}: listed twice")
            continue
        rows[locale] = (reader, approved, wording)
    for locale in LOCALES:
        if locale not in rows:
            problems.append(f"{locale}: no row")
    for locale in rows:
        if locale not in LOCALES:
            problems.append(f"{locale}: not a locale the gate knows ({', '.join(LOCALES)})")
    return rows, problems


def check(checklist_text, messages, structure_only=False):
    """Every reason the gate fails; an empty list when it passes."""
    rows, problems = read_rows(checklist_text)
    for locale in LOCALES:
        if locale not in rows:
            continue
        reader, approved, wording = rows[locale]
        if wording != messages.get(locale):
            problems.append(
                f"{locale}: the wording in the checklist is not the one in messages.json; "
                "a changed wording needs a new read"
            )
        if structure_only:
            continue
        if not any(c.isalpha() for c in reader):
            problems.append(f"{locale}: no native reader's name")
        if not DATE.match(approved):
            problems.append(f"{locale}: no approval date (YYYY-MM-DD)")
        else:
            try:
                datetime.date.fromisoformat(approved)
            except ValueError:
                problems.append(f"{locale}: {approved} is not a date")
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--structure-only", action="store_true")
    parser.add_argument("--checklist", type=pathlib.Path, default=ROOT / "RELEASE-CHECKLIST.md")
    parser.add_argument("--messages", type=pathlib.Path, default=ROOT / "src/connect/others/messages.json")
    args = parser.parse_args(argv)

    checklist = args.checklist.read_text(encoding="utf-8")
    messages = json.loads(args.messages.read_text(encoding="utf-8"))
    problems = check(checklist, messages, args.structure_only)

    prefix = f"::error file={args.checklist.name}::" if os.environ.get("GITHUB_ACTIONS") == "true" else "error: "
    for p in problems:
        print(prefix + p)
    what = "readers table well formed" if args.structure_only else "release gate"
    print(f"{what}: {'FAILED' if problems else 'ok'}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
