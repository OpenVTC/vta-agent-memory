#!/usr/bin/env python3
"""Tests for scripts/release-gate.py. Run: python3 scripts/release-gate_test.py (standard library only)."""

import contextlib
import importlib.util
import io
import json
import pathlib
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("release_gate", HERE / "release-gate.py")
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

FR = "Je suis un agent IA et je ne peux répondre qu'à la personne pour qui je travaille."
PT = "Sou um agente de IA e só posso responder à pessoa para quem trabalho."
MESSAGES = {"en": "I'm an AI agent and I can't respond to anyone but the person I work for.", "fr": FR, "pt-br": PT}


def checklist(fr=("", ""), pt=("", ""), fr_wording=FR, pt_wording=PT, extra=""):
    return (
        "# Release checklist\n\nprose | with a pipe\n\n"
        f"{gate.BEGIN}\n"
        "| Locale | Reader | Approved | Wording |\n"
        "| ------ | ------ | -------- | ------- |\n"
        f"| fr | {fr[0]} | {fr[1]} | {fr_wording} |\n"
        f"| pt-br | {pt[0]} | {pt[1]} | {pt_wording} |\n"
        f"{extra}"
        f"{gate.END}\n"
    )


APPROVED = checklist(fr=("Jeanne Martin", "2026-12-02"), pt=("João Silva", "2026-12-03"))


class Gate(unittest.TestCase):
    def test_both_approved_passes(self):
        self.assertEqual(gate.check(APPROVED, MESSAGES), [])

    def test_empty_entries_fail_the_release_but_not_the_structure_check(self):
        problems = gate.check(checklist(), MESSAGES)
        self.assertIn("fr: no native reader's name", problems)
        self.assertIn("fr: no approval date (YYYY-MM-DD)", problems)
        self.assertIn("pt-br: no native reader's name", problems)
        self.assertIn("pt-br: no approval date (YYYY-MM-DD)", problems)
        self.assertEqual(gate.check(checklist(), MESSAGES, structure_only=True), [])

    def test_one_locale_missing_its_reader_fails(self):
        problems = gate.check(checklist(fr=("Jeanne Martin", "2026-12-02"), pt=("", "2026-12-03")), MESSAGES)
        self.assertEqual(problems, ["pt-br: no native reader's name"])

    def test_one_locale_missing_its_date_fails(self):
        problems = gate.check(checklist(fr=("Jeanne Martin", ""), pt=("João Silva", "2026-12-03")), MESSAGES)
        self.assertEqual(problems, ["fr: no approval date (YYYY-MM-DD)"])

    def test_placeholders_are_not_a_name_or_a_date(self):
        problems = gate.check(checklist(fr=("—", "TBD"), pt=("João Silva", "2026-13-01")), MESSAGES)
        self.assertIn("fr: no native reader's name", problems)
        self.assertIn("fr: no approval date (YYYY-MM-DD)", problems)
        self.assertIn("pt-br: 2026-13-01 is not a date", problems)

    def test_a_wording_other_than_messages_json_fails_even_on_a_pull_request(self):
        text = checklist(fr=("Jeanne Martin", "2026-12-02"), pt=("João Silva", "2026-12-03"), fr_wording=FR + "!")
        expected = [
            "fr: the wording in the checklist is not the one in messages.json; a changed wording needs a new read"
        ]
        self.assertEqual(gate.check(text, MESSAGES), expected)
        self.assertEqual(gate.check(text, MESSAGES, structure_only=True), expected)

    def test_a_missing_or_doubled_row_fails(self):
        no_pt = APPROVED.replace(f"| pt-br | João Silva | 2026-12-03 | {PT} |\n", "")
        self.assertEqual(gate.check(no_pt, MESSAGES, structure_only=True), ["pt-br: no row"])
        doubled = checklist(extra=f"| fr | x | 2026-12-02 | {FR} |\n")
        self.assertIn("fr: listed twice", gate.check(doubled, MESSAGES, structure_only=True))

    def test_missing_markers_fail(self):
        text = APPROVED.replace(gate.BEGIN, "")
        self.assertEqual(len(gate.check(text, MESSAGES)), 1)
        self.assertIn("readers table", gate.check(text, MESSAGES)[0])


class Cli(unittest.TestCase):
    def run_cli(self, text, *flags):
        with tempfile.TemporaryDirectory() as d:
            c = pathlib.Path(d, "RELEASE-CHECKLIST.md")
            m = pathlib.Path(d, "messages.json")
            c.write_text(text, encoding="utf-8")
            m.write_text(json.dumps(MESSAGES), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                return gate.main(["--checklist", str(c), "--messages", str(m), *flags])

    def test_exit_status(self):
        self.assertEqual(self.run_cli(APPROVED), 0)
        self.assertEqual(self.run_cli(checklist()), 1)
        self.assertEqual(self.run_cli(checklist(), "--structure-only"), 0)

    def test_the_committed_checklist_matches_messages_json(self):
        # The repository's own files, as every pull request checks them. Whether the rows are filled in is the
        # release's question, not this test's.
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(gate.main(["--structure-only"]), 0)


if __name__ == "__main__":
    unittest.main()
