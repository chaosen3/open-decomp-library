"""What `odl diff --query`, `odl watch` and `odl decompme` print about where a rule stands. Every rule here is made up."""
import contextlib
import io
import pathlib
import tempfile
import unittest
from unittest import mock

from odl import cli, companion, store


def rule(cid, status="proposed", agrees=None, verdicts=None, revision=1, checked=1, mode="synthetic"):
    """A rule as the API sends it in a search result."""
    mc = None if agrees is None else {"claim_revision": checked, "agrees": agrees, "verdicts": verdicts}
    return {"id": cid, "title": f"Invented {cid}", "status": status, "kind": "measured", "probe_mode": mode, "revision": revision,
            "machine_checks": 1, "latest_machine_check": mc, "overlap": 0, "fix": "", "tags": [], "results": {}}


WANT = [
    (rule("L1", agrees=True), "verified"),
    (rule("L2"), "not verified yet"),
    (rule("L3", agrees=False), "check failed"),
    (rule("L4", agrees=False, verdicts={"not_measured": "a flag is ignored"}), "not measured"),
    (rule("L5", agrees=True, revision=2), "not verified yet"),            # the check is of the older text
    (rule("L6", agrees=True, revision=2, mode="project"), "verified"),    # no worker can run it again
    (rule("L7", status="confirmed", agrees=True), "confirmed"),
    (rule("L8", status="disputed", agrees=True), "disputed"),
]
RULES = [r for r, _words in WANT]


class StandingTests(unittest.TestCase):
    def shown(self, text):
        for r, words in WANT:
            with self.subTest(rule=r["id"]):
                line = next(ln for ln in text.splitlines() if f"Invented {r['id']}" in ln)
                self.assertIn(f"[{words}]", line)
        self.assertNotIn("proposed", text)

    def test_diff_query(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "a.diff"
            p.write_text("- mov eax, ecx\n+ mov eax, edx\n", encoding="utf-8")
            out = io.StringIO()
            with mock.patch("odl.diff.query_library", return_value=({"ok": True, "results": RULES}, {})), contextlib.redirect_stdout(out):
                self.assertEqual(cli.main(["diff", str(p), "--isa", "x86-msvc", "--query", "--url", "http://library"]), 0)
        self.shown(out.getvalue())

    def test_decompme(self):
        res = dict.fromkeys(("name", "slug", "scratch_url", "platform", "compiler", "isa", "arch", "format"), "x")
        self.shown(companion.format_decompme_report({**res, "matches": RULES}))

    def test_watch(self):
        cyc = dict.fromkeys(("cmd_exit", "row_delta", "cmd_error", "resolved_symptoms", "new_symptoms", "query_error", "cache_hit", "odl_url"))
        cyc.update(diff_rows={"orig": 1, "new": 1, "aligned": 1}, time="t", cycle=1, trigger="x", isa="x", format="x",
                   symptoms=["extent"], patterns=[], matches=RULES)
        self.shown(companion.WatchSession.format_cycle(None, cyc))

    def test_an_older_library_sends_less(self):
        self.assertEqual(store.claim_standing({"id": "L1", "status": "proposed"}), "not verified yet")
        self.assertEqual(store.claim_standing({"id": "L1", "status": "proposed", "latest_machine_check": {"agrees": True}}), "verified")


if __name__ == "__main__":
    unittest.main()
