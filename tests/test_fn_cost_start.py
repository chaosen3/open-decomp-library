"""A server that starts reads its symbol files beside the requests, and questions to them have places of their own."""
import contextlib
import io
import os
import pathlib
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

from odl import cli, facts, profiles, server, store, web_auth

ADDRESS = "0x140001010"
QUESTIONS = (
    "/facts?q=Widget", "/facts?project=one", "/facts?project=one&unit=a.obj", "/facts?type=Widget", "/facts?x", "/%66acts?q=a",
    "/facts/twins?q=Widget&min=1", "/facts/types/diff?name=Widget", "/api/v1/facts/twins?q=Widget",
    "/api/v1/facts/type_diff?name=Widget", "/api/v1/facts/header?name=Widget",
)
OTHERS = (
    "/", "/facts", "/facts?", "/facts/twins", "/facts/types/diff", "/catalog?q=facts", "/facts/?q=a", "/factsx?q=a",
    "/facts/other?q=a", "/api/v1/facts/twins", "/search?q=/facts", "/claim/L0001?x=/facts",
)


def _get(url):
    try:
        with urllib.request.urlopen(url, timeout=20) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def _build(folder, project, *, name="Widget"):
    path = pathlib.Path(folder) / f"{project}.sqlite3"
    facts.build_facts_db(
        path, meta={"profile": project},
        functions=[{"address": "0x140001000", "size": 64, "name": f"{name}::Run", "unit": "a.obj", "toolchain": "x64/msvc-17.00"}],
        types=[{"name": f"ns::{name}", "size": 8, "fields": [{"offset": "0x0", "type": "int", "name": "a"}]}])
    return path


class _Folder(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = pathlib.Path(td.name)
        self.facts = self.root / "facts"
        self.facts.mkdir()

    def reads(self):
        """Counts the two expensive reads of whole files from here on."""
        runs = mock.patch.object(facts, "_read_address_runs", wraps=facts._read_address_runs)
        names = mock.patch.object(facts, "_TypeNames", wraps=facts._TypeNames)
        out = runs.start(), names.start()
        self.addCleanup(runs.stop)
        self.addCleanup(names.stop)
        return lambda: tuple(m.call_count for m in out)

    def inside(self, project=""):
        """Which function contains ADDRESS: the lookup that needs the address lengths. The answer is an error text."""
        with self.assertRaises(store.StoreError) as got:
            facts.lookup_function(self.facts, ADDRESS, project=project)
        return got.exception.message

    def ask(self):
        """What a function page asks for."""
        return self.inside(), facts.type_layout_sizes(self.facts, "Widget")


class WarmTests(_Folder):
    def test_the_first_question_reads_no_whole_file_any_more(self):
        for p in ("one", "two", "three"):
            _build(self.facts, p)
        count = self.reads()
        facts.warm(self.facts)
        self.assertEqual(count(), (3, 3))
        text, sizes = self.ask()
        self.assertEqual(count(), (3, 3))
        self.assertIn("inside Widget::Run (0x140001000", text)
        self.assertEqual([s["project"] for s in sizes], ["one", "three", "two"])
        facts.warm(self.facts)
        self.assertEqual(count(), (3, 3))

    def test_the_answers_are_those_of_a_server_that_was_not_warmed(self):
        for p in ("one", "two"):
            _build(self.facts, p)
        cold = self.ask()
        with mock.patch.object(facts, "_known", {}), mock.patch.object(facts, "_runs", {}):
            facts.warm(self.facts)
            self.assertEqual(self.ask(), cold)

    def test_a_file_replaced_later_is_read_again_by_the_question(self):
        _build(self.facts, "one")
        path = _build(self.facts, "two")
        facts.warm(self.facts)
        count = self.reads()
        _build(self.facts, "two", name="Gadget")
        os.utime(path, ns=(1, 1))               # another time even where the clock is coarse
        self.assertIn("inside Gadget::Run", self.inside("two"))
        self.assertEqual([s["project"] for s in facts.type_layout_sizes(self.facts, "Gadget")], ["two"])
        self.assertEqual(count(), (1, 1))

    def test_nothing_to_read_is_no_error(self):
        for path in ("", None, self.facts, self.root / "nowhere", self.root / "nowhere.sqlite3"):
            self.assertIsNone(facts.warm(path))

    def test_a_folder_that_cannot_be_read_is_no_error(self):
        with mock.patch.object(facts, "_facts_files", side_effect=PermissionError("no")):
            self.assertIsNone(facts.warm(self.facts))

    def test_a_damaged_file_does_not_keep_the_others_from_being_read(self):
        (self.facts / "aaa.sqlite3").write_bytes(b"not a database" * 100)
        conn = sqlite3.connect(self.facts / "bbb.sqlite3")      # listed, but without functions and types
        conn.execute("CREATE TABLE facts_meta(key TEXT, value TEXT)")
        conn.execute("INSERT INTO facts_meta VALUES('function_count', '5')")
        conn.commit()
        conn.close()
        _build(self.facts, "one")
        facts.warm(self.facts)
        count = self.reads()
        self.assertIn("inside Widget::Run", self.inside("one"))
        self.assertEqual(count(), (0, 0))
        self.assertIsNotNone(next(f for f in facts._facts_files(self.facts) if f.entry["project"] == "one").type_names)

    def test_questions_that_come_meanwhile_share_the_reading(self):
        for p in ("one", "two"):
            _build(self.facts, p)
        facts.list_facts_dbs(self.facts)
        count, out = self.reads(), []
        start = threading.Barrier(6)

        def work(job):
            start.wait(10)
            out.append(job())

        threads = [threading.Thread(target=work, args=(job,)) for job in [lambda: facts.warm(self.facts)] * 2 + [self.ask] * 4]
        for t in threads:
            t.start()
        for t in threads:
            t.join(20)
        self.assertEqual(len(out), 6)
        self.assertEqual(count(), (2, 2))
        answers = [a for a in out if a is not None]
        self.assertEqual(answers, [answers[0]] * 4)


class StartTests(_Folder):
    def test_serve_answers_while_the_files_are_still_being_read(self):
        _build(self.facts, "one")
        inside, go, made, real = threading.Event(), threading.Event(), [], server.create_server
        self.addCleanup(go.set)

        def slow(path):
            self.assertEqual(path, str(self.facts))
            inside.set()
            go.wait(20)

        def create(*a, **k):
            made.append(real(*a, **k))
            return made[0]

        argv = ["serve", "--db", str(self.root / "t.sqlite3"), "--facts", str(self.facts), "--profile", "commons", "--port", "0"]
        with mock.patch.object(facts, "warm", slow, create=True), mock.patch.object(server, "create_server", create), \
                contextlib.redirect_stdout(io.StringIO()):
            th = threading.Thread(target=cli.main, args=(argv,), daemon=True)
            th.start()
            try:
                self.assertTrue(inside.wait(20))
                url = f"http://127.0.0.1:{made[0].server_address[1]}"
                self.assertEqual(_get(url + "/healthz")[0], 200)
                self.assertEqual(_get(url + f"/fn/{ADDRESS}")[0], 200)
                self.assertFalse(go.is_set())
                self.assertTrue(next(t for t in threading.enumerate() if t.name == "odl-warm-up").daemon)
            finally:
                if made:
                    made[0].shutdown()
                th.join(20)
            self.assertFalse(th.is_alive())         # the server ends although the reading has not

    def test_nothing_else_reads_the_files_ahead(self):
        _build(self.facts, "one")
        with mock.patch.object(facts, "warm", side_effect=AssertionError("warmed"), create=True) as warm, \
                contextlib.redirect_stdout(io.StringIO()):
            app = server.LibraryApp(self.root / "t.sqlite3", profiles.load_profile("commons"), facts_path=self.facts)
            server.create_server(app, "127.0.0.1", 0).server_close()
            cli.main(["backup", "--db", str(self.root / "t.sqlite3"), "--dir", str(self.root / "b")])
            cli.main(["isa", "list"])
        warm.assert_not_called()


class GateTests(_Folder):
    def setUp(self):
        super().setUp()
        _build(self.facts, "one")
        _build(self.facts, "two")
        self.app = server.LibraryApp(
            self.root / "t.sqlite3", profiles.load_profile("commons"), facts_path=self.facts, auth_cfg=web_auth.AuthConfig())
        srv = server.create_server(self.app, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.url = f"http://127.0.0.1:{srv.server_address[1]}"

    def fill(self, name):
        gate = server.Gate(1, 0, 0.01)
        self.assertTrue(gate.enter())
        setattr(self.app, name, gate)
        return gate

    def test_questions_that_fill_their_places_leave_the_rest_of_the_site_alone(self):
        gate = self.fill("symbol_gate")
        for path in QUESTIONS:
            self.assertEqual(_get(self.url + path)[0], 503, path)
        for path in OTHERS + (f"/fn/{ADDRESS}?project=one", "/healthz"):
            self.assertNotEqual(_get(self.url + path)[0], 503, path)
        gate.leave()
        for path in QUESTIONS * 2:                  # each gives its place back
            self.assertNotEqual(_get(self.url + path)[0], 503, path)

    def test_questions_take_no_place_of_the_others(self):
        self.fill("page_gate")
        self.fill("fn_gate")
        for path in QUESTIONS:
            self.assertNotEqual(_get(self.url + path)[0], 503, path)
        for path in OTHERS + (f"/fn/{ADDRESS}?project=one",):
            self.assertEqual(_get(self.url + path)[0], 503, path)

    def test_a_question_that_fails_gives_its_place_back(self):
        self.app.symbol_gate = server.Gate(1, 0, 0.01)
        with mock.patch.object(self.app, "render_facts", side_effect=RuntimeError("x")), mock.patch("sys.stderr"):
            for _ in range(3):
                self.assertEqual(_get(self.url + "/facts?q=a")[0], 500)
        self.assertEqual(_get(self.url + "/facts?q=a")[0], 200)

    def test_every_symbol_address_the_server_knows_is_named(self):
        for path in server.SYMBOL_PATHS:
            self.assertNotEqual(_get(self.url + path + "?q=Widget&name=Widget")[0], 404, path)

    def test_the_number_can_be_set(self):
        self.assertEqual(self.app.symbol_gate._slots._value, server.SYMBOL_PAGES_AT_ONCE)
        self.assertIsNone(web_auth.AuthConfig.from_env(env={}).symbol_pages_at_once)
        for raw, want in (("1", 1), (" 16 ", 16), ("0", None), ("17", None), ("x", None)):
            cfg = web_auth.AuthConfig.from_env(env={"ODL_SYMBOL_PAGES_AT_ONCE": raw})
            self.assertEqual((cfg.symbol_pages_at_once, cfg.pages_at_once, cfg.fn_pages_at_once), (want, None, None), raw)
        app = server.LibraryApp(
            self.root / "u.sqlite3", profiles.load_profile("commons"), auth_cfg=web_auth.AuthConfig(symbol_pages_at_once=3))
        self.assertEqual(app.symbol_gate._slots._value, 3)

    def test_the_number_is_named_where_a_server_is_set_up(self):
        root = pathlib.Path(__file__).resolve().parent.parent
        for rel in ("docker-compose.yml", "deploy_pi5.ps1", "docs/self-hosting.md"):
            text = (root / rel).read_text(encoding="utf-8")
            for name in ("ODL_PAGES_AT_ONCE", "ODL_FN_PAGES_AT_ONCE", "ODL_SYMBOL_PAGES_AT_ONCE"):
                self.assertTrue(name in text, f"{rel}: {name}")

    def test_robots_asks_crawlers_to_leave_the_questions_out(self):
        lines = _get(self.url + "/robots.txt")[1].decode().splitlines()
        self.assertEqual(lines[0], "User-agent: *")
        self.assertIn("Crawl-delay: 5", lines)
        kept_out = [ln.split(": ", 1)[1] for ln in lines if ln.startswith("Disallow: ")]

        def allowed(path):              # RFC 9309 without * and $, which are not used
            return not any(path.startswith(rule) for rule in kept_out)

        self.assertFalse(any(c in rule for rule in kept_out for c in "*$"))
        for path in QUESTIONS:
            if "%" not in path:
                self.assertFalse(allowed(path), path)
        for path in ("/", "/facts", "/facts/twins", "/facts/types/diff", "/catalog?q=a", "/claim/L0001"):
            self.assertTrue(allowed(path), path)
        self.assertFalse(allowed(f"/fn/{ADDRESS}"))


if __name__ == "__main__":
    unittest.main()
