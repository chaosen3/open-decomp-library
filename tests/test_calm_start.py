"""Function pages that come while a starting server still reads its symbol files wait for it and are not refused."""
import contextlib
import io
import pathlib
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

from odl import cli, facts, server

MANY = server.FN_PAGES_AT_ONCE + server.FN_PAGES_WAITING + 15


def _get(url):
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def _until(what, seconds=10):
    end = time.monotonic() + seconds
    while not what() and time.monotonic() < end:
        time.sleep(0.005)
    return what()


class PatientGateTests(unittest.TestCase):
    def gate(self, *, patient, at_once=1, waiting=0, seconds=0.01):
        g = server.Gate(at_once, waiting, seconds)
        g.patient_until = time.monotonic() + patient
        return g

    def test_many_who_come_at_first_wait_and_get_in(self):
        g, got = self.gate(patient=60), []
        self.assertTrue(g.enter())

        def page():
            got.append(g.enter())
            g.leave()

        ts = [threading.Thread(target=page) for _ in range(30)]
        for t in ts:
            t.start()
        self.assertTrue(_until(lambda: g._taken == 31))
        time.sleep(0.05)                # longer than `seconds`: nobody has given up
        self.assertEqual(got, [])
        g.leave()
        for t in ts:
            t.join(10)
        self.assertEqual((got, g._taken), ([True] * 30, 0))

    def test_never_more_at_once_than_allowed(self):
        g, lock, now, most = self.gate(patient=60, at_once=2), threading.Lock(), [0], [0]

        def page():
            self.assertTrue(g.enter())
            with lock:
                now[0] += 1
                most[0] = max(most[0], now[0])
            time.sleep(0.002)
            with lock:
                now[0] -= 1
            g.leave()

        ts = [threading.Thread(target=page) for _ in range(20)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(10)
        self.assertEqual((most[0], g._taken), (2, 0))

    def test_later_the_limit_holds_also_while_the_first_ones_still_wait(self):
        g, got = self.gate(patient=60, waiting=1), []
        self.assertTrue(g.enter())

        def page():
            got.append(g.enter())
            g.leave()

        ts = [threading.Thread(target=page) for _ in range(4)]
        for t in ts:
            t.start()
        self.assertTrue(_until(lambda: g._taken == 5))
        g.patient_until = time.monotonic()
        self.assertFalse(g.enter())
        self.assertEqual(g._taken, 5)
        g.leave()
        for t in ts:
            t.join(10)
        self.assertEqual((got, g._taken), ([True] * 4, 0))
        self.assertTrue(g.enter())      # one in, one waits in vain, and the next has no place
        self.assertFalse(g.enter())
        self.assertEqual(g._taken, 1)

    def test_who_waits_in_vain_gives_the_place_back(self):
        with mock.patch.object(server, "START_WAIT_SECONDS", 0.05):
            g = self.gate(patient=60)
            self.assertTrue(g.enter())
            self.assertFalse(g.enter())
            self.assertEqual(g._taken, 1)

    def test_at_first_too_there_is_an_end(self):
        with mock.patch.object(server, "START_PLACES", 3), mock.patch.object(server, "START_WAIT_SECONDS", 10):
            g = self.gate(patient=60)
            self.assertTrue(g.enter())
            ts = [threading.Thread(target=lambda: (g.enter(), g.leave())) for _ in range(2)]
            for t in ts:
                t.start()
            self.assertTrue(_until(lambda: g._taken == 3))
            t0 = time.monotonic()
            self.assertFalse(g.enter())
            self.assertLess(time.monotonic() - t0, 5)
            g.leave()
            for t in ts:
                t.join(10)
            self.assertEqual(g._taken, 0)
            big = self.gate(patient=60, at_once=5)          # a gate with more places of its own keeps them
            self.assertEqual([big.enter() for _ in range(5)], [True] * 5)

    def test_those_who_wait_leave_room_for_all_other_pages(self):
        self.assertGreaterEqual(server.MAX_REQUESTS_AT_ONCE - server.START_PLACES, server.PAGES_AT_ONCE + server.PAGES_WAITING)

    def test_all_gates_full_leave_room_for_what_needs_no_place(self):
        places = (server.FN_PAGES_AT_ONCE + server.FN_PAGES_WAITING + server.SYMBOL_PAGES_AT_ONCE
                  + server.SYMBOL_PAGES_WAITING + server.PAGES_AT_ONCE + server.PAGES_WAITING)
        self.assertGreaterEqual(server.MAX_REQUESTS_AT_ONCE - places, 16)

    def test_a_burst_of_a_crawler_finds_a_place(self):
        for at_once, waiting in ((server.FN_PAGES_AT_ONCE, server.FN_PAGES_WAITING),
                                 (server.SYMBOL_PAGES_AT_ONCE, server.SYMBOL_PAGES_WAITING)):
            g, got = server.Gate(at_once, waiting, 10), []

            def ask():
                got.append(g.enter())
                if got[-1]:
                    g.leave()
            held = [g.enter() for _ in range(at_once)]
            ts = [threading.Thread(target=ask) for _ in range(30)]
            for t in ts:
                t.start()
            while g._taken < at_once + 30 and len(got) < 30:
                time.sleep(0.005)
            for _ in held:
                g.leave()
            for t in ts:
                t.join(10)
            self.assertEqual(got, [True] * 30)
            self.assertEqual(g._taken, 0)

    def test_a_gate_is_not_patient_by_itself(self):
        g = server.Gate(1, 0, 10)
        self.assertTrue(g.enter())
        t0 = time.monotonic()
        self.assertFalse(g.enter())
        self.assertLess(time.monotonic() - t0, 5)


class StartTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = pathlib.Path(td.name)
        (self.root / "facts").mkdir()
        facts.build_facts_db(
            self.root / "facts" / "one.sqlite3", meta={"profile": "one"},
            functions=[{"address": "0x140001000", "size": 64, "name": "Widget::Run", "unit": "a.obj", "toolchain": "x64/msvc-17.00"}],
            types=[{"name": "ns::Widget", "size": 8, "fields": [{"offset": "0x0", "type": "int", "name": "a"}]}])

    def serve(self):
        """A server started as by the command line, whose reading of the symbol files does not end before `go` is set."""
        go, apps, made, real_app, real_server = threading.Event(), [], [], server.LibraryApp, server.create_server

        def app(*a, **k):
            apps.append(real_app(*a, **k))
            return apps[0]

        def create(*a, **k):
            made.append(real_server(*a, **k))
            return made[0]

        for p in (mock.patch.object(facts, "warm", lambda path: go.wait(30)), mock.patch.object(server, "LibraryApp", app),
                  mock.patch.object(server, "create_server", create)):
            p.start()
            self.addCleanup(p.stop)
        argv = ["serve", "--db", str(self.root / "t.sqlite3"), "--facts", str(self.root / "facts"), "--profile", "commons", "--port", "0"]

        def run():
            with contextlib.redirect_stdout(io.StringIO()):
                cli.main(argv)

        th = threading.Thread(target=run, daemon=True)
        th.start()
        self.addCleanup(th.join, 20)
        self.addCleanup(lambda: made and made[0].shutdown())
        self.addCleanup(go.set)
        self.assertTrue(_until(lambda: made and apps[0].fn_gate.patient_until, 30))
        return apps[0], f"http://127.0.0.1:{made[0].server_address[1]}", go

    def ask(self, app, url, go, n):
        """`n` function pages at once that all need what is still being read; the answers."""
        out, real = [], app.render_fn

        def page(*a, **k):
            go.wait(30)
            return real(*a, **k)

        with mock.patch.object(app, "render_fn", page):
            ts = [threading.Thread(target=lambda: out.append(_get(url + "/fn/0x140001000")), daemon=True) for _ in range(n)]
            for t in ts:
                t.start()
            arrived = _until(lambda: app.fn_gate._taken + len(out) == n)
            others = _get(url + "/healthz"), _get(url + "/catalog")
            go.set()
            for t in ts:
                t.join(30)
        self.assertTrue(arrived)
        self.assertEqual(others, (200, 200))        # the rest of the site does not wait for the reading
        return sorted(out)

    def test_no_function_page_is_refused_while_the_files_are_read(self):
        app, url, go = self.serve()
        self.assertEqual(self.ask(app, url, go, MANY), [200] * MANY)
        self.assertEqual(app.fn_gate._taken, 0)

    def test_every_gate_for_pages_is_patient_at_first_and_only_then(self):
        t0 = time.monotonic()
        app, _, _ = self.serve()
        for gate in (app.fn_gate, app.symbol_gate, app.page_gate):
            self.assertGreater(gate.patient_until, t0 + server.START_SECONDS - 1)
            self.assertLessEqual(gate.patient_until, time.monotonic() + server.START_SECONDS)

    def test_afterwards_the_rest_is_refused_as_before(self):
        with mock.patch.object(server, "START_SECONDS", 0.0):
            app, url, go = self.serve()
            got = self.ask(app, url, go, MANY)
        places = server.FN_PAGES_AT_ONCE + server.FN_PAGES_WAITING
        self.assertEqual(got, [200] * places + [503] * (MANY - places))


if __name__ == "__main__":
    unittest.main()
