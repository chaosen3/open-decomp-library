"""The operator can see the traffic (ODL_REQUEST_LOG) without any visitor's data in the log, and set the page limits."""
import http.client
import pathlib
import queue
import re
import socket
import tempfile
import threading
import unittest
from unittest import mock

from odl import profiles, reqlog, server, web_auth

LINE = re.compile(r"req (GET|POST|HEAD|other) (\S+) (\d{3}) (\d+)ms (\d+)B ua=([a-z-]+) c=([0-9a-f]{6}|-)\n")
MARK = "zzmarkerzz"


class _Out:
    """Stands in for stdout. The line is written after the client has its answer, so a test waits for it here."""

    def __init__(self):
        self.lines: queue.Queue[str] = queue.Queue()

    def write(self, s):
        self.lines.put(s)

    def flush(self):
        pass


class _BrokenOut:
    def __init__(self):
        self.tried = threading.Event()

    def write(self, s):
        self.tried.set()
        raise OSError("closed")


class EnvTests(unittest.TestCase):
    def test_off_and_built_in_numbers_unless_asked(self):
        cfg = web_auth.AuthConfig.from_env(env={})
        self.assertEqual((cfg.request_log, cfg.pages_at_once, cfg.fn_pages_at_once), (False, None, None))
        cfg = web_auth.AuthConfig.from_env(env={"ODL_REQUEST_LOG": "1", "ODL_PAGES_AT_ONCE": "1", "ODL_FN_PAGES_AT_ONCE": " 16 "})
        self.assertEqual((cfg.request_log, cfg.pages_at_once, cfg.fn_pages_at_once), (True, 1, 16))

    def test_anything_but_1_to_16_means_the_built_in_number(self):
        for bad in ("0", "17", "-1", "2.5", "many", "", "1e1", "\uff14", "100"):
            cfg = web_auth.AuthConfig.from_env(env={"ODL_PAGES_AT_ONCE": bad, "ODL_FN_PAGES_AT_ONCE": bad})
            self.assertEqual((cfg.pages_at_once, cfg.fn_pages_at_once), (None, None), bad)


class FamilyTests(unittest.TestCase):
    def test_routes(self):
        log = reqlog.RequestLog(server.READ_TOOLS | server.WRITE_TOOLS)
        for target, want in {
            "/": "page:/", "/?view=catalog": "page:/", "/claim/L0001": "page:/claim", "/claim/L0001/edit": "page:/claim",
            "/claim/L0001/rev/2": "page:/claim/rev", "/catalog?isa=x64": "page:/catalog", "/shelf/f4decomp": "page:/shelf",
            "/fn/0x140001000": "page:/fn", "/facts?q=a": "page:/facts", "/facts/twins": "page:/facts/twins",
            "/facts/types/diff": "page:/facts/types", "/passes": "page:/passes", "/c2-passes": "page:/c2-passes",
            "/search?q=a": "page:/search", "/export/bundle.json": "/export", "/feed.xml": "/feed",
            "/section/x64/msvc-17.00/feed.xml": "/feed", "/static/style.css": "/static", "/mcp": "/mcp",
            "/api/v1/find_fix": "/api/find_fix", "/api/v1/claim_status/L0001": "/api/claim_status",
            "/api/v1/facts/twins": "/api/facts/twins", "/api/v1/" + MARK: "/api/other", "/login": "auth", "/auth/github": "auth",
            "/loginx": "other", "/" + MARK: "other", "//[": "other", "": "other", "?q=a": "page:/", "/claim/" + "a" * 5000: "other",
        }.items():
            self.assertEqual(log.route_family(target), want, target[:60])

    def test_agents(self):
        for agent, want in {
            None: "none", " ": "none", "curl/8.5": "curl", "Python-urllib/3.12": "python", "odl-sync/0.2": "odl-sync",
            "odl-prove/0.3": "odl-cli", "open-decomp-library-cli/0.1": "odl-cli", "odl-checker/0.5": "odl-checker", MARK: "other",
            "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0": "browser",
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)": "gptbot",
            "Mozilla/5.0 (compatible; SomeNewBot/1.0)": "crawler", "mcp-remote/1.0": "mcp-client",
        }.items():
            self.assertEqual(reqlog.agent_family(agent), want, agent)

    def test_client_code_is_salted_for_each_process(self):
        a, b = reqlog.RequestLog(()), reqlog.RequestLog(())
        self.assertEqual(a.client("203.0.113.7"), a.client("203.0.113.7"))
        self.assertNotEqual([a.client(f"203.0.113.{i}") for i in range(8)], [b.client(f"203.0.113.{i}") for i in range(8)])


class ServerTests(unittest.TestCase):
    def serve(self, *, out=None, **cfg):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.app = server.LibraryApp(pathlib.Path(td.name) / "t.sqlite3", profiles.load_profile("commons"), auth_cfg=web_auth.AuthConfig(**cfg))
        self.out = out or _Out()
        p = mock.patch("sys.stdout", self.out)
        p.start()
        self.addCleanup(p.stop)
        self.srv = srv = server.create_server(self.app, "127.0.0.1", 0)
        self.port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

    def ask(self, path, method="GET", body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            c.request(method, path, body, headers or {})
            r = c.getresponse()
            return r.status, r.read()
        finally:
            c.close()

    def line(self):
        raw = self.out.lines.get(timeout=10)
        m = LINE.fullmatch(raw)
        self.assertTrue(m, raw)
        return m.groups()

    def test_nothing_is_written_when_off(self):
        self.serve()
        self.assertIsNone(self.app.request_log)
        with mock.patch.object(reqlog.RequestLog, "_out") as w:
            self.assertEqual(self.ask("/catalog")[0], 200)
        w.assert_not_called()
        self.assertTrue(self.out.lines.empty())

    def test_one_line_for_each_request(self):
        self.serve(request_log=True)
        st, body = self.ask("/catalog?isa=x64", headers={"User-Agent": "Mozilla/5.0 Firefox/140.0"})
        got = self.line()
        self.assertEqual((got[:3], got[4:6]), (("GET", "page:/catalog", str(st)), (str(len(body)), "browser")))
        st, body = self.ask("/api/v1/whoami", "POST", b"{}", {"User-Agent": "curl/8"})
        again = self.line()
        self.assertEqual((again[:3], again[4:6]), (("POST", "/api/whoami", str(st)), (str(len(body)), "curl")))
        self.assertEqual(got[6], again[6])      # the same client
        self.ask("/", "HEAD")
        self.assertEqual(self.line()[:3], ("HEAD", "page:/", "405"))
        st, body = self.ask("/" + MARK, MARK)      # a method nobody knows is answered by the base class
        got = self.line()
        self.assertEqual((got[:3], got[4]), (("other", "other", "501"), str(len(body))))
        self.assertTrue(body)
        self.assertTrue(self.out.lines.empty())

    def test_a_request_without_headers_and_one_that_cannot_be_read(self):
        self.serve(request_log=True)
        for raw, want, known in ((b"GET /robots.txt HTTP/1.0\r\n\r\n", ("GET", "/robots.txt", "200"), True),
                                 (b"GET / " + MARK.encode() + b"\r\n\r\n", ("other", "other", "400"), False),
                                 (b"GET / HTTP/9.9\r\n\r\n", ("other", "other", "505"), False),
                                 (b"GET /" + b"a" * 65532, ("other", "other", "414"), False),
                                 (b"GET / HTTP/1.0\r\n" + b"A: b\r\n" * 101, ("GET", "page:/", "431"), False)):
            with socket.create_connection(("127.0.0.1", self.port), 10) as s:
                s.sendall(raw)      # (no more than the server reads before it answers, or the system resets the connection)
                answer = b""
                while part := s.recv(4096):
                    answer += part
            got = self.line()
            self.assertEqual((got[:3], got[5], got[6] != "-"), (want, "none", known))
            size = len(answer.split(b"\r\n\r\n", 1)[-1])      # (a request without a version gets the body alone)
            self.assertTrue(size)
            self.assertEqual(got[4], str(size))

    def test_the_time_covers_the_wait_for_a_place_and_the_work(self):
        self.serve(request_log=True)
        now = [100.0]

        def slow(*a, **k):
            now[0] += 0.25
            return b"page"

        with mock.patch.object(server.time, "perf_counter", lambda: now[0]), mock.patch.object(self.app, "render_catalog", slow), \
                mock.patch.object(self.app.page_gate, "enter", lambda: now.__setitem__(0, now[0] + 0.5) or True), \
                mock.patch.object(self.app.page_gate, "leave"):
            self.ask("/catalog")
            self.assertEqual(self.line()[3], "750")

    def test_no_data_of_the_visitor_is_written(self):
        self.serve(request_log=True, trust_proxy=True)
        ip = "203.0.113.77"
        headers = {
            "Authorization": "Bearer odl_" + MARK, "Cookie": f"{self.app.auth_cfg.session_cookie_name}={MARK}",
            "CF-Connecting-IP": ip, "User-Agent": MARK, "Referer": "http://x/" + MARK,
        }
        asked = (("GET", "/search?q=" + MARK), ("GET", "/claim/" + MARK), ("GET", "/" + MARK + "?" + MARK), ("GET", "/fn/" + MARK),
                 ("POST", "/api/v1/" + MARK), ("POST", "/api/v1/search_library?" + MARK), (MARK, "/"))
        raws = []
        for method, path in asked:
            self.ask(path, method, b'{"q": "%s"}' % MARK.encode() if method == "POST" else None, headers)
            raws.append(self.out.lines.get(timeout=10))
            self.assertRegex(raws[-1], LINE)
        text = "".join(raws).lower()
        for secret in (MARK, ip, "127.0.0.1", "odl_", "bearer", "?"):
            self.assertNotIn(secret, text)

    def test_refused_requests_are_written_too(self):
        with mock.patch.object(server, "MAX_REQUESTS_AT_ONCE", 1):
            self.serve(request_log=True)
        self.app.page_gate = server.Gate(1, 0, 0.01)
        self.assertTrue(self.app.page_gate.enter())
        self.assertEqual(self.ask("/catalog")[0], 503)
        self.assertEqual(self.line()[:3], ("GET", "page:/catalog", "503"))
        self.app.page_gate.leave()
        # The line comes before the connection is closed: wait until the only place is free again.
        self.assertTrue(self.srv._places.acquire(timeout=10))
        self.srv._places.release()

        inside, go = threading.Event(), threading.Event()
        self.addCleanup(go.set)

        def stuck(*a, **k):
            inside.set()
            go.wait(20)
            return b"page"

        with mock.patch.object(self.app, "render_catalog", stuck):
            t = threading.Thread(target=self.ask, args=("/catalog",), daemon=True)
            t.start()
            self.assertTrue(inside.wait(10))
            with socket.create_connection(("127.0.0.1", self.port), 10) as s:
                got = b""
                while part := s.recv(4096):
                    got += part
            self.assertEqual(got, server.BUSY_REPLY)
            size = len(got.split(b"\r\n\r\n", 1)[1])
            self.assertEqual(self.out.lines.get(timeout=10), f"req - - 503 0ms {size}B ua=- c=-\n")
            go.set()
            t.join(10)

    def test_a_log_that_cannot_be_written_harms_nothing(self):
        out = _BrokenOut()
        self.serve(out=out, request_log=True)
        with mock.patch("sys.stderr") as err:
            self.assertEqual(self.ask("/healthz")[0], 200)
            self.assertTrue(out.tried.wait(10))
            self.assertEqual(self.ask("/healthz")[0], 200)
        err.write.assert_not_called()

    def test_the_gates_take_the_numbers_given(self):
        self.serve()
        self.assertEqual((self.app.page_gate._slots._value, self.app.fn_gate._slots._value), (server.PAGES_AT_ONCE, server.FN_PAGES_AT_ONCE))
        self.assertEqual((server.PAGES_AT_ONCE, server.FN_PAGES_AT_ONCE), (4, 2))
        self.serve(pages_at_once=1, fn_pages_at_once=3)
        self.assertEqual((self.app.page_gate._slots._value, self.app.fn_gate._slots._value), (1, 3))

    def test_only_the_named_paths_pass_the_gate(self):
        self.serve()
        self.app.page_gate = server.Gate(1, 0, 0.01)
        self.assertTrue(self.app.page_gate.enter())      # full
        for path in ("/healthz", "/robots.txt", "/favicon.ico", "/apple-touch-icon.png", "/login", "/login?next=/", "/static/style.css",
                     "/api/v1/workers", "/api/v1/playground_presets"):
            self.assertEqual(self.ask(path)[0], 200, path)
        self.assertEqual(self.ask("/api/v1/claim_status/L0001")[0], 404)
        for path in ("/healthzfoo", "/healthz/", "/loginx", "/login/x", "/robots.txtx", "/favicon.icox", "/static", "/auth", "/auth/zzz", "/auth/githubx", "/api/v1/workersx"):
            self.assertEqual(self.ask(path)[0], 503, path)
        self.app.page_gate.leave()
        self.assertEqual(self.ask("/loginx")[0], 404)


if __name__ == "__main__":
    unittest.main()
