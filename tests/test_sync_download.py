"""Fetching the export bundle (`odl sync`, `odl cross-check`): slow and busy servers, packed answers, and the mirror's
write lock, which is not held while the bundle is on its way."""
from __future__ import annotations

import datetime
import email.message
import email.utils
import gzip
import http.client
import io
import json
import pathlib
import tempfile
import threading
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from odl import cli, crosscheck, importers, profiles, store

URL = "http://odl.invalid"
BUNDLE = {
    "schema": "odl.bundle.v1", "exported_at": "2026-12-24T00:00:00Z", "profile": "commons", "sections": [], "roadmaps": [],
    "claims": [{"id": "L0003", "title": "Rule three", "body": "An invented rule, na\u00efve.", "kind": "inferred", "isa": "x64-msvc",
                "sections": ["x64/msvc-17.00"], "tags": ["tag3"], "labels": [], "symptoms": [], "patterns": [], "fix": ""}],
}
PLAIN = json.dumps(BUNDLE, ensure_ascii=False).encode("utf-8")


def _headers(**fields: str) -> email.message.Message:
    m = email.message.Message()
    for k, v in fields.items():
        m[k.replace("_", "-")] = v
    return m


class _Answer(io.BytesIO):
    def __init__(self, body: bytes, **fields: str):
        super().__init__(body)
        self.headers = _headers(**fields)


class _CutOff(_Answer):
    def read(self, *_a):
        raise http.client.IncompleteRead(b"{", 100)


class _SlowBody(_Answer):
    def read(self, *_a):
        raise TimeoutError("The read operation timed out")


def _http_error(code: int, **fields: str) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(URL, code, "no", _headers(**fields), io.BytesIO(b"busy"))


class _Opener:
    """Stands in for `urlopen`: gives the listed answers in turn (an exception is raised) and keeps the requests."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests: list = []
        self.timeouts: list = []

    def __call__(self, req, timeout=None):
        self.requests.append(req)
        self.timeouts.append(timeout)
        a = self.answers.pop(0)
        if isinstance(a, BaseException):
            raise a
        return a


class FetchBundleTests(unittest.TestCase):
    def fetch(self, *answers, **kw):
        self.opener, self.waits = _Opener(*answers), []
        return importers.fetch_bundle(URL, opener=self.opener, sleep=self.waits.append, **kw)

    def test_plain_and_packed_answers_give_the_same_bundle(self):
        for answer in (_Answer(PLAIN), _Answer(PLAIN, Content_Encoding="identity"),
                       _Answer(gzip.compress(PLAIN), Content_Encoding="gzip"), _Answer(gzip.compress(PLAIN), Content_Encoding="GZIP")):
            with self.subTest(encoding=answer.headers.get("Content-Encoding")):
                self.assertEqual(self.fetch(answer), (BUNDLE, URL + "/export/bundle.json"))
                self.assertEqual((self.opener.timeouts, self.waits), ([120], []))
                self.assertEqual(self.opener.requests[0].full_url, URL + "/export/bundle.json")
                self.assertEqual(self.opener.requests[0].get_header("Accept-encoding"), "gzip")
                self.assertEqual(self.opener.requests[0].get_header("User-agent"), "odl-sync/0.2")

    def test_a_fault_that_may_pass_is_tried_once_more(self):
        faults = {
            "timeout while connecting": urllib.error.URLError(TimeoutError("timed out")),
            "timeout while waiting": TimeoutError("timed out"),
            "timeout in the body": _SlowBody(b""),
            "refused": urllib.error.URLError(ConnectionRefusedError("refused")),
            "closed without an answer": http.client.RemoteDisconnected("closed"),
            "cut off": _CutOff(b""),
            "packed body cut off": _Answer(gzip.compress(PLAIN)[:-12], Content_Encoding="gzip"),
            **{f"HTTP {n}": _http_error(n) for n in (502, 503, 504, 524)},
        }
        for name, fault in faults.items():
            with self.subTest(name):
                self.assertEqual(self.fetch(fault, _Answer(PLAIN))[0], BUNDLE)
                self.assertEqual((len(self.opener.requests), self.waits), (2, [importers.RETRY_WAIT]))

    def test_retry_after_is_followed_up_to_a_minute(self):
        soon = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)
        for value, wait in (("7", 7), ("0", 0), ("-3", 0), ("60", 60), ("3600", 60), ("9" * 400, 60), ("-" + "9" * 400, 0),
                            (email.utils.format_datetime(soon, usegmt=True), 60),
                            ("Wed, 21 Oct 2015 07:28:00 GMT", 0), ("later", importers.RETRY_WAIT), ("", importers.RETRY_WAIT)):
            with self.subTest(value):
                self.assertEqual(self.fetch(_http_error(503, Retry_After=value), _Answer(PLAIN))[0], BUNDLE)
                self.assertEqual(self.waits, [wait])

    def test_the_last_failure_is_said_in_words(self):
        for answers, said in (
            ((TimeoutError(), TimeoutError()), "/export/bundle.json did not answer within 120 s (tried twice)."),
            ((TimeoutError(), _http_error(503)), "answered HTTP 503 (tried twice)."),
            ((_http_error(503), _http_error(404)), "answered HTTP 404 (tried twice)."),
            ((_CutOff(b""), _CutOff(b"")), "could not be read"),
            ((TimeoutError(110, "Connection timed out"),) * 2, "could not be read ([Errno 110] Connection timed out) (tried twice)."),
            ((_http_error(404),), "answered HTTP 404."),           # an answer that will not change is not asked for again
            ((_http_error(401),), "answered HTTP 401."),
            ((_Answer(b"<html>Sign in</html>"),), "did not answer with JSON"),
            ((_Answer(b"\x00", Content_Encoding="br"),), "packed as 'br'"),
        ):
            with self.subTest(said), self.assertRaises(ValueError) as cm:
                self.fetch(*answers)
            self.assertIn(said, str(cm.exception))
            self.assertIn("Nothing was changed.", str(cm.exception))
            self.assertIn("odl sync --upstream <file>", str(cm.exception))
            self.assertEqual(self.opener.answers, [])
            self.assertEqual(len(self.waits), len(answers) - 1)

    def test_another_schema_is_refused_as_before(self):
        with self.assertRaisesRegex(ValueError, "unsupported sync bundle schema 'odl.other'; expected 'odl.bundle.v1'"):
            self.fetch(_Answer(b'{"schema": "odl.other"}'))
        with self.assertRaisesRegex(ValueError, "unsupported sync bundle schema None"):
            self.fetch(_Answer(b"[]"))
        with self.assertRaisesRegex(ValueError, "is required"):
            importers.fetch_bundle("  ")


class CliSyncDownloadTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = pathlib.Path(td.name)
        self.db = self.root / "mirror.sqlite3"

    def sync(self, opener, upstream: str = URL) -> tuple[int, str, str]:
        out, err, self.waits = io.StringIO(), io.StringIO(), []
        with mock.patch("urllib.request.urlopen", opener), mock.patch.object(importers.time, "sleep", self.waits.append), \
                redirect_stdout(out), redirect_stderr(err):
            code = cli.main(["sync", "--db", str(self.db), "--upstream", upstream, "--actor", "newbot"])
        return code, out.getvalue(), err.getvalue()

    def make_db(self) -> None:
        conn = store.connect(str(self.db))
        try:
            store.init_db(conn, profiles.load_profile("commons"))
        finally:
            conn.close()

    def dump(self) -> list[str]:
        conn = store.connect(str(self.db))
        try:
            return list(conn.iterdump())
        finally:
            conn.close()

    def test_a_busy_server_then_a_good_answer(self):
        for n, fault in enumerate((TimeoutError(), _http_error(503, Retry_After="9"))):
            code, out, err = self.sync(_Opener(fault, _Answer(gzip.compress(PLAIN), Content_Encoding="gzip")))
            self.assertEqual((code, err, self.waits), (0, "", [[importers.RETRY_WAIT], [9]][n]))
            res = json.loads(out)
            self.assertEqual((res["mode"], res["upstream"], res["claims_imported"]), ("mirror", URL + "/export/bundle.json", 1 - n))

    def test_two_timeouts_end_in_a_message_and_change_nothing(self):
        code, out, err = self.sync(_Opener(TimeoutError(), TimeoutError()))
        self.assertEqual((code, out), (2, ""))
        self.assertFalse(self.db.exists())      # not even an empty library is left behind
        self.make_db()
        before = self.dump()
        code, out, err = self.sync(_Opener(TimeoutError(), TimeoutError()))
        self.assertEqual((code, out), (2, ""))
        self.assertTrue(err.startswith(f"odl sync: {URL}/export/bundle.json did not answer within 120 s (tried twice). Nothing was changed."), err)
        self.assertEqual(len(err.splitlines()), 1)
        self.assertEqual(self.dump(), before)

    def test_others_can_write_while_the_bundle_is_on_its_way(self):
        self.make_db()
        asked, go_on = threading.Event(), threading.Event()
        self.addCleanup(go_on.set)

        def slow(_req, timeout=None):
            asked.set()
            if not go_on.wait(30):
                raise AssertionError("the test never let the download go on")
            return _Answer(PLAIN)

        done: list = []
        t = threading.Thread(target=lambda: done.append(self.sync(slow)), daemon=True)
        t.start()
        self.assertTrue(asked.wait(30))
        conn = store.connect(str(self.db))
        try:
            conn.execute("PRAGMA busy_timeout = 0")     # a held lock is an error at once
            conn.execute("BEGIN IMMEDIATE")
            store.set_meta(conn, "written_meanwhile", "yes")
            conn.execute("COMMIT")
        finally:
            conn.close()
        go_on.set()
        t.join(30)
        self.assertEqual([d[0] for d in done], [0])
        conn = store.connect(str(self.db))
        try:
            self.assertEqual(store.get_meta(conn, "written_meanwhile"), "yes")
            self.assertEqual([r["id"] for r in conn.execute("SELECT id FROM claims")], ["L0003"])
        finally:
            conn.close()

    def test_a_downloaded_file_needs_no_server(self):
        f = self.root / "bundle.json"
        f.write_bytes(PLAIN)
        opener = _Opener()
        code, out, _err = self.sync(opener, str(f))
        self.assertEqual((code, opener.requests), (0, []))
        self.assertEqual((json.loads(out)["upstream"], json.loads(out)["claims_imported"]), (str(f), 1))

    def test_a_bundle_fetched_first_is_not_fetched_again(self):
        self.make_db()
        conn = store.connect(str(self.db))
        try:
            m = store.ensure_member(conn, "s", trusted=True, is_admin=True)
            actor = store.Actor(member_id=m["id"], login="s", is_admin=True, model="sync", harness=store.SYNC_HARNESS)
            prof, opener = profiles.load_profile("commons"), _Opener()
            res = importers.sync_from_upstream(conn, prof, URL, actor, opener=opener, bundle=(BUNDLE, "a name"))
            self.assertEqual((res["upstream"], res["claims_imported"], opener.requests), ("a name", 1, []))
            with self.assertRaisesRegex(ValueError, "unsupported sync bundle schema"):
                importers.sync_from_upstream(conn, prof, URL, actor, bundle=({}, "a name"))
            opener = _Opener(_Answer(PLAIN))
            self.assertEqual(importers.sync_from_upstream(conn, prof, URL, actor, opener=opener)["claims_skipped"], 1)
        finally:
            conn.close()


class CrossCheckDownloadTests(unittest.TestCase):
    def test_the_key_goes_along_and_a_busy_server_is_asked_again(self):
        opener, waits = _Opener(_http_error(503, Retry_After="4"), _Answer(gzip.compress(PLAIN), Content_Encoding="gzip")), []
        self.assertEqual(crosscheck.fetch_claims(URL + "/", "k1", opener, waits.append), BUNDLE)
        self.assertEqual(waits, [4])
        for req in opener.requests:
            self.assertEqual(req.full_url, URL + "/export/bundle.json")
            self.assertEqual(req.get_header("Authorization"), "Bearer k1")
        self.assertGreaterEqual(min(opener.timeouts), 60)
        opener = _Opener(_Answer(PLAIN))
        crosscheck.fetch_claims(URL, "", opener)
        self.assertFalse(opener.requests[0].has_header("Authorization"))

    def test_failures_are_cross_check_errors(self):
        for answers in ((TimeoutError(), TimeoutError()), (_http_error(401),), (_CutOff(b""), _CutOff(b"")), (_Answer(b"<html>"),)):
            with self.assertRaises(crosscheck.CrossCheckError) as cm:
                crosscheck.fetch_claims(URL, "k1", _Opener(*answers), lambda _s: None)
            self.assertTrue(str(cm.exception).startswith(f"could not read the claims of {URL}: "))
            self.assertNotIn("odl sync", str(cm.exception))
            self.assertNotIn("k1", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
