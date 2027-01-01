"""The request log: one short line on stdout for each finished request, so the operator can see what the server is busy
with. Off unless ODL_REQUEST_LOG=1.

Every word in a line comes from a fixed list in this file (or is a number), never from the request itself: no address, no
full path, no search text, no key and no cookie can get in."""
from __future__ import annotations

import hashlib
import secrets
import sys
import urllib.parse
from typing import Iterable

METHODS = frozenset({"GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS"})

#: Path -> family, for paths that are matched whole. Anything not here or in PREFIXES is "other".
PATHS = {
    "/": "page:/", "/shelves": "page:/", "/catalog": "page:/catalog", "/search": "page:/search",
    "/facts": "page:/facts", "/facts/twins": "page:/facts/twins", "/facts/types/diff": "page:/facts/types",
    "/passes": "page:/passes", "/c2-passes": "page:/c2-passes",
    "/workers": "page:/workers", "/playground": "page:/playground", "/roadmaps": "page:/roadmaps",
    "/sections": "page:/sections", "/docs": "page:/docs", "/cross-checks": "page:/cross-checks",
    "/feed.xml": "/feed", "/mcp": "/mcp", "/healthz": "/healthz", "/robots.txt": "/robots.txt",
    "/favicon.ico": "/static", "/apple-touch-icon.png": "/static",
    "/login": "auth", "/logout": "auth", "/dev-login": "auth",
}
PREFIXES = (
    ("/shelf/", "page:/shelf"), ("/fn/", "page:/fn"), ("/static/", "/static"), ("/export/", "/export"), ("/auth/", "auth"),
)
#: API addresses that are not tools; the tools are given by the server.
API_EXTRA = frozenset({
    "workers", "telemetry", "passes", "c2_passes", "claim_status", "facts/twins", "facts/type_diff", "facts/header",
    "playground_presets", "playground_job", "playground_matrix", "playground_compile", "playground_pending", "playground_result",
})

#: (text in the lower-case User-Agent, family), the first that fits. Crawlers come first: most also claim to be a browser.
AGENTS = (
    ("googlebot", "googlebot"), ("googleother", "googlebot"), ("bingbot", "bingbot"), ("gptbot", "gptbot"),
    ("oai-searchbot", "gptbot"), ("chatgpt-user", "gptbot"), ("claudebot", "claudebot"), ("claude-user", "claudebot"),
    ("claude-searchbot", "claudebot"), ("perplexity", "perplexity"), ("ccbot", "ccbot"), ("amazonbot", "amazonbot"),
    ("applebot", "applebot"), ("bytespider", "bytespider"), ("petalbot", "petalbot"), ("yandex", "yandex"),
    ("ahrefsbot", "ahrefsbot"), ("semrushbot", "semrushbot"), ("meta-external", "meta"), ("facebookexternalhit", "meta"),
    ("bot", "crawler"), ("crawl", "crawler"), ("spider", "crawler"), ("slurp", "crawler"),
    ("odl-sync", "odl-sync"), ("odl-checker", "odl-checker"), ("odl-", "odl-cli"), ("open-decomp-library", "odl-cli"),
    ("mcp", "mcp-client"), ("claude-code", "mcp-client"), ("codex", "mcp-client"),
    ("python", "python"), ("curl", "curl"), ("mozilla/", "browser"),
)


def agent_family(agent: str | None) -> str:
    a = (agent or "").strip()[:512].lower()
    if not a:
        return "none"
    return next((family for text, family in AGENTS if text in a), "other")


class RequestLog:
    def __init__(self, api_names: Iterable[str]):
        self._api_names = API_EXTRA | frozenset(api_names)
        self._salt = secrets.token_bytes(16)      # lives only in this process, so a line never leads back to an address

    def route_family(self, target: str) -> str:
        """The family of a request target (what stands after the method, query string and all)."""
        if not target or len(target) > 4096:      # (empty: the request could not be read, so nobody asked for "/")
            return "other"
        try:
            path = urllib.parse.unquote(urllib.parse.urlsplit(target).path) or "/"
        except ValueError:
            return "other"
        if path in PATHS:
            return PATHS[path]
        if path.startswith("/api/v1/"):
            name = path[8:].strip("/")
            if name not in self._api_names:
                name = name.partition("/")[0]      # claim_status/L0001
            return f"/api/{name}" if name in self._api_names else "/api/other"
        if path.startswith("/claim/"):
            parts = path[7:].strip("/").split("/")
            return "page:/claim/rev" if len(parts) == 3 and parts[1] == "rev" else "page:/claim"
        if path.startswith("/section/") and path.endswith("/feed.xml"):
            return "/feed"
        return next((family for start, family in PREFIXES if path.startswith(start)), "other")

    def client(self, address: str) -> str:
        return hashlib.blake2b(address.encode("utf-8", "replace"), key=self._salt, digest_size=3).hexdigest()

    def line(self, method: str | None, target: str, status: int, seconds: float, size: int,
             agent: str | None, address: str | None) -> str:
        return (
            f"req {method if method in METHODS else 'other'} {self.route_family(target)} {int(status)} {int(seconds * 1000)}ms {int(size)}B "
            f"ua={agent_family(agent)} c={self.client(address) if address else '-'}"
        )

    def write(self, *request) -> None:
        """Write the line for a request (see `line`). A log that cannot be written is no reason to fail a request."""
        try:
            self._out(self.line(*request))
        except Exception:
            pass

    def write_turned_away(self, size: int) -> None:
        """A connection refused before its request was read: what it wanted is not known."""
        try:
            self._out(f"req - - 503 0ms {int(size)}B ua=- c=-")
        except Exception:
            pass

    @staticmethod
    def _out(line: str) -> None:
        sys.stdout.write(line + "\n")      # one call: print() writes the line end on its own, and threads would mix
        sys.stdout.flush()
