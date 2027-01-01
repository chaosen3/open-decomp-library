"""Authentication configuration and GitHub OAuth flow (stdlib only).

Matches board/'s security invariants:
- Scope `read:user` only; discards GitHub's access token immediately after fetching login + id.
- OAuth CSRF state nonce stored in an HttpOnly cookie and compared in constant time.
- Dev login (`ODL_DEV_LOGIN=1`) refuses to exist unless bound to 127.0.0.1.
"""
from __future__ import annotations

import dataclasses
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request


def _csv_set(raw: str | None) -> frozenset[str]:
    return frozenset(x.strip().lower() for x in (raw or "").split(",") if x.strip())


def _flag(raw: str | None, default: bool = False) -> bool:
    if raw is None or not str(raw).strip():
        return default
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def _at_once(raw: str | None) -> int | None:
    """A whole number from 1 to 16, or None for the built-in value."""
    s = (raw or "").strip()
    return int(s) if re.fullmatch(r"0?[1-9]|1[0-6]", s) else None


@dataclasses.dataclass
class AuthConfig:
    host: str = "127.0.0.1"
    base_url: str = "http://127.0.0.1:8080"
    github_client_id: str = ""
    github_client_secret: str = ""
    github_url: str = "https://github.com"
    github_api_url: str = "https://api.github.com"
    admins: frozenset[str] = frozenset()
    allowed_users: frozenset[str] = frozenset()
    open_membership: bool = True
    trust_all: bool = False
    dev_login_requested: bool = False
    session_days: int = 30
    trust_proxy: bool = False
    rate_per_min: int = 300
    writes_per_min: int = 60
    request_log: bool = False
    pages_at_once: int | None = None      # None: the server's own number
    fn_pages_at_once: int | None = None
    symbol_pages_at_once: int | None = None

    @property
    def github_configured(self) -> bool:
        return bool(self.github_client_id and self.github_client_secret)

    @property
    def dev_login(self) -> bool:
        return self.dev_login_requested and self.host in ("127.0.0.1", "localhost")

    @property
    def secure_cookies(self) -> bool:
        return self.base_url.lower().startswith("https://")

    @property
    def session_cookie_name(self) -> str:
        return "__Host-odl_session" if self.secure_cookies else "odl_session"

    @property
    def oauth_cookie_name(self) -> str:
        return "__Host-odl_oauth" if self.secure_cookies else "odl_oauth"

    @classmethod
    def from_env(cls, *, host: str = "127.0.0.1", base_url: str = "http://127.0.0.1:8080",
                 env: dict[str, str] | None = None, default_open: bool = True) -> "AuthConfig":
        e = os.environ if env is None else env
        return cls(
            host=host,
            base_url=base_url.rstrip("/"),
            github_client_id=(e.get("GITHUB_CLIENT_ID") or "").strip(),
            github_client_secret=(e.get("GITHUB_CLIENT_SECRET") or "").strip(),
            github_url=(e.get("ODL_GITHUB_URL") or "https://github.com").strip().rstrip("/"),
            github_api_url=(e.get("ODL_GITHUB_API_URL") or "https://api.github.com").strip().rstrip("/"),
            admins=_csv_set(e.get("ODL_ADMINS")),
            allowed_users=_csv_set(e.get("ODL_ALLOWED_USERS")),
            open_membership=_flag(e.get("ODL_OPEN_MEMBERSHIP"), default=default_open),
            trust_all=_flag(e.get("ODL_TRUST_ALL"), default=False),
            dev_login_requested=_flag(e.get("ODL_DEV_LOGIN"), default=False),
            session_days=max(1, int(e.get("ODL_SESSION_DAYS") or 30)),
            trust_proxy=_flag(e.get("ODL_TRUST_PROXY"), default=False),
            rate_per_min=max(1, int(e.get("ODL_RATE_PER_MIN") or 300)),
            writes_per_min=max(1, int(e.get("ODL_WRITES_PER_MIN") or 60)),
            request_log=_flag(e.get("ODL_REQUEST_LOG"), default=False),
            pages_at_once=_at_once(e.get("ODL_PAGES_AT_ONCE")),
            fn_pages_at_once=_at_once(e.get("ODL_FN_PAGES_AT_ONCE")),
            symbol_pages_at_once=_at_once(e.get("ODL_SYMBOL_PAGES_AT_ONCE")),
        )


def github_authorize_url(cfg: AuthConfig, state: str) -> str:
    params = urllib.parse.urlencode({
        "client_id": cfg.github_client_id,
        "redirect_uri": f"{cfg.base_url}/auth/callback",
        "scope": "read:user",
        "state": state,
    })
    return f"{cfg.github_url}/login/oauth/authorize?{params}"


def exchange_github_code(cfg: AuthConfig, code: str, opener=None) -> tuple[int, str, str]:
    """Exchange GitHub OAuth code for (github_id, login, created_at); discard access token immediately."""
    opener = opener or urllib.request.urlopen
    body = urllib.parse.urlencode({
        "client_id": cfg.github_client_id,
        "client_secret": cfg.github_client_secret,
        "code": code,
        "redirect_uri": f"{cfg.base_url}/auth/callback",
    }).encode("utf-8")
    tok_req = urllib.request.Request(
        f"{cfg.github_url}/login/oauth/access_token",
        data=body,
        method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded", "User-Agent": "odl-auth/0.1"},
    )
    with opener(tok_req, timeout=20) as r:
        tok_data = json.loads(r.read().decode("utf-8"))
    access_token = tok_data.get("access_token")
    if not access_token:
        raise ValueError(tok_data.get("error_description") or tok_data.get("error") or "GitHub OAuth token exchange failed")

    user_req = urllib.request.Request(
        f"{cfg.github_api_url}/user",
        headers={"Authorization": f"Bearer {access_token}", "Accept": "application/vnd.github+json", "User-Agent": "odl-auth/0.1"},
    )
    with opener(user_req, timeout=20) as r:
        user = json.loads(r.read().decode("utf-8"))
    # access_token goes out of scope here and is never stored
    gid = int(user["id"])
    login = str(user["login"]).strip()
    created_at = str(user.get("created_at") or "")
    return gid, login, created_at
