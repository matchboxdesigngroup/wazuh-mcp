"""The magic-link OAuth 2.1 authorization server, end to end over HTTP."""

from __future__ import annotations

import base64
import hashlib
import secrets
from urllib.parse import parse_qs, urlparse

import pytest
from mcp.server.auth.middleware.auth_context import auth_context_var
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken
from starlette.testclient import TestClient

from wazuh_mcp.context import WazuhContext
from wazuh_mcp.errors import ConfigError, WriteDisabledError
from wazuh_mcp.oauth.login import LoginFlow
from wazuh_mcp.server import build_server, transport_security_for

from .test_auth_transport import GOOD, http_settings

BASE = "https://wazuh.example.com"
PUBLIC = f"{BASE}/mcp"
DOMAIN = "matchboxdesigngroup.com"
USER = f"analyst@{DOMAIN}"
CALLBACK = "http://127.0.0.1:33418/callback"
INIT = {
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "t", "version": "1"}},
}
MCP_HEADERS = {"Accept": "application/json, text/event-stream"}


def oauth_settings(tmp_path, **overrides):
    base = {
        "auth_mode": "oauth", "auth_tokens": None, "allowed_email_domains": DOMAIN,
        "oauth_db_path": str(tmp_path / "oauth.sqlite3"), "mail_backend": "log",
    }
    base.update(overrides)
    return http_settings(**base)


class Harness:
    def __init__(self, tmp_path, **overrides):
        settings = oauth_settings(tmp_path, **overrides)
        server, _ = build_server(WazuhContext(settings))
        self.flow: LoginFlow = next(
            r.endpoint.__self__ for r in server._custom_starlette_routes
            if getattr(r.endpoint, "__self__", None).__class__ is LoginFlow
        )
        self.app = server.streamable_http_app(
            streamable_http_path=settings.http_path,
            transport_security=transport_security_for(settings),
        )

    def browser(self) -> TestClient:
        return TestClient(self.app, base_url=BASE, follow_redirects=False)

    @property
    def sent(self):
        return self.flow.mailer.sent  # type: ignore[attr-defined]


@pytest.fixture
def h(tmp_path):
    return Harness(tmp_path)


@pytest.fixture
def c(h):
    with h.browser() as client:
        yield client


def pkce():
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()
    ).decode().rstrip("=")
    return verifier, challenge


def register(c, redirect_uris=(CALLBACK,)):
    return c.post("/register", json={
        "redirect_uris": list(redirect_uris), "client_name": "Claude Code",
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
    })


def start(c, client_id, challenge, **extra):
    """/authorize -> /login. Returns the txn id."""
    r = c.get("/authorize", params={
        "response_type": "code", "client_id": client_id, "redirect_uri": CALLBACK,
        "code_challenge": challenge, "code_challenge_method": "S256", "state": "st8",
        "resource": PUBLIC, **extra,
    })
    assert r.status_code == 302, r.text
    loc = urlparse(r.headers["location"])
    assert f"{loc.scheme}://{loc.netloc}{loc.path}" == f"{BASE}/login"
    return parse_qs(loc.query)["txn"][0]


def request_link(h, c, txn, email=USER):
    assert c.get("/login", params={"txn": txn}).status_code == 200
    r = c.post("/login", data={"txn": txn, "email": email})
    return r


def link_token(h):
    link = h.sent[-1][1]
    assert link.startswith(f"{BASE}/login/verify?")
    return parse_qs(urlparse(link).query)["token"][0]


def sign_in(h, c):
    """Run the browser half; return (client_id, verifier, code)."""
    client_id = register(c).json()["client_id"]
    verifier, challenge = pkce()
    txn = start(c, client_id, challenge)
    assert request_link(h, c, txn).status_code == 200
    token = link_token(h)
    assert c.get("/login/verify", params={"token": token}).status_code == 200
    r = c.post("/login/verify", data={"token": token})
    assert r.status_code == 303
    loc = urlparse(r.headers["location"])
    assert f"{loc.scheme}://{loc.netloc}{loc.path}" == CALLBACK
    q = parse_qs(loc.query)
    assert q["state"] == ["st8"]
    return client_id, verifier, q["code"][0]


def exchange(c, client_id, verifier, code):
    return c.post("/token", data={
        "grant_type": "authorization_code", "code": code, "redirect_uri": CALLBACK,
        "client_id": client_id, "code_verifier": verifier, "resource": PUBLIC,
    })


def mcp(c, access):
    return c.post("/mcp", json=INIT, headers={**MCP_HEADERS, "Authorization": f"Bearer {access}"})


# --- discovery --------------------------------------------------------------


def test_metadata_advertises_this_server_as_issuer(c):
    prm = c.get("/.well-known/oauth-protected-resource/mcp").json()
    assert [u.rstrip("/") for u in prm["authorization_servers"]] == [BASE]
    asm = c.get("/.well-known/oauth-authorization-server").json()
    assert asm["issuer"].rstrip("/") == BASE
    assert asm["code_challenge_methods_supported"] == ["S256"]
    assert asm["registration_endpoint"] == f"{BASE}/register"
    assert asm["revocation_endpoint"] == f"{BASE}/revoke"


# --- the happy path ---------------------------------------------------------


def test_full_flow_yields_a_working_token(h, c):
    client_id, verifier, code = sign_in(h, c)
    r = exchange(c, client_id, verifier, code)
    assert r.status_code == 200, r.text
    tokens = r.json()
    assert tokens["token_type"].lower() == "bearer"
    assert tokens["refresh_token"]
    assert mcp(c, tokens["access_token"]).status_code == 200


async def test_access_token_carries_the_email(h, c):
    client_id, verifier, code = sign_in(h, c)
    access = exchange(c, client_id, verifier, code).json()["access_token"]
    token = await h.flow.provider.load_access_token(access)
    assert token.subject == USER
    assert token.resource == PUBLIC


# --- the email step ---------------------------------------------------------


@pytest.mark.parametrize("email", [
    "someone@gmail.com",
    f"x@sub.{DOMAIN}",
    f"x@{DOMAIN}.evil.com",
    f"x@{DOMAIN}@evil.com",
    DOMAIN,
    "",
])
def test_other_domains_get_no_email(h, c, email):
    client_id = register(c).json()["client_id"]
    txn = start(c, client_id, pkce()[1])
    r = request_link(h, c, txn, email=email)
    assert r.status_code == 400
    assert h.sent == []


def test_email_is_case_insensitive(h, c):
    client_id = register(c).json()["client_id"]
    txn = start(c, client_id, pkce()[1])
    assert request_link(h, c, txn, email=f"  Analyst@{DOMAIN.upper()} ").status_code == 200
    assert h.sent[-1][0] == USER


def test_link_requests_are_rate_limited(h, c):
    client_id = register(c).json()["client_id"]
    statuses = []
    for _ in range(7):
        txn = start(c, client_id, pkce()[1])
        statuses.append(request_link(h, c, txn).status_code)
    assert statuses[:5] == [200] * 5
    assert statuses[5:] == [429, 429]


def test_login_page_is_bound_to_the_first_browser(h, c):
    client_id = register(c).json()["client_id"]
    txn = start(c, client_id, pkce()[1])
    assert c.get("/login", params={"txn": txn}).status_code == 200
    other = h.browser()  # no `with`: the app lifespan is already running
    assert other.get("/login", params={"txn": txn}).status_code == 403
    r = other.post("/login", data={"txn": txn, "email": USER})
    assert r.status_code == 403
    assert h.sent == []


def test_unknown_txn_is_refused(c):
    assert c.get("/login", params={"txn": "nope"}).status_code == 400


# --- the link ---------------------------------------------------------------


def test_link_opened_in_another_browser_does_nothing(h, c):
    """An attacker who starts the flow with a victim's address gains nothing
    when the victim clicks: the victim's browser lacks the attacker's cookie."""
    client_id = register(c).json()["client_id"]
    txn = start(c, client_id, pkce()[1])
    request_link(h, c, txn)
    token = link_token(h)
    victim = h.browser()
    assert victim.get("/login/verify", params={"token": token}).status_code == 403
    assert victim.post("/login/verify", data={"token": token}).status_code == 403
    # ...and the link is still good in the browser that started it.
    assert c.post("/login/verify", data={"token": token}).status_code == 303


def test_opening_the_link_does_not_spend_it(h, c):
    client_id = register(c).json()["client_id"]
    txn = start(c, client_id, pkce()[1])
    request_link(h, c, txn)
    token = link_token(h)
    for _ in range(3):  # mail scanners prefetch
        r = c.get("/login/verify", params={"token": token})
        assert r.status_code == 200
        assert USER in r.text and "Claude Code" in r.text
    assert c.post("/login/verify", data={"token": token}).status_code == 303


def test_link_works_once(h, c):
    client_id = register(c).json()["client_id"]
    txn = start(c, client_id, pkce()[1])
    request_link(h, c, txn)
    token = link_token(h)
    assert c.post("/login/verify", data={"token": token}).status_code == 303
    assert c.post("/login/verify", data={"token": token}).status_code == 400
    assert c.get("/login/verify", params={"token": token}).status_code == 400


def test_bogus_link_is_refused(c):
    assert c.get("/login/verify", params={"token": "x" * 43}).status_code == 400


def test_pages_are_not_cached_or_framed(h, c):
    client_id = register(c).json()["client_id"]
    txn = start(c, client_id, pkce()[1])
    r = c.get("/login", params={"txn": txn})
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["referrer-policy"] == "no-referrer"
    cookie = r.headers["set-cookie"]
    assert cookie.startswith("__Host-wmcp_")
    for attr in ("HttpOnly", "Secure", "SameSite=lax", "Path=/"):
        assert attr.lower() in cookie.lower()


# --- token endpoint ---------------------------------------------------------


def test_wrong_pkce_verifier_is_refused(h, c):
    client_id, _, code = sign_in(h, c)
    r = exchange(c, client_id, "wrong" * 10, code)
    assert r.status_code == 400
    assert r.json()["error"] == "invalid_grant"


def test_replayed_code_revokes_what_it_issued(h, c):
    client_id, verifier, code = sign_in(h, c)
    access = exchange(c, client_id, verifier, code).json()["access_token"]
    assert mcp(c, access).status_code == 200
    assert exchange(c, client_id, verifier, code).status_code == 400
    assert mcp(c, access).status_code == 401


def test_refresh_rotates_and_replay_kills_the_grant(h, c):
    client_id, verifier, code = sign_in(h, c)
    first = exchange(c, client_id, verifier, code).json()

    def refresh(rt):
        return c.post("/token", data={
            "grant_type": "refresh_token", "refresh_token": rt, "client_id": client_id,
        })

    r = refresh(first["refresh_token"])
    assert r.status_code == 200, r.text
    second = r.json()
    assert second["refresh_token"] != first["refresh_token"]
    assert mcp(c, first["access_token"]).status_code == 401  # rotated out
    assert mcp(c, second["access_token"]).status_code == 200

    # Someone replays the old refresh token: everything in the grant dies.
    assert refresh(first["refresh_token"]).status_code == 400
    assert mcp(c, second["access_token"]).status_code == 401
    assert refresh(second["refresh_token"]).status_code == 400


def test_revocation(h, c):
    client_id, verifier, code = sign_in(h, c)
    tokens = exchange(c, client_id, verifier, code).json()
    # The SDK's RevocationRequest requires the client_secret field to be
    # present even for public clients, so send it empty.
    r = c.post("/revoke", data={"token": tokens["refresh_token"], "client_id": client_id,
                                "client_secret": ""})
    assert r.status_code == 200
    assert mcp(c, tokens["access_token"]).status_code == 401


# --- registration and authorize -------------------------------------------


@pytest.mark.parametrize("uri", [
    "https://evil.example/callback",
    "http://claude.ai/api/mcp/auth_callback",
    "http://10.0.0.5:8000/cb",
    "javascript:alert(1)",
])
def test_registration_refuses_untrusted_redirects(c, uri):
    r = register(c, [uri])
    assert r.status_code == 400
    assert r.json()["error"] in ("invalid_redirect_uri", "invalid_client_metadata")


@pytest.mark.parametrize("uri", [
    "https://claude.ai/api/mcp/auth_callback",
    "http://localhost:6274/oauth/callback",
    "http://127.0.0.1:33418/callback",
])
def test_registration_accepts_trusted_redirects(c, uri):
    assert register(c, [uri]).status_code == 201


def test_authorize_refuses_another_resource(c):
    client_id = register(c).json()["client_id"]
    r = c.get("/authorize", params={
        "response_type": "code", "client_id": client_id, "redirect_uri": CALLBACK,
        "code_challenge": pkce()[1], "code_challenge_method": "S256", "state": "s",
        "resource": "https://other.example.com/mcp",
    })
    assert r.status_code == 302
    assert "error=invalid_target" in r.headers["location"]


def test_authorize_refuses_plain_pkce(c):
    client_id = register(c).json()["client_id"]
    r = c.get("/authorize", params={
        "response_type": "code", "client_id": client_id, "redirect_uri": CALLBACK,
        "code_challenge": "abc", "code_challenge_method": "plain", "state": "s",
    })
    assert "login" not in r.headers.get("location", "")


# --- static tokens alongside OAuth ------------------------------------------


def test_static_tokens_stay_valid_in_oauth_mode(tmp_path):
    with Harness(tmp_path, auth_tokens=GOOD).browser() as c:
        assert mcp(c, GOOD).status_code == 200
        assert mcp(c, "nope").status_code == 401


def test_unauthenticated_mcp_is_still_401(c):
    r = c.post("/mcp", json=INIT, headers=MCP_HEADERS)
    assert r.status_code == 401
    assert "resource_metadata=" in r.headers["www-authenticate"]


# --- configuration guards ---------------------------------------------------


def test_oauth_needs_email_domains(tmp_path):
    with pytest.raises(ConfigError, match="ALLOWED_EMAIL_DOMAINS"):
        build_server(WazuhContext(oauth_settings(tmp_path, allowed_email_domains=None)))


def test_oauth_smtp_needs_host_and_sender(tmp_path):
    with pytest.raises(ConfigError, match="WAZUH_SMTP_HOST"):
        build_server(WazuhContext(oauth_settings(tmp_path, mail_backend="smtp")))


def test_oauth_refuses_a_foreign_issuer(tmp_path):
    with pytest.raises(ConfigError, match="ISSUER_URL"):
        build_server(WazuhContext(oauth_settings(tmp_path, issuer_url="https://idp.example.com")))


def test_oauth_still_rejects_weak_static_tokens(tmp_path):
    with pytest.raises(ConfigError):
        build_server(WazuhContext(oauth_settings(tmp_path, auth_tokens="short")))


# --- per-user write permission ----------------------------------------------


def _as(subject):
    token = AccessToken(token="t", client_id="c", scopes=["wazuh"], subject=subject)
    return auth_context_var.set(AuthenticatedUser(token))


@pytest.mark.parametrize(("subject", "allowed"), [
    (USER, True),
    (USER.upper(), True),
    (f"intern@{DOMAIN}", False),
    (None, True),  # static token or stdio
])
def test_write_users(tmp_path, subject, allowed):
    ctx = WazuhContext(oauth_settings(tmp_path, allow_write=True, write_users=USER))
    reset = _as(subject)
    try:
        if allowed:
            ctx.require_write("restart agents")
        else:
            with pytest.raises(WriteDisabledError, match="WAZUH_WRITE_USERS"):
                ctx.require_write("restart agents")
    finally:
        auth_context_var.reset(reset)
