"""The browser half of the flow: email form, magic link, confirmation.

    /authorize ──302──▶ GET /login?txn          binds txn to this browser (cookie)
                        POST /login              emails a one-time link
    email link ───────▶ GET /login/verify?token  shows who is connecting; no side effects
                        POST /login/verify       consumes link ──303──▶ client redirect_uri?code

Two properties matter:

* The link must be opened in the browser that started the flow. Clients can
  self-register, so an attacker can start a flow, type a victim's address and
  wait for the victim to click; the per-transaction cookie makes that click
  useless in any other browser.
* Opening the link does nothing. Mail security scanners fetch links before the
  user does; only the POST behind the Continue button spends the link.
"""

from __future__ import annotations

import hashlib
import html
import ipaddress
import logging
import re
import secrets
import time
from urllib.parse import urlencode, urlparse

from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from .mailer import Mailer
from .provider import LOGIN_PATH, LOOPBACK_HOSTS, MagicLinkOAuthProvider
from .ratelimit import RateLimiter
from .store import digest

log = logging.getLogger(__name__)

VERIFY_PATH = f"{LOGIN_PATH}/verify"
EMAIL_RE = re.compile(r"^[^@\s]+@([^@\s]+)$")


class LoginFlow:
    def __init__(
        self,
        provider: MagicLinkOAuthProvider,
        mailer: Mailer,
        *,
        allowed_domains: list[str],
        link_ttl: int = 600,
        secure_cookies: bool = True,
        per_email: RateLimiter | None = None,
        per_ip: RateLimiter | None = None,
    ):
        self.provider = provider
        self.mailer = mailer
        self.allowed_domains = {d.lower().lstrip("@") for d in allowed_domains}
        self.link_ttl = link_ttl
        self.secure = secure_cookies
        self.per_email = per_email or RateLimiter(5, 900)
        self.per_ip = per_ip or RateLimiter(20, 900)

    def routes(self) -> list[Route]:
        return [
            Route(LOGIN_PATH, self.login, methods=["GET", "POST"]),
            Route(VERIFY_PATH, self.verify, methods=["GET", "POST"]),
        ]

    # --- helpers ------------------------------------------------------------

    def cookie_name(self, txn_id: str) -> str:
        suffix = hashlib.sha256(txn_id.encode()).hexdigest()[:16]
        return f"{'__Host-' if self.secure else ''}wmcp_{suffix}"

    def _browser_owns(self, request: Request, txn_id: str, nonce_hash: bytes | None) -> bool:
        nonce = request.cookies.get(self.cookie_name(txn_id))
        return bool(nonce and nonce_hash and secrets.compare_digest(digest(nonce), nonce_hash))

    def allowed_email(self, raw: str) -> str | None:
        email = raw.strip().lower()
        m = EMAIL_RE.match(email)
        if not m or m.group(1) not in self.allowed_domains:
            return None
        return email

    @staticmethod
    def client_ip(request: Request) -> str:
        peer = request.client.host if request.client else "unknown"
        try:
            # Only trust the proxy's header when the proxy is us.
            if ipaddress.ip_address(peer).is_loopback:
                return request.headers.get("x-real-ip", peer)
        except ValueError:
            pass
        return peer

    async def _client_label(self, client_id: str) -> str:
        client = await self.provider.get_client(client_id)
        return (client.client_name if client else None) or "An MCP client"

    @staticmethod
    def _destination(redirect_uri: str) -> str:
        host = (urlparse(redirect_uri).hostname or "").lower()
        if host in LOOPBACK_HOSTS or f"[{host}]" in LOOPBACK_HOSTS:
            return "an app on this computer"
        return host

    # --- /login -------------------------------------------------------------

    async def login(self, request: Request) -> Response:
        if request.method == "GET":
            txn_id = request.query_params.get("txn", "")
        else:
            form = await request.form()
            txn_id = str(form.get("txn", ""))

        pending = self.provider.store.get_pending(txn_id) if txn_id else None
        if pending is None or pending.done:
            return page("Sign-in expired",
                        "<p>This sign-in request has expired or was already used. "
                        "Start again from your MCP client.</p>", status=400)
        client_name = await self._client_label(pending.client_id)

        if request.method == "GET":
            response: Response
            if pending.nonce_hash is None:
                nonce = secrets.token_urlsafe(32)
                if not self.provider.store.claim_pending(txn_id, digest(nonce)):
                    return self._wrong_browser()
                response = self._email_form(txn_id, client_name)
                response.set_cookie(
                    self.cookie_name(txn_id), nonce,
                    max_age=self.provider.policy.login_ttl, path="/",
                    secure=self.secure, httponly=True, samesite="lax",
                )
                return response
            if not self._browser_owns(request, txn_id, pending.nonce_hash):
                return self._wrong_browser()
            return self._email_form(txn_id, client_name)

        # POST: SameSite=Lax keeps the cookie off cross-site POSTs, so the
        # cookie check doubles as CSRF protection.
        if not self._browser_owns(request, txn_id, pending.nonce_hash):
            return self._wrong_browser()
        email = self.allowed_email(str(form.get("email", "")))
        if email is None:
            domains = ", ".join(f"@{d}" for d in sorted(self.allowed_domains))
            return self._email_form(
                txn_id, client_name, error=f"Use your {domains} email address.", status=400
            )
        if not self.per_ip.allow(self.client_ip(request)) or not self.per_email.allow(email):
            log.warning("Sign-in link rate limit hit for %s", email)
            return page("Too many requests",
                        "<p>Too many sign-in links requested. Wait a few minutes and "
                        "start again.</p>", status=429)

        token = secrets.token_urlsafe(32)
        self.provider.store.create_magic_link(token, txn_id, email, time.time() + self.link_ttl)
        link = f"{self.provider.policy.issuer}{VERIFY_PATH}?{urlencode({'token': token})}"
        try:
            await self.mailer.send_login_link(
                email, link, client_name=client_name, ttl_minutes=self.link_ttl // 60
            )
        except Exception:
            log.exception("Could not send the sign-in link to %s", email)
            return page("Email not sent",
                        "<p>The sign-in email could not be sent. Try again shortly, "
                        "or tell whoever runs this server.</p>", status=502)
        return page(
            "Check your email",
            f"<p>We sent a sign-in link to <strong>{html.escape(email)}</strong>.</p>"
            f"<p>Open it <strong>in this browser</strong> within "
            f"{self.link_ttl // 60} minutes. You can close this tab once you have.</p>",
        )

    def _email_form(
        self, txn_id: str, client_name: str, *, error: str | None = None, status: int = 200
    ) -> Response:
        domains = " or ".join(f"@{d}" for d in sorted(self.allowed_domains))
        err = f'<p class="error">{html.escape(error)}</p>' if error else ""
        return page(
            "Sign in to Wazuh MCP",
            f"<p><strong>{html.escape(client_name)}</strong> wants to access the Wazuh "
            f"MCP server. Sign in with your {html.escape(domains)} email address.</p>{err}"
            f'<form method="post" action="{LOGIN_PATH}">'
            f'<input type="hidden" name="txn" value="{html.escape(txn_id)}">'
            '<label for="email">Email</label>'
            '<input id="email" name="email" type="email" autocomplete="email" required autofocus>'
            '<button type="submit">Email me a sign-in link</button></form>',
            status=status,
        )

    @staticmethod
    def _wrong_browser() -> Response:
        return page(
            "Open this in the original browser",
            "<p>This sign-in was started in a different browser. Open the link in the "
            "browser your MCP client opened, or start again from the client.</p>",
            status=403,
        )

    # --- /login/verify ------------------------------------------------------

    async def verify(self, request: Request) -> Response:
        if request.method == "GET":
            token = request.query_params.get("token", "")
        else:
            token = str((await request.form()).get("token", ""))

        link = self.provider.store.get_magic_link(token) if token else None
        pending = self.provider.store.get_pending(link.txn_id) if link else None
        if link is None or link.used or pending is None or pending.done:
            return page("Link expired",
                        "<p>This sign-in link has expired or was already used. Start "
                        "again from your MCP client.</p>", status=400)
        if not self._browser_owns(request, link.txn_id, pending.nonce_hash):
            return self._wrong_browser()

        client_name = await self._client_label(pending.client_id)
        destination = self._destination(pending.params["redirect_uri"])

        if request.method == "GET":
            return page(
                "Allow access?",
                f"<p>Signed in as <strong>{html.escape(link.email)}</strong>.</p>"
                f"<p><strong>{html.escape(client_name)}</strong> will be able to query this "
                f"Wazuh deployment as you. Access is returned to "
                f"<strong>{html.escape(destination)}</strong>.</p>"
                f'<form method="post" action="{VERIFY_PATH}">'
                f'<input type="hidden" name="token" value="{html.escape(token)}">'
                '<button type="submit">Allow</button></form>'
                "<p class=\"muted\">If you did not start this, close this tab.</p>",
            )

        if not self.provider.store.use_magic_link(token):
            return page("Link expired", "<p>This sign-in link was already used.</p>", status=400)
        redirect = self.provider.issue_code(link.txn_id, link.email)
        if redirect is None:
            return page("Sign-in expired", "<p>Start again from your MCP client.</p>", status=400)
        log.info("Sign-in approved for %s (client %s)", link.email, pending.client_id)
        response = RedirectResponse(redirect, status_code=303,
                                    headers={"Cache-Control": "no-store"})
        response.delete_cookie(self.cookie_name(link.txn_id), path="/",
                               secure=self.secure, httponly=True, samesite="lax")
        return response


STYLE = """
body{font:16px/1.5 system-ui,sans-serif;max-width:28rem;margin:4rem auto;padding:0 1rem;color:#1a1a1a}
h1{font-size:1.4rem}label{display:block;margin-top:1rem;font-weight:600}
input[type=email]{width:100%;padding:.5rem;font:inherit;box-sizing:border-box;margin:.25rem 0 1rem}
button{padding:.6rem 1rem;font:inherit;background:#1d4ed8;color:#fff;border:0;border-radius:6px;cursor:pointer}
.error{color:#b91c1c}.muted{color:#666;font-size:.9rem;margin-top:2rem}
@media (prefers-color-scheme:dark){body{background:#111;color:#eee}.muted{color:#999}}
"""


def page(title: str, body: str, *, status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta name="robots" content="noindex">'
        f"<title>{html.escape(title)}</title><style>{STYLE}</style></head>"
        f"<body><h1>{html.escape(title)}</h1>{body}</body></html>",
        status_code=status,
        headers={
            "Cache-Control": "no-store",
            # The verify URL carries the token; keep it out of Referer headers.
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
            # No form-action: browsers apply it to the redirect after the
            # Allow POST, which goes to the client's own callback.
            "Content-Security-Policy": (
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; "
                "base-uri 'none'"
            ),
        },
    )
