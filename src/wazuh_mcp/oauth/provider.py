"""OAuth 2.1 authorization server whose login step is an emailed magic link.

The SDK's auth routes do the protocol work: discovery metadata, dynamic client
registration, `/authorize` parameter checks, PKCE (S256 only) and the `/token`
grant handling. This provider supplies what they call into: persistence, the
redirect into `/login` (see `login.py`), and token issuance.

Tokens are opaque random strings, not JWTs: this server is both the issuer and
the only resource that accepts them, so there is nothing to gain from
self-contained tokens and revocation stays immediate.
"""

from __future__ import annotations

import logging
import secrets
import time
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlparse

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyUrl

from ..auth import StaticTokenVerifier
from .store import OAuthStore

log = logging.getLogger(__name__)

SCOPE = "wazuh"
LOGIN_PATH = "/login"

#: Loopback hosts native clients (Claude Code, Claude Desktop, mcp-remote)
#: listen on for the redirect, per RFC 8252 §7.3.
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "[::1]", "::1"})


@dataclass
class OAuthPolicy:
    """Lifetimes and limits. Seconds throughout."""

    resource: str
    issuer: str
    redirect_hosts: frozenset[str]
    access_ttl: int = 3600
    refresh_ttl: int = 30 * 86400
    code_ttl: int = 300
    login_ttl: int = 900
    max_clients: int = 1000
    scopes: list[str] = field(default_factory=lambda: [SCOPE])


def _same_resource(a: str, b: str) -> bool:
    return a.rstrip("/") == b.rstrip("/")


class MagicLinkOAuthProvider:
    """Implements the SDK's `OAuthAuthorizationServerProvider` protocol."""

    def __init__(
        self,
        store: OAuthStore,
        policy: OAuthPolicy,
        *,
        fallback: StaticTokenVerifier | None = None,
    ):
        self.store = store
        self.policy = policy
        #: Static tokens still accepted alongside OAuth ones, as a break-glass
        #: path and for clients that cannot do OAuth.
        self.fallback = fallback

    # --- clients ------------------------------------------------------------

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        info = self.store.get_client(client_id)
        return OAuthClientInformationFull.model_validate(info) if info else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        # Registration is open by design (MCP clients self-register), so the
        # redirect URIs are the control: an attacker-registered client must not
        # be able to receive codes anywhere but a trusted callback or the
        # user's own machine.
        for uri in client_info.redirect_uris or []:
            if not self._redirect_allowed(str(uri)):
                raise RegistrationError(
                    "invalid_redirect_uri",
                    f"Redirect URI {uri} is not allowed. Use an https callback on one of "
                    f"{', '.join(sorted(self.policy.redirect_hosts))}, or an http "
                    "loopback address.",
                )
        if self.store.count_clients() >= self.policy.max_clients:
            raise RegistrationError(
                "invalid_client_metadata", "Client registration limit reached."
            )
        self.store.save_client(client_info.client_id or "", client_info.model_dump(mode="json"))
        log.info(
            "Registered OAuth client %s (%s)", client_info.client_id,
            client_info.client_name or "unnamed",
        )

    def _redirect_allowed(self, uri: str) -> bool:
        parsed = urlparse(uri)
        host = (parsed.hostname or "").lower()
        if parsed.fragment:
            return False
        if parsed.scheme == "http":
            return host in LOOPBACK_HOSTS or f"[{host}]" in LOOPBACK_HOSTS
        if parsed.scheme == "https":
            return host in self.policy.redirect_hosts
        return False

    # --- authorization ------------------------------------------------------

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        if params.resource and not _same_resource(params.resource, self.policy.resource):
            raise AuthorizeError(
                "invalid_target", f"This server only issues tokens for {self.policy.resource}"
            )
        txn_id = secrets.token_urlsafe(32)
        self.store.create_pending(
            txn_id,
            client.client_id or "",
            {
                "state": params.state,
                "scopes": params.scopes or list(self.policy.scopes),
                "code_challenge": params.code_challenge,
                "redirect_uri": str(params.redirect_uri),
                "redirect_uri_provided_explicitly": params.redirect_uri_provided_explicitly,
                "resource": self.policy.resource,
            },
            time.time() + self.policy.login_ttl,
        )
        return f"{self.policy.issuer}{LOGIN_PATH}?{urlencode({'txn': txn_id})}"

    def issue_code(self, txn_id: str, subject: str) -> str | None:
        """Called by the login flow once the user has proven their email.

        Returns the client redirect URL carrying the code, or None if the
        pending request is gone or was already completed.
        """
        pending = self.store.get_pending(txn_id)
        if pending is None or not self.store.finish_pending(txn_id):
            return None
        p = pending.params
        code = secrets.token_urlsafe(32)
        grant_id = secrets.token_urlsafe(16)
        self.store.create_code(
            code,
            grant_id,
            {
                "client_id": pending.client_id,
                "scopes": p["scopes"],
                "code_challenge": p["code_challenge"],
                "redirect_uri": p["redirect_uri"],
                "redirect_uri_provided_explicitly": p["redirect_uri_provided_explicitly"],
                "resource": p["resource"],
                "subject": subject,
            },
            time.time() + self.policy.code_ttl,
        )
        query = {"code": code}
        if p.get("state") is not None:
            query["state"] = p["state"]
        sep = "&" if urlparse(p["redirect_uri"]).query else "?"
        return f"{p['redirect_uri']}{sep}{urlencode(query)}"

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        found = self.store.get_code(authorization_code)
        if found is None:
            return None
        grant_id, data, used = found
        if used:
            # OAuth 2.1 §4.1.3: a replayed code means it leaked, so revoke
            # everything issued from it.
            revoked = self.store.revoke_grant(grant_id)
            log.warning(
                "Authorization code replayed for client %s; revoked %d token(s)",
                data["client_id"], revoked,
            )
            return None
        return AuthorizationCode(
            code=authorization_code,
            scopes=data["scopes"],
            expires_at=time.time() + 1,  # expiry already enforced by the store
            client_id=data["client_id"],
            code_challenge=data["code_challenge"],
            redirect_uri=AnyUrl(data["redirect_uri"]),
            redirect_uri_provided_explicitly=data["redirect_uri_provided_explicitly"],
            resource=data["resource"],
            subject=data["subject"],
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        found = self.store.get_code(authorization_code.code)
        if found is None or not self.store.use_code(authorization_code.code):
            raise TokenError("invalid_grant", "authorization code already used")
        grant_id = found[0]
        log.info(
            "Issued tokens to %s via client %s", authorization_code.subject, client.client_id
        )
        return self._issue(
            grant_id,
            client.client_id or "",
            authorization_code.subject or "",
            authorization_code.scopes,
        )

    def _issue(self, grant_id: str, client_id: str, subject: str, scopes: list[str]) -> OAuthToken:
        now = time.time()
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(32)
        common = {"grant_id": grant_id, "client_id": client_id, "subject": subject,
                  "scopes": scopes, "resource": self.policy.resource}
        self.store.create_token(access, kind="access", expires_at=now + self.policy.access_ttl,
                                **common)
        self.store.create_token(refresh, kind="refresh",
                                expires_at=now + self.policy.refresh_ttl, **common)
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=self.policy.access_ttl,
            refresh_token=refresh,
            scope=" ".join(scopes),
        )

    # --- refresh ------------------------------------------------------------

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        stored = self.store.get_token(refresh_token, "refresh")
        if stored is None:
            return None
        if stored.used:
            # Rotation means a spent refresh token is only ever presented by
            # someone who copied it. Kill the whole grant.
            revoked = self.store.revoke_grant(stored.grant_id)
            log.warning(
                "Refresh token replayed for %s; revoked %d token(s)", stored.subject, revoked
            )
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=stored.client_id,
            scopes=stored.scopes,
            expires_at=int(stored.expires_at),
            subject=stored.subject,
        )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        grant_id = self.store.grant_of(refresh_token.token)
        if grant_id is None or not self.store.use_token(refresh_token.token):
            raise TokenError("invalid_grant", "refresh token already used")
        # The previous access token goes with the refresh token it came with.
        self.store.revoke_access_tokens(grant_id)
        return self._issue(grant_id, client.client_id or "", refresh_token.subject or "", scopes)

    # --- resource side ------------------------------------------------------

    async def load_access_token(self, token: str) -> AccessToken | None:
        stored = self.store.get_token(token, "access")
        if stored is not None:
            if not stored.resource or not _same_resource(stored.resource, self.policy.resource):
                return None
            return AccessToken(
                token=token,
                client_id=stored.client_id,
                scopes=stored.scopes,
                expires_at=int(stored.expires_at),
                resource=stored.resource,
                subject=stored.subject,
            )
        if self.fallback is not None:
            return await self.fallback.verify_token(token)
        return None

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        grant_id = self.store.grant_of(token.token)
        if grant_id is not None:
            self.store.revoke_grant(grant_id)
