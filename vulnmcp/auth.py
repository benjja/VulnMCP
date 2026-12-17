"""Optional bearer-token protection for the HTTP transports.

Set ``VULNMCP_AUTH_TOKEN`` to require ``Authorization: Bearer <token>`` on
every HTTP request. Several tokens may be given, comma-separated (e.g. to
rotate one without downtime). Unset or empty leaves the server open, which
is the right default for the stdio transport and local development.
"""

from __future__ import annotations

import hmac
import os

from fastmcp.server.auth import AccessToken, TokenVerifier

AUTH_TOKEN_ENV = "VULNMCP_AUTH_TOKEN"


def configured_tokens() -> list[str]:
    """Return the non-empty tokens listed in ``VULNMCP_AUTH_TOKEN``."""
    raw = os.environ.get(AUTH_TOKEN_ENV, "")
    return [token.strip() for token in raw.split(",") if token.strip()]


class BearerTokenVerifier(TokenVerifier):
    """Accept requests whose bearer token matches one of the configured tokens."""

    def __init__(self, tokens: list[str]):
        if not tokens:
            raise ValueError("BearerTokenVerifier needs at least one token")
        super().__init__()
        self._tokens = [token.encode() for token in tokens]

    async def verify_token(self, token: str) -> AccessToken | None:
        candidate = token.encode()
        # Compare against every token without short-circuiting, so the
        # response time reveals neither which token matched nor how much.
        matched = False
        for expected in self._tokens:
            matched |= hmac.compare_digest(candidate, expected)
        if not matched:
            return None
        return AccessToken(token=token, client_id="vulnmcp", scopes=[])


def get_auth() -> BearerTokenVerifier | None:
    """Build the verifier from the environment, or None if no token is set."""
    tokens = configured_tokens()
    return BearerTokenVerifier(tokens) if tokens else None
