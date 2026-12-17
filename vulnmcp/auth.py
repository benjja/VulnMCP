"""Optional bearer-token protection for the HTTP transports.

Set ``VULNMCP_AUTH_TOKEN`` to require ``Authorization: Bearer <token>`` on
every HTTP request. Several tokens may be given, comma-separated (e.g. to
rotate one without downtime). Unset or empty leaves the server open, which
is the right default for the stdio transport and local development.

Set ``VULNMCP_REQUIRE_AUTH`` to a true value (``1``, ``true``, ``yes``) to
fail closed: the server then refuses to start without a token instead of
silently serving unauthenticated requests.
"""

from __future__ import annotations

import hmac
import os

from fastmcp.server.auth import AccessToken, TokenVerifier

AUTH_TOKEN_ENV = "VULNMCP_AUTH_TOKEN"
REQUIRE_AUTH_ENV = "VULNMCP_REQUIRE_AUTH"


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


def auth_required() -> bool:
    """Whether ``VULNMCP_REQUIRE_AUTH`` demands a token."""
    value = os.environ.get(REQUIRE_AUTH_ENV, "").strip().lower()
    return value in {"1", "true", "yes"}


def get_auth() -> BearerTokenVerifier | None:
    """Build the verifier from the environment, or None if no token is set.

    Raises RuntimeError when ``VULNMCP_REQUIRE_AUTH`` is set but no token is.
    """
    tokens = configured_tokens()
    if tokens:
        return BearerTokenVerifier(tokens)
    if auth_required():
        raise RuntimeError(
            f"{REQUIRE_AUTH_ENV} is set but {AUTH_TOKEN_ENV} is empty; "
            "refusing to start without authentication"
        )
    return None
