import asyncio

import httpx
import pytest
from fastmcp import FastMCP

from vulnmcp import auth

INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    },
}
MCP_HEADERS = {"Accept": "application/json, text/event-stream"}


def test_no_token_means_no_auth():
    assert auth.get_auth() is None


@pytest.mark.parametrize("value", ["", " ", " , ,"])
def test_blank_token_means_no_auth(monkeypatch, value):
    monkeypatch.setenv("VULNMCP_AUTH_TOKEN", value)
    assert auth.get_auth() is None


@pytest.mark.parametrize("value", ["1", "true", "YES", " True "])
def test_require_auth_without_token_fails(monkeypatch, value):
    monkeypatch.setenv("VULNMCP_REQUIRE_AUTH", value)
    with pytest.raises(RuntimeError, match="VULNMCP_AUTH_TOKEN"):
        auth.get_auth()


@pytest.mark.parametrize("value", ["", "0", "false", "no"])
def test_require_auth_off(monkeypatch, value):
    monkeypatch.setenv("VULNMCP_REQUIRE_AUTH", value)
    assert auth.get_auth() is None


def test_require_auth_with_token(monkeypatch):
    monkeypatch.setenv("VULNMCP_REQUIRE_AUTH", "true")
    monkeypatch.setenv("VULNMCP_AUTH_TOKEN", "s3cret")
    assert auth.get_auth() is not None


def test_comma_separated_tokens(monkeypatch):
    monkeypatch.setenv("VULNMCP_AUTH_TOKEN", " old-token , new-token ,")
    assert auth.configured_tokens() == ["old-token", "new-token"]
    verifier = auth.get_auth()
    assert asyncio.run(verifier.verify_token("old-token")) is not None
    assert asyncio.run(verifier.verify_token("new-token")) is not None


def test_verify_token():
    verifier = auth.BearerTokenVerifier(["s3cret"])
    accepted = asyncio.run(verifier.verify_token("s3cret"))
    assert accepted is not None and accepted.client_id == "vulnmcp"
    for wrong in ("", "s3cre", "s3cret2", "S3CRET"):
        assert asyncio.run(verifier.verify_token(wrong)) is None


def test_verifier_requires_tokens():
    with pytest.raises(ValueError):
        auth.BearerTokenVerifier([])


def post_initialize(headers: dict) -> httpx.Response:
    """POST an MCP initialize request to a token-protected HTTP app."""
    mcp = FastMCP(name="auth-test", auth=auth.BearerTokenVerifier(["s3cret"]))
    app = mcp.http_app()

    async def run() -> httpx.Response:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://test"
            ) as client:
                return await client.post(
                    "/mcp", json=INITIALIZE, headers={**MCP_HEADERS, **headers}
                )

    return asyncio.run(run())


def test_http_rejects_missing_token():
    assert post_initialize({}).status_code == 401


def test_http_rejects_wrong_token():
    assert post_initialize({"Authorization": "Bearer nope"}).status_code == 401


def test_http_accepts_valid_token():
    assert post_initialize({"Authorization": "Bearer s3cret"}).status_code == 200
