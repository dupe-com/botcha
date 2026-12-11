"""Tests for FastAPI middleware."""

import pytest

pytest.importorskip("fastapi")

from fastapi import FastAPI, Depends
from fastapi.testclient import TestClient

from botcha_verify.fastapi import BotchaVerify
from botcha_verify.types import BotchaPayload


def test_fastapi_valid_token(valid_token, secret):
    """Test FastAPI middleware with valid token."""
    app = FastAPI()
    botcha = BotchaVerify(secret=secret)

    @app.get("/protected")
    async def protected(token: BotchaPayload = Depends(botcha)):
        return {
            "message": "success",
            "challenge_id": token.sub,
            "solve_time": token.solve_time,
        }

    client = TestClient(app)
    response = client.get(
        "/protected", headers={"Authorization": f"Bearer {valid_token}"}
    )

    assert response.status_code == 200
    data = response.json()
    assert data["message"] == "success"
    assert data["challenge_id"] == "test-challenge-123"
    assert data["solve_time"] == 1234


def test_fastapi_missing_token(secret):
    """Test FastAPI middleware without token."""
    app = FastAPI()
    botcha = BotchaVerify(secret=secret)

    @app.get("/protected")
    async def protected(token: BotchaPayload = Depends(botcha)):
        return {"message": "success"}

    client = TestClient(app)
    response = client.get("/protected")

    assert response.status_code == 401
    assert (
        "authorization" in response.json()["detail"].lower()
        or "missing" in response.json()["detail"].lower()
    )


def test_fastapi_invalid_token(secret):
    """Test FastAPI middleware with invalid token."""
    app = FastAPI()
    botcha = BotchaVerify(secret=secret)

    @app.get("/protected")
    async def protected(token: BotchaPayload = Depends(botcha)):
        return {"message": "success"}

    client = TestClient(app)
    response = client.get(
        "/protected", headers={"Authorization": "Bearer invalid-token"}
    )

    assert response.status_code == 401


def test_fastapi_expired_token(expired_token, secret):
    """Test FastAPI middleware with expired token."""
    app = FastAPI()
    botcha = BotchaVerify(secret=secret)

    @app.get("/protected")
    async def protected(token: BotchaPayload = Depends(botcha)):
        return {"message": "success"}

    client = TestClient(app)
    response = client.get(
        "/protected", headers={"Authorization": f"Bearer {expired_token}"}
    )

    assert response.status_code == 401


def test_fastapi_with_audience(valid_token_with_audience, secret):
    """Test FastAPI middleware with audience verification."""
    app = FastAPI()
    botcha = BotchaVerify(secret=secret, audience="https://api.example.com")

    @app.get("/protected")
    async def protected(token: BotchaPayload = Depends(botcha)):
        return {"message": "success", "aud": token.aud}

    client = TestClient(app)
    response = client.get(
        "/protected", headers={"Authorization": f"Bearer {valid_token_with_audience}"}
    )

    assert response.status_code == 200
    assert response.json()["aud"] == "https://api.example.com"


def test_fastapi_wrong_audience(valid_token_with_audience, secret):
    """Test FastAPI middleware with wrong audience."""
    app = FastAPI()
    botcha = BotchaVerify(secret=secret, audience="https://different.example.com")

    @app.get("/protected")
    async def protected(token: BotchaPayload = Depends(botcha)):
        return {"message": "success"}

    client = TestClient(app)
    response = client.get(
        "/protected", headers={"Authorization": f"Bearer {valid_token_with_audience}"}
    )

    assert response.status_code == 401


def test_fastapi_auto_error_false(secret):
    """Test FastAPI middleware with auto_error=False."""
    app = FastAPI()
    botcha = BotchaVerify(secret=secret, auto_error=False)

    @app.get("/protected")
    async def protected(token: BotchaPayload = Depends(botcha)):
        if token is None:
            return {"message": "no token"}
        return {"message": "success"}

    client = TestClient(app)
    response = client.get("/protected")

    # Should return 200 with custom response instead of 401
    assert response.status_code == 200
    assert response.json()["message"] == "no token"


def test_fastapi_openapi_schema_does_not_expose_credentials_as_request_body(secret):
    """Verify BotchaVerify registers HTTPBearer securityScheme and NOT a requestBody field."""
    app = FastAPI()
    botcha = BotchaVerify(secret=secret)

    @app.get("/protected")
    async def protected(token: BotchaPayload = Depends(botcha)):
        return {"sub": token.sub}

    schema = app.openapi()
    get_op = schema["paths"]["/protected"]["get"]

    # Must NOT generate a requestBody (previously caused by HTTPAuthorizationCredentials = None)
    assert "requestBody" not in get_op
    # Must register HTTPBearer in securitySchemes and apply security on the route
    security_schemes = schema.get("components", {}).get("securitySchemes", {})
    assert "HTTPBearer" in security_schemes
    assert any("HTTPBearer" in sec for sec in get_op.get("security", []))


def test_fastapi_post_endpoint_with_json_body(valid_token, secret):
    """Verify POST endpoint with Pydantic JSON body + BotchaVerify works without body wrapping."""
    from pydantic import BaseModel

    class Item(BaseModel):
        name: str
        count: int

    app = FastAPI()
    botcha = BotchaVerify(secret=secret)

    @app.post("/items")
    async def create_item(item: Item, token: BotchaPayload = Depends(botcha)):
        return {"name": item.name, "count": item.count, "sub": token.sub}

    schema = app.openapi()
    post_op = schema["paths"]["/items"]["post"]
    body_schema = post_op["requestBody"]["content"]["application/json"]["schema"]
    assert "$ref" in body_schema and body_schema["$ref"].endswith("/Item")

    client = TestClient(app)
    response = client.post(
        "/items",
        json={"name": "widget", "count": 3},
        headers={"Authorization": f"Bearer {valid_token}"},
    )
    assert response.status_code == 200
    assert response.json() == {"name": "widget", "count": 3, "sub": "test-challenge-123"}


def test_fastapi_direct_call_without_depends_injection(valid_token, secret):
    """Direct `await botcha(request)` invocation falls back to manual header extraction."""
    import asyncio
    from fastapi import HTTPException
    from starlette.requests import Request

    botcha = BotchaVerify(secret=secret)

    # With valid Bearer token
    req_with_token = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/protected",
            "headers": [(b"authorization", f"Bearer {valid_token}".encode("latin-1"))],
        }
    )
    payload = asyncio.run(botcha(req_with_token))
    assert payload is not None
    assert payload.sub == "test-challenge-123"
    assert payload.solve_time == 1234

    # Without Authorization header raises HTTPException(401) instead of AttributeError
    req_without_token = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/protected",
            "headers": [],
        }
    )
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(botcha(req_without_token))
    assert exc_info.value.status_code == 401
