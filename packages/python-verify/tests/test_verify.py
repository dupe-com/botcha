"""Tests for core BOTCHA token verification."""

import jwt
import pytest
from datetime import datetime, timedelta, timezone

from botcha_verify import verify_botcha_token, extract_bearer_token
from botcha_verify.types import VerifyOptions


def test_verify_valid_token(valid_token, secret):
    """Test verification of a valid token."""
    result = verify_botcha_token(valid_token, secret)

    assert result.valid is True
    assert result.error is None
    assert result.payload is not None
    assert result.payload.sub == "test-challenge-123"
    assert result.payload.type == "botcha-verified"
    assert result.payload.solve_time == 1234
    assert result.payload.jti == "test-jti-123"


def test_verify_expired_token(expired_token, secret):
    """Test verification of an expired token."""
    result = verify_botcha_token(expired_token, secret)

    assert result.valid is False
    assert result.payload is None
    assert "expired" in result.error.lower()


def test_verify_invalid_signature(valid_token):
    """Test verification with wrong secret."""
    result = verify_botcha_token(valid_token, "wrong-secret")

    assert result.valid is False
    assert result.payload is None
    assert "signature" in result.error.lower()


def test_verify_wrong_type_token(wrong_type_token, secret):
    """Test verification of token with wrong type."""
    result = verify_botcha_token(wrong_type_token, secret)

    assert result.valid is False
    assert result.payload is None
    assert "type" in result.error.lower()


def test_verify_with_audience_match(valid_token_with_audience, secret):
    """Test verification with matching audience claim."""
    options = VerifyOptions(audience="https://api.example.com")
    result = verify_botcha_token(valid_token_with_audience, secret, options)

    assert result.valid is True
    assert result.payload is not None
    assert result.payload.aud == "https://api.example.com"


def test_verify_with_audience_mismatch(valid_token_with_audience, secret):
    """Test verification with mismatched audience claim."""
    options = VerifyOptions(audience="https://different-api.example.com")
    result = verify_botcha_token(valid_token_with_audience, secret, options)

    assert result.valid is False
    assert result.payload is None
    assert "audience" in result.error.lower()


def test_verify_with_client_ip_match(valid_token_with_client_ip, secret):
    """Test verification with matching client IP."""
    options = VerifyOptions(client_ip="192.168.1.1")
    result = verify_botcha_token(valid_token_with_client_ip, secret, options)

    assert result.valid is True
    assert result.payload is not None
    assert result.payload.client_ip == "192.168.1.1"


def test_verify_with_client_ip_mismatch(valid_token_with_client_ip, secret):
    """Test verification with mismatched client IP."""
    options = VerifyOptions(client_ip="10.0.0.1")
    result = verify_botcha_token(valid_token_with_client_ip, secret, options)

    assert result.valid is False
    assert result.payload is None
    assert "IP" in result.error


def test_verify_malformed_token(secret):
    """Test verification of malformed token."""
    result = verify_botcha_token("not-a-valid-jwt", secret)

    assert result.valid is False
    assert result.payload is None
    assert result.error is not None


def test_extract_bearer_token_valid():
    """Test extraction of valid Bearer token."""
    auth_header = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test"
    token = extract_bearer_token(auth_header)

    assert token == "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.test"


def test_extract_bearer_token_missing():
    """Test extraction with missing header."""
    token = extract_bearer_token(None)
    assert token is None

    token = extract_bearer_token("")
    assert token is None


def test_extract_bearer_token_wrong_scheme():
    """Test extraction with wrong auth scheme."""
    token = extract_bearer_token("Basic dXNlcjpwYXNz")
    assert token is None


def test_verify_token_missing_required_fields(secret):
    """Test verification of token missing required fields."""
    # Token without jti
    payload = {
        "sub": "test-challenge",
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
        "type": "botcha-verified",
        "solveTime": 1234,
    }
    token = jwt.encode(payload, secret, algorithm="HS256")
    result = verify_botcha_token(token, secret)

    assert result.valid is False
    assert result.error is not None


def test_verify_token_with_aud_when_no_audience_required(valid_token_with_audience, secret):
    """Token carrying an aud claim should succeed when options.audience is None."""
    result = verify_botcha_token(valid_token_with_audience, secret)

    assert result.valid is True
    assert result.payload is not None
    assert result.payload.aud == "https://api.example.com"


def _generate_ec_keypair():
    """Generate an ES256 (P-256) keypair for JWKS verification tests."""
    from cryptography.hazmat.primitives.asymmetric import ec

    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    return private_key, public_key


def test_jwks_dual_mode_enforces_issuer(secret):
    """Dual-mode (jwks_url + secret) must enforce iss == 'botcha.ai' for JWKS-verified tokens."""
    from types import SimpleNamespace
    from unittest.mock import patch

    private_key, public_key = _generate_ec_keypair()
    mock_client = SimpleNamespace(
        get_signing_key_from_jwt=lambda _tok: SimpleNamespace(key=public_key)
    )

    bad_iss_token = jwt.encode(
        {
            "sub": "challenge-dual-1",
            "iss": "evil.example",
            "iat": datetime.now(timezone.utc),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
            "jti": "jti-dual-1",
            "type": "botcha-verified",
            "solveTime": 100,
        },
        private_key,
        algorithm="ES256",
    )

    missing_iss_token = jwt.encode(
        {
            "sub": "challenge-dual-2",
            "iat": datetime.now(timezone.utc),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
            "jti": "jti-dual-2",
            "type": "botcha-verified",
            "solveTime": 100,
        },
        private_key,
        algorithm="ES256",
    )

    good_iss_token = jwt.encode(
        {
            "sub": "challenge-dual-3",
            "iss": "botcha.ai",
            "iat": datetime.now(timezone.utc),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
            "jti": "jti-dual-3",
            "type": "botcha-verified",
            "solveTime": 100,
        },
        private_key,
        algorithm="ES256",
    )

    opts = VerifyOptions(jwks_url="https://botcha.ai/.well-known/jwks")
    with patch("botcha_verify.verify._get_jwks_client", return_value=mock_client):
        res_bad = verify_botcha_token(bad_iss_token, secret=secret, options=opts)
        assert res_bad.valid is False
        assert "issuer" in (res_bad.error or "").lower()

        res_missing = verify_botcha_token(missing_iss_token, secret=secret, options=opts)
        assert res_missing.valid is False
        assert "issuer" in (res_missing.error or "").lower()

        res_good = verify_botcha_token(good_iss_token, secret=secret, options=opts)
        assert res_good.valid is True
        assert res_good.payload is not None
        assert res_good.payload.sub == "challenge-dual-3"


def test_jwks_dual_mode_does_not_swallow_expired_or_invalid_audience(secret):
    """ExpiredSignatureError and InvalidAudienceError from JWKS must not fall back to secret."""
    from types import SimpleNamespace
    from unittest.mock import patch

    private_key, public_key = _generate_ec_keypair()
    mock_client = SimpleNamespace(
        get_signing_key_from_jwt=lambda _tok: SimpleNamespace(key=public_key)
    )

    expired_es256 = jwt.encode(
        {
            "sub": "challenge-exp",
            "iss": "botcha.ai",
            "iat": datetime.now(timezone.utc) - timedelta(minutes=10),
            "exp": datetime.now(timezone.utc) - timedelta(minutes=5),
            "jti": "jti-exp-es256",
            "type": "botcha-verified",
            "solveTime": 100,
        },
        private_key,
        algorithm="ES256",
    )

    wrong_aud_es256 = jwt.encode(
        {
            "sub": "challenge-aud",
            "iss": "botcha.ai",
            "aud": "https://other.example.com",
            "iat": datetime.now(timezone.utc),
            "exp": datetime.now(timezone.utc) + timedelta(minutes=5),
            "jti": "jti-aud-es256",
            "type": "botcha-verified",
            "solveTime": 100,
        },
        private_key,
        algorithm="ES256",
    )

    with patch("botcha_verify.verify._get_jwks_client", return_value=mock_client), patch(
        "botcha_verify.verify._decode_with_secret"
    ) as secret_mock:
        res_exp = verify_botcha_token(
            expired_es256,
            secret=secret,
            options=VerifyOptions(jwks_url="https://botcha.ai/.well-known/jwks"),
        )
        assert res_exp.valid is False
        assert "expired" in (res_exp.error or "").lower()
        secret_mock.assert_not_called()

        res_aud = verify_botcha_token(
            wrong_aud_es256,
            secret=secret,
            options=VerifyOptions(
                jwks_url="https://botcha.ai/.well-known/jwks",
                audience="https://api.example.com",
            ),
        )
        assert res_aud.valid is False
        assert "audience" in (res_aud.error or "").lower()
        secret_mock.assert_not_called()


def test_jwks_only_rejects_hs256_tokens(valid_token, secret):
    """JWKS-only mode must only accept ES256 and reject HS256 tokens."""
    from types import SimpleNamespace
    from unittest.mock import patch

    mock_client = SimpleNamespace(
        get_signing_key_from_jwt=lambda _tok: SimpleNamespace(key=secret)
    )
    opts = VerifyOptions(jwks_url="https://botcha.ai/.well-known/jwks")
    with patch("botcha_verify.verify._get_jwks_client", return_value=mock_client):
        result = verify_botcha_token(valid_token, options=opts)
        assert result.valid is False
        assert result.error is not None
