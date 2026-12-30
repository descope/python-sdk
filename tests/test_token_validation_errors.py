"""Every invalid token is reported as an AuthException, by both the sync and async clients."""

import time

import jwt
import pytest

from descope import AccessKeyLoginOptions, AuthException
from descope.exceptions import ERROR_TYPE_INVALID_TOKEN
from tests.conftest import PROJECT_ID, make_response
from tests.testutils import (
    MLDSA_PUBLIC_JWK,
    RSA_PUBLIC_JWK,
    mldsa_token,
    requires_mldsa,
    rsa_token,
    session_claims,
    unsigned_token,
)


def _forge(token: str) -> str:
    """Keep the header and signature of a valid token, but change its subject."""
    header, _, signature = token.split(".")
    payload = unsigned_token({}, session_claims(PROJECT_ID, sub="other-user")).split(".")[1]
    return f"{header}.{payload}.{signature}"


def _assert_invalid_token(error: AuthException, cause: type) -> None:
    assert error.status_code == 401
    assert error.error_type == ERROR_TYPE_INVALID_TOKEN
    assert type(error.__cause__) is cause


class TestTokenValidationErrors:
    @pytest.mark.parametrize("audience", [None, PROJECT_ID, ["one", "two"]])
    async def test_wrong_audience(self, client_factory, audience):
        client = client_factory.make(PROJECT_ID, RSA_PUBLIC_JWK)
        token = rsa_token(session_claims(PROJECT_ID, aud="other"))
        with pytest.raises(AuthException) as exc_info:
            await client.invoke(client.validate_session(token, audience=audience))
        _assert_invalid_token(exc_info.value, jwt.InvalidAudienceError)

    async def test_missing_audience(self, client_factory):
        client = client_factory.make(PROJECT_ID, RSA_PUBLIC_JWK)
        with pytest.raises(AuthException) as exc_info:
            await client.invoke(client.validate_session(rsa_token(session_claims(PROJECT_ID)), audience="mine"))
        _assert_invalid_token(exc_info.value, jwt.MissingRequiredClaimError)

    @pytest.mark.parametrize(
        "claim, offset, status, cause",
        [("exp", -60, 401, jwt.ExpiredSignatureError), ("nbf", 60, 400, jwt.ImmatureSignatureError)],
    )
    async def test_time_errors_chain_the_original_error(self, client_factory, claim, offset, status, cause):
        client = client_factory.make(PROJECT_ID, RSA_PUBLIC_JWK)
        token = rsa_token(session_claims(PROJECT_ID, **{claim: int(time.time()) + offset}))
        with pytest.raises(AuthException) as exc_info:
            await client.invoke(client.validate_session(token))
        assert exc_info.value.status_code == status
        assert type(exc_info.value.__cause__) is cause

    async def test_forged_signature(self, client_factory):
        client = client_factory.make(PROJECT_ID, RSA_PUBLIC_JWK)
        token = rsa_token(session_claims(PROJECT_ID))
        await client.invoke(client.validate_session(token))
        with pytest.raises(AuthException) as exc_info:
            await client.invoke(client.validate_session(_forge(token)))
        _assert_invalid_token(exc_info.value, jwt.InvalidSignatureError)

    @requires_mldsa
    async def test_forged_mldsa_signature(self, client_factory):
        client = client_factory.make(PROJECT_ID, MLDSA_PUBLIC_JWK)
        token = mldsa_token(session_claims(PROJECT_ID))
        await client.invoke(client.validate_session(token))
        with pytest.raises(AuthException) as exc_info:
            await client.invoke(client.validate_session(_forge(token)))
        _assert_invalid_token(exc_info.value, jwt.InvalidSignatureError)

    async def test_forged_refresh_token_is_not_sent(self, client_factory):
        client = client_factory.make(PROJECT_ID, RSA_PUBLIC_JWK)
        forged = _forge(rsa_token(session_claims(PROJECT_ID)))
        with client.mock_post(make_response({})) as mock_post:
            with pytest.raises(AuthException) as exc_info:
                await client.invoke(client.validate_and_refresh_session(forged, forged))
        _assert_invalid_token(exc_info.value, jwt.InvalidSignatureError)
        mock_post.assert_not_called()

    async def test_wrong_audience_session_is_refreshed(self, client_factory):
        client = client_factory.make(PROJECT_ID, RSA_PUBLIC_JWK)
        stale = rsa_token(session_claims(PROJECT_ID, aud="other"))
        valid = rsa_token(session_claims(PROJECT_ID))
        with client.mock_post(make_response({"sessionJwt": valid})) as mock_post:
            res = await client.invoke(client.validate_and_refresh_session(stale, valid))
        assert res["sessionToken"]["jwt"] == valid
        mock_post.assert_called_once()

    @pytest.mark.parametrize(
        "options, hint",
        [
            ({}, "or set AccessKeyLoginOptions.resource"),
            ({"login_options": AccessKeyLoginOptions(resource="https://api.example.com")}, "not bound to a resource"),
            ({"audience": "https://api.example.com"}, None),
        ],
    )
    async def test_access_key_wrong_audience(self, client_factory, options, hint):
        client = client_factory.make(PROJECT_ID, RSA_PUBLIC_JWK)
        token = rsa_token(session_claims(PROJECT_ID, sub="key-id", aud="other"))
        with client.mock_post(make_response({"sessionJwt": token})):
            with pytest.raises(AuthException) as exc_info:
                await client.invoke(client.exchange_access_key("key", **options))
        _assert_invalid_token(exc_info.value, jwt.InvalidAudienceError)
        if hint:
            assert hint in exc_info.value.error_message
        else:
            assert "AccessKeyLoginOptions" not in exc_info.value.error_message
