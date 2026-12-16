"""Tests for AuthAsync — the async sibling of Auth.

Covers the parts that differ from sync ``Auth``: async fetch, ``ensure_keys``
idempotency + lock serialization, and that the async I/O paths never call
module-level sync ``httpx`` functions.

Behavior parity with sync ``Auth`` (validation logic, audience handling, etc.)
is covered indirectly by the sync+async parametrized suite under
``tests/test_auth.py`` and ``tests/test_descope_client.py`` once
``DescopeClientAsync`` is wired to ``AuthAsync`` in step 5.
"""

from __future__ import annotations

import asyncio
import json
import logging
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import jwt
import pytest

from descope.auth_async import AuthAsync
from descope.common import AccessKeyLoginOptions, EndpointsV1, EndpointsV2, EndpointsV3
from descope.descope_client_async import DescopeClientAsync
from descope.exceptions import ERROR_TYPE_INVALID_TOKEN, AuthException
from descope.http_client_async import HTTPClientAsync
from tests.conftest import make_response
from tests.testutils import (
    MLDSA_PUBLIC_JWK,
    PUBLIC_KEY_DICT,
    RSA_PUBLIC_JWK,
    VALID_REFRESH_TOKEN,
    VALID_SESSION_TOKEN,
    mldsa_token,
    requires_mldsa,
    rsa_token,
    session_claims,
)

PROJECT_ID = "P2CuC9yv2UGtGI1o84gCZEb9qEQW"
JWKS_BODY = json.dumps({"keys": [PUBLIC_KEY_DICT]})


def _make_http_client() -> HTTPClientAsync:
    """Construct an HTTPClientAsync without a running loop (mirrors production usage)."""
    return HTTPClientAsync(PROJECT_ID, base_url="https://example.com", secure=False)


def _jwks_response() -> MagicMock:
    resp = MagicMock()
    resp.text = JWKS_BODY
    resp.status_code = 200
    resp.is_success = True
    resp.headers = {}
    return resp


class TestAuthAsyncEnsureKeys:
    @pytest.mark.asyncio
    async def test_ensure_keys_fetches_when_cache_empty(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        try:
            with patch.object(http._async_client, "get", AsyncMock(return_value=_jwks_response())) as mock_get:
                await auth.ensure_keys()
                assert mock_get.call_count == 1
                assert PUBLIC_KEY_DICT["kid"] in auth.public_keys
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_ensure_keys_no_op_when_kid_present(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, public_key=PUBLIC_KEY_DICT, http_client=http)
        try:
            with patch.object(http._async_client, "get", AsyncMock(return_value=_jwks_response())) as mock_get:
                await auth.ensure_keys(PUBLIC_KEY_DICT["kid"])
                assert mock_get.call_count == 0
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_ensure_keys_refetches_on_unknown_kid(self):
        """Mirrors sync Auth behavior: cache miss for a kid triggers a refetch."""
        http = _make_http_client()
        # Seed cache with a key whose kid won't match what we ask for.
        stale_key = dict(PUBLIC_KEY_DICT, kid="STALE")
        auth = AuthAsync(PROJECT_ID, public_key=stale_key, http_client=http)
        try:
            with patch.object(http._async_client, "get", AsyncMock(return_value=_jwks_response())) as mock_get:
                await auth.ensure_keys(PUBLIC_KEY_DICT["kid"])
                assert mock_get.call_count == 1
                assert PUBLIC_KEY_DICT["kid"] in auth.public_keys
                # The user-provided key stays alongside the fetched keys.
                assert auth._cached_public_key("STALE") is not None
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_ensure_keys_serializes_concurrent_callers(self):
        """N concurrent ensure_keys() calls on an empty cache must fetch exactly once."""
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        try:
            # Slow the fetch so concurrent tasks pile up at the lock.
            async def _slow_get(*args, **kwargs):
                await asyncio.sleep(0.05)
                return _jwks_response()

            with patch.object(http._async_client, "get", AsyncMock(side_effect=_slow_get)) as mock_get:
                await asyncio.gather(*(auth.ensure_keys() for _ in range(10)))
                assert mock_get.call_count == 1
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_ensure_keys_cached_kid_not_blocked_by_inflight_fetch(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        clock = [0.0]
        try:
            with patch.object(http._async_client, "get", AsyncMock(return_value=_jwks_response())) as mock_get:
                with patch("descope._auth_base.monotonic", side_effect=lambda: clock[0]):
                    await auth.ensure_keys(PUBLIC_KEY_DICT["kid"])
                    clock[0] = 601  # refresh due, but another caller is already fetching
                    async with auth.lock_public_keys:
                        await asyncio.wait_for(auth.ensure_keys(PUBLIC_KEY_DICT["kid"]), 5)
                    assert mock_get.call_count == 1
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_ensure_keys_fresh_cached_kid_does_not_queue_behind_fetch(self):
        """Right after the lock is released to a queued fetcher, a fresh cached kid still returns at once."""
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        clock = [0.0]

        async def _slow_get(*args, **kwargs):
            await asyncio.sleep(1)
            return _jwks_response()

        try:
            with (
                patch.object(http._async_client, "get", AsyncMock(side_effect=_slow_get)) as mock_get,
                patch("descope._auth_base.monotonic", side_effect=lambda: clock[0]),
            ):
                await auth.ensure_keys(PUBLIC_KEY_DICT["kid"])
                clock[0] = 100  # cached set still fresh, unknown kid fetch allowed
                await auth.lock_public_keys.acquire()
                waiter = asyncio.create_task(auth.ensure_keys("unknown"))
                await asyncio.sleep(0)  # the unknown kid caller queues on the lock
                auth.lock_public_keys.release()  # reads unlocked, but the queued caller goes first
                await asyncio.wait_for(auth.ensure_keys(PUBLIC_KEY_DICT["kid"]), 0.5)
                await asyncio.wait_for(waiter, 5)
                assert mock_get.call_count == 2  # the queued caller did fetch
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_ensure_keys_not_used_an_hour_after_last_successful_fetch(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        clock = [0.0]
        kid = PUBLIC_KEY_DICT["kid"]
        try:
            with patch("descope._auth_base.monotonic", side_effect=lambda: clock[0]):
                with patch.object(http._async_client, "get", AsyncMock(return_value=_jwks_response())):
                    await auth.ensure_keys(kid)
                down = AsyncMock(side_effect=httpx.ConnectError("down"))
                with patch.object(http._async_client, "get", down):
                    clock[0] = 3599
                    await auth.ensure_keys(kid)  # refresh fails, cached key still served
                    clock[0] = 3600
                    await auth.ensure_keys(kid)  # within 30 s of the failed attempt: no fetch
                    with pytest.raises(AuthException):
                        auth._validate_token(VALID_SESSION_TOKEN)
                    assert down.call_count == 1
                    clock[0] = 3628
                    await auth.ensure_keys(kid)
                    assert down.call_count == 1
                    clock[0] = 3629  # 30 s after the failed attempt at 3599
                    with pytest.raises(httpx.ConnectError):
                        await auth.ensure_keys(kid)
                    assert down.call_count == 2
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_keys_ttl_cooldown_and_failed_refresh(self):
        """Cache stays within TTL, unknown kids are rate limited, failures keep the old set."""
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        clock = [0.0]
        other = dict(PUBLIC_KEY_DICT, kid="other")
        body = {"keys": [PUBLIC_KEY_DICT, other]}
        state = {"fail": False}

        async def fake_get(*args, **kwargs):
            if state["fail"]:
                raise httpx.ConnectError("down")
            resp = _jwks_response()
            resp.text = json.dumps(body)
            return resp

        kid = PUBLIC_KEY_DICT["kid"]
        try:
            with patch.object(http._async_client, "get", AsyncMock(side_effect=fake_get)) as mock_get:
                with patch("descope._auth_base.monotonic", side_effect=lambda: clock[0]):
                    await auth.ensure_keys(kid)
                    clock[0] = 599
                    await auth.ensure_keys(kid)
                    assert mock_get.call_count == 1

                    # Unknown kid: one fetch per cooldown window (callers then fail in validation)
                    clock[0] = 600
                    await auth.ensure_keys("unknown")
                    await auth.ensure_keys("unknown")
                    assert mock_get.call_count == 2
                    clock[0] = 631
                    await auth.ensure_keys("unknown")
                    assert mock_get.call_count == 3

                    # Failed refresh after the TTL keeps serving the previous keys
                    state["fail"] = True
                    clock[0] = 1300
                    await auth.ensure_keys(kid)
                    assert mock_get.call_count == 4
                    await auth.ensure_keys(kid)  # served from cache, no fetch for 30 s after the failure
                    assert mock_get.call_count == 4
                    # A failed fetch does not start the unknown kid cooldown
                    with pytest.raises(httpx.ConnectError):
                        await auth.ensure_keys("unknown")
                    assert mock_get.call_count == 5

                    # A successful refresh replaces the set: dropped keys are rejected
                    state["fail"] = False
                    body["keys"] = [other]
                    clock[0] = 1331
                    await auth.ensure_keys("other")
                    assert mock_get.call_count == 6
                    assert kid not in auth.public_keys
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_empty_keys_keep_last_good_set(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        clock = [0.0]
        kid = PUBLIC_KEY_DICT["kid"]
        empty = _jwks_response()
        empty.text = json.dumps({"keys": []})
        try:
            with patch("descope._auth_base.monotonic", side_effect=lambda: clock[0]):
                with patch.object(http._async_client, "get", AsyncMock(return_value=_jwks_response())):
                    await auth.ensure_keys(kid)
                clock[0] = 601
                with patch.object(http._async_client, "get", AsyncMock(return_value=empty)) as mock_get:
                    await auth.ensure_keys(kid)  # empty keys is a failed fetch, the old set still serves
                    assert mock_get.call_count == 1
                assert kid in auth.public_keys
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_failed_fetch_logs_warning(self, caplog):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        try:
            with patch.object(http._async_client, "get", AsyncMock(side_effect=httpx.ConnectError("down"))):
                with caplog.at_level(logging.WARNING, logger="descope._auth_base"):
                    with pytest.raises(httpx.ConnectError):
                        await auth.ensure_keys("unknown")
            assert len([r for r in caplog.records if r.name == "descope._auth_base"]) == 1
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_waiters_reuse_failed_fetch(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)

        async def _slow_failure(*args, **kwargs):
            await asyncio.sleep(0.05)
            raise httpx.ConnectError("down")

        try:
            with patch.object(http._async_client, "get", AsyncMock(side_effect=_slow_failure)) as mock_get:
                await asyncio.gather(*(auth.ensure_keys("unknown") for _ in range(10)), return_exceptions=True)
                assert mock_get.call_count == 1
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_cancelled_fetch_does_not_stop_waiters_from_fetching(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        calls = []

        async def _hang_then_serve(*args, **kwargs):
            calls.append(1)
            if len(calls) == 1:
                await asyncio.sleep(60)
            return _jwks_response()

        kid = PUBLIC_KEY_DICT["kid"]
        try:
            with patch.object(http._async_client, "get", AsyncMock(side_effect=_hang_then_serve)):
                leader = asyncio.create_task(auth.ensure_keys(kid))
                await asyncio.sleep(0)
                waiters = [asyncio.create_task(auth.ensure_keys(kid)) for _ in range(3)]
                await asyncio.sleep(0)  # the waiters queue on the lock behind the hanging fetch
                leader.cancel()
                await asyncio.wait_for(asyncio.gather(*waiters), 5)
                assert len(calls) == 2  # one of the waiters fetched, the rest reused its result
                assert kid in auth.public_keys
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_user_provided_key_kept_alongside_fetched_keys(self):
        http = _make_http_client()
        static_kid = "static"
        auth = AuthAsync(PROJECT_ID, public_key=dict(PUBLIC_KEY_DICT, kid=static_kid), http_client=http)
        clock = [0.0]
        try:
            with patch("descope._auth_base.monotonic", side_effect=lambda: clock[0]):
                with patch.object(http._async_client, "get", AsyncMock(return_value=_jwks_response())) as mock_get:
                    await auth.ensure_keys(PUBLIC_KEY_DICT["kid"])
                    clock[0] = 4000  # fetched keys are past the hour cap, the provided key is not
                    await auth.ensure_keys(static_kid)
                    assert mock_get.call_count == 1
                    assert auth._cached_public_key(static_kid) is not None
        finally:
            await http.aclose()


class TestAuthAsyncFetch:
    @pytest.mark.asyncio
    async def test_fetch_public_keys_uses_async_http_not_module_httpx(self):
        """Regression guard: AuthAsync must not call module-level httpx.get."""
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        try:
            with patch.object(http._async_client, "get", AsyncMock(return_value=_jwks_response())):
                with patch("httpx.get", side_effect=AssertionError("sync httpx.get must not be called")):
                    await auth._fetch_public_keys()
            assert PUBLIC_KEY_DICT["kid"] in auth.public_keys
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_fetch_public_keys_invalid_jwks_raises(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        try:
            bad = MagicMock()
            bad.text = "not json"
            bad.status_code = 200
            bad.is_success = True
            bad.headers = {}
            with patch.object(http._async_client, "get", AsyncMock(return_value=bad)):
                with pytest.raises(AuthException):
                    await auth._fetch_public_keys()
        finally:
            await http.aclose()

    @staticmethod
    def _keys_routes(v3, v2):
        """AsyncMock answering the v3 and v2 keys routes with ``(status, body)``."""

        async def fake_get(url, *args, **kwargs):
            status, body = v3 if "/v3/keys/" in url else v2
            return MagicMock(text=body, status_code=status, is_success=200 <= status < 300, headers={})

        return AsyncMock(side_effect=fake_get)

    @pytest.mark.asyncio
    async def test_v3_keys_route_missing_falls_back_to_v2(self):
        v2 = (200, json.dumps({"keys": [RSA_PUBLIC_JWK]}))
        for v3 in [(404, "not found"), (200, "<html>Not Found</html>")]:
            http = _make_http_client()
            auth = AuthAsync(PROJECT_ID, http_client=http)
            try:
                with patch.object(http._async_client, "get", self._keys_routes(v3, v2)) as mock_get:
                    claims = await auth.validate_token(rsa_token(session_claims(PROJECT_ID)))
                assert claims["sub"] == "user-id"
                assert [c.args[0].split("example.com")[1] for c in mock_get.call_args_list] == [
                    f"{EndpointsV3.public_key_path}/{PROJECT_ID}",
                    f"{EndpointsV2.public_key_path}/{PROJECT_ID}",
                ]
            finally:
                await http.aclose()

    @pytest.mark.asyncio
    async def test_v3_keys_server_error_does_not_fall_back(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        try:
            routes = self._keys_routes((500, "boom"), (200, json.dumps({"keys": [RSA_PUBLIC_JWK]})))
            with patch.object(http._async_client, "get", routes) as mock_get:
                with pytest.raises(AuthException):
                    await auth._fetch_public_keys()
            assert mock_get.call_count == 1
        finally:
            await http.aclose()

    @requires_mldsa
    @pytest.mark.asyncio
    async def test_mldsa_session_token_verifies_and_sets_protocol_header(self):
        client = DescopeClientAsync(PROJECT_ID, base_url="https://example.com")
        try:
            assert "x-descope-protocol-version" not in client._auth_http.get_default_headers()
            keys = (200, json.dumps({"keys": [MLDSA_PUBLIC_JWK, RSA_PUBLIC_JWK]}))
            with patch.object(client._auth_http._async_client, "get", self._keys_routes(keys, (404, ""))):
                res = await client.validate_session(mldsa_token(session_claims(PROJECT_ID)))
            assert res["userId"] == "user-id"
            assert client._auth_http.get_default_headers()["x-descope-protocol-version"] == "2"
            assert client._mgmt_http.get_default_headers()["x-descope-protocol-version"] == "2"
        finally:
            await client.aclose()


class TestAuthAsyncValidate:
    @pytest.mark.asyncio
    async def test_validate_token_sync_raises_when_keys_not_warm(self):
        """The sync _validate_token must NOT fetch — that's ensure_keys's job."""
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        try:
            with pytest.raises(AuthException):
                auth._validate_token(VALID_SESSION_TOKEN)
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_validate_token_async_warms_then_validates(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        try:
            with patch.object(http._async_client, "get", AsyncMock(return_value=_jwks_response())) as mock_get:
                claims = await auth.validate_token(VALID_SESSION_TOKEN)
                assert mock_get.call_count == 1
                assert claims["jwt"] == VALID_SESSION_TOKEN
                assert claims["iss"] == PROJECT_ID
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_validate_token_empty_raises(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        try:
            with pytest.raises(AuthException):
                await auth.validate_token("")
        finally:
            await http.aclose()


class TestAuthAsyncAccessKeyResource:
    @pytest.mark.asyncio
    async def test_exchange_access_key_resource_audience(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        auth._load_public_keys(json.dumps({"keys": [RSA_PUBLIC_JWK]}))
        uris = ["https://api.example.com", "https://api2.example.com"]
        token = rsa_token(session_claims(PROJECT_ID, sub="key-id", aud=uris))
        resp = MagicMock()
        resp.json.return_value = {"sessionJwt": token}
        try:
            with patch.object(http, "post", AsyncMock(return_value=resp)):
                res = await auth.exchange_access_key(
                    "dummy access key", login_options=AccessKeyLoginOptions(resource="https://api2.example.com")
                )
                assert res["keyId"] == "key-id"

                res = await auth.exchange_access_key("dummy access key", audience="https://api.example.com")
                assert res["keyId"] == "key-id"

                with pytest.raises(jwt.InvalidAudienceError) as exc_info:
                    await auth.exchange_access_key("dummy access key")
                assert "AccessKeyLoginOptions.resource" in str(exc_info.value)
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_exchange_access_key_resource_option_on_key_without_resource(self):
        # The server ignores the resource option for a key that is not bound to a resource and
        # returns a regular token, which does not carry the resource URI in its aud
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        auth._load_public_keys(json.dumps({"keys": [RSA_PUBLIC_JWK]}))
        loc = AccessKeyLoginOptions(resource="https://api.example.com")
        try:
            for claims in (
                session_claims(PROJECT_ID, sub="key-id"),
                session_claims(PROJECT_ID, sub="key-id", aud=PROJECT_ID),
            ):
                resp = MagicMock()
                resp.json.return_value = {"sessionJwt": rsa_token(claims)}
                with patch.object(http, "post", AsyncMock(return_value=resp)):
                    with pytest.raises(jwt.InvalidAudienceError) as exc_info:
                        await auth.exchange_access_key("dummy access key", login_options=loc)
                    assert "not bound to a resource" in str(exc_info.value)

                    res = await auth.exchange_access_key("dummy access key")
                    assert res["keyId"] == "key-id"
        finally:
            await http.aclose()


class TestAuthAsyncSessionFlows:
    @pytest.mark.asyncio
    async def test_validate_session_returns_jwt_response(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, public_key=PUBLIC_KEY_DICT, http_client=http)
        try:
            result = await auth.validate_session(VALID_SESSION_TOKEN)
            assert result["projectId"] == PROJECT_ID
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_validate_session_accepts_only_session_tokens(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, public_key=PUBLIC_KEY_DICT, http_client=http)
        try:
            # Real signed tokens: DS passes, DSR (refresh) is rejected
            assert (await auth.validate_session(VALID_SESSION_TOKEN))["drn"] == "DS"
            with pytest.raises(AuthException) as exc_info:
                await auth.validate_session(VALID_REFRESH_TOKEN)
            assert exc_info.value.status_code == 401
            assert exc_info.value.error_type == ERROR_TYPE_INVALID_TOKEN
            assert exc_info.value.error_message == "Token is not a session token"

            claims = {}

            async def fake_validate(token, audience=None):
                return dict(claims, sub="u123")

            auth._validate_token_async = fake_validate

            claims = {"drn": "DS"}
            assert (await auth.validate_session("t"))["userId"] == "u123"
            claims = {"token_type": "access_token"}
            assert (await auth.validate_session("t"))["userId"] == "u123"

            claims = {"token_type": "id_token"}
            with pytest.raises(AuthException):
                await auth.validate_session("t")
            claims = {"drn": "DSR"}
            with pytest.raises(AuthException):
                await auth.validate_session("t")
            claims = {"dtd": "device"}
            with pytest.raises(AuthException):
                await auth.validate_session("t")
            claims = {"dfp": "device-hash"}
            with pytest.raises(AuthException):
                await auth.validate_session("t")
            claims = {}
            with pytest.raises(AuthException):
                await auth.validate_session("t")
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_refresh_session_no_blocking_httpx_call(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, public_key=PUBLIC_KEY_DICT, http_client=http)
        try:
            refresh_response = MagicMock()
            refresh_response.json.return_value = {
                "sessionJwt": VALID_SESSION_TOKEN,
                "refreshJwt": VALID_REFRESH_TOKEN,
            }
            refresh_response.cookies = MagicMock()
            refresh_response.cookies.get = MagicMock(return_value=None)
            refresh_response.status_code = 200
            refresh_response.is_success = True
            refresh_response.headers = {}

            with (
                patch.object(http._async_client, "post", AsyncMock(return_value=refresh_response)) as mock_post,
                patch("httpx.get", side_effect=AssertionError("sync httpx.get must not be called")),
                patch("httpx.post", side_effect=AssertionError("sync httpx.post must not be called")),
            ):
                result = await auth.refresh_session(VALID_REFRESH_TOKEN)
                assert result["projectId"] == PROJECT_ID
                # Confirm we hit the refresh endpoint via the async client.
                args, kwargs = mock_post.call_args
                assert args[0].endswith(EndpointsV1.refresh_token_path)
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_select_tenant_requires_refresh_token(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, public_key=PUBLIC_KEY_DICT, http_client=http)
        try:
            with pytest.raises(AuthException):
                await auth.select_tenant("t1", "")
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_refresh_session_requires_token(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, public_key=PUBLIC_KEY_DICT, http_client=http)
        try:
            with pytest.raises(AuthException):
                await auth.refresh_session("")
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_validate_and_refresh_session_returns_when_session_valid(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, public_key=PUBLIC_KEY_DICT, http_client=http)
        try:
            result = await auth.validate_and_refresh_session(VALID_SESSION_TOKEN, VALID_REFRESH_TOKEN)
            assert result["projectId"] == PROJECT_ID
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_validate_and_refresh_session_falls_back_to_refresh(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, public_key=PUBLIC_KEY_DICT, http_client=http)
        try:
            refresh_response = MagicMock()
            refresh_response.json.return_value = {
                "sessionJwt": VALID_SESSION_TOKEN,
                "refreshJwt": VALID_REFRESH_TOKEN,
            }
            refresh_response.cookies = MagicMock()
            refresh_response.cookies.get = MagicMock(return_value=None)
            refresh_response.status_code = 200
            refresh_response.is_success = True
            refresh_response.headers = {}

            with patch.object(http._async_client, "post", AsyncMock(return_value=refresh_response)):
                # Use an obviously-invalid session token to force the refresh path.
                result = await auth.validate_and_refresh_session("not.a.jwt", VALID_REFRESH_TOKEN)
                assert result["projectId"] == PROJECT_ID
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_validate_and_refresh_session_requires_session_or_refresh(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, public_key=PUBLIC_KEY_DICT, http_client=http)
        try:
            with pytest.raises(AuthException):
                await auth.validate_and_refresh_session("", None)
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_validate_and_refresh_session_refreshes_without_session(self):
        """An ML-DSA session token is never a cookie, so only the refresh token may arrive."""
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, public_key=PUBLIC_KEY_DICT, http_client=http)
        client = DescopeClientAsync(PROJECT_ID, base_url="https://example.com")
        try:
            with patch.object(auth, "refresh_session", AsyncMock(return_value={"ok": 1})) as mock_refresh:
                assert await auth.validate_and_refresh_session("", VALID_REFRESH_TOKEN) == {"ok": 1}
            mock_refresh.assert_awaited_once_with(VALID_REFRESH_TOKEN, None)
            with patch.object(client, "refresh_session", AsyncMock(return_value={"ok": 2})) as mock_client_refresh:
                assert await client.validate_and_refresh_session(None, VALID_REFRESH_TOKEN) == {"ok": 2}
            mock_client_refresh.assert_awaited_once_with(VALID_REFRESH_TOKEN, None)
        finally:
            await http.aclose()
            await client.aclose()

    @pytest.mark.asyncio
    async def test_validate_and_refresh_session_requires_refresh_when_session_invalid(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, public_key=PUBLIC_KEY_DICT, http_client=http)
        try:
            with pytest.raises(AuthException):
                await auth.validate_and_refresh_session("not.a.jwt", "")
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_exchange_token_requires_code(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, public_key=PUBLIC_KEY_DICT, http_client=http)
        try:
            with pytest.raises(AuthException):
                await auth.exchange_token(EndpointsV1.refresh_token_path, "")
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_exchange_token_posts_and_returns_jwt_response(self):
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, public_key=PUBLIC_KEY_DICT, http_client=http)
        try:
            exchange_response = MagicMock()
            exchange_response.json.return_value = {
                "sessionJwt": VALID_SESSION_TOKEN,
                "refreshJwt": VALID_REFRESH_TOKEN,
            }
            exchange_response.cookies = MagicMock()
            exchange_response.cookies.get = MagicMock(return_value=None)
            exchange_response.status_code = 200
            exchange_response.is_success = True
            exchange_response.headers = {}

            with patch.object(http._async_client, "post", AsyncMock(return_value=exchange_response)) as mock_post:
                result = await auth.exchange_token("/v1/oauth/exchange", "code-xyz")
                assert result["projectId"] == PROJECT_ID
                args, _ = mock_post.call_args
                assert args[0].endswith("/v1/oauth/exchange")
        finally:
            await http.aclose()

    @pytest.mark.asyncio
    async def test_ensure_keys_for_jwt_response_skips_unparseable_tokens(self):
        """Unparseable sessionJwt / refreshJwt / refresh_token must not crash key-prewarming."""
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, public_key=PUBLIC_KEY_DICT, http_client=http)
        try:
            # All tokens malformed → both try blocks must hit their except paths.
            body = {"sessionJwt": "not-a-jwt", "refreshJwt": "still-not-a-jwt"}
            await auth._ensure_keys_for_jwt_response(body, refresh_token="also-bad")

            # refreshJwt absent + refresh_token malformed → return-on-except path.
            await auth._ensure_keys_for_jwt_response({"sessionJwt": "x.y.z"}, refresh_token="bad")
        finally:
            await http.aclose()


class TestAuthAsyncJWKSLoading:
    @pytest.mark.asyncio
    async def test_fetch_public_keys_skips_invalid_entries(self):
        """JWKS entries that fail to load must be skipped; valid ones still cached."""
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        try:
            jwks_with_invalid = json.dumps({"keys": [{"kid": "broken"}, PUBLIC_KEY_DICT]})
            resp = MagicMock()
            resp.text = jwks_with_invalid
            resp.status_code = 200
            resp.is_success = True
            resp.headers = {}
            with patch.object(http._async_client, "get", AsyncMock(return_value=resp)):
                await auth._fetch_public_keys()
            assert PUBLIC_KEY_DICT["kid"] in auth.public_keys
            assert "broken" not in auth.public_keys
        finally:
            await http.aclose()


class TestAuthAsyncConstruction:
    def test_constructor_requires_project_id(self):
        http = _make_http_client()
        try:
            with pytest.raises(AuthException):
                AuthAsync("", http_client=http)
        finally:
            # Can't await aclose() outside an event loop; httpx.AsyncClient
            # is fine being garbage-collected here in a sync test.
            pass

    @pytest.mark.asyncio
    async def test_jwks_url_matches_endpoint(self):
        """Verify the fetch path hits the v3 public-key URL."""
        http = _make_http_client()
        auth = AuthAsync(PROJECT_ID, http_client=http)
        try:
            with patch.object(http._async_client, "get", AsyncMock(return_value=_jwks_response())) as mock_get:
                await auth._fetch_public_keys()
            args, _ = mock_get.call_args
            assert args[0].endswith(f"{EndpointsV3.public_key_path}/{PROJECT_ID}")
        finally:
            await http.aclose()


@pytest.mark.asyncio
async def test_async_client_constructed_outside_loop_does_not_break():
    """AsyncClient + AuthAsync construction must not require a running loop."""
    http = HTTPClientAsync(PROJECT_ID, base_url="https://example.com", secure=False)
    auth_built = AuthAsync(PROJECT_ID, http_client=http)
    # Ensure no fetch on construction.
    assert auth_built.public_keys == {}
    assert isinstance(http, HTTPClientAsync)
    assert isinstance(http._async_client, httpx.AsyncClient)
    await http.aclose()


class TestDescopeClientAsyncLicenseHandshake:
    """Step 6 guard: the license handshake must happen via ``aopen`` / ``__aenter__``,
    not in ``DescopeClientAsync.__init__``.
    """

    @pytest.mark.asyncio
    async def test_no_sync_httpx_during_construction(self):
        """The async client constructor must not call sync ``httpx.get`` even when a
        ``management_key`` is configured. This guards against re-introducing the
        blocking license handshake on the event loop."""
        from descope.descope_client_async import DescopeClientAsync

        with patch("httpx.get", side_effect=AssertionError("sync httpx.get must not be called from __init__")):
            client = DescopeClientAsync(
                PROJECT_ID,
                public_key=PUBLIC_KEY_DICT,
                management_key="dummy-mgmt-key",
                base_url="https://example.com",
            )
        # ``rate_limit_tier`` is not populated yet — handshake is deferred.
        assert client._mgmt_http.rate_limit_tier is None
        await client.aclose()

    @pytest.mark.asyncio
    async def test_aopen_calls_license_endpoint_once(self):
        """``async with`` must run the license handshake exactly once via ``httpx.AsyncClient``."""
        from descope.descope_client_async import DescopeClientAsync
        from descope.management.common import MgmtV1

        license_resp = MagicMock()
        license_resp.is_success = True
        license_resp.status_code = 200
        license_resp.json.return_value = {"rateLimitTier": "free"}

        async_get = AsyncMock(return_value=license_resp)

        # Patch the AsyncClient.get *method* on the class. The handshake builds a
        # one-shot AsyncClient inside ``_fetch_rate_limit_tier_async``.
        with patch.object(httpx.AsyncClient, "get", async_get):
            async with DescopeClientAsync(
                PROJECT_ID,
                public_key=PUBLIC_KEY_DICT,
                management_key="dummy-mgmt-key",
                base_url="https://example.com",
            ) as client:
                assert client._mgmt_http.rate_limit_tier == "free"

        assert async_get.call_count == 1
        called_url = async_get.call_args.args[0]
        assert called_url.endswith(MgmtV1.license_get_path)

    @pytest.mark.asyncio
    async def test_aopen_skipped_without_management_key(self):
        """No license handshake when management_key is not set."""
        from descope.descope_client_async import DescopeClientAsync

        async_get = AsyncMock()
        with patch.object(httpx.AsyncClient, "get", async_get):
            async with DescopeClientAsync(
                PROJECT_ID,
                public_key=PUBLIC_KEY_DICT,
                base_url="https://example.com",
            ) as client:
                assert client._mgmt_http.rate_limit_tier is None

        assert async_get.call_count == 0

    @pytest.mark.asyncio
    async def test_aopen_is_idempotent(self):
        """Calling ``aopen`` twice should only hit the license endpoint once."""
        from descope.descope_client_async import DescopeClientAsync

        license_resp = MagicMock()
        license_resp.is_success = True
        license_resp.status_code = 200
        license_resp.json.return_value = {"rateLimitTier": "free"}
        async_get = AsyncMock(return_value=license_resp)

        client = DescopeClientAsync(
            PROJECT_ID,
            public_key=PUBLIC_KEY_DICT,
            management_key="dummy-mgmt-key",
            base_url="https://example.com",
        )
        try:
            with patch.object(httpx.AsyncClient, "get", async_get):
                await client.aopen()
                await client.aopen()
            assert async_get.call_count == 1
        finally:
            await client.aclose()


class TestDescopeClientAsyncFgaLicense:
    @pytest.mark.asyncio
    async def test_fga_license_parsed_from_handshake(self):
        license_resp = make_response({"rateLimitTier": "free", "fgaLicenseType": "enterprise"})
        with patch.object(httpx.AsyncClient, "get", AsyncMock(return_value=license_resp)):
            async with DescopeClientAsync(
                PROJECT_ID,
                public_key=PUBLIC_KEY_DICT,
                management_key="dummy-mgmt-key",
                base_url="https://example.com",
            ) as client:
                assert client._mgmt_http.rate_limit_tier == "free"
                assert client._mgmt_http.fga_license_type == "enterprise"

    @pytest.mark.asyncio
    async def test_fga_license_absent_from_handshake(self):
        license_resp = make_response({"rateLimitTier": "free"})
        with patch.object(httpx.AsyncClient, "get", AsyncMock(return_value=license_resp)):
            async with DescopeClientAsync(
                PROJECT_ID,
                public_key=PUBLIC_KEY_DICT,
                management_key="dummy-mgmt-key",
                base_url="https://example.com",
            ) as client:
                assert client._mgmt_http.rate_limit_tier == "free"
                assert client._mgmt_http.fga_license_type is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "fga_license, uri, expected",
        [
            ("enterprise", "/v1/mgmt/fga/check", "enterprise"),
            ("enterprise", "/v1/mgmt/authz/schema/delete", "enterprise"),
            ("enterprise", "/v1/mgmt/user/create", None),
            (None, "/v1/mgmt/fga/check", None),
        ],
    )
    async def test_fga_license_header(self, fga_license, uri, expected):
        client = DescopeClientAsync(
            PROJECT_ID,
            public_key=PUBLIC_KEY_DICT,
            management_key="dummy-mgmt-key",
            base_url="https://example.com",
        )
        # Skip the lazy handshake.
        client._license_attempted = True
        client._mgmt_http.fga_license_type = fga_license
        try:
            with patch.object(
                client._mgmt_http._async_client, "post", AsyncMock(return_value=make_response())
            ) as mock_post:
                await client._mgmt_http.post(uri, body={})
            assert mock_post.call_args.kwargs["headers"].get("x-descope-fga-license") == expected
        finally:
            await client.aclose()


class TestDescopeClientAsyncLazyLicenseHandshake:
    """The license handshake must also fire lazily on the first mgmt-side
    request when the caller skips ``aopen`` / ``async with``. Guards against
    silent rate-limit-tier degradation for users that hold a long-lived
    client without explicit lifecycle management.
    """

    def _license_get_mock(self, tier: str = "free") -> AsyncMock:
        resp = MagicMock()
        resp.is_success = True
        resp.status_code = 200
        resp.json.return_value = {"rateLimitTier": tier}
        return AsyncMock(return_value=resp)

    @pytest.mark.asyncio
    async def test_pre_request_hook_wired_on_mgmt_http_only(self):
        """Auth requests must not pay any handshake cost."""
        from descope.descope_client_async import DescopeClientAsync

        client = DescopeClientAsync(
            PROJECT_ID,
            public_key=PUBLIC_KEY_DICT,
            management_key="dummy-mgmt-key",
            base_url="https://example.com",
        )
        try:
            assert client._mgmt_http._pre_request_hook is not None
            assert client._auth_http._pre_request_hook is None
        finally:
            await client.aclose()

    @pytest.mark.asyncio
    async def test_mgmt_request_triggers_handshake_lazily(self):
        """A request through ``_mgmt_http`` without ``aopen`` must run the handshake first."""
        from descope.descope_client_async import DescopeClientAsync

        license_get = self._license_get_mock()
        mgmt_resp = MagicMock()
        mgmt_resp.status_code = 200
        mgmt_resp.is_success = True
        mgmt_resp.headers = {}

        client = DescopeClientAsync(
            PROJECT_ID,
            public_key=PUBLIC_KEY_DICT,
            management_key="dummy-mgmt-key",
            base_url="https://example.com",
        )
        try:
            with patch.object(httpx.AsyncClient, "get", license_get):
                with patch.object(client._mgmt_http._async_client, "post", AsyncMock(return_value=mgmt_resp)):
                    await client._mgmt_http.post("/some/mgmt/path", body={})
            assert license_get.call_count == 1
            assert client._mgmt_http.rate_limit_tier == "free"
        finally:
            await client.aclose()

    @pytest.mark.asyncio
    async def test_subsequent_mgmt_requests_do_not_retrigger_handshake(self):
        """Once the handshake has run, further mgmt requests must not retrigger it."""
        from descope.descope_client_async import DescopeClientAsync

        license_get = self._license_get_mock()
        mgmt_resp = MagicMock()
        mgmt_resp.status_code = 200
        mgmt_resp.is_success = True
        mgmt_resp.headers = {}

        client = DescopeClientAsync(
            PROJECT_ID,
            public_key=PUBLIC_KEY_DICT,
            management_key="dummy-mgmt-key",
            base_url="https://example.com",
        )
        try:
            with patch.object(httpx.AsyncClient, "get", license_get):
                with patch.object(client._mgmt_http._async_client, "post", AsyncMock(return_value=mgmt_resp)):
                    await client._mgmt_http.post("/p1", body={})
                    await client._mgmt_http.post("/p2", body={})
                    await client._mgmt_http.post("/p3", body={})
            assert license_get.call_count == 1
        finally:
            await client.aclose()

    @pytest.mark.asyncio
    async def test_concurrent_first_requests_handshake_exactly_once(self):
        """N concurrent first-mgmt requests must serialize behind the lock and run handshake exactly once."""
        from descope.descope_client_async import DescopeClientAsync

        license_get = self._license_get_mock()
        mgmt_resp = MagicMock()
        mgmt_resp.status_code = 200
        mgmt_resp.is_success = True
        mgmt_resp.headers = {}

        client = DescopeClientAsync(
            PROJECT_ID,
            public_key=PUBLIC_KEY_DICT,
            management_key="dummy-mgmt-key",
            base_url="https://example.com",
        )
        try:
            with patch.object(httpx.AsyncClient, "get", license_get):
                with patch.object(client._mgmt_http._async_client, "post", AsyncMock(return_value=mgmt_resp)):
                    await asyncio.gather(*(client._mgmt_http.post(f"/p{i}", body={}) for i in range(10)))
            assert license_get.call_count == 1
        finally:
            await client.aclose()

    @pytest.mark.asyncio
    async def test_auth_request_does_not_trigger_handshake(self):
        """Auth-side requests must not pay any handshake cost — the hook is only on _mgmt_http."""
        from descope.descope_client_async import DescopeClientAsync

        license_get = self._license_get_mock()
        auth_resp = MagicMock()
        auth_resp.status_code = 200
        auth_resp.is_success = True
        auth_resp.headers = {}

        client = DescopeClientAsync(
            PROJECT_ID,
            public_key=PUBLIC_KEY_DICT,
            management_key="dummy-mgmt-key",
            base_url="https://example.com",
        )
        try:
            with patch.object(httpx.AsyncClient, "get", license_get):
                with patch.object(client._auth_http._async_client, "post", AsyncMock(return_value=auth_resp)):
                    await client._auth_http.post("/some/auth/path", body={})
            assert license_get.call_count == 0
            assert client._mgmt_http.rate_limit_tier is None
        finally:
            await client.aclose()

    @pytest.mark.asyncio
    async def test_aopen_then_mgmt_request_runs_handshake_once(self):
        """Eager + lazy paths must not double-fire: aopen followed by mgmt calls = 1 handshake."""
        from descope.descope_client_async import DescopeClientAsync

        license_get = self._license_get_mock()
        mgmt_resp = MagicMock()
        mgmt_resp.status_code = 200
        mgmt_resp.is_success = True
        mgmt_resp.headers = {}

        client = DescopeClientAsync(
            PROJECT_ID,
            public_key=PUBLIC_KEY_DICT,
            management_key="dummy-mgmt-key",
            base_url="https://example.com",
        )
        try:
            with patch.object(httpx.AsyncClient, "get", license_get):
                await client.aopen()
                with patch.object(client._mgmt_http._async_client, "post", AsyncMock(return_value=mgmt_resp)):
                    await client._mgmt_http.post("/some/mgmt/path", body={})
            assert license_get.call_count == 1
        finally:
            await client.aclose()
