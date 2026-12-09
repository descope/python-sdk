from unittest import mock

import pytest

from descope import AuthException, DescopeClient
from descope.management.common import MgmtV1
from tests.common import DEFAULT_BASE_URL
from tests.conftest import PROJECT_ID, assert_http_called, make_response
from tests.testutils import PUBLIC_KEY_DICT


# Infrastructure tests — sync only, test HTTP client internals directly
class TestLicenseInfra:
    def test_header_injected_after_handshake(self):
        client = DescopeClient(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")
        # Simulate a completed handshake by setting the cached tier directly.
        client._mgmt_http_client.rate_limit_tier = "tier2"
        headers = client._mgmt_http_client._get_default_headers()
        assert headers.get("x-descope-license") == "tier2"

    def test_header_absent_when_tier_not_cached(self):
        client = DescopeClient(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")
        # Default state has no rate limit tier yet.
        client._mgmt_http_client.rate_limit_tier = None
        headers = client._mgmt_http_client._get_default_headers()
        assert "x-descope-license" not in headers

    def test_fga_license_parsed_from_handshake(self):
        resp = make_response({"rateLimitTier": "tier2", "fgaLicenseType": "enterprise"})
        with mock.patch("httpx.get", return_value=resp):
            client = DescopeClient(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")
        assert client._mgmt_http_client.rate_limit_tier == "tier2"
        assert client._mgmt_http_client.fga_license_type == "enterprise"

    def test_fga_license_empty_in_handshake(self):
        resp = make_response({"rateLimitTier": "tier2", "fgaLicenseType": ""})
        with mock.patch("httpx.get", return_value=resp):
            client = DescopeClient(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")
        assert client._mgmt_http_client.rate_limit_tier == "tier2"
        assert client._mgmt_http_client.fga_license_type is None

    @pytest.mark.parametrize(
        "fga_license, uri, expected",
        [
            ("enterprise", MgmtV1.fga_check, "enterprise"),
            ("enterprise", MgmtV1.authz_schema_delete, "enterprise"),
            ("enterprise", MgmtV1.user_create_path, None),
            (None, MgmtV1.fga_check, None),
        ],
    )
    def test_fga_license_header(self, fga_license, uri, expected):
        client = DescopeClient(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")
        client._mgmt_http_client.fga_license_type = fga_license
        with mock.patch("httpx.post", return_value=make_response()) as mock_post:
            client._mgmt_http_client.post(uri, body={})
        assert mock_post.call_args.kwargs["headers"].get("x-descope-fga-license") == expected


# Parametrized async-style tests for management API behavior
@pytest.mark.asyncio
class TestLicense:
    async def test_get_failure(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")
        with client.mock_mgmt_get(make_response(status=400)):
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.license.get())

    async def test_get_success(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")
        with client.mock_mgmt_get(make_response({"rateLimitTier": "tier4"})) as mock_get:
            resp = await client.invoke(client.mgmt.license.get())
            assert resp == {"rateLimitTier": "tier4"}

            assert_http_called(
                mock_get,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.license_get_path}",
                headers=mock.ANY,
                params=None,
                follow_redirects=True,
            )
