import pytest

from descope import AuthException, SCIMKeyRevokeMode
from descope.management.common import MgmtV1
from tests.common import DEFAULT_BASE_URL, default_headers
from tests.conftest import PROJECT_ID, assert_http_called, make_response
from tests.testutils import PUBLIC_KEY_DICT

MGMT_HEADERS = {
    **default_headers,
    "Authorization": f"Bearer {PROJECT_ID}:key",
    "x-descope-project-id": PROJECT_ID,
}

KEY_RESPONSE = {
    "cleartext": f"{PROJECT_ID}:secret",
    "key": {"id": "k2"},
    "scimUrl": "https://api.descope.com/scim/v2",
    "revokedKeyIds": ["k1"],
}


def assert_post(client, mock_post, path, json):
    assert_http_called(
        mock_post,
        client.mode,
        f"{DEFAULT_BASE_URL}{path}",
        headers=MGMT_HEADERS,
        params=None,
        json=json,
        follow_redirects=False,
    )


class TestSCIMKey:
    async def test_create(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response(status=500)):
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.scim_key.create("t1"))

        with client.mock_mgmt_post(make_response(KEY_RESPONSE)) as mock_post:
            resp = await client.invoke(
                client.mgmt.scim_key.create(
                    "t1",
                    sso_id="sso1",
                    name="okta",
                    description="desc",
                    expire_time=0,
                    permitted_ips=["10.0.0.0/8"],
                )
            )
            assert resp == KEY_RESPONSE
            assert_post(
                client,
                mock_post,
                MgmtV1.scim_key_create_path,
                {
                    "tenantId": "t1",
                    "ssoId": "sso1",
                    "name": "okta",
                    "description": "desc",
                    "expireTime": 0,
                    "permittedIps": ["10.0.0.0/8"],
                },
            )

    async def test_create_minimal(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response(KEY_RESPONSE)) as mock_post:
            await client.invoke(client.mgmt.scim_key.create("t1"))
            assert_post(client, mock_post, MgmtV1.scim_key_create_path, {"tenantId": "t1"})

    async def test_rotate_inherits_ips_when_none(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response(status=500)):
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.scim_key.rotate("t1"))

        with client.mock_mgmt_post(make_response(KEY_RESPONSE)) as mock_post:
            resp = await client.invoke(client.mgmt.scim_key.rotate("t1", sso_id="sso1"))
            assert resp == KEY_RESPONSE
            assert_post(
                client,
                mock_post,
                MgmtV1.scim_key_rotate_path,
                {"tenantId": "t1", "ssoId": "sso1", "revokeMode": 0},
            )

    async def test_rotate_clears_ips_with_empty_list(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response(KEY_RESPONSE)) as mock_post:
            await client.invoke(
                client.mgmt.scim_key.rotate(
                    "t1",
                    permitted_ips=[],
                    revoke_mode=SCIMKeyRevokeMode.DEACTIVATE,
                )
            )
            assert_post(
                client,
                mock_post,
                MgmtV1.scim_key_rotate_path,
                {"tenantId": "t1", "permittedIps": [], "revokeMode": 1},
            )

    async def test_rotate_all_fields(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response(KEY_RESPONSE)) as mock_post:
            await client.invoke(
                client.mgmt.scim_key.rotate(
                    "t1",
                    sso_id="sso1",
                    name="okta",
                    description="desc",
                    expire_time=2000000000,
                    permitted_ips=["1.2.3.4"],
                )
            )
            assert_post(
                client,
                mock_post,
                MgmtV1.scim_key_rotate_path,
                {
                    "tenantId": "t1",
                    "ssoId": "sso1",
                    "name": "okta",
                    "description": "desc",
                    "expireTime": 2000000000,
                    "permittedIps": ["1.2.3.4"],
                    "revokeMode": 0,
                },
            )

    async def test_update_keeps_omitted_fields(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response(status=500)):
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.scim_key.update("t1", "k1"))

        with client.mock_mgmt_post(make_response({"key": {"id": "k1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.scim_key.update("t1", "k1", permitted_ips=["1.2.3.4"]))
            assert resp == {"key": {"id": "k1"}}
            assert_post(
                client,
                mock_post,
                MgmtV1.scim_key_update_path,
                {"tenantId": "t1", "keyId": "k1", "permittedIps": ["1.2.3.4"]},
            )

    async def test_update_sends_zero_expiry_and_empty_ips(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response({"key": {"id": "k1"}})) as mock_post:
            await client.invoke(client.mgmt.scim_key.update("t1", "k1", sso_id="sso1", expire_time=0, permitted_ips=[]))
            assert_post(
                client,
                mock_post,
                MgmtV1.scim_key_update_path,
                {"tenantId": "t1", "ssoId": "sso1", "keyId": "k1", "expireTime": 0, "permittedIps": []},
            )

    async def test_revoke(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response(status=500)):
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.scim_key.revoke("t1"))

        with client.mock_mgmt_post(make_response({"revokedKeyIds": ["k1"]})) as mock_post:
            resp = await client.invoke(client.mgmt.scim_key.revoke("t1"))
            assert resp == {"revokedKeyIds": ["k1"]}
            assert_post(client, mock_post, MgmtV1.scim_key_revoke_path, {"tenantId": "t1", "revokeMode": 0})

        with client.mock_mgmt_post(make_response({"revokedKeyIds": ["k1"]})) as mock_post:
            await client.invoke(
                client.mgmt.scim_key.revoke("t1", sso_id="sso1", revoke_mode=SCIMKeyRevokeMode.DEACTIVATE)
            )
            assert_post(
                client,
                mock_post,
                MgmtV1.scim_key_revoke_path,
                {"tenantId": "t1", "ssoId": "sso1", "revokeMode": 1},
            )

    async def test_activate(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response(status=500)):
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.scim_key.activate("t1", ["k1"]))

        with client.mock_mgmt_post(make_response({"activatedKeyIds": ["k1"]})) as mock_post:
            resp = await client.invoke(client.mgmt.scim_key.activate("t1", ["k1", "k2"], sso_id="sso1"))
            assert resp == {"activatedKeyIds": ["k1"]}
            assert_post(
                client,
                mock_post,
                MgmtV1.scim_key_activate_path,
                {"tenantId": "t1", "ssoId": "sso1", "keyIds": ["k1", "k2"]},
            )

    async def test_load(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")
        load_response = {"keys": [{"key": {"id": "k1"}, "ssoId": "sso1"}]}

        with client.mock_mgmt_get(make_response(status=500)):
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.scim_key.load("t1"))

        for sso_id, params in [
            ("sso1", {"tenantId": "t1", "ssoId": "sso1"}),
            (None, {"tenantId": "t1"}),
        ]:
            with client.mock_mgmt_get(make_response(load_response)) as mock_get:
                resp = await client.invoke(client.mgmt.scim_key.load("t1", sso_id=sso_id))
                assert resp == load_response
                assert_http_called(
                    mock_get,
                    client.mode,
                    f"{DEFAULT_BASE_URL}{MgmtV1.scim_key_load_path}",
                    headers=MGMT_HEADERS,
                    params=params,
                    follow_redirects=True,
                )

    async def test_requires_management_key(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False)

        with pytest.raises(AuthException):
            client.mgmt.scim_key
