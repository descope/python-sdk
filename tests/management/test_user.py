from datetime import datetime, timedelta, timezone

import pytest

from descope import AssociatedFamily, AssociatedTenant, AuthException, CustomAttribute
from descope.common import DeliveryMethod, LoginOptions
from descope.management.common import MgmtV1, Sort
from descope.management.user import LogoutSessionRange, UserObj
from descope.management.user_pwd import (
    UserPassword,
    UserPasswordBcrypt,
    UserPasswordDjango,
    UserPasswordFirebase,
    UserPasswordPbkdf2,
)
from tests.common import DEFAULT_BASE_URL, default_headers
from tests.conftest import PROJECT_ID, assert_http_called, make_response
from tests.testutils import PUBLIC_KEY_DICT


class TestUser:
    async def test_create(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.create("valid-id"))

        with pytest.raises(AuthException) as exc_info:
            await client.invoke(client.mgmt.user.create("valid-id", status="invalid_status"))
        assert "Invalid status value: invalid_status" in str(exc_info.value)

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.create(
                    login_id="name@mail.com",
                    email="name@mail.com",
                    display_name="Name",
                    user_tenants=[
                        AssociatedTenant("tenant1"),
                        AssociatedTenant("tenant2", ["role1", "role2"]),
                    ],
                    picture="https://test.com",
                    custom_attributes={"ak": "av"},
                    additional_login_ids=["id-1", "id-2"],
                    sso_app_ids=["app1", "app2"],
                    status="disabled",
                )
            )
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_create_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "name@mail.com",
                    "email": "name@mail.com",
                    "phone": None,
                    "displayName": "Name",
                    "roleNames": [],
                    "userTenants": [
                        {"tenantId": "tenant1", "roleNames": []},
                        {"tenantId": "tenant2", "roleNames": ["role1", "role2"]},
                    ],
                    "test": False,
                    "picture": "https://test.com",
                    "customAttributes": {"ak": "av"},
                    "invite": False,
                    "additionalLoginIds": ["id-1", "id-2"],
                    "ssoAppIDs": ["app1", "app2"],
                    "status": "disabled",
                },
                follow_redirects=False,
            )

    async def test_create_with_verified_parameters(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test success flow with verified email and phone
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.create(
                    login_id="name@mail.com",
                    email="name@mail.com",
                    display_name="Name",
                    user_tenants=[
                        AssociatedTenant("tenant1"),
                        AssociatedTenant("tenant2", ["role1", "role2"]),
                    ],
                    picture="https://test.com",
                    custom_attributes={"ak": "av"},
                    verified_email=True,
                    verified_phone=False,
                )
            )
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_create_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "name@mail.com",
                    "email": "name@mail.com",
                    "phone": None,
                    "displayName": "Name",
                    "roleNames": [],
                    "userTenants": [
                        {"tenantId": "tenant1", "roleNames": []},
                        {"tenantId": "tenant2", "roleNames": ["role1", "role2"]},
                    ],
                    "test": False,
                    "picture": "https://test.com",
                    "customAttributes": {"ak": "av"},
                    "invite": False,
                    "verifiedEmail": True,
                    "verifiedPhone": False,
                    "additionalLoginIds": None,
                    "ssoAppIDs": None,
                },
                follow_redirects=False,
            )

    async def test_create_test_user(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.create("valid-id"))

        with pytest.raises(AuthException) as exc_info:
            await client.invoke(client.mgmt.user.create_test_user("valid-id", status="invalid_status"))
        assert "Invalid status value: invalid_status" in str(exc_info.value)

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.create_test_user(
                    login_id="name@mail.com",
                    email="name@mail.com",
                    display_name="Name",
                    user_tenants=[
                        AssociatedTenant("tenant1"),
                        AssociatedTenant("tenant2", ["role1", "role2"]),
                    ],
                    custom_attributes={"ak": "av"},
                    status="disabled",
                )
            )
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.test_user_create_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "name@mail.com",
                    "email": "name@mail.com",
                    "phone": None,
                    "displayName": "Name",
                    "roleNames": [],
                    "userTenants": [
                        {"tenantId": "tenant1", "roleNames": []},
                        {"tenantId": "tenant2", "roleNames": ["role1", "role2"]},
                    ],
                    "test": True,
                    "picture": None,
                    "customAttributes": {"ak": "av"},
                    "invite": False,
                    "additionalLoginIds": None,
                    "ssoAppIDs": None,
                    "status": "disabled",
                },
                follow_redirects=False,
            )

    async def test_invite(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.invite("valid-id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.invite(
                    login_id="name@mail.com",
                    email="name@mail.com",
                    display_name="Name",
                    user_tenants=[
                        AssociatedTenant("tenant1"),
                        AssociatedTenant("tenant2", ["role1", "role2"]),
                    ],
                    custom_attributes={"ak": "av"},
                    invite_url="invite.me",
                    send_sms=True,
                    sso_app_ids=["app1", "app2"],
                    template_id="tid",
                    locale="en",
                )
            )
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_create_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "name@mail.com",
                    "email": "name@mail.com",
                    "phone": None,
                    "displayName": "Name",
                    "roleNames": [],
                    "userTenants": [
                        {"tenantId": "tenant1", "roleNames": []},
                        {"tenantId": "tenant2", "roleNames": ["role1", "role2"]},
                    ],
                    "test": False,
                    "picture": None,
                    "customAttributes": {"ak": "av"},
                    "invite": True,
                    "inviteUrl": "invite.me",
                    "sendSMS": True,
                    "additionalLoginIds": None,
                    "ssoAppIDs": ["app1", "app2"],
                    "templateId": "tid",
                    "locale": "en",
                },
                follow_redirects=False,
            )

    async def test_invite_batch(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.invite_batch([]))

        # Test success flow
        with client.mock_mgmt_post(make_response({"users": [{"id": "u1"}]})) as mock_post:
            user = UserObj(
                login_id="name@mail.com",
                email="name@mail.com",
                display_name="Name",
                user_tenants=[
                    AssociatedTenant("tenant1"),
                    AssociatedTenant("tenant2", ["role1", "role2"]),
                ],
                custom_attributes={"ak": "av"},
                sso_app_ids=["app1", "app2"],
                password=UserPassword(
                    hashed=UserPasswordFirebase(
                        hash="h",
                        salt="s",
                        salt_separator="sp",
                        signer_key="sk",
                        memory=14,
                        rounds=8,
                    ),
                ),
                seed="aaa",
                status="invited",
            )
            resp = await client.invoke(
                client.mgmt.user.invite_batch(
                    users=[user],
                    invite_url="invite.me",
                    send_sms=True,
                    locale="en",
                    template_options={"k1": "v1"},
                    template_id="tmpl-1",
                )
            )
            users = resp["users"]
            assert users[0]["id"] == "u1"

            expected_users = {
                "users": [
                    {
                        "loginId": "name@mail.com",
                        "email": "name@mail.com",
                        "phone": None,
                        "displayName": "Name",
                        "roleNames": [],
                        "userTenants": [
                            {"tenantId": "tenant1", "roleNames": []},
                            {
                                "tenantId": "tenant2",
                                "roleNames": ["role1", "role2"],
                            },
                        ],
                        "test": False,
                        "picture": None,
                        "customAttributes": {"ak": "av"},
                        "additionalLoginIds": None,
                        "ssoAppIDs": ["app1", "app2"],
                        "hashedPassword": {
                            "firebase": {
                                "hash": "h",
                                "salt": "s",
                                "saltSeparator": "sp",
                                "signerKey": "sk",
                                "memory": 14,
                                "rounds": 8,
                            }
                        },
                        "seed": "aaa",
                        "status": "invited",
                    },
                ],
                "invite": True,
                "inviteUrl": "invite.me",
                "sendSMS": True,
                "templateOptions": {"k1": "v1"},
                "templateId": "tmpl-1",
                "locale": "en",
            }
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_create_batch_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json=expected_users,
                follow_redirects=False,
            )

            bcrypt = UserPasswordBcrypt(hash="h")
            assert bcrypt.to_dict() == {"bcrypt": {"hash": "h"}}

            pbkdf2 = UserPasswordPbkdf2(hash="h", salt="s", iterations=14, variant="sha256")
            assert pbkdf2.to_dict() == {
                "pbkdf2": {
                    "hash": "h",
                    "salt": "s",
                    "iterations": 14,
                    "type": "sha256",
                }
            }

            django = UserPasswordDjango(hash="h")
            assert django.to_dict() == {"django": {"hash": "h"}}

            user.password = UserPassword(cleartext="clear")
            resp = await client.invoke(
                client.mgmt.user.invite_batch(
                    users=[user],
                    invite_url="invite.me",
                    send_sms=True,
                    locale="en",
                )
            )

            del expected_users["templateOptions"]
            del expected_users["templateId"]
            del expected_users["users"][0]["hashedPassword"]
            expected_users["users"][0]["password"] = "clear"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_create_batch_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json=expected_users,
                follow_redirects=False,
            )

            user.password = None
            resp = await client.invoke(
                client.mgmt.user.invite_batch(
                    users=[user],
                    invite_url="invite.me",
                    send_sms=True,
                    locale="en",
                )
            )

            del expected_users["users"][0]["password"]
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_create_batch_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json=expected_users,
                follow_redirects=False,
            )

    async def test_update(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.update("valid-id", "email@something.com"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.update(
                    "id",
                    display_name="new-name",
                    role_names=["domain.com"],
                    picture="https://test.com",
                    custom_attributes={"ak": "av"},
                    sso_app_ids=["app1", "app2"],
                )
            )
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_update_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "id",
                    "email": None,
                    "phone": None,
                    "displayName": "new-name",
                    "roleNames": ["domain.com"],
                    "userTenants": [],
                    "familyAssociations": [],
                    "test": False,
                    "picture": "https://test.com",
                    "customAttributes": {"ak": "av"},
                    "additionalLoginIds": None,
                    "ssoAppIDs": ["app1", "app2"],
                },
                follow_redirects=False,
            )

        # Test success flow with verified flags
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.update("id", verified_email=True, verified_phone=False))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_update_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "id",
                    "email": None,
                    "phone": None,
                    "displayName": None,
                    "roleNames": [],
                    "userTenants": [],
                    "familyAssociations": [],
                    "test": False,
                    "picture": None,
                    "customAttributes": None,
                    "verifiedEmail": True,
                    "verifiedPhone": False,
                    "additionalLoginIds": None,
                    "ssoAppIDs": None,
                },
                follow_redirects=False,
            )

    async def test_patch(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_patch(make_response(status=500)) as mock_patch:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.patch("valid-id", "email@something.com"))

        # Test success flow with some params set
        with client.mock_mgmt_patch(make_response({"user": {"id": "u1"}})) as mock_patch:
            resp = await client.invoke(
                client.mgmt.user.patch(
                    "id",
                    display_name="new-name",
                    email=None,
                    phone=None,
                    given_name=None,
                    role_names=["domain.com"],
                    user_tenants=None,
                    picture="https://test.com",
                    custom_attributes={"ak": "av"},
                    sso_app_ids=["app1", "app2"],
                )
            )
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_patch,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_patch_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "id",
                    "displayName": "new-name",
                    "roleNames": ["domain.com"],
                    "picture": "https://test.com",
                    "customAttributes": {"ak": "av"},
                    "ssoAppIds": ["app1", "app2"],
                },
                follow_redirects=False,
            )

        # Test success flow with other params
        with client.mock_mgmt_patch(make_response({"user": {"id": "u1"}})) as mock_patch:
            resp = await client.invoke(
                client.mgmt.user.patch(
                    "id",
                    email="a@test.com",
                    phone="+123456789",
                    given_name="given",
                    middle_name="middle",
                    family_name="family",
                    role_names=None,
                    user_tenants=[
                        AssociatedTenant("tenant1"),
                        AssociatedTenant("tenant2", ["role1", "role2"]),
                    ],
                    custom_attributes=None,
                    verified_email=True,
                    verified_phone=False,
                )
            )
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_patch,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_patch_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "id",
                    "email": "a@test.com",
                    "phone": "+123456789",
                    "givenName": "given",
                    "middleName": "middle",
                    "familyName": "family",
                    "verifiedEmail": True,
                    "verifiedPhone": False,
                    "userTenants": [
                        {"tenantId": "tenant1", "roleNames": []},
                        {"tenantId": "tenant2", "roleNames": ["role1", "role2"]},
                    ],
                },
                follow_redirects=False,
            )

    async def test_patch_with_status(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test invalid status value
        with pytest.raises(AuthException) as exc_info:
            await client.invoke(client.mgmt.user.patch("valid-id", status="invalid_status"))

        assert exc_info.value.status_code == 400
        assert "Invalid status value: invalid_status" in str(exc_info.value)

        # Test valid status values
        valid_statuses = ["enabled", "disabled", "invited"]

        for status in valid_statuses:
            with client.mock_mgmt_patch(make_response({"user": {"id": "u1"}})) as mock_patch:
                resp = await client.invoke(client.mgmt.user.patch("id", status=status))
                user = resp["user"]
                assert user["id"] == "u1"

                assert_http_called(
                    mock_patch,
                    client.mode,
                    f"{DEFAULT_BASE_URL}{MgmtV1.user_patch_path}",
                    headers={
                        **default_headers,
                        "Authorization": f"Bearer {PROJECT_ID}:key",
                        "x-descope-project-id": PROJECT_ID,
                    },
                    params=None,
                    json={
                        "loginId": "id",
                        "status": status,
                    },
                    follow_redirects=False,
                )

        # Test that status is not included when None
        with client.mock_mgmt_patch(make_response({"user": {"id": "u1"}})) as mock_patch:
            resp = await client.invoke(client.mgmt.user.patch("id", display_name="test", status=None))
            user = resp["user"]
            assert user["id"] == "u1"

            # Verify that status is not in the JSON payload
            call_args = mock_patch.call_args
            json_payload = call_args[1]["json"]
            assert "status" not in json_payload
            assert json_payload["displayName"] == "test"

    async def test_patch_batch(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test invalid status value in batch
        users_with_invalid_status = [
            UserObj(login_id="user1", status="invalid_status"),
            UserObj(login_id="user2", status="enabled"),
        ]

        with pytest.raises(AuthException) as exc_info:
            await client.invoke(client.mgmt.user.patch_batch(users_with_invalid_status))

        assert exc_info.value.status_code == 400
        assert "Invalid status value: invalid_status for user user1" in str(exc_info.value)

        # Test successful batch patch
        users = [
            UserObj(login_id="user1", email="user1@test.com", status="enabled"),
            UserObj(login_id="user2", display_name="User Two", status="disabled"),
            UserObj(login_id="user3", phone="+123456789", status="invited"),
        ]

        with client.mock_mgmt_patch(
            make_response({"patchedUsers": [{"id": "u1"}, {"id": "u2"}, {"id": "u3"}], "failedUsers": []})
        ) as mock_patch:
            resp = await client.invoke(client.mgmt.user.patch_batch(users))

            assert len(resp["patchedUsers"]) == 3
            assert len(resp["failedUsers"]) == 0

            assert_http_called(
                mock_patch,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_patch_batch_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "users": [
                        {
                            "loginId": "user1",
                            "email": "user1@test.com",
                            "status": "enabled",
                        },
                        {
                            "loginId": "user2",
                            "displayName": "User Two",
                            "status": "disabled",
                        },
                        {
                            "loginId": "user3",
                            "phone": "+123456789",
                            "status": "invited",
                        },
                    ]
                },
                follow_redirects=False,
            )

        # Test batch with mixed success/failure response
        with client.mock_mgmt_patch(
            make_response(
                {
                    "patchedUsers": [{"id": "u1"}],
                    "failedUsers": [{"failure": "User not found", "user": {"loginId": "user2"}}],
                }
            )
        ) as mock_patch:
            resp = await client.invoke(
                client.mgmt.user.patch_batch([UserObj(login_id="user1"), UserObj(login_id="user2")])
            )

            assert len(resp["patchedUsers"]) == 1
            assert len(resp["failedUsers"]) == 1
            assert resp["failedUsers"][0]["failure"] == "User not found"

        # Test failed batch operation
        with client.mock_mgmt_patch(make_response(status=500)) as mock_patch:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.patch_batch([UserObj(login_id="user1")]))

        # Test with test users flag
        with client.mock_mgmt_patch(make_response({"patchedUsers": [{"id": "u1"}], "failedUsers": []})) as mock_patch:
            await client.invoke(client.mgmt.user.patch_batch([UserObj(login_id="test_user1")], test=True))

            call_args = mock_patch.call_args
            json_payload = call_args[1]["json"]
            assert json_payload["users"][0]["test"]

    async def test_delete(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.delete("valid-id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            assert await client.invoke(client.mgmt.user.delete("u1")) is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_delete_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "u1",
                },
                follow_redirects=False,
            )

    async def test_delete_by_user_id(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.delete_by_user_id("valid-id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            assert await client.invoke(client.mgmt.user.delete_by_user_id("u1")) is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_delete_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "userId": "u1",
                },
                follow_redirects=False,
            )

    async def test_logout(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.logout_user("valid-id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            assert await client.invoke(client.mgmt.user.logout_user("u1")) is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_logout_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "u1",
                },
                follow_redirects=False,
            )

    async def test_logout_by_user_id(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.logout_user_by_user_id("valid-id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            assert await client.invoke(client.mgmt.user.logout_user_by_user_id("u1")) is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_logout_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "userId": "u1",
                },
                follow_redirects=False,
            )

    async def test_logout_sessions_created_between(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")
        before = datetime(2026, 11, 1, 12, 0, 0, tzinfo=timezone.utc)

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.logout_sessions_created_between(before))

        # Both before and after omitted, or naive datetimes, are rejected before any request
        naive = datetime(2026, 10, 1, 0, 0, 0)
        for kwargs in [
            {},
            {"before": None, "after": None},
            {"before": naive},
            {"before": before, "after": naive},
            {"after": naive},
        ]:
            with client.mock_mgmt_post(make_response({})) as mock_post:
                with pytest.raises(AuthException) as exc_info:
                    await client.invoke(client.mgmt.user.logout_sessions_created_between(**kwargs))
                assert exc_info.value.status_code == 400
                mock_post.assert_not_called()

        with client.mock_mgmt_post(make_response({})):
            with pytest.raises(AuthException, match="must be timezone-aware"):
                await client.invoke(client.mgmt.user.logout_sessions_created_between(after=naive))

        # Test success flow, open-ended range omits after from the body
        with client.mock_mgmt_post(
            make_response(
                {
                    "id": "r1",
                    "after": "1970-01-01T00:00:00Z",
                    "before": "2026-11-01T12:00:00Z",
                    "sessionTypes": [],
                }
            )
        ) as mock_post:
            res = await client.invoke(client.mgmt.user.logout_sessions_created_between(before))
            assert isinstance(res, LogoutSessionRange)
            assert res.id == "r1"
            assert res.after == datetime(1970, 1, 1, tzinfo=timezone.utc)
            assert res.before == before
            assert res.before.tzinfo is not None
            assert res.session_types == []
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_logout_sessions_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "sessionsCreatedBefore": "2026-11-01T12:00:00Z",
                },
                follow_redirects=False,
            )

        # Test success flow with only after, before is omitted from the body
        with client.mock_mgmt_post(
            make_response(
                {
                    "id": "r3",
                    "after": "2026-10-01T00:00:00Z",
                    "before": "2026-11-01T12:00:00Z",
                }
            )
        ) as mock_post:
            res = await client.invoke(
                client.mgmt.user.logout_sessions_created_between(
                    after=datetime(2026, 10, 1, 0, 0, 0, tzinfo=timezone.utc),
                )
            )
            assert res.id == "r3"
            assert res.before == before
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_logout_sessions_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "sessionsCreatedAfter": "2026-10-01T00:00:00Z",
                },
                follow_redirects=False,
            )

        # Test success flow with after, session types and aware non-UTC datetimes
        plus_two = timezone(timedelta(hours=2))
        with client.mock_mgmt_post(
            make_response(
                {
                    "id": "r2",
                    "after": "2026-10-01T00:00:00.123456789Z",
                    "before": "2026-11-01T10:00:00Z",
                    "sessionTypes": ["web"],
                }
            )
        ) as mock_post:
            res = await client.invoke(
                client.mgmt.user.logout_sessions_created_between(
                    before=datetime(2026, 11, 1, 12, 0, 0, tzinfo=plus_two),
                    after=datetime(2026, 10, 1, 0, 0, 0, tzinfo=timezone.utc),
                    session_types=["web"],
                )
            )
            assert res.id == "r2"
            assert res.after == datetime(2026, 10, 1, 0, 0, 0, 123456, tzinfo=timezone.utc)
            assert res.before == datetime(2026, 11, 1, 10, 0, 0, tzinfo=timezone.utc)
            assert res.session_types == ["web"]
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_logout_sessions_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "sessionsCreatedBefore": "2026-11-01T10:00:00Z",
                    "sessionsCreatedAfter": "2026-10-01T00:00:00Z",
                    "sessionTypes": ["web"],
                },
                follow_redirects=False,
            )

    async def test_list_logout_session_ranges(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.list_logout_session_ranges())

        # Test success flow
        with client.mock_mgmt_post(
            make_response(
                {
                    "ranges": [
                        {
                            "id": "r1",
                            "after": "1970-01-01T00:00:00Z",
                            "before": "2026-11-01T12:00:00Z",
                            "sessionTypes": [],
                        },
                        {
                            "id": "r2",
                            "after": "2026-10-01T00:00:00Z",
                            "before": "2026-11-01T12:00:00Z",
                            "sessionTypes": ["web", "mobile"],
                        },
                    ]
                }
            )
        ) as mock_post:
            res = await client.invoke(client.mgmt.user.list_logout_session_ranges())
            assert [r.id for r in res] == ["r1", "r2"]
            assert res[0].after == datetime(1970, 1, 1, tzinfo=timezone.utc)
            assert res[1].after == datetime(2026, 10, 1, tzinfo=timezone.utc)
            assert res[1].before == datetime(2026, 11, 1, 12, 0, 0, tzinfo=timezone.utc)
            assert res[1].session_types == ["web", "mobile"]
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_logout_sessions_list_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={},
                follow_redirects=False,
            )

        # Test empty response
        with client.mock_mgmt_post(make_response({})):
            assert await client.invoke(client.mgmt.user.list_logout_session_ranges()) == []

    async def test_delete_logout_session_range(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows, unknown id
        with client.mock_mgmt_post(make_response(status=404)) as mock_post:
            with pytest.raises(AuthException) as exc:
                await client.invoke(client.mgmt.user.delete_logout_session_range("unknown"))
            assert exc.value.status_code == 404

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            assert await client.invoke(client.mgmt.user.delete_logout_session_range("r1")) is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_logout_sessions_delete_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={"id": "r1"},
                follow_redirects=False,
            )

    async def test_delete_all_test_users(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_delete(make_response(status=500)) as mock_delete:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.delete_all_test_users())

        # Test success flow
        with client.mock_mgmt_delete(make_response({})) as mock_delete:
            assert await client.invoke(client.mgmt.user.delete_all_test_users()) is None
            assert_http_called(
                mock_delete,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_delete_all_test_users_path}",
                params=None,
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                follow_redirects=False,
            )

    async def test_load(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_get(make_response(status=500)) as mock_get:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.load("valid-id"))

        # Test success flow
        with client.mock_mgmt_get(make_response({"user": {"id": "u1"}})) as mock_get:
            resp = await client.invoke(client.mgmt.user.load("valid-id"))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_get,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_load_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params={"loginId": "valid-id"},
                follow_redirects=True,
            )

    async def test_load_by_user_id(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_get(make_response(status=500)) as mock_get:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.load_by_user_id("user-id"))

        # Test success flow
        with client.mock_mgmt_get(make_response({"user": {"id": "u1"}})) as mock_get:
            resp = await client.invoke(client.mgmt.user.load_by_user_id("user-id"))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_get,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_load_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params={"userId": "user-id"},
                follow_redirects=True,
            )

    async def test_load_users(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.load_users([""]))

        with client.mock_mgmt_post(make_response({})) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.load_users(None, False))

        # Test success flow
        with client.mock_mgmt_post(make_response({"users": [{"id": "u1"}, {"id": "u2"}]})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.load_users(
                    ["uid"],
                    include_invalid_users=True,
                )
            )
            users = resp["users"]
            assert len(users) == 2
            assert users[0]["id"] == "u1"
            assert users[1]["id"] == "u2"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.users_load_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "userIds": ["uid"],
                    "includeInvalidUsers": True,
                },
                follow_redirects=False,
            )

    async def test_search_all(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.search_all(["t1, t2"], ["r1", "r2"]))

        with client.mock_mgmt_post(make_response({})) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.search_all([], [], -1, 0))

            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.search_all([], [], 0, -1))

        # Test success flow
        with client.mock_mgmt_post(make_response({"users": [{"id": "u1"}, {"id": "u2"}]})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.search_all(
                    ["t1, t2"],
                    ["r1", "r2"],
                    with_test_user=True,
                    sso_app_ids=["app1"],
                    login_ids=["l1"],
                )
            )
            users = resp["users"]
            assert len(users) == 2
            assert users[0]["id"] == "u1"
            assert users[1]["id"] == "u2"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.users_search_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantIds": ["t1, t2"],
                    "roleNames": ["r1", "r2"],
                    "limit": 0,
                    "page": 0,
                    "testUsersOnly": False,
                    "withTestUser": True,
                    "ssoAppIds": ["app1"],
                    "loginIds": ["l1"],
                },
                follow_redirects=False,
            )

        # Test success flow with lock reason filters
        with client.mock_mgmt_post(
            make_response({"users": [{"id": "u1", "lockReason": "password", "tempLockExpiration": 1791105360}]})
        ) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.search_all(
                    ["t1"],
                    ["r1"],
                    lock_reasons=["password", "totp"],
                    temp_lock_reasons=["recovery_codes"],
                    status_tenant_id="t1",
                )
            )
            users = resp["users"]
            assert users[0]["lockReason"] == "password"
            assert users[0]["tempLockExpiration"] == 1791105360
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.users_search_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantIds": ["t1"],
                    "roleNames": ["r1"],
                    "limit": 0,
                    "page": 0,
                    "testUsersOnly": False,
                    "withTestUser": False,
                    "lockReasons": ["password", "totp"],
                    "tempLockReasons": ["recovery_codes"],
                    "statusTenantId": "t1",
                },
                follow_redirects=False,
            )

        # Test success flow with scim_only filter
        with client.mock_mgmt_post(make_response({"users": [{"id": "u1"}]})) as mock_post:
            resp = await client.invoke(client.mgmt.user.search_all(scim_only=True))
            assert resp["users"][0]["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.users_search_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantIds": [],
                    "roleNames": [],
                    "limit": 0,
                    "page": 0,
                    "testUsersOnly": False,
                    "withTestUser": False,
                    "scimOnly": True,
                },
                follow_redirects=False,
            )

        # Test success flow with text and sort
        with client.mock_mgmt_post(make_response({"users": [{"id": "u1"}, {"id": "u2"}]})) as mock_post:
            sort = [Sort(field="kuku", desc=True), Sort(field="bubu")]
            resp = await client.invoke(
                client.mgmt.user.search_all(
                    ["t1, t2"],
                    ["r1", "r2"],
                    with_test_user=True,
                    sso_app_ids=["app1"],
                    text="blue",
                    sort=sort,
                )
            )
            users = resp["users"]
            assert len(users) == 2
            assert users[0]["id"] == "u1"
            assert users[1]["id"] == "u2"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.users_search_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantIds": ["t1, t2"],
                    "roleNames": ["r1", "r2"],
                    "limit": 0,
                    "page": 0,
                    "testUsersOnly": False,
                    "withTestUser": True,
                    "ssoAppIds": ["app1"],
                    "text": "blue",
                    "sort": [
                        {"desc": True, "field": "kuku"},
                        {"desc": False, "field": "bubu"},
                    ],
                },
                follow_redirects=False,
            )

        # Test success flow with custom attributes
        with client.mock_mgmt_post(make_response({"users": [{"id": "u1"}, {"id": "u2"}]})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.search_all(
                    ["t1, t2"],
                    ["r1", "r2"],
                    with_test_user=True,
                    custom_attributes={"ak": "av"},
                    statuses=["invited"],
                    phones=["+111111"],
                    emails=["a@b.com"],
                )
            )
            users = resp["users"]
            assert len(users) == 2
            assert users[0]["id"] == "u1"
            assert users[1]["id"] == "u2"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.users_search_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantIds": ["t1, t2"],
                    "roleNames": ["r1", "r2"],
                    "limit": 0,
                    "page": 0,
                    "testUsersOnly": False,
                    "withTestUser": True,
                    "customAttributes": {"ak": "av"},
                    "statuses": ["invited"],
                    "emails": ["a@b.com"],
                    "phones": ["+111111"],
                },
                follow_redirects=False,
            )

        # Test success flow with time parameters
        with client.mock_mgmt_post(make_response({"users": [{"id": "u1"}, {"id": "u2"}]})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.search_all(
                    from_created_time=100,
                    to_created_time=200,
                    from_modified_time=300,
                    to_modified_time=400,
                    limit=10,
                    page=0,
                )
            )
            users = resp["users"]
            assert len(users) == 2
            assert users[0]["id"] == "u1"
            assert users[1]["id"] == "u2"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.users_search_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantIds": [],
                    "roleNames": [],
                    "limit": 10,
                    "page": 0,
                    "testUsersOnly": False,
                    "withTestUser": False,
                    "fromCreatedTime": 100,
                    "toCreatedTime": 200,
                    "fromModifiedTime": 300,
                    "toModifiedTime": 400,
                },
                follow_redirects=False,
            )

        # Test success flow with tenant_role_ids and tenant_role_names
        with client.mock_mgmt_post(make_response({"users": [{"id": "u1"}, {"id": "u2"}]})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.search_all(
                    tenant_role_ids={"tenant1": {"values": ["roleA", "roleB"], "and": True}},
                    tenant_role_names={"tenant2": {"values": ["admin", "user"], "and": False}},
                )
            )
            users = resp["users"]
            assert len(users) == 2
            assert users[0]["id"] == "u1"
            assert users[1]["id"] == "u2"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.users_search_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantIds": [],
                    "roleNames": [],
                    "limit": 0,
                    "page": 0,
                    "testUsersOnly": False,
                    "withTestUser": False,
                    "tenantRoleIds": {"tenant1": {"values": ["roleA", "roleB"], "and": True}},
                    "tenantRoleNames": {"tenant2": {"values": ["admin", "user"], "and": False}},
                },
                follow_redirects=False,
            )

    async def test_search_all_test_users(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.search_all_test_users(["t1, t2"], ["r1", "r2"]))

        with client.mock_mgmt_post(make_response({})) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.search_all_test_users([], [], -1, 0))

            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.search_all_test_users([], [], 0, -1))

        # Test success flow
        with client.mock_mgmt_post(make_response({"users": [{"id": "u1"}, {"id": "u2"}]})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.search_all_test_users(
                    ["t1, t2"],
                    ["r1", "r2"],
                    sso_app_ids=["app1"],
                    login_ids=["l1"],
                )
            )
            users = resp["users"]
            assert len(users) == 2
            assert users[0]["id"] == "u1"
            assert users[1]["id"] == "u2"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.test_users_search_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantIds": ["t1, t2"],
                    "roleNames": ["r1", "r2"],
                    "limit": 0,
                    "page": 0,
                    "testUsersOnly": True,
                    "withTestUser": True,
                    "ssoAppIds": ["app1"],
                    "loginIds": ["l1"],
                },
                follow_redirects=False,
            )

        # Test success flow with lock reason filters
        with client.mock_mgmt_post(
            make_response({"users": [{"id": "u1", "lockReason": "password", "tempLockExpiration": 1791105360}]})
        ) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.search_all_test_users(
                    ["t1"],
                    ["r1"],
                    lock_reasons=["password", "totp"],
                    temp_lock_reasons=["recovery_codes"],
                    status_tenant_id="t1",
                )
            )
            users = resp["users"]
            assert users[0]["lockReason"] == "password"
            assert users[0]["tempLockExpiration"] == 1791105360
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.test_users_search_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantIds": ["t1"],
                    "roleNames": ["r1"],
                    "limit": 0,
                    "page": 0,
                    "testUsersOnly": True,
                    "withTestUser": True,
                    "lockReasons": ["password", "totp"],
                    "tempLockReasons": ["recovery_codes"],
                    "statusTenantId": "t1",
                },
                follow_redirects=False,
            )

        # Test success flow with text and sort
        with client.mock_mgmt_post(make_response({"users": [{"id": "u1"}, {"id": "u2"}]})) as mock_post:
            sort = [Sort(field="kuku", desc=True), Sort(field="bubu")]
            resp = await client.invoke(
                client.mgmt.user.search_all_test_users(
                    ["t1, t2"],
                    ["r1", "r2"],
                    sso_app_ids=["app1"],
                    text="blue",
                    sort=sort,
                )
            )
            users = resp["users"]
            assert len(users) == 2
            assert users[0]["id"] == "u1"
            assert users[1]["id"] == "u2"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.test_users_search_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantIds": ["t1, t2"],
                    "roleNames": ["r1", "r2"],
                    "limit": 0,
                    "page": 0,
                    "testUsersOnly": True,
                    "withTestUser": True,
                    "ssoAppIds": ["app1"],
                    "text": "blue",
                    "sort": [
                        {"desc": True, "field": "kuku"},
                        {"desc": False, "field": "bubu"},
                    ],
                },
                follow_redirects=False,
            )

        # Test success flow with custom attributes
        with client.mock_mgmt_post(make_response({"users": [{"id": "u1"}, {"id": "u2"}]})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.search_all_test_users(
                    ["t1, t2"],
                    ["r1", "r2"],
                    custom_attributes={"ak": "av"},
                    statuses=["invited"],
                    phones=["+111111"],
                    emails=["a@b.com"],
                )
            )
            users = resp["users"]
            assert len(users) == 2
            assert users[0]["id"] == "u1"
            assert users[1]["id"] == "u2"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.test_users_search_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantIds": ["t1, t2"],
                    "roleNames": ["r1", "r2"],
                    "limit": 0,
                    "page": 0,
                    "testUsersOnly": True,
                    "withTestUser": True,
                    "customAttributes": {"ak": "av"},
                    "statuses": ["invited"],
                    "emails": ["a@b.com"],
                    "phones": ["+111111"],
                },
                follow_redirects=False,
            )

        # Test success flow with time parameters
        with client.mock_mgmt_post(make_response({"users": [{"id": "u1"}]})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.search_all_test_users(
                    from_created_time=100,
                    to_created_time=200,
                    from_modified_time=300,
                    to_modified_time=400,
                    limit=10,
                    page=0,
                )
            )
            users = resp["users"]
            assert len(users) == 1
            assert users[0]["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.test_users_search_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantIds": [],
                    "roleNames": [],
                    "limit": 10,
                    "page": 0,
                    "testUsersOnly": True,
                    "withTestUser": True,
                    "fromCreatedTime": 100,
                    "toCreatedTime": 200,
                    "fromModifiedTime": 300,
                    "toModifiedTime": 400,
                },
                follow_redirects=False,
            )

        # Test success flow with tenant_role_ids and tenant_role_names
        with client.mock_mgmt_post(make_response({"users": [{"id": "u1"}, {"id": "u2"}]})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.search_all_test_users(
                    tenant_role_ids={"tenant1": {"values": ["roleA", "roleB"], "and": True}},
                    tenant_role_names={"tenant2": {"values": ["admin", "user"], "and": False}},
                )
            )
            users = resp["users"]
            assert len(users) == 2
            assert users[0]["id"] == "u1"
            assert users[1]["id"] == "u2"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.test_users_search_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantIds": [],
                    "roleNames": [],
                    "limit": 0,
                    "page": 0,
                    "testUsersOnly": True,
                    "withTestUser": True,
                    "tenantRoleIds": {"tenant1": {"values": ["roleA", "roleB"], "and": True}},
                    "tenantRoleNames": {"tenant2": {"values": ["admin", "user"], "and": False}},
                },
                follow_redirects=False,
            )

    async def test_get_provider_token(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_get(make_response(status=500)) as mock_get:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.get_provider_token("valid-id", "p1"))

        # Test success flow
        with client.mock_mgmt_get(
            make_response(
                {
                    "provider": "p1",
                    "providerUserId": "puid",
                    "accessToken": "access123",
                    "refreshToken": "refresh456",
                    "expiration": "123123123",
                    "scopes": ["s1", "s2"],
                }
            )
        ) as mock_get:
            resp = await client.invoke(client.mgmt.user.get_provider_token("valid-id", "p1", True, True))
            assert resp["provider"] == "p1"
            assert resp["providerUserId"] == "puid"
            assert resp["accessToken"] == "access123"
            assert resp["refreshToken"] == "refresh456"
            assert resp["expiration"] == "123123123"
            assert resp["scopes"] == ["s1", "s2"]
            assert_http_called(
                mock_get,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_get_provider_token}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params={
                    "loginId": "valid-id",
                    "provider": "p1",
                    "withRefreshToken": True,
                    "forceRefresh": True,
                },
                follow_redirects=True,
            )

    async def test_activate(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.activate("valid-id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.activate("valid-id"))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_update_status_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "status": "enabled",
                },
                follow_redirects=False,
            )

    async def test_deactivate(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.deactivate("valid-id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.deactivate("valid-id"))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_update_status_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "status": "disabled",
                },
                follow_redirects=False,
            )

    async def test_update_login_id(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.update_login_id("valid-id", "a@b.c"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "a@b.c"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.update_login_id("valid-id", "a@b.c"))
            user = resp["user"]
            assert user["id"] == "a@b.c"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_update_login_id_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "newLoginId": "a@b.c",
                },
                follow_redirects=False,
            )

    async def test_update_email(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.update_email("valid-id", "a@b.c"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.update_email("valid-id", "a@b.c"))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_update_email_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "email": "a@b.c",
                    "verified": None,
                    "failOnConflict": None,
                },
                follow_redirects=False,
            )

    async def test_update_phone(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.update_phone("valid-id", "+18005551234"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.update_phone("valid-id", "+18005551234", True))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_update_phone_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "phone": "+18005551234",
                    "verified": True,
                    "failOnConflict": None,
                },
                follow_redirects=False,
            )

    async def test_update_display_name(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.update_display_name("valid-id", "foo"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.update_display_name("valid-id", "foo"))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_update_name_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "displayName": "foo",
                },
                follow_redirects=False,
            )

    async def test_update_picture(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.update_picture("valid-id", "foo"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.update_picture("valid-id", "foo"))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_update_picture_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "picture": "foo",
                },
                follow_redirects=False,
            )

    async def test_update_custom_attribute(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.update_custom_attribute("valid-id", "foo", "bar"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.update_custom_attribute("valid-id", "foo", "bar"))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_update_custom_attribute_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                json={
                    "loginId": "valid-id",
                    "attributeKey": "foo",
                    "attributeValue": "bar",
                },
                follow_redirects=False,
                params=None,
            )

    async def test_set_roles(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.set_roles("valid-id", ["foo", "bar"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.set_roles("valid-id", ["foo", "bar"]))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_set_role_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "roleNames": ["foo", "bar"],
                },
                follow_redirects=False,
            )

    async def test_add_roles(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.add_roles("valid-id", ["foo", "bar"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.add_roles("valid-id", ["foo", "bar"]))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_add_role_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "roleNames": ["foo", "bar"],
                },
                follow_redirects=False,
            )

    async def test_remove_roles(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.remove_roles("valid-id", ["foo", "bar"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.remove_roles("valid-id", ["foo", "bar"]))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_remove_role_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "roleNames": ["foo", "bar"],
                },
                follow_redirects=False,
            )

    async def test_add_sso_apps(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.add_sso_apps("valid-id", ["foo", "bar"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.add_sso_apps("valid-id", ["foo", "bar"]))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_add_sso_apps}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "ssoAppIds": ["foo", "bar"],
                },
                follow_redirects=False,
            )

    async def test_set_sso_apps(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.set_sso_apps("valid-id", ["foo", "bar"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.set_sso_apps("valid-id", ["foo", "bar"]))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_set_sso_apps}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "ssoAppIds": ["foo", "bar"],
                },
                follow_redirects=False,
            )

    async def test_remove_sso_apps(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.remove_sso_apps("valid-id", ["foo", "bar"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.remove_sso_apps("valid-id", ["foo", "bar"]))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_remove_sso_apps}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "ssoAppIds": ["foo", "bar"],
                },
                follow_redirects=False,
            )

    async def test_add_tenant(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.add_tenant("valid-id", "tid"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.add_tenant("valid-id", "tid"))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_add_tenant_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "tenantId": "tid",
                },
                follow_redirects=False,
            )

    async def test_remove_tenant(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.remove_tenant("valid-id", "tid"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.remove_tenant("valid-id", "tid"))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_remove_tenant_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "tenantId": "tid",
                },
                follow_redirects=False,
            )

    async def test_set_tenant_roles(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.set_tenant_roles("valid-id", "tid", ["foo", "bar"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.set_tenant_roles("valid-id", "tid", ["foo", "bar"]))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_set_role_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "tenantId": "tid",
                    "roleNames": ["foo", "bar"],
                },
                follow_redirects=False,
            )

    async def test_add_tenant_roles(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.add_tenant_roles("valid-id", "tid", ["foo", "bar"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.add_tenant_roles("valid-id", "tid", ["foo", "bar"]))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_add_role_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "tenantId": "tid",
                    "roleNames": ["foo", "bar"],
                },
                follow_redirects=False,
            )

    async def test_remove_tenant_roles(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.remove_tenant_roles("valid-id", "tid", ["foo", "bar"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.remove_tenant_roles("valid-id", "tid", ["foo", "bar"]))
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_remove_role_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "valid-id",
                    "tenantId": "tid",
                    "roleNames": ["foo", "bar"],
                },
                follow_redirects=False,
            )

    async def test_generate_otp_for_test_user(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.generate_otp_for_test_user("login-id", "email"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"code": "123456", "loginId": "login-id"})) as mock_post:
            login_options = LoginOptions(stepup=True)
            resp = await client.invoke(
                client.mgmt.user.generate_otp_for_test_user(DeliveryMethod.EMAIL, "login-id", login_options)
            )
            assert resp["code"] == "123456"
            assert resp["loginId"] == "login-id"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_generate_otp_for_test_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "login-id",
                    "deliveryMethod": "email",
                    "loginOptions": {
                        "stepup": True,
                        "customClaims": None,
                        "mfa": False,
                    },
                },
                follow_redirects=False,
            )

    async def test_user_set_temporary_password(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.set_temporary_password("login-id", "some-password"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            await client.invoke(
                client.mgmt.user.set_temporary_password(
                    "login-id",
                    "some-password",
                )
            )
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_set_temporary_password_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "login-id",
                    "password": "some-password",
                    "setActive": False,
                },
                follow_redirects=False,
            )

    async def test_user_set_active_password(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.set_active_password("login-id", "some-password"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            await client.invoke(
                client.mgmt.user.set_active_password(
                    "login-id",
                    "some-password",
                )
            )
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_set_active_password_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "login-id",
                    "password": "some-password",
                    "setActive": True,
                },
                follow_redirects=False,
            )

    async def test_user_set_password(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.set_password("login-id", "some-password"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            await client.invoke(
                client.mgmt.user.set_password(
                    "login-id",
                    "some-password",
                )
            )
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_set_password_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "login-id",
                    "password": "some-password",
                },
                follow_redirects=False,
            )

    async def test_user_expire_password(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.expire_password("login-id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            await client.invoke(
                client.mgmt.user.expire_password(
                    "login-id",
                )
            )
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_expire_password_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "login-id",
                },
                follow_redirects=False,
            )

    async def test_user_remove_all_passkeys(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.remove_all_passkeys("login-id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            await client.invoke(
                client.mgmt.user.remove_all_passkeys(
                    "login-id",
                )
            )
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_remove_all_passkeys_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "login-id",
                },
                follow_redirects=False,
            )

    async def test_user_remove_totp_seed(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.remove_totp_seed("login-id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            await client.invoke(
                client.mgmt.user.remove_totp_seed(
                    "login-id",
                )
            )
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_remove_totp_seed_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "login-id",
                },
                follow_redirects=False,
            )

    async def test_user_remove_recovery_codes(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.remove_recovery_codes("login-id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            await client.invoke(
                client.mgmt.user.remove_recovery_codes(
                    "login-id",
                )
            )
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_remove_recovery_codes_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "login-id",
                },
                follow_redirects=False,
            )

    async def test_generate_magic_link_for_test_user(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.generate_magic_link_for_test_user("login-id", "email", "bla"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"link": "some-link", "loginId": "login-id"})) as mock_post:
            login_options = LoginOptions(stepup=True)
            resp = await client.invoke(
                client.mgmt.user.generate_magic_link_for_test_user(
                    DeliveryMethod.EMAIL, "login-id", "bla", login_options
                )
            )
            assert resp["link"] == "some-link"
            assert resp["loginId"] == "login-id"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_generate_magic_link_for_test_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "login-id",
                    "deliveryMethod": "email",
                    "URI": "bla",
                    "loginOptions": {
                        "stepup": True,
                        "customClaims": None,
                        "mfa": False,
                    },
                },
                follow_redirects=False,
            )

    async def test_generate_enchanted_link_for_test_user(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.generate_enchanted_link_for_test_user("login-id", "bla"))

        # Test success flow
        with client.mock_mgmt_post(
            make_response({"link": "some-link", "loginId": "login-id", "pendingRef": "some-ref"})
        ) as mock_post:
            login_options = LoginOptions(stepup=True)
            resp = await client.invoke(
                client.mgmt.user.generate_enchanted_link_for_test_user("login-id", "bla", login_options)
            )
            assert resp["link"] == "some-link"
            assert resp["loginId"] == "login-id"
            assert resp["pendingRef"] == "some-ref"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_generate_enchanted_link_for_test_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "login-id",
                    "URI": "bla",
                    "loginOptions": {
                        "stepup": True,
                        "customClaims": None,
                        "mfa": False,
                    },
                },
                follow_redirects=False,
            )

    async def test_generate_embedded_link(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.generate_embedded_link("login-id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"token": "some-token"})) as mock_post:
            resp = await client.invoke(client.mgmt.user.generate_embedded_link("login-id", {"k1": "v1"}))
            assert resp == "some-token"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_generate_embedded_link_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                json={
                    "loginId": "login-id",
                    "customClaims": {"k1": "v1"},
                    "timeout": 0,
                },
                follow_redirects=False,
                params=None,
            )

    async def test_generate_sign_up_embedded_link(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.generate_sign_up_embedded_link("login-id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"token": "some-token"})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.generate_sign_up_embedded_link("login-id", email_verified=True, phone_verified=True)
            )
            assert resp == "some-token"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_generate_sign_up_embedded_link_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                json={
                    "loginId": "login-id",
                    "phoneVerified": True,
                    "emailVerified": True,
                    "user": {},
                    "loginOptions": {},
                    "timeout": 0,
                },
                follow_redirects=False,
                params=None,
            )

    async def test_history(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.history(["user-id-1", "user-id-2"]))

        # Test success flow
        with client.mock_mgmt_post(
            make_response(
                [
                    {
                        "userId": "kuku",
                        "city": "kefar saba",
                        "country": "Israel",
                        "ip": "1.1.1.1",
                        "loginTime": 32,
                    },
                    {
                        "userId": "nunu",
                        "city": "eilat",
                        "country": "Israele",
                        "ip": "1.1.1.2",
                        "loginTime": 23,
                    },
                ]
            )
        ) as mock_post:
            resp = await client.invoke(client.mgmt.user.history(["user-id-1", "user-id-2"]))
            assert resp == [
                {
                    "userId": "kuku",
                    "city": "kefar saba",
                    "country": "Israel",
                    "ip": "1.1.1.1",
                    "loginTime": 32,
                },
                {
                    "userId": "nunu",
                    "city": "eilat",
                    "country": "Israele",
                    "ip": "1.1.1.2",
                    "loginTime": 23,
                },
            ]
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_history_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                json=["user-id-1", "user-id-2"],
                follow_redirects=False,
                params=None,
            )

    async def test_update_test_user(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.update(
                    "id",
                    display_name="test-user",
                    test=True,
                )
            )
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_update_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "id",
                    "email": None,
                    "phone": None,
                    "displayName": "test-user",
                    "roleNames": [],
                    "userTenants": [],
                    "familyAssociations": [],
                    "test": True,
                    "picture": None,
                    "customAttributes": None,
                    "additionalLoginIds": None,
                    "ssoAppIDs": None,
                },
                follow_redirects=False,
            )

    async def test_patch_test_user(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_patch(make_response({"user": {"id": "u1"}})) as mock_patch:
            resp = await client.invoke(
                client.mgmt.user.patch(
                    "id",
                    display_name="test-user",
                    test=True,
                )
            )
            user = resp["user"]
            assert user["id"] == "u1"
            assert_http_called(
                mock_patch,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_patch_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "id",
                    "displayName": "test-user",
                    "test": True,
                },
                follow_redirects=False,
            )

    async def test_create_custom_attribute(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.create_custom_attribute("attr1", "Attribute 1", "string"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"attributes": [{"name": "attr1"}]})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.create_custom_attribute(
                    "attr1", "Attribute 1", "string", required=True, options=["a", "b"]
                )
            )
            assert resp["attributes"][0]["name"] == "attr1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_create_custom_attribute_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "attributes": [
                        {
                            "name": "attr1",
                            "displayName": "Attribute 1",
                            "type": "string",
                            "required": True,
                            "options": ["a", "b"],
                        }
                    ]
                },
                follow_redirects=False,
            )

    async def test_delete_custom_attribute(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.delete_custom_attribute("attr1"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"attributes": []})) as mock_post:
            resp = await client.invoke(client.mgmt.user.delete_custom_attribute("attr1"))
            assert resp["attributes"] == []
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_delete_custom_attribute_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={"names": ["attr1"]},
                follow_redirects=False,
            )

    async def test_load_custom_attributes(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_get(make_response(status=500)) as mock_get:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.load_custom_attributes())

        # Test success flow
        with client.mock_mgmt_get(make_response({"attributes": [{"name": "attr1"}]})) as mock_get:
            resp = await client.invoke(client.mgmt.user.load_custom_attributes())
            assert resp["attributes"][0]["name"] == "attr1"
            assert_http_called(
                mock_get,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_load_custom_attributes_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params={},
                follow_redirects=True,
            )

    async def test_delete_batch(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.delete_batch(["u1", "u2"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            assert await client.invoke(client.mgmt.user.delete_batch(["u1", "u2"])) is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_delete_batch_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={"userIds": ["u1", "u2"]},
                follow_redirects=False,
            )

    async def test_import_users(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.import_users("auth0", b'{"users":[]}'))

        # Test success flow
        with client.mock_mgmt_post(make_response({"imported": 2, "failed": 0})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.import_users("auth0", b'{"users":[]}', b'{"hashes":[]}', dryrun=True)
            )
            assert resp["imported"] == 2
            assert resp["failed"] == 0
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_import_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "source": "auth0",
                    "users": "eyJ1c2VycyI6W119",
                    "hashes": "eyJoYXNoZXMiOltdfQ==",
                    "dryrun": True,
                },
                follow_redirects=False,
            )

    async def test_delete_passkey(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.delete_passkey("user1", "cred123"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            assert await client.invoke(client.mgmt.user.delete_passkey("user1", "cred123")) is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_delete_passkey_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={"loginId": "user1", "credentialId": "cred123"},
                follow_redirects=False,
            )

    async def test_list_passkeys(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.list_passkeys("user1"))

        # Test success flow
        with client.mock_mgmt_post(make_response({"passkeys": [{"id": "pk1"}]})) as mock_post:
            resp = await client.invoke(client.mgmt.user.list_passkeys("user1"))
            assert resp["passkeys"][0]["id"] == "pk1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_list_passkeys_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={"loginId": "user1"},
                follow_redirects=False,
            )

    async def test_list_last_tenants(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)):
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.list_last_tenants("user1"))

        # Test success flow
        last_tenants = {"lastTenants": [{"appId": "app1", "tenantId": "t1", "modifiedTime": 1700000000}]}
        with client.mock_mgmt_post(make_response(last_tenants)) as mock_post:
            resp = await client.invoke(client.mgmt.user.list_last_tenants("user1"))
            assert resp == last_tenants
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}/v1/mgmt/user/lasttenants/list",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={"loginId": "user1"},
                follow_redirects=False,
            )

    async def test_set_last_tenant(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)):
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.set_last_tenant("user1", "app1", "t1"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            assert await client.invoke(client.mgmt.user.set_last_tenant("user1", "app1", "t1")) is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}/v1/mgmt/user/lasttenant/set",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={"loginId": "user1", "appId": "app1", "tenantId": "t1"},
                follow_redirects=False,
            )

    async def test_delete_last_tenant(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)):
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.delete_last_tenant("user1", "app1"))

        # Test success flow, for a single application and for all applications
        for args, app_id in [(("user1", "app1"), "app1"), (("user1",), "")]:
            with client.mock_mgmt_post(make_response({})) as mock_post:
                assert await client.invoke(client.mgmt.user.delete_last_tenant(*args)) is None
                assert_http_called(
                    mock_post,
                    client.mode,
                    f"{DEFAULT_BASE_URL}/v1/mgmt/user/lasttenant/delete",
                    headers={
                        **default_headers,
                        "Authorization": f"Bearer {PROJECT_ID}:key",
                        "x-descope-project-id": PROJECT_ID,
                    },
                    params=None,
                    json={"loginId": "user1", "appId": app_id},
                    follow_redirects=False,
                )

    async def test_list_trusted_devices(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.list_trusted_devices(["user1", "user2"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({"devices": [{"id": "dev1"}]})) as mock_post:
            resp = await client.invoke(client.mgmt.user.list_trusted_devices(["user1", "user2"]))
            assert resp["devices"][0]["id"] == "dev1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_list_trusted_devices_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={"identifiers": ["user1", "user2"]},
                follow_redirects=False,
            )

    async def test_remove_trusted_device(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.remove_trusted_device("user1", ["dev1", "dev2"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            assert await client.invoke(client.mgmt.user.remove_trusted_device("user1", ["dev1", "dev2"])) is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_remove_trusted_device_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={"identifier": "user1", "deviceIds": ["dev1", "dev2"]},
                follow_redirects=False,
            )

    async def test_update_recovery_email(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.update_recovery_email("user1", "recovery@example.com", True))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.update_recovery_email("user1", "recovery@example.com", True))
            assert resp["user"]["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_update_recovery_email_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "user1",
                    "recoveryEmail": "recovery@example.com",
                    "verified": True,
                },
                follow_redirects=False,
            )

    async def test_update_recovery_phone(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.update_recovery_phone("user1", "+1234567890", True))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.update_recovery_phone("user1", "+1234567890", True))
            assert resp["user"]["id"] == "u1"
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_update_recovery_phone_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "user1",
                    "recoveryPhone": "+1234567890",
                    "verified": True,
                },
                follow_redirects=False,
            )

    async def test_family_associations_on_create_update_patch(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")
        families = [
            AssociatedFamily("f1", ["Family Admin"], {"nickname": "Mom"}),
            AssociatedFamily("f2"),
        ]
        expected = [
            {"familyId": "f1", "roleNames": ["Family Admin"], "familyScopedAttributes": {"nickname": "Mom"}},
            {"familyId": "f2"},
        ]

        def sent(mock_http, path):
            assert mock_http.call_args.args[0] == f"{DEFAULT_BASE_URL}{path}"
            return mock_http.call_args.kwargs["json"]

        # Not sent when omitted
        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            await client.invoke(client.mgmt.user.create("name@example.com"))
            assert "familyAssociations" not in sent(mock_post, MgmtV1.user_create_path)

        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.create("name@example.com", family_associations=families))
            assert resp["user"]["id"] == "u1"
            assert sent(mock_post, MgmtV1.user_create_path)["familyAssociations"] == expected

        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            await client.invoke(client.mgmt.user.create_test_user("name@example.com", family_associations=families))
            assert sent(mock_post, MgmtV1.test_user_create_path)["familyAssociations"] == expected

        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            await client.invoke(client.mgmt.user.invite("name@example.com", family_associations=families))
            body = sent(mock_post, MgmtV1.user_create_path)
            assert body["invite"] is True
            assert body["familyAssociations"] == expected

        with client.mock_mgmt_post(make_response({"user": {"id": "u1"}})) as mock_post:
            await client.invoke(client.mgmt.user.update("name@example.com", family_associations=families))
            assert sent(mock_post, MgmtV1.user_update_path)["familyAssociations"] == expected

        with client.mock_mgmt_patch(make_response({"user": {"id": "u1"}})) as mock_patch:
            await client.invoke(client.mgmt.user.patch("name@example.com", family_associations=families))
            assert sent(mock_patch, MgmtV1.user_patch_path) == {
                "loginId": "name@example.com",
                "familyAssociations": expected,
            }

        # Batch create and batch patch carry the associations per user
        users = [
            UserObj("a@example.com", family_associations=families),
            UserObj("b@example.com"),
        ]
        with client.mock_mgmt_post(make_response({"createdUsers": []})) as mock_post:
            await client.invoke(client.mgmt.user.invite_batch(users))
            body_users = sent(mock_post, MgmtV1.user_create_batch_path)["users"]
            assert body_users[0]["familyAssociations"] == expected
            assert "familyAssociations" not in body_users[1]

        with client.mock_mgmt_patch(make_response({"patchedUsers": []})) as mock_patch:
            await client.invoke(client.mgmt.user.patch_batch(users))
            assert sent(mock_patch, MgmtV1.user_patch_batch_path) == {
                "users": [
                    {"loginId": "a@example.com", "familyAssociations": expected},
                    {"loginId": "b@example.com"},
                ]
            }

    async def test_search_all_by_family(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response({"users": [{"id": "u1", "dependent": True}]})) as mock_post:
            resp = await client.invoke(client.mgmt.user.search_all(family_ids=["f1"], dependent=True))
            assert resp["users"][0]["dependent"] is True
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.users_search_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantIds": [],
                    "roleNames": [],
                    "limit": 0,
                    "page": 0,
                    "testUsersOnly": False,
                    "withTestUser": False,
                    "familyIds": ["f1"],
                    "dependent": True,
                },
                follow_redirects=False,
            )

        # dependent=False is sent explicitly, not dropped
        with client.mock_mgmt_post(make_response({"users": []})) as mock_post:
            await client.invoke(client.mgmt.user.search_all(dependent=False))
            body = mock_post.call_args.kwargs["json"]
            assert body["dependent"] is False
            assert "familyIds" not in body

    async def test_search_all_test_users_by_family(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response({"users": []})) as mock_post:
            await client.invoke(client.mgmt.user.search_all_test_users(family_ids=["f1"], dependent=False))
            assert mock_post.call_args.args[0] == f"{DEFAULT_BASE_URL}{MgmtV1.test_users_search_path}"
            body = mock_post.call_args.kwargs["json"]
            assert body["familyIds"] == ["f1"]
            assert body["dependent"] is False

    async def test_add_families(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)):
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.add_families("name@example.com", [AssociatedFamily("f1")]))

        # Test success flow
        user = {"id": "u1", "userFamilies": [{"familyId": "f1", "roleNames": ["Family Admin"]}]}
        with client.mock_mgmt_post(make_response({"user": user})) as mock_post:
            resp = await client.invoke(
                client.mgmt.user.add_families(
                    "name@example.com",
                    [
                        AssociatedFamily("f1", family_scoped_attributes={"nickname": "Mommy"}),
                        AssociatedFamily("f2", role_names=["Family Admin"]),
                    ],
                )
            )
            assert resp["user"] == user
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_add_families_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "loginId": "name@example.com",
                    "familyAssociations": [
                        {"familyId": "f1", "familyScopedAttributes": {"nickname": "Mommy"}},
                        {"familyId": "f2", "roleNames": ["Family Admin"]},
                    ],
                },
                follow_redirects=False,
            )

    async def test_remove_families(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)):
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.remove_families("name@example.com", ["f1"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({"user": {"id": "u1", "userFamilies": []}})) as mock_post:
            resp = await client.invoke(client.mgmt.user.remove_families("name@example.com", ["f1", "f2"]))
            assert resp["user"]["userFamilies"] == []
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_remove_families_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={"loginId": "name@example.com", "familyIds": ["f1", "f2"]},
                follow_redirects=False,
            )

    async def test_load_family_scoped_custom_attributes(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_get(make_response(status=500)):
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.load_family_scoped_custom_attributes())

        # Test success flow
        data = {"data": [{"name": "nickname", "type": 1}]}
        with client.mock_mgmt_get(make_response(data)) as mock_get:
            resp = await client.invoke(client.mgmt.user.load_family_scoped_custom_attributes())
            assert resp == data
            assert_http_called(
                mock_get,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_load_family_scoped_custom_attributes_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                follow_redirects=True,
            )

    async def test_create_family_scoped_custom_attributes(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")
        attributes = [CustomAttribute("nickname", 1, display_name="Nickname")]

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)):
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.create_family_scoped_custom_attributes(attributes))

        # Test success flow
        data = {"data": [{"name": "nickname", "type": 1, "displayName": "Nickname"}]}
        with client.mock_mgmt_post(make_response(data)) as mock_post:
            resp = await client.invoke(client.mgmt.user.create_family_scoped_custom_attributes(attributes))
            assert resp == data
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_create_family_scoped_custom_attributes_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={"attributes": [{"name": "nickname", "type": 1, "displayName": "Nickname"}]},
                follow_redirects=False,
            )

    async def test_delete_family_scoped_custom_attributes(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)):
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.user.delete_family_scoped_custom_attributes(["nickname"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({"data": []})) as mock_post:
            resp = await client.invoke(client.mgmt.user.delete_family_scoped_custom_attributes(["nickname"]))
            assert resp == {"data": []}
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.user_delete_family_scoped_custom_attributes_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={"names": ["nickname"]},
                follow_redirects=False,
            )
