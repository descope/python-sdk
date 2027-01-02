import pytest

from descope import AuthException, FGAGroupMappingRelation
from descope.management.common import MgmtV1
from tests.common import DEFAULT_BASE_URL, default_headers
from tests.conftest import PROJECT_ID, assert_http_called, make_response
from tests.testutils import PUBLIC_KEY_DICT

CUSTOM_GROUP = {
    "id": "G1",
    "display": "Engineering",
    "description": "All engineers",
    "source": "custom",
    "ssoId": "",
    "roleNames": ["Editor"],
    "fgaRelations": [{"resource": "doc1", "relationDefinition": "viewer", "namespace": "doc"}],
}


def assert_group_post(mock_post, client, path, body):
    assert_http_called(
        mock_post,
        client.mode,
        f"{DEFAULT_BASE_URL}{path}",
        headers={
            **default_headers,
            "Authorization": f"Bearer {PROJECT_ID}:key",
            "x-descope-project-id": PROJECT_ID,
        },
        params=None,
        json=body,
        follow_redirects=False,
    )


class TestGroup:
    async def test_load_all_groups(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.group.load_all_groups("tenant_id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            assert await client.invoke(client.mgmt.group.load_all_groups("someTenantId")) is not None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.group_load_all_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "someTenantId",
                },
                follow_redirects=False,
            )

    async def test_load_all_groups_with_sso_id(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # sso_id scopes the load to one SSO configuration; it is sent only when provided
        # (the exact-match json assertion in test_load_all_groups proves it is absent otherwise)
        with client.mock_mgmt_post(make_response({})) as mock_post:
            assert (
                await client.invoke(client.mgmt.group.load_all_groups("someTenantId", sso_id="sso-config-1"))
                is not None
            )
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.group_load_all_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "someTenantId",
                    "ssoId": "sso-config-1",
                },
                follow_redirects=False,
            )

    async def test_load_all_groups_for_members(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.group.load_all_groups_for_members("tenant_id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            assert (
                await client.invoke(
                    client.mgmt.group.load_all_groups_for_members("someTenantId", ["one", "two"], ["three", "four"])
                )
                is not None
            )
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.group_load_all_for_member_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "someTenantId",
                    "loginIds": ["three", "four"],
                    "userIds": ["one", "two"],
                },
                follow_redirects=False,
            )

    async def test_load_all_group_members(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.group.load_all_group_members("tenant_id", "group_id"))

        # Test success flow
        with client.mock_mgmt_post(make_response({})) as mock_post:
            assert (
                await client.invoke(client.mgmt.group.load_all_group_members("someTenantId", "someGroupId")) is not None
            )
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.group_load_all_group_members_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "someTenantId",
                    "groupId": "someGroupId",
                },
                follow_redirects=False,
            )

    async def test_create(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.group.create("tenant_id", "name"))

        # Test success flow with the required arguments only: the optional lists are sent empty
        with client.mock_mgmt_post(make_response({"group": CUSTOM_GROUP})) as mock_post:
            resp = await client.invoke(client.mgmt.group.create("someTenantId", "Engineering"))
            assert resp == {"group": CUSTOM_GROUP}
            assert_group_post(
                mock_post,
                client,
                MgmtV1.group_create_path,
                {
                    "tenantId": "someTenantId",
                    "name": "Engineering",
                    "description": None,
                    "roleNames": [],
                    "userIds": [],
                    "loginIds": [],
                    "fgaRelations": [],
                },
            )

        # Test success flow with all the arguments: FGA relations are accepted as objects and as dicts
        with client.mock_mgmt_post(make_response({"group": CUSTOM_GROUP})) as mock_post:
            resp = await client.invoke(
                client.mgmt.group.create(
                    tenant_id="someTenantId",
                    name="Engineering",
                    description="All engineers",
                    role_names=["Editor"],
                    user_ids=["U1", "U2"],
                    login_ids=["a@b.com"],
                    fga_relations=[
                        FGAGroupMappingRelation(resource="doc1", relation_definition="viewer", namespace="doc"),
                        {"resource": "doc2", "relationDefinition": "editor", "namespace": "doc"},
                    ],
                )
            )
            assert resp["group"]["id"] == "G1"
            assert_group_post(
                mock_post,
                client,
                MgmtV1.group_create_path,
                {
                    "tenantId": "someTenantId",
                    "name": "Engineering",
                    "description": "All engineers",
                    "roleNames": ["Editor"],
                    "userIds": ["U1", "U2"],
                    "loginIds": ["a@b.com"],
                    "fgaRelations": [
                        {"resource": "doc1", "relationDefinition": "viewer", "namespace": "doc"},
                        {"resource": "doc2", "relationDefinition": "editor", "namespace": "doc"},
                    ],
                },
            )

    async def test_update(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.group.update("tenant_id", "group_id", "name"))

        # Test success flow with the required arguments only: update replaces, so the rest is sent empty
        with client.mock_mgmt_post(make_response({"group": CUSTOM_GROUP})) as mock_post:
            resp = await client.invoke(client.mgmt.group.update("someTenantId", "G1", "Engineering"))
            assert resp == {"group": CUSTOM_GROUP}
            assert_group_post(
                mock_post,
                client,
                MgmtV1.group_update_path,
                {
                    "tenantId": "someTenantId",
                    "groupId": "G1",
                    "name": "Engineering",
                    "description": None,
                    "roleNames": [],
                    "fgaRelations": [],
                },
            )

        # Test success flow with all the arguments: the FGA relations of a loaded group are passed back as is
        with client.mock_mgmt_post(make_response({"group": CUSTOM_GROUP})) as mock_post:
            resp = await client.invoke(
                client.mgmt.group.update(
                    tenant_id="someTenantId",
                    group_id="G1",
                    name="R&D",
                    description="Research and development",
                    role_names=["Editor", "Viewer"],
                    fga_relations=CUSTOM_GROUP["fgaRelations"]
                    + [FGAGroupMappingRelation(resource="doc2", relation_definition="editor", namespace="doc")],
                )
            )
            assert resp["group"]["id"] == "G1"
            assert_group_post(
                mock_post,
                client,
                MgmtV1.group_update_path,
                {
                    "tenantId": "someTenantId",
                    "groupId": "G1",
                    "name": "R&D",
                    "description": "Research and development",
                    "roleNames": ["Editor", "Viewer"],
                    "fgaRelations": [
                        {"resource": "doc1", "relationDefinition": "viewer", "namespace": "doc"},
                        {"resource": "doc2", "relationDefinition": "editor", "namespace": "doc"},
                    ],
                },
            )

    async def test_delete(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.group.delete("tenant_id", "group_id"))

        # Test success flow
        with client.mock_mgmt_post(make_response()) as mock_post:
            resp = await client.invoke(client.mgmt.group.delete("someTenantId", "G1"))
            assert resp is None
            assert_group_post(
                mock_post,
                client,
                MgmtV1.group_delete_path,
                {"tenantId": "someTenantId", "groupId": "G1"},
            )

    async def test_add_members(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.group.add_members("tenant_id", "group_id", ["U1"]))

        # Test success flow by user IDs only: the login IDs are sent empty
        with client.mock_mgmt_post(make_response({"group": CUSTOM_GROUP})) as mock_post:
            resp = await client.invoke(client.mgmt.group.add_members("someTenantId", "G1", user_ids=["U1", "U2"]))
            assert resp == {"group": CUSTOM_GROUP}
            assert_group_post(
                mock_post,
                client,
                MgmtV1.group_add_members_path,
                {"tenantId": "someTenantId", "groupId": "G1", "userIds": ["U1", "U2"], "loginIds": []},
            )

        # Test success flow by login IDs only: the user IDs are sent empty
        with client.mock_mgmt_post(make_response({"group": CUSTOM_GROUP})) as mock_post:
            resp = await client.invoke(client.mgmt.group.add_members("someTenantId", "G1", login_ids=["a@b.com"]))
            assert resp == {"group": CUSTOM_GROUP}
            assert_group_post(
                mock_post,
                client,
                MgmtV1.group_add_members_path,
                {"tenantId": "someTenantId", "groupId": "G1", "userIds": [], "loginIds": ["a@b.com"]},
            )

    async def test_remove_members(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.group.remove_members("tenant_id", "group_id", ["U1"]))

        # Test success flow by user IDs only: the login IDs are sent empty
        with client.mock_mgmt_post(make_response({"group": CUSTOM_GROUP})) as mock_post:
            resp = await client.invoke(client.mgmt.group.remove_members("someTenantId", "G1", user_ids=["U1", "U2"]))
            assert resp == {"group": CUSTOM_GROUP}
            assert_group_post(
                mock_post,
                client,
                MgmtV1.group_remove_members_path,
                {"tenantId": "someTenantId", "groupId": "G1", "userIds": ["U1", "U2"], "loginIds": []},
            )

        # Test success flow by login IDs only: the user IDs are sent empty
        with client.mock_mgmt_post(make_response({"group": CUSTOM_GROUP})) as mock_post:
            resp = await client.invoke(client.mgmt.group.remove_members("someTenantId", "G1", login_ids=["a@b.com"]))
            assert resp == {"group": CUSTOM_GROUP}
            assert_group_post(
                mock_post,
                client,
                MgmtV1.group_remove_members_path,
                {"tenantId": "someTenantId", "groupId": "G1", "userIds": [], "loginIds": ["a@b.com"]},
            )

    async def test_add_roles(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.group.add_roles("tenant_id", "group_id", ["Editor"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({"group": CUSTOM_GROUP})) as mock_post:
            resp = await client.invoke(client.mgmt.group.add_roles("someTenantId", "G1", ["Editor", "Viewer"]))
            assert resp == {"group": CUSTOM_GROUP}
            assert_group_post(
                mock_post,
                client,
                MgmtV1.group_add_roles_path,
                {"tenantId": "someTenantId", "groupId": "G1", "roleNames": ["Editor", "Viewer"]},
            )

    async def test_remove_roles(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.group.remove_roles("tenant_id", "group_id", ["Editor"]))

        # Test success flow
        with client.mock_mgmt_post(make_response({"group": CUSTOM_GROUP})) as mock_post:
            resp = await client.invoke(client.mgmt.group.remove_roles("someTenantId", "G1", ["Editor", "Viewer"]))
            assert resp == {"group": CUSTOM_GROUP}
            assert_group_post(
                mock_post,
                client,
                MgmtV1.group_remove_roles_path,
                {"tenantId": "someTenantId", "groupId": "G1", "roleNames": ["Editor", "Viewer"]},
            )

    async def test_import_groups(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")
        groups = [
            {
                "tenantId": "someTenantId",
                "name": "Engineering",
                "description": "All engineers",
                "roleNames": ["Editor"],
                "userIds": ["U1"],
                "loginIds": ["a@b.com"],
            },
            {"tenantId": "someTenantId", "name": "Sales"},
            {"tenantId": "otherTenantId", "name": "Support", "roleNames": ["No Such Role"]},
        ]
        results = {
            "results": [
                {"tenantId": "someTenantId", "name": "Engineering", "groupId": "G1", "created": True, "failure": ""},
                {"tenantId": "someTenantId", "name": "Sales", "groupId": "G2", "created": False, "failure": ""},
                {
                    "tenantId": "otherTenantId",
                    "name": "Support",
                    "groupId": "",
                    "created": False,
                    "failure": "role not found",
                },
            ]
        }

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.group.import_groups(groups))

        # Test success flow: the groups are sent as given and the per group results are returned as is
        with client.mock_mgmt_post(make_response(results)) as mock_post:
            resp = await client.invoke(client.mgmt.group.import_groups(groups))
            assert resp == results
            assert [result["created"] for result in resp["results"]] == [True, False, False]
            assert resp["results"][2]["failure"] == "role not found"
            assert_group_post(mock_post, client, MgmtV1.group_import_path, {"groups": groups})
