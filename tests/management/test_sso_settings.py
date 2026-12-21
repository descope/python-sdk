import json

import pytest

from descope import AttributeMapping, AuthException, RoleMapping
from descope.management.common import MgmtV1
from descope.management.sso_settings import (
    FGAGroupMapping,
    FGAGroupMappingRelation,
    OIDCAttributeMapping,
    SSOOIDCSettings,
    SSOSAMLSettings,
    SSOSAMLSettingsByMetadata,
    SSOSettings,
    XAAIssuerSettings,
    XAAJWTBearerSettings,
    XAASettings,
)
from tests.common import DEFAULT_BASE_URL, default_headers
from tests.conftest import PROJECT_ID, assert_http_called, make_response
from tests.testutils import PUBLIC_KEY_DICT


class TestSSOSettings:
    async def test_delete_settings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_delete(make_response(status=500)) as mock_delete:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.sso.delete_settings("tenant-id"))

        # Test success flow
        with client.mock_mgmt_delete(make_response()) as mock_delete:
            await client.invoke(client.mgmt.sso.delete_settings("tenant-id"))

            assert_http_called(
                mock_delete,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_settings_path}",
                params={"tenantId": "tenant-id"},
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                follow_redirects=False,
            )

        # Test success flow (a specific SSO configuration of a multi-SSO tenant)
        with client.mock_mgmt_delete(make_response()) as mock_delete:
            await client.invoke(client.mgmt.sso.delete_settings("tenant-id", sso_id="conf1"))

            assert_http_called(
                mock_delete,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_settings_path}",
                params={"tenantId": "tenant-id", "ssoId": "conf1"},
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                follow_redirects=False,
            )

    async def test_load_settings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_get(make_response(status=500)) as mock_get:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.sso.load_settings("tenant-id"))

        # Test success flow
        resp_data = json.loads(
            """{"tenant": {"id": "T2AAAA", "name": "myTenantName", "selfProvisioningDomains": [], "customAttributes": {}, "authType": "saml", "domains": ["lulu", "kuku"]}, "saml": {"idpEntityId": "", "idpSSOUrl": "", "idpCertificate": "", "idpAdditionalCertificates": ["cert1", "cert2"], "defaultSSORoles": ["aa", "bb"], "idpMetadataUrl": "https://dummy.com/metadata", "spEntityId": "", "spACSUrl": "", "spCertificate": "", "attributeMapping": {"name": "name", "email": "email", "username": "", "phoneNumber": "phone", "group": "", "givenName": "", "middleName": "", "familyName": "", "picture": "", "customAttributes": {}}, "groupsMapping": [], "redirectUrl": "", "lastSuccessTestTime": 777, "acceptedAudiences": ["https://other-aud.com", ""]}, "oidc": {"name": "", "clientId": "", "clientSecret": "", "redirectUrl": "", "authUrl": "", "tokenUrl": "", "userDataUrl": "", "scope": [], "JWKsUrl": "", "userAttrMapping": {"loginId": "sub", "username": "", "name": "name", "email": "email", "phoneNumber": "phone_number", "verifiedEmail": "email_verified", "verifiedPhone": "phone_number_verified", "picture": "picture", "givenName": "given_name", "middleName": "middle_name", "familyName": "family_name"}, "manageProviderTokens": false, "callbackDomain": "", "prompt": [], "grantType": "authorization_code", "issuer": "", "lastSuccessTestTime": 888}}"""
        )
        with client.mock_mgmt_get(make_response(resp_data)) as mock_get:
            resp = await client.invoke(client.mgmt.sso.load_settings("T2AAAA"))
            tenant = resp.get("tenant", {})
            assert tenant.get("id", "") == "T2AAAA"
            assert tenant.get("domains", []) == ["lulu", "kuku"]
            saml_settings = resp.get("saml", {})
            assert saml_settings.get("idpMetadataUrl", "") == "https://dummy.com/metadata"
            assert saml_settings.get("defaultSSORoles", "") == ["aa", "bb"]
            assert saml_settings.get("idpAdditionalCertificates", []) == ["cert1", "cert2"]
            assert saml_settings.get("lastSuccessTestTime", 0) == 777
            assert saml_settings.get("acceptedAudiences", []) == ["https://other-aud.com", ""]
            assert resp.get("oidc", {}).get("lastSuccessTestTime", 0) == 888
            assert_http_called(
                mock_get,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_load_settings_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params={"tenantId": "T2AAAA"},
                follow_redirects=True,
            )

    async def test_configure_oidc_settings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(
                    client.mgmt.sso.configure_oidc_settings(
                        "tenant-id",
                        SSOOIDCSettings(
                            name="myName",
                            client_id="cid",
                        ),
                        ["domain.com"],
                    )
                )

        # Test success flow
        with client.mock_mgmt_post(make_response()) as mock_post:
            result = await client.invoke(
                client.mgmt.sso.configure_oidc_settings(
                    "tenant-id",
                    SSOOIDCSettings(
                        name="myName",
                        client_id="cid",
                        client_secret="secret",
                        redirect_url="http://dummy.com/",
                        auth_url="http://dummy.com/auth",
                        token_url="http://dummy.com/token",
                        user_data_url="http://dummy.com/userInfo",
                        scope=["openid", "profile", "email"],
                        attribute_mapping=OIDCAttributeMapping(
                            login_id="my-id",
                            name="name",
                            given_name="givenName",
                            middle_name="middleName",
                            family_name="familyName",
                            email="email",
                            verified_email="verifiedEmail",
                            username="username",
                            phone_number="phoneNumber",
                            verified_phone="verifiedPhone",
                            picture="picture",
                        ),
                        groups_priority=["group1"],
                    ),
                    ["domain.com"],
                )
            )
            assert result is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_configure_oidc_settings}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "settings": {
                        "name": "myName",
                        "clientId": "cid",
                        "clientSecret": "secret",
                        "redirectUrl": "http://dummy.com/",
                        "authUrl": "http://dummy.com/auth",
                        "tokenUrl": "http://dummy.com/token",
                        "userDataUrl": "http://dummy.com/userInfo",
                        "scope": ["openid", "profile", "email"],
                        "JWKsUrl": None,
                        "manageProviderTokens": False,
                        "callbackDomain": None,
                        "prompt": None,
                        "grantType": None,
                        "issuer": None,
                        "userAttrMapping": {
                            "loginId": "my-id",
                            "name": "name",
                            "givenName": "givenName",
                            "middleName": "middleName",
                            "familyName": "familyName",
                            "email": "email",
                            "verifiedEmail": "verifiedEmail",
                            "username": "username",
                            "phoneNumber": "phoneNumber",
                            "verifiedPhone": "verifiedPhone",
                            "picture": "picture",
                        },
                        "groupsPriority": ["group1"],
                        "fgaMappings": None,
                    },
                    "domains": ["domain.com"],
                },
                follow_redirects=False,
            )

    # usePkce is sent only when set, and False has to be sent as False so PKCE can be turned off.
    @pytest.mark.parametrize("use_pkce", [True, False])
    async def test_configure_oidc_settings_use_pkce(self, client_factory, use_pkce):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response()) as mock_post:
            await client.invoke(
                client.mgmt.sso.configure_oidc_settings(
                    "tenant-id",
                    SSOOIDCSettings(name="myName", client_id="cid", use_pkce=use_pkce),
                    ["domain.com"],
                )
            )
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_configure_oidc_settings}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "settings": {
                        "name": "myName",
                        "clientId": "cid",
                        "clientSecret": None,
                        "redirectUrl": None,
                        "authUrl": None,
                        "tokenUrl": None,
                        "userDataUrl": None,
                        "scope": None,
                        "JWKsUrl": None,
                        "manageProviderTokens": False,
                        "callbackDomain": None,
                        "prompt": None,
                        "grantType": None,
                        "issuer": None,
                        "userAttrMapping": None,
                        "groupsPriority": None,
                        "fgaMappings": None,
                        "usePkce": use_pkce,
                    },
                    "domains": ["domain.com"],
                },
                follow_redirects=False,
            )

    async def test_configure_saml_settings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(
                    client.mgmt.sso.configure_saml_settings(
                        "tenant-id",
                        SSOSAMLSettings(
                            idp_url="http://dummy.com",
                            idp_entity_id="ent1234",
                            idp_cert="cert",
                            sp_acs_url="http://spacsurl.com",
                            sp_entity_id="spentityid",
                            default_sso_roles=["aa", "bb"],
                        ),
                        "https://redirect.com",
                        ["domain.com"],
                    )
                )

        # Test success flow
        with client.mock_mgmt_post(make_response()) as mock_post:
            result = await client.invoke(
                client.mgmt.sso.configure_saml_settings(
                    "tenant-id",
                    SSOSAMLSettings(
                        idp_url="http://dummy.com",
                        idp_entity_id="ent1234",
                        idp_cert="cert",
                        attribute_mapping=AttributeMapping(
                            name="name",
                            given_name="givenName",
                            middle_name="middleName",
                            family_name="familyName",
                            picture="picture",
                            email="email",
                            phone_number="phoneNumber",
                            group="groups",
                        ),
                        role_mappings=[RoleMapping(groups=["grp1"], role_name="rl1")],
                        sp_acs_url="http://spacsurl.com",
                        sp_entity_id="spentityid",
                        default_sso_roles=["aa", "bb"],
                        groups_priority=["group1"],
                    ),
                    "https://redirect.com",
                    ["domain.com"],
                )
            )
            assert result is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_configure_saml_settings}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "settings": {
                        "idpUrl": "http://dummy.com",
                        "entityId": "ent1234",
                        "idpCert": "cert",
                        "idpAdditionalCerts": None,
                        "attributeMapping": {
                            "name": "name",
                            "givenName": "givenName",
                            "middleName": "middleName",
                            "familyName": "familyName",
                            "picture": "picture",
                            "email": "email",
                            "phoneNumber": "phoneNumber",
                            "group": "groups",
                            "customAttributes": None,
                        },
                        "roleMappings": [{"groups": ["grp1"], "roleName": "rl1"}],
                        "spACSUrl": "http://spacsurl.com",
                        "spEntityId": "spentityid",
                        "defaultSSORoles": ["aa", "bb"],
                        "groupsPriority": ["group1"],
                        "fgaMappings": None,
                        "configFGATenantIDResourcePrefix": None,
                        "configFGATenantIDResourceSuffix": None,
                        "disableSignRequest": False,
                    },
                    "redirectUrl": "https://redirect.com",
                    "domains": ["domain.com"],
                },
                follow_redirects=False,
            )

    # ignoreDomainVerification is sent only when True, at the top level of the request.
    @pytest.mark.parametrize("ignore", [True, False])
    async def test_configure_ignore_domain_verification(self, client_factory, ignore):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")
        sso = client.mgmt.sso
        calls = [
            lambda: sso.configure_oidc_settings(
                "tenant-id",
                SSOOIDCSettings(name="myName", client_id="cid"),
                ["domain.com"],
                ignore_domain_verification=ignore,
            ),
            lambda: sso.configure_saml_settings(
                "tenant-id",
                SSOSAMLSettings(idp_url="http://dummy.com", idp_entity_id="ent1234", idp_cert="cert"),
                None,
                ["domain.com"],
                ignore_domain_verification=ignore,
            ),
            lambda: sso.configure_saml_settings_by_metadata(
                "tenant-id",
                SSOSAMLSettingsByMetadata(idp_metadata_url="http://dummy.com/metadata"),
                None,
                ["domain.com"],
                ignore_domain_verification=ignore,
            ),
        ]
        for call in calls:
            with client.mock_mgmt_post(make_response()) as mock_post:
                await client.invoke(call())
                body = mock_post.call_args.kwargs["json"]
                assert body["domains"] == ["domain.com"]
                assert "ignoreDomainVerification" not in body["settings"]
                if ignore:
                    assert body["ignoreDomainVerification"] is True
                else:
                    assert "ignoreDomainVerification" not in body

    async def test_configure_xaa_settings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flow
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(
                    client.mgmt.sso.configure_xaa_settings(
                        "tenant-id",
                        XAASettings(
                            enabled=True,
                            settings=XAAJWTBearerSettings(
                                issuers={
                                    "https://issuer.example.com": XAAIssuerSettings(
                                        jwks_uri="https://issuer.example.com/jwks",
                                    )
                                }
                            ),
                        ),
                    )
                )

        # Test success flow (with ssoId)
        with client.mock_mgmt_post(make_response()) as mock_post:
            result = await client.invoke(
                client.mgmt.sso.configure_xaa_settings(
                    "tenant-id",
                    XAASettings(
                        enabled=True,
                        settings=XAAJWTBearerSettings(
                            issuers={
                                "https://issuer.example.com": XAAIssuerSettings(
                                    jwks_uri="https://issuer.example.com/jwks",
                                    sign_algorithm="RS256",
                                    user_info_uri="https://issuer.example.com/userinfo",
                                    external_id_field_name="sub",
                                    jit_disabled=True,
                                    attribute_mapping=AttributeMapping(
                                        email="email",
                                        group="groups",
                                    ),
                                )
                            },
                            jwt_bearer_grant_type_audience_to_use="clientId",
                        ),
                        role_mappings=[RoleMapping(groups=["grp1"], role_name="rl1")],
                        default_sso_roles=["aa", "bb"],
                        groups_priority=["group1"],
                        group_priority_enabled=True,
                        allow_override_roles=True,
                        provider_id="prov1",
                    ),
                    sso_id="sso-1",
                )
            )
            assert result is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_configure_xaa_settings}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "enabled": True,
                    "settings": {
                        "issuers": {
                            "https://issuer.example.com": {
                                "jwksUri": "https://issuer.example.com/jwks",
                                "signAlgorithm": "RS256",
                                "userInfoUri": "https://issuer.example.com/userinfo",
                                "externalIdFieldName": "sub",
                                "jitDisabled": True,
                                "attributeMapping": {
                                    "name": None,
                                    "email": "email",
                                    "phoneNumber": None,
                                    "group": "groups",
                                    "givenName": None,
                                    "middleName": None,
                                    "familyName": None,
                                    "picture": None,
                                    "customAttributes": None,
                                },
                            }
                        },
                        "jwtBearerGrantTypeAudienceToUse": "clientId",
                        "jwtBearerGrantTypeScopeToUse": None,
                        "jwtBearerGrantTypeCustomClaimsToUse": None,
                    },
                    "roleMappings": [{"groups": ["grp1"], "roleName": "rl1"}],
                    "defaultSSORoles": ["aa", "bb"],
                    "fgaMappings": None,
                    "groupsPriority": ["group1"],
                    "groupPriorityEnabled": True,
                    "allowOverrideRoles": True,
                    "ssoId": "sso-1",
                    "providerID": "prov1",
                },
                follow_redirects=False,
            )

    async def test_configure_xaa_settings_without_jwt_bearer_settings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # No per-issuer settings at all (config-level mapping only)
        with client.mock_mgmt_post(make_response()) as mock_post:
            await client.invoke(client.mgmt.sso.configure_xaa_settings("tenant-id", XAASettings(enabled=False)))
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_configure_xaa_settings}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "enabled": False,
                    "settings": None,
                    "roleMappings": [],
                    "defaultSSORoles": None,
                    "fgaMappings": None,
                    "groupsPriority": None,
                    "groupPriorityEnabled": None,
                    "allowOverrideRoles": None,
                },
                follow_redirects=False,
            )

    async def test_configure_xaa_settings_with_none_issuer_entry(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # An issuer entry with no per-issuer settings, using defaults
        with client.mock_mgmt_post(make_response()) as mock_post:
            await client.invoke(
                client.mgmt.sso.configure_xaa_settings(
                    "tenant-id",
                    XAASettings(
                        enabled=True,
                        settings=XAAJWTBearerSettings(issuers={"https://issuer.example.com": None}),
                    ),
                )
            )
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_configure_xaa_settings}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "enabled": True,
                    "settings": {
                        "issuers": {"https://issuer.example.com": None},
                        "jwtBearerGrantTypeAudienceToUse": None,
                        "jwtBearerGrantTypeScopeToUse": None,
                        "jwtBearerGrantTypeCustomClaimsToUse": None,
                    },
                    "roleMappings": [],
                    "defaultSSORoles": None,
                    "fgaMappings": None,
                    "groupsPriority": None,
                    "groupPriorityEnabled": None,
                    "allowOverrideRoles": None,
                },
                follow_redirects=False,
            )

    async def test_load_xaa_settings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flow
        with client.mock_mgmt_get(make_response(status=500)) as mock_get:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.sso.load_xaa_settings("tenant-id"))

        # Test success flow (with ssoId)
        resp_data = json.loads(
            """{"ssoId": "sso-1", "enabled": true, "settings": {"issuers": {"https://issuer.example.com": {"jwksUri": "https://issuer.example.com/jwks", "signAlgorithm": "RS256"}}}, "groupsMapping": [{"role": {"id": "r1", "name": "role1"}, "groups": ["g1"]}], "defaultSSORoles": ["aa"], "groupPriorityEnabled": true, "allowOverrideRoles": true, "audience": "https://api.descope.com/v1/apps/P1"}"""
        )
        with client.mock_mgmt_get(make_response(resp_data)) as mock_get:
            resp = await client.invoke(client.mgmt.sso.load_xaa_settings("tenant-id", "sso-1"))
            assert resp.get("ssoId") == "sso-1"
            assert resp.get("enabled") is True
            assert (
                resp.get("settings", {}).get("issuers", {}).get("https://issuer.example.com", {}).get("jwksUri")
                == "https://issuer.example.com/jwks"
            )
            assert resp.get("groupsMapping")[0]["role"]["name"] == "role1"
            # Read-only, project-level: no tenant segment - the tenant travels in the aud_tenant claim.
            assert resp.get("audience") == "https://api.descope.com/v1/apps/P1"
            assert_http_called(
                mock_get,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_configure_xaa_settings}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params={"tenantId": "tenant-id", "ssoId": "sso-1"},
                follow_redirects=True,
            )

    async def test_load_all_xaa_settings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flow
        with client.mock_mgmt_get(make_response(status=500)) as mock_get:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.sso.load_all_xaa_settings("tenant-id"))

        # Test success flow
        resp_data = json.loads(
            """{"XAASettings": [{"ssoId": "sso-1", "enabled": true}, {"ssoId": "sso-2", "enabled": false}]}"""
        )
        with client.mock_mgmt_get(make_response(resp_data)) as mock_get:
            resp = await client.invoke(client.mgmt.sso.load_all_xaa_settings("tenant-id"))
            settings = resp.get("XAASettings", [])
            assert len(settings) == 2
            assert settings[0]["ssoId"] == "sso-1"
            assert settings[1]["ssoId"] == "sso-2"
            assert_http_called(
                mock_get,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_load_all_xaa_settings}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params={"tenantId": "tenant-id"},
                follow_redirects=True,
            )

    async def test_delete_xaa_settings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flow
        with client.mock_mgmt_delete(make_response(status=500)) as mock_delete:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.sso.delete_xaa_settings("tenant-id"))

        # Test success flow (with ssoId)
        with client.mock_mgmt_delete(make_response()) as mock_delete:
            await client.invoke(client.mgmt.sso.delete_xaa_settings("tenant-id", "sso-1"))

            assert_http_called(
                mock_delete,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_configure_xaa_settings}",
                params={"tenantId": "tenant-id", "ssoId": "sso-1"},
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                follow_redirects=False,
            )

    async def test_configure_saml_settings_by_metadata(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(
                    client.mgmt.sso.configure_saml_settings_by_metadata(
                        "tenant-id",
                        SSOSAMLSettingsByMetadata(idp_metadata_url="http://dummy.com/metadata"),
                        "https://redirect.com",
                        ["domain.com"],
                    )
                )

        # Test success flow
        with client.mock_mgmt_post(make_response()) as mock_post:
            result = await client.invoke(
                client.mgmt.sso.configure_saml_settings_by_metadata(
                    "tenant-id",
                    SSOSAMLSettingsByMetadata(
                        idp_metadata_url="http://dummy.com/metadata",
                        idp_entity_id="https://idp.example.com/entity",
                        attribute_mapping=AttributeMapping(
                            name="name",
                            given_name="givenName",
                            middle_name="middleName",
                            family_name="familyName",
                            picture="picture",
                            email="email",
                            phone_number="phoneNumber",
                            group="groups",
                        ),
                        role_mappings=[RoleMapping(groups=["grp1"], role_name="rl1")],
                        sp_acs_url="http://spacsurl.com",
                        sp_entity_id="spentityid",
                        default_sso_roles=["aa", "bb"],
                        groups_priority=["group1"],
                    ),
                    "https://redirect.com",
                    ["domain.com"],
                )
            )
            assert result is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_configure_saml_by_metadata_settings}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "settings": {
                        "idpMetadataUrl": "http://dummy.com/metadata",
                        "entityId": "https://idp.example.com/entity",
                        "attributeMapping": {
                            "name": "name",
                            "givenName": "givenName",
                            "middleName": "middleName",
                            "familyName": "familyName",
                            "picture": "picture",
                            "email": "email",
                            "phoneNumber": "phoneNumber",
                            "group": "groups",
                            "customAttributes": None,
                        },
                        "roleMappings": [{"groups": ["grp1"], "roleName": "rl1"}],
                        "spACSUrl": "http://spacsurl.com",
                        "spEntityId": "spentityid",
                        "defaultSSORoles": ["aa", "bb"],
                        "groupsPriority": ["group1"],
                        "fgaMappings": None,
                        "configFGATenantIDResourcePrefix": None,
                        "configFGATenantIDResourceSuffix": None,
                        "disableSignRequest": False,
                    },
                    "redirectUrl": "https://redirect.com",
                    "domains": ["domain.com"],
                },
                follow_redirects=False,
            )

    async def test_configure_saml_settings_with_additional_certs(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test success flow with additional certs
        with client.mock_mgmt_post(make_response()) as mock_post:
            result = await client.invoke(
                client.mgmt.sso.configure_saml_settings(
                    "tenant-id",
                    SSOSAMLSettings(
                        idp_url="http://dummy.com",
                        idp_entity_id="ent1234",
                        idp_cert="cert",
                        idp_additional_certs=["cert1", "cert2", "cert3"],
                        attribute_mapping=AttributeMapping(
                            name="name",
                            email="email",
                        ),
                        role_mappings=[RoleMapping(groups=["grp1"], role_name="rl1")],
                        default_sso_roles=["aa", "bb"],
                        groups_priority=["group1"],
                    ),
                    "https://redirect.com",
                    ["domain.com"],
                )
            )
            assert result is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_configure_saml_settings}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "settings": {
                        "idpUrl": "http://dummy.com",
                        "entityId": "ent1234",
                        "idpCert": "cert",
                        "idpAdditionalCerts": ["cert1", "cert2", "cert3"],
                        "attributeMapping": {
                            "name": "name",
                            "email": "email",
                            "phoneNumber": None,
                            "group": None,
                            "givenName": None,
                            "middleName": None,
                            "familyName": None,
                            "picture": None,
                            "customAttributes": None,
                        },
                        "roleMappings": [{"groups": ["grp1"], "roleName": "rl1"}],
                        "spACSUrl": None,
                        "spEntityId": None,
                        "defaultSSORoles": ["aa", "bb"],
                        "groupsPriority": ["group1"],
                        "fgaMappings": None,
                        "configFGATenantIDResourcePrefix": None,
                        "configFGATenantIDResourceSuffix": None,
                        "disableSignRequest": False,
                    },
                    "redirectUrl": "https://redirect.com",
                    "domains": ["domain.com"],
                },
                follow_redirects=False,
            )

    def test_attribute_mapping_to_dict(self):
        with pytest.raises(ValueError):
            SSOSettings._attribute_mapping_to_dict(None)

    def test_fga_mappings_to_dict(self):
        # None input returns None
        assert SSOSettings._fga_mappings_to_dict(None) is None

        # Empty dict returns empty dict
        assert SSOSettings._fga_mappings_to_dict({}) == {}

        # Group with relations is serialized into camelCase keys
        mappings = {
            "admins": FGAGroupMapping(
                relations=[
                    FGAGroupMappingRelation(
                        resource="tenant:t1",
                        relation_definition="member",
                        namespace="tenant",
                    ),
                    FGAGroupMappingRelation(
                        resource="tenant:t1",
                        relation_definition="owner",
                        namespace="tenant",
                    ),
                ],
            ),
            "viewers": FGAGroupMapping(),
        }
        assert SSOSettings._fga_mappings_to_dict(mappings) == {
            "admins": {
                "relations": [
                    {
                        "resource": "tenant:t1",
                        "relationDefinition": "member",
                        "namespace": "tenant",
                    },
                    {
                        "resource": "tenant:t1",
                        "relationDefinition": "owner",
                        "namespace": "tenant",
                    },
                ],
            },
            "viewers": {"relations": []},
        }

    async def test_configure_saml_settings_with_fga_mappings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response()) as mock_post:
            result = await client.invoke(
                client.mgmt.sso.configure_saml_settings(
                    "tenant-id",
                    SSOSAMLSettings(
                        idp_url="http://dummy.com",
                        idp_entity_id="ent1234",
                        idp_cert="cert",
                        fga_mappings={
                            "admins": FGAGroupMapping(
                                relations=[
                                    FGAGroupMappingRelation(
                                        resource="tenant:t1",
                                        relation_definition="member",
                                        namespace="tenant",
                                    ),
                                ],
                            ),
                        },
                        config_fga_tenant_id_resource_prefix="tenant:",
                        config_fga_tenant_id_resource_suffix="",
                    ),
                    "https://redirect.com",
                    ["domain.com"],
                )
            )
            assert result is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_configure_saml_settings}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "settings": {
                        "idpUrl": "http://dummy.com",
                        "entityId": "ent1234",
                        "idpCert": "cert",
                        "idpAdditionalCerts": None,
                        "attributeMapping": None,
                        "roleMappings": [],
                        "spACSUrl": None,
                        "spEntityId": None,
                        "defaultSSORoles": None,
                        "groupsPriority": None,
                        "fgaMappings": {
                            "admins": {
                                "relations": [
                                    {
                                        "resource": "tenant:t1",
                                        "relationDefinition": "member",
                                        "namespace": "tenant",
                                    },
                                ],
                            },
                        },
                        "configFGATenantIDResourcePrefix": "tenant:",
                        "configFGATenantIDResourceSuffix": "",
                        "disableSignRequest": False,
                    },
                    "redirectUrl": "https://redirect.com",
                    "domains": ["domain.com"],
                },
                follow_redirects=False,
            )

    async def test_configure_saml_settings_by_metadata_with_fga_mappings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response()) as mock_post:
            result = await client.invoke(
                client.mgmt.sso.configure_saml_settings_by_metadata(
                    "tenant-id",
                    SSOSAMLSettingsByMetadata(
                        idp_metadata_url="http://dummy.com/metadata",
                        fga_mappings={
                            "admins": FGAGroupMapping(
                                relations=[
                                    FGAGroupMappingRelation(
                                        resource="tenant:t1",
                                        relation_definition="member",
                                        namespace="tenant",
                                    ),
                                ],
                            ),
                        },
                        config_fga_tenant_id_resource_prefix="tenant:",
                        config_fga_tenant_id_resource_suffix="-suffix",
                    ),
                )
            )
            assert result is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_configure_saml_by_metadata_settings}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "settings": {
                        "idpMetadataUrl": "http://dummy.com/metadata",
                        "entityId": None,
                        "attributeMapping": None,
                        "roleMappings": [],
                        "spACSUrl": None,
                        "spEntityId": None,
                        "defaultSSORoles": None,
                        "groupsPriority": None,
                        "fgaMappings": {
                            "admins": {
                                "relations": [
                                    {
                                        "resource": "tenant:t1",
                                        "relationDefinition": "member",
                                        "namespace": "tenant",
                                    },
                                ],
                            },
                        },
                        "configFGATenantIDResourcePrefix": "tenant:",
                        "configFGATenantIDResourceSuffix": "-suffix",
                        "disableSignRequest": False,
                    },
                    "redirectUrl": None,
                    "domains": None,
                },
                follow_redirects=False,
            )

    async def test_configure_oidc_settings_with_fga_mappings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response()) as mock_post:
            result = await client.invoke(
                client.mgmt.sso.configure_oidc_settings(
                    "tenant-id",
                    SSOOIDCSettings(
                        name="myName",
                        client_id="cid",
                        fga_mappings={
                            "admins": FGAGroupMapping(
                                relations=[
                                    FGAGroupMappingRelation(
                                        resource="tenant:t1",
                                        relation_definition="member",
                                        namespace="tenant",
                                    ),
                                ],
                            ),
                        },
                    ),
                )
            )
            assert result is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_configure_oidc_settings}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "settings": {
                        "name": "myName",
                        "clientId": "cid",
                        "clientSecret": None,
                        "redirectUrl": None,
                        "authUrl": None,
                        "tokenUrl": None,
                        "userDataUrl": None,
                        "scope": None,
                        "JWKsUrl": None,
                        "userAttrMapping": None,
                        "manageProviderTokens": False,
                        "callbackDomain": None,
                        "prompt": None,
                        "grantType": None,
                        "issuer": None,
                        "groupsPriority": None,
                        "fgaMappings": {
                            "admins": {
                                "relations": [
                                    {
                                        "resource": "tenant:t1",
                                        "relationDefinition": "member",
                                        "namespace": "tenant",
                                    },
                                ],
                            },
                        },
                    },
                    "domains": None,
                },
                follow_redirects=False,
            )

    @pytest.mark.parametrize(
        "default_sso_roles, expect_replace",
        [([], True), (None, False), (["aa"], False)],
    )
    async def test_configure_saml_settings_replace_default_sso_roles(
        self, client_factory, default_sso_roles, expect_replace
    ):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response()) as mock_post:
            await client.invoke(
                client.mgmt.sso.configure_saml_settings(
                    "tenant-id",
                    SSOSAMLSettings(
                        idp_url="http://dummy.com",
                        idp_entity_id="ent1234",
                        idp_cert="cert",
                        default_sso_roles=default_sso_roles,
                    ),
                )
            )
            settings = mock_post.call_args.kwargs["json"]["settings"]
            assert settings["defaultSSORoles"] == default_sso_roles
            if expect_replace:
                assert settings["replaceDefaultSSORoles"] is True
            else:
                assert "replaceDefaultSSORoles" not in settings

    @pytest.mark.parametrize(
        "default_sso_roles, expect_replace",
        [([], True), (None, False), (["aa"], False)],
    )
    async def test_configure_saml_settings_by_metadata_replace_default_sso_roles(
        self, client_factory, default_sso_roles, expect_replace
    ):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response()) as mock_post:
            await client.invoke(
                client.mgmt.sso.configure_saml_settings_by_metadata(
                    "tenant-id",
                    SSOSAMLSettingsByMetadata(
                        idp_metadata_url="http://dummy.com/metadata",
                        default_sso_roles=default_sso_roles,
                    ),
                )
            )
            settings = mock_post.call_args.kwargs["json"]["settings"]
            assert settings["defaultSSORoles"] == default_sso_roles
            if expect_replace:
                assert settings["replaceDefaultSSORoles"] is True
            else:
                assert "replaceDefaultSSORoles" not in settings

    @pytest.mark.parametrize(
        "relations, expected",
        [
            (None, {}),
            ([], {"defaultFgaRelations": [], "replaceDefaultFgaRelations": True}),
            (
                [FGAGroupMappingRelation("company:t1", "admin", "company")],
                {
                    "defaultFgaRelations": [
                        {"resource": "company:t1", "relationDefinition": "admin", "namespace": "company"}
                    ]
                },
            ),
        ],
    )
    @pytest.mark.parametrize("method", ["saml", "saml_metadata", "oidc", "xaa"])
    async def test_configure_default_fga_relations(self, client_factory, method, relations, expected):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")
        sso = client.mgmt.sso
        calls = {
            "saml": lambda: sso.configure_saml_settings(
                "tenant-id",
                SSOSAMLSettings("http://dummy.com", "ent1234", "cert", default_fga_relations=relations),
            ),
            "saml_metadata": lambda: sso.configure_saml_settings_by_metadata(
                "tenant-id",
                SSOSAMLSettingsByMetadata("http://dummy.com/metadata", default_fga_relations=relations),
            ),
            "oidc": lambda: sso.configure_oidc_settings(
                "tenant-id", SSOOIDCSettings("name", "client-id", default_fga_relations=relations)
            ),
            "xaa": lambda: sso.configure_xaa_settings("tenant-id", XAASettings(default_fga_relations=relations)),
        }

        with client.mock_mgmt_post(make_response()) as mock_post:
            await client.invoke(calls[method]())
            body = mock_post.call_args.kwargs["json"]
            target = body if method == "xaa" else body["settings"]
            sent = {k: target[k] for k in ("defaultFgaRelations", "replaceDefaultFgaRelations") if k in target}
            assert sent == expected

    # None keeps the stored audiences, so neither field is sent. A list replaces them: the server keeps the stored
    # values when acceptedAudiences is empty, so replaceAcceptedAudiences goes with it, and an empty list clears them.
    @pytest.mark.parametrize(
        "accepted_audiences, expected",
        [
            (None, {}),
            (
                ["https://other-aud.com", ""],
                {"acceptedAudiences": ["https://other-aud.com", ""], "replaceAcceptedAudiences": True},
            ),
            ([], {"acceptedAudiences": [], "replaceAcceptedAudiences": True}),
        ],
    )
    async def test_configure_saml_settings_accepted_audiences(self, client_factory, accepted_audiences, expected):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response()) as mock_post:
            await client.invoke(
                client.mgmt.sso.configure_saml_settings(
                    "tenant-id",
                    SSOSAMLSettings(
                        idp_url="http://dummy.com",
                        idp_entity_id="ent1234",
                        idp_cert="cert",
                        accepted_audiences=accepted_audiences,
                    ),
                )
            )
            settings = mock_post.call_args.kwargs["json"]["settings"]
            keys = ("acceptedAudiences", "replaceAcceptedAudiences")
            assert {k: settings[k] for k in keys if k in settings} == expected

    @pytest.mark.parametrize(
        "accepted_audiences, expected",
        [
            (None, {}),
            (
                ["https://other-aud.com", ""],
                {"acceptedAudiences": ["https://other-aud.com", ""], "replaceAcceptedAudiences": True},
            ),
            ([], {"acceptedAudiences": [], "replaceAcceptedAudiences": True}),
        ],
    )
    async def test_configure_saml_settings_by_metadata_accepted_audiences(
        self, client_factory, accepted_audiences, expected
    ):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response()) as mock_post:
            await client.invoke(
                client.mgmt.sso.configure_saml_settings_by_metadata(
                    "tenant-id",
                    SSOSAMLSettingsByMetadata(
                        idp_metadata_url="http://dummy.com/metadata",
                        accepted_audiences=accepted_audiences,
                    ),
                )
            )
            settings = mock_post.call_args.kwargs["json"]["settings"]
            keys = ("acceptedAudiences", "replaceAcceptedAudiences")
            assert {k: settings[k] for k in keys if k in settings} == expected

    # The single logout fields are optional on the server (an omitted one keeps the stored value), so each is sent
    # only when set. False and an empty URL are sent as is: they turn single logout off and clear the IdP URL.
    @pytest.mark.parametrize(
        "single_logout_enabled, idp_single_logout_url, expected",
        [
            (None, None, {}),
            (True, "https://idp.com/slo", {"singleLogoutEnabled": True, "idpSingleLogoutUrl": "https://idp.com/slo"}),
            (False, "", {"singleLogoutEnabled": False, "idpSingleLogoutUrl": ""}),
        ],
    )
    async def test_configure_saml_settings_single_logout(
        self, client_factory, single_logout_enabled, idp_single_logout_url, expected
    ):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response()) as mock_post:
            await client.invoke(
                client.mgmt.sso.configure_saml_settings(
                    "tenant-id",
                    SSOSAMLSettings(
                        idp_url="http://dummy.com",
                        idp_entity_id="ent1234",
                        idp_cert="cert",
                        single_logout_enabled=single_logout_enabled,
                        idp_single_logout_url=idp_single_logout_url,
                    ),
                )
            )
            settings = mock_post.call_args.kwargs["json"]["settings"]
            assert {k: settings[k] for k in ("singleLogoutEnabled", "idpSingleLogoutUrl") if k in settings} == expected

    @pytest.mark.parametrize(
        "single_logout_enabled, idp_single_logout_url, expected",
        [
            (None, None, {}),
            (True, "https://idp.com/slo", {"singleLogoutEnabled": True, "idpSingleLogoutUrl": "https://idp.com/slo"}),
            (False, "", {"singleLogoutEnabled": False, "idpSingleLogoutUrl": ""}),
        ],
    )
    async def test_configure_saml_settings_by_metadata_single_logout(
        self, client_factory, single_logout_enabled, idp_single_logout_url, expected
    ):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response()) as mock_post:
            await client.invoke(
                client.mgmt.sso.configure_saml_settings_by_metadata(
                    "tenant-id",
                    SSOSAMLSettingsByMetadata(
                        idp_metadata_url="http://dummy.com/metadata",
                        single_logout_enabled=single_logout_enabled,
                        idp_single_logout_url=idp_single_logout_url,
                    ),
                )
            )
            settings = mock_post.call_args.kwargs["json"]["settings"]
            assert {k: settings[k] for k in ("singleLogoutEnabled", "idpSingleLogoutUrl") if k in settings} == expected

    async def test_configure_xaa_settings_never_sends_replace_default_sso_roles(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        with client.mock_mgmt_post(make_response()) as mock_post:
            await client.invoke(client.mgmt.sso.configure_xaa_settings("tenant-id", XAASettings(default_sso_roles=[])))
            assert "replaceDefaultSSORoles" not in mock_post.call_args.kwargs["json"]

    # Testing DEPRECATED functions
    async def test_get_settings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_get(make_response(status=500)) as mock_get:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.sso.get_settings("tenant-id"))

        # Test success flow
        with client.mock_mgmt_get(make_response({"domains": ["lulu", "kuku"], "tenantId": "tenant-id"})) as mock_get:
            resp = await client.invoke(client.mgmt.sso.get_settings("tenant-id"))
            assert resp["tenantId"] == "tenant-id"
            assert resp["domains"] == ["lulu", "kuku"]
            assert_http_called(
                mock_get,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_settings_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params={"tenantId": "tenant-id"},
                follow_redirects=True,
            )

    async def test_configure(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(
                    client.mgmt.sso.configure(
                        "tenant-id",
                        "https://idp.com",
                        "entity-id",
                        "cert",
                        "https://redirect.com",
                        ["domain.com"],
                    )
                )

        # Test success flow
        with client.mock_mgmt_post(make_response()) as mock_post:
            result = await client.invoke(
                client.mgmt.sso.configure(
                    "tenant-id",
                    "https://idp.com",
                    "entity-id",
                    "cert",
                    "https://redirect.com",
                    ["domain.com"],
                )
            )
            assert result is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_settings_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "idpURL": "https://idp.com",
                    "entityId": "entity-id",
                    "idpCert": "cert",
                    "redirectURL": "https://redirect.com",
                    "domains": ["domain.com"],
                },
                follow_redirects=False,
            )

        # Domain is optional
        with client.mock_mgmt_post(make_response()) as mock_post:
            result = await client.invoke(
                client.mgmt.sso.configure(
                    "tenant-id",
                    "https://idp.com",
                    "entity-id",
                    "cert",
                    "https://redirect.com",
                )
            )
            assert result is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_settings_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "idpURL": "https://idp.com",
                    "entityId": "entity-id",
                    "idpCert": "cert",
                    "redirectURL": "https://redirect.com",
                    "domains": None,
                },
                follow_redirects=False,
            )

        # Redirect is optional
        with client.mock_mgmt_post(make_response()) as mock_post:
            result = await client.invoke(
                client.mgmt.sso.configure(
                    "tenant-id",
                    "https://idp.com",
                    "entity-id",
                    "cert",
                    "",
                    ["domain.com"],
                )
            )
            assert result is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_settings_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "idpURL": "https://idp.com",
                    "entityId": "entity-id",
                    "idpCert": "cert",
                    "redirectURL": "",
                    "domains": ["domain.com"],
                },
                follow_redirects=False,
            )

    async def test_configure_via_metadata(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(
                    client.mgmt.sso.configure_via_metadata(
                        "tenant-id",
                        "https://idp-meta.com",
                        "https://redirect.com",
                        ["domain.com"],
                    )
                )

        # Test success flow
        with client.mock_mgmt_post(make_response()) as mock_post:
            result = await client.invoke(
                client.mgmt.sso.configure_via_metadata(
                    "tenant-id",
                    "https://idp-meta.com",
                    "https://redirect.com",
                    ["domain.com"],
                )
            )
            assert result is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_metadata_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "idpMetadataURL": "https://idp-meta.com",
                    "redirectURL": "https://redirect.com",
                    "domains": ["domain.com"],
                },
                follow_redirects=False,
            )

        # Test partial arguments
        with client.mock_mgmt_post(make_response()) as mock_post:
            result = await client.invoke(
                client.mgmt.sso.configure_via_metadata(
                    "tenant-id",
                    "https://idp-meta.com",
                )
            )
            assert result is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_metadata_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "idpMetadataURL": "https://idp-meta.com",
                    "redirectURL": None,
                    "domains": None,
                },
                follow_redirects=False,
            )

    async def test_mapping(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(
                    client.mgmt.sso.mapping(
                        "tenant-id",
                        [RoleMapping(["a", "b"], "role")],
                        AttributeMapping(name="UName"),
                    )
                )

        # Test success flow
        with client.mock_mgmt_post(make_response()) as mock_post:
            result = await client.invoke(
                client.mgmt.sso.mapping(
                    "tenant-id",
                    [RoleMapping(["a", "b"], "role")],
                    AttributeMapping(name="UName"),
                )
            )
            assert result is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_mapping_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "roleMappings": [{"groups": ["a", "b"], "roleName": "role"}],
                    "attributeMapping": {
                        "name": "UName",
                        "email": None,
                        "phoneNumber": None,
                        "group": None,
                        "givenName": None,
                        "middleName": None,
                        "familyName": None,
                        "picture": None,
                        "customAttributes": None,
                    },
                },
                follow_redirects=False,
            )

    async def test_recalculate_sso_mappings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.sso.recalculate_sso_mappings("tenant-id"))

        # Test success flow with sso_id
        with client.mock_mgmt_post(make_response({"affectedUserIds": ["user1", "user2", "user3"]})) as mock_post:
            await client.invoke(client.mgmt.sso.recalculate_sso_mappings("tenant-id", "sso-456"))
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_recalculate_mappings_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "ssoId": "sso-456",
                },
                follow_redirects=False,
            )

        # Test success flow without sso_id
        with client.mock_mgmt_post(make_response({"affectedUserIds": ["user1"]})) as mock_post:
            await client.invoke(client.mgmt.sso.recalculate_sso_mappings("tenant-id"))
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_recalculate_mappings_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                },
                follow_redirects=False,
            )

    async def test_configure_sso_redirect_url(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(
                    client.mgmt.sso.configure_sso_redirect_url(
                        "tenant-id", saml_redirect_url="https://example.com/saml"
                    )
                )

        # Test success flow
        with client.mock_mgmt_post(make_response()) as mock_post:
            await client.invoke(
                client.mgmt.sso.configure_sso_redirect_url(
                    "tenant-id",
                    saml_redirect_url="https://example.com/saml",
                    oauth_redirect_url="https://example.com/oauth",
                    sso_id="sso123",
                )
            )

            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_redirect_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "samlRedirectUrl": "https://example.com/saml",
                    "oauthRedirectUrl": "https://example.com/oauth",
                    "ssoId": "sso123",
                },
                follow_redirects=False,
            )

    async def test_load_all_settings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_get(make_response(status=500)) as mock_get:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.sso.load_all_settings("tenant-id"))

        # Test success flow
        resp_data = json.loads("""[{"tenant": {"id": "T2AAAA"}, "saml": {}}]""")
        with client.mock_mgmt_get(make_response(resp_data)) as mock_get:
            resp = await client.invoke(client.mgmt.sso.load_all_settings("T2AAAA"))
            assert isinstance(resp, list)

            assert_http_called(
                mock_get,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_load_all_settings_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params={"tenantId": "T2AAAA"},
                follow_redirects=True,
            )

    async def test_configure_auth_type(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flow
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.sso.configure_auth_type("tenant-id", "none"))

        # Test success flow (disable a specific configuration)
        with client.mock_mgmt_post(make_response()) as mock_post:
            result = await client.invoke(client.mgmt.sso.configure_auth_type("tenant-id", "none", sso_id="sso-1"))
            assert result is None
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_configure_auth_type_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "authType": "none",
                    "ssoId": "sso-1",
                },
                follow_redirects=False,
            )

        # Test success flow (the default configuration carries no ssoId)
        with client.mock_mgmt_post(make_response()) as mock_post:
            await client.invoke(client.mgmt.sso.configure_auth_type("tenant-id", "saml"))
            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_configure_auth_type_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "tenant-id",
                    "authType": "saml",
                },
                follow_redirects=False,
            )

    async def test_new_settings(self, client_factory):
        client = client_factory.make(PROJECT_ID, PUBLIC_KEY_DICT, False, "key")

        # Test failed flows
        with client.mock_mgmt_post(make_response(status=500)) as mock_post:
            with pytest.raises(AuthException):
                await client.invoke(client.mgmt.sso.new_settings("tenant-id", "My SSO"))

        # Test success flow
        resp_data = json.loads("""{"tenant": {"id": "T2AAAA"}, "saml": {}}""")
        with client.mock_mgmt_post(make_response(resp_data)) as mock_post:
            resp = await client.invoke(client.mgmt.sso.new_settings("T2AAAA", "My SSO", sso_id="sso123"))
            assert resp.get("tenant", {}).get("id") == "T2AAAA"

            assert_http_called(
                mock_post,
                client.mode,
                f"{DEFAULT_BASE_URL}{MgmtV1.sso_new_settings_path}",
                headers={
                    **default_headers,
                    "Authorization": f"Bearer {PROJECT_ID}:key",
                    "x-descope-project-id": PROJECT_ID,
                },
                params=None,
                json={
                    "tenantId": "T2AAAA",
                    "displayName": "My SSO",
                    "ssoId": "sso123",
                },
                follow_redirects=False,
            )
