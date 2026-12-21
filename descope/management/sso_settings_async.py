from __future__ import annotations

from typing import List, Optional

from descope._http_base import AsyncHTTPBase
from descope.management._sso_settings_base import SSOSettingsBase
from descope.management.common import MgmtV1
from descope.management.sso_settings import (
    AttributeMapping,
    RoleMapping,
    SSOOIDCSettings,
    SSOSAMLSettings,
    SSOSAMLSettingsByMetadata,
    XAASettings,
)


class SSOSettingsAsync(SSOSettingsBase, AsyncHTTPBase):
    """Async counterpart of SSOSettings — all HTTP calls are coroutines."""

    async def load_settings(
        self,
        tenant_id: str,
    ) -> dict:
        """
        Load SSO setting for the provided tenant_id.

        Args:
        tenant_id (str): The tenant ID of the desired SSO Settings

        Return value (dict):
        Containing the loaded SSO settings information.
        Return dict in the format:
             {"tenant": {"id": "T2AAAA", "name": "myTenantName", "selfProvisioningDomains": [], "customAttributes": {}, "authType": "saml", "domains": ["lulu", "kuku"]}, "saml": {"idpEntityId": "", "idpSSOUrl": "", "idpCertificate": "", "idpAdditionalCertificates": [], "idpMetadataUrl": "https://dummy.com/metadata", "spEntityId": "", "spACSUrl": "", "spCertificate": "", "attributeMapping": {"name": "name", "email": "email", "username": "", "phoneNumber": "phone", "group": "", "givenName": "", "middleName": "", "familyName": "", "picture": "", "customAttributes": {}}, "groupsMapping": [], "redirectUrl": ""}, "oidc": {"name": "", "clientId": "", "clientSecret": "", "redirectUrl": "", "authUrl": "", "tokenUrl": "", "userDataUrl": "", "scope": [], "JWKsUrl": "", "userAttrMapping": {"loginId": "sub", "username": "", "name": "name", "email": "email", "phoneNumber": "phone_number", "verifiedEmail": "email_verified", "verifiedPhone": "phone_number_verified", "picture": "picture", "givenName": "given_name", "middleName": "middle_name", "familyName": "family_name"}, "manageProviderTokens": False, "callbackDomain": "", "prompt": [], "grantType": "authorization_code", "issuer": ""}}

        The "saml" settings also hold "acceptedAudiences": the audience values a SAML assertion may carry in place of the SP entity ID.

        The "saml" settings also hold the SAML Single Logout (SLO) settings: "singleLogoutEnabled", "idpSingleLogoutUrl" (the IdP's SingleLogoutService URL), and "spSingleLogoutUrl" (read-only, Descope's single logout URL to configure in the IdP).

        Raise:
        AuthException: raised if load configuration operation fails
        """
        response = await self._http.get(
            uri=MgmtV1.sso_load_settings_path,
            params={"tenantId": tenant_id},
        )
        return response.json()

    async def recalculate_sso_mappings(
        self,
        tenant_id: str,
        sso_id: Optional[str] = None,
    ):
        """
        Recalculate SSO group to role mappings for all users in a tenant.

        This method triggers a recalculation of user roles based on the current SSO group mappings.
        It will update the roles for all users in the tenant who have SSO group mappings.

        Args:
        tenant_id (str): The tenant ID (required)
        sso_id (str): Optional, specify to recalculate mappings for a specific SSO configuration

        Raise:
        AuthException: raised if recalculation operation fails
        """
        body = {"tenantId": tenant_id}
        if sso_id:
            body["ssoId"] = sso_id

        await self._http.post(
            uri=MgmtV1.sso_recalculate_mappings_path,
            body=body,
        )

    async def configure_sso_redirect_url(
        self,
        tenant_id: str,
        saml_redirect_url: Optional[str] = None,
        oauth_redirect_url: Optional[str] = None,
        sso_id: Optional[str] = None,
    ):
        """
        Configure SSO redirect URLs for a tenant.
        This will override the existing redirect URLs for the tenant and will not affect any other SSO setting.

        Args:
        tenant_id (str): The tenant ID to be configured
        saml_redirect_url (str): Optional SAML redirect URL
        oauth_redirect_url (str): Optional OAuth redirect URL
        sso_id (str): Optional SSO identifier for multi-SSO configurations

        Raise:
        AuthException: raised if configuration operation fails
        """
        body = {"tenantId": tenant_id}
        if saml_redirect_url is not None:
            body["samlRedirectUrl"] = saml_redirect_url
        if oauth_redirect_url is not None:
            body["oauthRedirectUrl"] = oauth_redirect_url
        if sso_id:
            body["ssoId"] = sso_id

        await self._http.post(
            uri=MgmtV1.sso_redirect_path,
            body=body,
        )

    async def load_all_settings(
        self,
        tenant_id: str,
    ) -> dict:
        """
        Load all SSO settings for the provided tenant_id (for multi-SSO usage).

        Args:
        tenant_id (str): The tenant ID of the desired SSO Settings

        Return value (dict):
        Containing all loaded SSO settings information.

        Raise:
        AuthException: raised if load configuration operation fails
        """
        response = await self._http.get(
            uri=MgmtV1.sso_load_all_settings_path,
            params={"tenantId": tenant_id},
        )
        return response.json()

    async def new_settings(
        self,
        tenant_id: str,
        display_name: str,
        sso_id: Optional[str] = None,
    ) -> dict:
        """
        Create new SSO settings for a tenant.

        Args:
        tenant_id (str): The tenant ID to create settings for
        display_name (str): Display name for the SSO settings
        sso_id (str): Optional SSO identifier

        Return value (dict):
        Containing the created SSO settings information.

        Raise:
        AuthException: raised if creation operation fails
        """
        body = {
            "tenantId": tenant_id,
            "displayName": display_name,
        }
        if sso_id:
            body["ssoId"] = sso_id

        response = await self._http.post(
            uri=MgmtV1.sso_new_settings_path,
            body=body,
        )
        return response.json()

    async def delete_settings(
        self,
        tenant_id: str,
        sso_id: Optional[str] = None,
    ):
        """
        Delete SSO setting for the provided tenant_id.

        Args:
        tenant_id (str): The tenant ID of the desired SSO Settings to delete
        sso_id (str): Optional, the SSO configuration id (for multi-SSO). Omit for the default SSO configuration.

        Raise:
        AuthException: raised if delete operation fails
        """
        params = {"tenantId": tenant_id}
        if sso_id:
            params["ssoId"] = sso_id

        await self._http.delete(
            MgmtV1.sso_settings_path,
            params=params,
        )

    async def configure_oidc_settings(
        self,
        tenant_id: str,
        settings: SSOOIDCSettings,
        domains: Optional[List[str]] = None,
        ignore_domain_verification: bool = False,
    ):
        """
        Configure SSO OIDC settings for a tenant.

        Args:
        tenant_id (str): The tenant ID to be configured
        settings (SSOOIDCSettings): The OIDC settings to be configured for this tenant (all settings parameters are required).
        domains (List[str]): Optional,domains used to associate users authenticating via SSO with this tenant. Use empty list or None to reset them.
        ignore_domain_verification (bool): Optional, skip the DNS TXT record check for the domains this request adds, even when the project requires verified SSO domains. Sent only when True.

        Raise:
        AuthException: raised if configuration operation fails
        """

        await self._http.post(
            MgmtV1.sso_configure_oidc_settings,
            body=SSOSettingsAsync._compose_configure_oidc_settings_body(
                tenant_id, settings, domains, ignore_domain_verification
            ),
        )

    async def configure_saml_settings(
        self,
        tenant_id: str,
        settings: SSOSAMLSettings,
        redirect_url: Optional[str] = None,
        domains: Optional[List[str]] = None,
        ignore_domain_verification: bool = False,
    ):
        """
        Configure SSO SAML settings for a tenant.

        Args:
        tenant_id (str): The tenant ID to be configured
        settings (SSOSAMLSettings): The SAML settings to be configured for this tenant (all settings parameters are required).
            settings.default_sso_roles: use an empty list to clear the tenant's default SSO roles, or None to keep the stored ones.
        redirect_url (str): Optional,the Redirect URL to use after successful authentication, or empty string to reset it (if not given it has to be set when starting an SSO authentication via the request).
        domains (List[str]): Optional, domains used to associate users authenticating via SSO with this tenant. Use empty list or None to reset them.
        ignore_domain_verification (bool): Optional, skip the DNS TXT record check for the domains this request adds, even when the project requires verified SSO domains. Sent only when True.

        Raise:
        AuthException: raised if configuration operation fails
        """

        await self._http.post(
            MgmtV1.sso_configure_saml_settings,
            body=SSOSettingsAsync._compose_configure_saml_settings_body(
                tenant_id, settings, redirect_url, domains, ignore_domain_verification
            ),
        )

    async def configure_saml_settings_by_metadata(
        self,
        tenant_id: str,
        settings: SSOSAMLSettingsByMetadata,
        redirect_url: Optional[str] = None,
        domains: Optional[List[str]] = None,
        ignore_domain_verification: bool = False,
    ):
        """
        Configure SSO SAML settings for a tenant by fetching them from an IDP metadata URL.

        Args:
        tenant_id (str): The tenant ID to be configured
        settings (SSOSAMLSettingsByMetadata): The SAML settings to be configured for this tenant (all settings parameters are required).
            settings.default_sso_roles: use an empty list to clear the tenant's default SSO roles, or None to keep the stored ones.
        redirect_url (str): Optional, the Redirect URL to use after successful authentication, or empty string to reset it (if not given it has to be set when starting an SSO authentication via the request).
        domains (List[str]): Optional, domains used to associate users authenticating via SSO with this tenant. Use empty list or None to reset them.
        ignore_domain_verification (bool): Optional, skip the DNS TXT record check for the domains this request adds, even when the project requires verified SSO domains. Sent only when True.

        Raise:
        AuthException: raised if configuration operation fails
        """

        await self._http.post(
            MgmtV1.sso_configure_saml_by_metadata_settings,
            body=SSOSettingsAsync._compose_configure_saml_settings_by_metadata_body(
                tenant_id, settings, redirect_url, domains, ignore_domain_verification
            ),
        )

    async def configure_auth_type(
        self,
        tenant_id: str,
        auth_type: str,
        sso_id: Optional[str] = None,
    ):
        """
        Set the authentication type of a single SSO configuration, leaving its stored SAML/OIDC
        settings, mappings and domains untouched.

        Args:
        tenant_id (str): The tenant ID the configuration belongs to
        auth_type (str): "none" disables the configuration without deleting it, "saml" or "oidc"
            enable it on that protocol with its stored settings, so re-enabling needs no payload.
        sso_id (str): Optional, the SSO configuration id (for multi-SSO). Omit for the default SSO configuration.

        Raise:
        AuthException: raised if configuration operation fails
        """
        await self._http.post(
            MgmtV1.sso_configure_auth_type_path,
            body=SSOSettingsAsync._compose_configure_auth_type_body(tenant_id, auth_type, sso_id),
        )

    async def configure_xaa_settings(
        self,
        tenant_id: str,
        settings: XAASettings,
        sso_id: Optional[str] = None,
    ):
        """
        Configure Cross-App Access (XAA / ID-JAG) trust settings for a single SSO configuration of a tenant.

        Args:
        tenant_id (str): The tenant ID to be configured
        settings (XAASettings): The trusted issuers + grant configuration together with the config-level
            shared group/role mapping. The shared mapping is shared across SAML / OIDC / SCIM / XAA for the sso_id.
        sso_id (str): Optional, the SSO configuration id (for multi-SSO). Omit for the default SSO configuration.

        Raise:
        AuthException: raised if configuration operation fails
        """
        await self._http.post(
            MgmtV1.sso_configure_xaa_settings,
            body=SSOSettingsAsync._compose_configure_xaa_settings_body(tenant_id, settings, sso_id),
        )

    async def load_xaa_settings(
        self,
        tenant_id: str,
        sso_id: Optional[str] = None,
    ) -> dict:
        """
        Load the Cross-App Access (XAA / ID-JAG) trust settings for a single SSO configuration of a tenant.

        Args:
        tenant_id (str): The tenant ID of the desired XAA settings
        sso_id (str): Optional, the SSO configuration id (for multi-SSO). Omit for the default SSO configuration.

        Return value (dict):
        Containing the loaded XAA settings, including the read-only project-level audience a requesting
        application must present in its ID-JAG token. The audience carries no tenant segment - it equals
        the issuer the project publishes - so the identity provider must send the tenant id in the
        token's aud_tenant claim.

        Raise:
        AuthException: raised if load operation fails
        """
        params = {"tenantId": tenant_id}
        if sso_id:
            params["ssoId"] = sso_id
        response = await self._http.get(
            uri=MgmtV1.sso_configure_xaa_settings,
            params=params,
        )
        return response.json()

    async def load_all_xaa_settings(
        self,
        tenant_id: str,
    ) -> dict:
        """
        Load the Cross-App Access (XAA / ID-JAG) trust settings for every SSO configuration of a tenant.

        Args:
        tenant_id (str): The tenant ID of the desired XAA settings

        Return value (dict):
        Containing all loaded XAA settings under the ``XAASettings`` key.

        Raise:
        AuthException: raised if load operation fails
        """
        response = await self._http.get(
            uri=MgmtV1.sso_load_all_xaa_settings,
            params={"tenantId": tenant_id},
        )
        return response.json()

    async def delete_xaa_settings(
        self,
        tenant_id: str,
        sso_id: Optional[str] = None,
    ):
        """
        Delete the Cross-App Access (XAA / ID-JAG) trust settings of a single SSO configuration of a tenant.

        Args:
        tenant_id (str): The tenant ID of the desired XAA settings to delete
        sso_id (str): Optional, the SSO configuration id (for multi-SSO). Omit for the default SSO configuration.

        Raise:
        AuthException: raised if delete operation fails
        """
        params = {"tenantId": tenant_id}
        if sso_id:
            params["ssoId"] = sso_id
        await self._http.delete(
            MgmtV1.sso_configure_xaa_settings,
            params=params,
        )

    # DEPRECATED
    async def get_settings(
        self,
        tenant_id: str,
    ) -> dict:
        """
        DEPRECATED (use load_settings(..) function instead)

        Get SSO setting for the provided tenant_id.

        Args:
        tenant_id (str): The tenant ID of the desired SSO Settings

        Return value (dict):
        Containing the loaded SSO settings information.

        Raise:
        AuthException: raised if configuration operation fails
        """
        response = await self._http.get(
            uri=MgmtV1.sso_settings_path,
            params={"tenantId": tenant_id},
        )
        return response.json()

    # DEPRECATED
    async def configure(
        self,
        tenant_id: str,
        idp_url: str,
        entity_id: str,
        idp_cert: str,
        redirect_url: str,
        domains: Optional[List[str]] = None,
    ) -> None:
        """
        DEPRECATED (use configure_saml_settings(..) function instead)

        Configure SSO setting for a tenant manually. Alternatively, `configure_via_metadata` can be used instead.

        Args:
        tenant_id (str): The tenant ID to be configured
        idp_url (str): The URL for the identity provider.
        entity_id (str): The entity ID (in the IDP).
        idp_cert (str): The certificate provided by the IDP.
        redirect_url (str): The Redirect URL to use after successful authentication, or empty string to reset it.
        domain (List[str]): domains used to associate users authenticating via SSO with this tenant. Use empty list or None to reset them.

        Raise:
        AuthException: raised if configuration operation fails
        """
        await self._http.post(
            MgmtV1.sso_settings_path,
            body=SSOSettingsAsync._compose_configure_body(
                tenant_id, idp_url, entity_id, idp_cert, redirect_url, domains
            ),
        )

    # DEPRECATED
    async def configure_via_metadata(
        self,
        tenant_id: str,
        idp_metadata_url: str,
        redirect_url: Optional[str] = None,
        domains: Optional[List[str]] = None,
    ):
        """
        DEPRECATED (use configure_saml_settings_by_metadata(..) function instead)

        Configure SSO setting for am IDP metadata URL. Alternatively, `configure` can be used instead.

        Args:
        tenant_id (str): The tenant ID to be configured
        idp_metadata_url (str): The URL to fetch SSO settings from.
        redirect_url (str): The Redirect URL to use after successful authentication, or empty string to reset it.
        domains (List[str]): domains used to associate users authenticating via SSO with this tenant. Use empty list or None to reset them.

        Raise:
        AuthException: raised if configuration operation fails
        """
        await self._http.post(
            MgmtV1.sso_metadata_path,
            body=SSOSettingsAsync._compose_metadata_body(tenant_id, idp_metadata_url, redirect_url, domains),
        )

    # DEPRECATED
    async def mapping(
        self,
        tenant_id: str,
        role_mappings: Optional[List[RoleMapping]] = None,
        attribute_mapping: Optional[AttributeMapping] = None,
    ):
        """
        DEPRECATED (use configure_saml_settings(..) or configure_saml_settings_by_metadata(..) functions instead)

        Configure SSO role mapping from the IDP groups to the Descope roles.

        Args:
        tenant_id (str): The tenant ID to be configured
        role_mappings (List[RoleMapping]): A mapping between IDP groups and Descope roles.
        attribute_mapping (AttributeMapping): A mapping between IDP user attributes and descope attributes.

        Raise:
        AuthException: raised if configuration operation fails
        """
        await self._http.post(
            MgmtV1.sso_mapping_path,
            body=SSOSettingsAsync._compose_mapping_body(tenant_id, role_mappings, attribute_mapping),
        )
