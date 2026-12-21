from __future__ import annotations

from typing import Any, List, Optional

from descope._http_base import AsyncHTTPBase
from descope.management._tenant_base import TenantBase
from descope.management.common import (
    MgmtV1,
    SessionExpirationUnit,
    SSOSetupSuiteSettings,
    TenantAuthType,
)


class TenantAsync(TenantBase, AsyncHTTPBase):
    """Async counterpart of Tenant — all HTTP calls are coroutines."""

    async def create(
        self,
        name: str,
        id: Optional[str] = None,
        self_provisioning_domains: Optional[List[str]] = None,
        custom_attributes: Optional[dict] = None,
        enforce_sso: Optional[bool] = False,
        enforce_sso_exclusions: Optional[List[str]] = None,
        federated_app_ids: Optional[List[str]] = None,
        disabled: Optional[bool] = False,
    ) -> dict:
        """
        Create a new tenant with the given name. Tenant IDs are provisioned automatically, but can be provided
        explicitly if needed. Both the name and ID must be unique per project.

        Args:
        name (str): The tenant's name
        id (str): Optional tenant ID.
        self_provisioning_domains (List[str]): An optional list of domain that are associated with this tenant.
            Users authenticating from these domains will be associated with this tenant.
        custom_attributes (dict): Optional, set the different custom attributes values of the keys that were previously configured in Descope console app
        enforce_sso (bool): Optional, login to the tenant is possible only using the configured sso
        enforce_sso_exclusions (List[str]): Optional, list of user IDs excluded from SSO enforcement
        federated_app_ids (List[str]): Optional, list of federated application IDs
        disabled (bool): Optional, login to the tenant will be disabled

        Return value (dict):
        Return dict in the format
             {"id": <id>}

        Raise:
        AuthException: raised if creation operation fails
        """
        self_provisioning_domains = [] if self_provisioning_domains is None else self_provisioning_domains

        response = await self._http.post(
            MgmtV1.tenant_create_path,
            body=TenantBase._compose_create_update_body(
                name,
                id,
                self_provisioning_domains,
                custom_attributes,
                enforce_sso,
                enforce_sso_exclusions,
                federated_app_ids,
                disabled,
            ),
        )
        return response.json()

    async def update(
        self,
        id: str,
        name: str,
        self_provisioning_domains: Optional[List[str]] = None,
        custom_attributes: Optional[dict] = None,
        enforce_sso: Optional[bool] = False,
        enforce_sso_exclusions: Optional[List[str]] = None,
        federated_app_ids: Optional[List[str]] = None,
        disabled: Optional[bool] = False,
    ):
        """
        Update an existing tenant with the given name and domains. IMPORTANT: All parameters are used as overrides
        to the existing tenant. Empty fields will override populated fields. Use carefully.

        Args:
        id (str): The ID of the tenant to update.
        name (str): Updated tenant name
        self_provisioning_domains (List[str]): An optional list of domain that are associated with this tenant.
            Users authenticating from these domains will be associated with this tenant.
        custom_attributes (dict): Optional, set the different custom attributes values of the keys that were previously configured in Descope console app
        enforce_sso (bool): Optional, login to the tenant is possible only using the configured sso
        enforce_sso_exclusions (List[str]): Optional, list of user IDs excluded from SSO enforcement
        federated_app_ids (List[str]): Optional, list of federated application IDs
        disabled (bool): Optional, login to the tenant will be disabled

        Raise:
        AuthException: raised if creation operation fails
        """
        self_provisioning_domains = [] if self_provisioning_domains is None else self_provisioning_domains

        await self._http.post(
            MgmtV1.tenant_update_path,
            body=TenantBase._compose_create_update_body(
                name,
                id,
                self_provisioning_domains,
                custom_attributes,
                enforce_sso,
                enforce_sso_exclusions,
                federated_app_ids,
                disabled,
            ),
        )

    async def patch_tenant(
        self,
        id: str,
        name: Optional[str] = None,
        self_provisioning_domains: Optional[List[str]] = None,
        custom_attributes: Optional[dict] = None,
        disabled: Optional[bool] = None,
        enforce_sso: Optional[bool] = None,
        enforce_sso_exclusions: Optional[List[str]] = None,
        federated_app_ids: Optional[List[str]] = None,
        role_inheritance: Optional[str] = None,
    ) -> None:
        """
        Patch an existing tenant. Only the given fields will be updated; omitted fields are left unchanged.

        Args:
        id (str): The ID of the tenant to patch.
        name (str): Optional updated tenant name.
        self_provisioning_domains (List[str]): Optional list of domains associated with this tenant.
            Users authenticating from these domains will be associated with this tenant.
        custom_attributes (dict): Optional, set the different custom attributes values of the keys that were previously configured in Descope console app
        disabled (bool): Optional, login to the tenant will be disabled
        enforce_sso (bool): Optional, login to the tenant is possible only using the configured sso
        enforce_sso_exclusions (List[str]): Optional, list of user IDs excluded from SSO enforcement
        federated_app_ids (List[str]): Optional, list of federated application IDs
        role_inheritance (str): Optional, role inheritance setting for the tenant

        Raise:
        AuthException: raised if patch operation fails
        """
        await self._http.patch(
            MgmtV1.tenant_patch_path,
            body=TenantBase._compose_patch_body(
                id,
                name,
                self_provisioning_domains,
                custom_attributes,
                disabled,
                enforce_sso,
                enforce_sso_exclusions,
                federated_app_ids,
                role_inheritance,
            ),
        )

    async def update_settings(
        self,
        id: str,
        self_provisioning_domains: List[str],
        domains: Optional[List[str]] = None,
        auth_type: Optional[TenantAuthType] = None,
        session_settings_enabled: Optional[bool] = None,
        refresh_token_expiration: Optional[int] = None,
        refresh_token_expiration_unit: Optional[SessionExpirationUnit] = None,
        session_token_expiration: Optional[int] = None,
        session_token_expiration_unit: Optional[SessionExpirationUnit] = None,
        stepup_token_expiration: Optional[int] = None,
        stepup_token_expiration_unit: Optional[SessionExpirationUnit] = None,
        enable_inactivity: Optional[bool] = None,
        inactivity_time: Optional[int] = None,
        inactivity_time_unit: Optional[SessionExpirationUnit] = None,
        JITDisabled: Optional[bool] = None,
        sso_setup_suite_settings: Optional[SSOSetupSuiteSettings] = None,
        enforce_sso: Optional[bool] = None,
        enforce_sso_exclusions: Optional[List[str]] = None,
        federated_app_ids: Optional[List[str]] = None,
        ignore_domain_verification: bool = False,
    ):
        """
        Update an existing tenant's session settings.

        Args:
            id (str): The ID of the tenant to update.
            self_provisioning_domains (List[str]): Domains for self-provisioning.
            domains (Optional[List[str]]): List of domains associated with the tenant.
            auth_type (Optional[TenantAuthType]): Authentication type for the tenant.
            session_settings_enabled (Optional[bool]): Whether session settings are enabled.
            refresh_token_expiration (Optional[int]): Expiration time for refresh tokens.
            refresh_token_expiration_unit (Optional[SessionExpirationUnit]): Unit for refresh token expiration.
            session_token_expiration (Optional[int]): Expiration time for session tokens.
            session_token_expiration_unit (Optional[SessionExpirationUnit]): Unit for session token expiration.
            stepup_token_expiration (Optional[int]): Expiration time for step-up tokens.
            stepup_token_expiration_unit (Optional[SessionExpirationUnit]): Unit for step-up token expiration.
            enable_inactivity (Optional[bool]): Whether inactivity timeout is enabled.
            inactivity_time (Optional[int]): Inactivity timeout duration.
            inactivity_time_unit (Optional[SessionExpirationUnit]): Unit for inactivity timeout.
            JITDisabled (Optional[bool]): Whether JIT is disabled.
            sso_setup_suite_settings (Optional[SSOSetupSuiteSettings]): SSO Setup Suite configuration.
            enforce_sso (Optional[bool]): Whether to enforce SSO for the tenant.
            enforce_sso_exclusions (Optional[List[str]]): List of user IDs excluded from SSO enforcement.
            federated_app_ids (Optional[List[str]]): List of federated application IDs.
            ignore_domain_verification (bool): Skip the DNS TXT record check for the domains this request adds, even when the project requires verified SSO domains. Sent only when True.

        Raise:
            AuthException: raised if update operation fails
        """
        body: dict[str, Any] = {
            "tenantId": id,
            "selfProvisioningDomains": self_provisioning_domains,
            "domains": domains,
            "authType": auth_type,
            "enabled": session_settings_enabled,
            "refreshTokenExpiration": refresh_token_expiration,
            "refreshTokenExpirationUnit": refresh_token_expiration_unit,
            "sessionTokenExpiration": session_token_expiration,
            "sessionTokenExpirationUnit": session_token_expiration_unit,
            "stepupTokenExpiration": stepup_token_expiration,
            "stepupTokenExpirationUnit": stepup_token_expiration_unit,
            "enableInactivity": enable_inactivity,
            "inactivityTime": inactivity_time,
            "inactivityTimeUnit": inactivity_time_unit,
            "JITDisabled": JITDisabled,
            "ssoSetupSuiteSettings": (sso_setup_suite_settings.to_dict() if sso_setup_suite_settings else None),
            "enforceSSO": enforce_sso,
            "enforceSSOExclusions": enforce_sso_exclusions,
            "federatedAppIds": federated_app_ids,
        }

        body = {k: v for k, v in body.items() if v is not None}
        if ignore_domain_verification:
            body["ignoreDomainVerification"] = True

        await self._http.post(MgmtV1.tenant_settings_path, body=body, params=None)

    async def update_default_roles(
        self,
        tenant_id: str,
        role_names: List[str],
    ) -> None:
        """
        Set which project default roles apply to new users in this tenant.

        Args:
        tenant_id (str): The ID of the tenant to update.
        role_names (List[str]): List of role names to set as tenant default roles.

        Raise:
        AuthException: raised if update operation fails
        """
        await self._http.post(
            MgmtV1.tenant_update_default_roles_path,
            body={"id": tenant_id, "defaultRoles": role_names},
        )

    async def delete(
        self,
        id: str,
        cascade: bool = False,
    ):
        """
        Delete an existing tenant. IMPORTANT: This action is irreversible. Use carefully.

        Args:
        id (str): The ID of the tenant that's to be deleted.

        Raise:
        AuthException: raised if creation operation fails
        """
        await self._http.post(
            MgmtV1.tenant_delete_path,
            body={"id": id, "cascade": cascade},
        )

    async def load(
        self,
        id: str,
    ) -> dict:
        """
        Load tenant by id.

        Args:
        id (str): The ID of the tenant to load.

        Return value (dict):
        Return dict in the format
             {"id": <id>, "name": <name>, "selfProvisioningDomains": [], "customAttributes: {}, "createdTime": <timestamp>}
        Containing the loaded tenant information.

        Raise:
        AuthException: raised if load operation fails
        """
        response = await self._http.get(
            MgmtV1.tenant_load_path,
            params={"id": id},
        )
        return response.json()

    async def load_settings(
        self,
        id: str,
    ) -> dict:
        """
        Load tenant session settings by id.

        Args:
        id (str): The ID of the tenant to load session settings for.

        Return value (dict):
        Return dict in the format
            { "domains":<list[str]>, "selfProvisioningDomains":<list[str]>, "authType":<str>,
             "enabled":<bool>, "refreshTokenExpiration":<int>, "refreshTokenExpirationUnit":<str>,
             "sessionTokenExpiration":<int>, "sessionTokenExpirationUnit":<str>,
             "stepupTokenExpiration":<int>, "stepupTokenExpirationUnit":<str>,
             "enableInactivity":<bool>, "inactivityTime":<int>, "inactivityTimeUnit":<str>,
             "JITDisabled":<bool>, "ssoSetupSuiteSettings":<dict> }
        Containing the loaded tenant session settings.

        Raise:
        AuthException: raised if load operation fails
        """
        response = await self._http.get(
            MgmtV1.tenant_settings_path,
            params={"id": id},
        )
        return response.json()

    async def load_all(
        self,
    ) -> dict:
        """
        Load all tenants.

        Return value (dict):
        Return dict in the format
             {"tenants": [{"id": <id>, "name": <name>, "selfProvisioningDomains": [], customAttributes: {}, "createdTime": <timestamp>}]}
        Containing the loaded tenant information.

        Raise:
        AuthException: raised if load operation fails
        """
        response = await self._http.get(
            MgmtV1.tenant_load_all_path,
        )
        return response.json()

    async def search_all(
        self,
        ids: Optional[List[str]] = None,
        names: Optional[List[str]] = None,
        self_provisioning_domains: Optional[List[str]] = None,
        custom_attributes: Optional[dict] = None,
    ) -> dict:
        """
        Search all tenants.

        Args:
        ids (List[str]): Optional list of tenant IDs to filter by
        names (List[str]): Optional list of names to filter by
        self_provisioning_domains (List[str]): Optional list of self provisioning domains to filter by
        custom_attributes (dict): Optional search for a attribute with a given value

        Return value (dict):
        Return dict in the format
             {"tenants": [{"id": <id>, "name": <name>, "selfProvisioningDomains": [], customAttributes:{}}]}
        Containing the loaded tenant information.

        Raise:
        AuthException: raised if load operation fails
        """
        response = await self._http.post(
            MgmtV1.tenant_search_all_path,
            body={
                "tenantIds": ids,
                "tenantNames": names,
                "tenantSelfProvisioningDomains": self_provisioning_domains,
                "customAttributes": custom_attributes,
            },
        )
        return response.json()

    async def generate_sso_configuration_link(
        self,
        tenant_id: str,
        expire_time: Optional[int] = None,
        email: Optional[str] = None,
        sso_id: Optional[str] = None,
        actor_id: Optional[str] = None,
    ) -> str:
        """
        Generate a tenant admin self-service link for SSO configuration.

        Args:
        tenant_id (str): Tenant ID to generate the link for.
        expire_time (int): Optional expiration duration in seconds. For a link valid for 6 hours, use 21600.
        email (str): Optional email address associated with the admin.
        sso_id (str): Optional SSO identifier for the tenant.
        actor_id (str): Optional id recorded as the audit actor for actions performed inside the
            SSO Setup Suite (instead of the temporary user). It is used as-is for audit attribution
            and is not validated.

        Return value (str):
        Returns the admin SSO configuration link as a string.

        Raise:
        AuthException: raised if generation operation fails
        """
        body: dict[str, Any] = {"tenantId": tenant_id}
        if expire_time is not None:
            body["expireTime"] = expire_time
        if email is not None:
            body["email"] = email
        if sso_id is not None:
            body["ssoId"] = sso_id
        if actor_id is not None:
            body["actorId"] = actor_id

        response = await self._http.post(
            MgmtV1.tenant_generate_sso_configuration_link_path,
            body=body,
        )
        result = response.json()
        return result.get("adminSSOConfigurationLink", "")

    async def revoke_sso_configuration_link(
        self,
        tenant_id: str,
        sso_id: Optional[str] = None,
    ):
        """
        Revoke a tenant admin self-service link for SSO configuration.

        Args:
        tenant_id (str): Tenant ID to revoke the link for.
        sso_id (str): Optional SSO identifier for the tenant.

        Raise:
        AuthException: raised if revoke operation fails
        """
        body: dict[str, Any] = {"tenantId": tenant_id}
        if sso_id is not None:
            body["ssoId"] = sso_id

        await self._http.post(
            MgmtV1.tenant_revoke_sso_configuration_link_path,
            body=body,
        )

    async def get_domain_verification_record(
        self,
        tenant_id: str,
        domain: str,
    ) -> dict:
        """
        Get the DNS TXT record that proves ownership of a domain for a tenant's SSO.
        Publish one of the returned TXT values on the domain, then call verify_domain.

        Args:
        tenant_id (str): The ID of the tenant that owns the domain.
        domain (str): The domain (hostname) to verify, e.g. "acme.com".

        Return value (dict):
        Return dict in the format
             {"domain": <domain>, "txtValues": [<str>]}

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.tenant_domain_verification_record_path,
            body={"tenantId": tenant_id, "domain": domain},
        )
        return response.json()

    async def verify_domain(
        self,
        tenant_id: str,
        domain: str,
    ) -> dict:
        """
        Verify a tenant's domain by looking up its DNS TXT record
        (see get_domain_verification_record). This is a read-only check of the current
        DNS state: nothing is saved. When the project requires verified SSO domains, the
        TXT record is checked again when the domain is added to the tenant, so keep it
        published until then.

        Args:
        tenant_id (str): The ID of the tenant that owns the domain.
        domain (str): The domain (hostname) to verify, e.g. "acme.com".

        Return value (dict):
        Return dict in the format
             {"domain": <domain>, "verified": True}

        Raise:
        AuthException: raised if the operation fails, including when the TXT record is not found
        """
        response = await self._http.post(
            MgmtV1.tenant_domain_verify_path,
            body={"tenantId": tenant_id, "domain": domain},
        )
        return response.json()
