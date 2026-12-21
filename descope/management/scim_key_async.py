from __future__ import annotations

from typing import List, Optional

from descope._http_base import AsyncHTTPBase
from descope.management._scim_key_base import SCIMKeyBase
from descope.management.common import MgmtV1, SCIMKeyRevokeMode


class SCIMKeyAsync(SCIMKeyBase, AsyncHTTPBase):
    """Async counterpart of SCIMKey: all HTTP calls are coroutines."""

    async def create(
        self,
        tenant_id: str,
        sso_id: Optional[str] = None,
        name: Optional[str] = None,
        description: Optional[str] = None,
        expire_time: Optional[int] = None,
        permitted_ips: Optional[List[str]] = None,
    ) -> dict:
        """
        Create a SCIM access key for a tenant. Existing SCIM keys of the same SSO configuration
        stay valid.

        Args:
        tenant_id (str): The tenant the key provisions into.
        sso_id (str): Optional SSO configuration id. Omit it to target the tenant's default
            configuration, not every configuration.
        name (str): Optional key name. Defaults to a name derived from the tenant and SSO configuration.
        description (str): Optional key description.
        expire_time (int): Optional expiry in epoch seconds. Omitted or 0 means the key never expires.
            An expired key stops the identity provider from provisioning.
        permitted_ips (List[str]): Optional IPs or CIDR ranges the key may be used from.
            The tenant's permitted IPs apply either way.

        Return value (dict):
        Return dict in the format
            {"cleartext": <str>, "key": {}, "scimUrl": <str>, "revokedKeyIds": []}
        The cleartext is the bearer token to configure in the identity provider, alongside the scimUrl.
        It is only visible once. Save it immediately.

        Raise:
        AuthException: raised if create operation fails
        """
        response = await self._http.post(
            MgmtV1.scim_key_create_path,
            body=SCIMKeyBase._compose_create_body(tenant_id, sso_id, name, description, expire_time, permitted_ips),
        )
        return response.json()

    async def rotate(
        self,
        tenant_id: str,
        sso_id: Optional[str] = None,
        name: Optional[str] = None,
        description: Optional[str] = None,
        expire_time: Optional[int] = None,
        permitted_ips: Optional[List[str]] = None,
        revoke_mode: SCIMKeyRevokeMode = SCIMKeyRevokeMode.DELETE,
    ) -> dict:
        """
        Create a new SCIM access key for a tenant and revoke the tenant's existing SCIM keys of the
        same SSO configuration. SCIM provisioning fails until the identity provider is updated with
        the new bearer token.

        Args:
        tenant_id (str): The tenant to rotate.
        sso_id (str): Optional SSO configuration id. Omit it to target the tenant's default
            configuration, not every configuration.
        name (str): Optional name for the new key.
        description (str): Optional description for the new key.
        expire_time (int): Optional expiry in epoch seconds. Not inherited from the replaced key:
            omitted or 0 means the new key never expires.
        permitted_ips (List[str]): IPs or CIDR ranges the new key may be used from. None keeps the IPs
            of the key being replaced, [] gives the new key no IPs of its own, a list replaces them.
        revoke_mode (SCIMKeyRevokeMode): DELETE (default) deletes the replaced keys. DEACTIVATE disables
            them reversibly, so they can be restored with activate.

        Return value (dict):
        Return dict in the format
            {"cleartext": <str>, "key": {}, "scimUrl": <str>, "revokedKeyIds": []}
        The cleartext is only visible once. Save it immediately.

        Raise:
        AuthException: raised if rotate operation fails
        """
        response = await self._http.post(
            MgmtV1.scim_key_rotate_path,
            body=SCIMKeyBase._compose_rotate_body(
                tenant_id, sso_id, name, description, expire_time, permitted_ips, revoke_mode
            ),
        )
        return response.json()

    async def update(
        self,
        tenant_id: str,
        key_id: str,
        sso_id: Optional[str] = None,
        expire_time: Optional[int] = None,
        permitted_ips: Optional[List[str]] = None,
    ) -> dict:
        """
        Update the expiry and permitted IPs of a tenant's SCIM access key. Arguments left as None keep
        their current value. A key that only expired works again once its expiry is in the future.
        A deactivated key stays deactivated: call activate for it.

        Args:
        tenant_id (str): The tenant the key belongs to.
        key_id (str): The key to update, from load.
        sso_id (str): Optional SSO configuration id the key belongs to. Omit it to target the tenant's
            default configuration.
        expire_time (int): Expiry in epoch seconds. None keeps the current expiry, 0 makes the key
            never expire, any other value must be in the future.
        permitted_ips (List[str]): IPs or CIDR ranges the key may be used from. None keeps the current
            IPs, [] removes the key's own IPs, a list replaces them.

        Return value (dict):
        Return dict in the format
            {"key": {}}

        Raise:
        AuthException: raised if update operation fails
        """
        response = await self._http.post(
            MgmtV1.scim_key_update_path,
            body=SCIMKeyBase._compose_update_body(tenant_id, key_id, sso_id, expire_time, permitted_ips),
        )
        return response.json()

    async def revoke(
        self,
        tenant_id: str,
        sso_id: Optional[str] = None,
        revoke_mode: SCIMKeyRevokeMode = SCIMKeyRevokeMode.DELETE,
    ) -> dict:
        """
        Revoke every SCIM access key of a tenant for the given SSO configuration. SCIM provisioning
        for that configuration stops until a new key is created and configured in the identity provider.

        Args:
        tenant_id (str): The tenant to revoke.
        sso_id (str): Optional SSO configuration id. Omit it to target the tenant's default
            configuration, not every configuration.
        revoke_mode (SCIMKeyRevokeMode): DELETE (default) deletes the keys. DEACTIVATE disables them
            reversibly, so they can be restored with activate.

        Return value (dict):
        Return dict in the format
            {"revokedKeyIds": []}

        Raise:
        AuthException: raised if revoke operation fails
        """
        response = await self._http.post(
            MgmtV1.scim_key_revoke_path,
            body=SCIMKeyBase._compose_revoke_body(tenant_id, sso_id, revoke_mode),
        )
        return response.json()

    async def activate(
        self,
        tenant_id: str,
        key_ids: List[str],
        sso_id: Optional[str] = None,
    ) -> dict:
        """
        Re-enable deactivated SCIM access keys of a tenant. Deleted keys cannot be restored.

        Args:
        tenant_id (str): The tenant the keys belong to.
        key_ids (List[str]): The keys to activate, from load. 1 to 100 ids.
        sso_id (str): Optional SSO configuration id the keys belong to. Omit it to target the tenant's
            default configuration.

        Return value (dict):
        Return dict in the format
            {"activatedKeyIds": []}

        Raise:
        AuthException: raised if activate operation fails
        """
        response = await self._http.post(
            MgmtV1.scim_key_activate_path,
            body=SCIMKeyBase._compose_activate_body(tenant_id, key_ids, sso_id),
        )
        return response.json()

    async def load(
        self,
        tenant_id: str,
        sso_id: Optional[str] = None,
    ) -> dict:
        """
        Load the SCIM access keys of a tenant. Returns key metadata only, never the cleartext.

        Args:
        tenant_id (str): The tenant to load keys for.
        sso_id (str): Optional SSO configuration id. Omit it to load the keys of every configuration.

        Return value (dict):
        Return dict in the format
            {"keys": [{"key": {}, "ssoId": <str>}]}

        Raise:
        AuthException: raised if load operation fails
        """
        response = await self._http.get(
            uri=MgmtV1.scim_key_load_path,
            params=SCIMKeyBase._compose_load_params(tenant_id, sso_id),
        )
        return response.json()
