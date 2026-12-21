# This is not part of the public API but a code helper
from __future__ import annotations

from typing import Any, List, Optional

from descope.management.common import SCIMKeyRevokeMode


def _without_none(body: dict[str, Any]) -> dict[str, Any]:
    # Only None is dropped: [] and 0 carry meaning (clear IPs, never expire)
    return {k: v for k, v in body.items() if v is not None}


class SCIMKeyBase:
    @staticmethod
    def _compose_create_body(
        tenant_id: str,
        sso_id: Optional[str],
        name: Optional[str],
        description: Optional[str],
        expire_time: Optional[int],
        permitted_ips: Optional[List[str]],
    ) -> dict:
        return _without_none(
            {
                "tenantId": tenant_id,
                "ssoId": sso_id,
                "name": name,
                "description": description,
                "expireTime": expire_time,
                "permittedIps": permitted_ips,
            }
        )

    @staticmethod
    def _compose_rotate_body(
        tenant_id: str,
        sso_id: Optional[str],
        name: Optional[str],
        description: Optional[str],
        expire_time: Optional[int],
        permitted_ips: Optional[List[str]],
        revoke_mode: SCIMKeyRevokeMode,
    ) -> dict:
        body = SCIMKeyBase._compose_create_body(tenant_id, sso_id, name, description, expire_time, permitted_ips)
        body["revokeMode"] = revoke_mode.value
        return body

    @staticmethod
    def _compose_update_body(
        tenant_id: str,
        key_id: str,
        sso_id: Optional[str],
        expire_time: Optional[int],
        permitted_ips: Optional[List[str]],
    ) -> dict:
        return _without_none(
            {
                "tenantId": tenant_id,
                "ssoId": sso_id,
                "keyId": key_id,
                "expireTime": expire_time,
                "permittedIps": permitted_ips,
            }
        )

    @staticmethod
    def _compose_revoke_body(tenant_id: str, sso_id: Optional[str], revoke_mode: SCIMKeyRevokeMode) -> dict:
        return _without_none({"tenantId": tenant_id, "ssoId": sso_id, "revokeMode": revoke_mode.value})

    @staticmethod
    def _compose_activate_body(tenant_id: str, key_ids: List[str], sso_id: Optional[str]) -> dict:
        return _without_none({"tenantId": tenant_id, "ssoId": sso_id, "keyIds": key_ids})

    @staticmethod
    def _compose_load_params(tenant_id: str, sso_id: Optional[str]) -> dict:
        return _without_none({"tenantId": tenant_id, "ssoId": sso_id})
