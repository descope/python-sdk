# This is not part of the public API but a code helper
from __future__ import annotations

from typing import List, Optional

from descope.exceptions import ERROR_TYPE_INVALID_ARGUMENT, AuthException
from descope.management.common import (
    AccessKeyResource,
    AssociatedTenant,
    access_key_resource_to_dict,
    associated_tenants_to_dict,
)


class AccessKeyBase:
    """Shared, I/O-free base for AccessKey management classes.

    Holds only static body composers — no network I/O, no ``__init__``.
    The two concrete subclasses add the network layer:

    - ``AccessKey(AccessKeyBase, HTTPBase)`` — sync
    - ``AccessKeyAsync(AccessKeyBase, AsyncHTTPBase)`` — async
    """

    @staticmethod
    def _compose_create_body(
        name: str,
        expire_time: int,
        role_names: List[str],
        key_tenants: List[AssociatedTenant],
        user_id: Optional[str] = None,
        custom_claims: Optional[dict] = None,
        description: Optional[str] = None,
        permitted_ips: Optional[List[str]] = None,
        custom_attributes: Optional[dict] = None,
        resource: Optional[AccessKeyResource] = None,
    ) -> dict:
        body = {
            "name": name,
            "expireTime": expire_time,
            "roleNames": role_names,
            "keyTenants": associated_tenants_to_dict(key_tenants),
            "userId": user_id,
            "customClaims": custom_claims,
            "description": description,
            "permittedIps": permitted_ips,
            "customAttributes": custom_attributes,
        }
        if resource is not None:
            body["resource"] = access_key_resource_to_dict(resource)
        return body

    @staticmethod
    def _apply_update_resource(
        body: dict,
        resource: Optional[AccessKeyResource],
        remove_resource: bool,
    ) -> None:
        if remove_resource:
            if resource is not None:
                raise AuthException(
                    400,
                    ERROR_TYPE_INVALID_ARGUMENT,
                    "remove_resource cannot be combined with resource",
                )
            # An empty resource is how the API removes the key's resource
            body["resource"] = {}
        elif resource is not None:
            resource_body = access_key_resource_to_dict(resource)
            if not resource_body:
                # Sent as is, an empty resource would remove the key's resource
                raise AuthException(
                    400,
                    ERROR_TYPE_INVALID_ARGUMENT,
                    "resource must have an id or scopes, pass remove_resource to remove the key's resource",
                )
            body["resource"] = resource_body
