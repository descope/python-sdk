from __future__ import annotations

from typing import List, Optional, Union

from descope._http_base import AsyncHTTPBase
from descope.management._group_base import GroupBase
from descope.management.common import MgmtV1
from descope.management.sso_settings import FGAGroupMappingRelation


class GroupAsync(GroupBase, AsyncHTTPBase):
    """Async counterpart of Group — all HTTP calls are coroutines."""

    async def load_all_groups(
        self,
        tenant_id: str,
        sso_id: Optional[str] = None,
    ) -> dict:
        """
        Load all groups for a specific tenant id.

        Args:
        tenant_id (str): Tenant ID to load groups from.
        sso_id (str): Optional SSO configuration id (ssoId) to load only groups that came from
            that SSO configuration. Use the reserved id "default_ssoid" for the tenant's default
            SSO configuration. When omitted, all the tenant's groups are returned.

        Return value (dict):
        Return dict in the format
             [
                {
                    "id": <group id>,
                    "display": <display name>,
                    "description": <description, custom groups only>,
                    "source": <"scim", "jit" or "custom">,
                    "ssoId": <sso configuration id, empty for custom groups>,
                    "roleNames": <list of role names, custom groups only>,
                    "fgaRelations": <list of FGA relations, custom groups only>,
                    "members":[
                        {
                            "loginId": <loginId>,
                            "userId": <userId>,
                            "display": <display name>
                        }
                    ]
                }
            ]
        Containing the loaded groups information.

        Raise:
        AuthException: raised if load operation fails
        """
        body = {
            "tenantId": tenant_id,
        }
        if sso_id is not None:
            body["ssoId"] = sso_id
        response = await self._http.post(
            MgmtV1.group_load_all_path,
            body=body,
        )
        return response.json()

    async def load_all_groups_for_members(
        self,
        tenant_id: str,
        user_ids: Optional[List[str]] = None,
        login_ids: Optional[List[str]] = None,
        sso_id: Optional[str] = None,
    ) -> dict:
        """
        Load all groups for the provided user IDs or login IDs.

        Args:
        tenant_id (str): Tenant ID to load groups from.
        user_ids (List[str]): Optional List of user IDs, with the format of "U2J5ES9S8TkvCgOvcrkpzUgVTEBM" (example), which can be found on the user's JWT.
        login_ids (List[str]): Optional List of login IDs, how the users identify when logging in.
        sso_id (str): Optional SSO configuration id (ssoId) to load only groups that came from
            that SSO configuration. Use the reserved id "default_ssoid" for the tenant's default
            SSO configuration. When omitted, all matching groups are returned.

        Return value (dict):
        Return dict in the format
             [
                {
                    "id": <group id>,
                    "display": <display name>,
                    "description": <description, custom groups only>,
                    "source": <"scim", "jit" or "custom">,
                    "ssoId": <sso configuration id, empty for custom groups>,
                    "roleNames": <list of role names, custom groups only>,
                    "fgaRelations": <list of FGA relations, custom groups only>,
                    "members":[
                        {
                            "loginId": <loginId>,
                            "userId": <userId>,
                            "display": <display name>
                        }
                    ]
                }
            ]
        Containing the loaded groups information.

        Raise:
        AuthException: raised if load operation fails
        """
        user_ids = [] if user_ids is None else user_ids
        login_ids = [] if login_ids is None else login_ids

        body = {
            "tenantId": tenant_id,
            "loginIds": login_ids,
            "userIds": user_ids,
        }
        if sso_id is not None:
            body["ssoId"] = sso_id
        response = await self._http.post(
            MgmtV1.group_load_all_for_member_path,
            body=body,
        )
        return response.json()

    async def load_all_group_members(
        self,
        tenant_id: str,
        group_id: str,
        sso_id: Optional[str] = None,
    ) -> dict:
        """
        Load all members of the provided group id.

        Args:
        tenant_id (str): Tenant ID to load groups from.
        group_id (str): Group ID to load members for.
        sso_id (str): Optional SSO configuration id (ssoId): return the group only if it came
            from that SSO configuration. Use the reserved id "default_ssoid" for the tenant's
            default SSO configuration.

        Return value (dict):
        Return dict in the format
             [
                {
                    "id": <group id>,
                    "display": <display name>,
                    "description": <description, custom groups only>,
                    "source": <"scim", "jit" or "custom">,
                    "ssoId": <sso configuration id, empty for custom groups>,
                    "roleNames": <list of role names, custom groups only>,
                    "fgaRelations": <list of FGA relations, custom groups only>,
                    "members":[
                        {
                            "loginId": <loginId>,
                            "userId": <userId>,
                            "display": <display name>
                        }
                    ]
                }
            ]
        Containing the loaded groups information.

        Raise:
        AuthException: raised if load operation fails
        """
        body = {
            "tenantId": tenant_id,
            "groupId": group_id,
        }
        if sso_id is not None:
            body["ssoId"] = sso_id
        response = await self._http.post(
            MgmtV1.group_load_all_group_members_path,
            body=body,
        )
        return response.json()

    async def create(
        self,
        tenant_id: str,
        name: str,
        description: Optional[str] = None,
        role_names: Optional[List[str]] = None,
        user_ids: Optional[List[str]] = None,
        login_ids: Optional[List[str]] = None,
        fga_relations: Optional[List[Union[FGAGroupMappingRelation, dict]]] = None,
    ) -> dict:
        """
        Create a new custom group in a tenant. Custom groups are managed only through Descope and are never
        changed by an IdP (SCIM or SSO). The members of a custom group get the group's roles in its tenant.

        Args:
        tenant_id (str): Tenant ID to create the group in.
        name (str): The group name, up to 256 characters. Must be unique among the tenant's custom groups.
        description (str): Optional description of the group, up to 1,024 characters.
        role_names (List[str]): Optional list of names of the roles the group's members get in the tenant.
            Each role must be a project level role or a role of the same tenant.
        user_ids (List[str]): Optional list of user IDs to add as members of the group.
        login_ids (List[str]): Optional list of login IDs to add as members of the group.
            Every member must already be a member of the tenant. Up to 1,000 members (user IDs and
            login IDs together) can be given per call, use add_members to add more.
        fga_relations (List[Union[FGAGroupMappingRelation, dict]]): Optional list of FGA relations of the
            group, given as FGAGroupMappingRelation objects or as dicts in the format they are returned in.

        Return value (dict):
        Return dict in the format
             {
                "group": {
                    "id": <group id>,
                    "display": <group name>,
                    "description": <description>,
                    "source": "custom",
                    "ssoId": "",
                    "roleNames": [<role name>],
                    "fgaRelations": [
                        {
                            "resource": <resource>,
                            "relationDefinition": <relation definition>,
                            "namespace": <namespace>
                        }
                    ]
                }
            }
        Containing the created group, without its members.

        Raise:
        AuthException: raised if creation operation fails
        """
        response = await self._http.post(
            MgmtV1.group_create_path,
            body=GroupBase._compose_create_body(
                tenant_id,
                name,
                description,
                role_names,
                user_ids,
                login_ids,
                fga_relations,
            ),
        )
        return response.json()

    async def update(
        self,
        tenant_id: str,
        group_id: str,
        name: str,
        description: Optional[str] = None,
        role_names: Optional[List[str]] = None,
        fga_relations: Optional[List[Union[FGAGroupMappingRelation, dict]]] = None,
    ) -> dict:
        """
        Update an existing custom group. IMPORTANT: The name, description, roles and FGA relations are used
        as overrides to the existing group. Empty fields will override populated fields. Use carefully.
        The members of the group are not changed, use add_members and remove_members for that.

        Args:
        tenant_id (str): Tenant ID of the group.
        group_id (str): The ID of the group to update.
        name (str): The updated group name.
        description (str): Optional updated description of the group.
        role_names (List[str]): Optional updated list of names of the roles the group's members get in the tenant.
        fga_relations (List[Union[FGAGroupMappingRelation, dict]]): Optional updated list of FGA relations of
            the group, given as FGAGroupMappingRelation objects or as dicts in the format they are returned in.

        Return value (dict):
        Return dict in the format {"group": {...}} as specified above for (create),
        containing the updated group, without its members.

        Raise:
        AuthException: raised if update operation fails
        """
        response = await self._http.post(
            MgmtV1.group_update_path,
            body=GroupBase._compose_update_body(
                tenant_id,
                group_id,
                name,
                description,
                role_names,
                fga_relations,
            ),
        )
        return response.json()

    async def delete(
        self,
        tenant_id: str,
        group_id: str,
    ):
        """
        Delete an existing custom group, including its members and its role and FGA mappings. The members
        lose the roles they only had through the group. IMPORTANT: This action is irreversible. Use carefully.

        Args:
        tenant_id (str): Tenant ID of the group.
        group_id (str): The ID of the group to delete.

        Raise:
        AuthException: raised if deletion operation fails
        """
        await self._http.post(
            MgmtV1.group_delete_path,
            body={"tenantId": tenant_id, "groupId": group_id},
        )

    async def add_members(
        self,
        tenant_id: str,
        group_id: str,
        user_ids: Optional[List[str]] = None,
        login_ids: Optional[List[str]] = None,
    ) -> dict:
        """
        Add members to an existing custom group. Adding a user that is already a member is not an error.

        Args:
        tenant_id (str): Tenant ID of the group.
        group_id (str): The ID of the group to add the members to.
        user_ids (List[str]): Optional list of user IDs to add as members of the group.
        login_ids (List[str]): Optional list of login IDs to add as members of the group.
            Every member must already be a member of the tenant. Up to 1,000 members (user IDs and
            login IDs together) can be given per call.

        Return value (dict):
        Return dict in the format {"group": {...}} as specified above for (create),
        containing the updated group, without its members.

        Raise:
        AuthException: raised if update operation fails
        """
        response = await self._http.post(
            MgmtV1.group_add_members_path,
            body=GroupBase._compose_members_body(tenant_id, group_id, user_ids, login_ids),
        )
        return response.json()

    async def remove_members(
        self,
        tenant_id: str,
        group_id: str,
        user_ids: Optional[List[str]] = None,
        login_ids: Optional[List[str]] = None,
    ) -> dict:
        """
        Remove members from an existing custom group. Removing a user that is not a member is not an error.

        Args:
        tenant_id (str): Tenant ID of the group.
        group_id (str): The ID of the group to remove the members from.
        user_ids (List[str]): Optional list of user IDs to remove from the group.
        login_ids (List[str]): Optional list of login IDs to remove from the group.
            Up to 1,000 members (user IDs and login IDs together) can be given per call.

        Return value (dict):
        Return dict in the format {"group": {...}} as specified above for (create),
        containing the updated group, without its members.

        Raise:
        AuthException: raised if update operation fails
        """
        response = await self._http.post(
            MgmtV1.group_remove_members_path,
            body=GroupBase._compose_members_body(tenant_id, group_id, user_ids, login_ids),
        )
        return response.json()

    async def add_roles(
        self,
        tenant_id: str,
        group_id: str,
        role_names: List[str],
    ) -> dict:
        """
        Add roles to an existing custom group. Adding a role the group already has is not an error.

        Args:
        tenant_id (str): Tenant ID of the group.
        group_id (str): The ID of the group to add the roles to.
        role_names (List[str]): A list of names of the roles to add to the group.
            Each role must be a project level role or a role of the same tenant.

        Return value (dict):
        Return dict in the format {"group": {...}} as specified above for (create),
        containing the updated group, without its members.

        Raise:
        AuthException: raised if update operation fails
        """
        response = await self._http.post(
            MgmtV1.group_add_roles_path,
            body={"tenantId": tenant_id, "groupId": group_id, "roleNames": role_names},
        )
        return response.json()

    async def remove_roles(
        self,
        tenant_id: str,
        group_id: str,
        role_names: List[str],
    ) -> dict:
        """
        Remove roles from an existing custom group. Removing a role the group does not have is not an error.

        Args:
        tenant_id (str): Tenant ID of the group.
        group_id (str): The ID of the group to remove the roles from.
        role_names (List[str]): A list of names of the roles to remove from the group.

        Return value (dict):
        Return dict in the format {"group": {...}} as specified above for (create),
        containing the updated group, without its members.

        Raise:
        AuthException: raised if update operation fails
        """
        response = await self._http.post(
            MgmtV1.group_remove_roles_path,
            body={"tenantId": tenant_id, "groupId": group_id, "roleNames": role_names},
        )
        return response.json()

    async def import_groups(
        self,
        groups: List[dict],
    ) -> dict:
        """
        Import a batch of custom groups. A group whose name does not exist yet among the custom groups of
        its tenant is created. Otherwise the existing group is updated additively: its description is
        replaced when a non-empty one is given, the roles and members are added, and nothing is removed.
        Running the same import again therefore does not create duplicates.

        Args:
        groups (List[dict]): List of up to 100 group objects, each with:
            - tenantId (str): Tenant ID of the group.
            - name (str): group name.
            - description (str): Optional description.
            - roleNames (List[str]): Optional list of role names.
            - userIds (List[str]): Optional list of user IDs to add as members.
            - loginIds (List[str]): Optional list of login IDs to add as members.
              Up to 1,000 members (user IDs and login IDs together) can be given per group.

        Return value (dict):
        Return dict in the format
             {
                "results": [
                    {
                        "tenantId": <tenant id>,
                        "name": <group name>,
                        "groupId": <group id>,
                        "created": <True if the group was created, False if an existing group was updated>,
                        "failure": <failure message, empty if the group was imported>
                    }
                ]
            }
        Containing one result per given group, in the same order. A group that failed to import has a
        failure message, and does not fail the other groups.

        Raise:
        AuthException: raised if import operation fails
        """
        response = await self._http.post(
            MgmtV1.group_import_path,
            body={"groups": groups},
        )
        return response.json()
