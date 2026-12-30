# This is not part of the public API but a code helper
from __future__ import annotations

from typing import TYPE_CHECKING, List, Optional, Union

if TYPE_CHECKING:
    from descope.management.sso_settings import FGAGroupMappingRelation


class GroupBase:
    """Shared, I/O-free request body composers for the sync and async Group management classes."""

    @staticmethod
    def _fga_relations_to_list(
        fga_relations: Optional[List[Union[FGAGroupMappingRelation, dict]]],
    ) -> List[dict]:
        # A dict is sent as is, so the "fgaRelations" of a loaded group can be passed back unchanged
        return [
            relation
            if isinstance(relation, dict)
            else {
                "resource": relation.resource,
                "relationDefinition": relation.relation_definition,
                "namespace": relation.namespace,
            }
            for relation in fga_relations or []
        ]

    @staticmethod
    def _compose_create_body(
        tenant_id: str,
        name: str,
        description: Optional[str],
        role_names: Optional[List[str]],
        user_ids: Optional[List[str]],
        login_ids: Optional[List[str]],
        fga_relations: Optional[List[Union[FGAGroupMappingRelation, dict]]],
    ) -> dict:
        return {
            "tenantId": tenant_id,
            "name": name,
            "description": description,
            "roleNames": [] if role_names is None else role_names,
            "userIds": [] if user_ids is None else user_ids,
            "loginIds": [] if login_ids is None else login_ids,
            "fgaRelations": GroupBase._fga_relations_to_list(fga_relations),
        }

    @staticmethod
    def _compose_update_body(
        tenant_id: str,
        group_id: str,
        name: str,
        description: Optional[str],
        role_names: Optional[List[str]],
        fga_relations: Optional[List[Union[FGAGroupMappingRelation, dict]]],
    ) -> dict:
        return {
            "tenantId": tenant_id,
            "groupId": group_id,
            "name": name,
            "description": description,
            "roleNames": [] if role_names is None else role_names,
            "fgaRelations": GroupBase._fga_relations_to_list(fga_relations),
        }

    @staticmethod
    def _compose_members_body(
        tenant_id: str,
        group_id: str,
        user_ids: Optional[List[str]],
        login_ids: Optional[List[str]],
    ) -> dict:
        return {
            "tenantId": tenant_id,
            "groupId": group_id,
            "userIds": [] if user_ids is None else user_ids,
            "loginIds": [] if login_ids is None else login_ids,
        }
