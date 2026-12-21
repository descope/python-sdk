# This is not part of the public API but a code helper
from __future__ import annotations

from typing import TYPE_CHECKING, Dict, List, Optional

if TYPE_CHECKING:
    from descope.management.sso_settings import (
        AttributeMapping,
        FGAGroupMapping,
        FGAGroupMappingRelation,
        RoleMapping,
        SSOOIDCSettings,
        SSOSAMLSettings,
        SSOSAMLSettingsByMetadata,
        XAAIssuerSettings,
        XAAJWTBearerSettings,
        XAASettings,
    )


class SSOSettingsBase:
    """Shared, I/O-free base for SSOSettings management classes.

    Holds only static body composers and dict converters — no network I/O, no
    ``__init__``.  The two concrete subclasses add the network layer:

    - ``SSOSettings(SSOSettingsBase, HTTPBase)`` — sync
    - ``SSOSettingsAsync(SSOSettingsBase, AsyncHTTPBase)`` — async
    """

    @staticmethod
    def _compose_configure_body(
        tenant_id: str,
        idp_url: str,
        entity_id: str,
        idp_cert: str,
        redirect_url: str,
        domains: Optional[List[str]],
    ) -> dict:
        return {
            "tenantId": tenant_id,
            "idpURL": idp_url,
            "entityId": entity_id,
            "idpCert": idp_cert,
            "redirectURL": redirect_url,
            "domains": domains,
        }

    @staticmethod
    def _compose_metadata_body(
        tenant_id: str,
        idp_metadata_url: str,
        redirect_url: Optional[str] = None,
        domains: Optional[List[str]] = None,
    ) -> dict:
        return {
            "tenantId": tenant_id,
            "idpMetadataURL": idp_metadata_url,
            "redirectURL": redirect_url,
            "domains": domains,
        }

    @staticmethod
    def _compose_mapping_body(
        tenant_id: str,
        role_mapping: Optional[List[RoleMapping]],
        attribute_mapping: Optional[AttributeMapping],
    ) -> dict:
        return {
            "tenantId": tenant_id,
            "roleMappings": SSOSettingsBase._role_mapping_to_dict(role_mapping),
            "attributeMapping": SSOSettingsBase._attribute_mapping_to_dict(attribute_mapping),
        }

    @staticmethod
    def _role_mapping_to_dict(role_mapping: Optional[List[RoleMapping]]) -> list:
        if role_mapping is None:
            role_mapping = []
        role_mapping_list = []
        for mapping in role_mapping:
            role_mapping_list.append(
                {
                    "groups": mapping.groups,
                    "roleName": mapping.role_name,
                }
            )
        return role_mapping_list

    @staticmethod
    def _attribute_mapping_to_dict(
        attribute_mapping: Optional[AttributeMapping],
    ) -> dict:
        if attribute_mapping is None:
            raise ValueError("Attribute mapping cannot be None")
        return {
            "name": attribute_mapping.name,
            "email": attribute_mapping.email,
            "phoneNumber": attribute_mapping.phone_number,
            "group": attribute_mapping.group,
            "givenName": attribute_mapping.given_name,
            "middleName": attribute_mapping.middle_name,
            "familyName": attribute_mapping.family_name,
            "picture": attribute_mapping.picture,
            "customAttributes": attribute_mapping.custom_attributes,
        }

    @staticmethod
    def _fga_mappings_to_dict(
        fga_mappings: Optional[Dict[str, FGAGroupMapping]],
    ) -> Optional[dict]:
        if fga_mappings is None:
            return None
        result: dict = {}
        for group_name, mapping in fga_mappings.items():
            relations = SSOSettingsBase._fga_relations_to_list(mapping.relations if mapping is not None else None)
            result[group_name] = {"relations": relations}
        return result

    @staticmethod
    def _fga_relations_to_list(relations: Optional[List[FGAGroupMappingRelation]]) -> List[dict]:
        return [
            {
                "resource": relation.resource,
                "relationDefinition": relation.relation_definition,
                "namespace": relation.namespace,
            }
            for relation in relations or []
        ]

    @staticmethod
    def _set_default_fga_relations(target: dict, relations: Optional[List[FGAGroupMappingRelation]]) -> None:
        # Same as defaultSSORoles: the server keeps the stored relations when the list is empty, so an explicit
        # empty list also sends replaceDefaultFgaRelations to clear them. None sends neither field and keeps them.
        if relations is None:
            return
        target["defaultFgaRelations"] = SSOSettingsBase._fga_relations_to_list(relations)
        if len(relations) == 0:
            target["replaceDefaultFgaRelations"] = True

    @staticmethod
    def _set_replace_default_sso_roles(target: dict, default_sso_roles: Optional[List[str]]) -> None:
        # The server cannot tell an empty defaultSSORoles from an omitted one and keeps the stored roles,
        # so an explicit empty list also sends replaceDefaultSSORoles to clear them. The flag is sent only
        # then, and never as False, so every other request stays readable by servers without the field.
        if default_sso_roles is not None and len(default_sso_roles) == 0:
            target["replaceDefaultSSORoles"] = True

    @staticmethod
    def _set_accepted_audiences(target: dict, accepted_audiences: Optional[List[str]]) -> None:
        # The server keeps the stored audiences when acceptedAudiences is empty or omitted, so a list (an empty
        # one included) also sends replaceAcceptedAudiences to replace them. None sends neither field and keeps them.
        if accepted_audiences is not None:
            target["acceptedAudiences"] = accepted_audiences
            target["replaceAcceptedAudiences"] = True

    @staticmethod
    def _set_single_logout(target: dict, settings: SSOSAMLSettings | SSOSAMLSettingsByMetadata) -> None:
        # Optional on the server: an omitted field keeps the stored value, so send each one only when set.
        # An empty idpSingleLogoutUrl is sent as is, it clears the stored URL.
        if settings.single_logout_enabled is not None:
            target["singleLogoutEnabled"] = settings.single_logout_enabled
        if settings.idp_single_logout_url is not None:
            target["idpSingleLogoutUrl"] = settings.idp_single_logout_url

    @staticmethod
    def _compose_configure_oidc_settings_body(
        tenant_id: str,
        settings: SSOOIDCSettings,
        domains: Optional[List[str]],
        ignore_domain_verification: bool = False,
    ) -> dict:
        attr_mapping = None
        if settings.attribute_mapping:
            attr_mapping = {
                "loginId": settings.attribute_mapping.login_id,
                "name": settings.attribute_mapping.name,
                "givenName": settings.attribute_mapping.given_name,
                "middleName": settings.attribute_mapping.middle_name,
                "familyName": settings.attribute_mapping.family_name,
                "email": settings.attribute_mapping.email,
                "verifiedEmail": settings.attribute_mapping.verified_email,
                "username": settings.attribute_mapping.username,
                "phoneNumber": settings.attribute_mapping.phone_number,
                "verifiedPhone": settings.attribute_mapping.verified_phone,
                "picture": settings.attribute_mapping.picture,
            }

        body: dict = {
            "tenantId": tenant_id,
            "settings": {
                "name": settings.name,
                "clientId": settings.client_id,
                "clientSecret": settings.client_secret,
                "redirectUrl": settings.redirect_url,
                "authUrl": settings.auth_url,
                "tokenUrl": settings.token_url,
                "userDataUrl": settings.user_data_url,
                "scope": settings.scope,
                "JWKsUrl": settings.jwks_url,
                "userAttrMapping": attr_mapping,
                "manageProviderTokens": settings.manage_provider_tokens,
                "callbackDomain": settings.callback_domain,
                "prompt": settings.prompt,
                "grantType": settings.grant_type,
                "issuer": settings.issuer,
                "groupsPriority": settings.groups_priority,
                "fgaMappings": SSOSettingsBase._fga_mappings_to_dict(settings.fga_mappings),
            },
            "domains": domains,
        }
        # Optional on the server: an omitted usePkce keeps the stored value, so send it only when set.
        if settings.use_pkce is not None:
            body["settings"]["usePkce"] = settings.use_pkce
        SSOSettingsBase._set_default_fga_relations(body["settings"], settings.default_fga_relations)
        if ignore_domain_verification:
            body["ignoreDomainVerification"] = True
        return body

    @staticmethod
    def _issuer_settings_to_dict(
        issuer: Optional[XAAIssuerSettings],
    ) -> Optional[dict]:
        if issuer is None:
            return None
        attr_mapping = None
        if issuer.attribute_mapping is not None:
            attr_mapping = SSOSettingsBase._attribute_mapping_to_dict(issuer.attribute_mapping)
        return {
            "jwksUri": issuer.jwks_uri,
            "signAlgorithm": issuer.sign_algorithm,
            "userInfoUri": issuer.user_info_uri,
            "externalIdFieldName": issuer.external_id_field_name,
            "jitDisabled": issuer.jit_disabled,
            "attributeMapping": attr_mapping,
        }

    @staticmethod
    def _jwt_bearer_settings_to_dict(
        settings: Optional[XAAJWTBearerSettings],
    ) -> Optional[dict]:
        if settings is None:
            return None
        issuers = None
        if settings.issuers is not None:
            issuers = {
                url: SSOSettingsBase._issuer_settings_to_dict(issuer) for url, issuer in settings.issuers.items()
            }
        return {
            "issuers": issuers,
            "jwtBearerGrantTypeAudienceToUse": settings.jwt_bearer_grant_type_audience_to_use,
            "jwtBearerGrantTypeScopeToUse": settings.jwt_bearer_grant_type_scope_to_use,
            "jwtBearerGrantTypeCustomClaimsToUse": settings.jwt_bearer_grant_type_custom_claims_to_use,
        }

    @staticmethod
    def _compose_configure_auth_type_body(
        tenant_id: str,
        auth_type: str,
        sso_id: Optional[str],
    ) -> dict:
        body: dict = {
            "tenantId": tenant_id,
            "authType": auth_type,
        }
        if sso_id:
            body["ssoId"] = sso_id
        return body

    @staticmethod
    def _compose_configure_xaa_settings_body(
        tenant_id: str,
        settings: XAASettings,
        sso_id: Optional[str],
    ) -> dict:
        body: dict = {
            "tenantId": tenant_id,
            "enabled": settings.enabled,
            "settings": SSOSettingsBase._jwt_bearer_settings_to_dict(settings.settings),
            "roleMappings": SSOSettingsBase._role_mapping_to_dict(settings.role_mappings),
            "defaultSSORoles": settings.default_sso_roles,
            "fgaMappings": SSOSettingsBase._fga_mappings_to_dict(settings.fga_mappings),
            "groupsPriority": settings.groups_priority,
            "groupPriorityEnabled": settings.group_priority_enabled,
            "allowOverrideRoles": settings.allow_override_roles,
        }
        if sso_id:
            body["ssoId"] = sso_id
        if settings.provider_id:
            body["providerID"] = settings.provider_id
        SSOSettingsBase._set_default_fga_relations(body, settings.default_fga_relations)
        return body

    @staticmethod
    def _compose_configure_saml_settings_body(
        tenant_id: str,
        settings: SSOSAMLSettings,
        redirect_url: Optional[str],
        domains: Optional[List[str]],
        ignore_domain_verification: bool = False,
    ) -> dict:
        attr_mapping = None
        if settings.attribute_mapping:
            attr_mapping = SSOSettingsBase._attribute_mapping_to_dict(settings.attribute_mapping)

        body: dict = {
            "tenantId": tenant_id,
            "settings": {
                "idpUrl": settings.idp_url,
                "entityId": settings.idp_entity_id,
                "idpCert": settings.idp_cert,
                "idpAdditionalCerts": settings.idp_additional_certs,
                "spACSUrl": settings.sp_acs_url,
                "spEntityId": settings.sp_entity_id,
                "attributeMapping": attr_mapping,
                "roleMappings": SSOSettingsBase._role_mapping_to_dict(settings.role_mappings),
                "defaultSSORoles": settings.default_sso_roles,
                "groupsPriority": settings.groups_priority,
                "fgaMappings": SSOSettingsBase._fga_mappings_to_dict(settings.fga_mappings),
                "configFGATenantIDResourcePrefix": settings.config_fga_tenant_id_resource_prefix,
                "configFGATenantIDResourceSuffix": settings.config_fga_tenant_id_resource_suffix,
                # always sent: the server takes the settings object as a full replacement, so omitting the
                # flag on an update would silently turn request signing back on
                "disableSignRequest": settings.disable_sign_request,
            },
            "redirectUrl": redirect_url,
            "domains": domains,
        }
        SSOSettingsBase._set_replace_default_sso_roles(body["settings"], settings.default_sso_roles)
        SSOSettingsBase._set_accepted_audiences(body["settings"], settings.accepted_audiences)
        SSOSettingsBase._set_single_logout(body["settings"], settings)
        SSOSettingsBase._set_default_fga_relations(body["settings"], settings.default_fga_relations)
        if ignore_domain_verification:
            body["ignoreDomainVerification"] = True
        return body

    @staticmethod
    def _compose_configure_saml_settings_by_metadata_body(
        tenant_id: str,
        settings: SSOSAMLSettingsByMetadata,
        redirect_url: Optional[str],
        domains: Optional[List[str]],
        ignore_domain_verification: bool = False,
    ) -> dict:
        attr_mapping = None
        if settings.attribute_mapping:
            attr_mapping = SSOSettingsBase._attribute_mapping_to_dict(settings.attribute_mapping)

        body: dict = {
            "tenantId": tenant_id,
            "settings": {
                "idpMetadataUrl": settings.idp_metadata_url,
                "entityId": settings.idp_entity_id,
                "spACSUrl": settings.sp_acs_url,
                "spEntityId": settings.sp_entity_id,
                "attributeMapping": attr_mapping,
                "roleMappings": SSOSettingsBase._role_mapping_to_dict(settings.role_mappings),
                "defaultSSORoles": settings.default_sso_roles,
                "groupsPriority": settings.groups_priority,
                "fgaMappings": SSOSettingsBase._fga_mappings_to_dict(settings.fga_mappings),
                "configFGATenantIDResourcePrefix": settings.config_fga_tenant_id_resource_prefix,
                "configFGATenantIDResourceSuffix": settings.config_fga_tenant_id_resource_suffix,
                # always sent: the server takes the settings object as a full replacement, so omitting the
                # flag on an update would silently turn request signing back on
                "disableSignRequest": settings.disable_sign_request,
            },
            "redirectUrl": redirect_url,
            "domains": domains,
        }
        SSOSettingsBase._set_replace_default_sso_roles(body["settings"], settings.default_sso_roles)
        SSOSettingsBase._set_accepted_audiences(body["settings"], settings.accepted_audiences)
        SSOSettingsBase._set_single_logout(body["settings"], settings)
        SSOSettingsBase._set_default_fga_relations(body["settings"], settings.default_fga_relations)
        if ignore_domain_verification:
            body["ignoreDomainVerification"] = True
        return body
