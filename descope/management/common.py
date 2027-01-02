from enum import Enum
from typing import Any, Dict, List, Optional, Union


class SessionExpirationUnit(Enum):
    MINUTES = "minutes"
    HOURS = "hours"
    DAYS = "days"
    WEEKS = "weeks"


class TenantAuthType(Enum):
    NONE = "none"
    SAML = "saml"
    OIDC = "oidc"


class SCIMKeyRevokeMode(Enum):
    DELETE = 0
    # The key stays in place and can be restored with scim_key.activate
    DEACTIVATE = 1


class SSOSetupSuiteSettingsDisabledFeatures:
    def __init__(
        self,
        saml: bool = False,
        oidc: bool = False,
        scim: bool = False,
        sso_domains: bool = False,
        group_mapping: bool = False,
    ):
        self.saml = saml
        self.oidc = oidc
        self.scim = scim
        self.sso_domains = sso_domains
        self.group_mapping = group_mapping

    def to_dict(self) -> Dict[str, bool]:
        return {
            "saml": self.saml,
            "oidc": self.oidc,
            "scim": self.scim,
            "ssoDomains": self.sso_domains,
            "groupMapping": self.group_mapping,
        }


class SSOSetupSuiteSettings:
    def __init__(
        self,
        enabled: bool,
        style_id: Optional[str] = None,
        disabled_features: Optional[SSOSetupSuiteSettingsDisabledFeatures] = None,
    ):
        self.enabled = enabled
        self.style_id = style_id
        self.disabled_features = disabled_features

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {"enabled": self.enabled}
        if self.style_id is not None:
            result["styleId"] = self.style_id
        if self.disabled_features is not None:
            result["disabledFeatures"] = self.disabled_features.to_dict()
        return result


class AccessType(Enum):
    OFFLINE = "offline"
    ONLINE = "online"


class PromptType(Enum):
    NONE = "none"
    LOGIN = "login"
    CONSENT = "consent"
    SELECT_ACCOUNT = "select_account"


class URLParam:
    def __init__(self, name: str, value: str):
        self.name = name
        self.value = value

    def to_dict(self) -> dict:
        return {"name": self.name, "value": self.value}


def url_params_to_dict(url_params: Optional[List[URLParam]] = None) -> list:
    if url_params is None:
        return []
    return [param.to_dict() for param in url_params]


def role_delete_batch_body(
    roles: List[Union[str, dict]],
    tenant_id: Optional[str] = None,
) -> dict:
    """
    Build the request body for the role batch delete endpoint.

    Accepts role names, or role objects with a "name" key and an optional
    "tenantId", and returns the roleNames/tenantId body the endpoint filters on.
    An empty list is rejected: the endpoint deletes every role when it receives
    no filter.
    """
    if not roles:
        raise ValueError("roles list cannot be empty")

    role_names: List[str] = []
    tenant_ids = set()
    for role in roles:
        if isinstance(role, str):
            role_names.append(role)
        elif isinstance(role, dict) and isinstance(role.get("name"), str):
            role_names.append(role["name"])
            if role.get("tenantId") is not None:
                tenant_ids.add(role["tenantId"])
        else:
            raise ValueError('roles must be role names or dicts with a "name" key')

    if tenant_id is not None:
        tenant_ids.add(tenant_id)

    if len(tenant_ids) > 1:
        raise ValueError("all roles in a batch delete must belong to the same tenant")

    return {"roleNames": role_names, "tenantId": next(iter(tenant_ids), None)}


class MgmtV1:
    # tenant
    tenant_create_path = "/v1/mgmt/tenant/create"
    tenant_update_path = "/v1/mgmt/tenant/update"
    tenant_patch_path = "/v1/mgmt/tenant/patch"
    tenant_delete_path = "/v1/mgmt/tenant/delete"
    tenant_load_path = "/v1/mgmt/tenant"
    tenant_settings_path = "/v1/mgmt/tenant/settings"
    tenant_load_all_path = "/v1/mgmt/tenant/all"
    tenant_search_all_path = "/v1/mgmt/tenant/search"
    tenant_update_default_roles_path = "/v1/mgmt/tenant/updateDefaultRoles"
    tenant_generate_sso_configuration_link_path = "/v2/mgmt/tenant/adminlinks/sso/generate"
    tenant_domain_verification_record_path = "/v1/mgmt/tenant/domain/verification/record"
    tenant_domain_verify_path = "/v1/mgmt/tenant/domain/verify"

    # family
    family_create_path = "/v1/mgmt/family/create"
    family_update_path = "/v1/mgmt/family/update"
    family_delete_path = "/v1/mgmt/family/delete"
    family_search_path = "/v1/mgmt/family/search"
    family_dependent_create_path = "/v1/mgmt/family/dependent/create"
    family_dependent_delete_path = "/v1/mgmt/family/dependent/delete"
    family_impersonate_path = "/v1/mgmt/family/impersonate"
    family_stop_impersonation_path = "/v1/mgmt/family/impersonate/stop"
    family_settings_path = "/v1/mgmt/family/settings"
    family_load_custom_attributes_path = "/v1/mgmt/family/customattributes"
    family_create_custom_attributes_path = "/v1/mgmt/family/customattribute/create"
    family_delete_custom_attributes_path = "/v1/mgmt/family/customattribute/delete"

    # sso application
    sso_application_oidc_create_path = "/v1/mgmt/sso/idp/app/oidc/create"
    sso_application_saml_create_path = "/v1/mgmt/sso/idp/app/saml/create"
    sso_application_oidc_update_path = "/v1/mgmt/sso/idp/app/oidc/update"
    sso_application_saml_update_path = "/v1/mgmt/sso/idp/app/saml/update"
    sso_application_delete_path = "/v1/mgmt/sso/idp/app/delete"
    sso_application_load_path = "/v1/mgmt/sso/idp/app/load"
    sso_application_load_all_path = "/v1/mgmt/sso/idp/apps/load"

    # outbound application
    outbound_application_create_path = "/v1/mgmt/outbound/app/create"
    outbound_application_update_path = "/v1/mgmt/outbound/app/update"
    outbound_application_delete_path = "/v1/mgmt/outbound/app/delete"
    outbound_application_load_path = "/v1/mgmt/outbound/app"
    outbound_application_load_all_path = "/v1/mgmt/outbound/apps"
    outbound_application_fetch_token_by_scopes_path = "/v1/mgmt/outbound/app/user/token"
    outbound_application_fetch_token_path = "/v1/mgmt/outbound/app/user/token/latest"
    outbound_application_fetch_tenant_token_by_scopes_path = "/v1/mgmt/outbound/app/tenant/token"
    outbound_application_fetch_tenant_token_path = "/v1/mgmt/outbound/app/tenant/token/latest"
    outbound_application_delete_user_tokens_path = "/v1/mgmt/outbound/user/tokens"
    outbound_application_delete_token_path = "/v1/mgmt/outbound/token"
    outbound_application_list_apps_with_user_token_path = "/v1/mgmt/outbound/apps-with-user-token"
    outbound_application_upload_user_api_key_path = "/v1/mgmt/outbound/app/user/apikey/upload"
    outbound_application_upload_tenant_api_key_path = "/v1/mgmt/outbound/app/tenant/apikey/upload"
    outbound_application_upload_user_token_path = "/v1/mgmt/outbound/app/user/oauthtoken/upload"
    outbound_application_upload_tenant_token_path = "/v1/mgmt/outbound/app/tenant/oauthtoken/upload"
    outbound_application_batch_upload_user_tokens_path = "/v1/mgmt/outbound/app/user/oauthtoken/batch/upload"
    outbound_application_batch_upload_tenant_tokens_path = "/v1/mgmt/outbound/app/tenant/oauthtoken/batch/upload"

    # outbound scim
    outbound_scim_create_path = "/v1/mgmt/outbound/scim/create"
    outbound_scim_update_path = "/v1/mgmt/outbound/scim/update"
    outbound_scim_delete_path = "/v1/mgmt/outbound/scim/delete"
    outbound_scim_load_path = "/v1/mgmt/outbound/scim"
    outbound_scim_set_enabled_path = "/v1/mgmt/outbound/scim/enabled/set"

    # engine
    engine_create_path = "/v1/mgmt/engine/create"
    engine_update_path = "/v1/mgmt/engine/update"
    engine_delete_path = "/v1/mgmt/engine/delete"
    engine_load_path = "/v1/mgmt/engine/load"
    engine_load_all_path = "/v1/mgmt/engines/load"
    engine_rotate_secret_path = "/v1/mgmt/engine/rotate"

    # user
    user_create_path = "/v1/mgmt/user/create"
    test_user_create_path = "/v1/mgmt/user/create/test"
    user_create_batch_path = "/v1/mgmt/user/create/batch"
    user_update_path = "/v1/mgmt/user/update"
    user_patch_path = "/v1/mgmt/user/patch"
    user_patch_batch_path = "/v1/mgmt/user/patch/batch"
    user_delete_path = "/v1/mgmt/user/delete"
    user_logout_path = "/v1/mgmt/user/logout"
    user_logout_sessions_path = "/v1/mgmt/user/logout/sessions"
    user_logout_sessions_list_path = "/v1/mgmt/user/logout/sessions/list"
    user_logout_sessions_delete_path = "/v1/mgmt/user/logout/sessions/delete"
    user_delete_all_test_users_path = "/v1/mgmt/user/test/delete/all"
    user_load_path = "/v1/mgmt/user"
    users_load_path = "/v1/mgmt/users/load"
    users_search_path = "/v2/mgmt/user/search"
    test_users_search_path = "/v2/mgmt/user/search/test"
    user_get_provider_token = "/v1/mgmt/user/provider/token"
    user_update_status_path = "/v1/mgmt/user/update/status"
    user_update_login_id_path = "/v1/mgmt/user/update/loginid"
    user_update_email_path = "/v1/mgmt/user/update/email"
    user_update_phone_path = "/v1/mgmt/user/update/phone"
    user_update_name_path = "/v1/mgmt/user/update/name"
    user_update_picture_path = "/v1/mgmt/user/update/picture"
    user_update_custom_attribute_path = "/v1/mgmt/user/update/customAttribute"
    user_set_role_path = "/v1/mgmt/user/update/role/set"
    user_add_role_path = "/v2/mgmt/user/update/role/add"
    user_remove_role_path = "/v1/mgmt/user/update/role/remove"
    user_add_sso_apps = "/v1/mgmt/user/update/ssoapp/add"
    user_set_sso_apps = "/v1/mgmt/user/update/ssoapp/set"
    user_remove_sso_apps = "/v1/mgmt/user/update/ssoapp/remove"
    user_set_password_path = "/v1/mgmt/user/password/set"  # Deprecated
    user_set_temporary_password_path = "/v1/mgmt/user/password/set/temporary"
    user_set_active_password_path = "/v1/mgmt/user/password/set/active"
    user_expire_password_path = "/v1/mgmt/user/password/expire"
    user_remove_all_passkeys_path = "/v1/mgmt/user/passkeys/delete"
    user_remove_totp_seed_path = "/v1/mgmt/user/totp/delete"
    user_remove_recovery_codes_path = "/v1/mgmt/user/recovery-codes/delete"
    user_add_tenant_path = "/v1/mgmt/user/update/tenant/add"
    user_remove_tenant_path = "/v1/mgmt/user/update/tenant/remove"
    user_add_families_path = "/v1/mgmt/user/update/family/add"
    user_remove_families_path = "/v1/mgmt/user/update/family/remove"
    user_generate_otp_for_test_path = "/v1/mgmt/tests/generate/otp"
    user_generate_magic_link_for_test_path = "/v1/mgmt/tests/generate/magiclink"
    user_generate_enchanted_link_for_test_path = "/v1/mgmt/tests/generate/enchantedlink"
    user_generate_embedded_link_path = "/v1/mgmt/user/signin/embeddedlink"
    user_generate_sign_up_embedded_link_path = "/v1/mgmt/user/signup/embeddedlink"
    user_history_path = "/v1/mgmt/user/history"

    # access key
    access_key_create_path = "/v1/mgmt/accesskey/create"
    access_key_load_path = "/v1/mgmt/accesskey"
    access_keys_search_path = "/v1/mgmt/accesskey/search"
    access_key_update_path = "/v1/mgmt/accesskey/update"
    access_key_deactivate_path = "/v1/mgmt/accesskey/deactivate"
    access_key_activate_path = "/v1/mgmt/accesskey/activate"
    access_key_delete_path = "/v1/mgmt/accesskey/delete"

    # sso
    sso_settings_path = "/v1/mgmt/sso/settings"
    sso_metadata_path = "/v1/mgmt/sso/metadata"
    sso_mapping_path = "/v1/mgmt/sso/mapping"
    sso_recalculate_mappings_path = "/v1/mgmt/sso/recalculate-mappings"
    sso_load_settings_path = "/v2/mgmt/sso/settings"  # v2 only
    sso_configure_oidc_settings = "/v1/mgmt/sso/oidc"
    sso_configure_saml_settings = "/v1/mgmt/sso/saml"
    sso_configure_saml_by_metadata_settings = "/v1/mgmt/sso/saml/metadata"
    sso_configure_xaa_settings = "/v1/mgmt/sso/xaa/settings"
    sso_load_all_xaa_settings = "/v1/mgmt/sso/xaa/settings/all"

    # jwt
    update_jwt_path = "/v1/mgmt/jwt/update"
    impersonate_path = "/v1/mgmt/impersonate"
    stop_impersonation_path = "/v1/mgmt/stop/impersonation"
    mgmt_sign_in_path = "/v1/mgmt/auth/signin"
    mgmt_sign_up_path = "/v1/mgmt/auth/signup"
    mgmt_sign_up_or_in_path = "/v1/mgmt/auth/signup-in"
    anonymous_path = "/v1/mgmt/auth/anonymous"

    # permission
    permission_create_path = "/v1/mgmt/permission/create"
    permission_create_batch_path = "/v1/mgmt/permission/create/batch"
    permission_update_path = "/v1/mgmt/permission/update"
    permission_update_batch_path = "/v1/mgmt/permission/update/batch"
    permission_delete_path = "/v1/mgmt/permission/delete"
    permission_delete_batch_path = "/v1/mgmt/permission/delete/batch"
    permission_load_all_path = "/v1/mgmt/permission/all"

    # role
    role_create_path = "/v1/mgmt/role/create"
    role_create_batch_path = "/v1/mgmt/role/create/batch"
    role_update_path = "/v1/mgmt/role/update"
    role_update_batch_path = "/v1/mgmt/role/update/batch"
    role_delete_path = "/v1/mgmt/role/delete"
    role_delete_batch_path = "/v1/mgmt/role/delete/batch"
    role_load_all_path = "/v1/mgmt/role/all"
    role_search_path = "/v1/mgmt/role/search"

    # flow
    flow_list_path = "/v1/mgmt/flow/list"
    flow_delete_path = "/v1/mgmt/flow/delete"
    flow_import_path = "/v1/mgmt/flow/import"
    flow_export_path = "/v1/mgmt/flow/export"
    flow_run_path = "/v1/mgmt/flow/run"
    flow_async_run_path = "/v1/mgmt/flow/async/run"
    flow_async_result_path = "/v1/mgmt/flow/async/result"

    # theme
    theme_import_path = "/v1/mgmt/theme/import"
    theme_export_path = "/v1/mgmt/theme/export"

    # group
    group_load_all_path = "/v1/mgmt/group/all"
    group_load_all_for_member_path = "/v1/mgmt/group/member/all"
    group_load_all_group_members_path = "/v1/mgmt/group/members"
    group_create_path = "/v1/mgmt/group/create"
    group_update_path = "/v1/mgmt/group/update"
    group_delete_path = "/v1/mgmt/group/delete"
    group_add_members_path = "/v1/mgmt/group/update/member/add"
    group_remove_members_path = "/v1/mgmt/group/update/member/remove"
    group_add_roles_path = "/v1/mgmt/group/update/role/add"
    group_remove_roles_path = "/v1/mgmt/group/update/role/remove"
    group_import_path = "/v1/mgmt/group/import"

    # Audit
    audit_search = "/v1/mgmt/audit/search"
    audit_create_event = "/v1/mgmt/audit/event"

    # Authz ReBAC
    authz_schema_save = "/v1/mgmt/authz/schema/save"
    authz_schema_delete = "/v1/mgmt/authz/schema/delete"
    authz_schema_load = "/v1/mgmt/authz/schema/load"
    authz_ns_save = "/v1/mgmt/authz/ns/save"
    authz_ns_delete = "/v1/mgmt/authz/ns/delete"
    authz_rd_save = "/v1/mgmt/authz/rd/save"
    authz_rd_delete = "/v1/mgmt/authz/rd/delete"
    authz_re_create = "/v1/mgmt/authz/re/create"
    authz_re_delete = "/v1/mgmt/authz/re/delete"
    authz_re_delete_resources = "/v1/mgmt/authz/re/deleteresources"
    authz_re_has_relations = "/v1/mgmt/authz/re/has"
    authz_re_who = "/v1/mgmt/authz/re/who"
    authz_re_resource = "/v1/mgmt/authz/re/resource"
    authz_re_targets = "/v1/mgmt/authz/re/targets"
    authz_re_target_all = "/v1/mgmt/authz/re/targetall"
    authz_re_target_with_relation = "/v1/mgmt/authz/re/targetwithrelation"
    authz_get_modified = "/v1/mgmt/authz/getmodified"

    # FGA (new style Authz)
    fga_save_schema = "/v1/mgmt/fga/schema"
    fga_create_relations = "/v1/mgmt/fga/relations"
    fga_delete_relations = "/v1/mgmt/fga/relations/delete"
    fga_check = "/v1/mgmt/fga/check"
    fga_resources_load = "/v1/mgmt/fga/resources/load"
    fga_resources_save = "/v1/mgmt/fga/resources/save"

    # Project
    project_update_name = "/v1/mgmt/project/update/name"
    project_update_tags = "/v1/mgmt/project/update/tags"
    project_clone = "/v1/mgmt/project/clone"
    project_export = "/v1/mgmt/project/export"
    project_import = "/v1/mgmt/project/import"
    project_list_projects = "/v1/mgmt/projects/list"

    # Descoper
    descoper_create_path = "/v1/mgmt/descoper"
    descoper_update_path = "/v1/mgmt/descoper"
    descoper_load_path = "/v1/mgmt/descoper"
    descoper_delete_path = "/v1/mgmt/descoper"
    descoper_list_path = "/v1/mgmt/descoper/list"

    # management key
    mgmt_key_create_path = "/v1/mgmt/managementkey"
    mgmt_key_update_path = "/v1/mgmt/managementkey"
    mgmt_key_load_path = "/v1/mgmt/managementkey"
    mgmt_key_delete_path = "/v1/mgmt/managementkey/delete"
    mgmt_key_search_path = "/v1/mgmt/managementkey/search"

    # license
    license_get_path = "/v1/mgmt/license"

    # access key (batch + rotate)
    access_key_activate_batch_path = "/v1/mgmt/accesskey/activate/batch"
    access_key_deactivate_batch_path = "/v1/mgmt/accesskey/deactivate/batch"
    access_key_delete_batch_path = "/v1/mgmt/accesskey/delete/batch"
    access_key_rotate_path = "/v1/mgmt/accesskey/rotate"

    # scim key
    scim_key_create_path = "/v1/mgmt/scim/key/create"
    scim_key_rotate_path = "/v1/mgmt/scim/key/rotate"
    scim_key_update_path = "/v1/mgmt/scim/key/update"
    scim_key_revoke_path = "/v1/mgmt/scim/key/revoke"
    scim_key_activate_path = "/v1/mgmt/scim/key/activate"
    scim_key_load_path = "/v1/mgmt/scim/key"

    # analytics
    analytics_search_path = "/v1/mgmt/analytics/search"

    # connector / audit webhook
    audit_webhook_set_path = "/v2/mgmt/connector/audit/web/set"

    # fga (mappable + dryrun)
    fga_mappable_resources_path = "/v1/mgmt/fga/mappable/resources"
    fga_mappable_schema_path = "/v1/mgmt/fga/mappable/schema"
    fga_schema_dryrun_path = "/v1/mgmt/fga/schema/dryrun"

    # jwt impersonate step-up
    impersonate_stepup_path = "/v1/mgmt/impersonate/stepup"

    # list (deny / allow lists)
    list_path = "/v1/mgmt/list"
    list_all_path = "/v1/mgmt/list/all"
    list_clear_path = "/v1/mgmt/list/clear"
    list_delete_path = "/v1/mgmt/list/delete"
    list_import_path = "/v1/mgmt/list/import"
    list_ip_add_path = "/v1/mgmt/list/ip/add"
    list_ip_check_path = "/v1/mgmt/list/ip/check"
    list_ip_remove_path = "/v1/mgmt/list/ip/remove"
    list_name_path = "/v1/mgmt/list/name"
    list_text_add_path = "/v1/mgmt/list/text/add"
    list_text_check_path = "/v1/mgmt/list/text/check"
    list_text_remove_path = "/v1/mgmt/list/text/remove"
    list_update_path = "/v1/mgmt/list/update"

    # password settings
    password_settings_path = "/v1/mgmt/password/settings"

    # project (delete + snapshot)
    project_delete_path = "/v1/mgmt/project/delete"
    project_snapshot_export_path = "/v1/mgmt/project/snapshot/export"
    project_snapshot_import_path = "/v1/mgmt/project/snapshot/import"
    project_snapshot_validate_path = "/v1/mgmt/project/snapshot/validate"

    # scope claim mapping
    scope_claim_mapping_get_path = "/v1/mgmt/scopeClaimMapping/get"
    scope_claim_mapping_set_path = "/v1/mgmt/scopeClaimMapping/set"
    scope_claim_mapping_delete_path = "/v1/mgmt/scopeClaimMapping/delete"

    # sso application (rotate / secret / wsfed)
    sso_application_rotate_path = "/v1/mgmt/sso/idp/app/rotate"
    sso_application_secret_path = "/v1/mgmt/sso/idp/app/secret"
    sso_application_wsfed_create_path = "/v1/mgmt/sso/idp/app/wsfed/create"
    sso_application_wsfed_update_path = "/v1/mgmt/sso/idp/app/wsfed/update"

    # sso settings (redirect / all / new)
    sso_redirect_path = "/v1/mgmt/sso/redirect"
    sso_load_all_settings_path = "/v2/mgmt/sso/settings/all"
    sso_new_settings_path = "/v1/mgmt/sso/settings/new"
    sso_configure_auth_type_path = "/v1/mgmt/sso/settings/authtype"

    # tenant revoke sso config link
    tenant_revoke_sso_configuration_link_path = "/v1/mgmt/tenant/adminlinks/sso/revoke"

    # third party application
    thirdparty_application_create_path = "/v1/mgmt/thirdparty/app/create"
    thirdparty_application_update_path = "/v1/mgmt/thirdparty/app/update"
    thirdparty_application_patch_path = "/v1/mgmt/thirdparty/app/patch"
    thirdparty_application_delete_path = "/v1/mgmt/thirdparty/app/delete"
    thirdparty_application_delete_batch_path = "/v1/mgmt/thirdparty/app/delete/batch"
    thirdparty_application_load_path = "/v1/mgmt/thirdparty/app/load"
    thirdparty_application_load_all_path = "/v1/mgmt/thirdparty/apps/load"
    thirdparty_application_rotate_path = "/v1/mgmt/thirdparty/app/rotate"
    thirdparty_application_secret_path = "/v1/mgmt/thirdparty/app/secret"
    thirdparty_consents_create_path = "/v1/mgmt/thirdparty/consents/create"
    thirdparty_consents_delete_path = "/v1/mgmt/thirdparty/consents/delete"
    thirdparty_consents_delete_tenant_path = "/v1/mgmt/thirdparty/consents/delete/tenant"
    thirdparty_consents_search_path = "/v1/mgmt/thirdparty/consents/search"

    # user (gaps)
    user_create_custom_attribute_path = "/v1/mgmt/user/customattribute/create"
    user_delete_custom_attribute_path = "/v1/mgmt/user/customattribute/delete"
    user_load_custom_attributes_path = "/v1/mgmt/user/customattributes"
    user_load_family_scoped_custom_attributes_path = "/v1/mgmt/user/families/customattributes"
    user_create_family_scoped_custom_attributes_path = "/v1/mgmt/user/families/customattribute/create"
    user_delete_family_scoped_custom_attributes_path = "/v1/mgmt/user/families/customattribute/delete"
    user_delete_batch_path = "/v1/mgmt/user/delete/batch"
    user_import_path = "/v1/mgmt/user/import"
    user_delete_passkey_path = "/v1/mgmt/user/passkey/delete"
    user_list_passkeys_path = "/v1/mgmt/user/passkeys/list"
    user_list_last_tenants_path = "/v1/mgmt/user/lasttenants/list"
    user_set_last_tenant_path = "/v1/mgmt/user/lasttenant/set"
    user_delete_last_tenant_path = "/v1/mgmt/user/lasttenant/delete"
    user_list_trusted_devices_path = "/v1/mgmt/user/trusteddevices/list"
    user_remove_trusted_device_path = "/v1/mgmt/user/trusteddevices/remove"
    user_update_recovery_email_path = "/v1/mgmt/user/update/recovery/email"
    user_update_recovery_phone_path = "/v1/mgmt/user/update/recovery/phone"


class MgmtSignUpOptions:
    def __init__(
        self,
        custom_claims: Optional[dict] = None,
        refresh_duration: Optional[int] = None,
    ):
        self.custom_claims = custom_claims
        self.refresh_duration = refresh_duration


class FlowRunOptions:
    """
    Options for running a flow.
    """

    def __init__(
        self,
        flow_input: Optional[Dict[str, Any]] = None,
        preview: Optional[bool] = None,
        tenant: Optional[str] = None,
    ):
        self.flow_input = flow_input
        self.preview = preview
        self.tenant = tenant

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        if self.flow_input is not None:
            result["input"] = self.flow_input
        if self.preview is not None:
            result["preview"] = self.preview
        if self.tenant is not None:
            result["tenant"] = self.tenant
        return result

    @staticmethod
    def from_dict(options: Optional[dict]) -> Optional["FlowRunOptions"]:
        if options is None:
            return None
        return FlowRunOptions(
            flow_input=options.get("input"),
            preview=options.get("preview"),
            tenant=options.get("tenant"),
        )


class MgmtLoginOptions:
    def __init__(
        self,
        stepup: bool = False,
        mfa: bool = False,
        revoke_other_sessions: Optional[bool] = None,
        custom_claims: Optional[dict] = None,
        jwt: Optional[str] = None,
        refresh_duration: Optional[int] = None,
    ):
        self.stepup = stepup
        self.custom_claims = custom_claims
        self.mfa = mfa
        self.revoke_other_sessions = revoke_other_sessions
        self.jwt = jwt
        self.refresh_duration = refresh_duration


def is_jwt_required(lgo: MgmtLoginOptions) -> bool:
    return lgo is not None and (lgo.stepup or lgo.mfa)


class MgmtUserRequest:
    def __init__(
        self,
        name: Optional[str] = None,
        given_name: Optional[str] = None,
        middle_name: Optional[str] = None,
        family_name: Optional[str] = None,
        phone: Optional[str] = None,
        email: Optional[str] = None,
        email_verified: Optional[bool] = None,
        phone_verified: Optional[bool] = None,
        sso_app_id: Optional[str] = None,
    ):
        self.name = name
        self.given_name = given_name
        self.middle_name = middle_name
        self.family_name = family_name
        self.phone = phone
        self.email = email
        self.email_verified = email_verified
        self.phone_verified = phone_verified
        self.sso_app_id = sso_app_id

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "givenName": self.given_name,
            "middleName": self.middle_name,
            "familyName": self.family_name,
            "phone": self.phone,
            "email": self.email,
            "emailVerified": self.email_verified,
            "phoneVerified": self.phone_verified,
            "ssoAppId": self.sso_app_id,
        }


class AssociatedTenant:
    """
    Represents a tenant association for a User or Access Key. The tenant_id is required to denote
    which tenant the user or access key belongs to. The role_names array is an optional list of
    roles for the user or access key in this specific tenant.
    """

    def __init__(self, tenant_id: str, role_names: Optional[List[str]] = None):
        self.tenant_id = tenant_id
        self.role_names = [] if role_names is None else role_names


def associated_tenants_to_dict(associated_tenants: List[AssociatedTenant]) -> list:
    associated_tenant_list = []
    if associated_tenants:
        for associated_tenant in associated_tenants:
            associated_tenant_list.append(
                {
                    "tenantId": associated_tenant.tenant_id,
                    "roleNames": associated_tenant.role_names,
                }
            )
    return associated_tenant_list


class AccessKeyResource:
    """
    Binds an access key to one resource and a selection of the resource's permission scopes.
    Every exchange of the key puts the permissions the selected scopes resolve to in the session
    token (for a key bound to a user, capped by the user's current permissions), with the token's
    `aud` set to the resource's URIs. A key bound to a resource has no roles.

    On update, `AccessKeyResource("resource-id", scopes)` binds the key to that resource with those
    scopes (also for a key that is not bound to a resource yet, which must then have no roles),
    `AccessKeyResource(scopes=scopes)` keeps the key's current resource and replaces its scopes. A key
    bound to a resource must keep at least one scope, so an empty scopes list is rejected, and an
    `AccessKeyResource()` with neither is rejected before it is sent. To remove the resource, pass
    `remove_resource=True` to `update` instead.
    """

    def __init__(self, resource_id: Optional[str] = None, scopes: Optional[List[str]] = None):
        self.resource_id = resource_id
        self.scopes = scopes


def access_key_resource_to_dict(resource: AccessKeyResource) -> dict:
    # Scopes are sent whenever they are set, so an explicitly empty list reaches the server as [] (and is
    # rejected there for a resource-bound key) instead of being dropped
    body: dict = {}
    if resource.resource_id:
        body["id"] = resource.resource_id
    if resource.scopes is not None:
        body["scopes"] = resource.scopes
    return body


class AssociatedFamily:
    """
    Represents a family association for a User. The family_id is required to denote which family
    the user belongs to. The role_names array is an optional list of the user's roles within that
    family, and family_scoped_attributes is an optional dict of the user's custom attribute values
    scoped to that family. When adding a user to a family they already belong to, omitting
    role_names or family_scoped_attributes leaves the existing values unchanged.
    """

    def __init__(
        self,
        family_id: str,
        role_names: Optional[List[str]] = None,
        family_scoped_attributes: Optional[dict] = None,
    ):
        self.family_id = family_id
        self.role_names = role_names
        self.family_scoped_attributes = family_scoped_attributes

    def to_dict(self) -> dict:
        res: Dict[str, Any] = {"familyId": self.family_id}
        if self.role_names is not None:
            res["roleNames"] = self.role_names
        if self.family_scoped_attributes is not None:
            res["familyScopedAttributes"] = self.family_scoped_attributes
        return res


def associated_families_to_dict(associated_families: List[AssociatedFamily]) -> list:
    return [associated_family.to_dict() for associated_family in associated_families]


class CustomAttributeOption:
    """
    Represents a selectable option of a single-select or multi-select custom attribute.
    """

    def __init__(self, value: str, label: str):
        self.value = value
        self.label = label

    def to_dict(self) -> dict:
        return {"value": self.value, "label": self.label}


class CustomAttribute:
    """
    Represents a custom attribute definition, as used by the family custom attributes
    and the family-scoped user custom attributes APIs.

    The type is an integer: 1 = string, 2 = number, 3 = boolean, 4 = single select,
    5 = multi select, 6 = date, 7 = month and day.
    """

    def __init__(
        self,
        name: str,
        type: int,
        display_name: Optional[str] = None,
        options: Optional[List[CustomAttributeOption]] = None,
        default_value: Optional[Any] = None,
        view_permissions: Optional[List[str]] = None,
        edit_permissions: Optional[List[str]] = None,
    ):
        self.name = name
        self.type = type
        self.display_name = display_name
        self.options = options
        self.default_value = default_value
        self.view_permissions = view_permissions
        self.edit_permissions = edit_permissions

    def to_dict(self) -> dict:
        res: Dict[str, Any] = {"name": self.name, "type": self.type}
        if self.display_name is not None:
            res["displayName"] = self.display_name
        if self.options is not None:
            res["options"] = [option.to_dict() for option in self.options]
        if self.default_value is not None:
            res["defaultValue"] = self.default_value
        if self.view_permissions is not None:
            res["viewPermissions"] = self.view_permissions
        if self.edit_permissions is not None:
            res["editPermissions"] = self.edit_permissions
        return res


def custom_attributes_to_dict(attributes: List[CustomAttribute]) -> list:
    return [attribute.to_dict() for attribute in attributes]


class SAMLIDPAttributeMappingInfo:
    """
    Represents a SAML IDP attribute mapping object. use this class for mapping Descope attribute
    to the relevant SAML Assertion attributes matching your expected SP attributes names.
    """

    def __init__(self, name: str, type: str, value: str):
        self.name = name
        self.type = type
        self.value = value


def saml_idp_attribute_mapping_info_to_dict(
    attributes_mapping: Optional[List[SAMLIDPAttributeMappingInfo]] = None,
) -> list:
    attributes_mapping_list = []
    if attributes_mapping:
        for attribute_mapping in attributes_mapping:
            attributes_mapping_list.append(
                {
                    "name": attribute_mapping.name,
                    "type": attribute_mapping.type,
                    "value": attribute_mapping.value,
                }
            )
    return attributes_mapping_list


class SAMLIDPRoleGroupMappingInfo:
    """
    Represents a SAML IDP Role Group mapping object.
    """

    def __init__(self, id: str, name: str):
        self.id = id
        self.name = name


def saml_idp_role_group_mapping_info_to_dict(
    role_groups_mapping: Optional[List[SAMLIDPRoleGroupMappingInfo]] = None,
) -> list:
    role_groups_mapping_list = []
    if role_groups_mapping:
        for group_mapping in role_groups_mapping:
            role_groups_mapping_list.append(
                {
                    "id": group_mapping.id,
                    "name": group_mapping.name,
                }
            )
    return role_groups_mapping_list


class SAMLIDPGroupsMappingInfo:
    """
    Represents a SAML IDP Descope roles to SP groups mapping object. use this class for mapping Descope roles
    to your SP groups.
    """

    def __init__(
        self,
        name: str,
        type: str,
        filter_type: str,
        value: str,
        roles: List[SAMLIDPRoleGroupMappingInfo],
    ):
        self.name = name
        self.type = type
        self.filter_type = filter_type
        self.value = value
        self.roles = roles


def saml_idp_groups_mapping_info_to_dict(
    groups_mapping: Optional[List[SAMLIDPGroupsMappingInfo]] = None,
) -> list:
    groups_mapping_list = []
    if groups_mapping:
        for group_mapping in groups_mapping:
            groups_mapping_list.append(
                {
                    "name": group_mapping.name,
                    "type": group_mapping.type,
                    "filterType": group_mapping.filter_type,
                    "value": group_mapping.value,
                    "roles": saml_idp_role_group_mapping_info_to_dict(group_mapping.roles),
                }
            )
    return groups_mapping_list


class Sort:
    """
    Represents a sort object.
    """

    def __init__(self, field: str, desc: Optional[bool] = False):
        self.field = field
        self.desc = desc


def sort_to_dict(sort: List[Sort]) -> list:
    sort_list = []
    if sort:
        for s in sort:
            sort_list.append(
                {
                    "field": s.field,
                    "desc": s.desc,
                }
            )
    return sort_list


class DescoperRole(Enum):
    """Represents a Descoper role."""

    ADMIN = "admin"
    DEVELOPER = "developer"
    SUPPORT = "support"
    AUDITOR = "auditor"


class DescoperAttributes:
    """
    Represents Descoper attributes, such as name and email/phone.
    """

    def __init__(
        self,
        display_name: Optional[str] = None,
        email: Optional[str] = None,
        phone: Optional[str] = None,
    ):
        self.display_name = display_name
        self.email = email
        self.phone = phone

    def to_dict(self) -> dict:
        return {
            "displayName": self.display_name,
            "email": self.email,
            "phone": self.phone,
        }


class DescoperTagRole:
    """
    Represents a Descoper tags to role mapping.
    """

    def __init__(
        self,
        tags: Optional[List[str]] = None,
        role: Optional[DescoperRole] = None,
    ):
        self.tags = tags if tags is not None else []
        self.role = role

    def to_dict(self) -> dict:
        return {
            "tags": self.tags,
            "role": self.role.value if self.role else None,
        }


class DescoperProjectRole:
    """
    Represents a Descoper projects to role mapping.
    """

    def __init__(
        self,
        project_ids: Optional[List[str]] = None,
        role: Optional[DescoperRole] = None,
    ):
        self.project_ids = project_ids if project_ids is not None else []
        self.role = role

    def to_dict(self) -> dict:
        return {
            "projectIds": self.project_ids,
            "role": self.role.value if self.role else None,
        }


class DescoperRBAC:
    """
    Represents Descoper RBAC configuration.
    """

    def __init__(
        self,
        is_company_admin: bool = False,
        tags: Optional[List[DescoperTagRole]] = None,
        projects: Optional[List[DescoperProjectRole]] = None,
    ):
        self.is_company_admin = is_company_admin
        self.tags = tags if tags is not None else []
        self.projects = projects if projects is not None else []

    def to_dict(self) -> dict:
        return {
            "isCompanyAdmin": self.is_company_admin,
            "tags": [t.to_dict() for t in self.tags],
            "projects": [p.to_dict() for p in self.projects],
        }


class DescoperCreate:
    """
    Represents a Descoper to be created.
    """

    def __init__(
        self,
        login_id: str,
        attributes: Optional[DescoperAttributes] = None,
        send_invite: bool = False,
        rbac: Optional[DescoperRBAC] = None,
    ):
        self.login_id = login_id
        self.attributes = attributes
        self.send_invite = send_invite
        self.rbac = rbac

    def to_dict(self) -> dict:
        return {
            "loginId": self.login_id,
            "attributes": self.attributes.to_dict() if self.attributes else None,
            "sendInvite": self.send_invite,
            "rbac": self.rbac.to_dict() if self.rbac else None,
        }


def descopers_to_dict(descopers: List[DescoperCreate]) -> list:
    return [d.to_dict() for d in descopers]


class MgmtKeyStatus(Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"


class MgmtKeyProjectRole:
    def __init__(self, project_ids: List[str], roles: List[str]):
        self.project_ids = project_ids
        self.roles = roles

    def to_dict(self) -> dict:
        return {
            "projectIds": self.project_ids,
            "roles": self.roles,
        }


class MgmtKeyTagRole:
    def __init__(self, tags: List[str], roles: List[str]):
        self.tags = tags
        self.roles = roles

    def to_dict(self) -> dict:
        return {
            "tags": self.tags,
            "roles": self.roles,
        }


class MgmtKeyReBac:
    def __init__(
        self,
        company_roles: Optional[List[str]] = None,
        project_roles: Optional[List[MgmtKeyProjectRole]] = None,
        tag_roles: Optional[List[MgmtKeyTagRole]] = None,
    ):
        self.company_roles = company_roles
        self.project_roles = project_roles
        self.tag_roles = tag_roles

    def to_dict(self) -> dict:
        res: dict = {}
        if self.company_roles is not None:
            res["companyRoles"] = self.company_roles
        if self.project_roles is not None:
            res["projectRoles"] = [pr.to_dict() for pr in self.project_roles]
        if self.tag_roles is not None:
            res["tagRoles"] = [tr.to_dict() for tr in self.tag_roles]
        return res
