from __future__ import annotations

import base64
from datetime import datetime
from typing import List, Optional, Union

from descope._http_base import AsyncHTTPBase
from descope.common import DeliveryMethod, LoginOptions, get_method_string
from descope.exceptions import ERROR_TYPE_INVALID_ARGUMENT, AuthException
from descope.management._user_base import (
    CreateUserObj,
    LogoutSessionRange,
    UserBase,
    UserObj,
)
from descope.management.common import (
    AssociatedFamily,
    AssociatedTenant,
    CustomAttribute,
    MgmtV1,
    Sort,
    associated_families_to_dict,
    custom_attributes_to_dict,
    sort_to_dict,
)


class UserAsync(UserBase, AsyncHTTPBase):
    """Async counterpart of User — all HTTP calls are coroutines."""

    async def create(
        self,
        login_id: str,
        email: Optional[str] = None,
        phone: Optional[str] = None,
        display_name: Optional[str] = None,
        given_name: Optional[str] = None,
        middle_name: Optional[str] = None,
        family_name: Optional[str] = None,
        role_names: Optional[List[str]] = None,
        user_tenants: Optional[List[AssociatedTenant]] = None,
        picture: Optional[str] = None,
        custom_attributes: Optional[dict] = None,
        verified_email: Optional[bool] = None,
        verified_phone: Optional[bool] = None,
        invite_url: Optional[str] = None,
        additional_login_ids: Optional[List[str]] = None,
        sso_app_ids: Optional[List[str]] = None,
        status: Optional[str] = None,
        family_associations: Optional[List[AssociatedFamily]] = None,
    ) -> dict:
        """
        Create a new user. Users can have any number of optional fields, including email, phone number and authorization.

        Args:
        login_id (str): user login ID.
        email (str): Optional user email address.
        phone (str): Optional user phone number.
        display_name (str): Optional user display name.
        role_names (List[str]): An optional list of the user's roles without tenant association. These roles are
            mutually exclusive with the `user_tenant` roles.
        user_tenants (List[AssociatedTenant]): An optional list of the user's tenants, and optionally, their roles per tenant. These roles are
            mutually exclusive with the general `role_names`.
        picture (str): Optional url for user picture
        custom_attributes (dict): Optional, set the different custom attributes values of the keys that were previously configured in Descope console app
        sso_app_ids (List[str]): Optional, list of SSO applications IDs to be associated with the user.
        status (str): Optional status field. Can be one of: "enabled", "disabled", "invited", "expired".
        family_associations (List[AssociatedFamily]): Optional list of the user's families, and optionally, their roles and
            family-scoped attribute values per family.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the created user information.

        Raise:
        AuthException: raised if create operation fails
        """
        UserBase._validate_status(status)
        role_names = [] if role_names is None else role_names
        user_tenants = [] if user_tenants is None else user_tenants

        response = await self._http.post(
            MgmtV1.user_create_path,
            body=UserBase._compose_create_body(
                login_id,
                email,
                phone,
                display_name,
                given_name,
                middle_name,
                family_name,
                role_names,
                user_tenants,
                False,
                False,
                picture,
                custom_attributes,
                verified_email,
                verified_phone,
                invite_url,
                None,
                None,
                additional_login_ids,
                sso_app_ids,
                status=status,
                family_associations=family_associations,
            ),
        )
        return response.json()

    async def create_test_user(
        self,
        login_id: str,
        email: Optional[str] = None,
        phone: Optional[str] = None,
        display_name: Optional[str] = None,
        given_name: Optional[str] = None,
        middle_name: Optional[str] = None,
        family_name: Optional[str] = None,
        role_names: Optional[List[str]] = None,
        user_tenants: Optional[List[AssociatedTenant]] = None,
        picture: Optional[str] = None,
        custom_attributes: Optional[dict] = None,
        verified_email: Optional[bool] = None,
        verified_phone: Optional[bool] = None,
        invite_url: Optional[str] = None,
        additional_login_ids: Optional[List[str]] = None,
        sso_app_ids: Optional[List[str]] = None,
        status: Optional[str] = None,
        family_associations: Optional[List[AssociatedFamily]] = None,
    ) -> dict:
        """
        Create a new test user.
        The login_id is required and will determine what the user will use to sign in.
        Make sure the login id is unique for test. All other fields are optional.

        Args:
        login_id (str): user login ID.
        email (str): Optional user email address.
        phone (str): Optional user phone number.
        display_name (str): Optional user display name.
        role_names (List[str]): An optional list of the user's roles without tenant association. These roles are
            mutually exclusive with the `user_tenant` roles.
        user_tenants (List[AssociatedTenant]): An optional list of the user's tenants, and optionally, their roles per tenant. These roles are
            mutually exclusive with the general `role_names`.
        picture (str): Optional url for user picture
        custom_attributes (dict): Optional, set the different custom attributes values of the keys that were previously configured in Descope console app
        sso_app_ids (List[str]): Optional, list of SSO applications IDs to be associated with the user.
        status (str): Optional status field. Can be one of: "enabled", "disabled", "invited", "expired".
        family_associations (List[AssociatedFamily]): Optional list of the user's families, and optionally, their roles and
            family-scoped attribute values per family.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the created test user information.

        Raise:
        AuthException: raised if create operation fails
        """
        UserBase._validate_status(status)
        role_names = [] if role_names is None else role_names
        user_tenants = [] if user_tenants is None else user_tenants

        response = await self._http.post(
            MgmtV1.test_user_create_path,
            body=UserBase._compose_create_body(
                login_id,
                email,
                phone,
                display_name,
                given_name,
                middle_name,
                family_name,
                role_names,
                user_tenants,
                False,
                True,
                picture,
                custom_attributes,
                verified_email,
                verified_phone,
                invite_url,
                None,
                None,
                additional_login_ids,
                sso_app_ids,
                status=status,
                family_associations=family_associations,
            ),
        )
        return response.json()

    async def invite(
        self,
        login_id: str,
        email: Optional[str] = None,
        phone: Optional[str] = None,
        display_name: Optional[str] = None,
        given_name: Optional[str] = None,
        middle_name: Optional[str] = None,
        family_name: Optional[str] = None,
        role_names: Optional[List[str]] = None,
        user_tenants: Optional[List[AssociatedTenant]] = None,
        picture: Optional[str] = None,
        custom_attributes: Optional[dict] = None,
        verified_email: Optional[bool] = None,
        verified_phone: Optional[bool] = None,
        invite_url: Optional[str] = None,
        send_mail: Optional[bool] = None,  # send invite via mail, default is according to project settings
        send_sms: Optional[bool] = None,  # send invite via text message, default is according to project settings
        additional_login_ids: Optional[List[str]] = None,
        sso_app_ids: Optional[List[str]] = None,
        template_id: str = "",
        test: bool = False,
        locale: Optional[str] = None,  # locale for the invite message
        family_associations: Optional[List[AssociatedFamily]] = None,
    ) -> dict:
        """
        Create a new user and invite them via an email / text message.

        Functions exactly the same as the `create` function with the additional invitation
            behavior. See the documentation above for the general creation behavior.

        IMPORTANT: Since the invitation is sent by email / phone, make sure either
            the email / phone is explicitly set, or the login_id itself is an email address / phone number.
            You must configure the invitation URL in the Descope console prior to
            calling the method.
        """
        role_names = [] if role_names is None else role_names
        user_tenants = [] if user_tenants is None else user_tenants

        response = await self._http.post(
            MgmtV1.user_create_path,
            body=UserBase._compose_create_body(
                login_id,
                email,
                phone,
                display_name,
                given_name,
                middle_name,
                family_name,
                role_names,
                user_tenants,
                True,
                test,
                picture,
                custom_attributes,
                verified_email,
                verified_phone,
                invite_url,
                send_mail,
                send_sms,
                additional_login_ids,
                sso_app_ids,
                template_id,
                locale,
                family_associations=family_associations,
            ),
        )
        return response.json()

    async def invite_batch(
        self,
        users: List[UserObj],
        invite_url: Optional[str] = None,
        send_mail: Optional[bool] = None,  # send invite via mail, default is according to project settings
        send_sms: Optional[bool] = None,  # send invite via text message, default is according to project settings
        locale: Optional[str] = None,  # locale for the invite message
        template_options: Optional[dict] = None,  # for providing messaging template options
        template_id: str = "",  # for overriding the default messaging template
    ) -> dict:
        """
        Create users in batch and invite them via an email / text message.

        Functions exactly the same as the `create` function with the additional invitation
            behavior. See the documentation above for the general creation behavior.

        IMPORTANT: Since the invitation is sent by email / phone, make sure either
            the email / phone is explicitly set, or the login_id itself is an email address / phone number.
            You must configure the invitation URL in the Descope console prior to
            calling the method.
        """

        response = await self._http.post(
            MgmtV1.user_create_batch_path,
            body=UserBase._compose_create_batch_body(
                users,
                invite_url,
                send_mail,
                send_sms,
                locale,
                template_options=template_options,
                template_id=template_id,
            ),
        )
        return response.json()

    async def update(
        self,
        login_id: str,
        email: Optional[str] = None,
        phone: Optional[str] = None,
        display_name: Optional[str] = None,
        given_name: Optional[str] = None,
        middle_name: Optional[str] = None,
        family_name: Optional[str] = None,
        role_names: Optional[List[str]] = None,
        user_tenants: Optional[List[AssociatedTenant]] = None,
        picture: Optional[str] = None,
        custom_attributes: Optional[dict] = None,
        verified_email: Optional[bool] = None,
        verified_phone: Optional[bool] = None,
        additional_login_ids: Optional[List[str]] = None,
        sso_app_ids: Optional[List[str]] = None,
        test: bool = False,
        family_associations: Optional[List[AssociatedFamily]] = None,
    ) -> dict:
        """
        Update an existing user with the given various fields. IMPORTANT: All parameters are used as overrides
        to the existing user. Empty fields will override populated fields, including family memberships:
        omitting family_associations removes the user from all of their families, and updating a dependent
        requires family_associations with the dependent's family. Use carefully.
        Use `patch` for partial updates instead.

        Args:
        login_id (str): The login ID of the user to update.
        email (str): Optional user email address.
        phone (str): Optional user phone number.
        display_name (str): Optional user display name.
        given_name (str): Optional user given name.
        middle_name (str): Optional user middle name.
        family_name (str): Optional user family name.
        role_names (List[str]): An optional list of the user's roles without tenant association. These roles are
            mutually exclusive with the `user_tenant` roles.
        user_tenants (List[AssociatedTenant]): An optional list of the user's tenants, and optionally, their roles per tenant. These roles are
            mutually exclusive with the general `role_names`.
        picture (str): Optional url for user picture
        custom_attributes (dict): Optional, set the different custom attributes values of the keys that were previously configured in Descope console app
        sso_app_ids (List[str]): Optional, list of SSO applications IDs to be associated with the user.
        test (bool, optional): Set to True to update a test user. Defaults to False.
        family_associations (List[AssociatedFamily]): Optional list of the user's families, and optionally, their roles and
            family-scoped attribute values per family. Replaces the user's family memberships, so None or an
            empty list removes the user from all families.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if update operation fails
        """
        role_names = [] if role_names is None else role_names
        user_tenants = [] if user_tenants is None else user_tenants
        family_associations = [] if family_associations is None else family_associations

        response = await self._http.post(
            MgmtV1.user_update_path,
            body=UserBase._compose_update_body(
                login_id,
                email,
                phone,
                display_name,
                given_name,
                middle_name,
                family_name,
                role_names,
                user_tenants,
                test,
                picture,
                custom_attributes,
                verified_email,
                verified_phone,
                additional_login_ids,
                sso_app_ids,
                None,
                family_associations=family_associations,
            ),
        )
        return response.json()

    async def patch(
        self,
        login_id: str,
        email: Optional[str] = None,
        phone: Optional[str] = None,
        display_name: Optional[str] = None,
        given_name: Optional[str] = None,
        middle_name: Optional[str] = None,
        family_name: Optional[str] = None,
        role_names: Optional[List[str]] = None,
        user_tenants: Optional[List[AssociatedTenant]] = None,
        picture: Optional[str] = None,
        custom_attributes: Optional[dict] = None,
        verified_email: Optional[bool] = None,
        verified_phone: Optional[bool] = None,
        sso_app_ids: Optional[List[str]] = None,
        status: Optional[str] = None,
        test: bool = False,
        family_associations: Optional[List[AssociatedFamily]] = None,
    ) -> dict:
        """
        Patches an existing user with the given various fields. Only the given fields will be used to update the user.

        Args:
        login_id (str): The login ID of the user to update.
        email (str): Optional user email address.
        phone (str): Optional user phone number.
        display_name (str): Optional user display name.
        given_name (str): Optional user given name.
        middle_name (str): Optional user middle name.
        family_name (str): Optional user family name.
        role_names (List[str]): An optional list of the user's roles without tenant association. These roles are
            mutually exclusive with the `user_tenant` roles.
        user_tenants (List[AssociatedTenant]): An optional list of the user's tenants, and optionally, their roles per tenant. These roles are
            mutually exclusive with the general `role_names`.
        picture (str): Optional url for user picture
        custom_attributes (dict): Optional, set the different custom attributes values of the keys that were previously configured in Descope console app
        sso_app_ids (List[str]): Optional, list of SSO applications IDs to be associated with the user.
        status (str): Optional status field. Can be one of: "enabled", "disabled", "invited", "expired".
        test (bool, optional): Set to True to update a test user. Defaults to False.
        family_associations (List[AssociatedFamily]): Optional list of the user's families, and optionally, their roles and
            family-scoped attribute values per family.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the patched user information.

        Raise:
        AuthException: raised if patch operation fails
        """
        UserBase._validate_status(status)
        response = await self._http.patch(
            MgmtV1.user_patch_path,
            body=UserBase._compose_patch_body(
                login_id,
                email,
                phone,
                display_name,
                given_name,
                middle_name,
                family_name,
                role_names,
                user_tenants,
                picture,
                custom_attributes,
                verified_email,
                verified_phone,
                sso_app_ids,
                status,
                test,
                family_associations=family_associations,
            ),
        )
        return response.json()

    async def patch_batch(
        self,
        users: List[UserObj],
        test: bool = False,
    ) -> dict:
        """
        Patch users in batch. Only the provided fields will be updated for each user.

        Args:
        users (List[UserObj]): A list of UserObj instances representing users to be patched.
            Each UserObj should have a login_id and the fields to be updated.
        test (bool, optional): Set to True to patch test users. Defaults to False.

        Return value (dict):
        Return dict in the format
             {"patchedUsers": [...], "failedUsers": [...]}
        "patchedUsers" contains successfully patched users,
        "failedUsers" contains users that failed to be patched with error details.

        Raise:
        AuthException: raised if patch batch operation fails
        """
        # Validate status fields for all users
        for user in users:
            UserBase._validate_status(user.status, user.login_id)

        response = await self._http.patch(
            MgmtV1.user_patch_batch_path,
            body=UserBase._compose_patch_batch_body(users, test),
        )
        return response.json()

    async def delete(
        self,
        login_id: str,
    ):
        """
        Delete an existing user. IMPORTANT: This action is irreversible. Use carefully.

        Args:
        login_id (str): The login ID of the user to be deleted.

        Raise:
        AuthException: raised if delete operation fails
        """
        await self._http.post(
            MgmtV1.user_delete_path,
            body={"loginId": login_id},
        )

    async def delete_by_user_id(
        self,
        user_id: str,
    ):
        """
        Delete an existing user by user ID. IMPORTANT: This action is irreversible. Use carefully.

        Args:
        user_id (str): The user ID from the user's JWT.

        Raise:
        AuthException: raised if delete operation fails
        """
        await self._http.post(
            MgmtV1.user_delete_path,
            body={"userId": user_id},
        )

    async def delete_all_test_users(
        self,
    ):
        """
        Delete all test users in the project. IMPORTANT: This action is irreversible. Use carefully.

        Raise:
        AuthException: raised if delete operation fails
        """
        await self._http.delete(
            MgmtV1.user_delete_all_test_users_path,
        )

    async def load(
        self,
        login_id: str,
    ) -> dict:
        """
        Load an existing user.

        Args:
        login_id (str): The login ID of the user to be loaded.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the loaded user information.

        Raise:
        AuthException: raised if load operation fails
        """
        response = await self._http.get(
            uri=MgmtV1.user_load_path,
            params={"loginId": login_id},
        )
        return response.json()

    async def load_by_user_id(
        self,
        user_id: str,
    ) -> dict:
        """
        Load an existing user by user ID.
        The user ID can be found on the user's JWT.

        Args:
        user_id (str): The user ID from the user's JWT.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the loaded user information.

        Raise:
        AuthException: raised if load operation fails
        """
        response = await self._http.get(
            uri=MgmtV1.user_load_path,
            params={"userId": user_id},
        )
        return response.json()

    async def logout_user(
        self,
        login_id: str,
    ):
        """
        Logout a user from all devices.

        Args:
        login_id (str): The login ID of the user to be logged out.

        Raise:
        AuthException: raised if logout operation fails
        """
        await self._http.post(
            MgmtV1.user_logout_path,
            body={"loginId": login_id},
        )

    async def logout_user_by_user_id(
        self,
        user_id: str,
    ):
        """
        Logout a user from all devices.

        Args:
        user_id (str): The login ID of the user to be logged out.

        Raise:
        AuthException: raised if logout operation fails
        """
        await self._http.post(
            MgmtV1.user_logout_path,
            body={"userId": user_id},
        )

    async def logout_sessions_created_between(
        self,
        before: Optional[datetime] = None,
        after: Optional[datetime] = None,
        session_types: Optional[List[str]] = None,
    ) -> LogoutSessionRange:
        """
        Logs out sessions created in the given time range (optionally only the given
        session types). Each session is logged out on its next refresh or validation.
        before defaults to the server's current time when None; prefer leaving it None
        over passing the current time, since a before in the future is rejected.
        Datetimes must be timezone-aware. The range stays active for a year. Deleting it
        stops it from logging out matching sessions it hasn't logged out yet; sessions
        already logged out stay logged out.

        Args:
        before (datetime): Optional, log out sessions created before this time. Omit to use the server's current time.
        after (datetime): Optional, log out sessions created after this time. Omit for an open-ended range.
        session_types (List[str]): Optional, only log out sessions of these types.
        At least one of before or after is required.

        Return value (LogoutSessionRange):
        The range the server stored, which may have a later after than the one requested.

        Raise:
        AuthException: raised if logout operation fails, if both before and after are None,
        or if a datetime is not timezone-aware
        """
        response = await self._http.post(
            MgmtV1.user_logout_sessions_path,
            body=UserBase._compose_logout_sessions_body(before, after, session_types),
        )
        return LogoutSessionRange.from_dict(response.json())

    async def list_logout_session_ranges(self) -> List[LogoutSessionRange]:
        """
        List the active session logout ranges.

        Return value (List[LogoutSessionRange]):
        The active ranges.

        Raise:
        AuthException: raised if list operation fails
        """
        response = await self._http.post(
            MgmtV1.user_logout_sessions_list_path,
            body={},
        )
        return [LogoutSessionRange.from_dict(r) for r in response.json().get("ranges") or []]

    async def delete_logout_session_range(self, id: str):
        """
        Deletes a logout sessions range. It stops logging out matching sessions it hasn't
        logged out yet; sessions already logged out stay logged out.

        Args:
        id (str): The ID of the range to delete.

        Raise:
        AuthException: raised if delete operation fails, including when the range is not found
        """
        await self._http.post(
            MgmtV1.user_logout_sessions_delete_path,
            body={"id": id},
        )

    async def load_users(
        self,
        user_ids: List[str],
        include_invalid_users: Optional[bool] = None,
    ) -> dict:
        """
        Load users by their user IDs.

        Args:
        user_ids (List[str]): Optional list of user IDs to filter by
        include_invalid_users (bool): Optional flag to include invalid users in the response

        Return value (dict):
        Return dict in the format
             {"users": []}
        "users" contains a list of all of the found users and their information

        Raise:
        AuthException: raised if search operation fails
        """
        if user_ids is None or len(user_ids) == 0:
            raise AuthException(
                400,
                ERROR_TYPE_INVALID_ARGUMENT,
                "At least one user id needs to be supplied",
            )

        body: dict[str, Union[List[str], bool]] = {
            "userIds": user_ids,
        }

        if include_invalid_users is not None:
            body["includeInvalidUsers"] = include_invalid_users

        response = await self._http.post(
            MgmtV1.users_load_path,
            body=body,
        )
        return response.json()

    async def search_all(
        self,
        tenant_ids: Optional[List[str]] = None,
        role_names: Optional[List[str]] = None,
        limit: int = 0,
        page: int = 0,
        test_users_only: bool = False,
        with_test_user: bool = False,
        custom_attributes: Optional[dict] = None,
        statuses: Optional[List[str]] = None,
        emails: Optional[List[str]] = None,
        phones: Optional[List[str]] = None,
        sso_app_ids: Optional[List[str]] = None,
        sort: Optional[List[Sort]] = None,
        text: Optional[str] = None,
        login_ids: Optional[List[str]] = None,
        from_created_time: Optional[int] = None,
        to_created_time: Optional[int] = None,
        from_modified_time: Optional[int] = None,
        to_modified_time: Optional[int] = None,
        user_ids: Optional[List[str]] = None,
        tenant_role_ids: Optional[dict] = None,
        tenant_role_names: Optional[dict] = None,
        family_ids: Optional[List[str]] = None,
        dependent: Optional[bool] = None,
        lock_reasons: Optional[List[str]] = None,
        temp_lock_reasons: Optional[List[str]] = None,
        scim_only: bool = False,
        status_tenant_id: Optional[str] = None,
    ) -> dict:
        """
        Search all users.

        Args:
        tenant_ids (List[str]): Optional list of tenant IDs to filter by
        role_names (List[str]): Optional list of role names to filter by
        limit (int): Optional limit of the number of users returned. Leave empty for default.
        page (int): Optional pagination control. Pages start at 0 and must be non-negative.
        test_users_only (bool): Optional filter only test users.
        with_test_user (bool): Optional include test users in search.
        custom_attributes (dict): Optional search for a attribute with a given value
        statuses (List[str]): Optional list of statuses to search for ("enabled", "disabled", "invited", "expired")
        emails (List[str]): Optional list of emails to search for
        phones (List[str]): Optional list of phones to search for
        sso_app_ids (List[str]): Optional list of SSO application IDs to filter by
        text (str): Optional string, allows free text search among all user's attributes.
        login_ids (List[str]): Optional list of login ids
        sort (List[Sort]): Optional List[dict], allows to sort by fields.
        from_created_time (int): Optional int, only include users who were created on or after this time (in Unix epoch milliseconds)
        to_created_time (int): Optional int, only include users who were created on or before this time (in Unix epoch milliseconds)
        from_modified_time (int): Optional int, only include users whose last modification/update occurred on or after this time (in Unix epoch milliseconds)
        to_modified_time (int): Optional int, only include users whose last modification/update occurred on or before this time (in Unix epoch milliseconds)
        user_ids (List[str]): Optional list of user IDs to filter by
        tenant_role_ids (dict): Optional mapping of tenant ID to list of role IDs.
            Dict value is in the form of {"tenant_id": {"values":["role_id1", "role_id2"], "and": True}} if you want to match all roles (AND) or any role (OR).
        tenant_role_names (dict): Optional mapping of tenant ID to list of role names.
            Dict value is in the form of {"tenant_id": {"values":["role_name1", "role_name2"], "and": True}} if you want to match all roles (AND) or any role (OR).
        family_ids (List[str]): Optional list of family IDs. Only users that are members of at least one of these families are returned.
        dependent (bool): Optional, filter by whether the user is a family dependent (a user with no login credentials of their own).
        lock_reasons (List[str]): Optional list of lock reasons. Only users disabled by brute-force protection with one of these
            reasons are returned. Allowed values: "password", "totp", "recovery_codes", "security_questions".
        temp_lock_reasons (List[str]): Optional list of lock reasons. Only users currently temporarily locked with one of these
            reasons are returned. Allowed values: "password", "recovery_codes", "security_questions" (TOTP has no temporary lock).
            A user is temporarily locked while its tempLockExpiration (unix seconds, 0 when none) is greater than now.
        scim_only (bool): Optional, return only users that were provisioned or updated by SCIM.
        status_tenant_id (str): Optional, match statuses, and sorting by status, by each user's status in this tenant instead of
            the project status. Does not filter by tenant: also set tenant_ids to return only the tenant's users.

        Return value (dict):
        Return dict in the format
             {"users": []}
        "users" contains a list of all of the found users and their information

        Raise:
        AuthException: raised if search operation fails
        """
        tenant_ids = [] if tenant_ids is None else tenant_ids
        role_names = [] if role_names is None else role_names

        self._validate_search_pagination(limit, page)
        body = {
            "tenantIds": tenant_ids,
            "roleNames": role_names,
            "limit": limit,
            "page": page,
            "testUsersOnly": test_users_only,
            "withTestUser": with_test_user,
        }
        if statuses is not None:
            body["statuses"] = statuses

        if emails is not None:
            body["emails"] = emails

        if phones is not None:
            body["phones"] = phones

        if custom_attributes is not None:
            body["customAttributes"] = custom_attributes

        if sso_app_ids is not None:
            body["ssoAppIds"] = sso_app_ids

        if login_ids is not None:
            body["loginIds"] = login_ids

        if user_ids is not None:
            body["userIds"] = user_ids

        if text is not None:
            body["text"] = text

        if sort is not None:
            body["sort"] = sort_to_dict(sort)

        if from_created_time is not None:
            body["fromCreatedTime"] = from_created_time
        if to_created_time is not None:
            body["toCreatedTime"] = to_created_time
        if from_modified_time is not None:
            body["fromModifiedTime"] = from_modified_time
        if to_modified_time is not None:
            body["toModifiedTime"] = to_modified_time

        if tenant_role_ids is not None:
            body["tenantRoleIds"] = tenant_role_ids
        if tenant_role_names is not None:
            body["tenantRoleNames"] = tenant_role_names
        if family_ids is not None:
            body["familyIds"] = family_ids
        if dependent is not None:
            body["dependent"] = dependent
        if lock_reasons is not None:
            body["lockReasons"] = lock_reasons
        if temp_lock_reasons is not None:
            body["tempLockReasons"] = temp_lock_reasons
        if scim_only:
            body["scimOnly"] = scim_only
        if status_tenant_id is not None:
            body["statusTenantId"] = status_tenant_id

        response = await self._http.post(
            MgmtV1.users_search_path,
            body=body,
        )
        return response.json()

    async def search_all_test_users(
        self,
        tenant_ids: Optional[List[str]] = None,
        role_names: Optional[List[str]] = None,
        limit: int = 0,
        page: int = 0,
        custom_attributes: Optional[dict] = None,
        statuses: Optional[List[str]] = None,
        emails: Optional[List[str]] = None,
        phones: Optional[List[str]] = None,
        sso_app_ids: Optional[List[str]] = None,
        sort: Optional[List[Sort]] = None,
        text: Optional[str] = None,
        login_ids: Optional[List[str]] = None,
        from_created_time: Optional[int] = None,
        to_created_time: Optional[int] = None,
        from_modified_time: Optional[int] = None,
        to_modified_time: Optional[int] = None,
        tenant_role_ids: Optional[dict] = None,
        tenant_role_names: Optional[dict] = None,
        family_ids: Optional[List[str]] = None,
        dependent: Optional[bool] = None,
        lock_reasons: Optional[List[str]] = None,
        temp_lock_reasons: Optional[List[str]] = None,
        status_tenant_id: Optional[str] = None,
    ) -> dict:
        """
        Search all test users.

        Args:
        tenant_ids (List[str]): Optional list of tenant IDs to filter by
        role_names (List[str]): Optional list of role names to filter by
        limit (int): Optional limit of the number of users returned. Leave empty for default.
        page (int): Optional pagination control. Pages start at 0 and must be non-negative.
        custom_attributes (dict): Optional search for a attribute with a given value
        statuses (List[str]): Optional list of statuses to search for ("enabled", "disabled", "invited", "expired")
        emails (List[str]): Optional list of emails to search for
        phones (List[str]): Optional list of phones to search for
        sso_app_ids (List[str]): Optional list of SSO application IDs to filter by
        text (str): Optional string, allows free text search among all user's attributes.
        login_ids (List[str]): Optional list of login ids
        sort (List[Sort]): Optional List[dict], allows to sort by fields.
        from_created_time (int): Optional int, only include users who were created on or after this time (in Unix epoch milliseconds)
        to_created_time (int): Optional int, only include users who were created on or before this time (in Unix epoch milliseconds)
        from_modified_time (int): Optional int, only include users whose last modification/update occurred on or after this time (in Unix epoch milliseconds)
        to_modified_time (int): Optional int, only include users whose last modification/update occurred on or before this time (in Unix epoch milliseconds)
        tenant_role_ids (dict): Optional mapping of tenant ID to list of role IDs.
            Dict value is in the form of {"tenant_id": {"values":["role_id1", "role_id2"], "and": True}} if you want to match all roles (AND) or any role (OR).
        tenant_role_names (dict): Optional mapping of tenant ID to list of role names.
            Dict value is in the form of {"tenant_id": {"values":["role_name1", "role_name2"], "and": True}} if you want to match all roles (AND) or any role (OR).
        family_ids (List[str]): Optional list of family IDs. Only users that are members of at least one of these families are returned.
        dependent (bool): Optional, filter by whether the user is a family dependent (a user with no login credentials of their own).
        lock_reasons (List[str]): Optional list of lock reasons. Only users disabled by brute-force protection with one of these
            reasons are returned. Allowed values: "password", "totp", "recovery_codes", "security_questions".
        temp_lock_reasons (List[str]): Optional list of lock reasons. Only users currently temporarily locked with one of these
            reasons are returned. Allowed values: "password", "recovery_codes", "security_questions" (TOTP has no temporary lock).
            A user is temporarily locked while its tempLockExpiration (unix seconds, 0 when none) is greater than now.
        status_tenant_id (str): Optional, match statuses, and sorting by status, by each user's status in this tenant instead of
            the project status. Does not filter by tenant: also set tenant_ids to return only the tenant's users.

        Return value (dict):
        Return dict in the format
             {"users": []}
        "users" contains a list of all of the found users and their information

        Raise:
        AuthException: raised if search operation fails
        """
        tenant_ids = [] if tenant_ids is None else tenant_ids
        role_names = [] if role_names is None else role_names

        self._validate_search_pagination(limit, page)
        body = {
            "tenantIds": tenant_ids,
            "roleNames": role_names,
            "limit": limit,
            "page": page,
            "testUsersOnly": True,
            "withTestUser": True,
        }
        if statuses is not None:
            body["statuses"] = statuses

        if emails is not None:
            body["emails"] = emails

        if phones is not None:
            body["phones"] = phones

        if custom_attributes is not None:
            body["customAttributes"] = custom_attributes

        if sso_app_ids is not None:
            body["ssoAppIds"] = sso_app_ids

        if login_ids is not None:
            body["loginIds"] = login_ids

        if text is not None:
            body["text"] = text

        if sort is not None:
            body["sort"] = sort_to_dict(sort)

        if from_created_time is not None:
            body["fromCreatedTime"] = from_created_time
        if to_created_time is not None:
            body["toCreatedTime"] = to_created_time
        if from_modified_time is not None:
            body["fromModifiedTime"] = from_modified_time
        if to_modified_time is not None:
            body["toModifiedTime"] = to_modified_time

        if tenant_role_ids is not None:
            body["tenantRoleIds"] = tenant_role_ids
        if tenant_role_names is not None:
            body["tenantRoleNames"] = tenant_role_names
        if family_ids is not None:
            body["familyIds"] = family_ids
        if dependent is not None:
            body["dependent"] = dependent
        if lock_reasons is not None:
            body["lockReasons"] = lock_reasons
        if temp_lock_reasons is not None:
            body["tempLockReasons"] = temp_lock_reasons
        if status_tenant_id is not None:
            body["statusTenantId"] = status_tenant_id

        response = await self._http.post(
            MgmtV1.test_users_search_path,
            body=body,
        )
        return response.json()

    async def get_provider_token(
        self,
        login_id: str,
        provider: str,
        withRefreshToken: Optional[bool] = False,
        forceRefresh: Optional[bool] = False,
    ) -> dict:
        """
        Get the provider token for the given login ID.
        Only users that sign-in using social providers will have token.
        Note: The 'Manage tokens from provider' setting must be enabled.

        Args:
        login_id (str): The login ID of the user.
        provider (str): The provider name (google, facebook, etc').
        withRefreshToken (bool): Optional, set to true to get also the refresh token.
        forceRefresh (bool): Optional, set to true to force refresh the token.

        Return value (dict):
        Return dict in the format
             {"provider": "", "providerUserId": "", "accessToken": "", "expiration": "", "scopes": "[]"}
        Containing the provider token of the given user and provider.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.get(
            MgmtV1.user_get_provider_token,
            params={
                "loginId": login_id,
                "provider": provider,
                "withRefreshToken": withRefreshToken,
                "forceRefresh": forceRefresh,
            },
        )
        return response.json()

    async def activate(
        self,
        login_id: str,
    ) -> dict:
        """
        Activate an existing user.

        Args:
        login_id (str): The login ID of the user to be activated.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if activate operation fails
        """
        response = await self._http.post(
            MgmtV1.user_update_status_path,
            body={"loginId": login_id, "status": "enabled"},
        )
        return response.json()

    async def deactivate(
        self,
        login_id: str,
    ) -> dict:
        """
        Deactivate an existing user.

        Args:
        login_id (str): The login ID of the user to be deactivated.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if deactivate operation fails
        """
        response = await self._http.post(
            MgmtV1.user_update_status_path,
            body={"loginId": login_id, "status": "disabled"},
        )
        return response.json()

    async def update_login_id(
        self,
        login_id: str,
        new_login_id: Optional[str] = None,
    ) -> dict:
        """
        Update login id of user, leave new login empty to remove the ID.
        A user must have at least one login ID. Trying to remove the last one will fail.

        Args:
        login_id (str): The login ID of the user to update.
        new_login_id (str): New login ID to set for the user.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the update operation fails
        """
        response = await self._http.post(
            MgmtV1.user_update_login_id_path,
            body={"loginId": login_id, "newLoginId": new_login_id},
        )
        return response.json()

    async def update_email(
        self,
        login_id: str,
        email: Optional[str] = None,
        verified: Optional[bool] = None,
        fail_on_conflict: Optional[bool] = None,
    ) -> dict:
        """
        Update the email address for an existing user.

        Args:
        login_id (str): The login ID of the user to update the email for.
        email (str): The user email address. Leave empty to remove.
        verified (bool): Set to true for the user to be able to login with the email address.
        fail_on_conflict (bool): Set to true to raise an error if the email is used as a login id and already exists.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the update operation fails
        """
        response = await self._http.post(
            MgmtV1.user_update_email_path,
            body={
                "loginId": login_id,
                "email": email,
                "verified": verified,
                "failOnConflict": fail_on_conflict,
            },
        )
        return response.json()

    async def update_phone(
        self,
        login_id: str,
        phone: Optional[str] = None,
        verified: Optional[bool] = None,
        fail_on_conflict: Optional[bool] = None,
    ) -> dict:
        """
        Update the phone number for an existing user.

        Args:
        login_id (str): The login ID of the user to update the phone for.
        phone (str): The user phone number. Leave empty to remove.
        verified (bool): Set to true for the user to be able to login with the phone number.
        fail_on_conflict (bool): Set to true to raise an error if the phone is used as a login id and already exists.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the update operation fails
        """
        response = await self._http.post(
            MgmtV1.user_update_phone_path,
            body={
                "loginId": login_id,
                "phone": phone,
                "verified": verified,
                "failOnConflict": fail_on_conflict,
            },
        )
        return response.json()

    async def update_display_name(
        self,
        login_id: str,
        display_name: Optional[str] = None,
        given_name: Optional[str] = None,
        middle_name: Optional[str] = None,
        family_name: Optional[str] = None,
    ) -> dict:
        """
        Update the display name for an existing user.

        Args:
        login_id (str): The login ID of the user to update.
        display_name (str): Optional user display name. Leave empty to remove.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the update operation fails
        """
        bdy = {"loginId": login_id}
        if display_name is not None:
            bdy["displayName"] = display_name
        if given_name is not None:
            bdy["givenName"] = given_name
        if middle_name is not None:
            bdy["middleName"] = middle_name
        if family_name is not None:
            bdy["familyName"] = family_name
        response = await self._http.post(
            MgmtV1.user_update_name_path,
            body=bdy,
        )
        return response.json()

    async def update_picture(
        self,
        login_id: str,
        picture: Optional[str] = None,
    ) -> dict:
        """
        Update the picture for an existing user.

        Args:
        login_id (str): The login ID of the user to update.
        picture (str): Optional url to user avatar. Leave empty to remove.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the update operation fails
        """
        response = await self._http.post(
            MgmtV1.user_update_picture_path,
            body={"loginId": login_id, "picture": picture},
        )
        return response.json()

    async def update_custom_attribute(
        self, login_id: str, attribute_key: str, attribute_val: Union[str, int, bool]
    ) -> dict:
        """
        Update a custom attribute of an existing user.

        Args:
        login_id (str): The login ID of the user to update.
        attribute_key (str): The custom attribute that needs to be updated, this attribute needs to exists in Descope console app
        attribute_val: The value to be updated

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the update operation fails
        """
        response = await self._http.post(
            MgmtV1.user_update_custom_attribute_path,
            body={
                "loginId": login_id,
                "attributeKey": attribute_key,
                "attributeValue": attribute_val,
            },
        )
        return response.json()

    async def set_roles(
        self,
        login_id: str,
        role_names: List[str],
    ) -> dict:
        """
        Set roles to a user without tenant association. Use set_tenant_roles
        for users that are part of a multi-tenant project.

        Args:
        login_id (str): The login ID of the user to update.
        role_names (List[str]): A list of roles to set to a user without tenant association.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_set_role_path,
            body={"loginId": login_id, "roleNames": role_names},
        )
        return response.json()

    async def add_roles(
        self,
        login_id: str,
        role_names: List[str],
    ) -> dict:
        """
        Add roles to a user without tenant association. Use add_tenant_roles
        for users that are part of a multi-tenant project.

        Args:
        login_id (str): The login ID of the user to update.
        role_names (List[str]): A list of roles to add to a user without tenant association.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_add_role_path,
            body={"loginId": login_id, "roleNames": role_names},
        )
        return response.json()

    async def remove_roles(
        self,
        login_id: str,
        role_names: List[str],
    ) -> dict:
        """
        Remove roles from a user without tenant association. Use remove_tenant_roles
        for users that are part of a multi-tenant project.

        Args:
        login_id (str): The login ID of the user to update.
        role_names (List[str]): A list of roles to remove from a user without tenant association.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_remove_role_path,
            body={"loginId": login_id, "roleNames": role_names},
        )
        return response.json()

    async def set_sso_apps(
        self,
        login_id: str,
        sso_app_ids: List[str],
    ) -> dict:
        """
        Set SSO applications association to a user.

        Args:
        login_id (str): The login ID of the user to update.
        sso_app_ids (List[str]): A list of sso applications ids for associate with a user.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_set_sso_apps,
            body={"loginId": login_id, "ssoAppIds": sso_app_ids},
        )
        return response.json()

    async def add_sso_apps(
        self,
        login_id: str,
        sso_app_ids: List[str],
    ) -> dict:
        """
        Add SSO applications association to a user.

        Args:
        login_id (str): The login ID of the user to update.
        sso_app_ids (List[str]): A list of sso applications ids for associate with a user.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_add_sso_apps,
            body={"loginId": login_id, "ssoAppIds": sso_app_ids},
        )
        return response.json()

    async def remove_sso_apps(
        self,
        login_id: str,
        sso_app_ids: List[str],
    ) -> dict:
        """
        Remove SSO applications association from a user.

        Args:
        login_id (str): The login ID of the user to update.
        sso_app_ids (List[str]): A list of sso applications ids to remove association from a user.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_remove_sso_apps,
            body={"loginId": login_id, "ssoAppIds": sso_app_ids},
        )
        return response.json()

    async def add_tenant(
        self,
        login_id: str,
        tenant_id: str,
    ) -> dict:
        """
        Add a tenant association to an existing user.

        Args:
        login_id (str): The login ID of the user to update.
        tenant_id (str): The ID of the tenant to add to the user.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_add_tenant_path,
            body={"loginId": login_id, "tenantId": tenant_id},
        )
        return response.json()

    async def remove_tenant(
        self,
        login_id: str,
        tenant_id: str,
    ) -> dict:
        """
        Remove a tenant association from an existing user.

        Args:
        login_id (str): The login ID of the user to update.
        tenant_id (str): The ID of the tenant to add to the user.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_remove_tenant_path,
            body={"loginId": login_id, "tenantId": tenant_id},
        )
        return response.json()

    async def add_families(
        self,
        login_id: str,
        family_associations: List[AssociatedFamily],
    ) -> dict:
        """
        Add a user to one or more families. Each association may also set the user's roles and
        family-scoped attribute values in that family. Adding a family the user already belongs to
        merges: given role names are granted on top of the existing ones, given family-scoped
        attributes are merged into the stored ones, and omitting either leaves it unchanged.

        Args:
        login_id (str): The login ID of the user to update.
        family_associations (List[AssociatedFamily]): The families to add the user to (at least one).

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_add_families_path,
            body={
                "loginId": login_id,
                "familyAssociations": associated_families_to_dict(family_associations),
            },
        )
        return response.json()

    async def remove_families(
        self,
        login_id: str,
        family_ids: List[str],
    ) -> dict:
        """
        Remove a user from one or more families.

        Args:
        login_id (str): The login ID of the user to update.
        family_ids (List[str]): The IDs of the families to remove the user from (at least one).

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_remove_families_path,
            body={"loginId": login_id, "familyIds": family_ids},
        )
        return response.json()

    async def set_tenant_roles(
        self,
        login_id: str,
        tenant_id: str,
        role_names: List[str],
    ) -> dict:
        """
        Set roles to a user in a specific tenant.

        Args:
        login_id (str): The login ID of the user to update.
        tenant_id (str): The ID of the user's tenant.
        role_names (List[str]): A list of roles to set on the user.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_set_role_path,
            body={"loginId": login_id, "tenantId": tenant_id, "roleNames": role_names},
        )
        return response.json()

    async def add_tenant_roles(
        self,
        login_id: str,
        tenant_id: str,
        role_names: List[str],
    ) -> dict:
        """
        Add roles to a user in a specific tenant.

        Args:
        login_id (str): The login ID of the user to update.
        tenant_id (str): The ID of the user's tenant.
        role_names (List[str]): A list of roles to add to the user.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_add_role_path,
            body={"loginId": login_id, "tenantId": tenant_id, "roleNames": role_names},
        )
        return response.json()

    async def remove_tenant_roles(
        self,
        login_id: str,
        tenant_id: str,
        role_names: List[str],
    ) -> dict:
        """
        Remove roles from a user in a specific tenant.

        Args:
        login_id (str): The login ID of the user to update.
        tenant_id (str): The ID of the user's tenant.
        role_names (List[str]): A list of roles to remove from the user.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_remove_role_path,
            body={"loginId": login_id, "tenantId": tenant_id, "roleNames": role_names},
        )
        return response.json()

    async def set_temporary_password(
        self,
        login_id: str,
        password: str,
    ) -> None:
        """
            Set the temporary password for the given login ID.
            Note: The password will automatically be set as expired.
            The user will not be able to log-in with this password, and will be required to replace it on next login.
            See also: expire_password

        Args:
        login_id (str): The login ID of the user to set the password to.
        password (str): The new password to set to the user.

        Raise:
        AuthException: raised if the operation fails
        """
        await self._http.post(
            MgmtV1.user_set_temporary_password_path,
            body={
                "loginId": login_id,
                "password": password,
                "setActive": False,
            },
        )
        return

    async def set_active_password(
        self,
        login_id: str,
        password: str,
    ) -> None:
        """
            Set the password for the given login ID.

        Args:
        login_id (str): The login ID of the user to set the password to.
        password (str): The new password to set to the user.

        Raise:
        AuthException: raised if the operation fails
        """
        await self._http.post(
            MgmtV1.user_set_active_password_path,
            body={
                "loginId": login_id,
                "password": password,
                "setActive": True,
            },
        )
        return

    # Deprecated (use set_temporary_password instead)
    async def set_password(
        self,
        login_id: str,
        password: str,
    ) -> None:
        """
            Set the password for the given login ID.
            Note: The password will automatically be set as expired.
            The user will not be able to log-in with this password, and will be required to replace it on next login.
            See also: expire_password

        Args:
        login_id (str): The login ID of the user to set the password to.
        password (str): The new password to set to the user.

        Raise:
        AuthException: raised if the operation fails
        """
        await self._http.post(
            MgmtV1.user_set_password_path,
            body={
                "loginId": login_id,
                "password": password,
            },
        )
        return

    async def expire_password(
        self,
        login_id: str,
    ) -> None:
        """
            Expires the password for the given login ID.
            Note: user sign-in with an expired password, the user will get an error with code.
            Use the `password.send_reset` or `password.replace` methods to reset/replace the password.

        Args:
        login_id (str): The login ID of the user to expire the password to.

        Raise:
        AuthException: raised if the operation fails
        """
        await self._http.post(
            MgmtV1.user_expire_password_path,
            body={"loginId": login_id},
        )
        return

    async def remove_all_passkeys(
        self,
        login_id: str,
    ) -> None:
        """
            Removes all registered passkeys (WebAuthn devices) for the user with the given login ID.
            Note: The user might not be able to login anymore if they have no other authentication
            methods or a verified email/phone.

        Args:
        login_id (str): The login ID of the user to remove passkeys for.

        Raise:
        AuthException: raised if the operation fails
        """
        await self._http.post(
            MgmtV1.user_remove_all_passkeys_path,
            body={"loginId": login_id},
        )
        return

    async def remove_totp_seed(
        self,
        login_id: str,
    ) -> None:
        """
            Removes TOTP seed for the user with the given login ID.
            Note: The user might not be able to login anymore if they have no other authentication
            methods or a verified email/phone.

        Args:
        login_id (str): The login ID of the user to remove totp seed for.

        Raise:
        AuthException: raised if the operation fails
        """
        await self._http.post(
            MgmtV1.user_remove_totp_seed_path,
            body={"loginId": login_id},
        )
        return

    async def remove_recovery_codes(
        self,
        login_id: str,
    ) -> None:
        """
            Removes all recovery codes for the user with the given login ID or user ID.

        Args:
        login_id (str): The login ID or user ID of the user to remove recovery codes for.

        Raise:
        AuthException: raised if the operation fails
        """
        await self._http.post(
            MgmtV1.user_remove_recovery_codes_path,
            body={"loginId": login_id},
        )
        return

    async def generate_otp_for_test_user(
        self,
        method: DeliveryMethod,
        login_id: str,
        login_options: Optional[LoginOptions] = None,
    ) -> dict:
        """
        Generate OTP for the given login ID of a test user.
        This is useful when running tests and don't want to use 3rd party messaging services.

        Args:
        method (DeliveryMethod): The method to use for "delivering" the OTP verification code to the user, for example
            EMAIL, SMS, VOICE, WHATSAPP or EMBEDDED
        login_id (str): The login ID of the test user being validated.
        login_options (LoginOptions): optional, can be provided to set custom claims to the generated jwt.

        Return value (dict):
        Return dict in the format
             {"code": "", "loginId": ""}
        Containing the code for the login (exactly as it sent via Email or Phone messaging).

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_generate_otp_for_test_path,
            body={
                "loginId": login_id,
                "deliveryMethod": get_method_string(method),
                "loginOptions": login_options.__dict__ if login_options else {},
            },
        )
        return response.json()

    async def generate_magic_link_for_test_user(
        self,
        method: DeliveryMethod,
        login_id: str,
        uri: str,
        login_options: Optional[LoginOptions] = None,
    ) -> dict:
        """
        Generate Magic Link for the given login ID of a test user.
        This is useful when running tests and don't want to use 3rd party messaging services.

        Args:
        method (DeliveryMethod): The method to use for "delivering" the verification magic link to the user, for example
            EMAIL, SMS, VOICE, WHATSAPP or EMBEDDED
        login_id (str): The login ID of the test user being validated.
        uri (str): Optional redirect uri which will be used instead of any global configuration.
        login_options (LoginOptions): optional, can be provided to set custom claims to the generated jwt.

        Return value (dict):
        Return dict in the format
             {"link": "", "loginId": ""}
        Containing the magic link for the login (exactly as it sent via Email or Phone messaging).

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_generate_magic_link_for_test_path,
            body={
                "loginId": login_id,
                "deliveryMethod": get_method_string(method),
                "URI": uri,
                "loginOptions": login_options.__dict__ if login_options else {},
            },
        )
        return response.json()

    async def generate_enchanted_link_for_test_user(
        self,
        login_id: str,
        uri: str,
        login_options: Optional[LoginOptions] = None,
    ) -> dict:
        """
        Generate Enchanted Link for the given login ID of a test user.
        This is useful when running tests and don't want to use 3rd party messaging services.

        Args:
        login_id (str): The login ID of the test user being validated.
        uri (str): Optional redirect uri which will be used instead of any global configuration.
        login_options (LoginOptions): optional, can be provided to set custom claims to the generated jwt.

        Return value (dict):
        Return dict in the format
             {"link": "", "loginId": "", "pendingRef": ""}
        Containing the enchanted link for the login (exactly as it sent via Email or Phone messaging) and pendingRef.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_generate_enchanted_link_for_test_path,
            body={
                "loginId": login_id,
                "URI": uri,
                "loginOptions": login_options.__dict__ if login_options else {},
            },
        )
        return response.json()

    async def generate_embedded_link(
        self, login_id: str, custom_claims: Optional[dict] = None, timeout: int = 0
    ) -> str:
        """
        Generate Embedded Link for the given user login ID.
        The return value is a token that can be verified via magic link, or using flows

        Args:
        login_id (str): The login ID of the user to authenticate with.
        custom_claims (dict): Additional claims to place on the jwt after verification

        Return value (str):
        Return the token to be used in verification process

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_generate_embedded_link_path,
            body={
                "loginId": login_id,
                "customClaims": custom_claims,
                "timeout": timeout,
            },
        )
        return response.json()["token"]

    async def generate_sign_up_embedded_link(
        self,
        login_id: str,
        user: Optional[CreateUserObj] = None,
        email_verified: bool = False,
        phone_verified: bool = False,
        login_options: Optional[LoginOptions] = None,
        timeout: int = 0,
    ) -> str:
        """
        Generate sign up Embedded Link for the given user login ID.
        The return value is a token that can be verified via magic link, or using flows

        Args:
        login_id (str): The login ID of the user to authenticate with.
        user (CreateUserObj): Optional user object to create the user with
        email_verified (bool): Optional, set to true if the email is verified
        phone_verified (bool): Optional, set to true if the phone is verified
        login_options (LoginOptions): Optional login options to customize the link
        timeout (int): Optional, the timeout in seconds for the link to be valid

        Return value (str):
        Return the token to be used in verification process

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_generate_sign_up_embedded_link_path,
            body={
                "loginId": login_id,
                "user": user.__dict__ if user else {},
                "loginOptions": login_options.__dict__ if login_options else {},
                "emailVerified": email_verified,
                "phoneVerified": phone_verified,
                "timeout": timeout,
            },
        )
        return response.json()["token"]

    async def history(self, user_ids: List[str]) -> List[dict]:
        """
        Retrieve users' authentication history, by the given user's ids.

        Args:
        login_ids (List[str]): List of Users' IDs.

        Return value (List[dict]):
        Return List in the format
             [
                {
                    "userId": "User's ID",
                    "loginTime": "User'sLogin time",
                    "city": "User's city",
                    "country": "User's country",
                    "ip": User's IP
                }
            ]

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_history_path,
            body=user_ids,
        )
        return response.json()

    async def create_custom_attribute(
        self,
        name: str,
        display_name: str,
        type: str,
        required: Optional[bool] = None,
        options: Optional[List[str]] = None,
    ) -> dict:
        """
        Create a new custom attribute for users.

        Args:
        name (str): The name of the custom attribute.
        display_name (str): The display name of the custom attribute.
        type (str): The type of the custom attribute (e.g., "string", "number", "boolean").
        required (bool): Optional, whether the custom attribute is required.
        options (List[str]): Optional, list of options for the custom attribute.

        Return value (dict):
        Return dict containing the custom attributes list.

        Raise:
        AuthException: raised if the operation fails
        """
        body: dict = {
            "attributes": [
                {
                    "name": name,
                    "displayName": display_name,
                    "type": type,
                }
            ]
        }
        if required is not None:
            body["attributes"][0]["required"] = required
        if options is not None:
            body["attributes"][0]["options"] = options

        response = await self._http.post(
            MgmtV1.user_create_custom_attribute_path,
            body=body,
        )
        return response.json()

    async def delete_custom_attribute(
        self,
        name: str,
    ) -> dict:
        """
        Delete a custom attribute for users.

        Args:
        name (str): The name of the custom attribute to delete.

        Return value (dict):
        Return dict containing the remaining custom attributes list.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_delete_custom_attribute_path,
            body={"names": [name]},
        )
        return response.json()

    async def load_custom_attributes(self) -> dict:
        """
        Load all custom attributes for users.

        Return value (dict):
        Return dict containing the custom attributes list.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.get(
            MgmtV1.user_load_custom_attributes_path,
            params={},
        )
        return response.json()

    async def load_family_scoped_custom_attributes(self) -> dict:
        """
        Load the family-scoped user custom attribute definitions. These are user attributes whose
        values are held per family membership (see `AssociatedFamily.family_scoped_attributes`),
        and are a separate set from the plain user custom attributes.

        Return value (dict):
        Return dict in the format
             {"data": [{"name": <name>, "type": <int>, "displayName": <str>, ...}]}

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.get(MgmtV1.user_load_family_scoped_custom_attributes_path)
        return response.json()

    async def create_family_scoped_custom_attributes(self, attributes: List[CustomAttribute]) -> dict:
        """
        Create family-scoped user custom attribute definitions.

        Args:
        attributes (List[CustomAttribute]): The custom attribute definitions to create.

        Return value (dict):
        Return dict in the format
             {"data": [...]}
        Containing the updated family-scoped custom attribute definitions.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_create_family_scoped_custom_attributes_path,
            body={"attributes": custom_attributes_to_dict(attributes)},
        )
        return response.json()

    async def delete_family_scoped_custom_attributes(self, names: List[str]) -> dict:
        """
        Delete family-scoped user custom attribute definitions by name.

        Args:
        names (List[str]): The names of the custom attributes to delete.

        Return value (dict):
        Return dict in the format
             {"data": [...]}
        Containing the remaining family-scoped custom attribute definitions.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_delete_family_scoped_custom_attributes_path,
            body={"names": names},
        )
        return response.json()

    async def delete_batch(
        self,
        user_ids: List[str],
    ):
        """
        Delete multiple users by their user IDs. IMPORTANT: This action is irreversible. Use carefully.

        Args:
        user_ids (List[str]): List of user IDs to delete.

        Raise:
        AuthException: raised if the operation fails
        """
        await self._http.post(
            MgmtV1.user_delete_batch_path,
            body={"userIds": user_ids},
        )

    async def import_users(
        self,
        source: str,
        users: Optional[bytes] = None,
        hashes: Optional[bytes] = None,
        dryrun: bool = False,
    ) -> dict:
        """
        Import users from an external source.

        Args:
        source (str): The source of the users (e.g., "auth0", "firebase").
        users (bytes): Optional, JSON bytes containing the users to import.
        hashes (bytes): Optional, JSON bytes containing password hashes.
        dryrun (bool): Optional, if True, perform a dry run without actually importing.

        Return value (dict):
        Return dict containing the import results.

        Raise:
        AuthException: raised if the operation fails
        """
        body = {
            "source": source,
            "dryrun": dryrun,
        }
        if users is not None:
            body["users"] = base64.b64encode(users).decode("utf-8")
        if hashes is not None:
            body["hashes"] = base64.b64encode(hashes).decode("utf-8")

        response = await self._http.post(
            MgmtV1.user_import_path,
            body=body,
        )
        return response.json()

    async def delete_passkey(
        self,
        login_id: str,
        credential_id: str,
    ):
        """
        Delete a specific passkey (WebAuthn device) for a user.

        Args:
        login_id (str): The login ID of the user.
        credential_id (str): The credential ID of the passkey to delete.

        Raise:
        AuthException: raised if the operation fails
        """
        await self._http.post(
            MgmtV1.user_delete_passkey_path,
            body={"loginId": login_id, "credentialId": credential_id},
        )

    async def list_passkeys(
        self,
        login_id: str,
    ) -> dict:
        """
        List all passkeys (WebAuthn devices) registered for a user.

        Args:
        login_id (str): The login ID of the user.

        Return value (dict):
        Return dict containing the list of passkeys.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_list_passkeys_path,
            body={"loginId": login_id},
        )
        return response.json()

    async def list_last_tenants(
        self,
        login_id: str,
    ) -> dict:
        """
        List the tenant the user last selected in each application. When the project's
        restoreLastTenant setting is on, that tenant is selected again at the user's next
        sign-in to the application when no tenant is specified.

        Args:
        login_id (str): The login ID or user ID of the user.

        Return value (dict):
        Return dict in the format
            {"lastTenants": [{"appId": "...", "tenantId": "...", "modifiedTime": <epoch seconds>}]}

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_list_last_tenants_path,
            body={"loginId": login_id},
        )
        return response.json()

    async def set_last_tenant(
        self,
        login_id: str,
        app_id: str,
        tenant_id: str,
    ):
        """
        Set the tenant the user last selected in the given application. The user must be a
        member of the tenant. The value is stored even when the project's restoreLastTenant
        setting is off.

        Args:
        login_id (str): The login ID or user ID of the user.
        app_id (str): The application ID.
        tenant_id (str): The tenant ID.

        Raise:
        AuthException: raised if the operation fails
        """
        await self._http.post(
            MgmtV1.user_set_last_tenant_path,
            body={"loginId": login_id, "appId": app_id, "tenantId": tenant_id},
        )

    async def delete_last_tenant(
        self,
        login_id: str,
        app_id: str = "",
    ):
        """
        Delete the tenant the user last selected in the given application.

        Args:
        login_id (str): The login ID or user ID of the user.
        app_id (str): Optional, the application ID. Leave empty to delete the user's values for all applications.

        Raise:
        AuthException: raised if the operation fails
        """
        await self._http.post(
            MgmtV1.user_delete_last_tenant_path,
            body={"loginId": login_id, "appId": app_id},
        )

    async def list_trusted_devices(
        self,
        identifiers: List[str],
    ) -> dict:
        """
        List all trusted devices for the specified users.

        Args:
        identifiers (List[str]): List of login IDs or user IDs.

        Return value (dict):
        Return dict containing the list of trusted devices.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_list_trusted_devices_path,
            body={"identifiers": identifiers},
        )
        return response.json()

    async def remove_trusted_device(
        self,
        identifier: str,
        device_ids: List[str],
    ):
        """
        Remove trusted devices for a user.

        Args:
        identifier (str): The login ID or user ID.
        device_ids (List[str]): List of device IDs to remove.

        Raise:
        AuthException: raised if the operation fails
        """
        await self._http.post(
            MgmtV1.user_remove_trusted_device_path,
            body={"identifier": identifier, "deviceIds": device_ids},
        )

    async def update_recovery_email(
        self,
        login_id: str,
        recovery_email: str,
        verified: bool = False,
    ) -> dict:
        """
        Update the recovery email for a user.

        Args:
        login_id (str): The login ID of the user.
        recovery_email (str): The recovery email address.
        verified (bool): Whether the recovery email is verified.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_update_recovery_email_path,
            body={
                "loginId": login_id,
                "recoveryEmail": recovery_email,
                "verified": verified,
            },
        )
        return response.json()

    async def update_recovery_phone(
        self,
        login_id: str,
        recovery_phone: str,
        verified: bool = False,
    ) -> dict:
        """
        Update the recovery phone number for a user.

        Args:
        login_id (str): The login ID of the user.
        recovery_phone (str): The recovery phone number.
        verified (bool): Whether the recovery phone is verified.

        Return value (dict):
        Return dict in the format
             {"user": {}}
        Containing the updated user information.

        Raise:
        AuthException: raised if the operation fails
        """
        response = await self._http.post(
            MgmtV1.user_update_recovery_phone_path,
            body={
                "loginId": login_id,
                "recoveryPhone": recovery_phone,
                "verified": verified,
            },
        )
        return response.json()
