import logging

from descope import AuthException, DescopeClient

logging.basicConfig(level=logging.INFO)


def main():
    project_id = ""
    management_key = ""

    try:
        descope_client = DescopeClient(project_id=project_id, management_key=management_key)
        tenant_id = ""  # tenant id to search groups in

        try:
            logging.info("Going to load all groups for tenant")
            groups_resp = descope_client.mgmt.group.load_all_groups(tenant_id=tenant_id)
            for group in groups_resp:
                logging.info(f"Search Found group {group}")
            login_id = groups_resp[0]["members"][0]["loginId"]
            user_id = groups_resp[0]["members"][0]["userId"]
            group_id = groups_resp[0]["id"]
        except AuthException as e:
            logging.info(f"Groups load failed {e}")

        try:
            logging.info("Going to load all groups for members - using login ID")
            groups_resp = descope_client.mgmt.group.load_all_groups_for_members(
                tenant_id=tenant_id,
                login_ids=[login_id],
            )
            for group in groups_resp:
                logging.info(f"Search Found group {group}")
        except AuthException as e:
            logging.info(f"Groups load failed {e}")

        try:
            logging.info("Going to load all groups for members - using user IDs")
            groups_resp = descope_client.mgmt.group.load_all_groups_for_members(
                tenant_id=tenant_id,
                user_ids=[user_id],
            )
            for group in groups_resp:
                logging.info(f"Search Found group {group}")
        except AuthException as e:
            logging.info(f"Groups load failed {e}")

        try:
            logging.info("Going to load all members for group")
            groups_resp = descope_client.mgmt.group.load_all_group_members(
                tenant_id=tenant_id,
                group_id=group_id,
            )
            for group in groups_resp:
                logging.info(f"Search Found group {group}")
        except AuthException as e:
            logging.info(f"Groups load failed {e}")

        # Custom groups are managed only through Descope, their members get the group's roles in the tenant
        role_name = "Tenant Admin"  # a project level role or a role of the tenant
        custom_group_id = ""

        try:
            logging.info("Going to create a new custom group")
            group_resp = descope_client.mgmt.group.create(
                tenant_id=tenant_id,
                name="My Custom Group",
                description="Allowed to test :)",
                role_names=[role_name],
            )
            custom_group_id = group_resp["group"]["id"]
            logging.info(f"Created custom group {group_resp['group']}")
        except AuthException as e:
            logging.info(f"Custom group creation failed {e}")

        try:
            logging.info("Updating newly created custom group")
            # update overrides the name, description, roles and FGA relations,
            # must provide all the values we mean to keep. The members are not changed.
            group_resp = descope_client.mgmt.group.update(
                tenant_id=tenant_id,
                group_id=custom_group_id,
                name="My Updated Custom Group",
                description="New Description",
                role_names=[role_name],
            )
            logging.info(f"Updated custom group {group_resp['group']}")
        except AuthException as e:
            logging.info(f"Custom group update failed {e}")

        try:
            logging.info("Going to add members to the custom group - using user IDs")
            descope_client.mgmt.group.add_members(
                tenant_id=tenant_id,
                group_id=custom_group_id,
                user_ids=[user_id],
            )
        except AuthException as e:
            logging.info(f"Custom group members addition failed {e}")

        try:
            logging.info("Going to remove members from the custom group - using login IDs")
            descope_client.mgmt.group.remove_members(
                tenant_id=tenant_id,
                group_id=custom_group_id,
                login_ids=[login_id],
            )
        except AuthException as e:
            logging.info(f"Custom group members removal failed {e}")

        try:
            logging.info("Going to remove roles from the custom group")
            descope_client.mgmt.group.remove_roles(
                tenant_id=tenant_id,
                group_id=custom_group_id,
                role_names=[role_name],
            )
        except AuthException as e:
            logging.info(f"Custom group roles removal failed {e}")

        try:
            logging.info("Going to add roles to the custom group")
            group_resp = descope_client.mgmt.group.add_roles(
                tenant_id=tenant_id,
                group_id=custom_group_id,
                role_names=[role_name],
            )
            logging.info(f"Custom group roles are {group_resp['group'].get('roleNames')}")
        except AuthException as e:
            logging.info(f"Custom group roles addition failed {e}")

        try:
            logging.info("Going to import custom groups")
            # a group whose name already exists is updated additively, otherwise it is created
            import_resp = descope_client.mgmt.group.import_groups(
                [
                    {
                        "tenantId": tenant_id,
                        "name": "My Updated Custom Group",
                        "userIds": [user_id],
                    },
                    {
                        "tenantId": tenant_id,
                        "name": "My Imported Custom Group",
                        "description": "Created by the import",
                        "roleNames": [role_name],
                        "loginIds": [login_id],
                    },
                ]
            )
            for result in import_resp["results"]:
                if result.get("failure"):
                    logging.info(f"Import of group {result.get('name')} failed {result['failure']}")
                else:
                    logging.info(f"Imported group {result}")
                    if result.get("created"):
                        # clean up the group the import created
                        descope_client.mgmt.group.delete(tenant_id=tenant_id, group_id=result["groupId"])
        except AuthException as e:
            logging.info(f"Custom groups import failed {e}")

        try:
            logging.info("Deleting newly created custom group")
            descope_client.mgmt.group.delete(tenant_id=tenant_id, group_id=custom_group_id)
        except AuthException as e:
            logging.info(f"Custom group deletion failed {e}")
    except AuthException:
        raise


if __name__ == "__main__":
    main()
