import logging

from descope import AuthException, DescopeClient, SCIMKeyRevokeMode

logging.basicConfig(level=logging.INFO)


def main():
    project_id = ""
    management_key = ""
    tenant_id = ""

    try:
        descope_client = DescopeClient(project_id=project_id, management_key=management_key)
        key_id = ""

        try:
            logging.info("Going to create a new SCIM access key")
            resp = descope_client.mgmt.scim_key.create(tenant_id, name="sample-scim-key")
            key_id = resp["key"]["id"]
            logging.info(f"Create: created SCIM key {resp['key']}, SCIM URL {resp['scimUrl']}")

        except AuthException as e:
            logging.info(f"SCIM key creation failed {e}")

        try:
            logging.info("Updating the permitted IPs of the new SCIM access key")
            descope_client.mgmt.scim_key.update(tenant_id, key_id, permitted_ips=["10.0.0.0/8"])

        except AuthException as e:
            logging.info(f"SCIM key update failed {e}")

        try:
            logging.info("Rotating the SCIM access keys, deactivating the old ones")
            resp = descope_client.mgmt.scim_key.rotate(tenant_id, revoke_mode=SCIMKeyRevokeMode.DEACTIVATE)
            logging.info(f"Rotate: created SCIM key {resp['key']}, revoked {resp['revokedKeyIds']}")

        except AuthException as e:
            logging.info(f"SCIM key rotation failed {e}")

        try:
            logging.info("Activating the deactivated SCIM access key")
            descope_client.mgmt.scim_key.activate(tenant_id, [key_id])

        except AuthException as e:
            logging.info(f"SCIM key activation failed {e}")

        try:
            logging.info("Loading the SCIM access keys of the tenant")
            for scim_key in descope_client.mgmt.scim_key.load(tenant_id).get("keys", []):
                logging.info(f"Load: found SCIM key {scim_key}")

        except AuthException as e:
            logging.info(f"SCIM key load failed {e}")

        try:
            logging.info("Revoking the SCIM access keys of the tenant")
            descope_client.mgmt.scim_key.revoke(tenant_id)

        except AuthException as e:
            logging.info(f"SCIM key revocation failed {e}")

    except AuthException:
        raise


if __name__ == "__main__":
    main()
