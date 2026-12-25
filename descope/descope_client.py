from __future__ import annotations

import logging
import os
from typing import Iterable

import httpx

from descope._client_base import DescopeClientBase
from descope._http_client_base import ThreadLocalLastResponseStore
from descope.auth import Auth
from descope.authmethod.app import App  # noqa: F401
from descope.authmethod.enchantedlink import EnchantedLink  # noqa: F401
from descope.authmethod.magiclink import MagicLink  # noqa: F401
from descope.authmethod.oauth import OAuth  # noqa: F401
from descope.authmethod.otp import OTP  # noqa: F401
from descope.authmethod.password import Password  # noqa: F401
from descope.authmethod.saml import SAML  # noqa: F401
from descope.authmethod.sso import SSO  # noqa: F401
from descope.authmethod.totp import TOTP  # noqa: F401
from descope.authmethod.webauthn import WebAuthn  # noqa: F401
from descope.common import DEFAULT_TIMEOUT_SECONDS, AccessKeyLoginOptions, EndpointsV1
from descope.http_client import HTTPClient
from descope.management.common import MgmtV1
from descope.mgmt import MGMT  # noqa: F401

logger = logging.getLogger(__name__)

LICENSE_HANDSHAKE_TIMEOUT_SECONDS = 5.0


class DescopeClient(DescopeClientBase):
    ALGORITHM_KEY = "alg"

    def __init__(
        self,
        project_id: str,
        public_key: dict | None = None,
        skip_verify: bool = False,
        management_key: str | None = None,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        jwt_validation_leeway: int = 5,
        auth_management_key: str | None = None,
        fga_cache_url: str | None = None,
        *,
        base_url: str | None = None,
        verbose: bool = False,
    ):
        super().__init__(
            project_id,
            public_key,
            skip_verify,
            timeout_seconds,
            jwt_validation_leeway,
            auth_management_key,
            base_url=base_url,
            verbose=verbose,
        )
        self._last_response_store = ThreadLocalLastResponseStore()
        auth_http_client = HTTPClient(
            project_id=self._project_id,
            base_url=base_url,
            timeout_seconds=timeout_seconds,
            secure=not skip_verify,
            management_key=auth_management_key or os.getenv("DESCOPE_AUTH_MANAGEMENT_KEY"),
            verbose=verbose,
            last_response_store=self._last_response_store,
        )
        self._auth = Auth(
            self._project_id,
            public_key,
            jwt_validation_leeway,
            http_client=auth_http_client,
        )

        self._magiclink = MagicLink(self._auth)
        self._enchantedlink = EnchantedLink(self._auth)
        self._oauth = OAuth(self._auth)
        self._saml = SAML(self._auth)  # deprecated
        self._sso = SSO(self._auth)
        self._app = App(self._auth)
        self._otp = OTP(self._auth)
        self._totp = TOTP(self._auth)
        self._webauthn = WebAuthn(self._auth)
        self._password = Password(self._auth)

        # Management Initialization
        mgmt_http_client = HTTPClient(
            project_id=project_id,
            base_url=auth_http_client.base_url,
            timeout_seconds=auth_http_client.timeout_seconds,
            secure=auth_http_client.secure,
            management_key=management_key or os.getenv("DESCOPE_MANAGEMENT_KEY"),
            verbose=verbose,
            last_response_store=self._last_response_store,
        )
        self._mgmt = MGMT(
            http_client=mgmt_http_client,
            auth=self._auth,
            fga_cache_url=fga_cache_url,
        )

        self._auth_http_client = auth_http_client
        self._mgmt_http_client = mgmt_http_client
        auth_http_client.send_protocol_version = self._auth.holds_mldsa_key
        mgmt_http_client.send_protocol_version = self._auth.holds_mldsa_key

        # Synchronous license handshake so the first management request after
        # construction can carry the x-descope-license header. Backend skips
        # license-header validation for the GetLicense endpoint itself, so the
        # initial request is safe before the tier is cached.
        if mgmt_http_client.management_key:
            self._fetch_rate_limit_tier(mgmt_http_client)

    def _fetch_rate_limit_tier(self, mgmt_http) -> None:
        """Sync license handshake so the x-descope-license header is ready for the first mgmt call."""
        try:
            response = httpx.get(
                f"{mgmt_http.base_url}{MgmtV1.license_get_path}",
                headers={"Authorization": f"Bearer {mgmt_http.project_id}:{mgmt_http.management_key}"},
                follow_redirects=True,
                verify=mgmt_http.client_verify,
                timeout=LICENSE_HANDSHAKE_TIMEOUT_SECONDS,
            )
            if not response.is_success:
                logger.warning(
                    "License handshake returned non-success status %s",
                    response.status_code,
                )
                return
            data = response.json()
            tier = data.get("rateLimitTier")
            if tier:
                mgmt_http.rate_limit_tier = tier
            fga_license = data.get("fgaLicenseType")
            if fga_license:
                mgmt_http.fga_license_type = fga_license
        except Exception as e:
            logger.warning("License handshake failed: %s", e)

    def validate_session(self, session_token: str, audience: Iterable[str] | str | None = None) -> dict:
        """Validate a session token. Pure CPU once JWKS is cached — no I/O on the hot path."""
        return self._auth.validate_session(session_token, audience)

    @property
    def mgmt(self):
        return self._mgmt

    @property
    def magiclink(self):
        return self._magiclink

    @property
    def enchantedlink(self):
        return self._enchantedlink

    @property
    def otp(self):
        return self._otp

    @property
    def totp(self):
        return self._totp

    @property
    def oauth(self):
        return self._oauth

    # ######## deprecated (use sso instead)
    @property
    def saml(self):
        return self._saml

    # ###################

    @property
    def sso(self):
        return self._sso

    @property
    def app(self):
        return self._app

    @property
    def webauthn(self):
        return self._webauthn

    @property
    def password(self):
        return self._password

    def refresh_session(self, refresh_token: str, audience: Iterable[str] | str | None = None) -> dict:
        """
        Refresh a session. Call this function when a session expires and needs to be refreshed.

        Args:
        refresh_token (str): The refresh token that will be used to refresh the session
        audience (str|Iterable[str]|None): Optional recipients that the JWT is intended for (must be equal to the 'aud' claim on the provided token)

        Return value (dict):
        Return dict includes the session token, refresh token, and all JWT claims

        Raise:
        AuthException: Exception is raised if refresh token is not authorized or any other error occurs
        """
        return self._auth.refresh_session(refresh_token, audience)

    def validate_and_refresh_session(
        self,
        session_token: str,
        refresh_token: str,
        audience: Iterable[str] | str | None = None,
    ) -> dict:
        """
        Validate the session token and refresh it if it has expired, the session token will automatically be refreshed.
        Either the session_token or the refresh_token must be provided.
        Call this function for every incoming request to your
        private endpoints. Alternatively, use validate_session to only validate the session.

        Args:
        session_token (str): The session token to be validated
        refresh_token (str): The refresh token that will be used to refresh the session token, if needed
        audience (str|Iterable[str]|None): Optional recipients that the JWT is intended for (must be equal to the 'aud' claim on the provided token)

        Return value (dict):
        Return dict includes the session token, refresh token, and all JWT claims

        Raise:
        AuthException: Exception is raised if session is not authorized or another error occurs
        """
        return self._auth.validate_and_refresh_session(session_token, refresh_token, audience)

    def logout(
        self,
        refresh_token: str,
        sso_logout: bool = False,
        redirect_url: str | None = None,
    ) -> httpx.Response:
        """
        Logout user from current session and revoke the refresh_token. After calling this function,
            you must invalidate or remove any cookies you have created.

        Args:
        refresh_token (str): The refresh token
        sso_logout (bool): Optional, also log the user out at the SSO IdP when the session signed in through
            a SAML SSO configuration with single logout turned on. The response JSON then holds "ssoLogoutUrl":
            send the browser there. It is absent when there is nothing to do at the IdP.
        redirect_url (str): Optional, with sso_logout, where the browser lands after the IdP logout. Must be in
            the project's approved domains. Empty uses the SSO configuration's redirect URL.

        Return value (httpx.Response): returns the response from the Descope server

        Raise:
        AuthException: Exception is raised if session is not authorized or another error occurs
        """
        self._require_refresh_token(refresh_token)
        uri = EndpointsV1.logout_path
        body = self._compose_logout_body(sso_logout, redirect_url)
        return self._auth.http_client.post(uri, body=body, pswd=refresh_token)

    def logout_all(
        self,
        refresh_token: str,
        sso_logout: bool = False,
        redirect_url: str | None = None,
    ) -> httpx.Response:
        """
        Logout user from all active sessions and revoke the refresh_token. After calling this function,
            you must invalidate or remove any cookies you have created.

        Args:
        refresh_token (str): The refresh token
        sso_logout (bool): Optional, also log the user out at the SSO IdP when the session signed in through
            a SAML SSO configuration with single logout turned on. The response JSON then holds "ssoLogoutUrl":
            send the browser there. It is absent when there is nothing to do at the IdP.
        redirect_url (str): Optional, with sso_logout, where the browser lands after the IdP logout. Must be in
            the project's approved domains. Empty uses the SSO configuration's redirect URL.

        Return value (httpx.Response): returns the response from the Descope server

        Raise:
        AuthException: Exception is raised if session is not authorized or another error occurs
        """
        self._require_refresh_token(refresh_token)
        uri = EndpointsV1.logout_all_path
        body = self._compose_logout_body(sso_logout, redirect_url)
        return self._auth.http_client.post(uri, body=body, pswd=refresh_token)

    def me(self, refresh_token: str) -> dict:
        """
        Retrieve user details for the refresh token. The returned data includes email, name, phone,
            list of loginIds and boolean flags for verifiedEmail, verifiedPhone.

        Args:
        refresh_token (str): The refresh token

        Return value (dict): returns the user details from the server
            (email:str, name:str, phone:str, loginIds[str], verifiedEmail:bool, verifiedPhone:bool)

        Raise:
        AuthException: Exception is raised if session is not authorized or another error occurs
        """
        self._require_refresh_token(refresh_token)
        uri = EndpointsV1.me_path
        response = self._auth.http_client.get(uri=uri, allow_redirects=None, pswd=refresh_token)
        return response.json()

    def my_tenants(
        self,
        refresh_token: str,
        dct: bool = False,
        ids: list[str] | None = None,
    ) -> dict:
        """
        Retrieve tenant attributes that user belongs to, one of dct/ids must be populated .

        Args:
        dct (bool): Get only the selected tenant from jwt
        ids (List[str]): Get the list of tenants
        refresh_token (str): The refresh token

        Return value (dict): returns the tenant requested from the server
            (id:str, name:str, customAttributes:dict)

        Raise:
        AuthException: Exception is raised if session is not authorized or another error occurs
        """
        self._require_refresh_token(refresh_token)
        self._validate_tenant_selector(dct, ids)

        body: dict[str, bool | list[str]] = {"dct": dct}
        if ids is not None:
            body["ids"] = ids

        uri = EndpointsV1.my_tenants_path
        response = self._auth.http_client.post(uri, body=body, pswd=refresh_token)
        return response.json()

    def history(self, refresh_token: str) -> list[dict]:
        """
        Retrieve user authentication history for the refresh token

        Args:
        refresh_token (str): The refresh token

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
        AuthException: Exception is raised if session is not authorized or another error occurs
        """
        self._require_refresh_token(refresh_token)
        uri = EndpointsV1.history_path
        response = self._auth.http_client.get(uri=uri, allow_redirects=None, pswd=refresh_token)
        return response.json()

    def exchange_access_key(
        self,
        access_key: str,
        audience: Iterable[str] | str | None = None,
        login_options: AccessKeyLoginOptions | None = None,
    ) -> dict:
        """
        Return a new session token for the given access key

        Args:
        access_key (str): The access key
        audience (str|Iterable[str]|None): Optional recipients that the JWT is intended for (must be equal to the 'aud' claim on the provided token).
            For a key bound to a resource, the token's aud is the resource's URIs: pass one of them here, or set login_options.resource.
        login_options (AccessKeyLoginOptions): Optional advanced controls over login parameters. When audience is not passed,
            login_options.resource is used as the audience.

        Return dict includes the session token and all JWT claims

        Raise:
        AuthException: Exception is raised if access key is not valid or another error occurs
        """
        self._require_access_key(access_key)
        return self._auth.exchange_access_key(access_key, audience, login_options)

    def select_tenant(
        self,
        tenant_id: str,
        refresh_token: str,
        sso_app_id: str | None = None,
    ) -> dict:
        """
        Add to JWT a selected tenant claim

        Args:
        refresh_token (str): The refresh token that will be used to refresh the session token, if needed
        tenant_id (str): The tenant id to place on JWT
        sso_app_id (str): Optional, the application the selection is remembered for when the project's
            restoreLastTenant setting is on. Without it, the selection is not remembered.

        Return value (dict):
        Return dict includes the session token, refresh token, with the tenant id on the jwt

        Raise:
        AuthException: Exception is raised if session is not authorized or another error occurs
        """
        return self._auth.select_tenant(tenant_id, refresh_token, sso_app_id=sso_app_id)

    def get_last_response(self):
        """
        Get the last HTTP response from either auth or management operations.

        Only available when verbose mode is enabled during client initialization.
        This provides access to HTTP metadata like headers (cf-ray), status codes,
        and raw response data for debugging failed requests.

        Returns:
            DescopeResponse: The last response if verbose mode is enabled.
                           Returns the most recent response across auth and mgmt
                           operations, whichever ran last.
                           None if verbose mode is disabled or no requests have been made.

        Example:
            client = DescopeClient(project_id, management_key, verbose=True)
            try:
                client.mgmt.user.create(login_id="test@example.com")
            except AuthException:
                resp = client.get_last_response()
                if resp:
                    # Access metadata for debugging
                    cf_ray = resp.headers.get("cf-ray")
                    status = resp.status_code
        """
        return self._last_response_store.get()
