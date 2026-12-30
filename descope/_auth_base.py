from __future__ import annotations

import json
import logging
import os
import re
from http import HTTPStatus
from time import monotonic
from typing import Any, Iterable, Optional

import jwt
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from email_validator import EmailNotValidError, validate_email
from jwt import ExpiredSignatureError, ImmatureSignatureError
from jwt.utils import base64url_decode

try:
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey
except ImportError:  # pragma: no cover - cryptography < 47 has no ML-DSA
    MLDSA44PublicKey = None  # type: ignore[assignment,misc]

from descope.common import (
    DEFAULT_BASE_URL,
    DEFAULT_DOMAIN,
    DEFAULT_URL_PREFIX,
    PHONE_REGEX,
    AccessKeyLoginOptions,
    DeliveryMethod,
)
from descope.exceptions import (
    API_RATE_LIMIT_RETRY_AFTER_HEADER,
    ERROR_TYPE_API_RATE_LIMIT,
    ERROR_TYPE_INVALID_ARGUMENT,
    ERROR_TYPE_INVALID_PUBLIC_KEY,
    ERROR_TYPE_INVALID_TOKEN,
    ERROR_TYPE_SERVER_ERROR,
    AuthException,
    RateLimitException,
)
from descope.jwt_common import ML_DSA_44
from descope.jwt_common import adjust_properties as jwt_adjust_properties
from descope.jwt_common import generate_auth_info as jwt_generate_auth_info
from descope.jwt_common import generate_jwt_response as jwt_generate_jwt_response

logger = logging.getLogger(__name__)

# Fetched signing keys are refreshed once this many seconds passed since the last successful fetch.
_PUBLIC_KEYS_TTL_SECONDS = 600
# Unknown kids trigger at most one fetch per this many seconds after a successful fetch.
# Also spaces out failed refresh attempts while an expired set keeps serving cached keys.
_PUBLIC_KEYS_REFETCH_COOLDOWN_SECONDS = 30
# Fetched signing keys are not used once this many seconds passed since the last successful fetch.
_PUBLIC_KEYS_MAX_STALE_SECONDS = 3600
# PyJWT has no ML-DSA: the SDK verifies the signature and PyJWT validates the claims as it does by default
_CLAIMS_ONLY_OPTIONS = {
    "verify_signature": False,
    "verify_exp": True,
    "verify_nbf": True,
    "verify_iat": True,
    "verify_aud": True,
    "verify_iss": True,
    "verify_sub": True,
    "verify_jti": True,
}


class AuthBase:
    """Pure-CPU base shared by ``Auth`` and ``AuthAsync``.

    Holds project identity, the JWKS cache, and JWT helpers. Subclasses add
    the HTTP client, lock primitive, and I/O methods.
    """

    ALGORITHM_KEY = "alg"

    def __init__(
        self,
        project_id: Optional[str] = None,
        public_key: Optional[dict | str] = None,
        jwt_validation_leeway: int = 5,
    ):
        if not project_id:
            raise AuthException(
                400,
                ERROR_TYPE_INVALID_ARGUMENT,
                (
                    "Unable to init Auth object because project_id cannot be empty. "
                    "Set environment variable DESCOPE_PROJECT_ID or pass your Project ID to the init function."
                ),
            )
        self.project_id = project_id
        self.jwt_validation_leeway = jwt_validation_leeway

        public_key = public_key or os.getenv("DESCOPE_PUBLIC_KEY")
        # Fetched keys; a user-provided key lives apart so fetches never replace or expire it
        self.public_keys: dict = {}
        self._static_public_keys: dict = {}
        if public_key:
            kid, pub_key, alg = self._validate_and_load_public_key(public_key)
            self._static_public_keys = {kid: (pub_key, alg)}
        self._keys_fetched_at: Optional[float] = None
        self._keys_attempted_at: Optional[float] = None
        # Bumped after every fetch so lock waiters can reuse the outcome of the fetch they waited on
        self._keys_fetch_count = 0
        self._holds_mldsa_key = False

    def holds_mldsa_key(self) -> bool:
        """Whether requests send x-descope-protocol-version: 2: the fetched keys include an ML-DSA-44 key
        and no public key was configured."""
        return not self._static_public_keys and self._holds_mldsa_key

    def _cached_public_key(self, kid: str) -> Optional[tuple]:
        """Return the cached key for ``kid``, or None once fetched keys outlived the max stale age."""
        static_key = self._static_public_keys.get(kid)
        if static_key is not None:
            return static_key
        fetched = self._keys_fetched_at
        if fetched is not None and monotonic() - fetched >= _PUBLIC_KEYS_MAX_STALE_SECONDS:
            return None
        return self.public_keys.get(kid)

    def _cache_has_kid(self, kid: str | None) -> bool:
        if kid is None:
            return bool(self._static_public_keys) or any(self._cached_public_key(k) for k in self.public_keys)
        return self._cached_public_key(kid) is not None

    def _public_keys_fetch_due(self, kid: str | None) -> bool:
        """Return whether the signing keys should be fetched now.

        Pure check: callers may use it as a lock-free pre-check and must repeat it under the
        public keys lock before fetching. A user-provided public key never expires.
        """
        if kid in self._static_public_keys:
            return False
        now = monotonic()
        fetched, attempted = self._keys_fetched_at, self._keys_attempted_at
        if fetched is not None and now - fetched >= _PUBLIC_KEYS_MAX_STALE_SECONDS:
            # Cached keys are no longer usable: space attempts from the last failed one
            due = attempted is None or now - attempted >= _PUBLIC_KEYS_REFETCH_COOLDOWN_SECONDS
        elif not self._cache_has_kid(kid):
            due = fetched is None or now - fetched >= _PUBLIC_KEYS_REFETCH_COOLDOWN_SECONDS
        else:
            due = (
                fetched is not None
                and now - fetched >= _PUBLIC_KEYS_TTL_SECONDS
                and (attempted is None or now - attempted >= _PUBLIC_KEYS_REFETCH_COOLDOWN_SECONDS)
            )
        return due

    def _mark_public_keys_attempt(self) -> None:
        """Record that a fetch finished, successfully or not, so refresh retries are spaced from its end."""
        self._keys_attempted_at = monotonic()
        self._keys_fetch_count += 1

    @staticmethod
    def _log_public_keys_fetch_failure(error: Exception) -> None:
        logger.warning("Failed to fetch public keys: %s", error)

    @staticmethod
    def _is_key_set(jwks_data: str) -> bool:
        """Whether a keys response body is a key set, not for example an HTML page from an edge without the route."""
        try:
            return isinstance(json.loads(jwks_data).get("keys"), list)
        except (ValueError, TypeError, AttributeError):
            return False

    def _load_public_keys(self, jwks_data: str) -> None:
        """Replace the cached key set with the keys in a JWKS response body."""
        try:
            jwkeys = json.loads(jwks_data)["keys"]
        except (ValueError, TypeError, KeyError) as e:
            raise AuthException(500, ERROR_TYPE_INVALID_PUBLIC_KEY, f"Unable to load jwks. Error: {e}")

        new_keys: dict = {}
        for key in jwkeys:
            try:
                loaded_kid, pub_key, alg = self._validate_and_load_public_key(key)
                new_keys[loaded_kid] = (pub_key, alg)
            except AuthException as e:
                # Skip invalid JWKS entries (or ML-DSA keys this runtime cannot load) and load the rest
                logger.debug("Skipping public key that failed to load: %s", e)
                continue
        if not new_keys:
            raise AuthException(500, ERROR_TYPE_INVALID_PUBLIC_KEY, "Unable to load jwks. Error: no valid keys")
        self.public_keys = new_keys
        self._holds_mldsa_key = any(alg == ML_DSA_44 for _, alg in new_keys.values())
        self._keys_fetched_at = monotonic()

    def _raise_rate_limit_exception(self, response):
        try:
            resp = response.json()
            raise RateLimitException(
                resp.get("errorCode", HTTPStatus.TOO_MANY_REQUESTS),
                ERROR_TYPE_API_RATE_LIMIT,
                resp.get("errorDescription", ""),
                resp.get("errorMessage", ""),
                rate_limit_parameters={API_RATE_LIMIT_RETRY_AFTER_HEADER: self._parse_retry_after(response.headers)},
            )
        except RateLimitException:
            raise
        except Exception:
            raise RateLimitException(
                status_code=HTTPStatus.TOO_MANY_REQUESTS,
                error_type=ERROR_TYPE_API_RATE_LIMIT,
                error_message=ERROR_TYPE_API_RATE_LIMIT,
                error_description=ERROR_TYPE_API_RATE_LIMIT,
            )

    def _parse_retry_after(self, headers):
        try:
            return int(headers.get(API_RATE_LIMIT_RETRY_AFTER_HEADER, 0))
        except (ValueError, TypeError):
            return 0

    def _raise_from_response(self, response):
        """Raise appropriate exception from response, does nothing if response.ok is True."""
        if response.ok:
            return

        if response.status_code == HTTPStatus.TOO_MANY_REQUESTS:
            self._raise_rate_limit_exception(response)  # Raise RateLimitException

        raise AuthException(
            response.status_code,
            ERROR_TYPE_SERVER_ERROR,
            response.text,
        )

    @staticmethod
    def base_url_for_project_id(project_id):
        if len(project_id) >= 32:
            region = project_id[1:5]
            return ".".join([DEFAULT_URL_PREFIX, region, DEFAULT_DOMAIN])
        return DEFAULT_BASE_URL

    @staticmethod
    def adjust_and_verify_delivery_method(method: DeliveryMethod, login_id: str, user: dict) -> bool:
        if not login_id:
            return False

        if not isinstance(user, dict):
            return False

        if method == DeliveryMethod.EMAIL:
            if not user.get("email", None):
                user["email"] = login_id
            try:
                validate_email(user["email"], check_deliverability=False)
                return True
            except EmailNotValidError:
                return False
        elif method == DeliveryMethod.SMS:
            if not user.get("phone", None):
                user["phone"] = login_id
            if not re.match(PHONE_REGEX, user["phone"]):
                return False
        elif method == DeliveryMethod.VOICE:
            if not user.get("phone", None):
                user["phone"] = login_id
            if not re.match(PHONE_REGEX, user["phone"]):
                return False
        elif method == DeliveryMethod.WHATSAPP:
            if not user.get("phone", None):
                user["phone"] = login_id
            if not re.match(PHONE_REGEX, user["phone"]):
                return False
        else:
            return False

        return True

    @staticmethod
    def compose_url(base: str, method: DeliveryMethod) -> str:
        suffix = {
            DeliveryMethod.EMAIL: "email",
            DeliveryMethod.SMS: "sms",
            DeliveryMethod.VOICE: "voice",
            DeliveryMethod.WHATSAPP: "whatsapp",
        }.get(method)

        if not suffix:
            raise AuthException(400, ERROR_TYPE_INVALID_ARGUMENT, f"Unknown delivery method: {method}")

        return f"{base}/{suffix}"

    @staticmethod
    def get_login_id_by_method(method: DeliveryMethod, user: dict) -> tuple[str, str]:
        login_id = {
            DeliveryMethod.EMAIL: ("email", user.get("email", "")),
            DeliveryMethod.SMS: ("phone", user.get("phone", "")),
            DeliveryMethod.VOICE: ("voice", user.get("phone", "")),
            DeliveryMethod.WHATSAPP: ("whatsapp", user.get("phone", "")),
        }.get(method)

        if not login_id:
            raise AuthException(400, ERROR_TYPE_INVALID_ARGUMENT, f"Unknown delivery method: {method}")

        return login_id

    @staticmethod
    def validate_email(email: str):
        if email == "":
            raise AuthException(
                400,
                ERROR_TYPE_INVALID_ARGUMENT,
                "email address argument cannot be empty",
            )

        try:
            validate_email(email, check_deliverability=False)
        except EmailNotValidError as ex:
            raise AuthException(400, ERROR_TYPE_INVALID_ARGUMENT, f"Invalid email address: {ex}")

    @staticmethod
    def validate_phone(method: DeliveryMethod, phone: str):
        if phone == "":
            raise AuthException(
                400,
                ERROR_TYPE_INVALID_ARGUMENT,
                "Phone number argument cannot be empty",
            )

        if not re.match(PHONE_REGEX, phone):
            raise AuthException(400, ERROR_TYPE_INVALID_ARGUMENT, "Invalid phone number")

        if method != DeliveryMethod.SMS and method != DeliveryMethod.VOICE and method != DeliveryMethod.WHATSAPP:
            raise AuthException(400, ERROR_TYPE_INVALID_ARGUMENT, "Invalid delivery method")

    @staticmethod
    def _compose_exchange_body(code: str) -> dict:
        return {"code": code}

    @staticmethod
    def _access_key_audience(
        audience: str | Iterable[str] | None,
        login_options: AccessKeyLoginOptions | None,
    ) -> str | Iterable[str] | None:
        # A resource-bound key's token has aud set to the resource's URIs, and the server rejects a
        # resource option that matches none of them, so the option is the default audience. For a key
        # that is not bound to a resource the server ignores the option and issues a token without the
        # resource's URIs, which then fails this audience check locally (see _access_key_audience_error).
        if audience is None and login_options is not None and login_options.resource:
            return login_options.resource
        return audience

    @staticmethod
    def _is_audience_error(e: AuthException) -> bool:
        return isinstance(e.__cause__, (jwt.InvalidAudienceError, jwt.MissingRequiredClaimError))

    @staticmethod
    def _access_key_audience_error(e: AuthException, login_options: AccessKeyLoginOptions | None) -> AuthException:
        if login_options is not None and login_options.resource:
            return AuthException(
                e.status_code,
                e.error_type,
                f"{e.error_message}. The token is not issued for AccessKeyLoginOptions.resource, which happens when the "
                "access key is not bound to a resource: exchange it without the resource option",
            )
        return AuthException(
            e.status_code,
            e.error_type,
            f"{e.error_message}. For an access key bound to a resource, pass audience (one of the resource's URIs) "
            "or set AccessKeyLoginOptions.resource",
        )

    @staticmethod
    def _load_mldsa44_public_key(public_key: dict) -> MLDSA44PublicKey:
        """Load an ML-DSA-44 public JWK (RFC 9964); other AKP algorithms and private keys are rejected."""
        try:
            if public_key.get(AuthBase.ALGORITHM_KEY) != ML_DSA_44 or "priv" in public_key:
                raise ValueError(f"unsupported AKP key alg {public_key.get(AuthBase.ALGORITHM_KEY)}")
            if MLDSA44PublicKey is None:
                raise UnsupportedAlgorithm("ML-DSA-44 requires cryptography 48 or later")
            return MLDSA44PublicKey.from_public_bytes(base64url_decode(public_key["pub"]))
        except (ValueError, TypeError, KeyError, UnsupportedAlgorithm) as e:
            raise AuthException(500, ERROR_TYPE_INVALID_PUBLIC_KEY, f"Unable to load public key {e}")

    @staticmethod
    def _validate_and_load_public_key(public_key) -> tuple[str, jwt.PyJWK | MLDSA44PublicKey, str]:
        if not isinstance(public_key, (str, dict)):
            raise AuthException(
                500,
                ERROR_TYPE_INVALID_PUBLIC_KEY,
                "Unable to load public key. Invalid public key error: (unknown type)",
            )

        if isinstance(public_key, str):
            try:
                public_key = json.loads(public_key)
            except (ValueError, TypeError) as e:
                raise AuthException(
                    500,
                    ERROR_TYPE_INVALID_PUBLIC_KEY,
                    f"Unable to load public key. error: {e}",
                )

        alg = public_key.get(AuthBase.ALGORITHM_KEY, None)
        if alg is None:
            raise AuthException(
                500,
                ERROR_TYPE_INVALID_PUBLIC_KEY,
                "Unable to load public key. Missing property: alg",
            )

        kid = public_key.get("kid", None)
        if kid is None:
            raise AuthException(
                500,
                ERROR_TYPE_INVALID_PUBLIC_KEY,
                "Unable to load public key. Missing property: kid",
            )
        if public_key.get("kty") == "AKP":
            return (kid, AuthBase._load_mldsa44_public_key(public_key), alg)
        try:
            # Load and validate public key
            return (kid, jwt.PyJWK(public_key), alg)
        except (jwt.PyJWKError, jwt.InvalidKeyError) as e:
            raise AuthException(
                500,
                ERROR_TYPE_INVALID_PUBLIC_KEY,
                f"Unable to load public key {e}",
            )

    def adjust_properties(self, jwt_response: dict, user_jwt: bool):
        # Delegate to shared JWT utilities for normalization
        return jwt_adjust_properties(jwt_response, user_jwt)

    def _generate_auth_info(
        self,
        response_body: dict,
        refresh_token: str | None,
        user_jwt: bool,
        audience: str | None | Iterable[str] = None,
    ) -> dict:
        return jwt_generate_auth_info(
            response_body,
            refresh_token,
            user_jwt,
            audience,
            token_validator=self._validate_token,  # type: ignore[attr-defined]
        )

    def generate_jwt_response(
        self,
        response_body: dict,
        refresh_cookie: str | None,
        audience: str | None | Iterable[str] = None,
    ) -> dict:
        return jwt_generate_jwt_response(
            response_body,
            refresh_cookie,
            audience,
            token_validator=self._validate_token,  # type: ignore[attr-defined]
        )

    @staticmethod
    def extract_masked_address(response: dict, method: DeliveryMethod) -> str:
        if method == DeliveryMethod.SMS or method == DeliveryMethod.VOICE or method == DeliveryMethod.WHATSAPP:
            return response["maskedPhone"]
        elif method == DeliveryMethod.EMAIL:
            return response["maskedEmail"]
        return ""

    @staticmethod
    def _ensure_session_token(claims: dict) -> None:
        """Fail closed unless the claims belong to a session token (refresh and device tokens are rejected)."""
        if claims.get("drn") == "DS" or claims.get("token_type") == "access_token":
            return
        raise AuthException(401, ERROR_TYPE_INVALID_TOKEN, "Token is not a session token")

    @staticmethod
    def _kid_alg_from_token(token: str) -> tuple[str, str]:
        """Return ``(kid, alg)`` from the unverified JWT header; raises on missing/invalid fields."""
        if not token:
            raise AuthException(500, ERROR_TYPE_INVALID_TOKEN, "Token validation received empty token")

        try:
            unverified_header = jwt.get_unverified_header(token)
        except jwt.exceptions.PyJWTError as e:
            raise AuthException(500, ERROR_TYPE_INVALID_TOKEN, f"Unable to parse token header. Error: {e}") from e

        alg_header = unverified_header.get(AuthBase.ALGORITHM_KEY, None)
        if alg_header is None or alg_header == "none":
            raise AuthException(500, ERROR_TYPE_INVALID_TOKEN, "Token header is missing property: alg")

        kid = unverified_header.get("kid", None)
        if kid is None:
            raise AuthException(500, ERROR_TYPE_INVALID_TOKEN, "Token header is missing property: kid")

        return kid, alg_header

    @staticmethod
    def _verify_mldsa44_signature(token: str, public_key: MLDSA44PublicKey) -> None:
        signing_input, _, signature = token.rpartition(".")
        try:
            public_key.verify(base64url_decode(signature), signing_input.encode())
        except (InvalidSignature, ValueError) as e:
            raise jwt.InvalidSignatureError("Signature verification failed") from e

    @staticmethod
    def _invalid_token_error(e: jwt.InvalidTokenError) -> AuthException:
        return AuthException(401, ERROR_TYPE_INVALID_TOKEN, f"Received invalid token during jwt validation. Error: {e}")

    def _decode_and_verify_token(
        self,
        token: str,
        audience: str | None | Iterable[str],
        copy_key,
        alg_header: str,
    ) -> dict:
        """Pure-CPU JWT verification. Assumes ``copy_key`` was already retrieved from the JWKS cache."""
        alg_from_key = copy_key[1]
        if alg_header != alg_from_key:
            raise AuthException(
                500,
                ERROR_TYPE_INVALID_PUBLIC_KEY,
                "Algorithm signature in JWT header does not match the algorithm signature in the public key",
            )

        key: Any = copy_key[0]
        options: Any = {}
        if alg_header == ML_DSA_44:
            # PyJWT has no ML-DSA: verify the signature first, then PyJWT validates only the claims
            try:
                self._verify_mldsa44_signature(token, key)
            except jwt.InvalidSignatureError as e:
                raise self._invalid_token_error(e) from e
            options = _CLAIMS_ONLY_OPTIONS
        else:
            key = key.key

        validation_audience = audience
        if audience is None:
            try:
                unverified_claims = jwt.decode(
                    jwt=token,
                    key=key,
                    algorithms=[alg_header],
                    options={**options, "verify_aud": False},
                    leeway=self.jwt_validation_leeway,
                )
                token_audience = unverified_claims.get("aud")
                if token_audience and self.project_id:
                    if isinstance(token_audience, list):
                        if self.project_id in token_audience:
                            validation_audience = self.project_id
                    else:
                        if token_audience == self.project_id:
                            validation_audience = self.project_id
            except Exception:
                # Best-effort audience sniff. Any failure falls through to the
                # verified decode below, which raises the proper error message.
                pass

        try:
            claims = jwt.decode(
                jwt=token,
                key=key,
                algorithms=[alg_header],
                options=options,
                audience=validation_audience,
                leeway=self.jwt_validation_leeway,
            )
        except ImmatureSignatureError as e:
            raise AuthException(
                400,
                ERROR_TYPE_INVALID_TOKEN,
                "Received Invalid token (nbf in future) during jwt validation. Error can be due to time glitch (between machines), try to set the jwt_validation_leeway parameter (in DescopeClient) to higher value than 5sec which is the default",
            ) from e
        except ExpiredSignatureError as e:
            raise AuthException(
                401,
                ERROR_TYPE_INVALID_TOKEN,
                "Received expired token (exp in past) during jwt validation. (sometimes can be due to time glitch (between machines), try to set the jwt_validation_leeway parameter (in DescopeClient) to higher value than 5sec which is the default)",
            ) from e
        except jwt.InvalidTokenError as e:
            raise self._invalid_token_error(e) from e

        claims["jwt"] = token
        return claims
