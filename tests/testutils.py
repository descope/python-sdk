import base64
import json
import time
from ssl import SSLContext

import jwt
import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # cryptography < 47 has no ML-DSA
    mldsa = None  # type: ignore[assignment]

# Test fixtures: ES384 key + JWTs signed with kid=P2CuC9yv2UGtGI1o84gCZEb9qEQW
PUBLIC_KEY_DICT = {
    "alg": "ES384",
    "crv": "P-384",
    "kid": "P2CuC9yv2UGtGI1o84gCZEb9qEQW",
    "kty": "EC",
    "use": "sig",
    "x": "DCjjyS7blnEmenLyJVwmH6yMnp7MlEggfk1kLtOv_Khtpps_Mq4K9brqsCwQhGUP",
    "y": "xKy4IQ2FaLEzrrl1KE5mKbioLhj1prYFk1itdTOr6Xpy1fgq86kC7v-Y2F2vpcDc",
}

# drn=DSR, exp=2264443061 (far future)
VALID_REFRESH_TOKEN = (
    "eyJhbGciOiJFUzM4NCIsImtpZCI6IlAyQ3VDOXl2MlVHdEdJMW84NGdDWkViOXFFUVciLCJ0eXAiOiJKV1QifQ"
    ".eyJkcm4iOiJEU1IiLCJleHAiOjIyNjQ0NDMwNjEsImlhdCI6MTY1OTY0MzA2MSwiaXNzIjoiUDJDdUM5eXYy"
    "VUd0R0kxbzg0Z0NaRWI5cUVRVyIsInN1YiI6IlUyQ3VDUHVKZ1BXSEdCNVA0R21mYnVQR2hHVm0ifQ"
    ".mRo9FihYMR3qnQT06Mj3CJ5X0uTCEcXASZqfLLUv0cPCLBtBqYTbuK-ZRDnV4e4N6zGCNX2a3jjpbyqbViOx"
    "ICCNSxJsVb-sdsSujtEXwVMsTTLnpWmNsMbOUiKmoME0"
)

# drn=DS, exp=2493061415 (far future)
VALID_SESSION_TOKEN = (
    "eyJhbGciOiJFUzM4NCIsImtpZCI6IlAyQ3VDOXl2MlVHdEdJMW84NGdDWkViOXFFUVciLCJ0eXAiOiJKV1QifQ"
    ".eyJkcm4iOiJEUyIsImV4cCI6MjQ5MzA2MTQxNSwiaWF0IjoxNjU5NjQzMDYxLCJpc3MiOiJQMkN1Qzl5djJVR3"
    "RHSTFvODRnQ1pFYjlxRVFXIiwic3ViIjoiVTJDdUNQdUpnUFdIR0I1UDRHbWZidVBHaEdWbSJ9"
    ".gMalOv1GhqYVsfITcOc7Jv_fibX1Iof6AFy2KCVmyHmU2KwATT6XYXsHjBFFLq262Pg-LS1IX9f_DV3ppzvb1p"
    "SY4ccsP6WDGd1vJpjp3wFBP9Sji6WXL0SCCJUFIyJR"
)

# drn=DS, exp=1659644298 (past — use for expiry tests)
EXPIRED_SESSION_TOKEN = (
    "eyJhbGciOiJFUzM4NCIsImtpZCI6IlAyQ3VDOXl2MlVHdEdJMW84NGdDWkViOXFFUVciLCJ0eXAiOiJKV1QifQ"
    ".eyJkcm4iOiJEUyIsImV4cCI6MTY1OTY0NDI5OCwiaWF0IjoxNjU5NjQ0Mjk3LCJpc3MiOiJQMkN1Qzl5djJVR3"
    "RHSTFvODRnQ1pFYjlxRVFXIiwic3ViIjoiVTJDdUNQdUpnUFdIR0I1UDRHbWZidVBHaEdWbSJ9"
    ".wBuOnIQI_z3SXOszqsWCg8ilOPdE5ruWYHA3jkaeQ3uX9hWgCTd69paFajc-xdMYbqlIF7JHji7T9oVmkCUJvD"
    "NgRZRZO9boMFANPyXitLOK4aX3VZpMJBpFxdrWV3GE"
)


class SSLMatcher:
    """Matcher for the `verify=` kwarg passed to httpx.* calls in tests.

    Default: matches any ssl.SSLContext (secure=True clients).
    Use SSLMatcher(insecure=True) to match `verify=False` (secure=False clients).
    """

    def __init__(self, insecure: bool = False):
        self._insecure = insecure

    def __eq__(self, other):
        if self._insecure:
            return other is False
        return isinstance(other, SSLContext)

    def __repr__(self):
        return f"SSLMatcher(insecure={self._insecure})" if self._insecure else "SSLMatcher()"


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


# ML-DSA-44 and RS256 signing keys generated per test run, with their public JWKs. Without ML-DSA in the
# installed cryptography, MLDSA_PRIVATE_KEY is None, the JWK holds a zero key and the ML-DSA tests are skipped.
try:
    MLDSA_PRIVATE_KEY = mldsa.MLDSA44PrivateKey.generate() if mldsa else None
except UnsupportedAlgorithm:  # cryptography 47 built against OpenSSL
    MLDSA_PRIVATE_KEY = None
requires_mldsa = pytest.mark.skipif(MLDSA_PRIVATE_KEY is None, reason="cryptography without ML-DSA")
MLDSA_PUBLIC_JWK = {
    "kty": "AKP",
    "alg": "ML-DSA-44",
    "kid": "mldsa-kid",
    "use": "sig",
    "pub": b64url(MLDSA_PRIVATE_KEY.public_key().public_bytes_raw() if MLDSA_PRIVATE_KEY else bytes(1312)),
}
RSA_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
RSA_PUBLIC_JWK = dict(
    json.loads(RSAAlgorithm.to_jwk(RSA_PRIVATE_KEY.public_key())), kid="rsa-kid", alg="RS256", use="sig"
)


def session_claims(project_id: str, **overrides) -> dict:
    now = int(time.time())
    return {"drn": "DS", "sub": "user-id", "iss": project_id, "iat": now, "exp": now + 600, **overrides}


def unsigned_token(header: dict, claims: dict) -> str:
    """Return ``header.payload`` (the JWS signing input) for hand-built tokens."""
    return f"{b64url(json.dumps(header).encode())}.{b64url(json.dumps(claims).encode())}"


def mldsa_token(claims: dict, kid: str = "mldsa-kid") -> str:
    assert MLDSA_PRIVATE_KEY is not None, "use @requires_mldsa"
    signing_input = unsigned_token({"alg": "ML-DSA-44", "kid": kid, "typ": "JWT"}, claims)
    return f"{signing_input}.{b64url(MLDSA_PRIVATE_KEY.sign(signing_input.encode()))}"


def rsa_token(claims: dict, kid: str = "rsa-kid") -> str:
    return jwt.encode(claims, RSA_PRIVATE_KEY, algorithm="RS256", headers={"kid": kid})
