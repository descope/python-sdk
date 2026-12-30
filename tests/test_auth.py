import hashlib
import hmac
import json
import os
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from enum import Enum
from http import HTTPStatus
from types import SimpleNamespace
from unittest import mock
from unittest.mock import patch

import httpx
import jwt
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from descope import (
    API_RATE_LIMIT_RETRY_AFTER_HEADER,
    ERROR_TYPE_API_RATE_LIMIT,
    ERROR_TYPE_SERVER_ERROR,
    AccessKeyLoginOptions,
    AuthException,
    DeliveryMethod,
    DescopeClient,
    RateLimitException,
)
from descope.auth import Auth
from descope.common import (
    DEFAULT_TIMEOUT_SECONDS,
    REFRESH_SESSION_TOKEN_NAME,
    SESSION_TOKEN_NAME,
    EndpointsV1,
    EndpointsV2,
    EndpointsV3,
)
from descope.exceptions import ERROR_TYPE_INVALID_TOKEN
from tests.testutils import (
    MLDSA_PRIVATE_KEY,
    MLDSA_PUBLIC_JWK,
    PUBLIC_KEY_DICT,
    RSA_PRIVATE_KEY,
    RSA_PUBLIC_JWK,
    VALID_REFRESH_TOKEN,
    VALID_SESSION_TOKEN,
    SSLMatcher,
    b64url,
    mldsa_token,
    requires_mldsa,
    rsa_token,
    session_claims,
    unsigned_token,
)

from . import common


class TestAuth(common.DescopeTest):
    def setUp(self) -> None:
        super().setUp()
        self.dummy_project_id = "dummy"
        self.public_key_dict = {
            "alg": "ES384",
            "crv": "P-384",
            "kid": "P2CtzUhdqpIF2ys9gg7ms06UvtC4",
            "kty": "EC",
            "use": "sig",
            "x": "pX1l7nT2turcK5_Cdzos8SKIhpLh1Wy9jmKAVyMFiOCURoj-WQX1J0OUQqMsQO0s",
            "y": "B0_nWAv2pmG_PzoH3-bSYZZzLNKUA0RoE2SH7DaS0KV4rtfWZhYd0MEr0xfdGKx0",
        }
        self.public_key_str = json.dumps(self.public_key_dict)

    def test_validate_phone(self):
        self.assertRaises(AuthException, Auth.validate_phone, method=DeliveryMethod.SMS, phone="")

        self.assertRaises(
            AuthException,
            Auth.validate_phone,
            method=DeliveryMethod.SMS,
            phone="asd234234234",
        )

        self.assertRaises(
            AuthException,
            Auth.validate_phone,
            method=DeliveryMethod.EMAIL,
            phone="+1111111",
        )

        Auth.validate_phone(method=DeliveryMethod.WHATSAPP, phone="+1111111")

    def test_validate_email(self):
        self.assertRaises(AuthException, Auth.validate_email, email="")

        self.assertRaises(AuthException, Auth.validate_email, email="@dummy.com")

        Auth.validate_email(email="dummy@dummy.com")

    def test_validate_and_load_public_key(self):
        # test invalid json
        self.assertRaises(
            AuthException,
            Auth._validate_and_load_public_key,
            public_key="invalid json",
        )
        # test public key without kid property
        self.assertRaises(
            AuthException,
            Auth._validate_and_load_public_key,
            public_key={"test": "dummy"},
        )

        # test not dict object
        self.assertRaises(AuthException, Auth._validate_and_load_public_key, public_key=555)
        # test invalid dict
        self.assertRaises(
            AuthException,
            Auth._validate_and_load_public_key,
            public_key={"kid": "dummy"},
        )

    def test_fetch_public_key(self):
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )
        valid_keys_response = """{"keys":[
    {
        "alg": "ES384",
        "crv": "P-384",
        "kid": "299psneX92K3vpbqPMRCnbZKb27",
        "kty": "EC",
        "use": "sig",
        "x": "435yhcD0tqH6z5M8kNFYEcEYXjzBQWiOvIOZO17rOatpXj-MbA6CKrktiblT4xMb",
        "y": "YMf1EIz68z2_RKBys5byWRUXlqNF_BhO5F0SddkaRtiqZ8M6n7ZnKl65JGN0EEGr"
    }
]}
        """

        # Test failed flows
        with patch("httpx.get") as mock_get:
            mock_get.return_value.is_success = False
            self.assertRaises(AuthException, auth._fetch_public_keys)

        with patch("httpx.get") as mock_get:
            mock_get.return_value.is_success = True
            mock_get.return_value.text = "invalid json"
            self.assertRaises(AuthException, auth._fetch_public_keys)

        # test success flow
        with patch("httpx.get") as mock_get:
            mock_get.return_value.is_success = True
            mock_get.return_value.text = valid_keys_response
            self.assertIsNone(auth._fetch_public_keys())

    def _key_cache_env(self, auth, served, failing=(), fetch_seconds=(0,)):
        """Drive ``auth._validate_token`` with a fake clock and a stubbed keys endpoint.

        ``served`` is a mutable list of kids the endpoint returns, ``failing`` a mutable
        list that, when non-empty, makes the endpoint fail, ``fetch_seconds[0]`` how far
        each fetch advances the clock. Returns ``(clock, fetches, validate)``.
        """
        clock = [0.0]
        fetches = []

        def fake_get(*args, **kwargs):
            fetches.append(clock[0])
            clock[0] += fetch_seconds[0]
            if failing:
                return mock.Mock(is_success=False, status_code=500, text="")
            return mock.Mock(
                is_success=True,
                text=json.dumps({"keys": [dict(self.public_key_dict, kid=k) for k in served]}),
            )

        def validate(kid):
            with patch.object(Auth, "_kid_alg_from_token", side_effect=lambda t: (t, "ES384")):
                with patch.object(auth, "_decode_and_verify_token", return_value={}):
                    with (
                        patch("httpx.get", side_effect=fake_get),
                        patch("descope._auth_base.monotonic", side_effect=lambda: clock[0]),
                    ):
                        return auth._validate_token(kid)

        return clock, fetches, validate

    def test_public_keys_cached_kid_served_during_inflight_fetch(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        clock, fetches, validate = self._key_cache_env(auth, ["k1"])
        validate("k1")

        clock[0] = 601  # refresh due, but another caller is already fetching
        with ThreadPoolExecutor(max_workers=1) as pool, auth.lock_public_keys:
            self.assertEqual(pool.submit(validate, "k1").result(timeout=5), {})
        self.assertEqual(len(fetches), 1)

    def test_public_keys_fresh_cached_kid_skips_lock(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        clock, fetches, validate = self._key_cache_env(auth, ["k1"])
        validate("k1")

        # A lock that reads free but would block (another thread is about to take it)
        auth.lock_public_keys = mock.MagicMock()
        auth.lock_public_keys.locked.return_value = False
        auth.lock_public_keys.__enter__.side_effect = AssertionError("fresh cached kid must not wait on the lock")
        clock[0] = 599
        self.assertEqual(validate("k1"), {})
        self.assertEqual(len(fetches), 1)

    def test_public_keys_refresh_retry_spaced_from_end_of_slow_failed_fetch(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        failing, fetch_seconds = [], [0]
        clock, fetches, validate = self._key_cache_env(auth, ["k1"], failing, fetch_seconds)
        validate("k1")

        failing.append(True)
        fetch_seconds[0] = 60  # the refresh hangs until it times out
        clock[0] = 601
        validate("k1")
        self.assertEqual(clock[0], 661)
        validate("k1")
        clock[0] = 690
        validate("k1")
        self.assertEqual(len(fetches), 2)
        clock[0] = 691
        validate("k1")
        self.assertEqual(len(fetches), 3)

    def test_public_keys_cached_within_ttl_and_replaced_after(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        served = ["k1", "k2"]
        clock, fetches, validate = self._key_cache_env(auth, served)

        validate("k1")
        validate("k2")
        clock[0] = 599
        validate("k1")
        self.assertEqual(len(fetches), 1)

        # After the TTL the whole set is refetched and replaced: a dropped key is rejected
        served.remove("k1")
        clock[0] = 601
        with self.assertRaises(AuthException):
            validate("k1")
        self.assertEqual(len(fetches), 2)
        validate("k2")
        self.assertEqual(len(fetches), 2)

    def test_public_keys_empty_or_missing_keys_keep_last_good_set(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        served = ["k1"]
        clock, fetches, validate = self._key_cache_env(auth, served)
        validate("k1")

        served.clear()
        clock[0] = 601
        validate("k1")  # empty keys is a failed fetch, the previous set still serves the token
        self.assertEqual(len(fetches), 2)
        self.assertIn("k1", auth.public_keys)
        self.assertRaises(AuthException, auth._load_public_keys, "{}")
        self.assertIn("k1", auth.public_keys)

    def test_public_keys_unknown_kid_refetch_cooldown(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        clock, fetches, validate = self._key_cache_env(auth, ["k1"])
        validate("k1")

        clock[0] = 100
        for _ in range(2):
            with self.assertRaises(AuthException):
                validate("unknown")
        self.assertEqual(len(fetches), 2)

        clock[0] = 129
        with self.assertRaises(AuthException):
            validate("unknown")
        self.assertEqual(len(fetches), 2)

        clock[0] = 131
        with self.assertRaises(AuthException):
            validate("unknown")
        self.assertEqual(len(fetches), 3)

    def test_public_keys_failed_refresh_keeps_cached_keys(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        failing = []
        clock, fetches, validate = self._key_cache_env(auth, ["k1"], failing)
        validate("k1")

        failing.append(True)
        clock[0] = 601
        validate("k1")  # refresh fails, the previous set still serves the token
        self.assertEqual(len(fetches), 2)
        validate("k1")  # cached key served without another fetch for 30 s after the failure
        self.assertEqual(len(fetches), 2)
        with self.assertRaises(AuthException):
            validate("unknown")  # a failed fetch does not start the unknown kid cooldown
        self.assertEqual(len(fetches), 3)

        # Refresh retries are spaced out, and recover once the endpoint does
        failing.clear()
        clock[0] = 630
        validate("k1")
        self.assertEqual(len(fetches), 3)
        clock[0] = 632
        validate("k1")
        self.assertEqual(len(fetches), 4)
        validate("k1")
        self.assertEqual(len(fetches), 4)

    def test_public_keys_not_used_an_hour_after_last_successful_fetch(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        failing = []
        clock, fetches, validate = self._key_cache_env(auth, ["k1"], failing)
        validate("k1")

        failing.append(True)  # the endpoint stays down from here on
        clock[0] = 3599
        validate("k1")
        clock[0] = 3600
        with self.assertRaises(AuthException):
            validate("k1")
        self.assertEqual(len(fetches), 2)  # within 30 s of the failed attempt: no fetch

    def test_public_keys_fetches_spaced_after_an_hour_without_success(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        failing = []
        clock, fetches, validate = self._key_cache_env(auth, ["k1"], failing)
        validate("k1")

        failing.append(True)
        clock[0] = 3600
        with self.assertRaises(AuthException):
            validate("k1")  # failed attempt
        self.assertEqual(len(fetches), 2)
        clock[0] = 3629
        with self.assertRaises(AuthException) as cm:
            validate("k1")
        self.assertIn("Public key not found", str(cm.exception))
        self.assertEqual(len(fetches), 2)
        clock[0] = 3630
        with self.assertRaises(AuthException):
            validate("k1")
        self.assertEqual(len(fetches), 3)

        failing.clear()
        clock[0] = 3660
        validate("k1")
        self.assertEqual(len(fetches), 4)

    def test_public_keys_failed_fetch_retried_on_next_lookup(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        failing = [True]
        clock, fetches, validate = self._key_cache_env(auth, ["k1"], failing)

        with self.assertRaises(AuthException):
            validate("k1")
        failing.clear()
        validate("k1")
        self.assertEqual(len(fetches), 2)

    def test_public_keys_unknown_kid_concurrent_callers_share_one_fetch(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        fetches = []

        def slow_get(*args, **kwargs):
            fetches.append(1)
            time.sleep(0.05)
            return mock.Mock(is_success=True, text=json.dumps({"keys": [dict(self.public_key_dict, kid="k1")]}))

        def validate():
            return auth._validate_token("k1")

        with patch.object(Auth, "_kid_alg_from_token", side_effect=lambda t: (t, "ES384")):
            with patch.object(auth, "_decode_and_verify_token", return_value={}):
                with patch("httpx.get", side_effect=slow_get):
                    with ThreadPoolExecutor(max_workers=10) as pool:
                        for future in [pool.submit(validate) for _ in range(10)]:
                            future.result()
        self.assertEqual(len(fetches), 1)

    def test_user_provided_public_key_never_expires(self):
        auth = Auth(self.dummy_project_id, self.public_key_dict, http_client=self.make_http_client())
        clock, fetches, validate = self._key_cache_env(auth, [])

        clock[0] = 100000
        validate(self.public_key_dict["kid"])
        self.assertEqual(fetches, [])

    def test_user_provided_public_key_kept_alongside_fetched_keys(self):
        auth = Auth(self.dummy_project_id, self.public_key_dict, http_client=self.make_http_client())
        clock, fetches, validate = self._key_cache_env(auth, ["k1"])

        validate("k1")  # unknown kid fetch must not replace the provided key
        self.assertEqual(len(fetches), 1)
        clock[0] = 4000  # fetched keys are past the hour cap, the provided key is not
        validate(self.public_key_dict["kid"])
        self.assertEqual(len(fetches), 1)

    def test_public_keys_failed_fetch_logs_warning(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        clock, fetches, validate = self._key_cache_env(auth, ["k1"], [True])

        with self.assertLogs("descope._auth_base", level="WARNING") as logs:
            with self.assertRaises(AuthException):
                validate("k1")
        self.assertEqual(len(logs.records), 1)

    def test_public_keys_waiters_reuse_failed_fetch(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        fetches = []

        def failing_get(*args, **kwargs):
            fetches.append(1)
            time.sleep(0.2)
            return mock.Mock(is_success=False, status_code=500, text="")

        def validate():
            with self.assertRaises(AuthException):
                auth._validate_token("k1")

        with patch.object(Auth, "_kid_alg_from_token", side_effect=lambda t: (t, "ES384")):
            with patch("httpx.get", side_effect=failing_get):
                with ThreadPoolExecutor(max_workers=10) as pool:
                    for future in [pool.submit(validate) for _ in range(10)]:
                        future.result()
        self.assertEqual(len(fetches), 1)

    def test_empty_project_id(self):
        self.assertRaises(AuthException, Auth, http_client=self.make_http_client())

    def test_base_url_for_project_id(self):
        self.assertEqual("https://api.descope.com", Auth.base_url_for_project_id(""))
        self.assertEqual("https://api.descope.com", Auth.base_url_for_project_id("Puse"))
        self.assertEqual("https://api.descope.com", Auth.base_url_for_project_id("Puse1ar"))
        self.assertEqual(
            "https://api.descope.com",
            Auth.base_url_for_project_id("P2aAc4T2V93bddihGEx2Ryhc8e5Z"),
        )
        self.assertEqual(
            "https://api.use1.descope.com",
            Auth.base_url_for_project_id("Puse12aAc4T2V93bddihGEx2Ryhc8e5Z"),
        )
        self.assertEqual(
            "https://api.use1.descope.com",
            Auth.base_url_for_project_id("Puse12aAc4T2V93bddihGEx2Ryhc8e5Zfoobar"),
        )

    @staticmethod
    def _regions_under_test():
        if not os.environ.get("CI"):
            # Local runs. CI fetches the regions devops generates into REGIONS:
            # https://imgs.descope.com/regions/regions.json (descope/etc#18332).
            return ["use1", "euc1", "euw2", "aps1", "aps2", "cac1", "sae1"]
        return [region["symbol"] for region in json.loads(os.environ["REGIONS"])]

    def test_base_url_resolves_every_region(self):
        regions = self._regions_under_test()
        ksuid = "2aAc4T2V93bddihGEx2Ryhc8e5Z"

        for region in regions:
            with self.subTest(region=region):
                self.assertEqual(
                    f"https://api.{region}.descope.com",
                    Auth.base_url_for_project_id(f"P{region}{ksuid}"),
                )

    def test_base_url_resolves_a_region_that_does_not_exist(self):
        ksuid = "2aAc4T2V93bddihGEx2Ryhc8e5Z"
        self.assertEqual(
            "https://api.zz99.descope.com",
            Auth.base_url_for_project_id(f"Pzz99{ksuid}"),
        )

    def test_verify_delivery_method(self):
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.EMAIL, "dummy@dummy.com", None),
            False,
        )

        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.EMAIL, "dummy@dummy.com", {"phone": ""}),
            True,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.EMAIL, "dummy@dummy.com", {"phone": ""}),
            True,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.EMAIL, "dummy@dummy.com", {"phone": ""}),
            True,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.EMAIL, "", {"phone": ""}),
            False,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.EMAIL, "dummy@dummy", {"phone": ""}),
            False,
        )

        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.SMS, "111111111111", {"email": ""}),
            True,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.SMS, "+111111111111", {"email": ""}),
            True,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.SMS, "++111111111111", {"email": ""}),
            False,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.SMS, "asdsad", {"email": ""}),
            False,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.SMS, "", {"email": ""}),
            False,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.SMS, "unvalid@phone.number", {"email": ""}),
            False,
        )

        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.VOICE, "111111111111", {"email": ""}),
            True,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.VOICE, "+111111111111", {"email": ""}),
            True,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.VOICE, "++111111111111", {"email": ""}),
            False,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.VOICE, "asdsad", {"email": ""}),
            False,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.VOICE, "", {"email": ""}),
            False,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.VOICE, "unvalid@phone.number", {"email": ""}),
            False,
        )

        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.WHATSAPP, "111111111111", {"email": ""}),
            True,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.WHATSAPP, "", {"email": ""}),
            False,
        )
        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(DeliveryMethod.WHATSAPP, "unvalid@phone.number", {"email": ""}),
            False,
        )

        class AAA(Enum):
            DUMMY = 4

        self.assertEqual(
            Auth.adjust_and_verify_delivery_method(AAA.DUMMY, "unvalid@phone.number", {"phone": ""}),
            False,
        )

    def test_get_login_id_name_by_method(self):
        user = {"email": "dummy@dummy.com", "phone": "11111111"}
        self.assertEqual(
            Auth.get_login_id_by_method(DeliveryMethod.EMAIL, user),
            ("email", "dummy@dummy.com"),
        )
        self.assertEqual(
            Auth.get_login_id_by_method(DeliveryMethod.SMS, user),
            ("phone", "11111111"),
        )
        self.assertEqual(
            Auth.get_login_id_by_method(DeliveryMethod.VOICE, user),
            ("voice", "11111111"),
        )
        self.assertEqual(
            Auth.get_login_id_by_method(DeliveryMethod.WHATSAPP, user),
            ("whatsapp", "11111111"),
        )

        class AAA(Enum):
            DUMMY = 4

        self.assertRaises(AuthException, Auth.get_login_id_by_method, AAA.DUMMY, user)

    def test_refresh_session(self):
        dummy_refresh_token = "dummy refresh token"
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )

        # Test fail flow
        with patch("httpx.post") as mock_request:
            mock_request.return_value.is_success = False
            self.assertRaises(
                AuthException,
                auth.refresh_session,
                dummy_refresh_token,
            )

    def test_validate_session_and_refresh_input(self):
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )

        # Bad input for session
        with self.assertRaises(AuthException):
            auth.validate_and_refresh_session(None, None)

        # Test validate_session with Ratelimit exception
        with patch("httpx.get") as mock_request:
            mock_request.return_value.is_success = False
            mock_request.return_value.status_code = 429
            mock_request.return_value.json.return_value = {
                "errorCode": "E130429",
                "errorDescription": "https://docs.descope.com/rate-limit",
                "errorMessage": "API rate limit exceeded.",
            }
            mock_request.return_value.headers = {API_RATE_LIMIT_RETRY_AFTER_HEADER: "10"}
            ds = "eyJhbGciOiJFUzM4NCIsImtpZCI6IjJCdDVXTGNjTFVleTFEcDd1dHB0WmIzRng5SyIsInR5cCI6IkpXVCJ9.eyJjb29raWVEb21haW4iOiIiLCJjb29raWVFeHBpcmF0aW9uIjoxNjYwMzg5NzI4LCJjb29raWVNYXhBZ2UiOjI1OTE5OTksImNvb2tpZU5hbWUiOiJEUyIsImNvb2tpZVBhdGgiOiIvIiwiZXhwIjoxNjU3Nzk4MzI4LCJpYXQiOjE2NTc3OTc3MjgsImlzcyI6IjJCdDVXTGNjTFVleTFEcDd1dHB0WmIzRng5SyIsInN1YiI6IjJCdEVIa2dPdTAybG1NeHpQSWV4ZE10VXcxTSJ9.i-JoPoYmXl3jeLTARvYnInBiRdTT4uHZ3X3xu_n1dhUb1Qy_gqK7Ru8ErYXeENdfPOe4mjShc_HsVyb5PjE2LMFmb58WR8wixtn0R-u_MqTpuI_422Dk6hMRjTFEVRWu"
            with self.assertRaises(RateLimitException) as cm:
                auth.validate_session(ds)
            the_exception = cm.exception
            self.assertEqual(the_exception.status_code, "E130429")
            self.assertEqual(the_exception.error_type, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.error_description, "https://docs.descope.com/rate-limit")
            self.assertEqual(the_exception.error_message, "API rate limit exceeded.")
            self.assertEqual(
                the_exception.rate_limit_parameters,
                {API_RATE_LIMIT_RETRY_AFTER_HEADER: 10},
            )

        # Test refresh_session with Ratelimit exception
        with patch("httpx.get") as mock_request:
            mock_request.return_value.is_success = False
            mock_request.return_value.status_code = 429
            mock_request.return_value.json.return_value = {
                "errorCode": "E130429",
                "errorDescription": "https://docs.descope.com/rate-limit",
                "errorMessage": "API rate limit exceeded.",
            }
            mock_request.return_value.headers = {API_RATE_LIMIT_RETRY_AFTER_HEADER: "10"}
            dsr = "eyJhbGciOiJFUzM4NCIsImtpZCI6IjJCdDVXTGNjTFVleTFEcDd1dHB0WmIzRng5SyIsInR5cCI6IkpXVCJ9.eyJjb29raWVEb21haW4iOiIiLCJjb29raWVFeHBpcmF0aW9uIjoxNjYwMzg5NzI4LCJjb29raWVNYXhBZ2UiOjI1OTE5OTksImNvb2tpZU5hbWUiOiJEUyIsImNvb2tpZVBhdGgiOiIvIiwiZXhwIjoxNjU3Nzk4MzI4LCJpYXQiOjE2NTc3OTc3MjgsImlzcyI6IjJCdDVXTGNjTFVleTFEcDd1dHB0WmIzRng5SyIsInN1YiI6IjJCdEVIa2dPdTAybG1NeHpQSWV4ZE10VXcxTSJ9.i-JoPoYmXl3jeLTARvYnInBiRdTT4uHZ3X3xu_n1dhUb1Qy_gqK7Ru8ErYXeENdfPOe4mjShc_HsVyb5PjE2LMFmb58WR8wixtn0R-u_MqTpuI_422Dk6hMRjTFEVRWu"
            with self.assertRaises(RateLimitException) as cm:
                auth.refresh_session(dsr)
            the_exception = cm.exception
            self.assertEqual(the_exception.status_code, "E130429")
            self.assertEqual(the_exception.error_type, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.error_description, "https://docs.descope.com/rate-limit")
            self.assertEqual(the_exception.error_message, "API rate limit exceeded.")
            self.assertEqual(
                the_exception.rate_limit_parameters,
                {API_RATE_LIMIT_RETRY_AFTER_HEADER: 10},
            )

    def test_exchange_access_key(self):
        dummy_access_key = "dummy access key"
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )

        # Test fail flow
        with patch("httpx.post") as mock_request:
            mock_request.return_value.is_success = False
            self.assertRaises(
                AuthException,
                auth.exchange_access_key,
                dummy_access_key,
            )

        # Test success flow
        valid_jwt_token = "eyJhbGciOiJFUzM4NCIsImtpZCI6IlAyQ3R6VWhkcXBJRjJ5czlnZzdtczA2VXZ0QzQiLCJ0eXAiOiJKV1QifQ.eyJkcm4iOiJEU1IiLCJleHAiOjIyNjQ0Mzc1OTYsImlhdCI6MTY1OTYzNzU5NiwiaXNzIjoiUDJDdHpVaGRxcElGMnlzOWdnN21zMDZVdnRDNCIsInN1YiI6IlUyQ3UwajBXUHczWU9pUElTSmI1Mkwwd1VWTWcifQ.WLnlHugvzZtrV9OzBB7SjpCLNRvKF3ImFpVyIN5orkrjO2iyAKg_Rb4XHk9sXGC1aW8puYzLbhE1Jv3kk2hDcKggfE8OaRNRm8byhGFZHnvPJwcP_Ya-aRmfAvCLcKOL"
        with patch("httpx.post") as mock_post:
            my_mock_response = mock.Mock()
            my_mock_response.is_success = True
            data = {"sessionJwt": valid_jwt_token}
            my_mock_response.json.return_value = data
            mock_post.return_value = my_mock_response
            jwt_response = auth.exchange_access_key(
                access_key=dummy_access_key,
                login_options=AccessKeyLoginOptions(custom_claims={"k1": "v1"}),
            )
            self.assertEqual(jwt_response["keyId"], "U2Cu0j0WPw3YOiPISJb52L0wUVMg")
            self.assertEqual(jwt_response["projectId"], "P2CtzUhdqpIF2ys9gg7ms06UvtC4")

            mock_post.assert_called_with(
                f"{common.DEFAULT_BASE_URL}{EndpointsV1.exchange_auth_access_key_path}",
                headers={
                    **common.default_headers,
                    "Authorization": f"Bearer {self.dummy_project_id}:dummy access key",
                    "x-descope-project-id": self.dummy_project_id,
                },
                params=None,
                json={"loginOptions": {"customClaims": {"k1": "v1"}}},
                follow_redirects=False,
                verify=SSLMatcher(),
                timeout=DEFAULT_TIMEOUT_SECONDS,
            )

        # Test success flow with selected tenant
        with patch("httpx.post") as mock_post:
            my_mock_response = mock.Mock()
            my_mock_response.is_success = True
            data = {"sessionJwt": valid_jwt_token}
            my_mock_response.json.return_value = data
            mock_post.return_value = my_mock_response
            jwt_response = auth.exchange_access_key(
                access_key=dummy_access_key,
                login_options=AccessKeyLoginOptions(custom_claims={"k1": "v1"}, selected_tenant="t1"),
            )
            self.assertEqual(jwt_response["keyId"], "U2Cu0j0WPw3YOiPISJb52L0wUVMg")

            mock_post.assert_called_with(
                f"{common.DEFAULT_BASE_URL}{EndpointsV1.exchange_auth_access_key_path}",
                headers={
                    **common.default_headers,
                    "Authorization": f"Bearer {self.dummy_project_id}:dummy access key",
                    "x-descope-project-id": self.dummy_project_id,
                },
                params=None,
                json={
                    "loginOptions": {
                        "customClaims": {"k1": "v1"},
                        "selectedTenant": "t1",
                    }
                },
                follow_redirects=False,
                verify=SSLMatcher(),
                timeout=DEFAULT_TIMEOUT_SECONDS,
            )

    def test_exchange_access_key_resource_audience(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        auth._load_public_keys(json.dumps({"keys": [RSA_PUBLIC_JWK]}))
        uris = ["https://api.example.com", "https://api2.example.com"]
        token = rsa_token(session_claims(self.dummy_project_id, sub="key-id", aud=uris))

        def exchange(**kwargs):
            with patch("httpx.post") as mock_post:
                mock_post.return_value.is_success = True
                mock_post.return_value.json.return_value = {"sessionJwt": token}
                return auth.exchange_access_key(access_key="dummy access key", **kwargs), mock_post

        # The resource option is sent and used as the audience
        res, mock_post = exchange(login_options=AccessKeyLoginOptions(resource="https://api2.example.com"))
        self.assertEqual(res["keyId"], "key-id")
        self.assertEqual(
            mock_post.call_args.kwargs["json"],
            {"loginOptions": {"resource": "https://api2.example.com"}},
        )

        # An explicit audience is used as is
        res, _ = exchange(audience="https://api.example.com")
        self.assertEqual(res["keyId"], "key-id")

        # An explicit audience wins over the resource option
        with self.assertRaises(AuthException):
            exchange(
                audience="https://other.example.com",
                login_options=AccessKeyLoginOptions(resource="https://api.example.com"),
            )

        # Neither: the error says how to fix it
        with self.assertRaises(AuthException) as cm:
            exchange()
        self.assertIn("pass audience", str(cm.exception))
        with self.assertRaises(AuthException) as cm:
            exchange(login_options=AccessKeyLoginOptions(custom_claims={"k1": "v1"}))
        self.assertIn("AccessKeyLoginOptions.resource", str(cm.exception))

    def test_exchange_access_key_resource_option_on_key_without_resource(self):
        # The server ignores the resource option for a key that is not bound to a resource and
        # returns a regular token, which does not carry the resource URI in its aud
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        auth._load_public_keys(json.dumps({"keys": [RSA_PUBLIC_JWK]}))
        loc = AccessKeyLoginOptions(resource="https://api.example.com")
        for claims in (
            session_claims(self.dummy_project_id, sub="key-id"),
            session_claims(self.dummy_project_id, sub="key-id", aud=self.dummy_project_id),
        ):
            with patch("httpx.post") as mock_post:
                mock_post.return_value.is_success = True
                mock_post.return_value.json.return_value = {"sessionJwt": rsa_token(claims)}
                with self.assertRaises(AuthException) as cm:
                    auth.exchange_access_key(access_key="dummy access key", login_options=loc)
            self.assertIn("not bound to a resource", str(cm.exception))

            # Without the resource option the same token is accepted
            with patch("httpx.post") as mock_post:
                mock_post.return_value.is_success = True
                mock_post.return_value.json.return_value = {"sessionJwt": rsa_token(claims)}
                res = auth.exchange_access_key(access_key="dummy access key")
            self.assertEqual(res["keyId"], "key-id")

    def test_exchange_token_success_and_empty_code(self):
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )

        # Empty code -> error
        with self.assertRaises(AuthException):
            auth.exchange_token("/oauth/exchange", "")

        # Success path
        with patch("httpx.post") as mock_post:
            net_resp = mock.Mock()
            net_resp.is_success = True
            net_resp.cookies = {"DSR": "cookie_token"}
            # Make validator return claims
            auth._validate_token = lambda token, audience=None: {
                "iss": "https://issuer/PX",
                "sub": "user-x",
            }
            net_resp.json.return_value = {
                "sessionJwt": "s1",
                "refreshJwt": "r1",
                "user": {"id": "user-x"},
                "firstSeen": True,
            }
            mock_post.return_value = net_resp
            out = auth.exchange_token("/oauth/exchange", code="abc")
            self.assertEqual(out["projectId"], "PX")
            self.assertEqual(out["userId"], "user-x")

    def test_validate_session_success(self):
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )
        # Stub validator to bypass network
        auth._validate_token = lambda token, audience=None: {
            "iss": "P123",
            "sub": "u123",
            "drn": "DS",
            "permissions": ["p1"],
            "roles": ["r1"],
            "tenants": {"t1": {}},
        }
        res = auth.validate_session("token-session")
        self.assertEqual(res["projectId"], "P123")
        self.assertEqual(res["userId"], "u123")
        self.assertEqual(res["permissions"], ["p1"])
        self.assertIn(SESSION_TOKEN_NAME, res)

    def test_validate_session_accepts_only_session_tokens(self):
        auth = Auth(
            PUBLIC_KEY_DICT["kid"],
            PUBLIC_KEY_DICT,
            http_client=self.make_http_client(),
        )
        # Real signed tokens: DS passes, DSR (refresh) is rejected
        self.assertEqual(auth.validate_session(VALID_SESSION_TOKEN)["drn"], "DS")
        with self.assertRaises(AuthException) as cm:
            auth.validate_session(VALID_REFRESH_TOKEN)
        self.assertEqual(cm.exception.status_code, 401)
        self.assertEqual(cm.exception.error_type, ERROR_TYPE_INVALID_TOKEN)
        self.assertEqual(cm.exception.error_message, "Token is not a session token")

        claims = {}
        auth._validate_token = lambda token, audience=None: dict(claims, sub="u123")

        claims = {"drn": "DS"}
        self.assertEqual(auth.validate_session("t")["userId"], "u123")
        claims = {"token_type": "access_token"}
        self.assertEqual(auth.validate_session("t")["userId"], "u123")

        claims = {"token_type": "id_token"}
        with self.assertRaises(AuthException):
            auth.validate_session("t")
        claims = {"drn": "DSR"}
        with self.assertRaises(AuthException):
            auth.validate_session("t")
        claims = {"dtd": "device"}
        with self.assertRaises(AuthException):
            auth.validate_session("t")
        claims = {"dfp": "device-hash"}
        with self.assertRaises(AuthException):
            auth.validate_session("t")
        claims = {}
        with self.assertRaises(AuthException):
            auth.validate_session("t")

    def test_select_tenant_success(self):
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )
        # Missing refresh token
        with self.assertRaises(AuthException):
            auth.select_tenant("tenant1", "")

        # Success network path
        with patch("httpx.post") as mock_post:
            net_resp = mock.Mock()
            net_resp.is_success = True
            net_resp.cookies = {"DSR": "cookie_r"}
            # validator stub
            auth._validate_token = lambda token, audience=None: {
                "iss": "P77",
                "sub": "u77",
            }
            net_resp.json.return_value = {
                "sessionJwt": "s77",
                "refreshJwt": "r77",
            }
            mock_post.return_value = net_resp
            out = auth.select_tenant("tenant1", refresh_token="r0")
            self.assertEqual(out["projectId"], "P77")
            self.assertIn(SESSION_TOKEN_NAME, out)

    def test_compose_url_invalid_method(self):
        class Dummy(Enum):
            X = 1

        with self.assertRaises(AuthException):
            Auth.compose_url("/base", Dummy.X)

    def test_validate_token_header_errors(self):
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )
        # Empty token
        with self.assertRaises(AuthException):
            auth._validate_token("")

        # Garbage token -> header parse error
        with self.assertRaises(AuthException):
            auth._validate_token("not-a-jwt")

        # Missing alg -> mock header dict without alg
        with patch("descope._auth_base.jwt.get_unverified_header") as mock_hdr:
            mock_hdr.return_value = {"kid": "kid1"}
            with self.assertRaises(AuthException) as cm:
                auth._validate_token("any.token.value")
            self.assertIn("missing property: alg", str(cm.exception).lower())

        # Missing kid -> mock header dict without kid
        with patch("descope._auth_base.jwt.get_unverified_header") as mock_hdr:
            mock_hdr.return_value = {"alg": "ES384"}
            with self.assertRaises(AuthException) as cm2:
                auth._validate_token("any.token.value")
            self.assertIn("missing property: kid", str(cm2.exception).lower())

        # Algorithm mismatch after fetching keys (kid found but alg different)
        with patch("descope._auth_base.jwt.get_unverified_header") as mock_hdr:
            mock_hdr.return_value = {
                "alg": "RS256",
                "kid": self.public_key_dict["kid"],
            }
            with self.assertRaises(AuthException) as cm3:
                auth._validate_token("any.token.value")
            self.assertIn("does not match", str(cm3.exception))

    def test_extract_masked_address_default(self):
        # Unknown method should return empty string
        class DummyMethod(Enum):
            OTHER = 999

        self.assertEqual(Auth.extract_masked_address({}, DummyMethod.OTHER), "")

    def test_extract_masked_address_known_methods(self):
        resp = {"maskedPhone": "+1-***-***-1234", "maskedEmail": "a***@b.com"}
        self.assertEqual(Auth.extract_masked_address(resp, DeliveryMethod.SMS), "+1-***-***-1234")
        self.assertEqual(Auth.extract_masked_address(resp, DeliveryMethod.EMAIL), "a***@b.com")

    def test_adjust_properties(self):
        self.assertEqual(
            Auth.adjust_properties(self, jwt_response={}, user_jwt={}),
            {
                "keyId": "",
                "permissions": [],
                "projectId": "",
                "roles": [],
                "tenants": {},
            },
        )

        jwt_response = {
            SESSION_TOKEN_NAME: {
                "permissions": ["perm1"],
                "roles": ["role1"],
                "tenants": {"bla1": "bla1"},
                "iss": "123456",
                "sub": "user-id",
            },
            REFRESH_SESSION_TOKEN_NAME: {
                "permissions": ["perm2"],
                "roles": ["role2"],
                "tenants": {"bla2": "bla2"},
            },
        }

        self.assertEqual(
            Auth.adjust_properties(self, jwt_response=jwt_response, user_jwt=True),
            {
                "permissions": ["perm1"],
                "projectId": "123456",
                "refreshSessionToken": {
                    "permissions": ["perm2"],
                    "roles": ["role2"],
                    "tenants": {"bla2": "bla2"},
                },
                "roles": ["role1"],
                "sessionToken": {
                    "iss": "123456",
                    "permissions": ["perm1"],
                    "roles": ["role1"],
                    "sub": "user-id",
                    "tenants": {"bla1": "bla1"},
                },
                "tenants": {"bla1": "bla1"},
                "userId": "user-id",
            },
        )

        jwt_response = {
            SESSION_TOKEN_NAME: {
                "permissions": ["perm1"],
                "roles": ["role1"],
                "tenants": {"bla1": "bla1"},
                "sub": "user-id",
            },
            REFRESH_SESSION_TOKEN_NAME: {
                "permissions": ["perm2"],
                "roles": ["role2"],
                "tenants": {"bla2": "bla2"},
                "iss": "https://descope.com/bla/123456",
            },
        }

        self.assertEqual(
            Auth.adjust_properties(self, jwt_response=jwt_response, user_jwt=False),
            {
                "permissions": ["perm1"],
                "projectId": "123456",
                "refreshSessionToken": {
                    "iss": "https://descope.com/bla/123456",
                    "permissions": ["perm2"],
                    "roles": ["role2"],
                    "tenants": {"bla2": "bla2"},
                },
                "roles": ["role1"],
                "sessionToken": {
                    "permissions": ["perm1"],
                    "roles": ["role1"],
                    "sub": "user-id",
                    "tenants": {"bla1": "bla1"},
                },
                "tenants": {"bla1": "bla1"},
                "keyId": "user-id",
            },
        )

    def test_api_rate_limit_exception(self):
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )

        # Test do_post
        with patch("httpx.post") as mock_request:
            mock_request.return_value.is_success = False
            mock_request.return_value.status_code = 429
            mock_request.return_value.json.return_value = {
                "errorCode": "E130429",
                "errorDescription": "https://docs.descope.com/rate-limit",
                "errorMessage": "API rate limit exceeded.",
            }
            mock_request.return_value.headers = {API_RATE_LIMIT_RETRY_AFTER_HEADER: "10"}
            with self.assertRaises(RateLimitException) as cm:
                auth.http_client.post("http://test.com", body={}, params=None, pswd=None)
            the_exception = cm.exception
            self.assertEqual(the_exception.status_code, "E130429")
            self.assertEqual(the_exception.error_type, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.error_description, "https://docs.descope.com/rate-limit")
            self.assertEqual(the_exception.error_message, "API rate limit exceeded.")
            self.assertEqual(
                the_exception.rate_limit_parameters,
                {API_RATE_LIMIT_RETRY_AFTER_HEADER: 10},
            )

        # Test do_get
        with patch("httpx.get") as mock_request:
            mock_request.return_value.is_success = False
            mock_request.return_value.status_code = 429
            mock_request.return_value.json.return_value = {
                "errorCode": "E130429",
                "errorDescription": "https://docs.descope.com/rate-limit",
                "errorMessage": "API rate limit exceeded.",
            }
            mock_request.return_value.headers = {API_RATE_LIMIT_RETRY_AFTER_HEADER: "10"}
            with self.assertRaises(RateLimitException) as cm:
                auth.http_client.get(uri="http://test.com", params=False, allow_redirects=True)
            the_exception = cm.exception
            self.assertEqual(the_exception.status_code, "E130429")
            self.assertEqual(the_exception.error_type, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.error_description, "https://docs.descope.com/rate-limit")
            self.assertEqual(the_exception.error_message, "API rate limit exceeded.")
            self.assertEqual(
                the_exception.rate_limit_parameters,
                {API_RATE_LIMIT_RETRY_AFTER_HEADER: 10},
            )

        # Test do_delete
        with patch("httpx.delete") as mock_request:
            mock_request.return_value.is_success = False
            mock_request.return_value.status_code = 429
            mock_request.return_value.json.return_value = {
                "errorCode": "E130429",
                "errorDescription": "https://docs.descope.com/rate-limit",
                "errorMessage": "API rate limit exceeded.",
            }
            mock_request.return_value.headers = {API_RATE_LIMIT_RETRY_AFTER_HEADER: "10"}
            with self.assertRaises(RateLimitException) as cm:
                auth.http_client.delete("http://test.com")
            the_exception = cm.exception
            self.assertEqual(the_exception.status_code, "E130429")
            self.assertEqual(the_exception.error_type, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.error_description, "https://docs.descope.com/rate-limit")
            self.assertEqual(the_exception.error_message, "API rate limit exceeded.")
            self.assertEqual(
                the_exception.rate_limit_parameters,
                {API_RATE_LIMIT_RETRY_AFTER_HEADER: 10},
            )

        # Test do_delete with params and pswd
        with patch("httpx.delete") as mock_delete:
            network_resp = mock.Mock()
            network_resp.is_success = True

            mock_delete.return_value = network_resp
            auth.http_client.delete("/a/b", params={"key": "value"}, pswd="pswd")

            mock_delete.assert_called_with(
                "http://127.0.0.1/a/b",
                params={"key": "value"},
                headers={
                    **common.default_headers,
                    "Authorization": f"Bearer {self.dummy_project_id}:{'pswd'}",
                    "x-descope-project-id": self.dummy_project_id,
                },
                follow_redirects=False,
                verify=SSLMatcher(),
                timeout=DEFAULT_TIMEOUT_SECONDS,
            )

        # Test _fetch_public_keys rate limit
        with patch("httpx.get") as mock_request:
            mock_request.return_value.is_success = False
            mock_request.return_value.status_code = 429
            mock_request.return_value.json.return_value = {
                "errorCode": "E130429",
                "errorDescription": "https://docs.descope.com/rate-limit",
                "errorMessage": "API rate limit exceeded.",
            }
            mock_request.return_value.headers = {API_RATE_LIMIT_RETRY_AFTER_HEADER: "10"}
            with self.assertRaises(RateLimitException) as cm:
                auth._fetch_public_keys()
            the_exception = cm.exception
            self.assertEqual(the_exception.status_code, "E130429")
            self.assertEqual(the_exception.error_type, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.error_description, "https://docs.descope.com/rate-limit")
            self.assertEqual(the_exception.error_message, "API rate limit exceeded.")
            self.assertEqual(
                the_exception.rate_limit_parameters,
                {API_RATE_LIMIT_RETRY_AFTER_HEADER: 10},
            )

    def test_api_rate_limit_invalid_header(self):
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )

        # Test do_post empty body
        with patch("httpx.post") as mock_request:
            mock_request.return_value.is_success = False
            mock_request.return_value.status_code = 429
            mock_request.return_value.json.return_value = {
                "errorCode": "E130429",
                "errorDescription": "https://docs.descope.com/rate-limit",
                "errorMessage": "API rate limit exceeded.",
            }
            mock_request.return_value.headers = {API_RATE_LIMIT_RETRY_AFTER_HEADER: "hello"}
            with self.assertRaises(RateLimitException) as cm:
                auth.http_client.post("http://test.com", body={}, params=None, pswd=None)
            the_exception = cm.exception
            self.assertEqual(the_exception.status_code, "E130429")
            self.assertEqual(the_exception.error_type, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.error_description, "https://docs.descope.com/rate-limit")
            self.assertEqual(the_exception.error_message, "API rate limit exceeded.")
            self.assertEqual(
                the_exception.rate_limit_parameters,
                {API_RATE_LIMIT_RETRY_AFTER_HEADER: 0},
            )

    def test_api_rate_limit_invalid_response_body(self):
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )

        # Test do_post empty body
        with patch("httpx.post") as mock_request:
            mock_request.return_value.is_success = False
            mock_request.return_value.status_code = 429
            mock_request.return_value.json.return_value = "aaa"
            with self.assertRaises(RateLimitException) as cm:
                auth.http_client.post("http://test.com", body={}, params=None, pswd=None)
            the_exception = cm.exception
            self.assertEqual(the_exception.status_code, HTTPStatus.TOO_MANY_REQUESTS)
            self.assertEqual(the_exception.error_type, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.error_description, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.error_message, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.rate_limit_parameters, {})

    def test_api_rate_limit_empty_response_body(self):
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )

        # Test do_post empty body
        with patch("httpx.post") as mock_request:
            mock_request.return_value.is_success = False
            mock_request.return_value.status_code = 429
            mock_request.return_value.json.return_value = ""
            with self.assertRaises(RateLimitException) as cm:
                auth.http_client.post("http://test.com", body={}, params=None, pswd=None)
            the_exception = cm.exception
            self.assertEqual(the_exception.status_code, HTTPStatus.TOO_MANY_REQUESTS)
            self.assertEqual(the_exception.error_type, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.error_description, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.error_message, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.rate_limit_parameters, {})

    def test_api_rate_limit_none_response_body(self):
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )

        # Test do_post empty body
        with patch("httpx.post") as mock_request:
            mock_request.return_value.is_success = False
            mock_request.return_value.status_code = 429
            mock_request.return_value.json.return_value = None
            with self.assertRaises(RateLimitException) as cm:
                auth.http_client.post("http://test.com", body={}, params=None, pswd=None)
            the_exception = cm.exception
            self.assertEqual(the_exception.status_code, HTTPStatus.TOO_MANY_REQUESTS)
            self.assertEqual(the_exception.error_type, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.error_description, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.error_message, ERROR_TYPE_API_RATE_LIMIT)
            self.assertEqual(the_exception.rate_limit_parameters, {})

    def test_raise_from_response(self):
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )
        with patch("httpx.get") as mock_request:
            mock_request.return_value.is_success = False
            mock_request.return_value.status_code = 400
            mock_request.return_value.error_type = ERROR_TYPE_SERVER_ERROR
            mock_request.return_value.text = (
                """{"errorCode":"E062108","errorDescription":"User not found","errorMessage":"Cannot find user"}"""
            )
            with self.assertRaises(AuthException) as cm:
                auth.http_client.get(uri="http://test.com", params=False, allow_redirects=True)
            the_exception = cm.exception
            self.assertEqual(the_exception.status_code, 400)
            self.assertEqual(the_exception.error_type, ERROR_TYPE_SERVER_ERROR)
            self.assertEqual(
                the_exception.error_message,
                """{"errorCode":"E062108","errorDescription":"User not found","errorMessage":"Cannot find user"}""",
            )

    def test_validate_session_audience_auto_detection(self):
        """Test that validate_session automatically detects audience when token audience matches project ID"""
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )

        with patch("jwt.get_unverified_header") as mock_get_header, patch("jwt.decode") as mock_decode:
            mock_get_header.return_value = {
                "alg": "ES384",
                "kid": self.public_key_dict["kid"],
            }
            mock_decode.side_effect = [
                {"aud": self.dummy_project_id, "sub": "user123", "exp": 9999999999, "drn": "DS"},
                {"aud": self.dummy_project_id, "sub": "user123", "exp": 9999999999, "drn": "DS"},
            ]

            with patch.object(
                auth,
                "public_keys",
                {self.public_key_dict["kid"]: (mock.Mock(), "ES384")},
            ):
                with patch.object(auth, "_fetch_public_keys"):
                    auth.validate_session("dummy_token")

                    self.assertEqual(mock_decode.call_count, 2)
                    first_call = mock_decode.call_args_list[0]
                    self.assertIn("options", first_call.kwargs)
                    self.assertIn("verify_aud", first_call.kwargs["options"])
                    self.assertFalse(first_call.kwargs["options"]["verify_aud"])
                    second_call = mock_decode.call_args_list[1]
                    self.assertEqual(second_call.kwargs["audience"], self.dummy_project_id)

    def test_validate_session_audience_auto_detection_list(self):
        """Test that validate_session automatically detects audience when token audience is a list containing project ID"""
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )

        with patch("jwt.get_unverified_header") as mock_get_header, patch("jwt.decode") as mock_decode:
            mock_get_header.return_value = {
                "alg": "ES384",
                "kid": self.public_key_dict["kid"],
            }
            mock_decode.side_effect = [
                {
                    "aud": [self.dummy_project_id, "other-audience"],
                    "sub": "user123",
                    "exp": 9999999999,
                    "drn": "DS",
                },
                {
                    "aud": [self.dummy_project_id, "other-audience"],
                    "sub": "user123",
                    "exp": 9999999999,
                    "drn": "DS",
                },
            ]

            with patch.object(
                auth,
                "public_keys",
                {self.public_key_dict["kid"]: (mock.Mock(), "ES384")},
            ):
                with patch.object(auth, "_fetch_public_keys"):
                    auth.validate_session("dummy_token")

                    self.assertEqual(mock_decode.call_count, 2)
                    second_call = mock_decode.call_args_list[1]
                    self.assertEqual(second_call.kwargs["audience"], self.dummy_project_id)

    def test_validate_session_audience_auto_detection_no_match(self):
        """Test that validate_session does not auto-detect audience when token audience doesn't match project ID"""
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )

        with patch("jwt.get_unverified_header") as mock_get_header, patch("jwt.decode") as mock_decode:
            mock_get_header.return_value = {
                "alg": "ES384",
                "kid": self.public_key_dict["kid"],
            }
            mock_decode.side_effect = [
                {"aud": "different-project-id", "sub": "user123", "exp": 9999999999, "drn": "DS"},
                {"aud": "different-project-id", "sub": "user123", "exp": 9999999999, "drn": "DS"},
            ]

            with patch.object(
                auth,
                "public_keys",
                {self.public_key_dict["kid"]: (mock.Mock(), "ES384")},
            ):
                with patch.object(auth, "_fetch_public_keys"):
                    auth.validate_session("dummy_token")

                    self.assertEqual(mock_decode.call_count, 2)
                    second_call = mock_decode.call_args_list[1]
                    self.assertIsNone(second_call.kwargs["audience"])

    def test_validate_session_explicit_audience(self):
        """Test that validate_session uses explicit audience parameter instead of auto-detection"""
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )
        explicit_audience = "explicit-audience"

        with patch("jwt.get_unverified_header") as mock_get_header, patch("jwt.decode") as mock_decode:
            mock_get_header.return_value = {
                "alg": "ES384",
                "kid": self.public_key_dict["kid"],
            }
            mock_decode.return_value = {
                "aud": explicit_audience,
                "sub": "user123",
                "exp": 9999999999,
                "drn": "DS",
            }

            with patch.object(
                auth,
                "public_keys",
                {self.public_key_dict["kid"]: (mock.Mock(), "ES384")},
            ):
                with patch.object(auth, "_fetch_public_keys"):
                    auth.validate_session("dummy_token", audience=explicit_audience)

                    self.assertEqual(mock_decode.call_count, 1)
                    call_args = mock_decode.call_args
                    self.assertEqual(call_args.kwargs["audience"], explicit_audience)

    def test_validate_and_refresh_session_audience_auto_detection(self):
        """Test that validate_and_refresh_session automatically detects audience when token audience matches project ID"""
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )

        with patch("jwt.get_unverified_header") as mock_get_header, patch("jwt.decode") as mock_decode:
            mock_get_header.return_value = {
                "alg": "ES384",
                "kid": self.public_key_dict["kid"],
            }
            mock_decode.side_effect = [
                {"aud": self.dummy_project_id, "sub": "user123", "exp": 9999999999, "drn": "DS"},
                {"aud": self.dummy_project_id, "sub": "user123", "exp": 9999999999, "drn": "DS"},
            ]

            with patch.object(
                auth,
                "public_keys",
                {self.public_key_dict["kid"]: (mock.Mock(), "ES384")},
            ):
                with patch.object(auth, "_fetch_public_keys"):
                    with patch("httpx.post") as mock_post:
                        mock_post.return_value.is_success = True
                        mock_post.return_value.json.return_value = {"sessionJwt": "new_token"}
                        mock_post.return_value.cookies = {}

                        auth.validate_and_refresh_session("dummy_session_token", "dummy_refresh_token")

                        self.assertEqual(mock_decode.call_count, 2)
                        first_call = mock_decode.call_args_list[0]
                        self.assertIn("options", first_call.kwargs)
                        self.assertIn("verify_aud", first_call.kwargs["options"])
                        self.assertFalse(first_call.kwargs["options"]["verify_aud"])
                        second_call = mock_decode.call_args_list[1]
                        self.assertEqual(second_call.kwargs["audience"], self.dummy_project_id)

    def test_validate_session_audience_mismatch_fails(self):
        """Test that validate_session fails when token audience doesn't match project ID and no explicit audience is provided"""
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )

        with patch("jwt.get_unverified_header") as mock_get_header, patch("jwt.decode") as mock_decode:
            mock_get_header.return_value = {
                "alg": "ES384",
                "kid": self.public_key_dict["kid"],
            }
            # First call succeeds (for audience detection), second call fails (for validation with None audience)
            mock_decode.side_effect = [
                {
                    "aud": "different-project-id",
                    "sub": "user123",
                    "exp": 9999999999,
                },  # First call for audience detection
                jwt.InvalidAudienceError("Invalid audience"),  # Second call fails because audience doesn't match
            ]

            with patch.object(
                auth,
                "public_keys",
                {self.public_key_dict["kid"]: (mock.Mock(), "ES384")},
            ):
                with patch.object(auth, "_fetch_public_keys"):
                    with self.assertRaises(AuthException) as cm:
                        auth.validate_session("dummy_token")

                    # Verify the error is about invalid audience
                    self.assertIn("Invalid audience", str(cm.exception))
                    self.assertEqual(mock_decode.call_count, 2)

    def test_http_client_authorization_header_variants(self):
        # Base client without management key
        client = self.make_http_client()
        headers = client.get_default_headers()
        self.assertEqual(headers["Authorization"], f"Bearer {self.dummy_project_id}")

        # With password/pswd only
        headers = client.get_default_headers(pswd="sekret")
        self.assertEqual(headers["Authorization"], f"Bearer {self.dummy_project_id}:sekret")

        # With management key only
        client2 = self.make_http_client(management_key="mkey")
        headers2 = client2.get_default_headers()
        self.assertEqual(headers2["Authorization"], f"Bearer {self.dummy_project_id}:mkey")

        # With both pswd and management key
        headers3 = client2.get_default_headers(pswd="sekret")
        self.assertEqual(
            headers3["Authorization"],
            f"Bearer {self.dummy_project_id}:sekret:mkey",
        )

    def test_compose_url_success(self):
        base = "/otp/send"
        self.assertEqual(Auth.compose_url(base, DeliveryMethod.EMAIL), f"{base}/email")
        self.assertEqual(Auth.compose_url(base, DeliveryMethod.SMS), f"{base}/sms")
        self.assertEqual(Auth.compose_url(base, DeliveryMethod.VOICE), f"{base}/voice")
        self.assertEqual(Auth.compose_url(base, DeliveryMethod.WHATSAPP), f"{base}/whatsapp")

    def test_internal_rate_limit_helpers(self):
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )

        class Resp:
            def __init__(self, ok, status_code, body, headers):
                self.is_success = ok
                self.ok = ok
                self.status_code = status_code
                self._body = body
                self.headers = headers
                self.text = "txt"

            def json(self):
                return self._body

        # _parse_retry_after
        self.assertEqual(auth._parse_retry_after({API_RATE_LIMIT_RETRY_AFTER_HEADER: "7"}), 7)
        self.assertEqual(auth._parse_retry_after({API_RATE_LIMIT_RETRY_AFTER_HEADER: "x"}), 0)

        # _raise_rate_limit_exception with valid JSON
        r1 = Resp(
            ok=False,
            status_code=429,
            body={
                "errorCode": "E130429",
                "errorDescription": "https://docs",
                "errorMessage": "rate",
            },
            headers={API_RATE_LIMIT_RETRY_AFTER_HEADER: "3"},
        )
        with self.assertRaises(RateLimitException) as cm:
            auth._raise_rate_limit_exception(r1)
        ex = cm.exception
        self.assertEqual(ex.status_code, "E130429")
        self.assertEqual(ex.error_type, ERROR_TYPE_API_RATE_LIMIT)
        self.assertEqual(ex.error_description, "https://docs")
        self.assertEqual(ex.error_message, "rate")
        self.assertEqual(ex.rate_limit_parameters, {API_RATE_LIMIT_RETRY_AFTER_HEADER: 3})

        # _raise_rate_limit_exception with invalid JSON
        r2 = Resp(False, 429, "not-a-dict", {API_RATE_LIMIT_RETRY_AFTER_HEADER: "x"})
        with self.assertRaises(RateLimitException) as cm2:
            auth._raise_rate_limit_exception(r2)
        ex2 = cm2.exception
        self.assertEqual(ex2.status_code, HTTPStatus.TOO_MANY_REQUESTS)
        self.assertEqual(ex2.error_type, ERROR_TYPE_API_RATE_LIMIT)
        self.assertEqual(ex2.error_description, ERROR_TYPE_API_RATE_LIMIT)
        self.assertEqual(ex2.error_message, ERROR_TYPE_API_RATE_LIMIT)

        # _raise_from_response with non-429
        r3 = Resp(False, 400, {}, {})
        with self.assertRaises(AuthException):
            auth._raise_from_response(r3)

        # _raise_from_response with 429 invokes rate-limit handler
        r4 = Resp(
            False,
            429,
            {"errorCode": "E130", "errorDescription": "d", "errorMessage": "m"},
            {API_RATE_LIMIT_RETRY_AFTER_HEADER: "2"},
        )
        with self.assertRaises(RateLimitException):
            auth._raise_from_response(r4)

    def test_validate_and_refresh_session_refresh_path(self):
        auth = Auth(
            self.dummy_project_id,
            self.public_key_dict,
            http_client=self.make_http_client(),
        )
        # Force validate_session to fail
        with patch.object(
            Auth,
            "validate_session",
            side_effect=AuthException(400, ERROR_TYPE_SERVER_ERROR, "e"),
        ):
            # Stub refresh network
            with patch("httpx.post") as mock_post:
                net_resp = mock.Mock()
                net_resp.is_success = True
                net_resp.cookies = {"DSR": "cookie"}
                auth._validate_token = lambda token, audience=None: {
                    "iss": "P1",
                    "sub": "u1",
                }
                net_resp.json.return_value = {"sessionJwt": "s", "refreshJwt": "r"}
                mock_post.return_value = net_resp
                out = auth.validate_and_refresh_session("bad", refresh_token="r0")
                self.assertEqual(out["projectId"], "P1")

    def test_validate_token_public_key_not_found(self):
        auth = Auth(
            self.dummy_project_id,
            None,
            http_client=self.make_http_client(),
        )
        # ensure public keys empty and fetching sets nothing
        auth.public_keys = {}
        with patch.object(
            Auth,
            "_fetch_public_keys",
            side_effect=lambda self=auth: setattr(auth, "public_keys", {}),
        ):
            with patch("descope._auth_base.jwt.get_unverified_header") as mock_hdr:
                mock_hdr.return_value = {"alg": "ES384", "kid": "unknown"}
                with self.assertRaises(AuthException) as cm:
                    auth._validate_token("any")
                self.assertIn("public key not found", str(cm.exception).lower())

    def test_validate_token_decode_time_errors(self):
        auth = Auth(
            self.dummy_project_id,
            None,
            http_client=self.make_http_client(),
        )
        # Prepare a fake key entry and matching header
        auth.public_keys = {"kid": (SimpleNamespace(key="k"), "ES384")}
        with (
            patch("descope._auth_base.jwt.get_unverified_header") as mock_hdr,
            patch("descope._auth_base.jwt.decode") as mock_dec,
        ):
            mock_hdr.return_value = {"alg": "ES384", "kid": "kid"}
            from jwt import ImmatureSignatureError

            mock_dec.side_effect = ImmatureSignatureError("early")
            with self.assertRaises(AuthException) as cm:
                auth._validate_token("tok")
            self.assertEqual(cm.exception.status_code, 400)

    def test_validate_token_success(self):
        auth = Auth(
            self.dummy_project_id,
            None,
            http_client=self.make_http_client(),
        )
        auth.public_keys = {"kid": (SimpleNamespace(key="k"), "ES384")}
        with (
            patch("descope._auth_base.jwt.get_unverified_header") as mock_hdr,
            patch("descope._auth_base.jwt.decode") as mock_dec,
        ):
            mock_hdr.return_value = {"alg": "ES384", "kid": "kid"}
            mock_dec.return_value = {"sub": "u"}
            out = auth._validate_token("tok")
            self.assertEqual(out["jwt"], "tok")


class TestAuthMLDSA(common.DescopeTest):
    PROTOCOL_HEADER = "x-descope-protocol-version"

    @staticmethod
    def _key_set(*jwks) -> str:
        return json.dumps({"keys": list(jwks)})

    @staticmethod
    def _keys_routes(v3, v2=(500, "")):
        """Patch httpx.get to answer the v3 and v2 keys routes with ``(status, body)``; returns (patcher, urls)."""
        urls = []

        def fake_get(url, *args, **kwargs):
            urls.append(url)
            status, body = v3 if "/v3/keys/" in url else v2
            return mock.Mock(is_success=200 <= status < 300, status_code=status, text=body)

        return patch("httpx.get", side_effect=fake_get), urls

    def _auth_with_keys(self, *jwks) -> Auth:
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        auth._load_public_keys(self._key_set(*jwks))
        return auth

    @requires_mldsa
    def test_mldsa_session_token_verifies(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        token = mldsa_token(session_claims(self.dummy_project_id))
        get, urls = self._keys_routes((200, self._key_set(MLDSA_PUBLIC_JWK, RSA_PUBLIC_JWK)))
        with get:
            res = auth.validate_session(token)
        self.assertEqual(res["userId"], "user-id")
        self.assertEqual(res[SESSION_TOKEN_NAME]["jwt"], token)
        self.assertEqual(urls, [f"{common.DEFAULT_BASE_URL}{EndpointsV3.public_key_path}/{self.dummy_project_id}"])
        self.assertTrue(auth.holds_mldsa_key())

    @requires_mldsa
    def test_mldsa_token_signature_and_claims_are_validated(self):
        auth = self._auth_with_keys(MLDSA_PUBLIC_JWK)
        token = mldsa_token(session_claims(self.dummy_project_id))
        signing_input, signature = token.rsplit(".", 1)
        forged = unsigned_token(
            {"alg": "ML-DSA-44", "kid": "mldsa-kid", "typ": "JWT"}, session_claims(self.dummy_project_id, sub="other")
        )
        with self.assertRaises(AuthException) as cm:
            auth.validate_session(f"{forged}.{signature}")
        self.assertIsInstance(cm.exception.__cause__, jwt.InvalidSignatureError)
        with self.assertRaises(AuthException) as cm:
            auth.validate_session(f"{signing_input}.{b64url(bytes(2420))}")
        self.assertIsInstance(cm.exception.__cause__, jwt.InvalidSignatureError)

        expired = mldsa_token(session_claims(self.dummy_project_id, exp=int(time.time()) - 60))
        with self.assertRaises(AuthException) as cm:
            auth.validate_session(expired)
        self.assertEqual(cm.exception.status_code, 401)
        with self.assertRaises(AuthException) as cm:
            auth.validate_session(mldsa_token(session_claims(self.dummy_project_id, aud="other")))
        self.assertIsInstance(cm.exception.__cause__, jwt.InvalidAudienceError)
        project_aud = mldsa_token(session_claims(self.dummy_project_id, aud=[self.dummy_project_id, "other"]))
        self.assertEqual(auth.validate_session(project_aud)["userId"], "user-id")

    @requires_mldsa
    def test_token_alg_must_match_key_alg(self):
        auth = self._auth_with_keys(MLDSA_PUBLIC_JWK, RSA_PUBLIC_JWK)
        claims = session_claims(self.dummy_project_id)
        rsa_pem = RSA_PRIVATE_KEY.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        hs256_input = unsigned_token({"alg": "HS256", "kid": "rsa-kid", "typ": "JWT"}, claims)
        tokens = {
            "ML-DSA-44 token with an RS256 kid": mldsa_token(claims, kid="rsa-kid"),
            "RS256 token with an ML-DSA-44 kid": rsa_token(claims, kid="mldsa-kid"),
            "none": unsigned_token({"alg": "none", "kid": "rsa-kid", "typ": "JWT"}, claims) + ".",
            "HS256 keyed with the RSA public key": (
                f"{hs256_input}.{b64url(hmac.new(rsa_pem, hs256_input.encode(), hashlib.sha256).digest())}"
            ),
        }
        for name, token in tokens.items():
            with self.subTest(name):
                self.assertRaises(AuthException, auth.validate_session, token)
        self.assertEqual(auth.validate_session(rsa_token(claims))["userId"], "user-id")

    def test_v3_keys_route_missing_falls_back_to_v2(self):
        v3_answers = {
            "404": (404, '{"errorCode":"E011004"}'),
            "HTML page": (200, "<html><body>Not Found</body></html>"),
            "JSON without keys": (200, '{"error":"not found"}'),
        }
        for name, v3 in v3_answers.items():
            with self.subTest(name):
                auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
                get, urls = self._keys_routes(v3, (200, self._key_set(RSA_PUBLIC_JWK)))
                with get:
                    res = auth.validate_session(rsa_token(session_claims(self.dummy_project_id)))
                self.assertEqual(res["userId"], "user-id")
                self.assertEqual(
                    [url.removeprefix(common.DEFAULT_BASE_URL) for url in urls],
                    [
                        f"{EndpointsV3.public_key_path}/{self.dummy_project_id}",
                        f"{EndpointsV2.public_key_path}/{self.dummy_project_id}",
                    ],
                )
                self.assertFalse(auth.holds_mldsa_key())

    @requires_mldsa
    def test_v3_keys_failure_or_empty_set_keeps_cached_keys(self):
        for name, v3 in {"500": (500, "boom"), "empty keys": (200, '{"keys":[]}')}.items():
            with self.subTest(name):
                auth = self._auth_with_keys(MLDSA_PUBLIC_JWK)
                get, urls = self._keys_routes(v3, (200, self._key_set(RSA_PUBLIC_JWK)))
                with get:
                    self.assertRaises(AuthException, auth._fetch_public_keys)
                self.assertEqual(len(urls), 1)
                self.assertIn("mldsa-kid", auth.public_keys)
                self.assertTrue(auth.holds_mldsa_key())

        auth = self._auth_with_keys(MLDSA_PUBLIC_JWK)
        with patch("httpx.get", side_effect=httpx.ConnectError("down")) as mock_get:
            self.assertRaises(httpx.ConnectError, auth._fetch_public_keys)
        self.assertEqual(mock_get.call_count, 1)
        self.assertIn("mldsa-kid", auth.public_keys)

    @requires_mldsa
    def test_protocol_version_header_only_while_mldsa_key_cached(self):
        client = DescopeClient(self.dummy_project_id)
        auth_http, mgmt_http = client._auth_http_client, client._mgmt_http_client
        self.assertNotIn(self.PROTOCOL_HEADER, auth_http.get_default_headers())

        client._auth._load_public_keys(self._key_set(RSA_PUBLIC_JWK))
        self.assertNotIn(self.PROTOCOL_HEADER, auth_http.get_default_headers())

        client._auth._load_public_keys(self._key_set(RSA_PUBLIC_JWK, MLDSA_PUBLIC_JWK))
        self.assertEqual(auth_http.get_default_headers()[self.PROTOCOL_HEADER], "2")
        self.assertEqual(mgmt_http.get_default_headers()[self.PROTOCOL_HEADER], "2")
        with patch("httpx.get") as mock_get:
            mock_get.return_value = mock.Mock(is_success=True, status_code=200)
            auth_http.get("/v1/auth/me")
        self.assertEqual(mock_get.call_args.kwargs["headers"][self.PROTOCOL_HEADER], "2")

        client._auth._load_public_keys(self._key_set(RSA_PUBLIC_JWK))
        self.assertNotIn(self.PROTOCOL_HEADER, auth_http.get_default_headers())
        self.assertNotIn(self.PROTOCOL_HEADER, mgmt_http.get_default_headers())

    @requires_mldsa
    def test_protocol_version_header_never_sent_with_pinned_public_key(self):
        for pinned in (RSA_PUBLIC_JWK, MLDSA_PUBLIC_JWK):
            with self.subTest(pinned["alg"]):
                client = DescopeClient(self.dummy_project_id, public_key=pinned)
                client._auth._load_public_keys(self._key_set(MLDSA_PUBLIC_JWK, RSA_PUBLIC_JWK))
                self.assertNotIn(self.PROTOCOL_HEADER, client._auth_http_client.get_default_headers())
                self.assertNotIn(self.PROTOCOL_HEADER, client._mgmt_http_client.get_default_headers())

        # A pinned ML-DSA-44 key verifies without fetching keys
        client = DescopeClient(self.dummy_project_id, public_key=MLDSA_PUBLIC_JWK)
        with patch("httpx.get", side_effect=AssertionError("keys must not be fetched")):
            res = client.validate_session(mldsa_token(session_claims(self.dummy_project_id)))
        self.assertEqual(res["userId"], "user-id")

    def test_validate_and_refresh_session_refreshes_without_session(self):
        """An ML-DSA session token is never a cookie, so only the refresh token may arrive."""
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        with patch.object(auth, "refresh_session", return_value={"ok": 1}) as mock_refresh:
            self.assertEqual(auth.validate_and_refresh_session(None, "refresh-jwt"), {"ok": 1})
        mock_refresh.assert_called_once_with("refresh-jwt", None)
        self.assertRaises(AuthException, auth.validate_and_refresh_session, None, None)

    def test_mldsa_key_skipped_when_runtime_lacks_mldsa(self):
        auth = Auth(self.dummy_project_id, http_client=self.make_http_client())
        # Runs for real on a cryptography without ML-DSA; elsewhere the import is patched away
        no_mldsa = nullcontext() if MLDSA_PRIVATE_KEY is None else patch("descope._auth_base.MLDSA44PublicKey", None)
        with no_mldsa:
            auth._load_public_keys(self._key_set(MLDSA_PUBLIC_JWK, RSA_PUBLIC_JWK))
        self.assertNotIn("mldsa-kid", auth.public_keys)
        self.assertIn("rsa-kid", auth.public_keys)
        self.assertFalse(auth.holds_mldsa_key())

    @requires_mldsa
    def test_only_mldsa44_public_akp_keys_load(self):
        without_pub = {k: v for k, v in MLDSA_PUBLIC_JWK.items() if k != "pub"}
        invalid = {
            "ML-DSA-65": dict(MLDSA_PUBLIC_JWK, alg="ML-DSA-65"),
            "private key": dict(MLDSA_PUBLIC_JWK, priv=b64url(bytes(32))),
            "short pub": dict(MLDSA_PUBLIC_JWK, pub=b64url(bytes(32))),
            "missing pub": without_pub,
            "EC kty with ML-DSA-44 alg": dict(self.public_key_dict, alg="ML-DSA-44"),
        }
        for name, jwk in invalid.items():
            with self.subTest(name):
                self.assertRaises(AuthException, Auth._validate_and_load_public_key, jwk)
        kid, _, alg = Auth._validate_and_load_public_key(MLDSA_PUBLIC_JWK)
        self.assertEqual((kid, alg), ("mldsa-kid", "ML-DSA-44"))


if __name__ == "__main__":
    unittest.main()
