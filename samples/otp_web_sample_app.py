import json

from flask import Flask, Response, jsonify, request

from descope import (
    COOKIE_DATA_NAME,
    REFRESH_SESSION_COOKIE_NAME,
    REFRESH_SESSION_TOKEN_NAME,
    SESSION_COOKIE_NAME,
    SESSION_TOKEN_NAME,
    AuthException,
    DeliveryMethod,
    DescopeClient,
)
from descope.flask import set_cookie_on_response

APP = Flask(__name__)

PROJECT_ID = ""

# SECURITY WARNING: skip_verify=True disables TLS certificate verification
# ONLY use this for local development with self-signed certificates
# NEVER use skip_verify=True in production - remove this parameter for production
descope_client = DescopeClient(PROJECT_ID, skip_verify=True)


class Error(Exception):
    def __init__(self, error, status_code):
        self.error = error
        self.status_code = status_code


@APP.errorhandler(Error)
def handle_auth_error(ex):
    response = jsonify(ex.error)
    response.status_code = ex.status_code
    return response


@APP.route("/otp/signup", methods=["POST"])
def signup():
    data = request.get_json(force=True)
    email = data.get("email", None)
    name = data.get("name", None)
    if not email:
        return Response("Unauthorized", 401)

    try:
        user = {"name": name, "phone": "", "email": email}
        descope_client.otp.sign_up(DeliveryMethod.EMAIL, email, user)
    except AuthException:
        return Response("Unauthorized", 401)

    return Response("This is SignUp API handling", 200)


@APP.route("/otp/signin", methods=["POST"])
def signin():
    data = request.get_json(force=True)
    email = data.get("email", None)
    if not email:
        return Response("Unauthorized, missing email", 401)

    try:
        descope_client.otp.sign_in(DeliveryMethod.EMAIL, email)
    except AuthException:
        return Response("Unauthorized, something went wrong when sending email", 401)

    return Response("This is SignIn API handling", 200)


@APP.route("/api/signuporin", methods=["POST"])
def signuporin():
    data = request.get_json(force=True)
    email = data.get("email", None)
    if not email:
        return Response("Unauthorized, missing email", 401)

    try:
        descope_client.otp.sign_up_or_in(DeliveryMethod.EMAIL, email)
    except AuthException:
        return Response("Unauthorized, something went wrong when sending email", 401)

    return Response("This is SignUpOrIn API handling", 200)


@APP.route("/otp/verify", methods=["POST"])
def verify():
    data = request.get_json(force=True)
    email = data.get("email", None)
    code = data.get("code", None)
    if not code or not email:
        return Response("Unauthorized", 401)

    try:
        jwt_response = descope_client.otp.verify_code(DeliveryMethod.EMAIL, email, code)
    except AuthException:
        return Response("Unauthorized", 401)

    response = Response(
        f"This is Verify code API handling, info example: {json.dumps(jwt_response)}",
        200,
    )

    set_cookie_on_response(response, jwt_response[SESSION_TOKEN_NAME], jwt_response[COOKIE_DATA_NAME])
    set_cookie_on_response(
        response,
        jwt_response[REFRESH_SESSION_TOKEN_NAME],
        jwt_response[COOKIE_DATA_NAME],
    )

    return response


# This needs authentication
@APP.route("/api/private", methods=["POST"])
def private():
    cookies = request.cookies.copy()
    # ML-DSA session tokens are never cookies: the client sends them as "Authorization: Bearer <token>"
    session_token = cookies.get(SESSION_COOKIE_NAME, None) or request.headers.get("Authorization", "").removeprefix(
        "Bearer "
    )
    refresh_token = cookies.get(REFRESH_SESSION_COOKIE_NAME, None)
    try:
        jwt_response = descope_client.validate_and_refresh_session(session_token, refresh_token)
    except AuthException:
        return Response("Access denied", 401)

    response = Response("This is a private API and you must be authenticated to see this", 200)

    if jwt_response.get(COOKIE_DATA_NAME, None):
        set_cookie_on_response(response, jwt_response[SESSION_TOKEN_NAME], jwt_response[COOKIE_DATA_NAME])

    return response


@APP.route("/api/logout")
def logout():
    cookies = request.cookies.copy()
    refresh_token = cookies.get(REFRESH_SESSION_COOKIE_NAME)
    try:
        descope_client.logout(refresh_token)
    except AuthException as e:
        return Response(f"Logout failed {e}", e.status_code)

    response = Response("This is Logout API handling", 200)
    response.delete_cookie(SESSION_COOKIE_NAME)
    response.delete_cookie(REFRESH_SESSION_COOKIE_NAME)
    return response


# This doesn't need authentication
@APP.route("/")
def home():
    return "OK"


if __name__ == "__main__":
    APP.run(host="0.0.0.0", port=9000)
