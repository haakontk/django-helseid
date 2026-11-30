import datetime
import logging
from urllib.parse import urlencode

import requests
from django.conf import settings
from django.contrib.auth import authenticate, login as django_login, logout as django_logout
from django.http import HttpResponse
from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.csrf import csrf_protect
from django.views.decorators.http import require_POST
from requests_oauth2client import BearerToken
from requests_oauth2client.exceptions import (
    AuthorizationResponseError,
    InvalidAuthResponse,
    OAuth2Error,
)
from requests_oauth2client.serializers import AuthorizationRequestSerializer
from requests_oauth2client.tokens import InvalidIdToken

from .utils import get_helseid_client, get_session_lifetime

logger = logging.getLogger(__name__)

# The only callback parameters handed to requests_oauth2client. It passes every
# parameter it gets on to AuthorizationResponse, where names such as `issuer`
# or `nonce` would collide with the values we expect.
CALLBACK_PARAMS = ("code", "state", "iss", "error", "error_description")

# How far HelseID's clock may be ahead of ours.
CLOCK_SKEW = datetime.timedelta(seconds=60)


def home(request):
    return render(request, "helseid/home.html")


def _authorization_request(client):
    return client.authorization_request(
        scope=" ".join(settings.HELSEID["SCOPE"]),
        prompt='login',
        # Not passed on by the library. Makes a callback without `iss` fail (RFC 9207).
        authorization_response_iss_parameter_supported=client.authorization_response_iss_parameter_supported,
    )


@never_cache
def login(request):
    try:
        client = get_helseid_client(request)
        az_request = _authorization_request(client)
        serializer = AuthorizationRequestSerializer()
        request.session["helseid_az_request"] = serializer.dumps(az_request).decode()
        par_response = client.pushed_authorization_request(az_request)
    except OAuth2Error as e:
        logger.error("HelseID rejected the PAR request: %s: %s", type(e).__name__, e)
        return HttpResponse("Failed to initiate login.", status=500)
    except requests.RequestException as e:
        logger.error("Could not reach HelseID: %s", type(e).__name__)
        return HttpResponse("Failed to initiate login.", status=502)
    return redirect(par_response.uri)


def _check_claims(client, token, az_request, id_token):
    """
    Checks that requests_oauth2client skips. It verifies most claims only if
    they are present, and the issuer not at all, as validate_callback() leaves
    az_response.issuer empty.
    """
    def require(condition, message):
        if not condition:
            raise InvalidIdToken(message, id_token, token)

    now = datetime.datetime.now(datetime.timezone.utc)
    require(token.token_type.lower() == "dpop", "access token is not DPoP-bound")
    require(az_request.issuer and id_token.issuer == az_request.issuer, "unexpected issuer")
    require(id_token.audiences == [client.client_id], "unexpected audience")
    require(id_token.subject, "missing sub")
    require(id_token.expires_at is not None, "missing exp")
    require(id_token.issued_at is not None, "missing iat")
    require(id_token.issued_at <= now + CLOCK_SKEW, "issued in the future")
    require(id_token.auth_datetime is not None, "missing auth_time")
    require(id_token.auth_datetime <= now + CLOCK_SKEW, "auth_time in the future")
    require(id_token.auth_datetime + get_session_lifetime() > now, "authentication is too old")


def _validate_id_token(client, token, az_request, az_response):
    """Validate the ID Token and return it. Raises on any failure."""
    # requests_oauth2client's DPoPToken.validate_id_token() does all its checks
    # and then fails with TypeError when it rebuilds the DPoPToken. A BearerToken
    # runs the same checks without that bug, so no exception has to be ignored.
    validated = BearerToken(
        access_token=token.access_token,
        id_token=token.id_token,
    ).validate_id_token(client, az_response)
    id_token = validated.id_token

    _check_claims(client, token, az_request, id_token)
    return id_token


@never_cache
def auth(request):
    # Removed up front: an authorization request is good for one callback only.
    az_request_data = request.session.pop("helseid_az_request", None)
    request.session.pop("helseid_dpop_key", None)
    if not az_request_data:
        return HttpResponse("Missing authentication session data.", status=400)

    az_request = AuthorizationRequestSerializer().loads(az_request_data.encode())
    params = {k: request.GET[k] for k in CALLBACK_PARAMS if k in request.GET}

    # Exception messages can contain state, tokens or codes: log the type only.
    try:
        az_response = az_request.validate_callback(f"?{urlencode(params)}")
    except AuthorizationResponseError as e:
        logger.warning("HelseID returned an authorization error: %s", type(e).__name__)
        return HttpResponse("Login was cancelled or denied.", status=403)
    except InvalidAuthResponse as e:
        logger.warning("Invalid HelseID callback: %s", type(e).__name__)
        return HttpResponse("Invalid login response.", status=400)

    try:
        client = get_helseid_client(request)
        token = client.authorization_code(az_response, validate=False)
    except requests.RequestException as e:
        logger.error("Could not reach HelseID: %s", type(e).__name__)
        return HttpResponse("Could not complete login.", status=502)
    except OAuth2Error as e:
        logger.error("HelseID rejected the token request: %s", type(e).__name__)
        return HttpResponse("Could not complete login.", status=400)

    # ValueError covers InvalidIdToken and jwskate's errors; AttributeError is
    # what jwskate raises for headers and claims of the wrong type.
    try:
        id_token = _validate_id_token(client, token, az_request, az_response)
    except (ValueError, AttributeError) as e:
        logger.error("HelseID ID token rejected: %s", type(e).__name__)
        return HttpResponse("Authentication failed.", status=403)

    user = authenticate(request, id_token_payload=id_token)
    if not user:
        return HttpResponse("Authentication failed.", status=403)

    django_login(request, user)
    # Counted from the authentication, not from now
    request.session.set_expiry(id_token.auth_datetime + get_session_lifetime())
    return redirect(getattr(settings, "LOGIN_REDIRECT_URL", "/"))


@require_POST
@csrf_protect
def logout(request):
    # implement this later
    # client = get_helseid_client(request)
    # end_session_endpoint = client.server_metadata.get("end_session_endpoint")

    # 1. Clear the local Django session
    django_logout(request)

    # implement this later
    # 2. Redirect to HelseID to clear the SSO session
    # if end_session_endpoint:
    #     return redirect(end_session_endpoint)

    return redirect("/")
