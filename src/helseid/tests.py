from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import requests
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client, RequestFactory, SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from jwskate import InvalidSignature, Jwk, Jwt
from requests_oauth2client import AuthorizationResponse, BearerToken, DPoPToken, OAuth2Client
from requests_oauth2client.exceptions import InvalidGrant
from requests_oauth2client.serializers import AuthorizationRequestSerializer
from requests_oauth2client.tokens import MismatchingIdTokenAlg

from .backends import HPR_NUMBER_CLAIM, HelseIDBackend
from .checks import check_helseid_settings
from .models import HelseIDProfile
from .utils import HPR_NUMBER_SCOPE, REQUEST_TIMEOUT, CustomPrivateKeyJwt, get_helseid_client
from .views import _authorization_request

ISSUER = 'https://helseid-sts.test.nhn.no'
STS_KEY = Jwk.generate(kty='RSA', key_size=2048, kid='sts-key')
CLIENT_JWK = dict(Jwk.generate(kty='EC', crv='P-256', alg='ES256', kid='test-key-1'))
HELSEID_SETTINGS = {
    'CLIENT_ID': 'test-client',
    'CLIENT_SECRET': CLIENT_JWK,
    'SCOPE': ['openid'],
    'ENVIRONMENT': 'test',
}


def make_client(jwks_algs=('PS256', 'RS256'), **extra_settings):
    """A client from get_helseid_client, with HelseID's responses mocked (no network)."""
    cache.clear()
    metadata = MagicMock()
    metadata.json.return_value = {
        'issuer': ISSUER,
        'authorization_endpoint': f'{ISSUER}/connect/authorize',
        'token_endpoint': f'{ISSUER}/connect/token',
        'pushed_authorization_request_endpoint': f'{ISSUER}/connect/par',
        'jwks_uri': f'{ISSUER}/.well-known/openid-configuration/jwks',
        'authorization_response_iss_parameter_supported': True,
    }
    # HelseID lists the same key (same kid) once per algorithm.
    public_key = dict(STS_KEY.public_jwk())
    jwks = MagicMock()
    jwks.json.return_value = {'keys': [{**public_key, 'alg': alg, 'use': 'sig'} for alg in jwks_algs]}
    try:
        with (
            override_settings(HELSEID={**HELSEID_SETTINGS, **extra_settings}),
            patch('helseid.utils.requests.get', return_value=metadata) as get_metadata,
            patch('requests.Session.get', return_value=jwks) as get_jwks,
        ):
            client = get_helseid_client(RequestFactory().get('/login/'))
    finally:
        cache.clear()
    assert get_metadata.call_args.kwargs['timeout'] == REQUEST_TIMEOUT
    assert get_jwks.call_args.kwargs['timeout'] == REQUEST_TIMEOUT
    return client


def make_id_token(alg='PS256', key=STS_KEY, **claims):
    now = int(datetime.now(timezone.utc).timestamp())
    claims = {
        'iss': ISSUER,
        'aud': 'test-client',
        'sub': 'user-1',
        'nonce': 'nonce',
        'iat': now,
        'exp': now + 300,
        'auth_time': now,
        **claims,
    }
    return str(Jwt.sign({k: v for k, v in claims.items() if v is not None}, key=key, alg=alg))


@override_settings(
    AUTHENTICATION_BACKENDS=['helseid.backends.HelseIDBackend'],
    LOGIN_REDIRECT_URL='/',
)
class HelseIDAuthTests(TestCase):
    """Runs the real views; only HelseID's HTTP responses are replaced."""

    def setUp(self):
        self.client = Client(raise_request_exception=False)
        self.user = get_user_model().objects.create_user(username='testuser')
        self.oauth_client = make_client()
        with override_settings(HELSEID=HELSEID_SETTINGS):
            self.az_request = _authorization_request(self.oauth_client)

    def _store_az_request(self):
        session = self.client.session
        session['helseid_az_request'] = AuthorizationRequestSerializer().dumps(self.az_request).decode()
        session.save()

    def _callback(self, params=None, token_error=None, id_token=None, token_type='DPoP', **token_kwargs):
        """Send the browser back from HelseID and return our response."""
        self._store_az_request()
        token_kwargs.setdefault('nonce', self.az_request.nonce)
        token = DPoPToken(
            access_token='access-token',
            id_token=id_token or make_id_token(**token_kwargs),
            _dpop_key=self.az_request.dpop_key,
            token_type=token_type,
        )
        query = {'code': 'code', 'state': self.az_request.state, 'iss': ISSUER, **(params or {})}
        query = {k: v for k, v in query.items() if v is not None}
        with (
            patch('helseid.views.get_helseid_client', return_value=self.oauth_client),
            patch.object(OAuth2Client, 'authorization_code', side_effect=token_error, return_value=token),
        ):
            return self.client.get(reverse('auth'), query)

    def assertLoginRejected(self, response, status):
        self.assertEqual(response.status_code, status)
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_login_creates_user_and_profile(self):
        response = self._callback(
            sub='new-subject', given_name='Test', family_name='User',
            **{'helseid://claims/hpr/hpr_number': '123456789'},
        )
        self.assertRedirects(response, reverse('home'))
        user = get_user_model().objects.get(username='new-subject')
        self.assertEqual((user.first_name, user.last_name), ('Test', 'User'))
        self.assertEqual(user.helseidprofile.subject, 'new-subject')
        self.assertEqual(user.helseidprofile.hpr_number, '123456789')
        self.assertEqual(int(self.client.session['_auth_user_id']), user.pk)

    def test_session_expiry_is_two_hours_from_auth_time(self):
        auth_time = datetime.now(timezone.utc) - timedelta(minutes=10)
        self._callback(auth_time=int(auth_time.timestamp()))
        self.assertAlmostEqual(
            self.client.session.get_expiry_date(),
            auth_time + timedelta(hours=2),
            delta=timedelta(seconds=5),
        )

    @override_settings(LOGIN_REDIRECT_URL='/custom/dashboard/')
    def test_custom_login_redirect_url(self):
        self.assertRedirects(self._callback(), '/custom/dashboard/', fetch_redirect_response=False)

    def test_inactive_user_cannot_log_in(self):
        self.user.is_active = False
        self.user.save()
        HelseIDProfile.objects.create(user=self.user, subject='user-1')
        self.assertLoginRejected(self._callback(), 403)

    def test_deactivated_user_loses_existing_session(self):
        self.assertEqual(HelseIDBackend().get_user(self.user.pk), self.user)
        self.user.is_active = False
        self.user.save()
        self.assertIsNone(HelseIDBackend().get_user(self.user.pk))

    def test_failed_profile_creation_leaves_no_user(self):
        with patch('helseid.backends.HelseIDProfile.objects.create', side_effect=RuntimeError):
            self._callback()
        self.assertFalse(get_user_model().objects.filter(username='user-1').exists())

    def test_invalid_id_tokens_are_rejected(self):
        forged_key = Jwk.generate(kty='RSA', key_size=2048, kid='sts-key')
        cases = {
            'wrong issuer': {'iss': 'https://evil.example'},
            'missing issuer': {'iss': None},
            'wrong audience': {'aud': 'other-client'},
            'wrong nonce': {'nonce': 'other'},
            'missing nonce': {'nonce': None},
            'expired': {'exp': 1},
            'missing audience': {'aud': None},
            'extra audience': {'aud': ['test-client', 'other-client']},
            'missing subject': {'sub': None},
            'missing expiry': {'exp': None},
            'missing iat': {'iat': None},
            'iat in the future': {'iat': 9999999999},
            'auth_time in the future': {'auth_time': 9999999999},
            'auth_time too old': {'auth_time': 1760000000},
            'missing auth_time': {'auth_time': None},
            'malformed auth_time': {'auth_time': 'now'},
            'forged signature': {'key': forged_key},
            'wrong algorithm': {'alg': 'RS256'},
        }
        for name, kwargs in cases.items():
            with self.subTest(name):
                self.assertLoginRejected(self._callback(**kwargs), 403)
        self.assertFalse(HelseIDProfile.objects.exists())

    def test_access_token_must_be_dpop_bound(self):
        self.assertLoginRejected(self._callback(token_type='Bearer'), 403)

    def test_session_lifetime_setting(self):
        auth_time = datetime.now(timezone.utc) - timedelta(minutes=10)
        with override_settings(HELSEID={**HELSEID_SETTINGS, 'SESSION_LIFETIME': 1800}):
            self._callback(auth_time=int(auth_time.timestamp()))
        self.assertAlmostEqual(
            self.client.session.get_expiry_date(),
            auth_time + timedelta(minutes=30),
            delta=timedelta(seconds=5),
        )

    def test_authentication_older_than_the_session_lifetime_is_rejected(self):
        auth_time = datetime.now(timezone.utc) - timedelta(minutes=10)
        with override_settings(HELSEID={**HELSEID_SETTINGS, 'SESSION_LIFETIME': 300}):
            self.assertLoginRejected(self._callback(auth_time=int(auth_time.timestamp())), 403)

    def _login_with_hpr(self, hpr_number, scope):
        with override_settings(HELSEID={**HELSEID_SETTINGS, 'SCOPE': scope}):
            response = self._callback(**{HPR_NUMBER_CLAIM: hpr_number})
        self.assertEqual(response.status_code, 302)
        return HelseIDProfile.objects.get(subject='user-1').hpr_number

    def test_hpr_number_follows_helseid_on_every_login(self):
        scope = ['openid', HPR_NUMBER_SCOPE]
        self.assertEqual(self._login_with_hpr('111', scope), '111')
        with self.assertLogs('helseid', 'WARNING') as logs:
            self.assertEqual(self._login_with_hpr('222', scope), '222')
            self.assertIsNone(self._login_with_hpr(None, scope))
        self.assertNotIn('222', ''.join(logs.output))
        for invalid in ('', 333, ['333']):
            with self.subTest(invalid):
                self.assertIsNone(self._login_with_hpr(invalid, scope))

    def test_hpr_number_is_kept_without_the_scope(self):
        HelseIDProfile.objects.create(user=self.user, subject='user-1', hpr_number='111')
        self.assertEqual(self._login_with_hpr(None, ['openid']), '111')

    def test_type_error_during_validation_is_not_ignored(self):
        with patch.object(BearerToken, 'validate_id_token', side_effect=TypeError):
            self.assertLoginRejected(self._callback(), 500)

    def test_cancelled_login(self):
        response = self._callback({'code': None, 'error': 'access_denied'})
        self.assertLoginRejected(response, 403)

    def test_invalid_callbacks_are_rejected(self):
        for params in ({'state': 'other'}, {'state': None}, {'code': None}, {'iss': 'https://evil.example'}, {'iss': None}):
            with self.subTest(params):
                self.assertLoginRejected(self._callback(params), 400)

    def test_unknown_callback_parameters_are_ignored(self):
        response = self._callback({'nonce': 'x', 'issuer': 'https://evil.example', 'dpop_key': 'x'})
        self.assertRedirects(response, reverse('home'))

    def test_az_request_is_single_use(self):
        for params in ({}, {'state': 'other'}, {'error': 'access_denied'}):
            with self.subTest(params):
                self._callback(params)
                self.assertNotIn('helseid_az_request', self.client.session)
                self.assertEqual(self.client.get(reverse('auth'), {'code': 'code'}).status_code, 400)

    def test_token_endpoint_errors(self):
        error = InvalidGrant(MagicMock(), self.oauth_client, 'invalid_grant')
        self.assertLoginRejected(self._callback(token_error=error), 400)
        self.assertLoginRejected(self._callback(token_error=requests.ConnectionError()), 502)

    def test_secrets_are_not_logged(self):
        with self.assertLogs('helseid', 'WARNING') as logs:
            self._callback({'state': 'other'})
            self._callback(iss='https://evil.example')
        output = '\n'.join(logs.output)
        for secret in (self.az_request.state, self.az_request.nonce, 'access-token', 'eyJ'):
            self.assertNotIn(secret, output)

    def test_auth_response_is_not_cached(self):
        self.assertIn('no-store', self._callback()['Cache-Control'])

    @override_settings(HELSEID=HELSEID_SETTINGS)
    def test_login_redirects_to_helseid_and_is_not_cached(self):
        par_response = MagicMock(uri=f'{ISSUER}/connect/authorize?request_uri=x')
        with (
            patch('helseid.views.get_helseid_client', return_value=self.oauth_client),
            patch.object(OAuth2Client, 'pushed_authorization_request', return_value=par_response),
        ):
            response = self.client.get(reverse('login'))
        self.assertRedirects(response, par_response.uri, fetch_redirect_response=False)
        self.assertIn('no-store', response['Cache-Control'])
        self.assertIn('helseid_az_request', self.client.session)

    @override_settings(HELSEID=HELSEID_SETTINGS)
    def test_login_errors_do_not_log_the_response_body(self):
        error = InvalidGrant(MagicMock(text='secret-body'), self.oauth_client, 'invalid_request')
        for exception, status in ((error, 500), (requests.ConnectionError(), 502)):
            with (
                self.subTest(status),
                patch('helseid.views.get_helseid_client', return_value=self.oauth_client),
                patch.object(OAuth2Client, 'pushed_authorization_request', side_effect=exception),
                self.assertLogs('helseid', 'ERROR') as logs,
            ):
                self.assertEqual(self.client.get(reverse('login')).status_code, status)
                self.assertNotIn('secret-body', '\n'.join(logs.output))

    def test_logout_view_clears_session(self):
        self.client.force_login(self.user)
        self.assertIn('_auth_user_id', self.client.session)

        response = self.client.post(reverse('logout'))

        self.assertRedirects(response, reverse('home'))
        self.assertNotIn('_auth_user_id', self.client.session)

    def test_logout_rejects_get(self):
        self.client.force_login(self.user)
        response = self.client.get(reverse('logout'))
        self.assertEqual(response.status_code, 405)
        self.assertIn('_auth_user_id', self.client.session)

class HelseIDSystemCheckTests(TestCase):
    @override_settings(AUTHENTICATION_BACKENDS=['django.contrib.auth.backends.ModelBackend'])
    def test_helseid_backend_missing_check(self):
        errors = check_helseid_settings(None)
        self.assertTrue(any(e.id == 'helseid.E003' for e in errors))

    @override_settings(AUTHENTICATION_BACKENDS=['helseid.backends.HelseIDBackend'])
    def test_helseid_backend_present_check(self):
        errors = check_helseid_settings(None)
        self.assertFalse(any(e.id == 'helseid.E003' for e in errors))

    @override_settings(HELSEID={})
    def test_helseid_missing_required_keys(self):
        errors = check_helseid_settings(None)
        for key in ['CLIENT_ID', 'CLIENT_SECRET', 'SCOPE']:
            self.assertTrue(any(e.id == f'helseid.E002_{key}' for e in errors))
        # Missing both ENVIRONMENT and SERVER_METADATA_URL triggers E002_SERVER_METADATA_URL
        self.assertTrue(any(e.id == 'helseid.E002_SERVER_METADATA_URL' for e in errors))

    @override_settings(HELSEID={
        'CLIENT_ID': 'test_id',
        'CLIENT_SECRET': 'test_secret',
        'SCOPE': 'test_scope',
        'ENVIRONMENT': 'test',
    })
    def test_helseid_all_required_keys_present(self):
        errors = check_helseid_settings(None)
        self.assertFalse(any(e.id.startswith('helseid.E002') for e in errors))

    @override_settings(HELSEID={
        'CLIENT_ID': 'test_id',
        'CLIENT_SECRET': 'test_secret',
        'SCOPE': 'test_scope',
        'SERVER_METADATA_URL': 'https://custom.example.com/.well-known/openid-configuration',
    })
    def test_helseid_server_metadata_url_still_accepted(self):
        errors = check_helseid_settings(None)
        self.assertFalse(any(e.id.startswith('helseid.E002') for e in errors))

    @override_settings(HELSEID={
        'CLIENT_ID': 'test_id',
        'CLIENT_SECRET': 'test_secret',
        'SCOPE': 'test_scope',
        'ENVIRONMENT': 'staging',
    })
    def test_helseid_invalid_environment(self):
        errors = check_helseid_settings(None)
        self.assertTrue(any(e.id == 'helseid.E002_ENVIRONMENT' for e in errors))

    @override_settings()
    def test_helseid_setting_missing(self):
        from django.conf import settings
        if hasattr(settings, 'HELSEID'):
            del settings.HELSEID
        errors = check_helseid_settings(None)
        self.assertTrue(any(e.id == 'helseid.E001' for e in errors))

    @override_settings()
    def test_login_redirect_url_warning_missing(self):
        from django.conf import settings
        if hasattr(settings, 'LOGIN_REDIRECT_URL'):
            del settings.LOGIN_REDIRECT_URL
        errors = check_helseid_settings(None)
        self.assertTrue(any(e.id == 'helseid.W001' for e in errors))

    @override_settings(LOGIN_REDIRECT_URL='/dashboard')
    def test_login_redirect_url_warning_not_present_when_set(self):
        errors = check_helseid_settings(None)
        self.assertFalse(any(e.id == 'helseid.W001' for e in errors))

    def test_session_lifetime_check(self):
        for value, valid in ((60, True), (0, False), (-1, False), ('60', False), (True, False), (None, False)):
            with self.subTest(value), override_settings(HELSEID={**HELSEID_SETTINGS, 'SESSION_LIFETIME': value}):
                self.assertEqual('helseid.E004' not in {e.id for e in check_helseid_settings(None)}, valid)

    def test_session_setting_warnings(self):
        cases = (
            ({'SESSION_ENGINE': 'django.contrib.sessions.backends.signed_cookies'}, 'helseid.W002'),
            ({'SESSION_COOKIE_SAMESITE': 'Strict'}, 'helseid.W003'),
            ({'SESSION_COOKIE_SAMESITE': 'None'}, 'helseid.W004'),
            ({'SESSION_COOKIE_SAMESITE': False}, 'helseid.W004'),
        )
        ids = {'helseid.W002', 'helseid.W003', 'helseid.W004'}
        self.assertFalse(ids & {e.id for e in check_helseid_settings(None)})
        for overrides, expected in cases:
            with self.subTest(overrides), override_settings(**overrides):
                self.assertEqual(ids & {e.id for e in check_helseid_settings(None)}, {expected})


class CustomPrivateKeyJwtTests(SimpleTestCase):
    def test_instantiation_sets_sts_url(self):
        auth = CustomPrivateKeyJwt(
            client_id='test-client',
            private_jwk=CLIENT_JWK,
            lifetime=10,
            sts_url=ISSUER,
        )
        self.assertEqual(auth.sts_url, ISSUER)


class GetHelseIDClientTests(SimpleTestCase):
    def test_missing_public_keys_are_an_error(self):
        with self.assertRaises(RuntimeError):
            make_client(jwks_algs=())


class IdTokenSigningAlgTests(SimpleTestCase):
    def _validate(self, client, alg, key=STS_KEY):
        token = BearerToken(access_token='access-token', id_token=make_id_token(alg, key))
        return token.validate_id_token(client, AuthorizationResponse(code='code', nonce='nonce', issuer=ISSUER))

    def test_ps256_is_accepted_in_either_jwks_order(self):
        for algs in (('PS256', 'RS256'), ('RS256', 'PS256')):
            with self.subTest(jwks_algs=algs):
                token = self._validate(make_client(jwks_algs=algs), 'PS256')
                self.assertEqual(token.id_token.subject, 'user-1')

    def test_other_algorithms_are_rejected_by_default(self):
        for alg in ('RS256', 'PS512'):
            with self.subTest(alg=alg), self.assertRaises(MismatchingIdTokenAlg):
                self._validate(make_client(), alg)

    def test_forged_signature_is_rejected(self):
        forged_key = Jwk.generate(kty='RSA', key_size=2048, kid='sts-key')
        with self.assertRaises(InvalidSignature):
            self._validate(make_client(), 'PS256', key=forged_key)

    def test_setting_overrides_the_expected_algorithm(self):
        client = make_client(ID_TOKEN_SIGNING_ALG='RS256')
        self.assertEqual(self._validate(client, 'RS256').id_token.subject, 'user-1')
        with self.assertRaises(MismatchingIdTokenAlg):
            self._validate(client, 'PS256')
