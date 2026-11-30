from django.core import checks
from django.conf import settings

from .utils import DEFAULT_SESSION_LIFETIME, HELSEID_ENVIRONMENTS


def check_helseid_settings(app_configs, **kwargs):
    errors = []
    if not hasattr(settings, 'HELSEID'):
        errors.append(
            checks.Error(
                'HELSEID setting is missing.',
                hint='Add HELSEID = { ... } to your settings.py.',
                obj='settings',
                id='helseid.E001',
            )
        )
    else:
        for key in ['CLIENT_ID', 'CLIENT_SECRET', 'SCOPE']:
            if key not in settings.HELSEID:
                errors.append(
                    checks.Error(
                        f'HELSEID setting is missing required key: {key}',
                        obj='settings',
                        id=f'helseid.E002_{key}',
                    )
                )

        lifetime = settings.HELSEID.get('SESSION_LIFETIME', DEFAULT_SESSION_LIFETIME)
        if type(lifetime) is not int or lifetime <= 0:
            errors.append(
                checks.Error(
                    "HELSEID['SESSION_LIFETIME'] must be a positive whole number of seconds.",
                    obj='settings',
                    id='helseid.E004',
                )
            )

        has_environment = 'ENVIRONMENT' in settings.HELSEID
        has_url = 'SERVER_METADATA_URL' in settings.HELSEID

        if not has_environment and not has_url:
            valid = ', '.join(f"'{k}'" for k in HELSEID_ENVIRONMENTS)
            errors.append(
                checks.Error(
                    "HELSEID setting is missing required key: ENVIRONMENT (or SERVER_METADATA_URL).",
                    hint=f"Set ENVIRONMENT to one of: {valid}. Or set SERVER_METADATA_URL explicitly.",
                    obj='settings',
                    id='helseid.E002_SERVER_METADATA_URL',
                )
            )
        elif has_environment and settings.HELSEID['ENVIRONMENT'] not in HELSEID_ENVIRONMENTS:
            valid = ', '.join(f"'{k}'" for k in HELSEID_ENVIRONMENTS)
            errors.append(
                checks.Error(
                    f"HELSEID['ENVIRONMENT'] has an invalid value. Must be one of: {valid}.",
                    hint=f"Set ENVIRONMENT to one of: {valid}.",
                    obj='settings',
                    id='helseid.E002_ENVIRONMENT',
                )
            )

    if 'helseid.backends.HelseIDBackend' not in settings.AUTHENTICATION_BACKENDS:
        errors.append(
            checks.Error(
                "'helseid.backends.HelseIDBackend' is missing from AUTHENTICATION_BACKENDS.",
                hint="Add 'helseid.backends.HelseIDBackend' to AUTHENTICATION_BACKENDS in your settings.py.",
                obj='settings',
                id='helseid.E003',
            )
        )

    if not hasattr(settings, 'LOGIN_REDIRECT_URL'):
        errors.append(
            checks.Warning(
                "LOGIN_REDIRECT_URL is not set.",
                hint="You might want to set LOGIN_REDIRECT_URL in settings.py to control where users are redirected after login. Default is '/'.",
                obj='settings',
                id='helseid.W001',
            )
        )

    if settings.SESSION_ENGINE == 'django.contrib.sessions.backends.signed_cookies':
        errors.append(
            checks.Warning(
                "SESSION_ENGINE stores sessions in cookies, which are signed but not encrypted.",
                hint="During login the session holds the DPoP private key and the PKCE code verifier. "
                     "Use a server-side session engine.",
                obj='settings',
                id='helseid.W002',
            )
        )

    samesite = settings.SESSION_COOKIE_SAMESITE
    if samesite == 'Strict':
        errors.append(
            checks.Warning(
                "SESSION_COOKIE_SAMESITE is 'Strict': logins will fail.",
                hint="Browsers do not send the cookie on the redirect back from HelseID. Use 'Lax'.",
                obj='settings',
                id='helseid.W003',
            )
        )
    elif samesite in (False, 'None'):
        errors.append(
            checks.Warning(
                "SESSION_COOKIE_SAMESITE lets the session cookie be sent on cross-site requests.",
                hint="Use 'Lax'.",
                obj='settings',
                id='helseid.W004',
            )
        )
    return errors
