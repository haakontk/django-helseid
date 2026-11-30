# django-helseid

[![CI](https://github.com/haakontk/django-helseid/actions/workflows/ci.yml/badge.svg)](https://github.com/haakontk/django-helseid/actions/workflows/ci.yml)

Django application for authenticating users with HelseID

## Installation

**⚠️ WARNING: This project is currently under development and is NOT production-ready. It is intended for demonstration and testing purposes only. Do not use in a production environment without thorough security review and further development. ⚠️**

**Requirements:** Python 3.12+, Django 6.0+

1. Install the package:
   ```bash
   pip install django-helseid
   ```
   Or locally for development:
   ```bash
   uv pip install -e .
   ```

2. Add `helseid` to your `INSTALLED_APPS` in `settings.py`:
   ```python
   INSTALLED_APPS = [
       ...
       'helseid',
   ]
   ```

3. Add the authentication backend:
   ```python
   AUTHENTICATION_BACKENDS = [
       'django.contrib.auth.backends.ModelBackend',
       'helseid.backends.HelseIDBackend',
   ]
   ```

4. Configure `HELSEID` settings:
   ```python
   HELSEID = {
       'CLIENT_ID': 'your-client-id',
       'CLIENT_SECRET': { ... },  # JWK dict (private key)
       'SCOPE': ['openid', 'profile', ...],
       'ENVIRONMENT': 'production',  # 'test' or 'production'
   }
   ```
   `ENVIRONMENT` sets the HelseID server URL and JWT audience automatically:
   - `'test'` → `https://helseid-sts.test.nhn.no`
   - `'production'` → `https://helseid-sts.nhn.no`

   For non-standard deployments you can override the URL explicitly instead:
   ```python
   HELSEID = {
       ...
       'SERVER_METADATA_URL': 'https://helseid-sts.nhn.no/.well-known/openid-configuration',
   }
   ```

   ID tokens must be signed with `PS256` by default. HelseID production is planned to
   switch from `RS256` to `PS256` on 11 January 2027; to log in against production
   before that, override the expected algorithm:
   ```python
   HELSEID = {
       ...
       'ID_TOKEN_SIGNING_ALG': 'RS256',
   }
   ```

5. Include the URL configuration in your `urls.py`:
   ```python
   from django.urls import path, include

   urlpatterns = [
       ...
       path('', include('helseid.urls')),
   ]
   ```
   This registers the following routes:
   - `GET /login/` — initiates the HelseID authentication flow
   - `GET /authorize/` — handles the OAuth2 callback
   - `GET /logout/` — clears the local session

## Security settings

This package sets no cookies of its own; a login lives in Django's session. In production, use at least:

```python
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True    # Django's default
SESSION_COOKIE_SAMESITE = 'Lax'   # Django's default; 'Strict' breaks the redirect back from HelseID
CSRF_COOKIE_SECURE = True
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 31536000
ALLOWED_HOSTS = ['your.domain']   # the callback URL is built from the request host
```

Do not use the `signed_cookies` session engine: during login the session holds the DPoP
private key and the PKCE code verifier, and that engine does not encrypt them.

Sessions expire 2 hours after the user authenticated at HelseID. Change this with the number of
seconds in `HELSEID['SESSION_LIFETIME']`. It overrides `SESSION_COOKIE_AGE` and
`SESSION_EXPIRE_AT_BROWSER_CLOSE`.

When the scope `helseid://scopes/hpr/hpr_number` is requested, the stored HPR number follows
HelseID on every login, and is cleared if HelseID no longer returns one.

Run `python manage.py check --deploy` to verify your settings.
