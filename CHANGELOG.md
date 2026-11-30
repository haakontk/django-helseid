# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - Unreleased

### Security
- Users with `is_active=False` can no longer log in or keep using a session
- The ID token issuer is now verified, and a callback without `iss` is rejected when HelseID says it always sends it
- ID token validation no longer ignores `TypeError`
- An authorization request can be used for one callback only, and only known callback parameters are processed
- HelseID response bodies, tokens and codes are no longer logged; login responses are never cached
- Fetching HelseID metadata and public keys now times out after 10 seconds

### Added
- Optional `HELSEID['SESSION_LIFETIME']` setting, in seconds (default 2 hours, as before)
- System checks `helseid.E004` for that setting and `helseid.W002`-`W004` for session settings that are unsafe or break login

### Changed
- Cancelled, denied or invalid logins return 400 or 403 instead of raising (HTTP 500); if HelseID is unreachable, 502
- ID tokens are rejected unless they are for this client only, have `sub`, `exp`, `iat` and `auth_time`,
  and the authentication is neither in the future nor older than the session lifetime
- The HPR number is updated from HelseID on every login, and cleared if HelseID no longer returns one
  (only when the HPR number scope is requested)

### Fixed
- User and profile are created in one transaction

## [1.1.0] - 2026-11-30

### Added
- Optional `HELSEID['ID_TOKEN_SIGNING_ALG']` setting: the one algorithm accepted on ID tokens

### Changed
- ID tokens must now be signed with PS256 by default (previously RS256). HelseID's test
  environment already issues PS256; production is planned to switch on 2027-01-11.
  Projects using HelseID production before that must set `ID_TOKEN_SIGNING_ALG` to `'RS256'`.

### Fixed
- Login failing with `MismatchingIdTokenAlg` against the HelseID test environment

## [1.0.2] - 2026-06-21

### Added
- DPoP (Demonstrating Proof of Possession) support for token binding
- Workaround for `requests_oauth2client` DPoP token validation bug

### Changed
- Authorization request is now serialized and stored in the session as `helseid_az_request`

## [1.0.1] - 2026-01-01

### Added
- Initial release
- HelseID OpenID Connect authentication with PKCE and PAR
- `HelseIDBackend` Django auth backend
- `HelseIDProfile` model for storing HelseID subject and HPR number
- Django system checks for required settings
