# Contributing

1. Install [uv](https://docs.astral.sh/uv/) and run `uv sync`.
2. Make the change on a branch, with tests, and add a line to `CHANGELOG.md`.
3. Run the checks:
   ```bash
   uv run ruff check src/
   cd src && DJANGO_SETTINGS_MODULE=core.settings_ci uv run manage.py test helseid
   ```
4. Open a pull request. CI must pass.

Never commit keys, tokens or client IDs. Tests generate their own keys and need no network.

## Releasing

Update the version in `pyproject.toml`, run `uv lock`, and date the entry in `CHANGELOG.md`.
After merging, publish a GitHub release tagged `v<version>` from `main`. The tag must match the
package version, and the upload to PyPI must be approved.
