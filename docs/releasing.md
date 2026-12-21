# Releasing

`agentic-risk-scan` is prepared to publish to PyPI with GitHub Actions and
PyPI Trusted Publishing (OIDC). No API tokens are stored in the repository or
in GitHub secrets. Once the one-time publisher registration is complete, the
workflow mints a short-lived token from PyPI at publish time.

## Current status

As of 2026-12-07, the package is **not published on PyPI**: the
[project page](https://pypi.org/project/agentic-risk-scan/) and JSON metadata
endpoint return 404. `.github/workflows/publish.yml` is present and builds on
published GitHub Releases, but the first release still requires the one-time
setup below:

| Check | State |
| --- | --- |
| PyPI project and release | Not created yet |
| GitHub publish workflow | Present; triggered by a published Release |
| PyPI Trusted Publisher | Pending registration for `ecoreal/agentic-risk-scan`, workflow `publish.yml`, environment `pypi` |
| GitHub `pypi` environment | Must be created before the first publish; add reviewers if desired |
| Long-lived upload token | Not used; the publish job requests `id-token: write` |

To check whether a release has become available, run:

```bash
python3 - <<'PY'
import json
from urllib.request import urlopen

data = json.load(urlopen("https://pypi.org/pypi/agentic-risk-scan/json"))
print(data["info"]["version"])
PY
```

Before the first release this command is expected to fail with HTTP 404; after
publishing it should print the released version.

## One-Time Setup (maintainer)

Trusted publishing must be registered on PyPI once before the first release.

1. Create the project on PyPI (or use a pending publisher for the first
   release): https://pypi.org/manage/account/publishing/
2. Add a **pending publisher** with these values:
   - PyPI Project Name: `agentic-risk-scan`
   - Owner: `ecoreal`
   - Repository name: `agentic-risk-scan`
   - Workflow name: `publish.yml`
   - Environment name: `pypi`
3. In the GitHub repository, create an environment named `pypi`
   (Settings → Environments). Optionally add required reviewers so a human
   approves each publish.

No PyPI token is ever pasted into GitHub. The `id-token: write` permission on
the `publish` job lets the runner exchange an OIDC token for a scoped upload
token during the run.

## Cutting a Release

1. Bump `__version__` in `src/agentic_risk_scan/__init__.py`. The version is
   single-sourced: `pyproject.toml` declares `dynamic = ["version"]` pointing
   at that attribute, so the wheel metadata and `--version` both follow it.
2. Move the `Unreleased` CHANGELOG entries under a new version heading with
   the release date.

3. Run the repository checks from a clean working tree:

   ```bash
   git diff --check
   PYTHONPATH=src python3 -m unittest discover -s tests
   python3 -m pip install --upgrade ruff
   ruff check .
   ```

4. Verify the build locally in a throwaway environment (never install build
   tooling into the project's runtime environment):

   ```bash
   python3 -m venv /tmp/ars-build && /tmp/ars-build/bin/pip install -q build twine
   /tmp/ars-build/bin/python -m build
   /tmp/ars-build/bin/python -m twine check dist/*
   ```

5. Confirm the wheel installs clean and the console script resolves:

   ```bash
   python3 -m venv /tmp/ars-smoke && /tmp/ars-smoke/bin/pip install -q dist/*.whl
   /tmp/ars-smoke/bin/agentic-risk-scan --version
   ```

6. Tag and push the tag, then publish a GitHub Release for that tag.
   Publishing the release triggers `publish.yml`, which builds again on a clean
   runner and uploads to PyPI.

The scanner itself stays dependency-free: `build` and `twine` are release
tooling only and never appear in `pyproject.toml` dependencies.
