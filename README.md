# pypi-provenance-policy

[![CI](https://github.com/winplaybox-npm/pypi-provenance-policy/actions/workflows/ci.yml/badge.svg)](https://github.com/winplaybox-npm/pypi-provenance-policy/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pypi-provenance-policy)](https://pypi.org/project/pypi-provenance-policy/)

Enforce **who** may publish your Python dependencies. `pypi-provenance-policy` checks
[PEP 740](https://peps.python.org/pep-0740/) attestations against a small TOML policy: allowed
Trusted Publisher, repository, workflow, environment, source ref, build trigger and runner type.

- Cryptographic verification is delegated to PyPI's official
  [`pypi-attestations`](https://github.com/pypi/pypi-attestations) (Sigstore). No custom trust root, no custom signature code.
- **Fails closed**: missing, malformed, unsupported, mismatched or unverifiable attestations are rejections.
- Never imports, unpacks or runs package code. Artifacts are only hashed.
- Bounded network access: timeouts, retries with backoff, response size caps, at most 3 redirects, https only, allow-listed hosts.
- Deterministic text and JSON reports with stable rule IDs; credentials, query strings and tokens are redacted.
- Python 3.11+, fully typed (`mypy --strict`).

## Install

```sh
pip install pypi-provenance-policy
```

## Policy

```toml
version = 1
required_predicate_types = ["https://docs.pypi.org/attestations/publish/v1"]  # default

[[publishers]]
kind = "GitHub"                       # GitHub | GitLab | Google | CircleCI
repository = "winplaybox-npm/python-env-contract"
workflow = "publish.yml"
environment = "pypi"                  # optional, compared with PyPI's recorded publisher
refs = ["refs/tags/v*"]               # optional fnmatch patterns on the certificate's source ref
triggers = ["release"]                # optional, certificate build trigger
runner_environments = ["github-hosted"]  # optional, rejects self-hosted runners
```

| kind | required keys | optional keys |
| --- | --- | --- |
| `GitHub` | `repository`, `workflow` | `environment` |
| `GitLab` | `repository`, `workflow_filepath` | `environment` |
| `Google` | `email` | |
| `CircleCI` | `project_id`, `pipeline_definition_id` | `vcs_origin`, `vcs_ref` |

Every kind also accepts `refs`, `triggers` and `runner_environments`. Unknown keys are errors.
Validate a file with `pypi-provenance-policy validate-policy policy.toml`.

## Usage

Check a release straight from PyPI (every file of the release is downloaded, hashed and verified):

```sh
pypi-provenance-policy check --policy policy.toml python-env-contract 0.1.0
```

Verify local files, for example in a release pipeline after `pypa/gh-action-pypi-publish` wrote
`dist/*.publish.attestation`, or with provenance saved from `https://pypi.org/integrity/<project>/<version>/<file>/provenance`:

```sh
pypi-provenance-policy verify --policy policy.toml dist/*.whl dist/*.tar.gz
pypi-provenance-policy verify --policy policy.toml --provenance pkg.provenance pkg-1.0-py3-none-any.whl
```

For `verify`, the provenance is looked up next to each file as `<file>.provenance`,
`<file>.provenance.json` or `<file>.publish.attestation`. A bare attestation has no
PyPI-recorded publisher, so a policy that requires an `environment` rejects it.

Options: `--format json`, `--offline` (use the cached Sigstore trust root, no refresh),
`--staging`, and for `check`: `--index-url`, `--timeout`, `--retries`.

### Exit codes

| code | meaning |
| --- | --- |
| 0 | every artifact verified and policy-compliant |
| 1 | cryptographic or policy rejection |
| 2 | invalid arguments or policy |
| 3 | retrieval or transient infrastructure failure |

A rejection wins over a retrieval failure, so `1` is always definitive.

### Rule IDs

| ID | name | exit |
| --- | --- | --- |
| PPP001 | verified | 0 |
| PPP100 | policy-invalid | 2 |
| PPP101 | artifact-unreadable | 2 |
| PPP102 | invalid-arguments | 2 |
| PPP200 | attestation-missing | 1 |
| PPP201 | attestation-malformed | 1 |
| PPP202 | subject-mismatch | 1 |
| PPP203 | predicate-unsupported | 1 |
| PPP204 | verification-failed | 1 |
| PPP205 | artifact-filename-invalid | 1 |
| PPP206 | required-predicate-missing | 1 |
| PPP300 | publisher-not-allowed | 1 |
| PPP301 | environment-mismatch | 1 |
| PPP302 | ref-not-allowed | 1 |
| PPP303 | trigger-not-allowed | 1 |
| PPP304 | runner-not-allowed | 1 |
| PPP305 | claim-missing | 1 |
| PPP400 | pypi-digest-mismatch | 1 |
| PPP401 | pypi-no-distributions | 1 |
| PPP402 | pypi-bad-file | 1 |
| PPP500 | retrieval-failed | 3 |
| PPP501 | not-found | 2 |

## Library

```python
from pathlib import Path
from pypi_provenance_policy import check_release, load_policy, sigstore_verifier

report = check_release("python-env-contract", "0.1.0", load_policy("policy.toml"), sigstore_verifier())
print(report.to_json())
raise SystemExit(report.exit_code)
```

`evaluate_raw(distribution_from_file(path), provenance_bytes, policy, verifier)` verifies a local file.

## How it works

1. Each attestation's statement must have exactly one subject whose name and sha256 equal the artifact.
2. The attestation's PyPI-recorded publisher must match a policy entry (kind, repository, workflow, environment).
3. `pypi_attestations.Attestation.verify` checks the Sigstore signature, transparency log and certificate
   identity against that policy entry.
4. Ref, trigger and runner constraints are checked against the now-verified Fulcio certificate claims.
5. Every attestation must pass, and every required predicate type must be covered.

## License

MIT
