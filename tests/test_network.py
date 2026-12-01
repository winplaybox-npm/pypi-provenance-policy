"""Real Sigstore verification against live PyPI. Run with `pytest -m network`."""

from __future__ import annotations

import pytest
from conftest import PROVENANCE, SAMPLE_POLICY, WHEEL, policy_text

from pypi_provenance_policy import (
    check_release,
    distribution_from_file,
    evaluate_raw,
    load_policy,
    parse_policy,
    sigstore_verifier,
)

pytestmark = pytest.mark.network


def test_local_fixture_verifies() -> None:
    r = evaluate_raw(
        distribution_from_file(WHEEL), PROVENANCE.read_bytes(), load_policy(SAMPLE_POLICY), sigstore_verifier()
    )
    assert r.verified, r.findings


def test_live_release_verifies() -> None:
    report = check_release("sampleproject", "4.0.0", load_policy(SAMPLE_POLICY), sigstore_verifier())
    assert report.exit_code == 0, report.to_text()
    assert len(report.artifacts) == 2


def test_tampered_artifact_is_rejected_cryptographically(tmp_path: object) -> None:
    from pypi_attestations import Distribution

    dist = distribution_from_file(WHEEL)
    # The subject pre-check is bypassed by naming the right digest but asking for another identity.
    p = parse_policy(policy_text())
    r = evaluate_raw(
        Distribution.model_construct(name=dist.name, digest=dist.digest),
        PROVENANCE.read_bytes(),
        p,
        sigstore_verifier(),
    )
    assert r.verified
    wrong = sigstore_verifier()
    from pypi_attestations import GitHubPublisher, Provenance

    att = Provenance.model_validate_json(PROVENANCE.read_bytes()).attestation_bundles[0].attestations[0]
    with pytest.raises(Exception, match="does not match"):
        wrong(att, GitHubPublisher(repository="pypa/other", workflow="release.yml"), dist)
