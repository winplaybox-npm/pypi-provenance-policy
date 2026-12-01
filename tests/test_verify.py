from __future__ import annotations

import json
import random
import sys
import zipfile
from pathlib import Path

import pytest
from conftest import WHEEL, WHEEL_SHA, FakeVerifier, policy_text, provenance_json, with_statement
from pypi_attestations import Distribution, GitHubPublisher

from pypi_provenance_policy import (
    EXIT_OK,
    EXIT_REJECTED,
    Report,
    distribution_from_file,
    evaluate,
    evaluate_raw,
    parse_attestations,
    parse_policy,
)
from pypi_provenance_policy._verify import MAX_ATTESTATION_BYTES, MalformedAttestation, check_filename

POLICY = parse_policy(policy_text())


def ids(result: object) -> list[str]:
    return [f.rule.id for f in result.findings]  # type: ignore[attr-defined]


def test_valid_attestation(dist: Distribution, raw_provenance: bytes) -> None:
    v = FakeVerifier()
    r = evaluate_raw(dist, raw_provenance, POLICY, v)
    assert r.verified and ids(r) == ["PPP001"]
    assert r.publisher == "GitHub:pypa/sampleproject@release.yml"
    assert r.predicate_types == ("https://docs.pypi.org/attestations/publish/v1",)
    identity, passed = v.calls[0]
    assert isinstance(identity, GitHubPublisher)
    assert (identity.repository, identity.workflow) == ("pypa/sampleproject", "release.yml")
    assert passed == dist
    assert Report(artifacts=(r,)).exit_code == EXIT_OK


def test_claim_constraints_pass(dist: Distribution, raw_provenance: bytes) -> None:
    p = parse_policy(
        policy_text("refs = ['refs/heads/*']\ntriggers = ['push']\nrunner_environments = ['github-hosted']")
    )
    assert evaluate_raw(dist, raw_provenance, p, FakeVerifier()).verified


def test_digest_mismatch_never_reaches_verifier(raw_provenance: bytes) -> None:
    v = FakeVerifier()
    r = evaluate_raw(Distribution(name=WHEEL.name, digest="0" * 64), raw_provenance, POLICY, v)
    assert ids(r) == ["PPP206", "PPP202"] and not v.calls
    assert Report(artifacts=(r,)).exit_code == EXIT_REJECTED


def test_subject_name_mismatch(raw_provenance: bytes) -> None:
    r = evaluate_raw(
        Distribution(name="sampleproject-4.0.0.tar.gz", digest=WHEEL_SHA), raw_provenance, POLICY, FakeVerifier()
    )
    assert "PPP202" in ids(r) and "subject name" in r.findings[-1].message


@pytest.mark.parametrize(
    "subject",
    [[], [{"name": WHEEL.name, "digest": {"sha256": WHEEL_SHA}}] * 2, ["x"], "x"],
)
def test_subject_count(dist: Distribution, subject: object) -> None:
    r = evaluate_raw(dist, with_statement(provenance_json(), subject=subject), POLICY, FakeVerifier())
    assert "PPP202" in ids(r)


def test_unsupported_predicate(dist: Distribution) -> None:
    r = evaluate_raw(dist, with_statement(provenance_json(), predicateType="https://evil/x"), POLICY, FakeVerifier())
    assert ids(r) == ["PPP206", "PPP203"]


def test_verifier_returning_unknown_predicate(dist: Distribution, raw_provenance: bytes) -> None:
    r = evaluate_raw(dist, raw_provenance, POLICY, FakeVerifier(predicate="https://evil/x"))
    assert ids(r) == ["PPP206", "PPP203"]


def test_required_predicate_missing(dist: Distribution, raw_provenance: bytes) -> None:
    p = parse_policy(policy_text(head="required_predicate_types = ['https://slsa.dev/provenance/v1']"))
    r = evaluate_raw(dist, raw_provenance, p, FakeVerifier())
    assert ids(r) == ["PPP206"]


def test_signature_failure_is_rejection(dist: Distribution, raw_provenance: bytes) -> None:
    r = evaluate_raw(dist, raw_provenance, POLICY, FakeVerifier(error="Verification failed: bad signature"))
    assert ids(r) == ["PPP206", "PPP204"]
    assert "bad signature" in r.findings[1].message


def test_publisher_mismatch(dist: Distribution, raw_provenance: bytes) -> None:
    p = parse_policy(policy_text().replace("pypa/sampleproject", "pypa/other"))
    v = FakeVerifier()
    r = evaluate_raw(dist, raw_provenance, p, v)
    assert ids(r) == ["PPP206", "PPP300"] and not v.calls


def test_workflow_mismatch(dist: Distribution, raw_provenance: bytes) -> None:
    p = parse_policy(policy_text().replace("release.yml", "publish.yml"))
    assert "PPP300" in ids(evaluate_raw(dist, raw_provenance, p, FakeVerifier()))


def test_repository_compare_is_case_insensitive(dist: Distribution, raw_provenance: bytes) -> None:
    p = parse_policy(policy_text().replace("pypa/sampleproject", "PyPA/SampleProject"))
    assert evaluate_raw(dist, raw_provenance, p, FakeVerifier()).verified


def test_publisher_kind_mismatch(dist: Distribution, raw_provenance: bytes) -> None:
    p = parse_policy("version = 1\n[[publishers]]\nkind='Google'\nemail='a@b.iam.gserviceaccount.com'")
    r = evaluate_raw(dist, raw_provenance, p, FakeVerifier())
    assert "PPP300" in ids(r) and "kind is GitHub" in r.findings[-1].message


def test_second_rule_matches(dist: Distribution, raw_provenance: bytes) -> None:
    other = "\n[[publishers]]\nkind='GitHub'\nrepository='a/b'\nworkflow='c.yml'\n"
    p = parse_policy("version = 1\n" + other + policy_text().split("version = 1", 1)[1])
    assert evaluate_raw(dist, raw_provenance, p, FakeVerifier()).verified


def test_environment_mismatch(dist: Distribution, raw_provenance: bytes) -> None:
    p = parse_policy(policy_text("environment = 'pypi'"))
    r = evaluate_raw(dist, raw_provenance, p, FakeVerifier())
    assert ids(r) == ["PPP206", "PPP301"]


def test_environment_match(dist: Distribution) -> None:
    prov = provenance_json()
    prov["attestation_bundles"][0]["publisher"]["environment"] = "PyPI"  # type: ignore[index]
    p = parse_policy(policy_text("environment = 'pypi'"))
    assert evaluate_raw(dist, json.dumps(prov).encode(), p, FakeVerifier()).verified


@pytest.mark.parametrize(
    ("extra", "rule"),
    [
        ("refs = ['refs/tags/v*']", "PPP302"),
        ("triggers = ['release']", "PPP303"),
        ("runner_environments = ['self-hosted']", "PPP304"),
    ],
)
def test_claim_rejections(dist: Distribution, raw_provenance: bytes, extra: str, rule: str) -> None:
    assert ids(evaluate_raw(dist, raw_provenance, parse_policy(policy_text(extra)), FakeVerifier())) == ["PPP206", rule]


def test_claim_missing(dist: Distribution, raw_provenance: bytes, monkeypatch: pytest.MonkeyPatch) -> None:
    from pypi_attestations import Attestation

    monkeypatch.setattr(Attestation, "certificate_claims", property(lambda self: {}))
    r = evaluate_raw(dist, raw_provenance, parse_policy(policy_text("refs = ['*']")), FakeVerifier())
    assert ids(r) == ["PPP206", "PPP305"]


def test_claims_undecodable(dist: Distribution, raw_provenance: bytes, monkeypatch: pytest.MonkeyPatch) -> None:
    from pypi_attestations import Attestation

    def boom(self: object) -> dict[str, str]:
        raise ValueError("bad cert")

    monkeypatch.setattr(Attestation, "certificate_claims", property(boom))
    r = evaluate_raw(dist, raw_provenance, parse_policy(policy_text("refs = ['*']")), FakeVerifier())
    assert ids(r) == ["PPP206", "PPP201"]


def test_bare_attestation(dist: Distribution) -> None:
    att = json.dumps(provenance_json()["attestation_bundles"][0]["attestations"][0]).encode()  # type: ignore[index]
    assert evaluate_raw(dist, att, POLICY, FakeVerifier()).verified
    r = evaluate_raw(dist, att, parse_policy(policy_text("environment = 'pypi'")), FakeVerifier())
    assert "PPP301" in ids(r) and "bare attestation" in r.findings[-1].message


def test_every_attestation_must_pass(dist: Distribution) -> None:
    prov = provenance_json()
    bundle = prov["attestation_bundles"][0]  # type: ignore[index]
    bad = json.loads(with_statement(provenance_json(), predicateType="https://evil/x"))
    bundle["attestations"].append(bad["attestation_bundles"][0]["attestations"][0])
    r = evaluate_raw(dist, json.dumps(prov).encode(), POLICY, FakeVerifier())
    assert ids(r) == ["PPP203"] and r.findings[0].attestation == 1 and not r.verified


@pytest.mark.parametrize(
    "raw",
    [
        None,
        b'{"version": 1, "attestation_bundles": []}',
    ],
)
def test_missing_attestations(dist: Distribution, raw: bytes | None) -> None:
    assert ids(evaluate_raw(dist, raw, POLICY, FakeVerifier())) == ["PPP200"]


def test_empty_bundle(dist: Distribution) -> None:
    prov = provenance_json()
    prov["attestation_bundles"][0]["attestations"] = []  # type: ignore[index]
    assert ids(evaluate_raw(dist, json.dumps(prov).encode(), POLICY, FakeVerifier())) == ["PPP200"]


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"not json",
        b"[]",
        b"{}",
        b'{"attestation_bundles": "x"}',
        b'{"version": 2, "attestation_bundles": []}',
        b'{"envelope": {}}',
        b"[" * 100000,
    ],
)
def test_malformed(dist: Distribution, raw: bytes) -> None:
    assert ids(evaluate_raw(dist, raw, POLICY, FakeVerifier())) == ["PPP201"]


def test_unrecognized_publisher_kind(dist: Distribution) -> None:
    prov = provenance_json()
    prov["attestation_bundles"][0]["publisher"]["kind"] = "Jenkins"  # type: ignore[index]
    r = evaluate_raw(dist, json.dumps(prov).encode(), POLICY, FakeVerifier())
    assert ids(r) == ["PPP201"] and "publisher" in r.findings[-1].message


def test_statement_not_json(dist: Distribution) -> None:
    prov = provenance_json()
    prov["attestation_bundles"][0]["attestations"][0]["envelope"]["statement"] = "bm90IGpzb24="  # type: ignore[index]
    assert ids(evaluate_raw(dist, json.dumps(prov).encode(), POLICY, FakeVerifier())) == ["PPP206", "PPP201"]


def test_statement_not_object(dist: Distribution) -> None:
    prov = provenance_json()
    prov["attestation_bundles"][0]["attestations"][0]["envelope"]["statement"] = "WzFd"  # type: ignore[index]
    assert ids(evaluate_raw(dist, json.dumps(prov).encode(), POLICY, FakeVerifier())) == ["PPP206", "PPP201"]


def test_oversized_attestation() -> None:
    with pytest.raises(MalformedAttestation, match="too large"):
        parse_attestations(b" " * (MAX_ATTESTATION_BYTES + 1))


@pytest.mark.parametrize(
    "name",
    [
        "../sampleproject-4.0.0-py3-none-any.whl",
        "a/b.whl",
        "a\\b.whl",
        "..",
        "",
        "x.exe",
        "bad.whl",
        "x\x00.whl",
        "bad.tar.gz",
    ],
)
def test_bad_filenames(name: str, raw_provenance: bytes) -> None:
    assert check_filename(name) is not None
    r = evaluate(Distribution.model_construct(name=name, digest=WHEEL_SHA), [], POLICY, FakeVerifier())
    assert ids(r) == ["PPP205"]


def test_good_filenames() -> None:
    assert check_filename("pkg-1.0.tar.gz") is None
    assert check_filename("pkg-1.0.zip") is None
    assert check_filename(WHEEL.name) is None


def test_fuzz_provenance_parser(dist: Distribution, raw_provenance: bytes) -> None:
    rng = random.Random(740)
    for _ in range(300):
        b = bytearray(raw_provenance)
        for _ in range(rng.randint(1, 8)):
            b[rng.randrange(len(b))] = rng.randrange(256)
        r = evaluate_raw(dist, bytes(b), POLICY, FakeVerifier())
        assert not r.verified or b == raw_provenance or ids(r) == ["PPP001"]


def test_hashing_never_executes_package_code(tmp_path: Path) -> None:
    marker = tmp_path / "pwned"
    wheel = tmp_path / "evil-1.0-py3-none-any.whl"
    payload = f"open({str(marker)!r}, 'w').write('x')\n"
    with zipfile.ZipFile(wheel, "w") as z:
        z.writestr("evil/__init__.py", payload)
        z.writestr("evil-1.0.pth", f"import os; {payload}")
        z.writestr("setup.py", payload)
    before = set(sys.modules)
    d = distribution_from_file(wheel)
    r = evaluate_raw(d, None, POLICY, FakeVerifier())
    assert ids(r) == ["PPP200"]
    assert not marker.exists()
    assert "evil" not in set(sys.modules) - before
    assert d.name == wheel.name and len(d.digest) == 64


def test_distribution_from_file_matches_fixture() -> None:
    assert distribution_from_file(WHEEL).digest == WHEEL_SHA
