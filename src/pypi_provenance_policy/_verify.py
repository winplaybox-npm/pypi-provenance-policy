"""Policy evaluation on top of `pypi-attestations` verification."""

from __future__ import annotations

import base64
import binascii
import fnmatch
import hashlib
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from packaging.utils import InvalidSdistFilename, InvalidWheelFilename, parse_sdist_filename, parse_wheel_filename
from pydantic import ValidationError
from pypi_attestations import Attestation, AttestationError, Distribution, Provenance, Publisher

from . import _rules as R
from ._policy import KNOWN_PREDICATE_TYPES, Policy, PublisherRule
from ._report import ArtifactResult, Finding

MAX_ATTESTATION_BYTES = 16 * 1024 * 1024

OID_SOURCE_REF = "1.3.6.1.4.1.57264.1.14"
OID_BUILD_TRIGGER = "1.3.6.1.4.1.57264.1.20"
OID_RUNNER_ENVIRONMENT = "1.3.6.1.4.1.57264.1.11"

Verifier = Callable[[Attestation, Publisher, Distribution], str]
"""Verifies an attestation cryptographically for an identity and artifact; returns its predicate type."""


def sigstore_verifier(*, staging: bool = False, offline: bool = False) -> Verifier:
    """The default verifier: `pypi_attestations.Attestation.verify` against Sigstore."""

    def verify(attestation: Attestation, identity: Publisher, dist: Distribution) -> str:
        predicate_type, _ = attestation.verify(identity, dist, staging=staging, offline=offline)
        return predicate_type

    return verify


@dataclass(frozen=True)
class AttestationInput:
    """An attestation plus the publisher PyPI recorded for it (absent for bare attestation files)."""

    attestation: Attestation
    publisher: Publisher | None


class MalformedAttestation(ValueError):
    pass


def parse_attestations(raw: bytes) -> list[AttestationInput]:
    """Parse a PEP 740 provenance object or a single attestation JSON document."""
    if len(raw) > MAX_ATTESTATION_BYTES:
        raise MalformedAttestation("attestation document is too large")
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError) as e:
        raise MalformedAttestation(f"not valid JSON: {type(e).__name__}") from None
    if not isinstance(data, dict):
        raise MalformedAttestation("expected a JSON object")
    try:
        if "attestation_bundles" in data:
            prov = Provenance.model_validate(data)
            return [AttestationInput(a, b.publisher) for b in prov.attestation_bundles for a in b.attestations]
        if "envelope" in data:
            return [AttestationInput(Attestation.model_validate(data), None)]
    except (ValidationError, ValueError, RecursionError) as e:
        first = e.errors()[0] if isinstance(e, ValidationError) and e.errors() else None
        detail = f"{'.'.join(map(str, first['loc']))}: {first['msg']}" if first else type(e).__name__
        raise MalformedAttestation(f"schema violation at {detail}") from None
    raise MalformedAttestation("neither a provenance object nor an attestation")


def check_filename(name: str) -> str | None:
    """Return an error message unless `name` is a bare, well-formed wheel or sdist filename."""
    if not name or "/" in name or "\\" in name or name in (".", "..") or "\x00" in name:
        return "filename must not contain path separators"
    try:
        if name.endswith(".whl"):
            parse_wheel_filename(name)
        elif name.endswith((".tar.gz", ".zip")):
            parse_sdist_filename(name)
        else:
            return "not a wheel or sdist filename"
    except (InvalidWheelFilename, InvalidSdistFilename) as e:
        return str(e)
    return None


def _statement(att: Attestation) -> dict[str, Any]:
    try:
        raw = (
            base64.b64decode(att.envelope.statement, validate=False)
            if isinstance(att.envelope.statement, str)
            else att.envelope.statement
        )
        data = json.loads(raw)
    except (ValueError, binascii.Error, RecursionError):
        raise MalformedAttestation("statement is not valid JSON") from None
    if not isinstance(data, dict):
        raise MalformedAttestation("statement is not a JSON object")
    return data


def _precheck(att: Attestation, dist: Distribution) -> Finding | str:
    """Cheap, explicit subject and predicate checks before cryptographic verification."""
    try:
        stmt = _statement(att)
    except MalformedAttestation as e:
        return Finding(R.ATTESTATION_MALFORMED, str(e))
    subjects = stmt.get("subject")
    if not isinstance(subjects, list) or len(subjects) != 1 or not isinstance(subjects[0], dict):
        return Finding(R.SUBJECT_MISMATCH, "statement must have exactly one subject")
    subject = subjects[0]
    digest = subject.get("digest")
    if subject.get("name") != dist.name:
        return Finding(R.SUBJECT_MISMATCH, f"subject name {subject.get('name')!r} != {dist.name!r}")
    if not isinstance(digest, dict) or digest.get("sha256") != dist.digest:
        return Finding(R.SUBJECT_MISMATCH, "subject sha256 digest does not match the artifact")
    predicate_type = stmt.get("predicateType")
    if not isinstance(predicate_type, str) or predicate_type not in KNOWN_PREDICATE_TYPES:
        return Finding(R.PREDICATE_UNSUPPORTED, f"unsupported predicate type {predicate_type!r}")
    return predicate_type


def _norm(value: str | None) -> str:
    return (value or "").casefold()


def _declared_matches(rule: PublisherRule, declared: Publisher | None) -> Finding | None:
    """Compare the policy rule to the publisher PyPI recorded for the attestation bundle."""
    environment = rule.get("environment")
    if declared is None:
        if environment is not None:
            return Finding(
                R.ENVIRONMENT_MISMATCH,
                f"{rule.label}: environment {environment!r} required but a bare attestation has no publisher",
            )
        return None
    if declared.kind != rule.kind:
        return Finding(R.PUBLISHER_NOT_ALLOWED, f"{rule.label}: publisher kind is {declared.kind}")
    for key, value in rule.fields:
        if key == "environment":
            continue
        got = getattr(declared, key, None)
        same = _norm(got) == _norm(value) if key in ("repository", "email", "vcs_origin") else got == value
        if not same:
            return Finding(R.PUBLISHER_NOT_ALLOWED, f"{rule.label}: publisher {key} is {got!r}")
    if environment is not None and _norm(getattr(declared, "environment", None)) != _norm(environment):
        got_env = getattr(declared, "environment", None) or None
        return Finding(R.ENVIRONMENT_MISMATCH, f"{rule.label}: environment is {got_env!r}, need {environment!r}")
    return None


def _claims(att: Attestation, rule: PublisherRule) -> Finding | None:
    checks = (
        (rule.refs, OID_SOURCE_REF, R.REF_NOT_ALLOWED, "source ref"),
        (rule.triggers, OID_BUILD_TRIGGER, R.TRIGGER_NOT_ALLOWED, "build trigger"),
        (rule.runner_environments, OID_RUNNER_ENVIRONMENT, R.RUNNER_NOT_ALLOWED, "runner environment"),
    )
    if not any(allowed for allowed, *_ in checks):
        return None
    try:
        claims = att.certificate_claims
    except Exception:
        return Finding(R.ATTESTATION_MALFORMED, "certificate claims cannot be decoded")
    for allowed, oid, rule_id, label in checks:
        if not allowed:
            continue
        value = claims.get(oid)
        if value is None:
            return Finding(R.CLAIM_MISSING, f"{rule.label}: certificate has no {label} claim ({oid})")
        if not any(fnmatch.fnmatchcase(value, pattern) for pattern in allowed):
            return Finding(rule_id, f"{rule.label}: {label} {value!r} is not allowed")
    return None


def _evaluate_one(
    index: int, item: AttestationInput, dist: Distribution, policy: Policy, verifier: Verifier
) -> tuple[list[Finding], str | None, str | None]:
    """Return (failures, predicate_type, matched publisher label)."""
    pre = _precheck(item.attestation, dist)
    if isinstance(pre, Finding):
        return [_at(pre, dist, index)], None, None
    failures: list[Finding] = []
    for rule in policy.publishers:
        mismatch = _declared_matches(rule, item.publisher)
        if mismatch is not None:
            failures.append(mismatch)
            continue
        try:
            predicate_type = verifier(item.attestation, rule.to_identity(), dist)
        except AttestationError as e:
            failures.append(Finding(R.VERIFICATION_FAILED, f"{rule.label}: {e}"))
            continue
        if predicate_type not in KNOWN_PREDICATE_TYPES:
            failures.append(Finding(R.PREDICATE_UNSUPPORTED, f"unsupported predicate type {predicate_type!r}"))
            continue
        claim_failure = _claims(item.attestation, rule)
        if claim_failure is not None:
            failures.append(claim_failure)
            continue
        return [], predicate_type, rule.label
    return [_at(f, dist, index) for f in failures], None, None


def _at(f: Finding, dist: Distribution, index: int) -> Finding:
    return Finding(f.rule, f.message, artifact=dist.name, attestation=index)


def evaluate(
    dist: Distribution, attestations: Sequence[AttestationInput], policy: Policy, verifier: Verifier
) -> ArtifactResult:
    """Fail-closed evaluation: every attestation must verify and satisfy the policy."""
    bad_name = check_filename(dist.name)
    if bad_name is not None:
        return ArtifactResult(dist.name, dist.digest, (Finding(R.ARTIFACT_FILENAME_INVALID, bad_name, dist.name),))
    if not attestations:
        return ArtifactResult(
            dist.name, dist.digest, (Finding(R.ATTESTATION_MISSING, "no attestations found", dist.name),)
        )
    findings: list[Finding] = []
    predicates: set[str] = set()
    publishers: set[str] = set()
    for i, item in enumerate(attestations):
        failures, predicate_type, label = _evaluate_one(i, item, dist, policy, verifier)
        findings.extend(failures)
        if predicate_type is not None and label is not None:
            predicates.add(predicate_type)
            publishers.add(label)
    for required in policy.required_predicate_types:
        if required not in predicates:
            findings.append(Finding(R.REQUIRED_PREDICATE_MISSING, f"no verified {required} attestation", dist.name))
    if not findings:
        findings.append(
            Finding(
                R.VERIFIED,
                f"{len(attestations)} attestation(s) verified for {', '.join(sorted(publishers))}",
                dist.name,
            )
        )
    return ArtifactResult(
        dist.name,
        dist.digest,
        tuple(sorted(findings, key=Finding._key)),
        predicate_types=tuple(sorted(predicates)),
        publisher=", ".join(sorted(publishers)) or None,
    )


def evaluate_raw(dist: Distribution, raw: bytes | None, policy: Policy, verifier: Verifier) -> ArtifactResult:
    """Evaluate an artifact against an undecoded provenance/attestation document (None: missing)."""
    if raw is None:
        return evaluate(dist, [], policy, verifier)
    try:
        items = parse_attestations(raw)
    except MalformedAttestation as e:
        return ArtifactResult(dist.name, dist.digest, (Finding(R.ATTESTATION_MALFORMED, str(e), dist.name),))
    return evaluate(dist, items, policy, verifier)


def distribution_from_file(path: Path) -> Distribution:
    """Hash a local artifact without opening it as an archive or importing anything from it."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return Distribution.model_construct(name=path.name, digest=h.hexdigest())
