"""Stable, machine-readable rule identifiers."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Outcome(StrEnum):
    """How a finding affects the overall result."""

    PASS = "pass"  # noqa: S105
    REJECT = "reject"
    USAGE = "usage"
    INFRA = "infra"


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    outcome: Outcome
    summary: str


def _r(id: str, name: str, outcome: Outcome, summary: str) -> Rule:
    return Rule(id, name, outcome, summary)


VERIFIED = _r("PPP001", "verified", Outcome.PASS, "Artifact is attested and policy-compliant.")

POLICY_INVALID = _r("PPP100", "policy-invalid", Outcome.USAGE, "Policy file is missing or invalid.")
ARTIFACT_UNREADABLE = _r("PPP101", "artifact-unreadable", Outcome.USAGE, "Artifact file cannot be read.")
INVALID_ARGUMENTS = _r("PPP102", "invalid-arguments", Outcome.USAGE, "Invalid command-line arguments.")

ATTESTATION_MISSING = _r("PPP200", "attestation-missing", Outcome.REJECT, "No attestation for the artifact.")
ATTESTATION_MALFORMED = _r(
    "PPP201", "attestation-malformed", Outcome.REJECT, "Attestation or provenance cannot be parsed."
)
SUBJECT_MISMATCH = _r("PPP202", "subject-mismatch", Outcome.REJECT, "Attestation subject does not match the artifact.")
PREDICATE_UNSUPPORTED = _r(
    "PPP203", "predicate-unsupported", Outcome.REJECT, "Attestation predicate type is not supported."
)
VERIFICATION_FAILED = _r(
    "PPP204",
    "verification-failed",
    Outcome.REJECT,
    "Sigstore signature or publisher identity verification failed.",
)
ARTIFACT_FILENAME_INVALID = _r(
    "PPP205", "artifact-filename-invalid", Outcome.REJECT, "Artifact is not a valid wheel or sdist filename."
)
REQUIRED_PREDICATE_MISSING = _r(
    "PPP206",
    "required-predicate-missing",
    Outcome.REJECT,
    "A predicate type required by the policy has no verified attestation.",
)

PUBLISHER_NOT_ALLOWED = _r("PPP300", "publisher-not-allowed", Outcome.REJECT, "Publisher is not allowed by the policy.")
ENVIRONMENT_MISMATCH = _r(
    "PPP301", "environment-mismatch", Outcome.REJECT, "Publishing environment is not allowed by the policy."
)
REF_NOT_ALLOWED = _r("PPP302", "ref-not-allowed", Outcome.REJECT, "Source ref is not allowed by the policy.")
TRIGGER_NOT_ALLOWED = _r("PPP303", "trigger-not-allowed", Outcome.REJECT, "Build trigger is not allowed by the policy.")
RUNNER_NOT_ALLOWED = _r(
    "PPP304", "runner-not-allowed", Outcome.REJECT, "Runner environment is not allowed by the policy."
)
CLAIM_MISSING = _r("PPP305", "claim-missing", Outcome.REJECT, "Certificate lacks a claim the policy constrains.")

PYPI_DIGEST_MISMATCH = _r(
    "PPP400", "pypi-digest-mismatch", Outcome.REJECT, "Downloaded file does not match PyPI's digest."
)
PYPI_NO_DISTRIBUTIONS = _r("PPP401", "pypi-no-distributions", Outcome.REJECT, "Release has no distribution files.")
PYPI_BAD_FILE = _r("PPP402", "pypi-bad-file", Outcome.REJECT, "PyPI returned an unsafe filename or download URL.")

RETRIEVAL_FAILED = _r("PPP500", "retrieval-failed", Outcome.INFRA, "Network retrieval failed.")
NOT_FOUND = _r("PPP501", "not-found", Outcome.USAGE, "Project or version does not exist on the index.")

ALL_RULES: tuple[Rule, ...] = tuple(sorted((v for v in globals().values() if isinstance(v, Rule)), key=lambda r: r.id))
