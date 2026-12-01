"""Enforce publisher and workflow policies on PEP 740 PyPI attestations.

Cryptographic verification is delegated to the official `pypi-attestations` package;
this library adds a versioned policy format, fail-closed evaluation and stable reports.
"""

from __future__ import annotations

__version__ = "0.1.0"

from ._policy import Policy, PolicyError, PublisherRule, load_policy, parse_policy, policy_from_mapping
from ._pypi import FetchConfig, HttpClient, RetrievalError, UrllibClient, check_release
from ._redact import redact
from ._report import EXIT_INFRA, EXIT_OK, EXIT_REJECTED, EXIT_USAGE, ArtifactResult, Finding, Report
from ._rules import ALL_RULES, Outcome, Rule
from ._verify import (
    AttestationInput,
    Verifier,
    distribution_from_file,
    evaluate,
    evaluate_raw,
    parse_attestations,
    sigstore_verifier,
)

__all__ = [
    "ALL_RULES",
    "EXIT_INFRA",
    "EXIT_OK",
    "EXIT_REJECTED",
    "EXIT_USAGE",
    "ArtifactResult",
    "AttestationInput",
    "FetchConfig",
    "Finding",
    "HttpClient",
    "Outcome",
    "Policy",
    "PolicyError",
    "PublisherRule",
    "Report",
    "RetrievalError",
    "Rule",
    "UrllibClient",
    "Verifier",
    "__version__",
    "check_release",
    "distribution_from_file",
    "evaluate",
    "evaluate_raw",
    "load_policy",
    "parse_attestations",
    "parse_policy",
    "policy_from_mapping",
    "redact",
    "sigstore_verifier",
]
