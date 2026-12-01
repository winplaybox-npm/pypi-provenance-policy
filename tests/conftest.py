from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest
from pypi_attestations import Attestation, AttestationError, Distribution, Publisher

FIXTURES = Path(__file__).parent / "fixtures"
WHEEL = FIXTURES / "sampleproject-4.0.0-py3-none-any.whl"
PROVENANCE = FIXTURES / "sampleproject-4.0.0-py3-none-any.whl.provenance"
SAMPLE_POLICY = FIXTURES / "sampleproject.toml"
WHEEL_SHA = "c23e447ea90d796d1e645c35c4b2de125040add12a845825546f91c93f391b6b"

GITHUB_RULE = """
[[publishers]]
kind = "GitHub"
repository = "pypa/sampleproject"
workflow = "release.yml"
"""


def policy_text(extra: str = "", head: str = "") -> str:
    return f"version = 1\n{head}\n{GITHUB_RULE}{extra}\n"


class FakeVerifier:
    """Stands in for Sigstore: records calls and optionally fails."""

    def __init__(self, error: str | None = None, predicate: str | None = None) -> None:
        self.error = error
        self.predicate = predicate
        self.calls: list[tuple[Publisher, Distribution]] = []

    def __call__(self, attestation: Attestation, identity: Publisher, dist: Distribution) -> str:
        self.calls.append((identity, dist))
        if self.error:
            raise AttestationError(self.error)
        return self.predicate or str(attestation.statement["predicateType"])


def provenance_json() -> dict[str, object]:
    return json.loads(PROVENANCE.read_text())


def with_statement(prov: dict[str, object], **changes: object) -> bytes:
    """Rewrite the statement of the first attestation (signature becomes invalid; fine for fakes)."""
    att = prov["attestation_bundles"][0]["attestations"][0]  # type: ignore[index]
    stmt = json.loads(base64.b64decode(att["envelope"]["statement"]))
    stmt.update(changes)
    att["envelope"]["statement"] = base64.b64encode(json.dumps(stmt).encode()).decode()
    return json.dumps(prov).encode()


@pytest.fixture
def dist() -> Distribution:
    return Distribution(name=WHEEL.name, digest=WHEEL_SHA)


@pytest.fixture
def raw_provenance() -> bytes:
    return PROVENANCE.read_bytes()
