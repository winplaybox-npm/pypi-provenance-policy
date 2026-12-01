"""Deterministic text and JSON reports."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from ._redact import redact
from ._rules import Outcome, Rule

SCHEMA = "https://github.com/winplaybox-npm/pypi-provenance-policy/report/v1"

EXIT_OK = 0
EXIT_REJECTED = 1
EXIT_USAGE = 2
EXIT_INFRA = 3


@dataclass(frozen=True)
class Finding:
    rule: Rule
    message: str
    artifact: str | None = None
    attestation: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule.id,
            "name": self.rule.name,
            "outcome": self.rule.outcome.value,
            "artifact": self.artifact,
            "attestation": self.attestation,
            "message": redact(self.message),
        }

    def _key(self) -> tuple[str, int, str, str]:
        return (self.artifact or "", -1 if self.attestation is None else self.attestation, self.rule.id, self.message)


@dataclass(frozen=True)
class ArtifactResult:
    name: str
    sha256: str | None
    findings: tuple[Finding, ...]
    predicate_types: tuple[str, ...] = ()
    publisher: str | None = None

    @property
    def verified(self) -> bool:
        return bool(self.findings) and all(f.rule.outcome is Outcome.PASS for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "sha256": self.sha256,
            "verified": self.verified,
            "publisher": self.publisher,
            "predicate_types": sorted(self.predicate_types),
            "findings": [f.to_dict() for f in sorted(self.findings, key=Finding._key)],
        }


@dataclass(frozen=True)
class Report:
    artifacts: tuple[ArtifactResult, ...] = ()
    findings: tuple[Finding, ...] = field(default=())

    def all_findings(self) -> list[Finding]:
        out = list(self.findings)
        for a in self.artifacts:
            out.extend(a.findings)
        return sorted(out, key=Finding._key)

    @property
    def exit_code(self) -> int:
        outcomes = {f.rule.outcome for f in self.all_findings()}
        if Outcome.USAGE in outcomes:
            return EXIT_USAGE
        if Outcome.REJECT in outcomes or any(not a.findings for a in self.artifacts):
            return EXIT_REJECTED
        if Outcome.INFRA in outcomes:
            return EXIT_INFRA
        if not self.artifacts:
            return EXIT_USAGE
        return EXIT_OK

    @property
    def result(self) -> str:
        return {
            EXIT_OK: "verified",
            EXIT_REJECTED: "rejected",
            EXIT_USAGE: "usage-error",
            EXIT_INFRA: "retrieval-error",
        }[self.exit_code]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "result": self.result,
            "exit_code": self.exit_code,
            "artifacts": [a.to_dict() for a in sorted(self.artifacts, key=lambda a: a.name)],
            "findings": [f.to_dict() for f in sorted(self.findings, key=Finding._key)],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True, ensure_ascii=True) + "\n"

    def to_text(self) -> str:
        lines: list[str] = []
        for f in sorted(self.findings, key=Finding._key):
            lines.append(f"error {f.rule.id} {f.rule.name}: {redact(f.message)}")
        for a in sorted(self.artifacts, key=lambda a: a.name):
            status = "PASS" if a.verified else "FAIL"
            lines.append(f"{status} {a.name}")
            for f in sorted(a.findings, key=Finding._key):
                where = "" if f.attestation is None else f" [attestation {f.attestation}]"
                lines.append(f"  {f.rule.id} {f.rule.name}{where}: {redact(f.message)}")
        lines.append(f"result: {self.result} (exit {self.exit_code})")
        return "\n".join(lines) + "\n"
