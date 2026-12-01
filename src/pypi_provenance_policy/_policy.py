"""Versioned TOML policy format."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pypi_attestations import (
    AttestationType,
    CircleCIPublisher,
    GitHubPublisher,
    GitLabPublisher,
    GooglePublisher,
    Publisher,
)

SUPPORTED_VERSION = 1
MAX_POLICY_BYTES = 1024 * 1024
KNOWN_PREDICATE_TYPES: frozenset[str] = frozenset(t.value for t in AttestationType)
DEFAULT_REQUIRED_PREDICATE_TYPES: tuple[str, ...] = (AttestationType.PYPI_PUBLISH_V1.value,)

_GITHUB_REPO = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
_GITLAB_REPO = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+$")
_WORKFLOW = re.compile(r"^[A-Za-z0-9._-]+\.ya?ml$")
_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

_COMMON_KEYS = {"kind", "refs", "triggers", "runner_environments"}
_KIND_KEYS: dict[str, tuple[set[str], set[str]]] = {
    "GitHub": ({"repository", "workflow"}, {"environment"}),
    "GitLab": ({"repository", "workflow_filepath"}, {"environment"}),
    "Google": ({"email"}, set()),
    "CircleCI": ({"project_id", "pipeline_definition_id"}, {"vcs_origin", "vcs_ref"}),
}
_TOP_KEYS = {"version", "required_predicate_types", "publishers"}


class PolicyError(ValueError):
    """Raised for any invalid policy document."""


@dataclass(frozen=True)
class PublisherRule:
    """One allowed Trusted Publisher plus optional certificate-claim constraints."""

    kind: str
    fields: tuple[tuple[str, str], ...]
    refs: tuple[str, ...] = ()
    triggers: tuple[str, ...] = ()
    runner_environments: tuple[str, ...] = ()

    def get(self, key: str) -> str | None:
        return dict(self.fields).get(key)

    @property
    def label(self) -> str:
        primary = self.get("repository") or self.get("email") or self.get("project_id") or "?"
        workflow = self.get("workflow") or self.get("workflow_filepath")
        return f"{self.kind}:{primary}" + (f"@{workflow}" if workflow else "")

    def to_identity(self) -> Publisher:
        """The `pypi-attestations` publisher used for cryptographic identity verification."""
        f = dict(self.fields)
        if self.kind == "GitHub":
            return GitHubPublisher(repository=f["repository"], workflow=f["workflow"], environment=f.get("environment"))
        if self.kind == "GitLab":
            return GitLabPublisher(
                repository=f["repository"],
                workflow_filepath=f["workflow_filepath"],
                environment=f.get("environment"),
            )
        if self.kind == "Google":
            return GooglePublisher(email=f["email"])
        return CircleCIPublisher(
            project_id=f["project_id"],
            pipeline_definition_id=f["pipeline_definition_id"],
            vcs_origin=f.get("vcs_origin"),
            vcs_ref=f.get("vcs_ref"),
        )


@dataclass(frozen=True)
class Policy:
    version: int
    publishers: tuple[PublisherRule, ...]
    required_predicate_types: tuple[str, ...] = DEFAULT_REQUIRED_PREDICATE_TYPES


def _str(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise PolicyError(f"{where} must be a non-empty string without surrounding whitespace")
    if any(ord(c) < 0x20 for c in value):
        raise PolicyError(f"{where} must not contain control characters")
    return value


def _str_list(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise PolicyError(f"{where} must be a non-empty array of strings")
    items = tuple(_str(v, f"{where}[{i}]") for i, v in enumerate(value))
    if len(set(items)) != len(items):
        raise PolicyError(f"{where} contains duplicates")
    return items


def _publisher(raw: Any, where: str) -> PublisherRule:
    if not isinstance(raw, Mapping):
        raise PolicyError(f"{where} must be a table")
    kind = raw.get("kind")
    if kind not in _KIND_KEYS:
        raise PolicyError(f"{where}.kind must be one of {', '.join(sorted(_KIND_KEYS))}")
    required, optional = _KIND_KEYS[kind]
    unknown = set(raw) - required - optional - _COMMON_KEYS
    if unknown:
        raise PolicyError(f"{where} has unknown keys for kind {kind}: {', '.join(sorted(unknown))}")
    missing = required - set(raw)
    if missing:
        raise PolicyError(f"{where} is missing required keys: {', '.join(sorted(missing))}")
    fields = {k: _str(raw[k], f"{where}.{k}") for k in sorted((required | optional) & set(raw))}
    if kind == "GitHub":
        if not _GITHUB_REPO.match(fields["repository"]):
            raise PolicyError(f"{where}.repository must look like 'owner/repo'")
        if not _WORKFLOW.match(fields["workflow"]):
            raise PolicyError(f"{where}.workflow must be a workflow filename such as 'publish.yml'")
    elif kind == "GitLab":
        if not _GITLAB_REPO.match(fields["repository"]) or ".." in fields["repository"].split("/"):
            raise PolicyError(f"{where}.repository must look like 'group/project'")
        if ".." in fields["workflow_filepath"].split("/") or fields["workflow_filepath"].startswith("/"):
            raise PolicyError(f"{where}.workflow_filepath must be a relative path inside the repository")
    elif kind == "Google":
        if not _EMAIL.match(fields["email"]):
            raise PolicyError(f"{where}.email must be a service account email")
    else:
        for key in ("project_id", "pipeline_definition_id"):
            if not _UUID.match(fields[key]):
                raise PolicyError(f"{where}.{key} must be a UUID")
    return PublisherRule(
        kind=kind,
        fields=tuple(sorted(fields.items())),
        refs=_str_list(raw["refs"], f"{where}.refs") if "refs" in raw else (),
        triggers=_str_list(raw["triggers"], f"{where}.triggers") if "triggers" in raw else (),
        runner_environments=(
            _str_list(raw["runner_environments"], f"{where}.runner_environments")
            if "runner_environments" in raw
            else ()
        ),
    )


def policy_from_mapping(data: Mapping[str, Any]) -> Policy:
    """Validate an already-parsed policy document."""
    unknown = set(data) - _TOP_KEYS
    if unknown:
        raise PolicyError(f"unknown top-level keys: {', '.join(sorted(unknown))}")
    version = data.get("version")
    if version != SUPPORTED_VERSION or isinstance(version, bool):
        raise PolicyError(f"version must be {SUPPORTED_VERSION}")
    raw_publishers = data.get("publishers")
    if not isinstance(raw_publishers, list) or not raw_publishers:
        raise PolicyError("publishers must be a non-empty array of tables ([[publishers]])")
    publishers = tuple(_publisher(p, f"publishers[{i}]") for i, p in enumerate(raw_publishers))
    if len(set(publishers)) != len(publishers):
        raise PolicyError("publishers contains duplicate entries")
    predicates = DEFAULT_REQUIRED_PREDICATE_TYPES
    if "required_predicate_types" in data:
        predicates = _str_list(data["required_predicate_types"], "required_predicate_types")
        bad = [p for p in predicates if p not in KNOWN_PREDICATE_TYPES]
        if bad:
            raise PolicyError(f"unsupported predicate types: {', '.join(bad)}")
    return Policy(version=SUPPORTED_VERSION, publishers=publishers, required_predicate_types=predicates)


def parse_policy(text: str) -> Policy:
    """Parse and validate a TOML policy document."""
    if len(text.encode("utf-8", "surrogatepass")) > MAX_POLICY_BYTES:
        raise PolicyError("policy file is too large")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise PolicyError(f"invalid TOML: {e}") from None
    return policy_from_mapping(data)


def load_policy(path: str | Path) -> Policy:
    """Read and validate a TOML policy file."""
    p = Path(path)
    try:
        if p.stat().st_size > MAX_POLICY_BYTES:
            raise PolicyError("policy file is too large")
        raw = p.read_bytes()
    except OSError as e:
        raise PolicyError(f"cannot read policy file: {e.strerror or e}") from None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise PolicyError("policy file is not valid UTF-8") from None
    return parse_policy(text)
