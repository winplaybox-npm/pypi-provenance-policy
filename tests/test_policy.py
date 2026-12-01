from __future__ import annotations

import random
from pathlib import Path

import pytest
from conftest import SAMPLE_POLICY, policy_text

from pypi_provenance_policy import PolicyError, load_policy, parse_policy
from pypi_provenance_policy._policy import MAX_POLICY_BYTES

EXAMPLE = Path(__file__).parent.parent / "examples" / "policy.toml"


def test_example_and_fixture_policies_are_valid() -> None:
    assert load_policy(EXAMPLE).publishers[0].get("environment") == "pypi"
    p = load_policy(SAMPLE_POLICY)
    assert p.publishers[0].refs == ("refs/heads/main",)
    assert p.required_predicate_types == ("https://docs.pypi.org/attestations/publish/v1",)


def test_all_kinds() -> None:
    p = parse_policy(
        policy_text(
            """
[[publishers]]
kind = "GitLab"
repository = "group/sub/project"
workflow_filepath = ".gitlab-ci.yml"
environment = "release"

[[publishers]]
kind = "Google"
email = "publisher@project.iam.gserviceaccount.com"

[[publishers]]
kind = "CircleCI"
project_id = "0b6f2a4e-1b1a-4c58-9bb1-2b6b0f1f9b3a"
pipeline_definition_id = "6e4b1b1a-0c0a-4a0a-8a0a-0a0a0a0a0a0a"
vcs_ref = "refs/heads/main"
"""
        )
    )
    kinds = [r.kind for r in p.publishers]
    assert kinds == ["GitHub", "GitLab", "Google", "CircleCI"]
    identities = [r.to_identity() for r in p.publishers]
    assert [i.kind for i in identities] == kinds
    assert p.publishers[1].label == "GitLab:group/sub/project@.gitlab-ci.yml"
    assert p.publishers[2].label == "Google:publisher@project.iam.gserviceaccount.com"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "version must be 1"),
        ("version = 2\n[[publishers]]\nkind='GitHub'\nrepository='a/b'\nworkflow='x.yml'", "version must be 1"),
        ("version = true", "version must be 1"),
        ("version = 1", "publishers must be a non-empty"),
        ("version = 1\npublishers = []", "publishers must be a non-empty"),
        ("version = 1\npublishers = ['x']", "must be a table"),
        ("version = 1\nextra = 1", "unknown top-level keys: extra"),
        ("version = 1\n[[publishers]]\nkind = 'Jenkins'", "kind must be one of"),
        ("version = 1\n[[publishers]]\nkind = 'GitHub'\nrepository = 'a/b'", "missing required keys: workflow"),
        (policy_text("environmnt = 'pypi'"), "unknown keys for kind GitHub: environmnt"),
        (policy_text().replace("pypa/sampleproject", "not a repo"), "owner/repo"),
        (policy_text().replace("release.yml", ".github/workflows/release.yml"), "workflow filename"),
        (policy_text().replace("release.yml", ""), "non-empty string"),
        (policy_text().replace('"release.yml"', "1"), "non-empty string"),
        (policy_text().replace("release.yml", " release.yml"), "surrounding whitespace"),
        (policy_text("refs = []"), "refs must be a non-empty array"),
        (policy_text("refs = 'refs/heads/main'"), "refs must be a non-empty array"),
        (policy_text("refs = ['a', 'a']"), "duplicates"),
        (policy_text('triggers = ["a\\u0007"]'), "control characters"),
        (
            policy_text(
                "\n" + "[[publishers]]\nkind = 'GitHub'\nrepository = 'pypa/sampleproject'\nworkflow = 'release.yml'"
            ),
            "duplicate entries",
        ),
        (policy_text(head="required_predicate_types = ['https://example.com/x']"), "unsupported predicate types"),
        (policy_text(head="required_predicate_types = []"), "non-empty array"),
        ("version = 1\n[[publishers]]\nkind='GitLab'\nrepository='g/../p'\nworkflow_filepath='x'", "group/project"),
        ("version = 1\n[[publishers]]\nkind='GitLab'\nrepository='g/p'\nworkflow_filepath='../x'", "relative path"),
        ("version = 1\n[[publishers]]\nkind='Google'\nemail='nope'", "service account email"),
        (
            "version = 1\n[[publishers]]\nkind='CircleCI'\nproject_id='x'\npipeline_definition_id='y'",
            "must be a UUID",
        ),
        ("version = [", "invalid TOML"),
    ],
)
def test_invalid_policies(text: str, message: str) -> None:
    with pytest.raises(PolicyError, match=message.replace("(", r"\(")):
        parse_policy(text)


def test_policy_file_errors(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="cannot read policy file"):
        load_policy(tmp_path / "missing.toml")
    bad = tmp_path / "bad.toml"
    bad.write_bytes(b"\xff\xfe")
    with pytest.raises(PolicyError, match="not valid UTF-8"):
        load_policy(bad)
    big = tmp_path / "big.toml"
    big.write_bytes(b"#" * (MAX_POLICY_BYTES + 1))
    with pytest.raises(PolicyError, match="too large"):
        load_policy(big)
    with pytest.raises(PolicyError, match="too large"):
        parse_policy("#" * (MAX_POLICY_BYTES + 1))


def test_fuzz_policy_parser_only_raises_policy_error() -> None:
    rng = random.Random(740)
    alphabet = "[]{}=\"'.,#\n abc123kindversionpublishers"
    seeds = [policy_text(), policy_text("refs = ['refs/tags/*']")]
    for _ in range(2000):
        if rng.random() < 0.5:
            text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 80)))
        else:
            s = list(rng.choice(seeds))
            for _ in range(rng.randint(1, 5)):
                s[rng.randrange(len(s))] = rng.choice(alphabet)
            text = "".join(s)
        try:
            parse_policy(text)
        except PolicyError:
            pass
