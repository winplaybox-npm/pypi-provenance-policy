from __future__ import annotations

import json

from conftest import FakeVerifier, policy_text
from pypi_attestations import Distribution

from pypi_provenance_policy import (
    ALL_RULES,
    ArtifactResult,
    Finding,
    Outcome,
    Report,
    evaluate_raw,
    parse_policy,
    redact,
)
from pypi_provenance_policy import _rules as R


def test_rule_ids_are_unique_and_stable() -> None:
    assert len({r.id for r in ALL_RULES}) == len(ALL_RULES) == 22
    assert [r.id for r in ALL_RULES] == sorted(r.id for r in ALL_RULES)
    assert R.VERIFIED.id == "PPP001" and R.RETRIEVAL_FAILED.id == "PPP500"


def test_exit_code_precedence() -> None:
    ok = ArtifactResult("a", None, (Finding(R.VERIFIED, "ok", "a"),))
    rej = ArtifactResult("b", None, (Finding(R.SUBJECT_MISMATCH, "x", "b"),))
    infra = ArtifactResult("c", None, (Finding(R.RETRIEVAL_FAILED, "x", "c"),))
    assert Report(artifacts=(ok,)).exit_code == 0
    assert Report(artifacts=(ok, infra)).exit_code == 3
    assert Report(artifacts=(ok, infra, rej)).exit_code == 1
    assert Report(artifacts=(ok,), findings=(Finding(R.POLICY_INVALID, "x"),)).exit_code == 2
    assert Report().exit_code == 2
    assert Report(artifacts=(ArtifactResult("d", None, ()),)).exit_code == 1
    assert Report(artifacts=(ok, infra)).result == "retrieval-error"


def test_json_is_deterministic(dist: Distribution, raw_provenance: bytes) -> None:
    p = parse_policy(policy_text("refs = ['refs/tags/*']"))
    a = evaluate_raw(dist, raw_provenance, p, FakeVerifier())
    b = evaluate_raw(Distribution(name="sampleproject-4.0.0.tar.gz", digest="0" * 64), None, p, FakeVerifier())
    one = Report(artifacts=(a, b)).to_json()
    two = Report(artifacts=(b, a)).to_json()
    assert one == two
    data = json.loads(one)
    assert data["schema"].endswith("/report/v1")
    assert [x["name"] for x in data["artifacts"]] == sorted(x["name"] for x in data["artifacts"])
    assert data["exit_code"] == 1 and data["result"] == "rejected"
    assert one == json.dumps(data, indent=2, sort_keys=True) + "\n"


def test_text_report(dist: Distribution, raw_provenance: bytes) -> None:
    r = Report(
        artifacts=(evaluate_raw(dist, raw_provenance, parse_policy(policy_text()), FakeVerifier()),),
        findings=(Finding(R.RETRIEVAL_FAILED, "boom https://u:p@x.org/a?token=1"),),
    )
    text = r.to_text()
    assert text.splitlines()[0] == "error PPP500 retrieval-failed: boom https://<redacted>@x.org/a?<redacted>"
    assert "PASS sampleproject-4.0.0-py3-none-any.whl" in text
    assert text.endswith("result: retrieval-error (exit 3)\n")


def test_redaction() -> None:
    assert redact("https://user:secret@host/p") == "https://<redacted>@host/p"
    assert redact("see https://h/p?sig=abc&x=1 now") == "see https://h/p?<redacted> now"
    secrets = [
        "pypi-AgEIcHlwaS5vcmcCJGFhYWFhYWFh",
        "ghp_" + "a" * 36,
        "github_pat_" + "b" * 40,
        "glpat-" + "c" * 20,
        "Bearer abcdefghijklmnop",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlLXZhbHVl",
    ]
    for s in secrets:
        out = redact(f"token {s} end")
        assert s not in out and "<redacted>" in out
    assert redact("plain message refs/heads/main") == "plain message refs/heads/main"


def test_findings_are_redacted_in_json() -> None:
    f = Finding(R.RETRIEVAL_FAILED, "Authorization: Bearer abcdefghijklmnopq", "a")
    data = json.loads(Report(artifacts=(ArtifactResult("a", None, (f,)),)).to_json())
    assert "abcdefghijklmnopq" not in json.dumps(data)
    assert Outcome.INFRA.value == data["artifacts"][0]["findings"][0]["outcome"]
