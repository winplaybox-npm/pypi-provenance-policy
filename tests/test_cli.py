from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from conftest import PROVENANCE, SAMPLE_POLICY, WHEEL, FakeVerifier

from pypi_provenance_policy import cli


@pytest.fixture
def workdir(tmp_path: Path) -> Path:
    shutil.copy(WHEEL, tmp_path / WHEEL.name)
    shutil.copy(PROVENANCE, tmp_path / PROVENANCE.name)
    shutil.copy(SAMPLE_POLICY, tmp_path / "policy.toml")
    return tmp_path


def run(args: list[str], capsys: pytest.CaptureFixture[str], verifier: FakeVerifier | None = None) -> tuple[int, str]:
    code = cli.main(args, verifier=verifier or FakeVerifier())
    return code, capsys.readouterr().out


def test_verify_sidecar_text(workdir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(["verify", "--policy", str(workdir / "policy.toml"), str(workdir / WHEEL.name)], capsys)
    assert code == 0 and out.startswith("PASS sampleproject")


def test_verify_json_explicit(workdir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    prov = workdir / "renamed.json"
    (workdir / PROVENANCE.name).rename(prov)
    code, out = run(
        [
            "verify",
            "--format",
            "json",
            "--policy",
            str(workdir / "policy.toml"),
            "--provenance",
            str(prov),
            str(workdir / WHEEL.name),
        ],
        capsys,
    )
    assert code == 0 and json.loads(out)["result"] == "verified"


def test_verify_missing_provenance(workdir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (workdir / PROVENANCE.name).unlink()
    code, out = run(["verify", "--policy", str(workdir / "policy.toml"), str(workdir / WHEEL.name)], capsys)
    assert code == 1 and "PPP200" in out


def test_verify_explicit_provenance_missing(workdir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(
        [
            "verify",
            "--policy",
            str(workdir / "policy.toml"),
            "--provenance",
            str(workdir / "nope"),
            str(workdir / WHEEL.name),
        ],
        capsys,
    )
    assert code == 2 and "PPP101" in out


def test_verify_rejection(workdir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(
        ["verify", "--policy", str(workdir / "policy.toml"), str(workdir / WHEEL.name)],
        capsys,
        FakeVerifier(error="signature invalid"),
    )
    assert code == 1 and "PPP204" in out


def test_verify_missing_dist(workdir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(["verify", "--policy", str(workdir / "policy.toml"), str(workdir / "nope.whl")], capsys)
    assert code == 2 and "PPP101" in out


def test_verify_provenance_with_many_dists(workdir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    w = str(workdir / WHEEL.name)
    code, out = run(["verify", "--policy", str(workdir / "policy.toml"), "--provenance", w, w, w], capsys)
    assert code == 2 and "PPP102" in out


def test_verify_bad_policy(workdir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (workdir / "policy.toml").write_text("version = 9")
    code, out = run(["verify", "--policy", str(workdir / "policy.toml"), str(workdir / WHEEL.name)], capsys)
    assert code == 2 and "PPP100" in out


def test_validate_policy(workdir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["validate-policy", str(workdir / "policy.toml")]) == 0
    assert "policy ok: 1 publisher rule(s)" in capsys.readouterr().out
    (workdir / "policy.toml").write_text("version = [")
    assert cli.main(["validate-policy", str(workdir / "policy.toml")]) == 2
    assert "PPP100" in capsys.readouterr().err


def test_check_invalid_timeout(workdir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out = run(["check", "--policy", str(workdir / "policy.toml"), "--timeout", "0", "x", "1"], capsys)
    assert code == 2 and "PPP100" in out


def test_check_uses_check_release(
    workdir: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, object] = {}

    def fake(project: str, version: str, policy: object, verifier: object, *, cfg: object) -> object:
        seen.update(project=project, version=version, cfg=cfg)
        from pypi_provenance_policy import Report

        return Report()

    monkeypatch.setattr(cli, "check_release", fake)
    code, _ = run(["check", "--policy", str(workdir / "policy.toml"), "--retries", "1", "demo", "1.0"], capsys)
    assert code == 2 and seen["project"] == "demo" and seen["version"] == "1.0"
    assert seen["cfg"].retries == 1  # type: ignore[attr-defined]


def test_usage_errors_exit_2(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as e:
        cli.main([])
    assert e.value.code == 2
    with pytest.raises(SystemExit) as e:
        cli.main(["--version"])
    assert e.value.code == 0 and "0.1.0" in capsys.readouterr().out


def test_default_verifier_is_sigstore() -> None:
    import argparse

    v = cli._verifier(argparse.Namespace(staging=False, offline=True))
    assert callable(v)
