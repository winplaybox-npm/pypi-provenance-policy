"""Command-line interface."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from . import _rules as R
from ._policy import PolicyError, load_policy
from ._pypi import FetchConfig, check_release
from ._report import EXIT_OK, EXIT_USAGE, Finding, Report
from ._verify import MAX_ATTESTATION_BYTES, Verifier, distribution_from_file, evaluate_raw, sigstore_verifier

SIDECAR_SUFFIXES = (".provenance", ".provenance.json", ".publish.attestation")


def _verifier(args: argparse.Namespace) -> Verifier:
    return sigstore_verifier(staging=args.staging, offline=args.offline)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pypi-provenance-policy",
        description="Enforce publisher and workflow policies on PEP 740 attestations.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--policy", required=True, type=Path, help="TOML policy file")
        sp.add_argument("--format", choices=("text", "json"), default="text")
        sp.add_argument("--staging", action="store_true", help="use Sigstore staging instead of production")
        sp.add_argument("--offline", action="store_true", help="do not refresh the cached Sigstore trust root")

    v = sub.add_parser("verify", help="verify local wheels/sdists against provenance files")
    common(v)
    v.add_argument("--provenance", type=Path, help="provenance or attestation file (single artifact only)")
    v.add_argument("dists", nargs="+", type=Path, metavar="DIST")

    c = sub.add_parser("check", help="fetch a release and its provenance from PyPI and verify")
    common(c)
    c.add_argument("--index-url", default="https://pypi.org")
    c.add_argument("--timeout", type=float, default=20.0)
    c.add_argument("--retries", type=int, default=3, choices=range(0, 6))
    c.add_argument("project")
    c.add_argument("release_version", metavar="version")

    vp = sub.add_parser("validate-policy", help="validate a policy file")
    vp.add_argument("policy", type=Path)
    return p


def _read_sidecar(dist: Path, explicit: Path | None) -> tuple[bytes | None, Finding | None]:
    candidates = [explicit] if explicit else [dist.with_name(dist.name + s) for s in SIDECAR_SUFFIXES]
    for c in candidates:
        if c is None or not c.is_file():
            continue
        try:
            if c.stat().st_size > MAX_ATTESTATION_BYTES:
                return None, Finding(R.ATTESTATION_MALFORMED, "attestation document is too large", dist.name)
            return c.read_bytes(), None
        except OSError as e:
            return None, Finding(R.ARTIFACT_UNREADABLE, f"cannot read {c.name}: {e.strerror}", dist.name)
    if explicit is not None:
        return None, Finding(R.ARTIFACT_UNREADABLE, f"provenance file {explicit.name} not found", dist.name)
    return None, None


def _verify(args: argparse.Namespace, verifier: Verifier) -> Report:
    policy = load_policy(args.policy)
    if args.provenance is not None and len(args.dists) != 1:
        return Report(findings=(Finding(R.INVALID_ARGUMENTS, "--provenance requires exactly one DIST"),))
    results = []
    usage: list[Finding] = []
    for d in args.dists:
        if not d.is_file():
            usage.append(Finding(R.ARTIFACT_UNREADABLE, f"{d.name}: not a file", d.name))
            continue
        raw, problem = _read_sidecar(d, args.provenance)
        if problem is not None:
            usage.append(problem)
            continue
        try:
            dist = distribution_from_file(d)
        except OSError as e:
            usage.append(Finding(R.ARTIFACT_UNREADABLE, f"{d.name}: {e.strerror}", d.name))
            continue
        results.append(evaluate_raw(dist, raw, policy, verifier))
    return Report(artifacts=tuple(results), findings=tuple(usage))


def main(argv: Sequence[str] | None = None, *, verifier: Verifier | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "validate-policy":
        try:
            policy = load_policy(args.policy)
        except PolicyError as e:
            print(f"error {R.POLICY_INVALID.id} {R.POLICY_INVALID.name}: {e}", file=sys.stderr)
            return EXIT_USAGE
        print(f"policy ok: {len(policy.publishers)} publisher rule(s)")
        return EXIT_OK
    try:
        if args.command == "verify":
            report = _verify(args, verifier or _verifier(args))
        else:
            if args.timeout <= 0:
                raise PolicyError("--timeout must be positive")
            cfg = FetchConfig(index_url=args.index_url, timeout=args.timeout, retries=args.retries)
            report = check_release(
                args.project, args.release_version, load_policy(args.policy), verifier or _verifier(args), cfg=cfg
            )
    except PolicyError as e:
        report = Report(findings=(Finding(R.POLICY_INVALID, str(e)),))
    sys.stdout.write(report.to_json() if args.format == "json" else report.to_text())
    return report.exit_code


def run() -> None:
    sys.exit(main())
