"""Bounded, retrying retrieval of release files and provenance from a PyPI-compatible index."""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import IO, Any, Protocol

from pypi_attestations import Distribution

from . import __version__
from . import _rules as R
from ._policy import Policy
from ._report import ArtifactResult, Finding, Report
from ._verify import Verifier, check_filename, evaluate_raw

_PROJECT = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,198}[A-Za-z0-9])?$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+!_-]{0,127}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")

MiB = 1024 * 1024


class RetrievalError(Exception):
    """Transient or infrastructure failure."""


class HTTPStatusError(RetrievalError):
    def __init__(self, status: int, url: str) -> None:
        super().__init__(f"HTTP {status} for {url}")
        self.status = status


class UnsafeURLError(Exception):
    pass


class HttpClient(Protocol):
    def fetch(
        self, url: str, *, accept: str, max_bytes: int, on_chunk: Callable[[bytes], None] | None = None
    ) -> bytes: ...


@dataclass(frozen=True)
class FetchConfig:
    index_url: str = "https://pypi.org"
    files_hosts: tuple[str, ...] = ("files.pythonhosted.org",)
    timeout: float = 20.0
    retries: int = 3
    backoff: float = 0.5
    max_json_bytes: int = 16 * MiB
    max_dist_bytes: int = 1024 * MiB
    require_https: bool = True

    @property
    def index_host(self) -> str:
        return urllib.parse.urlsplit(self.index_url).hostname or ""

    @property
    def allowed_hosts(self) -> frozenset[str]:
        return frozenset((self.index_host, *self.files_hosts))


def check_url(url: str, cfg: FetchConfig) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" and (cfg.require_https or parts.scheme != "http"):
        raise UnsafeURLError(f"refusing non-https URL {url}")
    if parts.username or parts.password:
        raise UnsafeURLError("refusing URL with credentials")
    if (parts.hostname or "") not in cfg.allowed_hosts:
        raise UnsafeURLError(f"refusing URL on untrusted host {parts.hostname!r}")


@dataclass
class UrllibClient:
    """Stdlib HTTP client: timeouts, at most `max_redirects` redirects to allowed hosts, size caps."""

    cfg: FetchConfig = field(default_factory=FetchConfig)
    max_redirects: int = 3

    def _opener(self) -> urllib.request.OpenerDirector:
        client = self

        class Redirects(urllib.request.HTTPRedirectHandler):
            max_redirections = client.max_redirects

            def redirect_request(self, req: Any, fp: IO[bytes], code: int, msg: str, headers: Any, newurl: str) -> Any:
                try:
                    check_url(newurl, client.cfg)
                except UnsafeURLError as e:
                    raise RetrievalError(f"unsafe redirect: {e}") from None
                return super().redirect_request(req, fp, code, msg, headers, newurl)

        return urllib.request.build_opener(Redirects)

    def fetch(self, url: str, *, accept: str, max_bytes: int, on_chunk: Callable[[bytes], None] | None = None) -> bytes:
        req = urllib.request.Request(  # noqa: S310 - scheme and host checked by check_url
            url, headers={"Accept": accept, "User-Agent": f"pypi-provenance-policy/{__version__}"}
        )
        try:
            with self._opener().open(req, timeout=self.cfg.timeout) as resp:
                length = resp.headers.get("Content-Length")
                if length is not None and length.isdigit() and int(length) > max_bytes:
                    raise RetrievalError(f"response larger than {max_bytes} bytes")
                buf = bytearray()
                total = 0
                while chunk := resp.read(64 * 1024):
                    total += len(chunk)
                    if total > max_bytes:
                        raise RetrievalError(f"response larger than {max_bytes} bytes")
                    if on_chunk is None:
                        buf += chunk
                    else:
                        on_chunk(chunk)
                return bytes(buf)
        except urllib.error.HTTPError as e:
            raise HTTPStatusError(e.code, url) from None
        except urllib.error.URLError as e:
            raise RetrievalError(f"cannot reach {urllib.parse.urlsplit(url).hostname}: {e.reason}") from None
        except (TimeoutError, OSError) as e:
            raise RetrievalError(f"network error: {type(e).__name__}") from None


def _retrying(fn: Callable[[], bytes], cfg: FetchConfig, sleep: Callable[[float], None]) -> bytes:
    attempt = 0
    while True:
        try:
            return fn()
        except HTTPStatusError as e:
            if e.status not in (408, 425, 429, 500, 502, 503, 504) or attempt >= cfg.retries:
                raise
        except RetrievalError as e:
            if "larger than" in str(e) or "unsafe" in str(e) or attempt >= cfg.retries:
                raise
        sleep(cfg.backoff * (2**attempt))
        attempt += 1


@dataclass(frozen=True)
class RemoteFile:
    filename: str
    url: str
    sha256: str


def _q(segment: str) -> str:
    return urllib.parse.quote(segment, safe="")


def check_release(
    project: str,
    version: str,
    policy: Policy,
    verifier: Verifier,
    *,
    cfg: FetchConfig | None = None,
    client: HttpClient | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> Report:
    """Resolve every file of `project==version`, download and hash it, fetch its provenance and verify."""
    cfg = cfg or FetchConfig()
    http: HttpClient = client or UrllibClient(cfg)
    if not _PROJECT.match(project) or not _VERSION.match(version):
        return Report(findings=(Finding(R.INVALID_ARGUMENTS, "invalid project name or version"),))
    base = cfg.index_url.rstrip("/")

    def get(url: str, accept: str, max_bytes: int, on_chunk: Callable[[bytes], None] | None = None) -> bytes:
        check_url(url, cfg)
        return _retrying(lambda: http.fetch(url, accept=accept, max_bytes=max_bytes, on_chunk=on_chunk), cfg, sleep)

    meta_url = f"{base}/pypi/{_q(project)}/{_q(version)}/json"
    try:
        meta = json.loads(get(meta_url, "application/json", cfg.max_json_bytes))
        files = meta["urls"]
        if not isinstance(files, list):
            raise TypeError
    except HTTPStatusError as e:
        if e.status == 404:
            return Report(findings=(Finding(R.NOT_FOUND, f"{project} {version} not found on {cfg.index_host}"),))
        return Report(findings=(Finding(R.RETRIEVAL_FAILED, str(e)),))
    except (RetrievalError, UnsafeURLError) as e:
        return Report(findings=(Finding(R.RETRIEVAL_FAILED, str(e)),))
    except (ValueError, KeyError, TypeError):
        return Report(findings=(Finding(R.RETRIEVAL_FAILED, "index returned malformed release metadata"),))
    if not files:
        return Report(findings=(Finding(R.PYPI_NO_DISTRIBUTIONS, f"{project} {version} has no files"),))

    results: list[ArtifactResult] = []
    for entry in files:
        filename = entry.get("filename") if isinstance(entry, dict) else None
        url = entry.get("url") if isinstance(entry, dict) else None
        digests = entry.get("digests") if isinstance(entry, dict) else None
        expected = digests.get("sha256") if isinstance(digests, dict) else None
        name = filename if isinstance(filename, str) else "<invalid>"
        problem = check_filename(name) if isinstance(filename, str) else "missing filename"
        if problem is None and not (isinstance(expected, str) and _SHA256.match(expected)):
            problem = "missing or invalid sha256 digest"
        if problem is None:
            try:
                check_url(url if isinstance(url, str) else "", cfg)
            except UnsafeURLError as e:
                problem = str(e)
        if problem is not None:
            results.append(ArtifactResult(name, None, (Finding(R.PYPI_BAD_FILE, problem, name),)))
            continue
        assert isinstance(filename, str) and isinstance(url, str) and isinstance(expected, str)
        results.append(
            _check_file(RemoteFile(filename, url, expected), project, version, base, policy, verifier, get, cfg)
        )
    return Report(artifacts=tuple(results))


def _check_file(
    f: RemoteFile,
    project: str,
    version: str,
    base: str,
    policy: Policy,
    verifier: Verifier,
    get: Callable[..., bytes],
    cfg: FetchConfig,
) -> ArtifactResult:
    h = hashlib.sha256()
    try:
        get(f.url, "application/octet-stream", cfg.max_dist_bytes, h.update)
    except (RetrievalError, UnsafeURLError) as e:
        h = hashlib.sha256()
        return ArtifactResult(f.filename, f.sha256, (Finding(R.RETRIEVAL_FAILED, str(e), f.filename),))
    digest = h.hexdigest()
    if digest != f.sha256:
        return ArtifactResult(
            f.filename, digest, (Finding(R.PYPI_DIGEST_MISMATCH, "downloaded sha256 differs from index", f.filename),)
        )
    prov_url = f"{base}/integrity/{_q(project)}/{_q(version)}/{_q(f.filename)}/provenance"
    raw: bytes | None
    try:
        raw = get(prov_url, "application/vnd.pypi.integrity.v1+json", cfg.max_json_bytes)
    except HTTPStatusError as e:
        if e.status != 404:
            return ArtifactResult(f.filename, digest, (Finding(R.RETRIEVAL_FAILED, str(e), f.filename),))
        raw = None
    except (RetrievalError, UnsafeURLError) as e:
        return ArtifactResult(f.filename, digest, (Finding(R.RETRIEVAL_FAILED, str(e), f.filename),))
    dist = Distribution.model_construct(name=f.filename, digest=digest)
    return evaluate_raw(dist, raw, policy, verifier)
