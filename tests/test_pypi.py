from __future__ import annotations

import http.server
import json
import threading
from collections.abc import Callable, Iterator

import pytest
from conftest import PROVENANCE, WHEEL, WHEEL_SHA, FakeVerifier, policy_text

from pypi_provenance_policy import FetchConfig, RetrievalError, UrllibClient, check_release, parse_policy
from pypi_provenance_policy._pypi import HTTPStatusError, UnsafeURLError, check_url

POLICY = parse_policy(policy_text())
FILE_URL = f"https://files.pythonhosted.org/packages/xx/{WHEEL.name}"
META_URL = "https://pypi.org/pypi/sampleproject/4.0.0/json"
PROV_URL = f"https://pypi.org/integrity/sampleproject/4.0.0/{WHEEL.name}/provenance"


def meta(**overrides: object) -> bytes:
    entry = {"filename": WHEEL.name, "url": FILE_URL, "digests": {"sha256": WHEEL_SHA}}
    entry.update(overrides)
    return json.dumps({"urls": [entry]}).encode()


Responder = Callable[[], bytes]


class FakeClient:
    def __init__(self, routes: dict[str, list[bytes | Exception]]) -> None:
        self.routes = routes
        self.calls: list[tuple[str, str]] = []

    def fetch(self, url: str, *, accept: str, max_bytes: int, on_chunk: Callable[[bytes], None] | None = None) -> bytes:
        self.calls.append((url, accept))
        queue = self.routes.get(url)
        if not queue:
            raise HTTPStatusError(404, url)
        item = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(item, Exception):
            raise item
        if on_chunk is not None:
            on_chunk(item)
            return b""
        return item


def routes(**over: list[bytes | Exception]) -> dict[str, list[bytes | Exception]]:
    r: dict[str, list[bytes | Exception]] = {
        META_URL: [meta()],
        FILE_URL: [WHEEL.read_bytes()],
        PROV_URL: [PROVENANCE.read_bytes()],
    }
    r.update(
        {k.replace("META", META_URL).replace("FILE", FILE_URL).replace("PROV", PROV_URL): v for k, v in over.items()}
    )
    return r


def run(client: FakeClient, project: str = "sampleproject", version: str = "4.0.0", **cfg: object):  # type: ignore[no-untyped-def]
    sleeps: list[float] = []
    report = check_release(
        project,
        version,
        POLICY,
        FakeVerifier(),
        cfg=FetchConfig(**cfg),
        client=client,  # type: ignore[arg-type]
        sleep=sleeps.append,
    )
    return report, sleeps


def rule_ids(report) -> list[str]:  # type: ignore[no-untyped-def]
    return [f.rule.id for f in report.all_findings()]


def test_success() -> None:
    client = FakeClient(routes())
    report, sleeps = run(client)
    assert report.exit_code == 0 and rule_ids(report) == ["PPP001"] and not sleeps
    assert client.calls[2] == (PROV_URL, "application/vnd.pypi.integrity.v1+json")


def test_not_found_is_usage_error() -> None:
    report, _ = run(FakeClient(routes(META=[])))
    assert rule_ids(report) == ["PPP501"] and report.exit_code == 2


@pytest.mark.parametrize(("project", "version"), [("../x", "1"), ("a", "1/../2"), ("", "1"), ("a", "")])
def test_invalid_arguments(project: str, version: str) -> None:
    client = FakeClient(routes())
    report, _ = run(client, project, version)
    assert rule_ids(report) == ["PPP102"] and report.exit_code == 2 and not client.calls


def test_transient_errors_retry_then_succeed() -> None:
    client = FakeClient(routes(META=[HTTPStatusError(503, META_URL), RetrievalError("reset"), meta()]))
    report, sleeps = run(client)
    assert report.exit_code == 0 and sleeps == [0.5, 1.0]


def test_retries_exhausted_is_infra() -> None:
    report, sleeps = run(FakeClient(routes(META=[HTTPStatusError(502, META_URL)])), retries=2)
    assert rule_ids(report) == ["PPP500"] and report.exit_code == 3 and len(sleeps) == 2


def test_non_retryable_status() -> None:
    report, sleeps = run(FakeClient(routes(META=[HTTPStatusError(403, META_URL)])))
    assert rule_ids(report) == ["PPP500"] and not sleeps


def test_too_large_is_not_retried() -> None:
    report, sleeps = run(FakeClient(routes(META=[RetrievalError("response larger than 1 bytes")])))
    assert rule_ids(report) == ["PPP500"] and not sleeps


@pytest.mark.parametrize("body", [b"nope", b"[]", b'{"urls": 1}', b"{}"])
def test_malformed_metadata(body: bytes) -> None:
    report, _ = run(FakeClient(routes(META=[body])))
    assert rule_ids(report) == ["PPP500"]


def test_no_files() -> None:
    report, _ = run(FakeClient(routes(META=[b'{"urls": []}'])))
    assert rule_ids(report) == ["PPP401"] and report.exit_code == 1


@pytest.mark.parametrize(
    "override",
    [
        {"filename": "../../etc/sampleproject-4.0.0-py3-none-any.whl"},
        {"filename": "sub/sampleproject-4.0.0-py3-none-any.whl"},
        {"filename": 5},
        {"url": "http://files.pythonhosted.org/x.whl"},
        {"url": "https://evil.example/x.whl"},
        {"url": "https://user:pw@files.pythonhosted.org/x.whl"},
        {"url": None},
        {"digests": {"sha256": "abc"}},
        {"digests": None},
    ],
)
def test_unsafe_files_are_rejected_without_download(override: dict[str, object]) -> None:
    client = FakeClient(routes(META=[meta(**override)]))
    report, _ = run(client)
    assert rule_ids(report) == ["PPP402"] and report.exit_code == 1
    assert [u for u, _ in client.calls] == [META_URL]


def test_non_dict_file_entry() -> None:
    report, _ = run(FakeClient(routes(META=[b'{"urls": ["x"]}'])))
    assert rule_ids(report) == ["PPP402"]


def test_download_digest_mismatch() -> None:
    report, _ = run(FakeClient(routes(FILE=[b"tampered"])))
    assert rule_ids(report) == ["PPP400"] and report.exit_code == 1


def test_download_failure() -> None:
    report, _ = run(FakeClient(routes(FILE=[HTTPStatusError(500, FILE_URL)])), retries=0)
    assert rule_ids(report) == ["PPP500"] and report.exit_code == 3


def test_missing_provenance() -> None:
    report, _ = run(FakeClient(routes(PROV=[])))
    assert rule_ids(report) == ["PPP200"] and report.exit_code == 1


def test_provenance_server_error() -> None:
    report, _ = run(FakeClient(routes(PROV=[HTTPStatusError(500, PROV_URL)])), retries=0)
    assert rule_ids(report) == ["PPP500"]


def test_provenance_network_error() -> None:
    report, _ = run(FakeClient(routes(PROV=[RetrievalError("timeout")])), retries=0)
    assert rule_ids(report) == ["PPP500"]


def test_rejection_beats_infra() -> None:
    other = "sampleproject-4.0.0.tar.gz"
    body = json.loads(meta())
    body["urls"].append(
        {"filename": other, "url": f"https://files.pythonhosted.org/{other}", "digests": {"sha256": "1" * 64}}
    )
    r = routes(META=[json.dumps(body).encode()], PROV=[])
    report, _ = run(FakeClient(r), retries=0)
    assert sorted(rule_ids(report)) == ["PPP200", "PPP500"] and report.exit_code == 1


def test_check_url() -> None:
    cfg = FetchConfig()
    check_url("https://pypi.org/x", cfg)
    for bad in ("ftp://pypi.org/x", "https://evil/x", "https://a:b@pypi.org/x", "http://pypi.org/x"):
        with pytest.raises(UnsafeURLError):
            check_url(bad, cfg)
    check_url("http://pypi.org/x", FetchConfig(require_https=False))


# --- real HTTP client against a local server -------------------------------------------------


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        host = f"127.0.0.1:{self.server.server_address[1]}"
        if self.path == "/ok":
            body = b"x" * 1000
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/nolength":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"y" * 5000)
        elif self.path.startswith("/loop"):
            self.send_response(302)
            self.send_header("Location", f"http://{host}/loop")
            self.end_headers()
        elif self.path == "/one":
            self.send_response(302)
            self.send_header("Location", f"http://{host}/ok")
            self.end_headers()
        elif self.path == "/evil":
            self.send_response(302)
            self.send_header("Location", "http://evil.example/x")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()


@pytest.fixture(scope="module")
def server() -> Iterator[str]:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def client() -> UrllibClient:
    return UrllibClient(FetchConfig(index_url="http://127.0.0.1", files_hosts=(), require_https=False, timeout=5))


def test_client_ok_and_streaming(server: str) -> None:
    assert client().fetch(f"{server}/ok", accept="*/*", max_bytes=2000) == b"x" * 1000
    seen: list[bytes] = []
    assert client().fetch(f"{server}/ok", accept="*/*", max_bytes=2000, on_chunk=seen.append) == b""
    assert b"".join(seen) == b"x" * 1000
    assert client().fetch(f"{server}/one", accept="*/*", max_bytes=2000) == b"x" * 1000


def test_client_size_limits(server: str) -> None:
    with pytest.raises(RetrievalError, match="larger than"):
        client().fetch(f"{server}/ok", accept="*/*", max_bytes=10)
    with pytest.raises(RetrievalError, match="larger than"):
        client().fetch(f"{server}/nolength", accept="*/*", max_bytes=10)


def test_client_status_and_redirects(server: str) -> None:
    with pytest.raises(HTTPStatusError) as e:
        client().fetch(f"{server}/missing", accept="*/*", max_bytes=10)
    assert e.value.status == 404
    with pytest.raises(HTTPStatusError):
        client().fetch(f"{server}/loop", accept="*/*", max_bytes=10)
    with pytest.raises(RetrievalError, match="unsafe redirect"):
        client().fetch(f"{server}/evil", accept="*/*", max_bytes=10)


def test_client_unreachable() -> None:
    with pytest.raises(RetrievalError):
        client().fetch("http://127.0.0.1:9/x", accept="*/*", max_bytes=10)
