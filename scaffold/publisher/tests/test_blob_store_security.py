"""Security and positive-control tests for scaffold.publisher.blob_store (VAL-SCF-001)."""
from __future__ import annotations

import hashlib
import io
import socket
from pathlib import Path

import pytest

from scaffold.publisher import blob_store as bs


class _FakeSock:
    def __init__(self) -> None:
        self.timeouts: list[float] = []

    def settimeout(self, value: float) -> None:
        self.timeouts.append(value)


class _FakeResponse:
    def __init__(self, status: int, body: bytes, headers: dict[str, str] | None = None) -> None:
        self.status = status
        self._stream = io.BytesIO(body)
        self._headers = {k.lower(): v for k, v in (headers or {}).items()}

    def getheader(self, name: str, default=None):
        return self._headers.get(name.lower(), default)

    def read(self, n: int = -1) -> bytes:
        return self._stream.read(n)


def test_local_put_and_fetch_positive_control(tmp_path: Path) -> None:
    store = bs.LocalBlobStore(tmp_path / "blobs")
    payload = b"valid-solution-bytes"
    res = store.put(payload, kind="v1_submit_solution")
    assert res.cid == f"local://v1_submit_solution/{hashlib.sha256(payload).hexdigest()}"
    assert store.fetch(res.cid, max_bytes=1024) == payload


@pytest.mark.parametrize("bad_kind", ["..", ".", "../escape", "a/b", "a..b", "bad.kind", "", "a b"])
def test_local_rejects_traversal_and_unsafe_kinds(tmp_path: Path, bad_kind: str) -> None:
    store = bs.LocalBlobStore(tmp_path / "blobs")
    with pytest.raises(ValueError, match="invalid_blob_kind"):
        store.put(b"x", kind=bad_kind)

    sha = "a" * 64
    with pytest.raises(ValueError, match="invalid_blob_kind|invalid_local_sha"):
        store.fetch(f"local://{bad_kind}/{sha}")
    # Percent-encoded slashes/dots decode into kind and must hit invalid_blob_kind.
    encoded_kind = bad_kind.replace("/", "%2F").replace(".", "%2E")
    with pytest.raises(ValueError, match="invalid_blob_kind"):
        store.fetch(f"local://{encoded_kind}/{sha}")


def test_local_rejects_percent_encoded_dotdot_escape(tmp_path: Path) -> None:
    root = tmp_path / "blobs"
    store = bs.LocalBlobStore(root)
    # Plant a file outside root at tmp_path/<sha[:2]>/<sha[2:]>
    sha = "b" * 64
    outside = tmp_path / sha[:2] / sha[2:]
    outside.parent.mkdir(parents=True, exist_ok=True)
    outside.write_bytes(b"SECRET")

    with pytest.raises(ValueError, match="invalid_blob_kind"):
        store.fetch(f"local://%2e%2e/{sha}")
    with pytest.raises(ValueError, match="invalid_blob_kind"):
        store.fetch(f"local://../{sha}")


def test_local_rejects_symlink_escape(tmp_path: Path) -> None:
    root = tmp_path / "blobs"
    store = bs.LocalBlobStore(root)
    secret = tmp_path / "secret.txt"
    secret.write_bytes(b"TOP-SECRET")
    sha = "c" * 64
    target = root / "solution" / sha[:2] / sha[2:]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.symlink_to(secret)

    with pytest.raises(ValueError, match="invalid_blob_path"):
        store.fetch(f"local://solution/{sha}")


def test_local_enforces_max_bytes(tmp_path: Path) -> None:
    store = bs.LocalBlobStore(tmp_path / "blobs")
    res = store.put(b"0123456789", kind="solution")
    with pytest.raises(ValueError, match="blob_too_large"):
        store.fetch(res.cid, max_bytes=5)


@pytest.mark.parametrize(
    "url,expected",
    [
        ("http://169.254.169.254/computeMetadata/v1/", "non_public_blob_host"),
        ("HTTP://127.0.0.1:8080/blob", "non_public_blob_host"),
        ("http://[::1]/blob", "non_public_blob_host"),
        ("https://user:pass@example.com/blob", "credentialed_blob_url_not_allowed"),
        ("https://example.com/blob\r\nX-Injected: 1", "invalid_blob_url"),
        ("file:///etc/passwd", "cid_fetch_backend_not_configured"),
    ],
)
def test_composite_rejects_insecure_or_malformed_urls(tmp_path: Path, url: str, expected: str) -> None:
    store = bs.CompositeBlobStore(bs.LocalBlobStore(tmp_path / "blobs"))
    with pytest.raises(ValueError, match=expected):
        store.fetch(url)


@pytest.mark.parametrize(
    "resolved_ips",
    [
        ["127.0.0.1"],
        ["169.254.169.254"],
        ["10.0.0.5"],
        ["172.16.0.1"],
        ["192.168.1.1"],
        ["0.0.0.0"],
        ["::1"],
        ["fc00::1"],
        ["fe80::1"],
        ["::ffff:127.0.0.1"],
        ["::ffff:169.254.169.254"],
        # Mixed public + private DNS answer must fail closed
        ["93.184.216.34", "127.0.0.1"],
    ],
)
def test_composite_blocks_non_public_ips_and_mixed_dns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, resolved_ips: list[str]
) -> None:
    def fake_getaddrinfo(host, port, type=0):
        return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in resolved_ips]

    monkeypatch.setattr(bs.socket, "getaddrinfo", fake_getaddrinfo)
    store = bs.CompositeBlobStore(bs.LocalBlobStore(tmp_path / "blobs"))
    with pytest.raises(ValueError, match="non_public_blob_host"):
        store.fetch("https://evil.example/blob")


def test_composite_positive_control_pinned_https_fetch_and_private_redirect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict] = []

    def fake_getaddrinfo(host, port, type=0):
        if host == "169.254.169.254":  # the redirect's metadata address
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (host, port))]
        assert host == "blobs.example"
        assert port == 443
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    class FakePinnedConn:
        def __init__(self, host, port, *, peer_ip, deadline, context):
            self.host = host
            self.port = port
            self.peer_ip = peer_ip
            self.context = context
            self.sock = _FakeSock()
            calls.append({"host": host, "port": port, "peer_ip": peer_ip, "min_tls": context.minimum_version})

        def _remaining(self) -> float:
            return 5.0

        def connect(self) -> None:
            return None

        def request(self, method: str, target: str, headers: dict[str, str]) -> None:
            calls[-1]["method"] = method
            calls[-1]["target"] = target
            calls[-1]["headers"] = headers

        def getresponse(self) -> _FakeResponse:
            if calls[-1]["target"] == "/redirect":
                return _FakeResponse(302, b"", {"Location": "http://169.254.169.254/"})
            if calls[-1]["target"] == "/big":
                return _FakeResponse(200, b"A" * 100)
            return _FakeResponse(200, b"hello-sealed-blob")

        def close(self) -> None:
            return None

    monkeypatch.setattr(bs.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(bs, "_PinnedHTTPSConnection", FakePinnedConn)

    store = bs.CompositeBlobStore(
        bs.LocalBlobStore(tmp_path / "blobs"),
        allowed_hosts=("blobs.example",),
    )

    # Positive control: valid public HTTPS fetch works and dials pinned IP with Host header + TLS >= 1.2
    assert store.fetch("https://blobs.example/ok?v=1", max_bytes=64) == b"hello-sealed-blob"
    assert calls[0]["peer_ip"] == "93.184.216.34"
    assert calls[0]["headers"]["Host"] == "blobs.example"
    assert calls[0]["target"] == "/ok?v=1"
    assert calls[0]["min_tls"] == bs.ssl.TLSVersion.TLSv1_2

    # A redirect to the metadata address is checked like the first hop and refused
    # (here the allowlist refuses it first; the open-store case is covered below)
    with pytest.raises(ValueError, match="disallowed_blob_host"):
        store.fetch("https://blobs.example/redirect")

    # max_bytes enforced during streaming
    with pytest.raises(ValueError, match="blob_too_large"):
        store.fetch("https://blobs.example/big", max_bytes=32)

    # Host allowlist blocks unlisted hosts before DNS
    with pytest.raises(ValueError, match="disallowed_blob_host"):
        store.fetch("https://other.example/ok")


def _fake_web(monkeypatch: pytest.MonkeyPatch, dns: dict[str, list[str]], routes: dict[tuple[str, str], tuple]):
    """Fake DNS + pinned connections (HTTP and HTTPS); returns the call log."""
    calls: list[dict] = []

    def fake_getaddrinfo(host, port, type=0):
        if host not in dns:
            raise socket.gaierror("no such host")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)) for ip in dns[host]]

    class FakeConn:
        scheme = "https"

        def __init__(self, host, port, *, peer_ip, deadline, context=None):
            self.sock = _FakeSock()
            calls.append({"scheme": self.scheme, "host": host, "port": port, "peer_ip": peer_ip})

        def _remaining(self) -> float:
            return 5.0

        def connect(self) -> None:
            return None

        def request(self, method, target, headers):
            calls[-1]["target"] = target
            calls[-1]["headers"] = headers

        def getresponse(self):
            status, body, headers = routes[(calls[-1]["host"], calls[-1]["target"])]
            return _FakeResponse(status, body, headers)

        def close(self) -> None:
            return None

    class FakeHttpConn(FakeConn):
        scheme = "http"

    monkeypatch.setattr(bs.socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(bs, "_PinnedHTTPSConnection", FakeConn)
    monkeypatch.setattr(bs, "_PinnedHTTPConnection", FakeHttpConn)
    return calls


def test_plain_http_public_host_still_fetches_pinned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Today's behaviour kept: a public http:// blob URL works (bytes are sha-checked later).
    calls = _fake_web(monkeypatch, {"blobs.example": ["93.184.216.34"]},
                      {("blobs.example", "/b"): (200, b"plain", None)})
    store = bs.CompositeBlobStore(bs.LocalBlobStore(tmp_path / "blobs"))
    assert store.fetch("http://blobs.example/b") == b"plain"
    assert calls == [{"scheme": "http", "host": "blobs.example", "port": 80, "peer_ip": "93.184.216.34",
                      "target": "/b", "headers": {"Host": "blobs.example", "User-Agent": "cathedral-v2-verifier/1"}}]


def test_public_redirect_followed_and_rechecked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _fake_web(
        monkeypatch,
        {"a.example": ["93.184.216.34"], "cdn.example": ["93.184.216.35"], "inside.example": ["10.1.2.3"]},
        {
            ("a.example", "/x"): (302, b"", {"Location": "https://cdn.example/obj?sig=1"}),
            ("cdn.example", "/obj?sig=1"): (200, b"blob", None),
            ("a.example", "/rebind"): (307, b"", {"Location": "https://inside.example/"}),
            ("a.example", "/rel"): (301, b"", {"Location": "/x"}),
            ("a.example", "/loop"): (302, b"", {"Location": "/loop"}),
        },
    )
    store = bs.CompositeBlobStore(bs.LocalBlobStore(tmp_path / "blobs"))
    assert store.fetch("https://a.example/x") == b"blob"
    assert [c["peer_ip"] for c in calls] == ["93.184.216.34", "93.184.216.35"]
    assert store.fetch("https://a.example/rel") == b"blob"
    with pytest.raises(ValueError, match="non_public_blob_host"):
        store.fetch("https://a.example/rebind")
    with pytest.raises(ValueError, match="blob_too_many_redirects"):
        store.fetch("https://a.example/loop")
    # The allowlist applies to every hop, not only the first.
    listed = bs.CompositeBlobStore(bs.LocalBlobStore(tmp_path / "blobs"), allowed_hosts=("a.example",))
    with pytest.raises(ValueError, match="disallowed_blob_host"):
        listed.fetch("https://a.example/x")


def test_operator_gateway_host_may_be_private_but_its_redirects_may_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_web(
        monkeypatch,
        {"gw.internal": ["10.0.0.7"], "other.internal": ["10.0.0.8"]},
        {
            ("gw.internal", "/ipfs/ipfs%3A%2F%2Fbafyok"): (200, b"cid-bytes", None),
            ("gw.internal", "/ipfs/ipfs%3A%2F%2Fbafyhop"): (302, b"", {"Location": "http://other.internal/"}),
        },
    )
    store = bs.CompositeBlobStore(
        bs.LocalBlobStore(tmp_path / "blobs"),
        gateway_template="http://gw.internal/ipfs/{cid}",
        allowed_hosts=("public.example",),
    )
    assert store.fetch("ipfs://bafyok") == b"cid-bytes"
    with pytest.raises(ValueError, match="disallowed_blob_host|non_public_blob_host"):
        store.fetch("ipfs://bafyhop")
    # A miner URL naming the gateway host directly gets no trust.
    with pytest.raises(ValueError, match="disallowed_blob_host"):
        store.fetch("http://gw.internal/ipfs/ipfs%3A%2F%2Fbafyok")
    open_store = bs.CompositeBlobStore(bs.LocalBlobStore(tmp_path / "blobs"),
                                       gateway_template="http://gw.internal/ipfs/{cid}")
    with pytest.raises(ValueError, match="non_public_blob_host"):
        open_store.fetch("http://gw.internal/ipfs/ipfs%3A%2F%2Fbafyok")
