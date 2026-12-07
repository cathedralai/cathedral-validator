"""Regression tests for VC-008: SSRF/DNS-pinning, TLS 1.2+ floor, and O_NOFOLLOW reads."""

from __future__ import annotations

import json
import socket
import ssl
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from cathedral_thin.core import ThinSubnetError
from cathedral_thin.independent_runtime import escape_receipts, public_https, updater
from cathedral_thin.independent_runtime.escape_receipts import EscapeReceiptError
from cathedral_thin.independent_runtime.updater import UpdateRefused
from cathedral_thin.score_classes import MAX_REPORT_BYTES, fetch_report


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://169.254.169.254/latest/meta-data",
        "https://127.0.0.1/feed",
        "https://10.0.0.1/feed",
        "https://192.168.1.5/feed",
        "https://[::1]/feed",
        "https://localhost/feed",
        "https://sub.localhost/feed",
    ],
)
def test_private_and_metadata_urls_rejected_across_all_three_fetchers(bad_url: str) -> None:
    with pytest.raises(EscapeReceiptError, match="public address"):
        escape_receipts.load_receipt_feed(bad_url)

    with pytest.raises(UpdateRefused, match="public address"):
        updater.fetch_bounded_https(bad_url, maximum_bytes=1024)

    with pytest.raises(ThinSubnetError, match="public address"):
        fetch_report(bad_url)


def test_updater_redirect_handler_blocks_ssrf_and_allows_public_https() -> None:
    handler = updater._HttpsOnlyRedirects()
    req = urllib.request.Request("https://releases.cathedral.computer/latest.json")

    for bad_target in (
        "https://169.254.169.254/latest/meta-data",
        "https://127.0.0.1/evil",
        "https://10.0.0.5/evil",
        "https://localhost/evil",
        "http://releases.cathedral.computer/downgrade",
    ):
        with pytest.raises(UpdateRefused):
            handler.redirect_request(req, None, 302, "Found", {}, bad_target)

    redirected = handler.redirect_request(
        req, None, 302, "Found", {}, "https://cdn.cathedral.computer/release.tar.gz"
    )
    assert redirected is not None
    assert redirected.full_url == "https://cdn.cathedral.computer/release.tar.gz"


def test_public_https_handler_enforces_tls12_and_blocks_private_dns_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handler = public_https.PublicHttpsHandler()
    assert handler._context.minimum_version == ssl.TLSVersion.TLSv1_2

    # DNS rebinding / private IP answer must fail closed before socket dial
    monkeypatch.setattr(
        public_https,
        "getaddrinfo_bounded",
        lambda _host, _port, _timeout: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))
        ],
    )
    dialed: list[Any] = []
    monkeypatch.setattr(
        socket,
        "create_connection",
        lambda *args, **kwargs: dialed.append((args, kwargs)),
    )
    conn = public_https._PublicHTTPSConnection(
        "rebind.example",
        443,
        context=public_https.build_public_tls_context(),
    )
    with pytest.raises(urllib.error.URLError, match="public-IP validation"):
        conn.connect()
    assert dialed == []


def test_public_https_connection_pins_validated_public_ip_with_sni(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        public_https,
        "getaddrinfo_bounded",
        lambda _host, _port, _timeout: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ],
    )
    calls: dict[str, Any] = {}

    class _FakeSock:
        def close(self) -> None:
            pass

    class _FakeCtx:
        def wrap_socket(self, sock: Any, *, server_hostname: str) -> Any:
            calls["wrapped_sock"] = sock
            calls["server_hostname"] = server_hostname
            return "wrapped-tls-socket"

    def fake_create_connection(addr: tuple[str, int], timeout: Any, source_address: Any) -> _FakeSock:
        calls["dial_addr"] = addr
        return _FakeSock()

    monkeypatch.setattr(socket, "create_connection", fake_create_connection)
    conn = public_https._PublicHTTPSConnection(
        "feed.cathedral.computer",
        443,
        context=_FakeCtx(),
    )
    conn.connect()
    assert calls["dial_addr"] == ("93.184.216.34", 443)
    assert calls["server_hostname"] == "feed.cathedral.computer"
    assert conn.sock == "wrapped-tls-socket"


def test_fetchers_install_public_https_handler(monkeypatch: pytest.MonkeyPatch) -> None:
    seen_handlers: list[tuple[Any, ...]] = []

    class _DummyResponse:
        def __init__(self, body: bytes, url: str) -> None:
            self._body = body
            self._url = url
            self.headers: dict[str, str] = {}

        def __enter__(self) -> _DummyResponse:
            return self

        def __exit__(self, *_args: object) -> bool:
            return False

        def getcode(self) -> int:
            return 200

        def geturl(self) -> str:
            return self._url

        def read(self, _n: int = -1) -> bytes:
            data, self._body = self._body, b""
            return data

    class _DummyOpener:
        def open(self, request: Any, timeout: float | None = None) -> _DummyResponse:
            return _DummyResponse(b"[]", request.full_url)

    def fake_build_opener(*handlers: Any) -> _DummyOpener:
        seen_handlers.append(handlers)
        return _DummyOpener()

    monkeypatch.setattr(urllib.request, "build_opener", fake_build_opener)

    assert escape_receipts._fetch_https("https://api.cathedral.computer/escape") == b"[]"
    assert (
        updater.fetch_bounded_https(
            "https://releases.cathedral.computer/meta.json", maximum_bytes=1024
        )
        == b"[]"
    )
    assert fetch_report("https://scores.cathedral.computer/report.json") == b"[]"

    assert len(seen_handlers) == 3
    for handlers in seen_handlers:
        public_handlers = [
            h for h in handlers if isinstance(h, public_https.PublicHttpsHandler)
        ]
        assert len(public_handlers) == 1
        assert public_handlers[0]._context.minimum_version == ssl.TLSVersion.TLSv1_2


def test_local_file_reads_block_symlinks_and_accept_regular_files(
    tmp_path: Path,
) -> None:
    regular = tmp_path / "feed.json"
    regular.write_text(json.dumps([{"ok": True}]), encoding="utf-8")
    link = tmp_path / "feed-link.json"
    link.symlink_to(regular)

    # Positive controls: regular files succeed
    assert escape_receipts.load_receipt_feed(str(regular)) == [{"ok": True}]
    assert json.loads(fetch_report(str(regular))) == [{"ok": True}]

    # Negative controls: symlinks refused via O_NOFOLLOW
    with pytest.raises(EscapeReceiptError, match="not a regular file"):
        escape_receipts.load_receipt_feed(str(link))

    with pytest.raises(ThinSubnetError, match="not a regular file"):
        fetch_report(str(link))

    # Oversized regular file refused before reading
    huge = tmp_path / "huge.json"
    huge.write_bytes(b"a" * (MAX_REPORT_BYTES + 1))
    with pytest.raises(ThinSubnetError, match="size limit"):
        fetch_report(str(huge))
