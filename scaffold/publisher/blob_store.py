"""Blob storage adapters for V2 solution artifacts.

Phase 1/2 supports a local filesystem backend for tests/staging and a generic
HTTP fetch path for externally published blobs. Hippius/IPFS/R2 can be layered in
by returning content-addressed URLs/CIDs in the manifest; the verifier only needs
`fetch(cid)` plus sha256 validation.
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import os
import re
import socket
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol
from urllib.parse import quote, unquote, urljoin, urlsplit

_CID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9+.-]{1,31}://")
_SAFE_KIND_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_READ_CHUNK_BYTES = 65536
_MAX_REDIRECTS = 3
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def _is_public_ip(raw_ip: str) -> bool:
    """Return True only for globally routable unicast IPv4/IPv6 addresses."""
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return (
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def _resolve_ips(host: str, port: int, *, require_public: bool = True) -> list[str]:
    """Resolve host; unless the host is the operator's own gateway, require EVERY
    returned address to be globally routable (a mixed answer fails closed)."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError("blob_host_unresolvable")
    peer_ips: list[str] = []
    for info in infos:
        raw_ip = str(info[4][0])
        if require_public and not _is_public_ip(raw_ip):
            raise ValueError("non_public_blob_host")
        if raw_ip not in peer_ips:
            peer_ips.append(raw_ip)
    return peer_ips


def _build_tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a pre-validated IP while preserving SNI/cert host check.

    Mirrors scaffold/provenance_audit.py's pinned HTTPS fetcher so DNS rebinding
    and HTTP redirects cannot pivot to loopback, metadata, or RFC1918 addresses.
    """

    def __init__(
        self,
        host: str,
        port: int,
        *,
        peer_ip: str,
        deadline: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(host, port, timeout=max(0.1, deadline - time.monotonic()), context=context)
        self._peer_ip = peer_ip
        self._peer_port = port
        self._sni_host = host
        self._deadline = deadline

    def _remaining(self) -> float:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("blob_fetch_timeout")
        return left

    def connect(self) -> None:
        raw = socket.create_connection((self._peer_ip, self._peer_port), timeout=self._remaining())
        try:
            raw.settimeout(self._remaining())
            self.sock = self._context.wrap_socket(raw, server_hostname=self._sni_host)
        except Exception:
            raw.close()
            raise


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Plain-HTTP twin of _PinnedHTTPSConnection: dials the pre-checked IP only.

    Plain HTTP stays allowed because the bytes are sha256-checked against the
    signed manifest before use; the risk this module closes is where the
    publisher connects (SSRF), not who can read the blob in transit.
    """

    def __init__(self, host: str, port: int, *, peer_ip: str, deadline: float) -> None:
        super().__init__(host, port, timeout=max(0.1, deadline - time.monotonic()))
        self._peer_ip = peer_ip
        self._peer_port = port
        self._deadline = deadline

    def _remaining(self) -> float:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("blob_fetch_timeout")
        return left

    def connect(self) -> None:
        self.sock = socket.create_connection((self._peer_ip, self._peer_port), timeout=self._remaining())


@dataclass(frozen=True)
class BlobPutResult:
    cid: str
    sha256: str
    size: int


class BlobStore(Protocol):
    def put(self, data: bytes, *, kind: str = "solution") -> BlobPutResult: ...
    def fetch(self, cid: str, *, max_bytes: int = 0) -> bytes: ...


class LocalBlobStore:
    """Content-addressed local blob store.

    CIDs are `local://<kind>/<sha256>`. This is deliberately simple and useful
    for staging/private beta when the app and verifier share a volume. For true
    decentralized storage miners should upload to Hippius/IPFS/etc. and submit
    that CID in the same manifest shape.
    """

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, kind: str, sha256: str) -> Path:
        if not isinstance(kind, str) or not _SAFE_KIND_RE.fullmatch(kind):
            raise ValueError("invalid_blob_kind")
        if not isinstance(sha256, str) or not _SHA256_RE.fullmatch(sha256):
            raise ValueError("invalid_local_sha")
        root_resolved = self.root.resolve()
        candidate = (self.root / kind / sha256[:2] / sha256[2:])
        resolved = candidate.resolve(strict=False)
        if not resolved.is_relative_to(root_resolved):
            raise ValueError("invalid_blob_path")
        return candidate

    def put(self, data: bytes, *, kind: str = "solution") -> BlobPutResult:
        if not isinstance(data, (bytes, bytearray)):
            raise TypeError("blob data must be bytes")
        body = bytes(data)
        sha = hashlib.sha256(body).hexdigest()
        path = self._path(kind, sha)
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_bytes(body)
        return BlobPutResult(cid=f"local://{quote(kind, safe='')}/{sha}", sha256=sha, size=len(body))

    def fetch(self, cid: str, *, max_bytes: int = 0) -> bytes:
        if not cid.startswith("local://"):
            raise ValueError("unsupported_local_cid")
        rest = cid[len("local://"):]
        try:
            kind, sha = rest.split("/", 1)
        except ValueError as exc:
            raise ValueError("invalid_local_cid") from exc
        kind = unquote(kind)
        sha = sha.strip().lower()
        if not _SHA256_RE.fullmatch(sha):
            raise ValueError("invalid_local_sha")
        path = self._path(kind, sha)
        if path.is_symlink():
            raise ValueError("invalid_blob_path")
        if not path.exists():
            raise FileNotFoundError("blob_not_found")
        root_resolved = self.root.resolve()
        if not path.resolve().is_relative_to(root_resolved):
            raise ValueError("invalid_blob_path")
        if max_bytes > 0 and path.stat().st_size > max_bytes:
            raise ValueError("blob_too_large")
        with path.open("rb") as fh:
            if max_bytes > 0:
                data = fh.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise ValueError("blob_too_large")
                return data
            return fh.read()


class CompositeBlobStore:
    """Local + HTTPS fetch adapter.

    HTTP(S) fetch is read-only and DNS+IP-pinned to globally routable
    addresses; up to three redirects are followed, each hop checked again. For
    schemes like hippius:// or ipfs://, set CATHEDRAL_V2_CID_GATEWAY_TEMPLATE to
    an HTTP(S) URL containing `{cid}` (that one operator host may be private). Optionally restrict outbound HTTPS hosts via
    CATHEDRAL_V2_BLOB_ALLOWED_HOSTS (comma-separated hostnames).
    """

    def __init__(
        self,
        local: LocalBlobStore,
        *,
        timeout: float = 30.0,
        gateway_template: str = "",
        allowed_hosts: tuple[str, ...] = (),
    ) -> None:
        self.local = local
        self.timeout = timeout
        self.gateway_template = gateway_template
        self.allowed_hosts = tuple(h.strip().lower() for h in allowed_hosts if h.strip())

    def put(self, data: bytes, *, kind: str = "solution") -> BlobPutResult:
        return self.local.put(data, kind=kind)

    def _fetch_http(self, url: str, *, max_bytes: int = 0, trusted_host: str = "") -> bytes:
        """Fetch *url*, following at most _MAX_REDIRECTS redirects.

        Every hop is checked again (scheme, no credentials, allowlist, every DNS
        answer public, connection pinned to the checked address), so a redirect
        can never pivot to loopback, metadata or a private range. *trusted_host*
        is the operator's own gateway host (CATHEDRAL_V2_CID_GATEWAY_TEMPLATE):
        only that exact host may sit on a private address or outside the
        allowlist, because the operator configured it, not a miner.
        """
        deadline = time.monotonic() + max(0.1, float(self.timeout))
        for _hop in range(_MAX_REDIRECTS + 1):
            body, location = self._fetch_hop(
                url, max_bytes=max_bytes, deadline=deadline, trusted_host=trusted_host)
            if location is None:
                return body
            url = urljoin(url, location)
        raise ValueError("blob_too_many_redirects")

    def _fetch_hop(
        self, url: str, *, max_bytes: int, deadline: float, trusted_host: str,
    ) -> tuple[bytes, str | None]:
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
            raise ValueError("invalid_blob_url")
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("https", "http"):
            raise ValueError("unsupported_blob_url_scheme")
        if parsed.username or parsed.password:
            raise ValueError("credentialed_blob_url_not_allowed")
        host = (parsed.hostname or "").strip().lower()
        if not host:
            raise ValueError("missing_blob_url_host")
        trusted = bool(trusted_host) and host == trusted_host
        if self.allowed_hosts and not trusted and host not in self.allowed_hosts:
            raise ValueError("disallowed_blob_host")
        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise ValueError("invalid_blob_url") from exc
        target = parsed.path or "/"
        if parsed.query:
            target = f"{target}?{parsed.query}"
        host_name = f"[{host}]" if ":" in host else host
        default_port = 443 if scheme == "https" else 80
        host_header = host_name if port == default_port else f"{host_name}:{port}"

        peer_ips = _resolve_ips(host, port, require_public=not trusted)
        tls_ctx = _build_tls_context() if scheme == "https" else None
        failures: list[str] = []

        for peer_ip in peer_ips:
            if deadline - time.monotonic() <= 0:
                raise TimeoutError("blob_fetch_timeout")
            if tls_ctx is not None:
                conn = _PinnedHTTPSConnection(
                    host, port, peer_ip=peer_ip, deadline=deadline, context=tls_ctx)
            else:
                conn = _PinnedHTTPConnection(host, port, peer_ip=peer_ip, deadline=deadline)
            try:
                conn.connect()
                conn.sock.settimeout(conn._remaining())
                conn.request(
                    "GET",
                    target,
                    headers={
                        "Host": host_header,
                        "User-Agent": "cathedral-v2-verifier/1",
                    },
                )
                conn.sock.settimeout(conn._remaining())
                resp = conn.getresponse()
                if resp.status in _REDIRECT_STATUSES:
                    location = (resp.getheader("Location") or "").strip()
                    if not location:
                        raise ValueError(f"blob_http_status_{resp.status}")
                    return b"", location
                if resp.status != 200:
                    raise ValueError(f"blob_http_status_{resp.status}")
                cl_raw = resp.getheader("Content-Length")
                if max_bytes > 0 and cl_raw is not None:
                    try:
                        declared = int(cl_raw.strip())
                    except ValueError:
                        declared = -1
                    if declared > max_bytes:
                        raise ValueError("blob_too_large")
                chunks: list[bytes] = []
                total = 0
                while True:
                    conn.sock.settimeout(conn._remaining())
                    to_read = _READ_CHUNK_BYTES
                    if max_bytes > 0:
                        to_read = min(to_read, max_bytes + 1 - total)
                    chunk = resp.read(to_read)
                    if not chunk:
                        break
                    total += len(chunk)
                    if max_bytes > 0 and total > max_bytes:
                        raise ValueError("blob_too_large")
                    chunks.append(chunk)
                return b"".join(chunks), None
            except OSError as exc:
                failures.append(f"{peer_ip}: {type(exc).__name__}")
            finally:
                conn.close()

        raise OSError("blob_fetch_failed: " + "; ".join(failures))

    def fetch(self, cid: str, *, max_bytes: int = 0) -> bytes:
        if cid.startswith("local://"):
            return self.local.fetch(cid, max_bytes=max_bytes)
        lower = cid.lower()
        if lower.startswith("http://") or lower.startswith("https://"):
            return self._fetch_http(cid, max_bytes=max_bytes)
        if _CID_RE.match(cid):
            if self.gateway_template:
                url = self.gateway_template.replace("{cid}", quote(cid, safe=""))
                gateway_host = (urlsplit(url).hostname or "").strip().lower()
                return self._fetch_http(url, max_bytes=max_bytes, trusted_host=gateway_host)
            raise ValueError("cid_fetch_backend_not_configured")
        raise ValueError("unsupported_cid_scheme")


def store_from_env() -> CompositeBlobStore:
    root = (
        os.environ.get("CATHEDRAL_V2_BLOB_DIR")
        or os.environ.get("CATHEDRAL_BLOB_DIR")
        or "/tmp/cathedral-v2-blobs"
    )
    timeout = float(os.environ.get("CATHEDRAL_V2_BLOB_FETCH_TIMEOUT_SECS", "30") or "30")
    gateway_template = os.environ.get("CATHEDRAL_V2_CID_GATEWAY_TEMPLATE", "").strip()
    allowed_raw = os.environ.get("CATHEDRAL_V2_BLOB_ALLOWED_HOSTS", "").strip()
    allowed_hosts = tuple(h.strip().lower() for h in allowed_raw.split(",") if h.strip())
    return CompositeBlobStore(
        LocalBlobStore(root),
        timeout=timeout,
        gateway_template=gateway_template,
        allowed_hosts=allowed_hosts,
    )
