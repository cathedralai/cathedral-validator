"""Shared public-HTTPS transport (TLS 1.2 floor) and bounded regular-file reader.

Reuses ``cathedral_thin.independent.fetch_policy``'s global-unicast IP rules and
bounded DNS resolver so receipt fetchers, score-report fetchers, and release
updater redirects all dial public addresses only, with one TLS floor.

An operator-configured HTTPS proxy (``https_proxy``) keeps working: the proxy
itself may sit on a private address, so only the destination host is checked
and the proxy does the dial.
"""

from __future__ import annotations

import errno
import http.client
import ipaddress
import os
import socket
import stat
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from cathedral_thin.independent.fetch_policy import (
    getaddrinfo_bounded,
    is_globally_routable_address,
    validated_peer_ips,
)

_DEFAULT_DNS_TIMEOUT = 10.0
_READ_CHUNK_BYTES = 65536


def reject_non_public_host_literal(
    host: str | None,
    *,
    error: Callable[[str], Exception],
    label: str = "URL",
) -> str:
    """Reject empty hosts, ``localhost``, and non-public IP literals immediately."""
    if not isinstance(host, str) or not host.strip():
        raise error(f"{label} host is missing")
    cleaned = host.strip().rstrip(".").lower()
    if not cleaned or cleaned == "localhost" or cleaned.endswith(".localhost"):
        raise error(f"{label} host must be a public address")
    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError:
        return cleaned
    if not is_globally_routable_address(address):
        raise error(f"{label} host must be a public address")
    return cleaned


def build_public_tls_context() -> Any:
    """Return a default verifying TLS context with a TLS 1.2 minimum floor."""
    import ssl

    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


class _PublicHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that pins TCP dials to DNS-validated global-unicast IPs."""

    def connect(self) -> None:
        if self._tunnel_host:
            # Operator proxy (CONNECT tunnel): the proxy resolves and dials the
            # destination, so only the destination literal can be checked here.
            # The stock connect keeps SNI and hostname checks on the destination.
            reject_non_public_host_literal(
                self._tunnel_host,
                error=urllib.error.URLError,
                label="HTTPS peer",
            )
            super().connect()
            return
        reject_non_public_host_literal(
            self.host,
            error=urllib.error.URLError,
            label="HTTPS peer",
        )
        timeout = (
            float(self.timeout)
            if isinstance(self.timeout, (int, float)) and self.timeout > 0
            else _DEFAULT_DNS_TIMEOUT
        )
        try:
            infos = getaddrinfo_bounded(self.host, self.port, timeout)
            peer_ips = validated_peer_ips(infos)
        except Exception as exc:
            raise urllib.error.URLError(
                f"HTTPS peer {self.host!r} failed public-IP validation: {exc}"
            ) from exc

        last_exc: BaseException | None = None
        for peer_ip in peer_ips:
            raw_sock: socket.socket | None = None
            try:
                raw_sock = socket.create_connection(
                    (peer_ip, self.port),
                    self.timeout,
                    self.source_address,
                )
                self.sock = self._context.wrap_socket(
                    raw_sock,
                    server_hostname=self.host,
                )
                return
            except BaseException as exc:
                last_exc = exc
                if raw_sock is not None:
                    try:
                        raw_sock.close()
                    except OSError:
                        pass
        if last_exc is not None:
            raise last_exc
        raise urllib.error.URLError(f"HTTPS peer {self.host!r} has no reachable public IP")


class PublicHttpsHandler(urllib.request.HTTPSHandler):
    """urllib HTTPSHandler enforcing TLS 1.2+ and globally-routable peer IPs."""

    def __init__(self, *, context: Any | None = None) -> None:
        super().__init__(context=context or build_public_tls_context())

    def https_open(self, req: urllib.request.Request) -> Any:
        return self.do_open(
            _PublicHTTPSConnection,
            req,
            context=self._context,
        )


def read_regular_file_bounded(
    path: Path,
    *,
    max_bytes: int,
    error: Callable[[str], Exception],
    not_regular_msg: str,
    too_large_msg: str,
    unreadable_msg: str,
) -> bytes:
    """Read at most ``max_bytes`` from ``path`` if the opened file is regular.

    Symlinks are followed, as before, so an operator may point a source at a
    linked file. The type check is on the opened descriptor, and ``O_NONBLOCK``
    keeps a FIFO from blocking the open, so a pipe or device is refused rather
    than read without bound.
    """
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        if exc.errno == errno.ENXIO:
            raise error(not_regular_msg) from exc
        raise error(unreadable_msg) from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise error(not_regular_msg)
        if info.st_size > max_bytes:
            raise error(too_large_msg)
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(_READ_CHUNK_BYTES, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise error(too_large_msg)
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise error(unreadable_msg) from exc
    finally:
        os.close(fd)


__all__ = [
    "PublicHttpsHandler",
    "build_public_tls_context",
    "read_regular_file_bounded",
    "reject_non_public_host_literal",
]
