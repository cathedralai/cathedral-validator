#!/usr/bin/python3.12
"""Run one signed updater operation from the container supervisor.

This file is image-bootstrap code. It runs as the unprivileged
``cathedral-updater`` user (zero capabilities, never root) so it cannot read
either ``/run/secrets/hotkey`` or ``cathedral-validator``'s 0400 hotkey copy.
It owns its release and state trees on the volume, verifies that the pinned
release public key and identity file remain root-owned (uid 0), and talks to
PID1 over the fixed-verb Unix control socket for validator restart/stop and
validator-owned journal/lock file descriptors.
"""

from __future__ import annotations

import argparse
import array
import os
import pwd
import socket
import sys
from pathlib import Path
from typing import Sequence

from cathedral_thin.independent_runtime.updater import (
    SYSTEMCTL,
    VALIDATOR_SERVICE,
    SignedReleaseUpdater,
    UpdateRefused,
    load_expected_hotkey_identity_fd,
    load_pinned_public_key,
)


def _fixed_action(command: Sequence[str]) -> str:
    if tuple(command) not in {
        (SYSTEMCTL, "restart", VALIDATOR_SERVICE),
        (SYSTEMCTL, "stop", VALIDATOR_SERVICE),
    }:
        raise UpdateRefused("validator service command is not fixed")
    return str(command[1])


def _control_rpc(
    socket_path: Path,
    action: str,
    *,
    expect_fd: bool = False,
    timeout_seconds: float = 300.0,
) -> tuple[str, int | None]:
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    received_fds = array.array("i")
    try:
        client.settimeout(timeout_seconds)
        client.connect(os.fspath(socket_path))
        client.sendall(f"{action}\n".encode("ascii"))
        if expect_fd:
            data, ancdata, _flags, _addr = client.recvmsg(
                256, socket.CMSG_SPACE(received_fds.itemsize)
            )
            for cmsg_level, cmsg_type, cmsg_data in ancdata:
                if (
                    cmsg_level == socket.SOL_SOCKET
                    and cmsg_type == socket.SCM_RIGHTS
                ):
                    received_fds.frombytes(
                        cmsg_data[
                            : len(cmsg_data)
                            - (len(cmsg_data) % received_fds.itemsize)
                        ]
                    )
            reply = data
        else:
            reply = b""
            while b"\n" not in reply:
                chunk = client.recv(256)
                if not chunk:
                    raise UpdateRefused("container service control closed")
                reply += chunk
                if len(reply) > 256:
                    raise UpdateRefused(
                        "container service control reply is too large"
                    )
    except UpdateRefused:
        for fd in received_fds:
            os.close(fd)
        raise
    except OSError as exc:
        for fd in received_fds:
            os.close(fd)
        raise UpdateRefused("container service control failed") from exc
    finally:
        client.close()

    text = reply.decode("ascii", errors="replace").split("\n", 1)[0]
    if not (text == "ok" or text.startswith("ok ")):
        for fd in received_fds:
            os.close(fd)
        raise UpdateRefused(f"container validator service {action} failed: {text}")
    if expect_fd:
        if len(received_fds) != 1:
            for fd in received_fds:
                os.close(fd)
            raise UpdateRefused(
                f"container validator service {action} did not transfer one descriptor"
            )
        return text, int(received_fds[0])
    for fd in received_fds:
        os.close(fd)
    return text, None


def _socket_restarter(socket_path: Path) -> object:
    def restarter(command: Sequence[str]) -> None:
        action = _fixed_action(command)
        _control_rpc(socket_path, action, expect_fd=False)

    return restarter


class ContainerJournalBridge:
    """Fixed-verb SCM_RIGHTS bridge to PID1 for validator-owned journal/lock FDs."""

    def __init__(self, socket_path: Path, *, timeout_seconds: float = 30.0) -> None:
        self.socket_path = socket_path
        self.timeout_seconds = timeout_seconds

    def prepare_bootstrap_journal(self) -> None:
        _control_rpc(
            self.socket_path,
            "prepare-journal",
            expect_fd=False,
            timeout_seconds=self.timeout_seconds,
        )

    def open_cycle_lock(self) -> tuple[int, int]:
        reply, fd = _control_rpc(
            self.socket_path,
            "open-cycle-lock",
            expect_fd=True,
            timeout_seconds=self.timeout_seconds,
        )
        assert fd is not None
        parts = reply.split()
        if len(parts) != 2 or not parts[1].isdigit():
            os.close(fd)
            raise UpdateRefused("container cycle lock reply is invalid")
        return fd, int(parts[1])

    def open_journal(self) -> int:
        _reply, fd = _control_rpc(
            self.socket_path,
            "open-journal",
            expect_fd=True,
            timeout_seconds=self.timeout_seconds,
        )
        assert fd is not None
        return fd

    def open_identity(self) -> int:
        _reply, fd = _control_rpc(
            self.socket_path,
            "open-identity",
            expect_fd=True,
            timeout_seconds=self.timeout_seconds,
        )
        assert fd is not None
        return fd


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Container updater entry that runs unprivileged without hotkey access"
    )
    parser.add_argument("--channel", choices=("canary", "stable"))
    parser.add_argument("--metadata-url")
    parser.add_argument("--public-key", type=Path)
    parser.add_argument("--identity-file", type=Path, required=True)
    parser.add_argument("--minimum-sequence", type=int)
    parser.add_argument("--bootstrap-first-install", action="store_true")
    parser.add_argument("--reconcile-boot", action="store_true")
    parser.add_argument("--first-install-metadata-sha256")
    parser.add_argument("--install-root", type=Path, required=True)
    parser.add_argument("--state-root", type=Path, required=True)
    parser.add_argument("--pause-file", type=Path)
    parser.add_argument("--container-service-control", type=Path, required=True)
    options = parser.parse_args(argv)
    updater_uid = os.geteuid()
    if updater_uid == 0:
        parser.error("the container updater must not run as root")
    bridge = ContainerJournalBridge(options.container_service_control)
    try:
        identity_fd = bridge.open_identity()
        try:
            expected_hotkey = load_expected_hotkey_identity_fd(
                identity_fd, expected_uid=0
            )
        finally:
            os.close(identity_fd)
        updater = SignedReleaseUpdater(
            install_root=options.install_root,
            state_root=options.state_root,
            expected_hotkey=expected_hotkey,
            expected_uid=updater_uid,
            service_restarter=_socket_restarter(options.container_service_control),
            journal_bridge=bridge,
        )
        if options.reconcile_boot:
            if any(
                value is not None
                for value in (
                    options.channel,
                    options.metadata_url,
                    options.public_key,
                    options.minimum_sequence,
                    options.first_install_metadata_sha256,
                )
            ):
                raise UpdateRefused(
                    "boot reconciliation does not accept a caller-selected channel"
                )
            status = updater.reconcile_boot()
            print(f"CATHEDRAL_VALIDATOR_UPDATE_{status}")
            return 0
        if any(
            value is None
            for value in (
                options.channel,
                options.metadata_url,
                options.public_key,
                options.minimum_sequence,
            )
        ):
            raise UpdateRefused(
                "release update requires channel, metadata URL, public key, "
                "and minimum sequence"
            )
        # Keep the pinned release public key root-owned (uid 0) so the updater
        # cannot modify its own trust anchor.
        key = load_pinned_public_key(options.public_key, expected_uid=0)
        arguments = {
            "metadata_url": options.metadata_url,
            "channel": options.channel,
            "public_key": key,
            "pause_file": options.pause_file
            or Path("/etc/cathedral-validator/update.pause"),
            "minimum_sequence": options.minimum_sequence,
        }
        if options.bootstrap_first_install:
            if options.first_install_metadata_sha256 is None:
                raise UpdateRefused(
                    "first-install bootstrap requires the exact stable metadata "
                    "digest bound by the signed bootstrap"
                )
            try:
                validator = pwd.getpwnam("cathedral-validator")
            except KeyError as exc:
                raise UpdateRefused(
                    "cathedral-validator service account does not exist"
                ) from exc
            status = updater.bootstrap(
                **arguments,
                validator_uid=validator.pw_uid,
                validator_gid=validator.pw_gid,
                first_install_metadata_sha256=options.first_install_metadata_sha256,
            )
        else:
            if options.first_install_metadata_sha256 is not None:
                raise UpdateRefused(
                    "the first-install metadata digest applies only to "
                    "--bootstrap-first-install"
                )
            status = updater.update(**arguments)
    except UpdateRefused as exc:
        print(f"CATHEDRAL_VALIDATOR_UPDATE_REFUSED: {exc}", file=sys.stderr)
        return 2
    print(f"CATHEDRAL_VALIDATOR_UPDATE_{status}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
