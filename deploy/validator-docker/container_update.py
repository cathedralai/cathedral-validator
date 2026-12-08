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
from contextlib import contextmanager
import fcntl
import inspect
import json
import os
import pwd
import socket
import stat
import sys
import time
from pathlib import Path
from typing import Any, Iterator, Sequence

from cathedral_thin.independent_runtime import updater as _updater_module
from cathedral_thin.independent_runtime.updater import (
    SYSTEMCTL,
    VALIDATOR_SERVICE,
    SignedReleaseUpdater,
    UpdateRefused,
    load_pinned_public_key,
)


def _validate_expected_hotkey(expected_hotkey: object) -> str:
    if (
        not isinstance(expected_hotkey, str)
        or not 1 <= len(expected_hotkey) <= 64
        or not expected_hotkey.isascii()
        or not expected_hotkey.isalnum()
    ):
        raise UpdateRefused("expected validator hotkey is not path-safe")
    return expected_hotkey


def _load_expected_hotkey_identity_fd(
    descriptor: int,
    *,
    expected_uid: int = 0,
) -> str:
    """Load one root-controlled public validator identity from an open FD.

    Uses the signed updater module's helper when present and falls back locally
    when the image still carries an older published signed bootstrap bundle.
    """
    helper = getattr(_updater_module, "load_expected_hotkey_identity_fd", None)
    if helper is not None:
        return str(helper(descriptor, expected_uid=expected_uid))
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != expected_uid
            or stat.S_IMODE(metadata.st_mode) & 0o077
            or not 1 <= metadata.st_size <= 4096
        ):
            raise UpdateRefused("validator identity file is not root-controlled")
        os.lseek(descriptor, 0, os.SEEK_SET)
        raw = os.read(descriptor, 4097)
    except OSError as exc:
        raise UpdateRefused("validator identity file is unavailable") from exc
    if not 1 <= len(raw) <= 4096:
        raise UpdateRefused("validator identity file is not root-controlled")
    try:
        lines = raw.decode("ascii").splitlines()
    except UnicodeDecodeError as exc:
        raise UpdateRefused("validator identity file is not ASCII") from exc
    assignments = [line for line in lines if line and not line.startswith("#")]
    prefix = "CATHEDRAL_VALIDATOR_EXPECTED_HOTKEY="
    if (
        len(assignments) != 1
        or not assignments[0].startswith(prefix)
        or assignments[0].count("=") != 1
    ):
        raise UpdateRefused("validator identity file has unexpected fields")
    expected_hotkey = assignments[0][len(prefix) :]
    return _validate_expected_hotkey(expected_hotkey)


def _require_idle_direct_writer_journal_fd(descriptor: int) -> None:
    """Validate an open read-only descriptor to the direct writer journal."""
    helper = getattr(_updater_module, "require_idle_direct_writer_journal_fd", None)
    if helper is not None:
        helper(descriptor)
        return
    try:
        metadata = os.fstat(descriptor)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or stat.S_IMODE(metadata.st_mode) != 0o600
            or metadata.st_size > 1_048_576
        ):
            raise UpdateRefused("direct writer journal is invalid")
        os.lseek(descriptor, 0, os.SEEK_SET)
        chunks: list[bytes] = []
        remaining = 1_048_577
        while remaining > 0:
            chunk = os.read(descriptor, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    except OSError as exc:
        raise UpdateRefused("direct writer journal is unavailable") from exc
    if len(raw) > 1_048_576:
        raise UpdateRefused("direct writer journal is invalid")
    strict_json = getattr(_updater_module, "_strict_json", None)
    if strict_json is not None:
        state = strict_json(raw, label="direct writer journal")
    else:
        try:
            state = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise UpdateRefused("direct writer journal is not valid JSON") from exc
        if not isinstance(state, dict):
            raise UpdateRefused("direct writer journal is not a JSON object")
    if (
        set(state) != {"schema", "pending", "last_attempt"}
        or state.get("schema") != "cathedral_direct_validator_state_v1"
    ):
        raise UpdateRefused("direct writer journal contradicts the supported schema")
    if state["pending"] is not None:
        raise UpdateRefused(
            "direct writer journal has an unresolved or ambiguous submission"
        )
    if state["last_attempt"] is not None and not isinstance(
        state["last_attempt"], dict
    ):
        raise UpdateRefused("direct writer journal contradicts the supported schema")
    if (
        state["last_attempt"] is not None
        and state["last_attempt"].get("status") == "REVEAL_NOT_APPLIED"
    ):
        raise UpdateRefused(
            "direct writer journal is stopped on a timelocked commit the chain "
            "consumed without applying it (REVEAL_NOT_APPLIED); clear it with "
            "cathedral-validator record-failed-write"
        )


def _nested_authorization_lost_cls() -> type[UpdateRefused]:
    cls = getattr(_updater_module, "_NestedAuthorizationLost", None)
    if isinstance(cls, type) and issubclass(cls, UpdateRefused):
        return cls
    return UpdateRefused


class _LegacyJournalBridgeMixin:
    """Bridge journal/cycle-lock FD transfers onto a pre-bridge signed updater."""

    journal: Path

    def __init__(
        self,
        *,
        journal_bridge: Any,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._journal_bridge = journal_bridge

    def _prepare_bootstrap_journal(
        self, *, validator_uid: int, validator_gid: int
    ) -> None:
        del validator_uid, validator_gid
        self._journal_bridge.prepare_bootstrap_journal()
        descriptor = self._journal_bridge.open_journal()
        try:
            _require_idle_direct_writer_journal_fd(descriptor)
        finally:
            os.close(descriptor)

    @contextmanager
    def _cycle_locked(self, *, wait_seconds: float) -> Iterator[None]:
        if (
            isinstance(wait_seconds, bool)
            or not isinstance(wait_seconds, (int, float))
            or not 0 <= float(wait_seconds) <= 3600
        ):
            raise UpdateRefused("cycle lock wait is invalid")
        if not self.journal.is_absolute() or self.journal.name != "state.json":
            raise UpdateRefused("direct writer journal path is invalid")
        descriptor, journal_uid = self._journal_bridge.open_cycle_lock()
        try:
            try:
                lock_metadata = os.fstat(descriptor)
            except OSError as exc:
                raise UpdateRefused(
                    "direct validator cycle lock is unavailable; start the direct service once"
                ) from exc
            if (
                not stat.S_ISREG(lock_metadata.st_mode)
                or stat.S_IMODE(lock_metadata.st_mode) != 0o600
                or lock_metadata.st_uid != journal_uid
            ):
                raise UpdateRefused("direct validator cycle lock is invalid")
            deadline = time.monotonic() + float(wait_seconds)
            while True:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError as exc:
                    if time.monotonic() >= deadline:
                        raise UpdateRefused(
                            "direct validator did not finish its cycle before timeout"
                        ) from exc
                    time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
            yield
        finally:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)

    def _require_cycle_lock_held_elsewhere(self) -> None:
        if not self.journal.is_absolute() or self.journal.name != "state.json":
            raise UpdateRefused("direct writer journal path is invalid")
        descriptor, journal_uid = self._journal_bridge.open_cycle_lock()
        try:
            try:
                lock_metadata = os.fstat(descriptor)
            except OSError as exc:
                raise UpdateRefused(
                    "direct validator cycle lock is unavailable"
                ) from exc
            if (
                not stat.S_ISREG(lock_metadata.st_mode)
                or stat.S_IMODE(lock_metadata.st_mode) != 0o600
                or lock_metadata.st_uid != journal_uid
            ):
                raise UpdateRefused("direct validator cycle lock is invalid")
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            raise _nested_authorization_lost_cls()(
                "locked updater does not hold the direct validator cycle lock"
            )
        finally:
            os.close(descriptor)

    def _cycle_lock_is_held_elsewhere(self) -> bool:
        if not self.journal.is_absolute() or self.journal.name != "state.json":
            raise UpdateRefused("direct writer journal path is invalid")
        descriptor, journal_uid = self._journal_bridge.open_cycle_lock()
        try:
            try:
                lock_metadata = os.fstat(descriptor)
            except OSError as exc:
                raise UpdateRefused(
                    "direct validator cycle lock is unavailable"
                ) from exc
            if (
                not stat.S_ISREG(lock_metadata.st_mode)
                or stat.S_IMODE(lock_metadata.st_mode) != 0o600
                or lock_metadata.st_uid != journal_uid
            ):
                raise UpdateRefused("direct validator cycle lock is invalid")
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            return False
        finally:
            os.close(descriptor)


@contextmanager
def _bridged_updater_session(
    *,
    install_root: Path,
    state_root: Path,
    expected_hotkey: str,
    expected_uid: int,
    service_restarter: Any,
    journal_bridge: Any,
) -> Iterator[SignedReleaseUpdater]:
    """Build a bridged SignedReleaseUpdater, supporting both new and pre-bridge bundles."""
    updater_cls = _updater_module.SignedReleaseUpdater
    init_params = inspect.signature(updater_cls.__init__).parameters
    if "journal_bridge" in init_params:
        yield updater_cls(
            install_root=install_root,
            state_root=state_root,
            expected_hotkey=expected_hotkey,
            expected_uid=expected_uid,
            service_restarter=service_restarter,
            journal_bridge=journal_bridge,
        )
        return

    class _LegacyBridgedUpdater(_LegacyJournalBridgeMixin, updater_cls):  # type: ignore[valid-type, misc]
        pass

    legacy_kwargs: dict[str, Any] = {
        "install_root": install_root,
        "state_root": state_root,
        "expected_hotkey": expected_hotkey,
        "expected_uid": expected_uid,
        "service_restarter": service_restarter,
        "journal_bridge": journal_bridge,
    }
    if "journal_scope_root" in init_params:
        # In the container, /var/lib/cathedral-validator is 0700 uid 910, so
        # cathedral-updater (uid 911) cannot lstat the default journal scope
        # root. All journal and cycle-lock ops go over journal_bridge instead.
        legacy_kwargs["journal_scope_root"] = state_root / ".bridged-journal"
    updater = _LegacyBridgedUpdater(**legacy_kwargs)
    original_require = _updater_module.require_idle_direct_writer_journal

    def _bridged_require_idle(path: Path) -> None:
        if path != updater.journal:
            original_require(path)
            return
        descriptor = journal_bridge.open_journal()
        try:
            _require_idle_direct_writer_journal_fd(descriptor)
        finally:
            os.close(descriptor)

    _updater_module.require_idle_direct_writer_journal = _bridged_require_idle
    try:
        yield updater
    finally:
        _updater_module.require_idle_direct_writer_journal = original_require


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
                if cmsg_level == socket.SOL_SOCKET and cmsg_type == socket.SCM_RIGHTS:
                    received_fds.frombytes(
                        cmsg_data[
                            : len(cmsg_data) - (len(cmsg_data) % received_fds.itemsize)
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
                    raise UpdateRefused("container service control reply is too large")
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
            expected_hotkey = _load_expected_hotkey_identity_fd(
                identity_fd, expected_uid=0
            )
        finally:
            os.close(identity_fd)
        with _bridged_updater_session(
            install_root=options.install_root,
            state_root=options.state_root,
            expected_hotkey=expected_hotkey,
            expected_uid=updater_uid,
            service_restarter=_socket_restarter(options.container_service_control),
            journal_bridge=bridge,
        ) as updater:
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
