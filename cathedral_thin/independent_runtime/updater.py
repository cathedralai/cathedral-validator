"""Local, signed, fail-closed release updater for Cathedral validators.

The updater runs on the validator's own machine as root.  It has no wallet
arguments, never reads a wallet, and never makes a chain request.  A release is
accepted only when a locally pinned Ed25519 key signs bounded HTTPS metadata,
the exact archive and extracted tree match that metadata, and the direct-writer
journal is known to be idle while the validator's full-cycle lock is held.  It
installs beside the current release and flips one local symlink atomically.

Downloaded code is never executed by this root process.  The fixed systemd
service starts it as the local unprivileged validator account after activation.
The service must report readiness before the updater releases the cycle lock.
If that first readiness attempt fails synchronously, the updater restores the
prior release before any chain cycle can begin.  Crash recovery never guesses
that a target which might already have run is safe to roll back.
"""

from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import json
import os
import pwd
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterator, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .preview_io import canonical_document_bytes
from .public_https import PublicHttpsHandler, reject_non_public_host_literal


METADATA_SCHEMA = "cathedral_validator_release_v1"
LEGACY_UPDATER_STATE_SCHEMA = "cathedral_validator_updater_state_v2"
UPDATER_STATE_SCHEMA = "cathedral_validator_updater_state_v3"
VALIDATOR_SERVICE = "cathedral-validator-direct.service"
SYSTEMCTL = "/usr/bin/systemctl"
FIXED_VALIDATOR_SERVICE_COMMANDS = frozenset(
    {
        (SYSTEMCTL, "restart", VALIDATOR_SERVICE),
        (SYSTEMCTL, "stop", VALIDATOR_SERVICE),
    }
)
DEFAULT_CYCLE_WAIT_SECONDS = 300.0
DEFAULT_OPERATION_TIMEOUT_SECONDS = 1_200.0
DEFAULT_SERVICE_CONTROL_TIMEOUT_SECONDS = 300.0
SYSTEMD_TIMEOUT_MARGIN_SECONDS = 120.0
MAX_METADATA_LIFETIME_SECONDS = 14 * 24 * 60 * 60
MAX_METADATA_BYTES = 131_072
MAX_ARCHIVE_BYTES = 536_870_912
MAX_TREE_FILES = 20_000
MAX_TREE_BYTES = 1_073_741_824
DEFAULT_DIRECT_JOURNAL_SCOPE_ROOT = Path(
    "/var/lib/cathedral-validator/.local/state/cathedral-validator/"
    "direct-writer/finney-sn94-mechanism-0"
)
DEFAULT_IDENTITY_FILE = Path("/etc/cathedral-validator/identity.env")
_HEX = frozenset("0123456789abcdef")
_PENDING_PREPARED = "prepared"
_PENDING_MAY_HAVE_RUN = "may_have_run"


class UpdateRefused(RuntimeError):
    """The local updater intentionally refused to make a release current."""


class _PendingReadinessUnconfirmed(UpdateRefused):
    """A crash-uncertain target could not prove readiness during recovery."""


class _OperationDeadlineExpired(UpdateRefused):
    """The monotonic updater operation deadline was exhausted."""


class _NestedAuthorizationLost(UpdateRefused):
    """The updater that authorized a nested service start released its lock."""


@dataclass(frozen=True)
class Release:
    channel: str
    sequence: int
    issued_unix: int
    expires_unix: int
    version: str
    archive_url: str
    archive_sha256: str
    tree_sha256: str
    entrypoint: str
    signed_sha256: str
    metadata_sha256: str
    promoted_canary_sequence: int | None = None
    promoted_canary_signed_sha256: str | None = None
    promoted_canary_metadata_sha256: str | None = None


def _strict_json(raw: bytes, *, label: str) -> dict[str, Any]:
    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        output: dict[str, Any] = {}
        for key, value in pairs:
            if key in output:
                raise UpdateRefused(f"{label} repeats key {key!r}")
            output[key] = value
        return output

    try:
        decoded = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpdateRefused(f"{label} is not strict JSON") from exc
    if not isinstance(decoded, dict):
        raise UpdateRefused(f"{label} is not an object")
    return decoded


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _operation_deadline(timeout_seconds: float) -> float:
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not 1 <= float(timeout_seconds) <= 3_600
    ):
        raise UpdateRefused("update operation timeout is invalid")
    return time.monotonic() + float(timeout_seconds)


def _remaining_seconds(deadline: float, *, label: str) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise _OperationDeadlineExpired(
            f"update operation deadline expired during {label}"
        )
    return remaining


def _check_deadline(deadline: float | None, *, label: str) -> None:
    if deadline is not None:
        _remaining_seconds(deadline, label=label)


def _hex_digest(value: object, *, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(item not in _HEX for item in value)
    ):
        raise UpdateRefused(f"{label} is not a lower-case SHA-256 digest")
    return value


def _https_url(value: object, *, label: str) -> str:
    if not isinstance(value, str) or len(value) > 4096:
        raise UpdateRefused(f"{label} is invalid")
    parsed = urllib.parse.urlparse(value)
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or parsed.username
        or parsed.password
    ):
        raise UpdateRefused(f"{label} must be an HTTPS URL without credentials")
    reject_non_public_host_literal(
        parsed.hostname,
        error=UpdateRefused,
        label=label,
    )
    return value


def _entrypoint(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 256:
        raise UpdateRefused("release entrypoint is invalid")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or path == PurePosixPath("."):
        raise UpdateRefused("release entrypoint escapes its release")
    return str(path)


def load_pinned_public_key(path: Path, *, expected_uid: int = 0) -> Ed25519PublicKey:
    """Load one root-owned PEM public key, never a network-provided key."""

    if not path.is_absolute() or path.is_symlink():
        raise UpdateRefused("update public key path must be an absolute regular file")
    try:
        metadata = path.stat()
        raw = path.read_bytes()
    except OSError as exc:
        raise UpdateRefused("update public key is unavailable") from exc
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != expected_uid
        or stat.S_IMODE(metadata.st_mode) & 0o022
        or len(raw) > 16_384
    ):
        raise UpdateRefused("update public key is not root-controlled")
    try:
        key = serialization.load_pem_public_key(raw)
    except ValueError as exc:
        raise UpdateRefused("update public key is not PEM") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise UpdateRefused("update public key is not Ed25519")
    return key


def parse_release_metadata(
    raw: bytes,
    *,
    channel: str,
    public_key: Ed25519PublicKey,
    now_unix: int | None = None,
) -> Release:
    """Verify one exact signed channel document and return its immutable release."""

    if len(raw) > MAX_METADATA_BYTES:
        raise UpdateRefused("release metadata exceeds its size limit")
    envelope = _strict_json(raw, label="release metadata")
    if set(envelope) != {"signed", "signature"}:
        raise UpdateRefused("release metadata fields are invalid")
    signed = envelope["signed"]
    signature = envelope["signature"]
    if not isinstance(signed, dict) or not isinstance(signature, str):
        raise UpdateRefused("release metadata shape is invalid")
    try:
        signature_bytes = base64.b64decode(signature.encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError) as exc:
        raise UpdateRefused("release metadata signature is not base64") from exc
    payload = canonical_document_bytes(signed)
    try:
        public_key.verify(signature_bytes, payload)
    except InvalidSignature as exc:
        raise UpdateRefused("release metadata signature is invalid") from exc
    if set(signed) != {
        "schema",
        "channel",
        "sequence",
        "issued_unix",
        "expires_unix",
        "release",
    }:
        raise UpdateRefused("signed release metadata fields are invalid")
    if signed["schema"] != METADATA_SCHEMA or signed["channel"] != channel:
        raise UpdateRefused("release metadata is for a different channel")
    sequence = signed["sequence"]
    if (
        isinstance(sequence, bool)
        or not isinstance(sequence, int)
        or not 1 <= sequence <= 2**63 - 1
    ):
        raise UpdateRefused("release sequence is invalid")
    issued_unix = signed["issued_unix"]
    expires_unix = signed["expires_unix"]
    if (
        isinstance(issued_unix, bool)
        or not isinstance(issued_unix, int)
        or issued_unix < 1
        or isinstance(expires_unix, bool)
        or not isinstance(expires_unix, int)
        or expires_unix <= issued_unix
        or expires_unix - issued_unix > MAX_METADATA_LIFETIME_SECONDS
    ):
        raise UpdateRefused("release metadata validity window is invalid")
    observed_now = int(time.time()) if now_unix is None else now_unix
    if observed_now < issued_unix - 300:
        raise UpdateRefused("release metadata is not valid yet")
    if observed_now >= expires_unix:
        raise UpdateRefused("release metadata has expired")
    release = signed["release"]
    if not isinstance(release, dict):
        raise UpdateRefused("release metadata has no release object")
    expected = {
        "version",
        "archive_url",
        "archive_sha256",
        "tree_sha256",
        "entrypoint",
    }
    if channel == "stable":
        expected.add("promoted_canary")
    if set(release) != expected:
        raise UpdateRefused("release fields are invalid")
    version = release["version"]
    if (
        not isinstance(version, str)
        or not version
        or len(version) > 128
        or not version.isascii()
    ):
        raise UpdateRefused("release version is invalid")
    archive_sha256 = _hex_digest(release["archive_sha256"], label="archive digest")
    promoted_sequence: int | None = None
    promoted_signed: str | None = None
    promoted_metadata: str | None = None
    if channel == "stable":
        promoted = release["promoted_canary"]
        if not isinstance(promoted, dict) or set(promoted) != {
            "sequence",
            "signed_sha256",
            "metadata_sha256",
            "archive_sha256",
        }:
            raise UpdateRefused("stable release has no exact signed canary record")
        promoted_sequence = promoted["sequence"]
        if (
            isinstance(promoted_sequence, bool)
            or not isinstance(promoted_sequence, int)
            or not 1 <= promoted_sequence <= 2**63 - 1
        ):
            raise UpdateRefused("promoted canary sequence is invalid")
        promoted_signed = _hex_digest(
            promoted["signed_sha256"], label="promoted canary signed digest"
        )
        promoted_metadata = _hex_digest(
            promoted["metadata_sha256"], label="promoted canary metadata digest"
        )
        if promoted.get("archive_sha256") != archive_sha256:
            raise UpdateRefused(
                "stable release is not the exact promoted canary archive"
            )
    return Release(
        channel=channel,
        sequence=sequence,
        issued_unix=issued_unix,
        expires_unix=expires_unix,
        version=version,
        archive_url=_https_url(release["archive_url"], label="archive URL"),
        archive_sha256=archive_sha256,
        tree_sha256=_hex_digest(release["tree_sha256"], label="tree digest"),
        entrypoint=_entrypoint(release["entrypoint"]),
        signed_sha256=_sha256(payload),
        metadata_sha256=_sha256(raw),
        promoted_canary_sequence=promoted_sequence,
        promoted_canary_signed_sha256=promoted_signed,
        promoted_canary_metadata_sha256=promoted_metadata,
    )


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> Any:
        _https_url(newurl, label="redirect URL")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_bounded_https(
    url: str,
    *,
    maximum_bytes: int,
    timeout_seconds: float = 20.0,
    deadline_monotonic: float | None = None,
) -> bytes:
    """Fetch bounded bytes without credentials or a downgrade redirect."""

    _https_url(url, label="download URL")
    opener = urllib.request.build_opener(_HttpsOnlyRedirects(), PublicHttpsHandler())
    request = urllib.request.Request(
        url, headers={"Accept": "application/json,application/octet-stream"}
    )
    try:
        open_timeout = timeout_seconds
        if deadline_monotonic is not None:
            open_timeout = min(
                open_timeout,
                _remaining_seconds(deadline_monotonic, label="HTTPS connection"),
            )
        with opener.open(request, timeout=open_timeout) as response:
            final_url = str(response.geturl())
            _https_url(final_url, label="download response URL")
            stated = response.headers.get("Content-Length")
            if stated is not None and (
                not stated.isdecimal() or int(stated) > maximum_bytes
            ):
                raise UpdateRefused("download exceeds its size limit")
            chunks: list[bytes] = []
            total = 0
            reader = getattr(response, "read1", None)
            if not callable(reader):
                reader = response.read
            while True:
                _check_deadline(deadline_monotonic, label="HTTPS download")
                # Buffered read() may wait for its entire requested size while a
                # peer trickles bytes.  HTTPResponse.read1() returns after one raw
                # read, allowing the monotonic deadline to be checked each time.
                # One raw read remains bounded by the <=20 second socket timeout,
                # well inside the systemd unit's 120 second outer margin.
                chunk = reader(min(65_536, maximum_bytes + 1 - total))
                if not chunk:
                    break
                total += len(chunk)
                if total > maximum_bytes:
                    raise UpdateRefused("download exceeds its size limit")
                chunks.append(chunk)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise UpdateRefused("HTTPS download failed") from exc
    return b"".join(chunks)


def _safe_member_path(name: str) -> PurePosixPath:
    path = PurePosixPath(name)
    if (
        not name
        or path.is_absolute()
        or ".." in path.parts
        or path == PurePosixPath(".")
    ):
        raise UpdateRefused("release archive has an unsafe member path")
    return path


def extract_release_archive(
    archive: bytes,
    destination: Path,
    *,
    deadline_monotonic: float | None = None,
) -> None:
    """Extract a bounded regular-file-only release archive into an empty directory."""

    if destination.exists() or destination.is_symlink():
        raise UpdateRefused("release extraction destination already exists")
    destination.mkdir(mode=0o755, parents=True)
    total = 0
    count = 0
    try:
        import io

        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:*") as bundle:
            for member in bundle:
                _check_deadline(deadline_monotonic, label="release extraction")
                path = _safe_member_path(member.name)
                if member.isdir():
                    (destination / path).mkdir(mode=0o755, parents=True, exist_ok=True)
                    continue
                if not member.isfile() or member.size < 0:
                    raise UpdateRefused("release archive contains a non-regular member")
                count += 1
                total += member.size
                if count > MAX_TREE_FILES or total > MAX_TREE_BYTES:
                    raise UpdateRefused("release archive exceeds extraction limits")
                target = destination / path
                target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                source = bundle.extractfile(member)
                if source is None:
                    raise UpdateRefused("release archive member is unreadable")
                with target.open("xb") as output:
                    while True:
                        _check_deadline(deadline_monotonic, label="release extraction")
                        chunk = source.read(65_536)
                        if not chunk:
                            break
                        output.write(chunk)
                    output.flush()
                    os.fchmod(output.fileno(), 0o555 if member.mode & 0o111 else 0o444)
                    os.fsync(output.fileno())
        for root, _directories, _files in os.walk(destination, topdown=False):
            _check_deadline(deadline_monotonic, label="release directory sync")
            os.chmod(root, 0o755)
            flags = os.O_RDONLY
            if hasattr(os, "O_DIRECTORY"):
                flags |= os.O_DIRECTORY
            descriptor = os.open(root, flags)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
    except (tarfile.TarError, OSError) as exc:
        raise UpdateRefused("release archive extraction failed") from exc


def release_tree_sha256(root: Path, *, deadline_monotonic: float | None = None) -> str:
    """Hash release paths and bytes, with no metadata, links, or special files."""

    if root.is_symlink() or not root.is_dir():
        raise UpdateRefused("release tree is invalid")
    entries: list[Path] = []
    for path in root.rglob("*"):
        _check_deadline(deadline_monotonic, label="release tree validation")
        if path.is_symlink():
            raise UpdateRefused("release tree contains a symlink")
        if path.is_file():
            entries.append(path)
        elif not path.is_dir():
            raise UpdateRefused("release tree contains an unsupported file")
    digest = hashlib.sha256()
    for path in sorted(entries, key=lambda item: item.relative_to(root).as_posix()):
        _check_deadline(deadline_monotonic, label="release tree hashing")
        relative = path.relative_to(root).as_posix().encode("utf-8")
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        digest.update(path.stat().st_size.to_bytes(8, "big"))
        with path.open("rb") as handle:
            while chunk := handle.read(65_536):
                _check_deadline(deadline_monotonic, label="release tree hashing")
                digest.update(chunk)
    return digest.hexdigest()


def _require_owned_release_tree(
    root: Path,
    *,
    expected_uid: int,
    deadline_monotonic: float | None = None,
) -> None:
    for path in (root, *root.rglob("*")):
        _check_deadline(deadline_monotonic, label="release ownership validation")
        metadata = path.stat()
        if (
            metadata.st_uid != expected_uid
            or stat.S_IMODE(metadata.st_mode) & 0o022
            or path.is_symlink()
        ):
            raise UpdateRefused("release tree is not root-controlled")


def _validate_idle_direct_writer_journal_bytes(raw: bytes) -> None:
    state = _strict_json(raw, label="direct writer journal")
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
    # A timelocked commit the chain consumed without applying it stops the
    # validator with no pending intent. Like a finalized_failed pending write,
    # it blocks the update (which would restart the service) until the
    # operator's record-failed-write command records it as reviewed.
    if (
        state["last_attempt"] is not None
        and state["last_attempt"].get("status") == "REVEAL_NOT_APPLIED"
    ):
        raise UpdateRefused(
            "direct writer journal is stopped on a timelocked commit the chain "
            "consumed without applying it (REVEAL_NOT_APPLIED); clear it with "
            "cathedral-validator record-failed-write"
        )


def require_idle_direct_writer_journal_fd(descriptor: int) -> None:
    """Validate an open read-only descriptor to the direct writer journal."""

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
    _validate_idle_direct_writer_journal_bytes(raw)


def require_idle_direct_writer_journal(path: Path) -> None:
    """Refuse any update unless the exact direct writer journal is proved idle."""

    if not path.is_absolute() or path.is_symlink():
        raise UpdateRefused("direct writer journal path is invalid")
    try:
        metadata = path.stat()
        raw = path.read_bytes()
    except OSError as exc:
        raise UpdateRefused("direct writer journal is unavailable") from exc
    if (
        not stat.S_ISREG(metadata.st_mode)
        or stat.S_IMODE(metadata.st_mode) != 0o600
        or metadata.st_size > 1_048_576
    ):
        raise UpdateRefused("direct writer journal is invalid")
    _validate_idle_direct_writer_journal_bytes(raw)


def _validate_expected_hotkey(expected_hotkey: object) -> str:
    if (
        not isinstance(expected_hotkey, str)
        or not 1 <= len(expected_hotkey) <= 64
        or not expected_hotkey.isascii()
        or not expected_hotkey.isalnum()
    ):
        raise UpdateRefused("expected validator hotkey is not path-safe")
    return expected_hotkey


def direct_writer_journal_path(
    expected_hotkey: object,
    *,
    scope_root: Path = DEFAULT_DIRECT_JOURNAL_SCOPE_ROOT,
) -> Path:
    """Derive the only writer journal accepted for one public hotkey identity."""

    validated = _validate_expected_hotkey(expected_hotkey)
    if (
        not scope_root.is_absolute()
        or ".." in scope_root.parts
        or scope_root.is_symlink()
    ):
        raise UpdateRefused("direct writer journal scope is invalid")
    return scope_root / validated / "state.json"


def _parse_expected_hotkey_identity(raw: bytes) -> str:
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


def load_expected_hotkey_identity_fd(
    descriptor: int,
    *,
    expected_uid: int = 0,
) -> str:
    """Load one root-controlled public validator identity from an open FD."""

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
    return _parse_expected_hotkey_identity(raw)


def load_expected_hotkey_identity(
    path: Path,
    *,
    expected_uid: int = 0,
) -> str:
    """Load one root-controlled public validator identity environment file."""

    if not path.is_absolute() or path.is_symlink():
        raise UpdateRefused("validator identity file path is invalid")
    try:
        metadata = path.stat()
        raw = path.read_bytes()
    except OSError as exc:
        raise UpdateRefused("validator identity file is unavailable") from exc
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != expected_uid
        or stat.S_IMODE(metadata.st_mode) & 0o077
        or not 1 <= len(raw) <= 4096
    ):
        raise UpdateRefused("validator identity file is not root-controlled")
    return _parse_expected_hotkey_identity(raw)


def _state_path(root: Path) -> Path:
    return root / "state.json"


def _initial_update_state() -> dict[str, Any]:
    return {
        "schema": UPDATER_STATE_SCHEMA,
        "selected_channel": None,
        "channels": {},
        "pending": None,
    }


def _validate_channel_record(value: object, *, label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {
        "sequence",
        "archive_sha256",
        "signed_sha256",
        "metadata_sha256",
    }:
        raise UpdateRefused(f"{label} is invalid")
    sequence = value["sequence"]
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise UpdateRefused(f"{label} sequence is invalid")
    return {
        "sequence": sequence,
        "archive_sha256": _hex_digest(
            value["archive_sha256"], label=f"{label} archive digest"
        ),
        "signed_sha256": _hex_digest(
            value["signed_sha256"], label=f"{label} signed digest"
        ),
        "metadata_sha256": _hex_digest(
            value["metadata_sha256"], label=f"{label} metadata digest"
        ),
    }


def _validate_pending(
    value: object, *, legacy_without_stage: bool = False
) -> dict[str, Any] | None:
    if value is None:
        return None
    expected = {
        "channel",
        "record",
        "previous_current",
        "target_current",
        "stage",
    }
    if not isinstance(value, dict) or (
        set(value) != expected
        and not (legacy_without_stage and set(value) == expected - {"stage"})
    ):
        raise UpdateRefused("pending activation record is invalid")
    if value["channel"] not in {"canary", "stable"}:
        raise UpdateRefused("pending activation channel is invalid")
    previous = value["previous_current"]
    if previous is not None and not isinstance(previous, str):
        raise UpdateRefused("pending previous release is invalid")
    target = value["target_current"]
    if not isinstance(target, str):
        raise UpdateRefused("pending target release is invalid")
    stage = value.get("stage", _PENDING_MAY_HAVE_RUN)
    if stage not in {_PENDING_PREPARED, _PENDING_MAY_HAVE_RUN}:
        raise UpdateRefused("pending activation stage is invalid")
    for label, stored in (("previous", previous), ("target", target)):
        if stored is None:
            continue
        parts = PurePosixPath(stored).parts
        if (
            len(parts) != 2
            or parts[0] != "releases"
            or parts[1]
            != _hex_digest(parts[1], label=f"pending {label} release digest")
        ):
            raise UpdateRefused(f"pending {label} release is not canonical")
    record = _validate_channel_record(
        value["record"], label="pending activation record"
    )
    if target != _release_target(record["archive_sha256"]):
        raise UpdateRefused("pending target does not match its signed archive")
    return {
        "channel": value["channel"],
        "record": record,
        "previous_current": previous,
        "target_current": target,
        "stage": stage,
    }


def _read_update_state(root: Path) -> dict[str, Any]:
    path = _state_path(root)
    if not path.exists():
        return _initial_update_state()
    if path.is_symlink():
        raise UpdateRefused("updater state is a symlink")
    raw = path.read_bytes()
    document = _strict_json(raw, label="updater state")
    schema = document.get("schema")
    legacy = schema == LEGACY_UPDATER_STATE_SCHEMA
    expected_fields = (
        {"schema", "channels", "pending"}
        if legacy
        else {"schema", "selected_channel", "channels", "pending"}
    )
    if (
        set(document) != expected_fields
        or schema not in {LEGACY_UPDATER_STATE_SCHEMA, UPDATER_STATE_SCHEMA}
        or not isinstance(document["channels"], dict)
    ):
        raise UpdateRefused("updater state is invalid")
    channels: dict[str, Any] = {}
    for channel, record in document["channels"].items():
        if channel not in {"canary", "stable"}:
            raise UpdateRefused("updater state contains an unknown channel")
        channels[channel] = _validate_channel_record(
            record, label=f"updater {channel} record"
        )
    pending = _validate_pending(document["pending"], legacy_without_stage=legacy)
    if legacy:
        candidates = set(channels)
        if pending is not None:
            candidates.add(pending["channel"])
        if len(candidates) > 1:
            raise UpdateRefused(
                "legacy updater state spans more than one release channel"
            )
        selected_channel = next(iter(candidates), None)
    else:
        selected_channel = document["selected_channel"]
        if selected_channel not in {None, "canary", "stable"}:
            raise UpdateRefused("selected release channel is invalid")
    if selected_channel is None and (channels or pending is not None):
        raise UpdateRefused("updater state has no selected release channel")
    if any(channel != selected_channel for channel in channels):
        raise UpdateRefused("updater state crosses its selected release channel")
    if pending is not None and pending["channel"] != selected_channel:
        raise UpdateRefused("pending activation crosses the selected release channel")
    return {
        "schema": UPDATER_STATE_SCHEMA,
        "selected_channel": selected_channel,
        "channels": channels,
        "pending": pending,
    }


def _write_update_state(root: Path, state: Mapping[str, Any]) -> None:
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if set(state) != {"schema", "selected_channel", "channels", "pending"}:
        raise UpdateRefused("updater state fields are invalid")
    body = canonical_document_bytes(state)
    temporary: str | None = None
    try:
        descriptor, temporary = tempfile.mkstemp(
            dir=root, prefix=".state.", suffix=".tmp"
        )
        with os.fdopen(descriptor, "wb") as output:
            output.write(body)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, _state_path(root))
        temporary = None
        directory = os.open(root, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


VERIFIED_METADATA_FILE = "verified-metadata.json"


def _write_verified_metadata(root: Path, raw: bytes) -> None:
    """Keep the exact signed record this updater last verified, for status.

    ``cathedral-validator-status`` reports the expiry of the installed
    channel's signed metadata from this file. It uses the bytes only when their
    digest equals the committed channel record in ``state.json``. The updater
    never reads this file, so it is not an input to any update decision, and a
    failed write never blocks an update.
    """

    temporary: str | None = None
    try:
        descriptor, temporary = tempfile.mkstemp(
            dir=root, prefix=".verified-metadata.", suffix=".tmp"
        )
        with os.fdopen(descriptor, "wb") as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, root / VERIFIED_METADATA_FILE)
        temporary = None
    except OSError:
        pass
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def _bind_selected_channel(state: Mapping[str, Any], *, channel: str) -> dict[str, Any]:
    selected = state.get("selected_channel")
    if selected is not None and selected != channel:
        raise UpdateRefused(
            f"validator host is pinned to the {selected} release channel"
        )
    bound = {
        "schema": UPDATER_STATE_SCHEMA,
        "selected_channel": channel,
        "channels": dict(state["channels"]),
        "pending": _validate_pending(state.get("pending")),
    }
    if any(name != channel for name in bound["channels"]):
        raise UpdateRefused("updater state crosses its selected release channel")
    pending = bound["pending"]
    if pending is not None and pending["channel"] != channel:
        raise UpdateRefused("pending activation crosses the selected release channel")
    return bound


def _pending_at_stage(pending: Mapping[str, Any], *, stage: str) -> dict[str, Any]:
    updated = dict(_validate_pending(pending) or {})
    if not updated:
        raise UpdateRefused("updater has no pending activation to stage")
    if stage not in {_PENDING_PREPARED, _PENDING_MAY_HAVE_RUN}:
        raise UpdateRefused("pending activation stage is invalid")
    updated["stage"] = stage
    return updated


def enforce_monotonic_release(state: Mapping[str, Any], release: Release) -> None:
    existing = state["channels"].get(release.channel)
    if existing is None:
        return
    existing = _validate_channel_record(
        existing, label=f"updater {release.channel} record"
    )
    sequence = existing["sequence"]
    if isinstance(sequence, bool) or not isinstance(sequence, int):
        raise UpdateRefused("updater state contains an invalid release sequence")
    if release.sequence < sequence:
        raise UpdateRefused("release metadata rolls back the local channel")
    if release.sequence == sequence and (
        existing["archive_sha256"] != release.archive_sha256
        or existing["signed_sha256"] != release.signed_sha256
        or existing["metadata_sha256"] != release.metadata_sha256
    ):
        raise UpdateRefused("release metadata equivocates at an existing sequence")


def _root_owned_directory(path: Path, *, expected_uid: int, required_mode: int) -> None:
    path.mkdir(mode=required_mode, parents=True, exist_ok=True)
    metadata = path.stat()
    if (
        path.is_symlink()
        or not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != expected_uid
        or stat.S_IMODE(metadata.st_mode) & 0o022
    ):
        raise UpdateRefused("update installation directory is not root-controlled")
    os.chmod(path, required_mode)


def _require_root_owned_directory(
    path: Path, *, expected_uid: int, required_mode: int
) -> None:
    try:
        metadata = path.stat()
    except OSError as exc:
        raise UpdateRefused("update installation directory is unavailable") from exc
    if (
        path.is_symlink()
        or not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != expected_uid
        or stat.S_IMODE(metadata.st_mode) != required_mode
    ):
        raise UpdateRefused("update installation directory is not root-controlled")


def _release_target(archive_sha256: str) -> str:
    return str(Path("releases") / _hex_digest(archive_sha256, label="release digest"))


def _current_target(install_root: Path) -> str | None:
    current = install_root / "current"
    if not current.exists() and not current.is_symlink():
        return None
    if not current.is_symlink():
        raise UpdateRefused("current release path is not a symlink")
    try:
        target = os.readlink(current)
    except OSError as exc:
        raise UpdateRefused("current release target is unreadable") from exc
    parts = PurePosixPath(target).parts
    if (
        len(parts) != 2
        or parts[0] != "releases"
        or parts[1] != _hex_digest(parts[1], label="current release digest")
    ):
        raise UpdateRefused("current release target is not canonical")
    return target


def _atomic_current_symlink(install_root: Path, target: str) -> None:
    current = install_root / "current"
    _current_target(install_root)
    temporary = install_root / f".current.{os.getpid()}"
    if temporary.exists() or temporary.is_symlink():
        raise UpdateRefused("temporary current release path already exists")
    try:
        os.symlink(target, temporary)
        os.replace(temporary, current)
        directory = os.open(install_root, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary.exists() or temporary.is_symlink():
            temporary.unlink()


def _remove_current_symlink(install_root: Path, *, expected_target: str) -> None:
    if _current_target(install_root) != expected_target:
        raise UpdateRefused("current release changed before bootstrap cleanup")
    try:
        (install_root / "current").unlink()
        directory = os.open(install_root, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except OSError as exc:
        raise UpdateRefused(
            "failed bootstrap release could not be deactivated"
        ) from exc


def require_fixed_validator_service_command(command: Sequence[str]) -> str:
    """Return ``restart`` or ``stop`` for the one allowed validator unit."""

    if tuple(command) not in FIXED_VALIDATOR_SERVICE_COMMANDS:
        raise UpdateRefused("validator service command is not fixed")
    return str(command[1])


def container_service_restarter(
    socket_path: Path,
    *,
    timeout_seconds: float = DEFAULT_SERVICE_CONTROL_TIMEOUT_SECONDS,
) -> Callable[[Sequence[str]], None]:
    """Talk to the container PID1 instead of systemctl.

    The allowlist is the same pair of commands systemd already accepts. The
    supervisor owns the socket and starts or stops the validator child.
    """

    if not socket_path.is_absolute():
        raise UpdateRefused("container service control socket must be absolute")

    def restarter(command: Sequence[str]) -> None:
        action = require_fixed_validator_service_command(command)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            client.settimeout(timeout_seconds)
            client.connect(os.fspath(socket_path))
            client.sendall(f"{action}\n".encode("ascii"))
            reply = b""
            while b"\n" not in reply:
                chunk = client.recv(256)
                if not chunk:
                    raise UpdateRefused("container service control closed")
                reply += chunk
                if len(reply) > 256:
                    raise UpdateRefused("container service control reply is too large")
        except OSError as exc:
            raise UpdateRefused("container service control failed") from exc
        finally:
            client.close()
        text = reply.decode("ascii", errors="replace").split("\n", 1)[0]
        if text != "ok":
            raise UpdateRefused(f"container validator service {action} failed: {text}")

    return restarter


class SignedReleaseUpdater:
    """Performs one lock-held update attempt on the local machine."""

    def __init__(
        self,
        *,
        install_root: Path,
        state_root: Path,
        expected_hotkey: str,
        journal_scope_root: Path = DEFAULT_DIRECT_JOURNAL_SCOPE_ROOT,
        expected_uid: int = 0,
        fetcher: Callable[[str, int], bytes] | None = None,
        service_restarter: Callable[[Sequence[str]], None] | None = None,
        journal_bridge: Any | None = None,
    ) -> None:
        self.install_root = install_root
        self.state_root = state_root
        self.expected_hotkey = expected_hotkey
        if journal_bridge is not None:
            validated = _validate_expected_hotkey(expected_hotkey)
            if not journal_scope_root.is_absolute() or ".." in journal_scope_root.parts:
                raise UpdateRefused("direct writer journal scope is invalid")
            self.journal = journal_scope_root / validated / "state.json"
        else:
            self.journal = direct_writer_journal_path(
                expected_hotkey,
                scope_root=journal_scope_root,
            )
        self.expected_uid = expected_uid
        self.fetcher = fetcher
        self.service_restarter = service_restarter
        self.journal_bridge = journal_bridge

    def _require_idle_journal(self) -> None:
        if self.journal_bridge is None:
            require_idle_direct_writer_journal(self.journal)
            return
        descriptor = self.journal_bridge.open_journal()
        try:
            require_idle_direct_writer_journal_fd(descriptor)
        finally:
            os.close(descriptor)

    def _open_cycle_lock_and_journal_uid(
        self, *, unavailable_message: str
    ) -> tuple[int, int]:
        if self.journal_bridge is not None:
            return self.journal_bridge.open_cycle_lock()
        cycle_lock = self.journal.with_name("cycle.lock")
        flags = os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(cycle_lock, flags)
            try:
                if self.journal.is_symlink():
                    raise UpdateRefused("direct validator cycle lock is invalid")
                journal_metadata = self.journal.stat()
                if (
                    not stat.S_ISREG(journal_metadata.st_mode)
                    or stat.S_IMODE(journal_metadata.st_mode) != 0o600
                ):
                    raise UpdateRefused("direct validator cycle lock is invalid")
                return descriptor, journal_metadata.st_uid
            except Exception:
                os.close(descriptor)
                raise
        except UpdateRefused:
            raise
        except OSError as exc:
            raise UpdateRefused(unavailable_message) from exc

    @staticmethod
    def _control_validator_service(
        command: Sequence[str], *, timeout_seconds: float
    ) -> None:
        if tuple(command) not in FIXED_VALIDATOR_SERVICE_COMMANDS:
            raise UpdateRefused("validator service command is not fixed")
        subprocess.run(
            list(command),
            check=True,
            stdin=subprocess.DEVNULL,
            timeout=timeout_seconds,
        )

    def _run_service_command(
        self, command: Sequence[str], *, deadline_monotonic: float
    ) -> None:
        remaining = _remaining_seconds(
            deadline_monotonic, label="validator service control"
        )
        timeout_seconds = min(DEFAULT_SERVICE_CONTROL_TIMEOUT_SECONDS, remaining)
        try:
            if self.service_restarter is None:
                self._control_validator_service(
                    command, timeout_seconds=timeout_seconds
                )
            else:
                self.service_restarter(command)
                _check_deadline(deadline_monotonic, label="validator service control")
        except UpdateRefused:
            raise
        except (OSError, subprocess.SubprocessError) as exc:
            action = command[1] if len(command) > 1 else "control"
            raise UpdateRefused(f"fixed validator service {action} failed") from exc

    def _restart_service(self, *, deadline_monotonic: float) -> None:
        self._run_service_command(
            (SYSTEMCTL, "restart", VALIDATOR_SERVICE),
            deadline_monotonic=deadline_monotonic,
        )

    def _stop_service(self, *, deadline_monotonic: float) -> None:
        self._run_service_command(
            (SYSTEMCTL, "stop", VALIDATOR_SERVICE),
            deadline_monotonic=deadline_monotonic,
        )

    def _fetch_bytes(
        self, url: str, maximum_bytes: int, *, deadline_monotonic: float
    ) -> bytes:
        _remaining_seconds(deadline_monotonic, label="release download")
        if self.fetcher is not None:
            body = self.fetcher(url, maximum_bytes)
            _check_deadline(deadline_monotonic, label="release download")
            return body
        return fetch_bounded_https(
            url,
            maximum_bytes=maximum_bytes,
            timeout_seconds=min(
                20.0,
                _remaining_seconds(deadline_monotonic, label="release download"),
            ),
            deadline_monotonic=deadline_monotonic,
        )

    def _prepare_bootstrap_journal(
        self, *, validator_uid: int, validator_gid: int
    ) -> None:
        """Create the first idle journal and shared lock for the service owner."""

        if self.journal_bridge is not None:
            self.journal_bridge.prepare_bootstrap_journal()
            # As on the direct path: an existing journal must be idle.
            self._require_idle_journal()
            return

        if (
            isinstance(validator_uid, bool)
            or not isinstance(validator_uid, int)
            or validator_uid < 0
            or isinstance(validator_gid, bool)
            or not isinstance(validator_gid, int)
            or validator_gid < 0
            or not self.journal.is_absolute()
            or self.journal.name != "state.json"
        ):
            raise UpdateRefused("bootstrap validator identity or journal is invalid")
        parent = self.journal.parent
        if parent.is_symlink():
            raise UpdateRefused("bootstrap journal parent is a symlink")
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        metadata = parent.stat()
        if not stat.S_ISDIR(metadata.st_mode):
            raise UpdateRefused("bootstrap journal parent is not a directory")
        if metadata.st_uid != validator_uid or metadata.st_gid != validator_gid:
            try:
                os.chown(parent, validator_uid, validator_gid)
            except OSError as exc:
                raise UpdateRefused("bootstrap journal owner could not be set") from exc
        os.chmod(parent, 0o700)
        allowed = {"state.json", "cycle.lock", "process.lock", "state.lock"}
        if any(path.name not in allowed for path in parent.iterdir()):
            raise UpdateRefused("bootstrap journal directory is not clean")

        initial = canonical_document_bytes(
            {
                "schema": "cathedral_direct_validator_state_v1",
                "pending": None,
                "last_attempt": None,
            }
        )
        if self.journal.exists() or self.journal.is_symlink():
            if self.journal.is_symlink():
                raise UpdateRefused("bootstrap journal is a symlink")
            require_idle_direct_writer_journal(self.journal)
        else:
            descriptor = os.open(
                self.journal,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                0o600,
            )
            try:
                remaining = memoryview(initial)
                while remaining:
                    written = os.write(descriptor, remaining)
                    if written <= 0:
                        raise UpdateRefused("bootstrap journal write made no progress")
                    remaining = remaining[written:]
                os.fsync(descriptor)
                os.fchown(descriptor, validator_uid, validator_gid)
                os.fchmod(descriptor, 0o600)
            finally:
                os.close(descriptor)

        cycle_lock = self.journal.with_name("cycle.lock")
        if cycle_lock.exists() or cycle_lock.is_symlink():
            if cycle_lock.is_symlink():
                raise UpdateRefused("bootstrap cycle lock is a symlink")
        else:
            descriptor = os.open(
                cycle_lock,
                os.O_CREAT | os.O_EXCL | os.O_RDWR,
                0o600,
            )
            try:
                os.fsync(descriptor)
                os.fchown(descriptor, validator_uid, validator_gid)
                os.fchmod(descriptor, 0o600)
            finally:
                os.close(descriptor)
        for path in (self.journal, cycle_lock):
            metadata = path.stat()
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != validator_uid
                or metadata.st_gid != validator_gid
                or stat.S_IMODE(metadata.st_mode) != 0o600
            ):
                raise UpdateRefused("bootstrap journal or cycle lock is not owner-only")
        directory = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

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
        descriptor, journal_uid = self._open_cycle_lock_and_journal_uid(
            unavailable_message=(
                "direct validator cycle lock is unavailable; start the direct service once"
            )
        )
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
        """Prove the lock-owning updater still excludes every writer cycle."""

        if not self.journal.is_absolute() or self.journal.name != "state.json":
            raise UpdateRefused("direct writer journal path is invalid")
        descriptor, journal_uid = self._open_cycle_lock_and_journal_uid(
            unavailable_message="direct validator cycle lock is unavailable"
        )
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
            raise _NestedAuthorizationLost(
                "locked updater does not hold the direct validator cycle lock"
            )
        finally:
            os.close(descriptor)

    def _cycle_lock_is_held_elsewhere(self) -> bool:
        """Read the validated cycle lock without changing its ownership."""

        if not self.journal.is_absolute() or self.journal.name != "state.json":
            raise UpdateRefused("direct writer journal path is invalid")
        descriptor, journal_uid = self._open_cycle_lock_and_journal_uid(
            unavailable_message="direct validator cycle lock is unavailable"
        )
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

    def _require_updater_lock_held_elsewhere(self) -> None:
        """Reject a start if its authorizing updater lock was released."""

        lock_path = self.state_root / "updater.lock"
        flags = os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(lock_path, flags)
            metadata = os.fstat(descriptor)
        except OSError as exc:
            raise UpdateRefused("local updater lock is unavailable") from exc
        try:
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != self.expected_uid
                or stat.S_IMODE(metadata.st_mode) != 0o600
            ):
                raise UpdateRefused("local updater lock is not root-controlled")
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return
            fcntl.flock(descriptor, fcntl.LOCK_UN)
            raise _NestedAuthorizationLost(
                "locked updater released its start authorization"
            )
        finally:
            os.close(descriptor)

    @contextmanager
    def _updater_lock_status(self, *, wait_seconds: float = 0.0) -> Iterator[bool]:
        """Report whether this process acquired the root updater lock.

        The validator's systemd start gate normally acquires this lock and
        performs full recovery.  During an updater-controlled restart, the
        parent updater deliberately retains the lock while systemd invokes a
        separate gate process.  That gate must distinguish the expected
        contention from an ordinary unlocked start without waiting on itself.
        """

        if (
            isinstance(wait_seconds, bool)
            or not isinstance(wait_seconds, (int, float))
            or not 0 <= float(wait_seconds) <= 3600
        ):
            raise UpdateRefused("updater lock wait is invalid")
        lock_path = self.state_root / "updater.lock"
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(lock_path, flags, 0o600)
        except OSError as exc:
            raise UpdateRefused("local updater lock is unavailable") from exc
        acquired = False
        try:
            os.fchmod(descriptor, 0o600)
            lock_metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(lock_metadata.st_mode)
                or lock_metadata.st_uid != self.expected_uid
                or stat.S_IMODE(lock_metadata.st_mode) != 0o600
            ):
                raise UpdateRefused("local updater lock is not root-controlled")
            deadline = time.monotonic() + float(wait_seconds)
            while True:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        yield False
                        return
                    time.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
            acquired = True
            yield True
        finally:
            try:
                if acquired:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)

    @contextmanager
    def _updater_locked(self, *, wait_seconds: float = 0.0) -> Iterator[None]:
        with self._updater_lock_status(wait_seconds=wait_seconds) as acquired:
            if not acquired:
                raise UpdateRefused(
                    "another local updater did not finish before timeout"
                )
            yield

    @staticmethod
    def _record(release: Release) -> dict[str, Any]:
        return {
            "sequence": release.sequence,
            "archive_sha256": release.archive_sha256,
            "signed_sha256": release.signed_sha256,
            "metadata_sha256": release.metadata_sha256,
        }

    def _commit_pending(self, state: Mapping[str, Any]) -> dict[str, Any]:
        pending = _validate_pending(state.get("pending"))
        if pending is None:
            raise UpdateRefused("updater has no pending activation to commit")
        channels = dict(state["channels"])
        channels[pending["channel"]] = pending["record"]
        committed = {
            "schema": UPDATER_STATE_SCHEMA,
            "selected_channel": state["selected_channel"],
            "channels": channels,
            "pending": None,
        }
        _write_update_state(self.state_root, committed)
        return committed

    def _clear_pending(self, state: Mapping[str, Any]) -> dict[str, Any]:
        cleared = {
            "schema": UPDATER_STATE_SCHEMA,
            "selected_channel": state["selected_channel"],
            "channels": dict(state["channels"]),
            "pending": None,
        }
        _write_update_state(self.state_root, cleared)
        return cleared

    def _restart_pending_or_rollback(
        self,
        state: Mapping[str, Any],
        *,
        allow_first_install: bool,
        rollback_on_failure: bool,
        deadline_monotonic: float,
    ) -> dict[str, Any]:
        """Require readiness or restore the prior release before writes resume."""

        pending = _validate_pending(state.get("pending"))
        if pending is None:
            raise UpdateRefused("updater has no pending activation to start")
        previous = pending["previous_current"]
        if previous is None:
            if not allow_first_install:
                raise UpdateRefused(
                    "unfinished first installation requires the bootstrap command"
                )
            try:
                self._restart_service(deadline_monotonic=deadline_monotonic)
            except UpdateRefused as startup_error:
                if not rollback_on_failure:
                    raise _PendingReadinessUnconfirmed(
                        "first release readiness is unconfirmed after recovery; "
                        "pending activation remains"
                    ) from startup_error
                stop_error: UpdateRefused | None = None
                try:
                    self._stop_service(deadline_monotonic=deadline_monotonic)
                except UpdateRefused as exc:
                    stop_error = exc
                if stop_error is not None:
                    raise UpdateRefused(
                        "first release failed readiness and could not be stopped; "
                        "pending activation remains"
                    ) from stop_error
                _remove_current_symlink(
                    self.install_root, expected_target=pending["target_current"]
                )
                self._clear_pending(state)
                raise UpdateRefused(
                    "first release failed readiness and was deactivated"
                ) from startup_error
            return self._commit_pending(state)
        try:
            self._restart_service(deadline_monotonic=deadline_monotonic)
        except UpdateRefused as startup_error:
            if not rollback_on_failure:
                raise _PendingReadinessUnconfirmed(
                    "release readiness is unconfirmed after recovery; "
                    "pending activation remains"
                ) from startup_error
            try:
                _atomic_current_symlink(self.install_root, previous)
                self._restart_service(deadline_monotonic=deadline_monotonic)
            except UpdateRefused as rollback_error:
                raise UpdateRefused(
                    "new release failed readiness and prior release restart failed; "
                    "pending activation remains"
                ) from rollback_error
            self._clear_pending(state)
            raise UpdateRefused(
                "new release failed readiness; prior release was restored"
            ) from startup_error
        return self._commit_pending(state)

    def _reconcile_pending(
        self,
        state: dict[str, Any],
        *,
        cycle_wait_seconds: float,
        allow_first_install: bool,
        deadline_monotonic: float,
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        pending = _validate_pending(state.get("pending"))
        if pending is None:
            return state, None
        current = _current_target(self.install_root)
        wait_seconds = min(
            float(cycle_wait_seconds),
            _remaining_seconds(deadline_monotonic, label="cycle lock wait"),
        )
        if current == pending["previous_current"]:
            if current is None:
                if not allow_first_install:
                    raise UpdateRefused(
                        "unfinished first installation requires the bootstrap command"
                    )
                if pending["stage"] == _PENDING_PREPARED:
                    return self._clear_pending(state), None
                return state, pending
            with self._cycle_locked(wait_seconds=wait_seconds):
                self._require_idle_journal()
                if pending["stage"] == _PENDING_PREPARED:
                    return self._clear_pending(state), None
                try:
                    self._restart_service(deadline_monotonic=deadline_monotonic)
                except UpdateRefused:
                    return state, pending
                return self._clear_pending(state), None
        if current != pending["target_current"]:
            raise UpdateRefused("pending activation contradicts the current release")
        with self._cycle_locked(wait_seconds=wait_seconds):
            self._require_idle_journal()
            if pending["stage"] == _PENDING_PREPARED:
                previous = pending["previous_current"]
                if previous is None:
                    _remove_current_symlink(
                        self.install_root,
                        expected_target=pending["target_current"],
                    )
                else:
                    _atomic_current_symlink(self.install_root, previous)
                return self._clear_pending(state), None
            try:
                reconciled = self._restart_pending_or_rollback(
                    state,
                    allow_first_install=allow_first_install,
                    rollback_on_failure=False,
                    deadline_monotonic=deadline_monotonic,
                )
            except _PendingReadinessUnconfirmed:
                return state, pending
            return reconciled, None

    def _remove_corrupt_inactive_release(
        self,
        release_dir: Path,
        *,
        protected_targets: set[str],
    ) -> None:
        target = _release_target(release_dir.name)
        if target in protected_targets:
            raise UpdateRefused(
                "a current or pending release directory does not match its signed tree"
            )
        try:
            metadata = release_dir.lstat()
        except OSError as exc:
            raise UpdateRefused("corrupt release directory is unavailable") from exc
        if (
            not stat.S_ISDIR(metadata.st_mode)
            or release_dir.is_symlink()
            or metadata.st_uid != self.expected_uid
            or stat.S_IMODE(metadata.st_mode) & 0o022
        ):
            raise UpdateRefused("corrupt release path is not safely repairable")
        try:
            shutil.rmtree(release_dir)
            directory = os.open(release_dir.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        except OSError as exc:
            raise UpdateRefused(
                "corrupt inactive release could not be removed"
            ) from exc

    def _install_release(
        self,
        release: Release,
        archive: bytes,
        *,
        protected_targets: set[str],
        deadline_monotonic: float,
    ) -> Path:
        releases = self.install_root / "releases"
        _root_owned_directory(
            releases, expected_uid=self.expected_uid, required_mode=0o755
        )
        release_dir = releases / release.archive_sha256
        if len(archive) > MAX_ARCHIVE_BYTES:
            raise UpdateRefused("release archive exceeds its size limit")
        if _sha256(archive) != release.archive_sha256:
            raise UpdateRefused("release archive digest does not match signed metadata")
        if release_dir.is_symlink():
            raise UpdateRefused("release directory is a symlink")
        if release_dir.exists():
            try:
                _require_owned_release_tree(
                    release_dir,
                    expected_uid=self.expected_uid,
                    deadline_monotonic=deadline_monotonic,
                )
                if (
                    release_tree_sha256(
                        release_dir, deadline_monotonic=deadline_monotonic
                    )
                    != release.tree_sha256
                ):
                    raise UpdateRefused(
                        "existing release directory does not match signed tree"
                    )
            except _OperationDeadlineExpired:
                raise
            except (OSError, UpdateRefused):
                self._remove_corrupt_inactive_release(
                    release_dir, protected_targets=protected_targets
                )
        if not release_dir.exists():
            temporary = releases / f".{release.archive_sha256}.staging-{os.getpid()}"
            try:
                extract_release_archive(
                    archive,
                    temporary,
                    deadline_monotonic=deadline_monotonic,
                )
                _require_owned_release_tree(
                    temporary,
                    expected_uid=self.expected_uid,
                    deadline_monotonic=deadline_monotonic,
                )
                if (
                    release_tree_sha256(
                        temporary, deadline_monotonic=deadline_monotonic
                    )
                    != release.tree_sha256
                ):
                    raise UpdateRefused(
                        "release tree digest does not match signed metadata"
                    )
                _check_deadline(deadline_monotonic, label="release installation")
                os.replace(temporary, release_dir)
                directory = os.open(releases, os.O_RDONLY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
                _check_deadline(deadline_monotonic, label="release installation")
            finally:
                if temporary.exists():
                    shutil.rmtree(temporary)
        executable = release_dir / release.entrypoint
        if (
            not executable.is_file()
            or executable.is_symlink()
            or not os.access(executable, os.X_OK)
        ):
            raise UpdateRefused("signed release has no safe executable entrypoint")
        return release_dir

    def bootstrap(
        self,
        *,
        metadata_url: str,
        channel: str,
        public_key: Ed25519PublicKey,
        pause_file: Path,
        minimum_sequence: int,
        validator_uid: int,
        validator_gid: int,
        first_install_metadata_sha256: str,
        cycle_wait_seconds: float = DEFAULT_CYCLE_WAIT_SECONDS,
        operation_timeout_seconds: float = DEFAULT_OPERATION_TIMEOUT_SECONDS,
    ) -> str:
        """Install the first release on an otherwise clean validator host.

        ``first_install_metadata_sha256`` is the digest of the signed stable
        record at ``minimum_sequence`` that the bootstrap was built from. Until
        a stable record is committed locally that record stands in for the
        committed one: a different validly signed record at the same sequence
        is refused as equivocation, and only a strictly higher signed release
        may supersede it. A bootstrap therefore stays usable after later
        stable publications without weakening the same-sequence guarantee.
        """

        return self._update_release(
            metadata_url=metadata_url,
            channel=channel,
            public_key=public_key,
            pause_file=pause_file,
            minimum_sequence=minimum_sequence,
            cycle_wait_seconds=cycle_wait_seconds,
            operation_timeout_seconds=operation_timeout_seconds,
            bootstrap_owner=(validator_uid, validator_gid),
            first_install_metadata_sha256=first_install_metadata_sha256,
        )

    def update(
        self,
        *,
        metadata_url: str,
        channel: str,
        public_key: Ed25519PublicKey,
        pause_file: Path,
        minimum_sequence: int,
        cycle_wait_seconds: float = DEFAULT_CYCLE_WAIT_SECONDS,
        operation_timeout_seconds: float = DEFAULT_OPERATION_TIMEOUT_SECONDS,
    ) -> str:
        """Update an already bootstrapped validator release."""

        return self._update_release(
            metadata_url=metadata_url,
            channel=channel,
            public_key=public_key,
            pause_file=pause_file,
            minimum_sequence=minimum_sequence,
            cycle_wait_seconds=cycle_wait_seconds,
            operation_timeout_seconds=operation_timeout_seconds,
            bootstrap_owner=None,
            first_install_metadata_sha256=None,
        )

    def _require_exact_current_record(
        self,
        record: object,
        *,
        label: str,
        deadline_monotonic: float,
    ) -> str:
        record = _validate_channel_record(record, label=label)
        target = _release_target(record["archive_sha256"])
        if _current_target(self.install_root) != target:
            raise UpdateRefused(f"{label} contradicts the current release")
        release_dir = self.install_root / target
        try:
            _require_owned_release_tree(
                release_dir,
                expected_uid=self.expected_uid,
                deadline_monotonic=deadline_monotonic,
            )
        except OSError as exc:
            raise UpdateRefused("current release tree is unavailable") from exc
        executable = release_dir / "bin" / "cathedral-validator"
        if (
            not executable.is_file()
            or executable.is_symlink()
            or not os.access(executable, os.X_OK)
        ):
            raise UpdateRefused("current release entrypoint is not executable")
        return target

    def _require_committed_current(
        self, state: Mapping[str, Any], *, deadline_monotonic: float
    ) -> None:
        selected = state.get("selected_channel")
        if selected not in {"canary", "stable"}:
            raise UpdateRefused("validator host has no selected release channel")
        record = state["channels"].get(selected)
        if record is None:
            raise UpdateRefused("validator host has no committed release")
        self._require_exact_current_record(
            record,
            label="selected channel record",
            deadline_monotonic=deadline_monotonic,
        )

    def _require_inflight_start_authorized(self, *, deadline_monotonic: float) -> None:
        """Authorize only the exact service start the locked updater requested.

        This path is read-only.  The parent updater owns updater.lock and
        cycle.lock until systemd reports readiness, so this separate start-gate
        process must not try to take either lock.  The durable ``may_have_run``
        state is the root authorization.  It permits the exact new target, or
        the exact previously committed target after the updater has restored
        the symlink during a synchronous rollback.  No other state or target is
        accepted.
        """

        self._require_updater_lock_held_elsewhere()
        self._require_cycle_lock_held_elsewhere()
        self._require_idle_journal()
        state = _read_update_state(self.state_root)
        selected = state.get("selected_channel")
        if selected not in {"canary", "stable"}:
            raise UpdateRefused("in-flight start has no selected release channel")
        pending = _validate_pending(state.get("pending"))
        if pending is None or pending["stage"] != _PENDING_MAY_HAVE_RUN:
            raise UpdateRefused(
                "locked updater has no restart-authorized pending activation"
            )
        if pending["previous_current"] is None and state["channels"]:
            raise UpdateRefused(
                "first-install start authorization contradicts committed state"
            )
        current = _current_target(self.install_root)
        if current == pending["target_current"]:
            record = pending["record"]
            label = "restart-authorized pending record"
        elif current is not None and current == pending["previous_current"]:
            record = state["channels"].get(selected)
            if record is None or _release_target(record["archive_sha256"]) != current:
                raise UpdateRefused(
                    "in-flight rollback is not the exact committed release"
                )
            label = "restart-authorized rollback record"
        else:
            raise UpdateRefused(
                "locked updater does not authorize the current release target"
            )
        authorized_target = self._require_exact_current_record(
            record,
            label=label,
            deadline_monotonic=deadline_monotonic,
        )
        # Re-read the atomically replaced state and symlink after validating the
        # tree.  Any transition outside the parent's synchronous systemctl call
        # invalidates this start rather than authorizing a raced target.
        if (
            _read_update_state(self.state_root) != state
            or _current_target(self.install_root) != authorized_target
        ):
            raise UpdateRefused(
                "in-flight start authorization changed during validation"
            )
        self._require_updater_lock_held_elsewhere()
        self._require_cycle_lock_held_elsewhere()
        self._require_idle_journal()

    def _has_restart_authorized_pending(self) -> bool:
        """Read the durable state that distinguishes a restart from writer work."""

        state = _read_update_state(self.state_root)
        pending = _validate_pending(state.get("pending"))
        return pending is not None and pending["stage"] == _PENDING_MAY_HAVE_RUN

    def _reconcile_boot_under_updater_lock(
        self,
        *,
        cycle_wait_seconds: float,
        deadline_monotonic: float,
    ) -> None:
        """Reconcile one ordinary service start while exclusively locked."""

        state = _read_update_state(self.state_root)
        selected = state.get("selected_channel")
        if selected not in {"canary", "stable"}:
            raise UpdateRefused("validator host has no selected release channel")
        # Persist a safely inferred v2 channel and conservative pending stage.
        _write_update_state(self.state_root, state)
        pending = _validate_pending(state.get("pending"))
        if pending is not None:
            current = _current_target(self.install_root)
            if current not in {
                pending["previous_current"],
                pending["target_current"],
            }:
                raise UpdateRefused(
                    "pending activation contradicts the current release"
                )
            wait_seconds = min(
                float(cycle_wait_seconds),
                _remaining_seconds(deadline_monotonic, label="boot cycle lock wait"),
            )
            with self._cycle_locked(wait_seconds=wait_seconds):
                if pending["stage"] == _PENDING_PREPARED:
                    if current == pending["target_current"]:
                        previous = pending["previous_current"]
                        if previous is None:
                            _remove_current_symlink(
                                self.install_root,
                                expected_target=pending["target_current"],
                            )
                        else:
                            _atomic_current_symlink(self.install_root, previous)
                    state = self._clear_pending(state)
                elif current == pending["target_current"]:
                    # Once restart was durably authorized, the target might have
                    # run. Never roll it back during boot; authorize that exact
                    # signed record so a later higher sequence can rescue it.
                    state = self._commit_pending(state)
                else:
                    state = self._clear_pending(state)
        self._require_committed_current(state, deadline_monotonic=deadline_monotonic)

    def reconcile_boot(
        self,
        *,
        cycle_wait_seconds: float = DEFAULT_CYCLE_WAIT_SECONDS,
        operation_timeout_seconds: float = DEFAULT_OPERATION_TIMEOUT_SECONDS,
    ) -> str:
        """Gate a writer start, reconciling state unless its updater owns the locks."""

        deadline = _operation_deadline(operation_timeout_seconds)
        _require_root_owned_directory(
            self.install_root, expected_uid=self.expected_uid, required_mode=0o755
        )
        _require_root_owned_directory(
            self.state_root, expected_uid=self.expected_uid, required_mode=0o700
        )
        if (
            isinstance(cycle_wait_seconds, bool)
            or not isinstance(cycle_wait_seconds, (int, float))
            or not 0 <= float(cycle_wait_seconds) <= 3600
        ):
            raise UpdateRefused("cycle lock wait is invalid")
        wait_deadline = deadline
        while True:
            with self._updater_lock_status() as acquired:
                if acquired:
                    self._reconcile_boot_under_updater_lock(
                        cycle_wait_seconds=cycle_wait_seconds,
                        deadline_monotonic=deadline,
                    )
                    return "RECONCILED"
                if (
                    self._cycle_lock_is_held_elsewhere()
                    and self._has_restart_authorized_pending()
                ):
                    try:
                        self._require_inflight_start_authorized(
                            deadline_monotonic=deadline
                        )
                    except _NestedAuthorizationLost:
                        # The authorizing updater can exit between the lock
                        # observations above and the exact read-only checks.
                        # Retry within the same deadline so this gate either
                        # acquires updater.lock and reconciles normally or
                        # observes a new exact nested authorization.
                        pass
                    else:
                        return "START_AUTHORIZED"
            # An updater before its cycle lock is not yet a nested systemd
            # restart. Keep watching both locks: if it transitions into its
            # restart boundary, authorize only the exact durable target; if it
            # releases first, acquire the updater lock and reconcile normally.
            if time.monotonic() >= wait_deadline:
                raise UpdateRefused(
                    "another local updater did not finish before timeout"
                )
            time.sleep(min(0.1, max(0.0, wait_deadline - time.monotonic())))

    def _update_release(
        self,
        *,
        metadata_url: str,
        channel: str,
        public_key: Ed25519PublicKey,
        pause_file: Path,
        minimum_sequence: int,
        cycle_wait_seconds: float,
        operation_timeout_seconds: float,
        bootstrap_owner: tuple[int, int] | None,
        first_install_metadata_sha256: str | None,
    ) -> str:
        deadline = _operation_deadline(operation_timeout_seconds)
        if channel not in {"canary", "stable"}:
            raise UpdateRefused("release channel is invalid")
        bound_metadata_sha256: str | None = None
        if bootstrap_owner is not None:
            if first_install_metadata_sha256 is None:
                raise UpdateRefused(
                    "first-install bootstrap requires the exact stable metadata "
                    "digest bound by the signed bootstrap"
                )
            bound_metadata_sha256 = _hex_digest(
                first_install_metadata_sha256,
                label="first-install stable metadata digest",
            )
        elif first_install_metadata_sha256 is not None:
            raise UpdateRefused(
                "the first-install metadata digest applies only to the bootstrap"
            )
        if (
            isinstance(minimum_sequence, bool)
            or not isinstance(minimum_sequence, int)
            or minimum_sequence < 1
        ):
            raise UpdateRefused("trusted minimum release sequence is invalid")
        _root_owned_directory(
            self.install_root, expected_uid=self.expected_uid, required_mode=0o755
        )
        _root_owned_directory(
            self.state_root, expected_uid=self.expected_uid, required_mode=0o700
        )
        with self._updater_locked():
            state = _read_update_state(self.state_root)
            state = _bind_selected_channel(state, channel=channel)
            # This persists a safely inferred legacy v2 channel before any
            # activation and makes a host's channel choice immutable.
            _write_update_state(self.state_root, state)
            allow_first_install = bootstrap_owner is not None
            if bootstrap_owner is not None:
                pending = _validate_pending(state.get("pending"))
                if state["channels"]:
                    raise UpdateRefused(
                        "first-install bootstrap requires empty channel state"
                    )
                if pending is not None and pending["previous_current"] is not None:
                    raise UpdateRefused(
                        "first-install bootstrap found a non-bootstrap activation"
                    )
                if pending is None and _current_target(self.install_root) is not None:
                    raise UpdateRefused(
                        "first-install bootstrap requires no current release"
                    )
                self._prepare_bootstrap_journal(
                    validator_uid=bootstrap_owner[0],
                    validator_gid=bootstrap_owner[1],
                )
            state, rescue_pending = self._reconcile_pending(
                state,
                cycle_wait_seconds=cycle_wait_seconds,
                allow_first_install=allow_first_install,
                deadline_monotonic=deadline,
            )
            if pause_file.exists():
                if rescue_pending is not None:
                    raise UpdateRefused(
                        "pending activation remains unresolved while updates are paused"
                    )
                return "PAUSED"
            if not allow_first_install and _current_target(self.install_root) is None:
                raise UpdateRefused(
                    "automatic update requires an existing current release; "
                    "run the first-install bootstrap command"
                )
            metadata = self._fetch_bytes(
                _https_url(metadata_url, label="metadata URL"),
                MAX_METADATA_BYTES,
                deadline_monotonic=deadline,
            )
            release = parse_release_metadata(
                metadata, channel=channel, public_key=public_key
            )
            if release.sequence < minimum_sequence:
                raise UpdateRefused("release is below the trusted bootstrap sequence")
            if (
                bound_metadata_sha256 is not None
                and not state["channels"]
                and release.sequence == minimum_sequence
                and release.metadata_sha256 != bound_metadata_sha256
            ):
                # No stable record is committed yet, so the record bound by the
                # signed bootstrap is the anchor for the monotonic contract. A
                # different record at the bound sequence is equivocation, the
                # same refusal a committed host gives at its committed sequence.
                raise UpdateRefused(
                    "first stable release metadata equivocates with the record "
                    "bound by the signed bootstrap"
                )
            enforce_monotonic_release(state, release)
            _write_verified_metadata(self.state_root, metadata)
            target = _release_target(release.archive_sha256)
            if rescue_pending is not None:
                pending_record = rescue_pending["record"]
                if release.sequence <= pending_record["sequence"]:
                    raise UpdateRefused(
                        "crash-uncertain activation requires a strictly higher "
                        "signed release sequence"
                    )
                if target == _current_target(self.install_root):
                    raise UpdateRefused(
                        "crash-uncertain activation requires a different release archive"
                    )
            existing = state["channels"].get(channel)
            current = _current_target(self.install_root)
            if rescue_pending is None and current == target:
                release_dir = self.install_root / target
                _require_owned_release_tree(
                    release_dir,
                    expected_uid=self.expected_uid,
                    deadline_monotonic=deadline,
                )
                if (
                    release_tree_sha256(release_dir, deadline_monotonic=deadline)
                    != release.tree_sha256
                ):
                    raise UpdateRefused("current release tree is not the signed tree")
                executable = release_dir / release.entrypoint
                if (
                    not executable.is_file()
                    or executable.is_symlink()
                    or not os.access(executable, os.X_OK)
                ):
                    raise UpdateRefused("current release entrypoint is not executable")
                if existing == self._record(release):
                    return "CURRENT"
                channels = dict(state["channels"])
                channels[channel] = self._record(release)
                advanced = {
                    "schema": UPDATER_STATE_SCHEMA,
                    "selected_channel": channel,
                    "channels": channels,
                    "pending": None,
                }
                _write_update_state(self.state_root, advanced)
                return "ADVANCED"
            archive = self._fetch_bytes(
                release.archive_url,
                MAX_ARCHIVE_BYTES,
                deadline_monotonic=deadline,
            )
            protected_targets = {item for item in (current,) if item is not None}
            if rescue_pending is not None:
                protected_targets.update(
                    item
                    for item in (
                        rescue_pending["previous_current"],
                        rescue_pending["target_current"],
                    )
                    if item is not None
                )
            self._install_release(
                release,
                archive,
                protected_targets=protected_targets,
                deadline_monotonic=deadline,
            )
            wait_seconds = min(
                float(cycle_wait_seconds),
                _remaining_seconds(deadline, label="cycle lock wait"),
            )
            with self._cycle_locked(wait_seconds=wait_seconds):
                state = _read_update_state(self.state_root)
                state = _bind_selected_channel(state, channel=channel)
                observed_pending = _validate_pending(state.get("pending"))
                if rescue_pending is None:
                    if observed_pending is not None:
                        raise UpdateRefused("another activation became pending")
                elif observed_pending != rescue_pending:
                    raise UpdateRefused(
                        "crash-uncertain activation changed before rescue"
                    )
                elif release.sequence <= observed_pending["record"]["sequence"]:
                    raise UpdateRefused(
                        "rescue release is not newer than the pending activation"
                    )
                enforce_monotonic_release(state, release)
                if pause_file.exists():
                    if rescue_pending is not None:
                        raise UpdateRefused(
                            "pending activation remains unresolved while updates are paused"
                        )
                    return "PAUSED"
                self._require_idle_journal()
                if rescue_pending is not None:
                    # The crash-uncertain target might already have run. Once a
                    # higher release supersedes that pending activation, retain
                    # its exact signed record as the only truthful rollback
                    # authority. If the rescue fails and this target becomes
                    # ready, clearing the rescue pending state must leave the
                    # current symlink backed by a committed channel record.
                    state = self._commit_pending(state)
                previous = _current_target(self.install_root)
                if previous is None and not allow_first_install:
                    raise UpdateRefused(
                        "automatic update requires an existing current release"
                    )
                pending = {
                    "channel": release.channel,
                    "record": self._record(release),
                    "previous_current": previous,
                    "target_current": target,
                    "stage": _PENDING_PREPARED,
                }
                pending_state = dict(state)
                pending_state["pending"] = pending
                _write_update_state(self.state_root, pending_state)
                if previous != target:
                    _atomic_current_symlink(self.install_root, target)
                authorized_state = dict(pending_state)
                authorized_state["pending"] = _pending_at_stage(
                    pending, stage=_PENDING_MAY_HAVE_RUN
                )
                _write_update_state(self.state_root, authorized_state)
                self._restart_pending_or_rollback(
                    authorized_state,
                    allow_first_install=allow_first_install,
                    rollback_on_failure=True,
                    deadline_monotonic=deadline,
                )
            return "ACTIVATED"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Install one locally verified Cathedral validator release"
    )
    parser.add_argument("--channel", choices=("canary", "stable"))
    parser.add_argument("--metadata-url")
    parser.add_argument("--public-key", type=Path)
    parser.add_argument(
        "--identity-file",
        type=Path,
        default=DEFAULT_IDENTITY_FILE,
    )
    parser.add_argument("--minimum-sequence", type=int)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--bootstrap-first-install",
        action="store_true",
        help="create the first idle journal and activate only on a clean host",
    )
    mode.add_argument(
        "--reconcile-boot",
        action="store_true",
        help="gate validator startup and reconcile durable activation state",
    )
    parser.add_argument(
        "--first-install-metadata-sha256",
        help=(
            "SHA-256 of the signed stable record at --minimum-sequence that the "
            "signed bootstrap was built from; required with and only valid for "
            "--bootstrap-first-install"
        ),
    )
    parser.add_argument(
        "--cycle-wait-seconds",
        type=float,
        default=DEFAULT_CYCLE_WAIT_SECONDS,
    )
    parser.add_argument(
        "--operation-timeout-seconds",
        type=float,
        default=DEFAULT_OPERATION_TIMEOUT_SECONDS,
    )
    parser.add_argument(
        "--install-root", type=Path, default=Path("/opt/cathedral-validator")
    )
    parser.add_argument(
        "--state-root", type=Path, default=Path("/var/lib/cathedral-validator-update")
    )
    parser.add_argument(
        "--pause-file", type=Path, default=Path("/etc/cathedral-validator/update.pause")
    )
    parser.add_argument(
        "--container-service-control",
        type=Path,
        help=(
            "Unix socket owned by the container supervisor. When set, restart "
            "and stop go through service_restarter instead of systemctl."
        ),
    )
    options = parser.parse_args(argv)
    if os.geteuid() != 0:
        parser.error("the updater must run as root")
    try:
        expected_hotkey = load_expected_hotkey_identity(options.identity_file)
        service_restarter = None
        if options.container_service_control is not None:
            service_restarter = container_service_restarter(
                options.container_service_control
            )
        updater = SignedReleaseUpdater(
            install_root=options.install_root,
            state_root=options.state_root,
            expected_hotkey=expected_hotkey,
            service_restarter=service_restarter,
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
            status = updater.reconcile_boot(
                cycle_wait_seconds=options.cycle_wait_seconds,
                operation_timeout_seconds=options.operation_timeout_seconds,
            )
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
        key = load_pinned_public_key(options.public_key)
        arguments = {
            "metadata_url": options.metadata_url,
            "channel": options.channel,
            "public_key": key,
            "pause_file": options.pause_file,
            "minimum_sequence": options.minimum_sequence,
            "cycle_wait_seconds": options.cycle_wait_seconds,
            "operation_timeout_seconds": options.operation_timeout_seconds,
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


__all__ = [
    "FIXED_VALIDATOR_SERVICE_COMMANDS",
    "MAX_ARCHIVE_BYTES",
    "METADATA_SCHEMA",
    "SYSTEMCTL",
    "VALIDATOR_SERVICE",
    "Release",
    "SignedReleaseUpdater",
    "UpdateRefused",
    "container_service_restarter",
    "enforce_monotonic_release",
    "extract_release_archive",
    "parse_release_metadata",
    "release_tree_sha256",
    "require_fixed_validator_service_command",
    "require_idle_direct_writer_journal",
    "direct_writer_journal_path",
    "load_expected_hotkey_identity",
]


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
