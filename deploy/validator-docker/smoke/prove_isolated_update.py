#!/usr/bin/python3.12
"""Prove a real signed update inside the image with the updater as its own user.

Runs as root inside the image, offline. It drives the image's own PID1 code
(prepare, the updater spawn, the control socket and the validator start) and
swaps in only two things: the baked bootstrap values (a throwaway signing key
and a local feed) and the updater entry (probe_update_child.py, which serves
the feed from local files and then calls the image's container_update.main).

Phases:
  first    empty volume: first install of 1.0.0, then an update to 1.0.1,
           then boot reconciliation.
  upgrade  a volume whose release and state trees are root-owned, as an
           older image left them: reconcile at start, then an update to
           1.0.2.

After every validator start the probe checks the validator user can read its
hotkey copy, and every updater run records that it ran as cathedral-updater
with no capabilities and could read neither hotkey path.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import io
import json
import os
import pwd
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import ModuleType

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cathedral_thin.independent_runtime.preview_io import canonical_document_bytes
from cathedral_thin.independent_runtime.updater import (
    METADATA_SCHEMA,
    parse_release_metadata,
    release_tree_sha256,
)

SUPERVISOR = Path("/usr/local/sbin/cathedral-validator-supervisor")
CHILD = Path("/usr/local/lib/cathedral-container/probe_update_child.py")
FEED = Path("/tmp/cathedral-probe-feed")
KEY_DIR = Path("/tmp/cathedral-probe-key")
VOLUME = Path("/var/lib/cathedral")
VALIDATOR_HOME = Path("/var/lib/cathedral-validator")
HOTKEY_COPY = Path("/run/cathedral-validator-wallet/validator/hotkeys/default")
HOTKEY_SOURCE = Path("/run/secrets/hotkey")
METADATA_URL = "https://releases.example/stable.json"
ARCHIVE_URL = "https://releases.example/validator.tar.gz"
SETPRIV = "/usr/bin/setpriv"


def _fail(message: str) -> None:
    raise SystemExit(f"CATHEDRAL_VALIDATOR_SMOKE_ISOLATED_UPDATE_FAILED: {message}")


def _load_supervisor() -> ModuleType:
    name = "cathedral_probe_supervisor"
    loader = SourceFileLoader(name, str(SUPERVISOR))
    spec = importlib.util.spec_from_file_location(name, SUPERVISOR, loader=loader)
    if spec is None or spec.loader is None:
        _fail("cannot load the image supervisor")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _archive(version: str) -> bytes:
    # The release's validator records who it runs as and whether it can read
    # its hotkey copy, then waits to be stopped like a real writer.
    program = (
        "#!/bin/sh\n"
        f'out="$HOME/probe-validator-{version}.json"\n'
        f"if cat {HOTKEY_COPY} >/dev/null 2>&1; then r=true; else r=false; fi\n"
        f'printf \'{{"version":"{version}","uid":%s,"hotkey_readable":%s}}\\n\' '
        '"$(id -u)" "$r" >"$out"\n'
        f'echo "CATHEDRAL_VALIDATOR_PROBE_RUN version={version} uid=$(id -u)"\n'
        "exec sleep 600\n"
    ).encode("ascii")
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz") as bundle:
        info = tarfile.TarInfo("bin/cathedral-validator")
        info.mode = 0o755
        info.size = len(program)
        bundle.addfile(info, io.BytesIO(program))
        readme = f"probe release {version}\n".encode("ascii")
        info = tarfile.TarInfo("README")
        info.mode = 0o644
        info.size = len(readme)
        bundle.addfile(info, io.BytesIO(readme))
    return output.getvalue()


def _tree_digest(archive: bytes) -> str:
    with tempfile.TemporaryDirectory(prefix="cathedral-probe-tree-") as raw:
        root = Path(raw)
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
            bundle.extractall(root, filter="data")
        return release_tree_sha256(root)


def _sign(private: Ed25519PrivateKey, signed: dict[str, object]) -> bytes:
    signature = private.sign(canonical_document_bytes(signed))
    return canonical_document_bytes(
        {"signed": signed, "signature": base64.b64encode(signature).decode("ascii")}
    )


def _stable_metadata(
    private: Ed25519PrivateKey, *, sequence: int, archive: bytes, version: str
) -> bytes:
    now = int(time.time())
    release: dict[str, object] = {
        "version": version,
        "archive_url": ARCHIVE_URL,
        "archive_sha256": hashlib.sha256(archive).hexdigest(),
        "tree_sha256": _tree_digest(archive),
        "entrypoint": "bin/cathedral-validator",
    }
    canary_raw = _sign(
        private,
        {
            "schema": METADATA_SCHEMA,
            "channel": "canary",
            "sequence": sequence,
            "issued_unix": now,
            "expires_unix": now + 3600,
            "release": dict(release),
        },
    )
    canary = parse_release_metadata(
        canary_raw, channel="canary", public_key=private.public_key(), now_unix=now
    )
    release["promoted_canary"] = {
        "sequence": canary.sequence,
        "signed_sha256": canary.signed_sha256,
        "metadata_sha256": canary.metadata_sha256,
        "archive_sha256": canary.archive_sha256,
    }
    return _sign(
        private,
        {
            "schema": METADATA_SCHEMA,
            "channel": "stable",
            "sequence": sequence,
            "issued_unix": now,
            "expires_unix": now + 3600,
            "release": release,
        },
    )


def _publish(metadata: bytes, archive: bytes) -> None:
    FEED.mkdir(mode=0o755, exist_ok=True)
    os.chmod(FEED, 0o755)
    for name, body in (("metadata.json", metadata), ("archive.tar.gz", archive)):
        path = FEED / name
        path.write_bytes(body)
        os.chmod(path, 0o644)


def _key_file(private: Ed25519PrivateKey) -> Path:
    KEY_DIR.mkdir(mode=0o755, exist_ok=True)
    path = KEY_DIR / "runtime-release-public-key.pem"
    path.write_bytes(
        private.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    os.chmod(path, 0o644)
    return path


def _wait_for(path: Path, seconds: float) -> dict[str, object]:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if path.is_file():
            try:
                return json.loads(path.read_text(encoding="ascii"))
            except (OSError, ValueError):
                pass
        time.sleep(0.2)
    _fail(f"{path.name} did not appear")
    raise AssertionError


def _check_validator(version: str, validator_uid: int) -> None:
    record = _wait_for(VALIDATOR_HOME / f"probe-validator-{version}.json", 60)
    if record != {"version": version, "uid": validator_uid, "hotkey_readable": True}:
        _fail(f"validator {version} record is wrong: {record}")
    current = (VOLUME / "releases" / "current").resolve()
    tree = current / "README"
    if tree.read_text(encoding="ascii") != f"probe release {version}\n":
        _fail(f"current release is not {version}")
    print(
        f"CATHEDRAL_VALIDATOR_SMOKE_ISOLATED_UPDATE validator={version} "
        f"uid={validator_uid} hotkey_readable=true",
        flush=True,
    )


def _check_updater_runs(expected_runs: int, updater_uid: int) -> None:
    records = sorted((VOLUME / "update").glob("probe-child-*.json"))
    if len(records) < expected_runs:
        _fail(f"expected {expected_runs} updater runs, found {len(records)}")
    for path in records:
        record = json.loads(path.read_text(encoding="ascii"))
        wanted = {
            "euid": updater_uid,
            "cap_eff": 0,
            "secrets_hotkey_readable": False,
            "validator_hotkey_readable": False,
            "exit": 0,
        }
        got = {key: record.get(key) for key in wanted}
        if got != wanted:
            _fail(f"updater run {path.name} is wrong: {record}")


def _check_owners(updater_uid: int) -> None:
    for root in (VOLUME / "releases", VOLUME / "update"):
        for dirpath, dirnames, filenames in os.walk(root):
            for name in (".", *dirnames, *filenames):
                path = Path(dirpath) / name
                if path.lstat().st_uid != updater_uid:
                    _fail(f"{path} is not owned by cathedral-updater")
    for path in (
        Path("/etc/cathedral-validator/runtime-release-public-key.pem"),
        Path("/etc/cathedral-validator/identity.env"),
    ):
        if path.lstat().st_uid != 0:
            _fail(f"{path} must stay root-owned")
    sock = Path("/run/cathedral/service.sock").lstat()
    if sock.st_uid != updater_uid or stat.S_IMODE(sock.st_mode) != 0o600:
        _fail("control socket must be 0600 cathedral-updater")
    if os.path.ismount(HOTKEY_SOURCE.parent):
        _fail("this probe expects the documented single-file hotkey mount")
    if stat.S_IMODE(HOTKEY_SOURCE.parent.lstat().st_mode) != 0o700:
        _fail("/run/secrets must be 0700 root")


def _read_as(uid: int, gid: int, path: Path) -> bool:
    command = [
        SETPRIV,
        f"--reuid={uid}",
        f"--regid={gid}",
        "--clear-groups",
        "--inh-caps=-all",
        "--ambient-caps=-all",
        "--bounding-set=-all",
        "--",
        "/bin/cat",
        str(path),
    ]
    return (
        subprocess.run(
            command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ).returncode
        == 0
    )


def _check_direct_reads(
    validator: pwd.struct_passwd, updater: pwd.struct_passwd
) -> None:
    if not _read_as(validator.pw_uid, validator.pw_gid, HOTKEY_COPY):
        _fail("cathedral-validator cannot read its hotkey copy")
    for path in (HOTKEY_COPY, HOTKEY_SOURCE):
        if _read_as(updater.pw_uid, updater.pw_gid, path):
            _fail(f"cathedral-updater can read {path}")
    print(
        "CATHEDRAL_VALIDATOR_SMOKE_ISOLATED_UPDATE hotkey validator=readable "
        "updater=refused",
        flush=True,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", choices=("first", "upgrade"), required=True)
    options = parser.parse_args(argv)
    if os.geteuid() != 0:
        _fail("the probe must run as root, like PID1")
    expected = os.environ["CATHEDRAL_VALIDATOR_EXPECTED_HOTKEY"]
    validator = pwd.getpwnam("cathedral-validator")
    updater = pwd.getpwnam("cathedral-updater")
    supervisor = _load_supervisor()
    # One throwaway signing key for both phases, kept on the probe volume
    # (root-only) so the upgrade phase signs with the key the first pinned.
    signing_key = VOLUME / "probe-signing-key.pem"
    if options.phase == "first":
        private = Ed25519PrivateKey.generate()
        signing_key.write_bytes(
            private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        os.chmod(signing_key, 0o600)
    else:
        loaded = serialization.load_pem_private_key(
            signing_key.read_bytes(), password=None
        )
        if not isinstance(loaded, Ed25519PrivateKey):
            _fail("probe signing key is not Ed25519")
        private = loaded
    key_path = _key_file(private)

    if options.phase == "first":
        first_version, first_sequence = "1.0.0", 1
        next_version, next_sequence = "1.0.1", 2
    else:
        first_version, first_sequence = None, None
        next_version, next_sequence = "1.0.2", 3
        # The previous phase left this volume; make it look like an older
        # image did (root-owned trees) before the new PID1 starts.
        for root in (VOLUME / "releases", VOLUME / "update"):
            for dirpath, dirnames, filenames in os.walk(root):
                for name in (".", *dirnames, *filenames):
                    os.lchown(Path(dirpath) / name, 0, 0)
        for stale in (
            *(VOLUME / "update").glob("probe-child-*.json"),
            *VALIDATOR_HOME.glob("probe-validator-*.json"),
        ):
            stale.unlink()

    first_sha = "0" * 64
    if first_version is not None:
        archive = _archive(first_version)
        metadata = _stable_metadata(
            private, sequence=first_sequence, archive=archive, version=first_version
        )
        _publish(metadata, archive)
        first_sha = hashlib.sha256(metadata).hexdigest()

    baked = {
        "expires_unix": int(time.time()) + 3600,
        "stable_metadata_url": METADATA_URL,
        "stable_minimum_sequence": 1,
        "stable_metadata_sha256": first_sha,
        "runtime_release_key": str(key_path),
    }
    supervisor.load_image_bootstrap = lambda _path=None: dict(baked)
    supervisor.CONTAINER_UPDATE = CHILD
    instance = supervisor.Supervisor(expected_hotkey=expected, interval_seconds="1500")
    runs = 0
    try:
        # Real PID1 start: hotkey copy, tree hand-over, socket, updater run as
        # cathedral-updater (first install or reconcile), then the validator.
        instance.prepare()
        runs += 1
        instance.start_validator()
        _check_validator(first_version or "1.0.1", validator.pw_uid)
        _check_direct_reads(validator, updater)

        # A new version appears on the feed; the scheduled update applies it
        # and restarts the validator through the control socket.
        archive = _archive(next_version)
        _publish(
            _stable_metadata(
                private, sequence=next_sequence, archive=archive, version=next_version
            ),
            archive,
        )
        instance._run_updater(first_install=False, reconcile=False)
        runs += 1
        _check_validator(next_version, validator.pw_uid)

        instance._run_updater(first_install=False, reconcile=True)
        runs += 1
        _check_updater_runs(runs, updater.pw_uid)
        _check_owners(updater.pw_uid)
        _check_direct_reads(validator, updater)
    finally:
        instance.shutdown()
        if instance.control is not None:
            instance.control.close()
    print(
        f"CATHEDRAL_VALIDATOR_SMOKE_ISOLATED_UPDATE_OK phase={options.phase} "
        f"version={next_version} updater_runs={runs}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
