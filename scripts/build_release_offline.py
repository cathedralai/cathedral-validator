#!/usr/bin/env python3
"""Build the validator PEX from public files when the contract source is unreachable.

The normal build clones the pinned `cathedral` contract with git. When that
repository cannot be read, the clone fails before any check runs. This script
makes the same PEX without the clone and without any credential:

- the contract comes from a validator release that this repository has already
  published. That release was built from the exact pinned commit. It is accepted
  only by the SHA-256 digests below.
- every other package is the wheel named in the committed runtime lock. It is
  accepted only by the digest in that lock.
- the project itself is built from a clean export of the commit that is checked
  out. Uncommitted changes are not in the build.

The contract commit, the lock and the release checks do not change, and nothing
here can take a different contract. If the pinned commit or the lock moves, the
script refuses, because the published release no longer matches it.

`--prove` rebuilds the published release from its own source revision. It
succeeds only if every byte is equal to the published PEX.

Run it on CPython 3.12, x86_64 Linux, with the tools from
requirements/release-build-cpython312-ubuntu2404-x86_64.lock installed:

    python scripts/build_release_offline.py --files /tmp/release-files --prove
    python scripts/build_release_offline.py --files /tmp/release-files \\
        --output /tmp/cathedral-validator.pex

Missing files are downloaded into --files and checked. With --offline, nothing
is downloaded. The output is a build, not a release: it still needs every check
in .github/workflows/release-candidate.yml, and it is not signed.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
LOCK = "requirements/validator-release-cpython312-linux-x86_64.pex.lock"
CONTRACT_REQUIREMENT = (
    "cathedral @ git+https://github.com/cathedralai/cathedral-sandbox.git"
    "@de8a061e1641b8e65fc4b1c5f27ff0ae4066e502"
)
CONTRACT_WHEEL = "cathedral-0.0.0-py3-none-any.whl"

# The published release that holds the pinned contract, and what it must contain.
RELEASE_SHA256 = "86226341a2109fb397fac1c58ee9ea339053842bf17a3e32561aa6ff17d53538"
RELEASE_PEX_SHA256 = "e3f22b1d2615f61300779eacd8a46b593145484bac2f80eb84f7658068f133bb"
RELEASE_FILE = f"cathedral-validator-{RELEASE_SHA256}.tar.gz"
RELEASE_URL = (
    "https://github.com/cathedralai/cathedral-validator/releases/download/"
    f"validator-{RELEASE_SHA256}/{RELEASE_FILE}"
)
# `pex-tools repository extract` writes this wheel file out of that PEX.
CONTRACT_WHEEL_SHA256 = (
    "ac1a7a267d728586d801e984f345bb653f4b66e07186e4f0b3c033550569b01f"
)
# The release job builds its project wheel here, and the PEX records the path.
PROJECT_WHEEL_DIR = Path("/tmp/project-wheel-one")
ENTRY_POINT = "cathedral_thin.independent_runtime.direct_validator:main"


class BuildRefused(Exception):
    """An input or the result is not exactly what was pinned."""


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _checked(raw: bytes, expected: str, name: str) -> bytes:
    if _sha256(raw) != expected:
        raise BuildRefused(f"{name} does not match its pinned SHA-256")
    return raw


def obtain(files: Path, name: str, url: str, sha256: str, *, offline: bool) -> Path:
    """Return a file with exactly this digest, downloading it only if it is missing."""
    path = files / name
    if path.parent != files or path.is_symlink():
        raise BuildRefused(f"{name} is not a plain file name")
    if path.exists():
        _checked(path.read_bytes(), sha256, name)
        return path
    if offline:
        raise BuildRefused(f"{name} is missing and --offline was given")
    if not url.startswith("https://"):
        raise BuildRefused(f"{name} has no https address")
    with urllib.request.urlopen(url, timeout=120) as response:
        raw = _checked(response.read(), sha256, name)
    path.write_bytes(raw)
    return path


def check_checkout(source: Path) -> None:
    """Refuse unless this checkout pins the contract that the release holds."""
    project = tomllib.loads((source / "pyproject.toml").read_text(encoding="utf-8"))
    extra = project["project"]["optional-dependencies"]["snp-production"]
    if CONTRACT_REQUIREMENT not in extra:
        raise BuildRefused("the checkout pins a different contract")


def read_release(archive: bytes, runtime_lock: bytes) -> tuple[bytes, dict[str, Any]]:
    """Return the PEX and the record of the published release."""
    _checked(archive, RELEASE_SHA256, RELEASE_FILE)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
        members = {member.name: member for member in bundle.getmembers()}

        def read(name: str) -> bytes:
            handle = bundle.extractfile(members[name]) if name in members else None
            if handle is None:
                raise BuildRefused(f"the release has no {name}")
            return handle.read()

        record = json.loads(read("RELEASE.json"))
        pex = _checked(
            read("bin/cathedral-validator"), RELEASE_PEX_SHA256, "the release PEX"
        )
    if record["runtime_lock_sha256"] != _sha256(runtime_lock):
        raise BuildRefused("the runtime lock changed since that release")
    if CONTRACT_REQUIREMENT not in pex_info(pex)["requirements"]:
        raise BuildRefused("the release was built from a different contract")
    return pex, record


def pex_info(pex: bytes) -> dict[str, Any]:
    with zipfile.ZipFile(io.BytesIO(pex)) as bundle:
        return json.loads(bundle.read("PEX-INFO"))


def third_party(distributions: Mapping[str, str], project: str) -> dict[str, str]:
    """Every distribution of a PEX except the project, which changes per build."""
    return {name: digest for name, digest in distributions.items() if name != project}


def locked_wheels(
    runtime_lock: bytes, names: Sequence[str]
) -> dict[str, tuple[str, str]]:
    """Map each wheel name to the address and digest in the committed lock."""
    known: dict[str, tuple[str, str]] = {}
    for resolve in json.loads(runtime_lock)["locked_resolves"]:
        for requirement in resolve["locked_requirements"]:
            for artifact in requirement["artifacts"]:
                path = urllib.parse.urlsplit(artifact["url"]).path
                name = urllib.parse.unquote(path.rsplit("/", 1)[-1])
                if name.endswith(".whl") and artifact["algorithm"] == "sha256":
                    known[name] = (artifact["url"], artifact["hash"])
    missing = sorted(set(names) - set(known))
    if missing:
        raise BuildRefused(f"not in the runtime lock: {', '.join(missing)}")
    return {name: known[name] for name in names}


def _run(command: Sequence[str | Path], home: Path, source: Path) -> None:
    """Run a build tool with its own cache, no package index and no git access."""
    environment = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "PEX_ROOT": str(home / "pex"),
        "PIP_NO_INDEX": "1",
        "SOURCE_DATE_EPOCH": "0",
        "GIT_ALLOW_PROTOCOL": "none",
        "GIT_TERMINAL_PROMPT": "0",
    }
    done = subprocess.run(
        [str(part) for part in command],
        cwd=source,
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )
    if done.returncode != 0:
        detail = (done.stderr.strip() or done.stdout.strip())[-2000:]
        raise BuildRefused(f"{command[2]} failed: {detail}")


def build(source: Path, files: Path, output: Path, *, offline: bool) -> str:
    """Build the PEX for one source tree, check it, and return its SHA-256."""
    check_checkout(source)
    runtime_lock = (source / LOCK).read_bytes()
    release = obtain(files, RELEASE_FILE, RELEASE_URL, RELEASE_SHA256, offline=offline)
    release_pex, record = read_release(release.read_bytes(), runtime_lock)
    expected = third_party(record["pex_distributions"], record["project_distribution"])
    wheels = locked_wheels(
        runtime_lock, [name for name in expected if name != CONTRACT_WHEEL]
    )
    with ThreadPoolExecutor(8) as pool:
        locked = list(
            pool.map(
                lambda item: obtain(files, item[0], *item[1], offline=offline),
                wheels.items(),
            )
        )

    if PROJECT_WHEEL_DIR.exists():
        raise BuildRefused(f"{PROJECT_WHEEL_DIR} already exists; remove it first")
    with tempfile.TemporaryDirectory(prefix="cathedral-offline-build-") as temporary:
        work = Path(temporary)
        try:
            old = work / "release.pex"
            old.write_bytes(release_pex)
            extract = [sys.executable, "-m", "pex.tools", old, "repository", "extract"]
            _run([*extract, "-f", work / "extracted"], work / "one", source)
            contract = work / "extracted" / CONTRACT_WHEEL
            _checked(contract.read_bytes(), CONTRACT_WHEEL_SHA256, CONTRACT_WHEEL)

            pip_wheel = [sys.executable, "-m", "pip", "wheel", "--no-cache-dir"]
            pip_wheel += ["--no-build-isolation", "--no-deps", source]
            _run([*pip_wheel, "--wheel-dir", PROJECT_WHEEL_DIR], work / "two", source)
            (project,) = PROJECT_WHEEL_DIR.glob("*.whl")

            resolved = work / "resolved"
            resolved.mkdir()
            for wheel in (*locked, contract, project):
                shutil.copyfile(wheel, resolved / wheel.name)
            built = work / "built.pex"
            command = [sys.executable, "-m", "pex", CONTRACT_REQUIREMENT]
            command += [f"cathedral-scaffold[snp-production] @ file://{project}"]
            command += ["--pre-resolved-dists", resolved, "--python", sys.executable]
            command += ["--interpreter-constraint", "CPython==3.12.*"]
            command += ["--entry-point", ENTRY_POINT, "--validate-entry-point"]
            command += ["--inherit-path=false", "--no-compile", "--strip-pex-env"]
            command += ["--python-shebang", "/usr/bin/python3.12"]
            _run([*command, "--output-file", built], work / "three", source)
            raw = built.read_bytes()
            check_result(raw, expected, project.name)
        finally:
            shutil.rmtree(PROJECT_WHEEL_DIR, ignore_errors=True)
        output.write_bytes(raw)
        output.chmod(0o555)
    return _sha256(raw)


def check_result(pex: bytes, expected: Mapping[str, str], project: str) -> None:
    """Refuse a PEX whose packages are not exactly those of the published release."""
    info = pex_info(pex)
    if CONTRACT_REQUIREMENT not in info["requirements"]:
        raise BuildRefused("the built PEX does not name the pinned contract")
    if project not in info["distributions"]:
        raise BuildRefused("the built PEX does not hold the project")
    if third_party(info["distributions"], project) != dict(expected):
        raise BuildRefused("the built PEX holds other packages than the release")


def build_commit(revision: str, files: Path, output: Path, *, offline: bool) -> str:
    """Build one commit from a clean export, so that the checkout stays untouched."""
    with tempfile.TemporaryDirectory(prefix="cathedral-offline-source-") as temporary:
        archived = subprocess.run(
            ["git", "-C", str(ROOT), "archive", "--format=tar", revision],
            capture_output=True,
            check=False,
        )
        if archived.returncode != 0:
            raise BuildRefused(f"commit {revision} is not in this clone; fetch it")
        with tarfile.open(fileobj=io.BytesIO(archived.stdout)) as bundle:
            bundle.extractall(temporary, filter="data")
        return build(Path(temporary), files, output, offline=offline)


def prove(files: Path, *, offline: bool) -> None:
    """Rebuild the published release and require the published bytes."""
    lock = (ROOT / LOCK).read_bytes()
    release = obtain(files, RELEASE_FILE, RELEASE_URL, RELEASE_SHA256, offline=offline)
    _, record = read_release(release.read_bytes(), lock)
    revision = record["source_revision"]
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise BuildRefused("the release names no source revision")
    with tempfile.TemporaryDirectory(prefix="cathedral-offline-proof-") as temporary:
        rebuilt = build_commit(
            revision, files, Path(temporary) / "proof.pex", offline=offline
        )
    if rebuilt != RELEASE_PEX_SHA256:
        raise BuildRefused("the rebuilt release differs from the published one")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--files", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--prove", action="store_true")
    parser.add_argument("--offline", action="store_true")
    arguments = parser.parse_args(argv)
    if arguments.output is None and not arguments.prove:
        parser.error("give --output, --prove or both")
    files = arguments.files.resolve()
    files.mkdir(parents=True, exist_ok=True)
    try:
        if arguments.prove:
            prove(files, offline=arguments.offline)
            print(f"proved: rebuilt the published PEX exactly, {RELEASE_PEX_SHA256}")
        if arguments.output is not None:
            output = arguments.output.resolve()
            digest = build_commit("HEAD", files, output, offline=arguments.offline)
            print(f"built {output}, {digest}")
    except (BuildRefused, OSError, KeyError, ValueError, tarfile.TarError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
