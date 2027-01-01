"""The offline release build takes only the pinned contract and the locked wheels.

Every test uses small stand-in files. None touches the network or a build tool.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import runpy
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from cathedral_thin.independent_runtime import snp_production

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "build_release_offline.py"
OLD_PROJECT = "cathedral_scaffold-1-py3-none-any.whl"
NEW_PROJECT = "cathedral_scaffold-2-py3-none-any.whl"
LOCKED = "left-1-py3-none-any.whl"


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _pex(distributions: dict[str, str], requirements: list[str]) -> bytes:
    raw = io.BytesIO()
    info = {"distributions": distributions, "requirements": requirements}
    with zipfile.ZipFile(raw, "w") as bundle:
        bundle.writestr("PEX-INFO", json.dumps(info))
    return raw.getvalue()


def _release(pex: bytes, record: dict[str, Any]) -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as bundle:
        for name, body in (
            ("RELEASE.json", json.dumps(record).encode()),
            ("bin/cathedral-validator", pex),
        ):
            member = tarfile.TarInfo(name)
            member.size = len(body)
            bundle.addfile(member, io.BytesIO(body))
    return raw.getvalue()


@pytest.fixture
def script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("build_release_offline", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class World:
    """A checkout, a published release and a folder of files, all tiny."""

    def __init__(self, script: ModuleType, root: Path, monkeypatch: Any) -> None:
        self.script, self.monkeypatch = script, monkeypatch
        self.source, self.files = root / "source", root / "files"
        self.output = root / "out.pex"
        (self.source / "requirements").mkdir(parents=True)
        self.files.mkdir()
        self.requirement = script.CONTRACT_REQUIREMENT
        self.pin(self.requirement)
        self.wheel, self.contract = b"locked wheel", b"contract wheel"
        self.lock = json.dumps(
            {
                "locked_resolves": [
                    {
                        "locked_requirements": [
                            {
                                "artifacts": [
                                    {
                                        "algorithm": "sha256",
                                        "hash": _sha256(self.wheel),
                                        "url": f"https://files.example/{LOCKED}",
                                    }
                                ]
                            }
                        ]
                    }
                ]
            }
        ).encode()
        (self.source / script.LOCK).write_bytes(self.lock)
        self.packages = {script.CONTRACT_WHEEL: "c" * 64, LOCKED: "d" * 64}
        self.built_packages = {**self.packages, NEW_PROJECT: "f" * 64}
        self.built_requirements = [self.requirement]
        self.commands: list[list[str]] = []
        (self.files / LOCKED).write_bytes(self.wheel)
        self.publish([self.requirement], _sha256(self.lock))
        monkeypatch.setattr(script, "PROJECT_WHEEL_DIR", root / "project-wheel")
        monkeypatch.setattr(script, "CONTRACT_WHEEL_SHA256", _sha256(self.contract))
        monkeypatch.setattr(script, "_run", self.run)

        def no_network(*_: object, **__: object) -> None:
            raise AssertionError("the test reached for the network")

        monkeypatch.setattr(script.urllib.request, "urlopen", no_network)

    def pin(self, requirement: str) -> None:
        (self.source / "pyproject.toml").write_text(
            "[project.optional-dependencies]\n"
            f"snp-production = [{json.dumps(requirement)}]\n",
            encoding="utf-8",
        )

    def publish(self, requirements: list[str], lock_sha256: str) -> None:
        pex = _pex({**self.packages, OLD_PROJECT: "e" * 64}, requirements)
        record = {
            "pex_distributions": {**self.packages, OLD_PROJECT: "e" * 64},
            "project_distribution": OLD_PROJECT,
            "runtime_lock_sha256": lock_sha256,
            "source_revision": "a" * 40,
        }
        archive = _release(pex, record)
        self.monkeypatch.setattr(self.script, "RELEASE_SHA256", _sha256(archive))
        self.monkeypatch.setattr(self.script, "RELEASE_PEX_SHA256", _sha256(pex))
        (self.files / self.script.RELEASE_FILE).write_bytes(archive)

    def run(self, command: list[Any], _home: Path, _source: Path) -> None:
        parts = [str(part) for part in command]
        self.commands.append(parts)
        target = Path(parts[-1])
        if "extract" in parts:
            target.mkdir(parents=True)
            (target / self.script.CONTRACT_WHEEL).write_bytes(self.contract)
        elif "wheel" in parts:
            target.mkdir(parents=True)
            (target / NEW_PROJECT).write_bytes(b"project wheel")
        else:
            self.resolved = {
                path.name: path.read_bytes()
                for path in Path(
                    parts[parts.index("--pre-resolved-dists") + 1]
                ).iterdir()
            }
            target.write_bytes(_pex(self.built_packages, self.built_requirements))

    def build(self) -> str:
        return self.script.build(self.source, self.files, self.output, offline=True)

    def refused(self, reason: str) -> None:
        with pytest.raises(self.script.BuildRefused, match=reason):
            self.build()
        assert not self.output.exists()
        assert not self.script.PROJECT_WHEEL_DIR.exists()


@pytest.fixture
def world(script: ModuleType, tmp_path: Path, monkeypatch: Any) -> World:
    return World(script, tmp_path, monkeypatch)


def test_the_contract_is_the_one_every_other_gate_pins(script: ModuleType) -> None:
    commit = script.CONTRACT_REQUIREMENT.rsplit("@", 1)[1]
    builder = runpy.run_path(
        str(ROOT / "deploy/validator-update/build_signed_release.py")
    )
    assert commit == snp_production.SANDBOX_CONTRACT_COMMIT
    assert commit == builder["_COMPUTE_COMMIT"]
    script.check_checkout(ROOT)


def test_the_build_options_are_those_of_the_release_job(script: ModuleType) -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    for workflow in ("tests.yml", "release-candidate.yml"):
        text = (ROOT / ".github/workflows" / workflow).read_text(encoding="utf-8")
        assert f"compute_requirement='{script.CONTRACT_REQUIREMENT}'" in text
        assert script.LOCK in text
        assert script.ENTRY_POINT in text
        for option in (
            "--validate-entry-point",
            "--inherit-path=false",
            "--no-compile",
            "--strip-pex-env",
            "/usr/bin/python3.12",
            "CPython==3.12.*",
        ):
            assert option in text and option in source


def test_a_build_takes_the_contract_the_locked_wheels_and_the_checkout(
    world: World,
) -> None:
    digest = world.build()

    assert world.resolved == {
        world.script.CONTRACT_WHEEL: world.contract,
        LOCKED: world.wheel,
        NEW_PROJECT: b"project wheel",
    }
    assert world.requirement in world.commands[-1]
    assert digest == _sha256(world.output.read_bytes())
    assert not world.script.PROJECT_WHEEL_DIR.exists()


def test_an_altered_release_is_refused(world: World) -> None:
    path = world.files / world.script.RELEASE_FILE
    altered = path.read_bytes() + b"\0"
    with pytest.raises(world.script.BuildRefused, match="does not match its pinned"):
        world.script.read_release(altered, world.lock)
    path.write_bytes(altered)
    world.refused("does not match its pinned SHA-256")


def test_an_altered_release_pex_is_refused(world: World) -> None:
    world.monkeypatch.setattr(world.script, "RELEASE_PEX_SHA256", "0" * 64)
    world.refused("the release PEX does not match")


def test_an_altered_contract_wheel_is_refused(world: World) -> None:
    world.contract += b"!"
    world.refused("cathedral-0.0.0-py3-none-any.whl does not match")


def test_an_altered_locked_wheel_is_refused(world: World) -> None:
    (world.files / LOCKED).write_bytes(b"something else")
    world.refused(f"{LOCKED} does not match")


def test_a_release_of_another_contract_is_refused(world: World) -> None:
    world.publish([world.requirement[:-40] + "b" * 40], _sha256(world.lock))
    world.refused("different contract")


def test_a_checkout_that_pins_another_contract_is_refused(world: World) -> None:
    world.pin(world.requirement[:-40] + "b" * 40)
    world.refused("the checkout pins a different contract")


def test_a_changed_runtime_lock_is_refused(world: World) -> None:
    (world.source / world.script.LOCK).write_bytes(world.lock + b"\n")
    world.refused("the runtime lock changed")


def test_a_package_outside_the_lock_is_refused(world: World) -> None:
    world.packages["right-1-py3-none-any.whl"] = "e" * 64
    world.publish([world.requirement], _sha256(world.lock))
    world.refused("not in the runtime lock: right-1")


@pytest.mark.parametrize(
    ("packages", "requirements", "reason"),
    [
        ({LOCKED: "0" * 64}, None, "other packages"),
        ({"extra-1-py3-none-any.whl": "1" * 64}, None, "other packages"),
        ({}, ["cathedral"], "does not name the pinned contract"),
    ],
)
def test_a_build_that_holds_anything_else_is_refused(
    world: World, packages: dict[str, str], requirements: Any, reason: str
) -> None:
    world.built_packages.update(packages)
    world.built_requirements = requirements or world.built_requirements
    world.refused(reason)


def test_offline_never_downloads_a_missing_file(world: World) -> None:
    (world.files / LOCKED).unlink()
    world.refused(f"{LOCKED} is missing and --offline was given")


def test_a_download_is_kept_only_if_it_matches(world: World) -> None:
    addresses: list[str] = []

    def download(url: str, timeout: float) -> io.BytesIO:
        addresses.append(url)
        return io.BytesIO(b"from the network")

    world.monkeypatch.setattr(world.script.urllib.request, "urlopen", download)
    url = "https://files.example/a.whl"
    with pytest.raises(world.script.BuildRefused, match="a.whl does not match"):
        world.script.obtain(world.files, "a.whl", url, "0" * 64, offline=False)
    assert not (world.files / "a.whl").exists()

    good = _sha256(b"from the network")
    kept = world.script.obtain(world.files, "a.whl", url, good, offline=False)
    assert kept.read_bytes() == b"from the network"
    with pytest.raises(world.script.BuildRefused, match="no https address"):
        world.script.obtain(world.files, "b.whl", "http://x/b", good, offline=False)
    with pytest.raises(world.script.BuildRefused, match="not a plain file name"):
        world.script.obtain(world.files, "../b.whl", url, good, offline=False)
    assert addresses == [url, url]


def test_a_project_wheel_folder_that_is_already_there_is_left_alone(
    world: World,
) -> None:
    world.script.PROJECT_WHEEL_DIR.mkdir()
    (world.script.PROJECT_WHEEL_DIR / "theirs").write_text("keep", encoding="utf-8")
    with pytest.raises(world.script.BuildRefused, match="already exists"):
        world.build()
    assert (world.script.PROJECT_WHEEL_DIR / "theirs").read_text() == "keep"


def test_build_tools_get_no_token_no_index_and_no_git(
    script: ModuleType, tmp_path: Path, monkeypatch: Any
) -> None:
    for name in ("GH_TOKEN", "GITHUB_TOKEN", "GIT_ASKPASS", "PIP_INDEX_URL"):
        monkeypatch.setenv(name, "not-for-the-build")
    seen = tmp_path / "seen.json"
    code = "import json, os, sys; json.dump(dict(os.environ), open(sys.argv[1], 'w'))"
    script._run([sys.executable, "-c", code, seen], tmp_path / "home", tmp_path)
    environment = json.loads(seen.read_text(encoding="utf-8"))

    assert "not-for-the-build" not in environment.values()
    assert environment["PIP_NO_INDEX"] == "1"
    assert environment["GIT_ALLOW_PROTOCOL"] == "none"


def test_a_failed_tool_is_a_refusal(script: ModuleType, tmp_path: Path) -> None:
    command = [sys.executable, "-c", "raise SystemExit('broken tool')"]
    with pytest.raises(script.BuildRefused, match="broken tool"):
        script._run(command, tmp_path, tmp_path)


def test_a_commit_is_built_from_a_clean_export(
    world: World, tmp_path: Path, monkeypatch: Any
) -> None:
    clone = tmp_path / "clone"
    clone.mkdir()

    def git(*arguments: str) -> None:
        identity = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid"]
        command = ["git", "-C", str(clone), *identity, *arguments]
        subprocess.run(command, check=True, capture_output=True)

    git("init")
    (clone / "kept").write_text("committed", encoding="utf-8")
    git("add", "kept")
    git("commit", "--no-gpg-sign", "-m", "one")
    (clone / "kept").write_text("changed later", encoding="utf-8")
    (clone / "stray").write_text("not committed", encoding="utf-8")
    monkeypatch.setattr(world.script, "ROOT", clone)
    seen: dict[str, str] = {}

    def build(source: Path, *_: object, **__: object) -> str:
        seen.update({path.name: path.read_text() for path in source.iterdir()})
        return "digest"

    monkeypatch.setattr(world.script, "build", build)
    output = tmp_path / "out.pex"
    digest = world.script.build_commit("HEAD", world.files, output, offline=True)
    assert digest == "digest"
    assert seen == {"kept": "committed"}
    with pytest.raises(world.script.BuildRefused, match="is not in this clone"):
        world.script.build_commit("a" * 40, world.files, output, offline=True)


def test_proof_needs_the_published_bytes(
    script: ModuleType, tmp_path: Path, monkeypatch: Any
) -> None:
    record = {"source_revision": "HEAD"}
    monkeypatch.setattr(script, "obtain", lambda *_, **__: SCRIPT)
    monkeypatch.setattr(script, "read_release", lambda *_: (b"", record))
    with pytest.raises(script.BuildRefused, match="names no source revision"):
        script.prove(tmp_path, offline=True)

    record["source_revision"] = "a" * 40
    monkeypatch.setattr(script, "build_commit", lambda *_, **__: "0" * 64)
    with pytest.raises(script.BuildRefused, match="differs from the published one"):
        script.prove(tmp_path, offline=True)

    rebuilt = script.RELEASE_PEX_SHA256
    monkeypatch.setattr(script, "build_commit", lambda *_, **__: rebuilt)
    script.prove(tmp_path, offline=True)


def test_a_refusal_exits_one_and_writes_nothing(
    world: World, capsys: pytest.CaptureFixture[str]
) -> None:
    world.contract += b"!"
    world.monkeypatch.setattr(
        world.script,
        "build_commit",
        lambda _, files, output, **options: world.script.build(
            world.source, files, output, **options
        ),
    )
    arguments = ["--files", str(world.files), "--output", str(world.output)]
    assert world.script.main([*arguments, "--offline"]) == 1
    assert "refused:" in capsys.readouterr().err
    assert not world.output.exists()
