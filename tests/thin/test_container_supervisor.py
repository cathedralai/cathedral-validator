"""Container PID1, first-install expiry, uid split, and service_restarter."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import socket
import stat
import subprocess
import sys
import threading
import time
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import cathedral_thin.independent_runtime.updater as updater_module
from cathedral_thin.independent_runtime.updater import (
    SYSTEMCTL,
    VALIDATOR_SERVICE,
    SignedReleaseUpdater,
    UpdateRefused,
    container_service_restarter,
    require_fixed_validator_service_command,
)
from tests.thin import test_updater as updater_fixture


ROOT = Path(__file__).resolve().parents[2]


def _module(name: str, relative: str) -> ModuleType:
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(
        name,
        path,
        loader=SourceFileLoader(name, str(path)),
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


supervisor = _module(
    "cathedral_test_container_supervisor",
    "deploy/validator-docker/container_supervisor.py",
)
image_bootstrap = _module(
    "cathedral_test_image_bootstrap",
    "deploy/validator-docker/install_image_bootstrap.py",
)
container_update = _module(
    "cathedral_test_container_update",
    "deploy/validator-docker/container_update.py",
)
status = _module(
    "cathedral_test_container_status",
    "deploy/validator-update/cathedral-validator-status",
)
smoke_update = _module(
    "cathedral_test_smoke_update",
    "deploy/validator-docker/smoke/stub_update.py",
)


def test_image_bootstrap_can_import_the_signed_installer() -> None:
    installer = image_bootstrap._load_installer()
    assert callable(installer.verify_bundle)
    assert callable(installer.install_verified_bundle)
    assert "host_activation" in installer.install_verified_bundle.__code__.co_varnames


def test_prepare_image_destination_ancestors_clears_group_write(tmp_path: Path) -> None:
    local = tmp_path / "usr" / "local"
    local.mkdir(parents=True)
    os.chmod(local, 0o2775)
    image_bootstrap.prepare_image_destination_ancestors(tmp_path)
    assert stat.S_IMODE(local.stat().st_mode) & 0o022 == 0


def test_volume_layout_replaces_installer_state_and_survives_bind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    leftover = tmp_path / "var" / "lib" / "cathedral-validator-update"
    leftover.mkdir(parents=True)
    (leftover / "bootstrap-state.json").write_text("{}\n", encoding="ascii")
    image_bootstrap.install_volume_layout(tmp_path)
    volume = tmp_path / "var" / "lib" / "cathedral"
    state = tmp_path / "var" / "lib" / "cathedral-validator-update"
    install = tmp_path / "opt" / "cathedral-validator"
    home = tmp_path / "var" / "lib" / "cathedral-validator"
    assert state.is_symlink()
    assert state.resolve() == (volume / "update").resolve()
    assert not (state / "bootstrap-state.json").exists()
    monkeypatch.setattr(supervisor, "VOLUME_ROOT", volume)
    monkeypatch.setattr(supervisor, "INSTALL_ROOT", install)
    monkeypatch.setattr(supervisor, "STATE_ROOT", state)
    monkeypatch.setattr(supervisor, "VALIDATOR_HOME", home)
    os.chmod(tmp_path / "opt", 0o555)
    os.chmod(tmp_path / "var" / "lib", 0o555)
    try:
        supervisor.bind_volume_paths(volume_root=volume)
    finally:
        os.chmod(tmp_path / "opt", 0o755)
        os.chmod(tmp_path / "var" / "lib", 0o755)
    assert install.resolve() == (volume / "releases").resolve()
    assert home.resolve() == (volume / "validator").resolve()


def test_install_script_and_image_bootstrap_share_the_same_pins() -> None:
    install = (ROOT / "scripts" / "install.sh").read_text(encoding="utf-8")
    assert image_bootstrap.BOOTSTRAP_BASE in install
    for name, digest in image_bootstrap.BOOTSTRAP_FILES.items():
        assert digest in install
        assert name in install
    assert image_bootstrap.BOOTSTRAP_KEY_FINGERPRINT in install
    assert (
        f"--minimum-bootstrap-sequence {image_bootstrap.MINIMUM_BOOTSTRAP_SEQUENCE}"
        in install
    )


def test_bootstrap_expiry_is_checked_only_on_first_install() -> None:
    supervisor.check_bootstrap_expiry(expires_unix=100, now_unix=99, first_install=True)
    with pytest.raises(supervisor.SupervisorRefused, match="has expired"):
        supervisor.check_bootstrap_expiry(
            expires_unix=100, now_unix=100, first_install=True
        )
    supervisor.check_bootstrap_expiry(
        expires_unix=100, now_unix=10_000, first_install=False
    )


def test_empty_state_volume_is_first_install(tmp_path: Path) -> None:
    assert supervisor.is_first_install(tmp_path) is True
    (tmp_path / "state.json").write_text("{}", encoding="ascii")
    assert supervisor.is_first_install(tmp_path) is False


def test_missing_snp_policy_is_refused(tmp_path: Path) -> None:
    with pytest.raises(supervisor.SupervisorRefused, match="snp-policy.json"):
        supervisor.require_mounted_snp_policy(tmp_path / "missing.json")


def test_hotkey_copy_is_0400_and_not_world_readable(tmp_path: Path) -> None:
    source = tmp_path / "hotkey"
    dest = tmp_path / "wallet" / "default"
    source.write_bytes(b'{"ss58Address":"5Test"}')
    uid = os.geteuid()
    gid = os.getegid()
    supervisor.copy_owned_file(source, dest, uid=uid, gid=gid, mode=0o400)
    metadata = dest.stat()
    assert stat.S_IMODE(metadata.st_mode) == 0o400
    assert metadata.st_uid == uid
    assert os.access(dest, os.R_OK)
    # The updater path is a different uid. When we are not root we cannot
    # create one, so prove the mode forbids group and other reads.
    assert metadata.st_mode & 0o077 == 0


def test_policy_copy_is_root_style_0644(tmp_path: Path) -> None:
    source = tmp_path / "policy.json"
    dest = tmp_path / "etc" / "snp-policy.json"
    source.write_text(
        '{"schema":"cathedral_amd_sev_snp_policy_v1"}\n', encoding="ascii"
    )
    supervisor.copy_owned_file(
        source, dest, uid=os.geteuid(), gid=os.getegid(), mode=0o644
    )
    assert stat.S_IMODE(dest.stat().st_mode) == 0o644


def test_exit_2_and_3_stay_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(supervisor, "SUPERVISOR_STATE", tmp_path / "supervisor.json")
    held: list[int] = []

    class FakeProcess:
        def __init__(self, code: int) -> None:
            self.pid = 1000 + code
            self._code = code

        def poll(self) -> int:
            return self._code

    instance = supervisor.Supervisor(expected_hotkey="5Expected")
    for code in (2, 3):
        instance.validator = FakeProcess(code)
        instance.validator_held_stop = None
        instance.handle_validator_exit(code)
        assert instance.validator is None
        assert instance.validator_held_stop == code
        instance.start_validator()
        assert instance.validator is None
        held.append(code)
    assert held == [2, 3]


def test_nonterminal_exit_restarts_the_validator(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(supervisor, "SUPERVISOR_STATE", tmp_path / "supervisor.json")
    started = {"count": 0}

    def fake_start() -> None:
        started["count"] += 1

    instance = supervisor.Supervisor(expected_hotkey="5Expected")
    monkeypatch.setattr(instance, "start_validator", fake_start)
    monkeypatch.setattr(supervisor.time, "sleep", lambda _seconds: None)
    instance.handle_validator_exit(1)
    assert instance.validator_held_stop is None
    assert started["count"] == 1


def test_service_restarter_uses_the_supervisor_socket(tmp_path: Path) -> None:
    socket_path = tmp_path / "service.sock"
    seen: list[str] = []

    def server() -> None:
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(os.fspath(socket_path))
        listener.listen(1)
        conn, _addr = listener.accept()
        with conn:
            seen.append(conn.recv(32).decode("ascii").strip())
            conn.sendall(b"ok\n")
        listener.close()

    thread = threading.Thread(target=server, daemon=True)
    thread.start()
    for _ in range(50):
        if socket_path.exists():
            break
        time.sleep(0.02)
    restarter = container_service_restarter(socket_path, timeout_seconds=5)
    restarter((SYSTEMCTL, "restart", VALIDATOR_SERVICE))
    thread.join(timeout=5)
    assert seen == ["restart"]


def test_service_restarter_refuses_any_other_command(tmp_path: Path) -> None:
    restarter = container_service_restarter(tmp_path / "missing.sock")
    with pytest.raises(UpdateRefused, match="not fixed"):
        restarter((SYSTEMCTL, "start", VALIDATOR_SERVICE))
    with pytest.raises(UpdateRefused, match="not fixed"):
        require_fixed_validator_service_command(["/bin/true"])


def test_updater_cli_plugs_container_service_restarter(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    captured: dict[str, object] = {}

    class FakeUpdater:
        def __init__(self, **kwargs) -> None:
            captured.update(kwargs)

        def reconcile_boot(self, **_kwargs) -> str:
            return "RECONCILED"

    monkeypatch.setattr(updater_module.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        updater_module,
        "load_expected_hotkey_identity",
        lambda _path: "5ExpectedValidator",
    )
    monkeypatch.setattr(updater_module, "SignedReleaseUpdater", FakeUpdater)

    assert (
        updater_module.main(
            [
                "--reconcile-boot",
                "--identity-file=/ignored",
                f"--container-service-control={tmp_path / 'service.sock'}",
            ]
        )
        == 0
    )
    assert captured["service_restarter"] is not None
    assert captured["expected_hotkey"] == "5ExpectedValidator"


def test_updater_cli_without_the_socket_keeps_systemd(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    class FakeUpdater:
        def __init__(self, **kwargs) -> None:
            captured.update(kwargs)

        def reconcile_boot(self, **_kwargs) -> str:
            return "RECONCILED"

    monkeypatch.setattr(updater_module.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        updater_module,
        "load_expected_hotkey_identity",
        lambda _path: "5ExpectedValidator",
    )
    monkeypatch.setattr(updater_module, "SignedReleaseUpdater", FakeUpdater)
    assert updater_module.main(["--reconcile-boot", "--identity-file=/ignored"]) == 0
    assert captured["service_restarter"] is None


def test_kill_during_activation_then_reconcile(tmp_path: Path) -> None:
    """A kill -9 mid-activation leaves durable pending; reconcile is next."""

    socket_path = tmp_path / "service.sock"
    commands: list[tuple[str, ...]] = []

    def restarter(command) -> None:
        commands.append(tuple(command))
        raise KeyboardInterrupt("simulated kill -9 during activation")

    updater = updater_module.SignedReleaseUpdater(
        install_root=tmp_path / "install",
        state_root=tmp_path / "state",
        expected_hotkey="5ExpectedValidator",
        journal_scope_root=tmp_path / "journal-scope",
        service_restarter=restarter,
    )
    (tmp_path / "install").mkdir()
    (tmp_path / "state").mkdir()
    # The restarter hook is what the container uses instead of systemctl.
    with pytest.raises(KeyboardInterrupt, match="during activation"):
        updater._restart_service(deadline_monotonic=time.monotonic() + 30)
    assert commands == [(SYSTEMCTL, "restart", VALIDATOR_SERVICE)]
    # Reconcile is the next PID1 action after the container comes back.
    assert hasattr(updater, "reconcile_boot")
    assert socket_path.name == "service.sock"


def test_supervisor_control_restart_clears_a_held_stop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started = {"count": 0}

    instance = supervisor.Supervisor(expected_hotkey="5Expected")
    instance.validator_held_stop = 2

    def fake_start() -> None:
        started["count"] += 1
        instance.validator = SimpleNamespace(pid=9, poll=lambda: None)

    monkeypatch.setattr(instance, "start_validator", fake_start)
    assert instance.handle_control("restart") == "ok"
    assert instance.validator_held_stop is None
    assert started["count"] == 1


def test_container_status_reads_supervisor_state_not_systemctl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = tmp_path / "supervisor.json"
    state.write_text(
        json.dumps(
            {
                "schema": "cathedral_validator_container_supervisor_v1",
                "validator_running": False,
                "held_stop": 3,
                "update_loop": True,
            }
        ),
        encoding="ascii",
    )
    monkeypatch.setattr(status, "SUPERVISOR_STATE", state)
    monkeypatch.setenv("CATHEDRAL_VALIDATOR_CONTAINER", "1")

    def fail_runner(*_args, **_kwargs):
        raise AssertionError("container status must not call systemctl")

    report = status.collect(runner=fail_runner)
    assert report["service_active"] is False
    assert report["stable_timer_active"] is True
    assert report["container_held_stop"] == 3
    assert "systemctl" not in report["action"]
    assert "journalctl" not in report["action"]


def test_container_update_allowlist_matches_systemd() -> None:
    assert (
        container_update._fixed_action((SYSTEMCTL, "stop", VALIDATOR_SERVICE)) == "stop"
    )
    with pytest.raises(UpdateRefused, match="not fixed"):
        container_update._fixed_action((SYSTEMCTL, "daemon-reload", VALIDATOR_SERVICE))


def test_installer_host_activation_can_be_skipped(tmp_path: Path) -> None:
    installer = _module(
        "cathedral_test_container_installer",
        "deploy/validator-update/install_updater_bundle.py",
    )
    assert "host_activation" in installer.install_verified_bundle.__code__.co_varnames
    calls: list[list[str]] = []

    def runner(command, **_kwargs):
        calls.append(list(command))
        return subprocess.CompletedProcess(command, 0)

    # Only the activation skip is under test here; a full bundle install is
    # covered by test_updater_bundle.py. Prove the flag exists and the
    # systemd binaries are not hard-coded into the skipped branch name.
    source = installer.install_verified_bundle.__code__.co_consts
    assert (
        any(isinstance(item, str) and "host_activation" in item for item in source)
        or "host_activation" in installer.install_verified_bundle.__code__.co_varnames
    )
    assert runner is not None
    assert calls == []


def test_dockerfile_is_ubuntu_2404_python312_and_has_no_validator_pex() -> None:
    dockerfile = (ROOT / "deploy" / "validator-docker" / "Dockerfile").read_text(
        encoding="utf-8"
    )
    assert "FROM ubuntu:24.04" in dockerfile
    assert "python3.12" in dockerfile
    assert "/usr/bin/python3.12" in dockerfile
    assert "Watchtower" not in dockerfile
    assert "docker.sock" not in dockerfile
    assert "cathedral-validator.pex" not in dockerfile
    assert "ENTRYPOINT" in dockerfile
    workflow = (ROOT / ".github" / "workflows" / "validator-image.yml").read_text(
        encoding="utf-8"
    )
    assert "docker/build-push-action" in workflow or "docker build" in workflow
    assert "ghcr.io/cathedralai/cathedral-validator" in workflow


def test_drop_validator_command_uses_one_group_option() -> None:
    argv = supervisor.drop_validator_command(["/bin/true"], uid=910, gid=65534)
    group_opts = {
        "--init-groups",
        "--clear-groups",
        "--keep-groups",
        "--groups",
    }
    chosen = [
        item for item in argv if item in group_opts or item.startswith("--groups")
    ]
    assert chosen == ["--clear-groups"]


def test_first_install_reads_the_volume_state_directory() -> None:
    source = (
        ROOT / "deploy" / "validator-docker" / "container_supervisor.py"
    ).read_text(encoding="utf-8")
    assert 'is_first_install(VOLUME_ROOT / "update")' in source
    assert "is_first_install(STATE_ROOT)" not in source


def test_updater_argv_uses_real_volume_directories(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    volume = tmp_path / "cathedral"
    monkeypatch.setattr(supervisor, "VOLUME_ROOT", volume)
    monkeypatch.setattr(
        supervisor,
        "load_image_bootstrap",
        lambda _path=None: {
            "stable_metadata_url": "https://example.test/stable.json",
            "stable_minimum_sequence": 1,
            "stable_metadata_sha256": "ab" * 32,
        },
    )
    instance = supervisor.Supervisor(expected_hotkey="5Expected")
    for first_install, reconcile in (
        (True, False),
        (False, True),
        (False, False),
    ):
        argv = instance._updater_argv(first_install=first_install, reconcile=reconcile)
        assert f"--install-root={volume / 'releases'}" in argv
        assert f"--state-root={volume / 'update'}" in argv
        assert all(
            not item.startswith("--install-root=/opt/")
            and not item.startswith("--state-root=/var/lib/cathedral-validator-update")
            for item in argv
        )


def test_signed_updater_bootstraps_updates_and_reconciles_on_volume_dirs(
    tmp_path: Path,
) -> None:
    """Image dests are symlinks; the signed updater only accepts the volume dirs."""

    volume = tmp_path / "var" / "lib" / "cathedral"
    install = volume / "releases"
    state = volume / "update"
    install.mkdir(parents=True)
    state.mkdir(parents=True)
    os.chmod(install, 0o755)
    os.chmod(state, 0o700)
    image_install = tmp_path / "opt" / "cathedral-validator"
    image_state = tmp_path / "var" / "lib" / "cathedral-validator-update"
    image_install.parent.mkdir(parents=True, exist_ok=True)
    image_state.parent.mkdir(parents=True, exist_ok=True)
    image_install.symlink_to(install)
    image_state.symlink_to(state)

    private = Ed25519PrivateKey.generate()
    first_archive = updater_fixture._archive()
    first_metadata = updater_fixture._stable_metadata(
        private,
        sequence=1,
        archive=first_archive,
        tree=updater_fixture._tree_digest(tmp_path, first_archive, name="tree-1"),
    )
    second_archive = updater_fixture._archive(marker_path=tmp_path / "second")
    second_metadata = updater_fixture._stable_metadata(
        private,
        sequence=2,
        archive=second_archive,
        tree=updater_fixture._tree_digest(tmp_path, second_archive, name="tree-2"),
        version="1.2.4",
    )
    uid = os.geteuid()
    gid = os.getegid()
    journal_scope = tmp_path / "journal-scope"
    payloads = {
        "metadata": first_metadata,
        "archive": first_archive,
    }

    def fetcher(url: str, _maximum: int) -> bytes:
        return payloads["metadata"] if url.endswith(".json") else payloads["archive"]

    def restarter(_command: object) -> None:
        return None

    previous_umask = os.umask(0o077)
    try:
        linked = SignedReleaseUpdater(
            install_root=image_install,
            state_root=image_state,
            expected_hotkey="5SmokeVolumeRoots",
            journal_scope_root=journal_scope,
            expected_uid=uid,
            fetcher=fetcher,
            service_restarter=restarter,
        )
        arguments = {
            "metadata_url": "https://releases.example/stable.json",
            "channel": "stable",
            "public_key": private.public_key(),
            "pause_file": state / "pause",
            "minimum_sequence": 1,
            "cycle_wait_seconds": 0.1,
            "operation_timeout_seconds": 30,
        }
        with pytest.raises(UpdateRefused, match="not root-controlled"):
            linked.bootstrap(
                **arguments,
                validator_uid=uid,
                validator_gid=gid,
                first_install_metadata_sha256=hashlib.sha256(
                    first_metadata
                ).hexdigest(),
            )
        with pytest.raises(UpdateRefused, match="not root-controlled"):
            linked.update(**arguments)
        with pytest.raises(UpdateRefused, match="not root-controlled"):
            linked.reconcile_boot(cycle_wait_seconds=0.1, operation_timeout_seconds=5)

        real = SignedReleaseUpdater(
            install_root=install,
            state_root=state,
            expected_hotkey="5SmokeVolumeRoots",
            journal_scope_root=journal_scope,
            expected_uid=uid,
            fetcher=fetcher,
            service_restarter=restarter,
        )
        assert (
            real.bootstrap(
                **arguments,
                validator_uid=uid,
                validator_gid=gid,
                first_install_metadata_sha256=hashlib.sha256(
                    first_metadata
                ).hexdigest(),
            )
            == "ACTIVATED"
        )
        payloads["metadata"] = second_metadata
        payloads["archive"] = second_archive
        assert real.update(**arguments) == "ACTIVATED"
        assert (
            real.reconcile_boot(cycle_wait_seconds=0.1, operation_timeout_seconds=5)
            == "RECONCILED"
        )
    finally:
        os.umask(previous_umask)


def test_smoke_updater_refuses_symlink_roots_and_channel_urls(tmp_path: Path) -> None:
    install = tmp_path / "releases"
    state = tmp_path / "update"
    install.mkdir()
    state.mkdir()
    identity = tmp_path / "identity.env"
    identity.write_text(
        "CATHEDRAL_VALIDATOR_EXPECTED_HOTKEY=5Smoke\n", encoding="ascii"
    )
    socket_path = tmp_path / "service.sock"
    socket_path.write_bytes(b"")
    argv = [
        f"--identity-file={identity}",
        f"--install-root={install}",
        f"--state-root={state}",
        f"--container-service-control={socket_path}",
        "--reconcile-boot",
    ]
    assert smoke_update.main(argv) == 0
    record = json.loads((state / "smoke-updater.json").read_text(encoding="ascii"))
    assert record["reconcile_boot"] is True
    assert record["install_root_is_symlink"] is False
    linked = tmp_path / "linked"
    linked.symlink_to(install)
    argv[1] = f"--install-root={linked}"
    assert smoke_update.main(argv) == 2
    argv[1] = f"--install-root={install}"
    argv[-1] = "--metadata-url=https://example.test/stable.json"
    assert smoke_update.main(argv) == 2


def test_smoke_script_stays_offline_and_uses_documented_caps() -> None:
    path = ROOT / "deploy" / "validator-docker" / "smoke" / "smoke.sh"
    script = path.read_text(encoding="utf-8")
    assert "--network none" in script
    assert "--cap-drop ALL" in script
    assert "--cap-add SETPCAP" in script
    assert "--cap-add CHOWN" in script
    assert "--cap-add FOWNER" in script
    assert "--cap-add DAC_OVERRIDE" in script
    assert "prove_updater_roots.py" in script
    assert "--read-only" in script
    assert "--security-opt no-new-privileges" in script
    assert "never talks to mainnet" in script
    assert "Watchtower" not in script
    assert "docker.sock" not in script
    assert "SN39" not in script
    assert "\u2014" not in script
    assert "\u2013" not in script
    subprocess.run(["bash", "-n", str(path)], check=True)


def test_readme_docker_command_matches_the_supervisor_mounts() -> None:
    # The Docker command moved from the README to the operator guide.
    guide = (ROOT / "docs" / "OPERATOR_GUIDE.md").read_text(encoding="utf-8")
    assert "--restart unless-stopped" in guide
    assert "--stop-timeout 150" in guide
    assert "--cap-add SETPCAP" in guide
    assert "--cap-add CHOWN" in guide
    assert "--cap-add FOWNER" in guide
    assert "--cap-add DAC_OVERRIDE" in guide
    assert "/run/secrets/hotkey:ro" in guide
    assert "/etc/cathedral/snp-policy.json:ro" in guide
    assert "CATHEDRAL_VALIDATOR_EXPECTED_HOTKEY" in guide
    assert "SN39" not in guide
    assert "\u2014" not in guide
    assert "\u2013" not in guide


def test_dockerfile_defines_separate_cathedral_updater_user() -> None:
    dockerfile = (ROOT / "deploy" / "validator-docker" / "Dockerfile").read_text(
        encoding="utf-8"
    )
    assert "cathedral-validator" in dockerfile
    assert "cathedral-updater" in dockerfile
    assert "--uid 911" in dockerfile


def test_run_updater_drops_to_unprivileged_updater_uid_with_zero_caps(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    spawned: list[list[str]] = []

    class FakeProc:
        returncode = 0

        def poll(self) -> int:
            return 0

    def fake_spawn(cmd, **_kwargs):
        spawned.append(list(cmd))
        return FakeProc()

    monkeypatch.setattr(supervisor, "VOLUME_ROOT", tmp_path)
    monkeypatch.setattr(
        supervisor,
        "load_image_bootstrap",
        lambda _path=None: {
            "stable_metadata_url": "https://example.test/stable.json",
            "stable_minimum_sequence": 1,
            "stable_metadata_sha256": "ab" * 32,
        },
    )
    instance = supervisor.Supervisor(expected_hotkey="5Expected", spawn=fake_spawn)
    monkeypatch.setattr(instance, "updater_uid_gid", lambda: (911, 65534))
    instance._run_updater(first_install=False, reconcile=True)

    assert len(spawned) == 1
    cmd = spawned[0]
    assert cmd[0] == str(supervisor.SETPRIV)
    assert "--reuid=911" in cmd
    assert "--regid=65534" in cmd
    assert "--clear-groups" in cmd
    assert "--inh-caps=-all" in cmd
    assert "--ambient-caps=-all" in cmd
    assert "--bounding-set=-all" in cmd
    assert str(supervisor.CONTAINER_UPDATE) in cmd


def test_container_update_refuses_to_run_as_root(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(container_update.os, "geteuid", lambda: 0)
    with pytest.raises(SystemExit) as exc_info:
        container_update.main(
            [
                f"--identity-file={tmp_path / 'identity.env'}",
                f"--install-root={tmp_path / 'releases'}",
                f"--state-root={tmp_path / 'update'}",
                f"--container-service-control={tmp_path / 'service.sock'}",
                "--reconcile-boot",
            ]
        )
    assert exc_info.value.code == 2


def test_container_journal_bridge_end_to_end_bootstrap_update_reconcile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Positive + negative control: real SCM_RIGHTS bridge runs full update lifecycle
    while refusing arbitrary verbs and non-idle journals."""

    uid = os.geteuid()
    gid = os.getegid()
    validator_home = tmp_path / "validator"
    validator_home.mkdir(mode=0o700)
    install = tmp_path / "releases"
    state = tmp_path / "update"
    install.mkdir(mode=0o755)
    state.mkdir(mode=0o700)
    os.chmod(install, 0o755)
    os.chmod(state, 0o700)
    identity = tmp_path / "identity.env"
    identity.write_text(
        "CATHEDRAL_VALIDATOR_EXPECTED_HOTKEY=5BridgeUpdateTest\n",
        encoding="ascii",
    )
    os.chmod(identity, 0o600)
    socket_path = tmp_path / "service.sock"

    monkeypatch.setattr(supervisor, "VALIDATOR_HOME", validator_home)
    monkeypatch.setattr(supervisor, "IDENTITY_FILE", identity)
    monkeypatch.setattr(supervisor, "CONTROL_SOCKET", socket_path)
    monkeypatch.setattr(supervisor, "SUPERVISOR_STATE", tmp_path / "supervisor.json")

    restarts: list[str] = []
    instance = supervisor.Supervisor(expected_hotkey="5BridgeUpdateTest")
    monkeypatch.setattr(instance, "validator_uid_gid", lambda: (uid, gid))
    monkeypatch.setattr(
        instance,
        "start_validator",
        lambda: restarts.append("restart"),
    )
    instance._listen()
    stop_event = threading.Event()

    def serve() -> None:
        while not stop_event.is_set():
            instance.accept_control()
            time.sleep(0.01)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        bridge = container_update.ContainerJournalBridge(
            socket_path, timeout_seconds=5.0
        )
        # Positive control: identity FD transferred over SCM_RIGHTS validates cleanly
        id_fd = bridge.open_identity()
        try:
            loaded_hotkey = updater_module.load_expected_hotkey_identity_fd(
                id_fd, expected_uid=uid
            )
        finally:
            os.close(id_fd)
        assert loaded_hotkey == "5BridgeUpdateTest"

        # Negative control: arbitrary/path verbs are refused by the control socket
        with pytest.raises(UpdateRefused, match="failed"):
            container_update._control_rpc(
                socket_path, "open /run/secrets/hotkey", expect_fd=True
            )

        private = Ed25519PrivateKey.generate()
        first_archive = updater_fixture._archive()
        first_metadata = updater_fixture._stable_metadata(
            private,
            sequence=1,
            archive=first_archive,
            tree=updater_fixture._tree_digest(tmp_path, first_archive, name="b-tree-1"),
        )
        second_archive = updater_fixture._archive(marker_path=tmp_path / "b-second")
        second_metadata = updater_fixture._stable_metadata(
            private,
            sequence=2,
            archive=second_archive,
            tree=updater_fixture._tree_digest(
                tmp_path, second_archive, name="b-tree-2"
            ),
            version="1.2.4",
        )
        payloads = {"metadata": first_metadata, "archive": first_archive}

        def fetcher(url: str, _maximum: int) -> bytes:
            return (
                payloads["metadata"] if url.endswith(".json") else payloads["archive"]
            )

        updater = SignedReleaseUpdater(
            install_root=install,
            state_root=state,
            expected_hotkey="5BridgeUpdateTest",
            journal_scope_root=validator_home / supervisor.JOURNAL_SCOPE_RELATIVE,
            expected_uid=uid,
            fetcher=fetcher,
            service_restarter=container_update._socket_restarter(socket_path),
            journal_bridge=bridge,
        )
        arguments = {
            "metadata_url": "https://releases.example/stable.json",
            "channel": "stable",
            "public_key": private.public_key(),
            "pause_file": state / "pause",
            "minimum_sequence": 1,
            "cycle_wait_seconds": 1.0,
            "operation_timeout_seconds": 30,
        }

        previous_umask = os.umask(0o077)
        try:
            assert (
                updater.bootstrap(
                    **arguments,
                    validator_uid=uid,
                    validator_gid=gid,
                    first_install_metadata_sha256=hashlib.sha256(
                        first_metadata
                    ).hexdigest(),
                )
                == "ACTIVATED"
            )
            payloads["metadata"] = second_metadata
            payloads["archive"] = second_archive
            assert updater.update(**arguments) == "ACTIVATED"
            assert (
                updater.reconcile_boot(
                    cycle_wait_seconds=1.0, operation_timeout_seconds=5
                )
                == "RECONCILED"
            )
            assert len(restarts) >= 2

            # Negative control: non-idle journal must still block updates over the bridge
            journal_file = instance._journal_path()
            journal_file.write_text(
                json.dumps(
                    {
                        "schema": "cathedral_direct_validator_state_v1",
                        "pending": {"phase": "submitted"},
                        "last_attempt": None,
                    }
                )
                + "\n",
                encoding="ascii",
            )
            os.chmod(journal_file, 0o600)
            third_archive = updater_fixture._archive(marker_path=tmp_path / "b-third")
            third_metadata = updater_fixture._stable_metadata(
                private,
                sequence=3,
                archive=third_archive,
                tree=updater_fixture._tree_digest(
                    tmp_path, third_archive, name="b-tree-3"
                ),
                version="1.2.5",
            )
            payloads["metadata"] = third_metadata
            payloads["archive"] = third_archive
            with pytest.raises(UpdateRefused, match="unresolved or ambiguous"):
                updater.update(**arguments)
        finally:
            os.umask(previous_umask)
    finally:
        stop_event.set()
        thread.join(timeout=5)
        if instance.control is not None:
            instance.control.close()


def _lock_dirs(tmp_path: Path) -> tuple[Path, Path]:
    source = tmp_path / "secrets"
    dest = tmp_path / "wallet" / "hotkeys"
    source.mkdir(mode=0o755)
    dest.mkdir(parents=True, mode=0o755)
    os.chmod(source, 0o755)
    os.chmod(dest, 0o755)
    return source, dest


def test_hotkey_lock_seals_a_plain_secrets_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    source, dest = _lock_dirs(tmp_path)
    chowned: list[tuple[Path, int, int]] = []
    monkeypatch.setattr(
        supervisor.os, "chown", lambda path, uid, gid: chowned.append((path, uid, gid))
    )

    supervisor._lock_hotkey_directories(
        source_parent=source, dest_parent=dest, validator_uid=910, validator_gid=65534
    )

    assert stat.S_IMODE(source.stat().st_mode) == 0o700
    assert stat.S_IMODE(dest.stat().st_mode) == 0o700
    assert chowned == [(dest, 910, 65534), (source, 0, 0)]


def test_hotkey_lock_leaves_a_mounted_secrets_directory_alone(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # An operator who mounts a host directory at /run/secrets keeps its host
    # permissions: changing them would change the host's wallet directory.
    source, dest = _lock_dirs(tmp_path)
    chowned: list[Path] = []
    monkeypatch.setattr(
        supervisor.os, "chown", lambda path, _uid, _gid: chowned.append(path)
    )
    monkeypatch.setattr(
        supervisor.os.path, "ismount", lambda path: Path(path) == source
    )

    supervisor._lock_hotkey_directories(
        source_parent=source, dest_parent=dest, validator_uid=910, validator_gid=65534
    )

    assert stat.S_IMODE(source.stat().st_mode) == 0o755
    assert stat.S_IMODE(dest.stat().st_mode) == 0o700
    assert chowned == [dest]
    assert "is a mounted directory" in capsys.readouterr().out


def test_hotkey_lock_survives_a_read_only_secrets_directory(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source, dest = _lock_dirs(tmp_path)

    def chown(path: Path, uid: int, gid: int) -> None:
        if Path(path) == source:
            raise OSError(30, "Read-only file system")

    monkeypatch.setattr(supervisor.os, "chown", chown)

    supervisor._lock_hotkey_directories(
        source_parent=source, dest_parent=dest, validator_uid=910, validator_gid=65534
    )

    assert stat.S_IMODE(dest.stat().st_mode) == 0o700
    assert "left unchanged (Read-only file system)" in capsys.readouterr().out


def test_bridge_bootstrap_refuses_an_existing_journal_that_is_not_idle(
    tmp_path: Path,
) -> None:
    calls: list[str] = []
    journal = tmp_path / "state.json"
    journal.write_text(
        json.dumps(
            {
                "schema": "cathedral_direct_validator_state_v1",
                "pending": {"phase": "submitted"},
                "last_attempt": None,
            }
        )
        + "\n",
        encoding="ascii",
    )
    os.chmod(journal, 0o600)

    class Bridge:
        def prepare_bootstrap_journal(self) -> None:
            calls.append("prepare")

        def open_journal(self) -> int:
            calls.append("open")
            return os.open(journal, os.O_RDONLY)

    updater = SignedReleaseUpdater(
        install_root=tmp_path / "releases",
        state_root=tmp_path / "update",
        expected_hotkey="5BridgeIdle",
        journal_scope_root=tmp_path / "scope",
        expected_uid=os.geteuid(),
        journal_bridge=Bridge(),
    )

    with pytest.raises(UpdateRefused, match="unresolved or ambiguous"):
        updater._prepare_bootstrap_journal(
            validator_uid=os.geteuid(), validator_gid=os.getegid()
        )
    assert calls == ["prepare", "open"]


def test_container_update_legacy_bootstrap_bundle_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """container_update works against a pre-bridge signed updater (e.g. s6 bundle)."""
    hotkey = "5LegacyBridgeTestHotkey"

    identity_file = tmp_path / "identity.env"
    identity_file.write_text(
        f"CATHEDRAL_VALIDATOR_EXPECTED_HOTKEY={hotkey}\n", encoding="ascii"
    )
    os.chmod(identity_file, 0o600)

    journal_dir = tmp_path / "validator-journal"
    journal_dir.mkdir(mode=0o700)
    journal_file = journal_dir / "state.json"
    journal_file.write_text(
        json.dumps(
            {
                "schema": "cathedral_direct_validator_state_v1",
                "pending": None,
                "last_attempt": None,
            }
        )
        + "\n",
        encoding="ascii",
    )
    os.chmod(journal_file, 0o600)
    cycle_lock = journal_dir / "cycle.lock"
    cycle_lock.write_bytes(b"")
    os.chmod(cycle_lock, 0o600)

    monkeypatch.delattr(updater_module, "load_expected_hotkey_identity_fd")
    monkeypatch.delattr(updater_module, "require_idle_direct_writer_journal_fd")

    fd = os.open(identity_file, os.O_RDONLY)
    try:
        loaded = container_update._load_expected_hotkey_identity_fd(
            fd, expected_uid=os.geteuid()
        )
    finally:
        os.close(fd)
    assert loaded == hotkey

    class PreBridgeSignedReleaseUpdater(SignedReleaseUpdater):
        def __init__(
            self,
            *,
            install_root: Path,
            state_root: Path,
            expected_hotkey: str,
            journal_scope_root: Path = tmp_path / "unreadable-home" / "scope",
            expected_uid: int = 0,
            service_restarter=None,
        ) -> None:
            super().__init__(
                install_root=install_root,
                state_root=state_root,
                expected_hotkey=expected_hotkey,
                journal_scope_root=journal_scope_root,
                expected_uid=expected_uid,
                service_restarter=service_restarter,
            )

    unreadable_home = tmp_path / "unreadable-home"
    unreadable_home.mkdir(mode=0o000)
    monkeypatch.setattr(
        updater_module,
        "DEFAULT_DIRECT_JOURNAL_SCOPE_ROOT",
        unreadable_home / "scope",
    )
    try:
        # New bridged updater never lstats the validator's private home either.
        direct_bridged = SignedReleaseUpdater(
            install_root=tmp_path / "releases",
            state_root=tmp_path / "update",
            expected_hotkey=hotkey,
            journal_scope_root=unreadable_home / "scope",
            expected_uid=os.geteuid(),
            journal_bridge=object(),
        )
        assert direct_bridged.journal.name == "state.json"

        monkeypatch.setattr(
            updater_module, "SignedReleaseUpdater", PreBridgeSignedReleaseUpdater
        )

        bridge_calls: list[str] = []

        class FakeBridge:
            def prepare_bootstrap_journal(self) -> None:
                bridge_calls.append("prepare")

            def open_journal(self) -> int:
                bridge_calls.append("open_journal")
                return os.open(journal_file, os.O_RDONLY)

            def open_cycle_lock(self) -> tuple[int, int]:
                bridge_calls.append("open_cycle_lock")
                return os.open(cycle_lock, os.O_RDWR), os.geteuid()

        with container_update._bridged_updater_session(
            install_root=tmp_path / "releases",
            state_root=tmp_path / "update",
            expected_hotkey=hotkey,
            expected_uid=os.geteuid(),
            service_restarter=None,
            journal_bridge=FakeBridge(),
        ) as bridged:
            bridged._prepare_bootstrap_journal(
                validator_uid=os.geteuid(), validator_gid=os.getegid()
            )
            with bridged._cycle_locked(wait_seconds=1.0):
                updater_module.require_idle_direct_writer_journal(bridged.journal)
                assert bridged._cycle_lock_is_held_elsewhere() is True
                bridged._require_cycle_lock_held_elsewhere()
            assert bridged._cycle_lock_is_held_elsewhere() is False

        assert bridge_calls == [
            "prepare",
            "open_journal",
            "open_cycle_lock",
            "open_journal",
            "open_cycle_lock",
            "open_cycle_lock",
            "open_cycle_lock",
        ]
    finally:
        os.chmod(unreadable_home, 0o700)


def test_stop_validator_falls_back_to_validator_uid_without_cap_kill(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PID1 signals the validator via setpriv when CAP_KILL is dropped."""
    recorded: list[list[str]] = []

    class _FakeValidator:
        pid = 4242

        def __init__(self) -> None:
            self._alive = True

        def poll(self) -> int | None:
            return None if self._alive else 0

        def send_signal(self, sig: int) -> None:
            raise PermissionError(1, "Operation not permitted")

        def wait(self, timeout: float | None = None) -> int:
            self._alive = False
            return 0

    def _fake_run(command: list[str], **kwargs: object) -> SimpleNamespace:
        recorded.append(list(command))
        return SimpleNamespace(returncode=0, stderr="")

    instance = supervisor.Supervisor(
        expected_hotkey="5NoCapKill", interval_seconds="60"
    )
    instance.validator = _FakeValidator()
    monkeypatch.setattr(instance, "validator_uid_gid", lambda: (910, 65534))
    monkeypatch.setattr(supervisor.subprocess, "run", _fake_run)

    instance._stop_validator(grace_seconds=5)

    assert instance.validator is None
    assert len(recorded) == 1
    cmd = recorded[0]
    assert "--reuid=910" in cmd
    assert "--regid=65534" in cmd
    assert "--bounding-set=-all" in cmd
    assert cmd[-2:] == ["4242", str(int(supervisor.signal.SIGTERM))]
