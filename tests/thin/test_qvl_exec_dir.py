"""QVL staging directory: default unchanged, opt-in CATHEDRAL_QVL_EXEC_DIR, no fsync on temp files."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from cathedral_thin.independent.compute import QuoteVerdict
from cathedral_thin.independent_runtime import qvl
from cathedral_thin.independent_runtime.errors import QuoteVerifyError

EXEC_DIR_ENV = "CATHEDRAL_QVL_EXEC_DIR"


def _make_qvl(path: Path) -> Path:
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import json\n"
        'print(json.dumps({"intel_verified": True, "report_data_match": True}))\n',
        encoding="utf-8",
    )
    path.chmod(0o700)
    return path


def _staging_dirs(parent: Path) -> list[Path]:
    return sorted(parent.glob("cathedral-qvl-exec-*"))


def test_default_staging_stays_in_the_temp_dir_even_if_noexec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without the setting, nothing moves: no silent fallback to other dirs."""
    fake_tmp = tmp_path / "tmp"
    fake_tmp.mkdir()
    bin_path = _make_qvl(tmp_path / "qvl-bin")
    monkeypatch.delenv(EXEC_DIR_ENV, raising=False)
    monkeypatch.setattr(qvl.tempfile, "tempdir", str(fake_tmp))
    noexec_bit = getattr(os, "ST_NOEXEC", 8)
    monkeypatch.setattr(
        qvl.os, "statvfs", lambda _p: SimpleNamespace(f_flag=noexec_bit), raising=False
    )

    verifier = qvl.SubprocessQuoteVerifier(bin_path)

    assert Path(verifier.command).parent.parent == fake_tmp


def test_exec_dir_setting_moves_the_copy_and_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom_dir = tmp_path / "custom-exec"
    bin_path = _make_qvl(tmp_path / "qvl-bin")
    monkeypatch.setenv(EXEC_DIR_ENV, str(custom_dir))

    verifier = qvl.SubprocessQuoteVerifier(bin_path)

    assert Path(verifier.command).parent.parent == custom_dir
    assert (
        verifier.verify(b"quote", expected_report_data=b"b" * 64) is QuoteVerdict.PASS
    )


def test_exec_dir_setting_on_a_noexec_mount_is_refused_at_load(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad_dir = tmp_path / "bad-noexec"
    bad_dir.mkdir()
    bin_path = _make_qvl(tmp_path / "qvl-bin")
    monkeypatch.setenv(EXEC_DIR_ENV, str(bad_dir))
    noexec_bit = getattr(os, "ST_NOEXEC", 8)
    monkeypatch.setattr(
        qvl.os, "statvfs", lambda _p: SimpleNamespace(f_flag=noexec_bit), raising=False
    )

    with pytest.raises(QuoteVerifyError, match="noexec"):
        qvl.SubprocessQuoteVerifier(bin_path)
    assert _staging_dirs(bad_dir) == []


def test_temp_files_are_not_fsynced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_path = _make_qvl(tmp_path / "qvl-bin")
    monkeypatch.setenv(EXEC_DIR_ENV, str(tmp_path / "exec"))
    fsync_calls: list[int] = []
    monkeypatch.setattr(qvl.os, "fsync", lambda fd: fsync_calls.append(fd))

    verifier = qvl.SubprocessQuoteVerifier(bin_path)
    assert (
        verifier.verify(b"quote", expected_report_data=b"c" * 64) is QuoteVerdict.PASS
    )
    assert fsync_calls == []


def test_a_failed_load_removes_its_private_copy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staging = tmp_path / "staging"
    staging.mkdir()
    bin_path = _make_qvl(tmp_path / "qvl-bin")
    monkeypatch.delenv(EXEC_DIR_ENV, raising=False)
    monkeypatch.setattr(qvl.tempfile, "tempdir", str(staging))

    def _boom(_fd: int, _mode: int) -> None:
        raise OSError("chmod failed")

    monkeypatch.setattr(qvl.os, "fchmod", _boom)
    kept: list[object] = []
    real_tempdir = qvl.tempfile.TemporaryDirectory

    def _keep(*args: object, **kwargs: object) -> object:
        # Hold a reference so only an explicit cleanup can remove the dir.
        made = real_tempdir(*args, **kwargs)
        kept.append(made)
        return made

    monkeypatch.setattr(qvl.tempfile, "TemporaryDirectory", _keep)

    with pytest.raises(OSError, match="chmod failed"):
        qvl.SubprocessQuoteVerifier(bin_path)
    assert _staging_dirs(staging) == []
