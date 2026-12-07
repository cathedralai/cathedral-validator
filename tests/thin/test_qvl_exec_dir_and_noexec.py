"""Tests for QVL noexec fallback, CATHEDRAL_QVL_EXEC_DIR override, and no ephemeral fsync (VC-005)."""

from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from cathedral_thin.independent.compute import QuoteVerdict
from cathedral_thin.independent_runtime import qvl
from cathedral_thin.independent_runtime.errors import QuoteVerifyError


def _make_qvl(path: Path) -> Path:
    path.write_text(
        "#!/usr/bin/env python3\n"
        'import json; print(json.dumps({"intel_verified": True, "report_data_match": True}))\n',
        encoding="utf-8",
    )
    path.chmod(0o700)
    return path


def test_qvl_falls_back_when_tmp_is_noexec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_tmp = tmp_path / "noexec-tmp"
    fake_tmp.mkdir()
    exec_parent = tmp_path / "exec-home"
    exec_parent.mkdir()
    bin_path = _make_qvl(exec_parent / "qvl-bin")

    monkeypatch.delenv(qvl.QVL_EXEC_DIR_ENV, raising=False)
    monkeypatch.setattr(qvl.tempfile, "gettempdir", lambda: str(fake_tmp))
    monkeypatch.setenv("XDG_RUNTIME_DIR", "")
    monkeypatch.setattr(qvl.Path, "home", classmethod(lambda cls: exec_parent))

    noexec_bit = getattr(os, "ST_NOEXEC", 8)
    real_statvfs = os.statvfs

    def _statvfs(p):
        res = real_statvfs(p)
        if Path(p).resolve() == fake_tmp.resolve():
            return SimpleNamespace(f_flag=res.f_flag | noexec_bit)
        return SimpleNamespace(f_flag=res.f_flag & ~noexec_bit)

    monkeypatch.setattr(qvl.os, "statvfs", _statvfs)
    verifier = qvl.SubprocessQuoteVerifier(bin_path)
    assert Path(verifier.command).parent.parent != fake_tmp
    assert verifier.verify(b"quote", expected_report_data=b"a" * 64) is QuoteVerdict.PASS


def test_qvl_exec_dir_env_override_and_no_ephemeral_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom_dir = tmp_path / "custom-exec"
    bin_path = _make_qvl(tmp_path / "qvl-bin")
    monkeypatch.setenv(qvl.QVL_EXEC_DIR_ENV, str(custom_dir))

    fsync_calls: list[int] = []
    monkeypatch.setattr(qvl.os, "fsync", lambda fd: fsync_calls.append(fd))

    verifier = qvl.SubprocessQuoteVerifier(bin_path)
    assert Path(verifier.command).parent.parent == custom_dir
    assert verifier.verify(b"quote", expected_report_data=b"b" * 64) is QuoteVerdict.PASS
    assert fsync_calls == []


def test_qvl_exec_dir_override_rejects_noexec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad_dir = tmp_path / "bad-noexec"
    bad_dir.mkdir()
    bin_path = _make_qvl(tmp_path / "qvl-bin")
    monkeypatch.setenv(qvl.QVL_EXEC_DIR_ENV, str(bad_dir))
    noexec_bit = getattr(os, "ST_NOEXEC", 8)
    monkeypatch.setattr(qvl.os, "statvfs", lambda p: SimpleNamespace(f_flag=noexec_bit))

    with pytest.raises(QuoteVerifyError, match="noexec"):
        qvl.SubprocessQuoteVerifier(bin_path)
