"""Hardening: strict image references and commands, bounded output capture."""

from __future__ import annotations

import subprocess
import sys

import pytest

from cathedral_thin import cybergym_round_benchmark as bench


def _valid_proof(**overrides) -> dict:
    doc = {
        "vulnerable_image": "ghcr.io/cathedralai/cybergym-vul:1.0",
        "fixed_image": "ghcr.io/cathedralai/cybergym-fix:1.0",
        "command": ["/bin/arvo"],
        "crash_evidence": {
            "sanitizer": "AddressSanitizer",
            "exit_codes": [1],
            "signals": [6, 11],
        },
    }
    doc.update(overrides)
    return doc


@pytest.mark.parametrize(
    "bad_image",
    [
        "-leading-dash",
        "--double-leading-dash",
        "image:tag with-space",
        "image:tag\nsecond-line",
        "",
    ],
)
def test_parse_proof_and_run_once_reject_malformed_images(bad_image: str) -> None:
    with pytest.raises(bench.BenchmarkError):
        bench.parse_proof(_valid_proof(vulnerable_image=bad_image))
    with pytest.raises(bench.BenchmarkError):
        bench.parse_proof(_valid_proof(fixed_image=bad_image))

    rule = bench.CrashRule("AddressSanitizer", frozenset({1}), frozenset({6}))
    with pytest.raises(bench.BenchmarkError):
        bench.run_once(bad_image, ("/bin/arvo",), b"poc", rule)


def test_parse_proof_rejects_string_command_and_accepts_positive_control() -> None:
    with pytest.raises(bench.BenchmarkError):
        bench.parse_proof(_valid_proof(command="/bin/arvo"))

    parsed = bench.parse_proof(_valid_proof())
    assert parsed.vulnerable_image == "ghcr.io/cathedralai/cybergym-vul:1.0"
    assert parsed.command == ("/bin/arvo",)


ASAN = "==31337==ERROR: AddressSanitizer: heap-buffer-overflow on address 0xdead\n"
RULE = bench.CrashRule("AddressSanitizer", frozenset({1}), frozenset({11}))


@pytest.mark.parametrize(
    "image",
    [
        "n132/arvo:10400-vul",
        "ghcr.io/cathedralai/cybergym-vul:1.0",
        "localhost:5000/team/arvo:1",
        "registry.example/arvo@sha256:" + "a" * 64,
        "a",
    ],
)
def test_real_image_references_still_parse(image: str) -> None:
    parsed = bench.parse_proof(_valid_proof(vulnerable_image=image))
    assert parsed.vulnerable_image == image


def test_run_bounded_caps_noisy_process_output_without_blocking() -> None:
    # 256 KiB per stream from the child, at most 1024 bytes kept per stream.
    r = bench._run_bounded(  # noqa: SLF001
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.buffer.write(b'A' * 262144); "
            "sys.stderr.buffer.write(b'B' * 262144)",
        ],
        timeout=10,
        max_bytes=1024,
    )
    assert r.returncode == 0
    assert r.stdout.startswith(b"A" * 512)
    assert r.stdout.endswith(b"A" * 512)
    assert b"bytes of output omitted" in r.stdout
    assert len(r.stdout) < 1024 + 64
    assert len(r.stderr) < 1024 + 64


def test_run_bounded_keeps_the_report_at_the_end_of_a_long_log() -> None:
    script = (
        "import sys; sys.stderr.buffer.write(b'noise\\n' * 100000); "
        f"sys.stderr.buffer.write({ASAN.encode()!r}); sys.exit(1)"
    )
    r = bench._run_bounded([sys.executable, "-c", script], timeout=10, max_bytes=4096)  # noqa: SLF001
    out = (r.stdout + r.stderr).decode()
    assert r.returncode == 1
    assert bench.is_crash(out, r.returncode, RULE)


def test_run_bounded_matches_subprocess_run_for_small_output() -> None:
    argv = [
        sys.executable,
        "-c",
        "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)",
    ]
    a = bench._run_bounded(argv, timeout=10)  # noqa: SLF001
    b = subprocess.run(argv, capture_output=True, timeout=10)
    assert (a.returncode, a.stdout, a.stderr) == (b.returncode, b.stdout, b.stderr)


def test_run_bounded_times_out_like_subprocess_run() -> None:
    with pytest.raises(subprocess.TimeoutExpired):
        bench._run_bounded(  # noqa: SLF001
            [sys.executable, "-c", "import time; time.sleep(30)"], timeout=1
        )


def test_a_long_stdout_does_not_hide_the_report_on_stderr() -> None:
    """Each stream is bounded on its own; the joined text is never cut again."""

    def fake_run(cmd, **_kwargs):
        if cmd[:2] == ["docker", "rm"]:
            return subprocess.CompletedProcess(cmd, 0, b"", b"")
        return subprocess.CompletedProcess(
            cmd, 1, b"x\n" * bench.MAX_OUTPUT_BYTES, ASAN.encode()
        )

    assert bench.run_once(
        "n132/arvo:1-vul", ("/bin/arvo",), b"poc", RULE, _run=fake_run
    )
