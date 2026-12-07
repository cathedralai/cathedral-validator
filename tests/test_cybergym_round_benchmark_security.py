"""Security tests for CyberGym v2 benchmark flag injection and output bounds (VC-009)."""

from __future__ import annotations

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
        "--privileged",
        "-v=/:/host",
        "alpine:3.20 --privileged",
        "alpine\n--privileged",
        "",
    ],
)
def test_parse_proof_and_run_once_reject_flag_injection_images(bad_image: str) -> None:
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


def test_run_bounded_caps_noisy_process_output_without_blocking() -> None:
    # Emit 256 KiB from child process while capping retained bytes to 1024.
    r = bench._run_bounded(  # noqa: SLF001
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'A' * 262144); sys.stderr.buffer.write(b'B' * 262144)"],
        timeout=10,
        max_bytes=1024,
    )
    assert r.returncode == 0
    assert len(r.stdout) == 1024
    assert len(r.stderr) == 1024
