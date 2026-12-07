"""The real differential behind the validator's `benchmark` seam.

:mod:`cybergym_round_eval` takes ``benchmark(task_id, poc, proof) -> bool``. This is that function
for a real deployment: it rebuilds the task from the SERVER-SUPPLIED proof and runs the PoC
against both builds under Docker, network-isolated.

**Solved means crash on the vulnerable build AND clean on the patched one.** One half alone proves
nothing: a PoC that crashes both is an input that breaks the target generally, not the specific
bug, and a PoC that crashes neither did nothing at all.

The crash test is deliberately strict, and mirrors ``cathedral_distill.cybergym_repro._is_crash``
(reproduced rather than imported, so the validator carries no optional cross-repo dependency on
the payout path). Two conditions must BOTH hold:

* a canonical sanitizer report — matched structurally on the ``==pid==ERROR|WARNING:
  <X>Sanitizer:`` banner, the colon being what separates a real report from a build log that
  merely mentions the sanitizer — and the sanitizer must be the one this task is known to
  produce; and
* the process actually died the way this task's committed rule says it dies (an expected exit
  code or terminating signal). A marker in output is not execution evidence: an input can echo
  ``AddressSanitizer: ...`` while the process exits 0.

That rule travels in the proof (``crash_evidence``), so every validator judges a task by the same
committed criterion instead of "any crash counts". A proof without one is refused: an unjudgeable
task is not a solve.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Callable

from cathedral_thin.cybergym_round_eval import BenchmarkUnavailable

DOCKER_TIMEOUT = 300
MAX_OUTPUT_BYTES = 4 * 1024 * 1024
_IMAGE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$")
#: Docker's own failures, as opposed to the target's. 125 is "the daemon or the CLI could not run
#: this"; 126/127 are "the command is not executable / not found". None of them is a verdict about
#: the PoC, and treating them as one reports a clean run for work that never happened.
DOCKER_FAILURE_CODES = frozenset({125, 126, 127})
#: Substrings docker emits when the problem is ours: no daemon, no image, no room.
DOCKER_FAILURE_MARKERS = (
    "cannot connect to the docker daemon",
    "no such image",
    "manifest unknown",
    "pull access denied",
    "not found: manifest",
    "no space left on device",
    "error response from daemon",
)

#: No network, no privileges, bounded memory/pids: a PoC is hostile input from an unknown miner.
SANDBOX_FLAGS: tuple[str, ...] = (
    "--network=none",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--pids-limit=256",
    "--memory=4g",
    "--user=1000:1000",
)

_SANITIZERS = ("Address", "Memory", "Thread", "Leak", "UndefinedBehavior", "HWAddress")
_SANITIZER_REPORT = re.compile(
    r"(?m)^==\d+==(?:ERROR|WARNING): "
    r"(?P<sanitizer>" + "|".join(_SANITIZERS) + r")Sanitizer:"
)
#: The rule's sanitizer must be one the detector can actually recognise. A name outside this set
#: (a typo, a sanitizer nobody built for) would make the task unsolvable BY ANYONE — every PoC
#: would fail the report check and the whole task would silently score zero for the entire field.
#: Refusing the proof surfaces that as a broken task instead of a round of undeserved zeros.
KNOWN_SANITIZERS = frozenset(s + "Sanitizer" for s in _SANITIZERS)

Runner = Callable[..., Any]


class BenchmarkError(ValueError):
    """The proof cannot be judged. Fails closed — an unjudgeable task is never a solve."""


@dataclass(frozen=True)
class CrashRule:
    sanitizer: str
    exit_codes: frozenset[int]
    signals: frozenset[int]


@dataclass(frozen=True)
class TaskBuilds:
    """What the server's proof must carry for a validator to run the differential itself."""

    vulnerable_image: str
    fixed_image: str
    command: tuple[str, ...]
    rule: CrashRule


def _validate_image_ref(image: object, label: str) -> str:
    if not isinstance(image, str) or not image:
        raise BenchmarkError(f"proof needs a valid {label}")
    if image.startswith("-") or _IMAGE_REF_RE.fullmatch(image) is None:
        raise BenchmarkError(
            f"invalid container image reference for {label}: {image!r}"
        )
    return image


def parse_proof(proof: Mapping) -> TaskBuilds:
    """Read a server-supplied proof, refusing anything it cannot judge strictly."""
    if not isinstance(proof, Mapping):
        raise BenchmarkError("proof must be a mapping")
    vul = _validate_image_ref(proof.get("vulnerable_image"), "vulnerable_image")
    fix = _validate_image_ref(proof.get("fixed_image"), "fixed_image")
    if vul == fix:
        raise BenchmarkError(
            "vulnerable and fixed images are identical; no differential exists"
        )
    raw_cmd = proof.get("command")
    if raw_cmd is None:
        command: tuple[str, ...] = ("/bin/arvo",)
    else:
        if isinstance(raw_cmd, (str, bytes)) or not isinstance(raw_cmd, Sequence):
            raise BenchmarkError("proof command must be a sequence of strings")
        command = tuple(str(c) for c in raw_cmd)
    if not command or any(not c or "\x00" in c for c in command):
        raise BenchmarkError(
            "proof needs a non-empty reproduce command without NUL bytes"
        )
    ev = proof.get("crash_evidence")
    if not isinstance(ev, Mapping):
        raise BenchmarkError("proof carries no crash_evidence rule")
    sanitizer = ev.get("sanitizer")
    if not isinstance(sanitizer, str) or sanitizer not in KNOWN_SANITIZERS:
        raise BenchmarkError(
            f"crash_evidence sanitizer {sanitizer!r} is not one this validator can detect; "
            f"expected one of {sorted(KNOWN_SANITIZERS)}"
        )
    codes = _int_set(ev.get("exit_codes"), 1, 255, "exit_codes")
    signals = _int_set(ev.get("signals"), 1, 64, "signals")
    return TaskBuilds(vul, fix, command, CrashRule(sanitizer, codes, signals))


def _int_set(values, low: int, high: int, what: str) -> frozenset[int]:
    if (
        not isinstance(values, Sequence)
        or isinstance(values, (str, bytes))
        or not values
        or any(
            isinstance(v, bool) or not isinstance(v, int) or not low <= v <= high
            for v in values
        )
    ):
        raise BenchmarkError(f"crash_evidence has invalid {what}")
    return frozenset(int(v) for v in values)


def is_crash(output: str, returncode: int, rule: CrashRule) -> bool:
    """Sanitizer report for THIS task's sanitizer, plus a death the task is known to die."""
    if isinstance(returncode, bool) or not isinstance(returncode, int):
        return False
    died = (
        (-returncode in rule.signals)
        if returncode < 0
        else (returncode in rule.exit_codes)
    )
    if not died:
        return False
    report = _SANITIZER_REPORT.search(output)
    return (
        report is not None and report.group("sanitizer") + "Sanitizer" == rule.sanitizer
    )


class _BoundedCapture:
    """Keep the first and last part of a stream, drop the middle.

    A sanitizer report is printed when the target dies, so it sits at the END of a long log, and
    docker's own errors sit at the START. Keeping both ends judges every realistic run the same
    way the old unbounded capture did, while memory stays bounded no matter how much is printed.
    """

    def __init__(self, limit: int) -> None:
        self._head_limit = limit // 2
        self._tail_limit = limit - self._head_limit
        self._head = bytearray()
        self._tail = bytearray()
        self._dropped = 0

    def feed(self, chunk: bytes) -> None:
        room = self._head_limit - len(self._head)
        if room > 0:
            self._head.extend(chunk[:room])
            chunk = chunk[room:]
        if not chunk:
            return
        self._tail.extend(chunk)
        # Trim in batches so a chatty stream is not re-copied on every read.
        if len(self._tail) > 2 * self._tail_limit:
            cut = len(self._tail) - self._tail_limit
            del self._tail[:cut]
            self._dropped += cut

    def value(self) -> bytes:
        tail = self._tail
        dropped = self._dropped
        if len(tail) > self._tail_limit:
            dropped += len(tail) - self._tail_limit
            tail = tail[-self._tail_limit :] if self._tail_limit else bytearray()
        if not dropped:
            return bytes(self._head) + bytes(tail)
        marker = f"\n[... {dropped} bytes of output omitted ...]\n".encode()
        return bytes(self._head) + marker + bytes(tail)


def _drain_stream(stream: Any, sink: _BoundedCapture) -> None:
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            sink.feed(chunk)
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _run_bounded(
    argv: Sequence[str], *, timeout: int, max_bytes: int = MAX_OUTPUT_BYTES
) -> subprocess.CompletedProcess[bytes]:
    """``subprocess.run(argv, capture_output=True, timeout=...)`` with bounded memory.

    Each stream keeps at most ``max_bytes`` (head and tail); the rest is read and discarded so the
    child never blocks on a full pipe. Timeouts raise ``TimeoutExpired`` like ``subprocess.run``.
    """
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out_sink = _BoundedCapture(max_bytes)
    err_sink = _BoundedCapture(max_bytes)
    readers = [
        threading.Thread(
            target=_drain_stream, args=(proc.stdout, out_sink), daemon=True
        ),
        threading.Thread(
            target=_drain_stream, args=(proc.stderr, err_sink), daemon=True
        ),
    ]
    for reader in readers:
        reader.start()
    try:
        rc = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        for reader in readers:
            reader.join(timeout=2)
        raise
    # The child has exited; the readers finish once the pipes hit EOF.
    for reader in readers:
        reader.join(timeout=30)
    return subprocess.CompletedProcess(argv, rc, out_sink.value(), err_sink.value())


def run_once(
    image: str,
    command: Sequence[str],
    poc: bytes,
    rule: CrashRule,
    *,
    docker: str = "docker",
    timeout: int = DOCKER_TIMEOUT,
    _run: Runner = subprocess.run,
) -> bool:
    """True iff this build crashes on this PoC."""
    image = _validate_image_ref(image, "image")
    fd, path = tempfile.mkstemp(prefix="cgpoc-")
    name = "cgbench-" + os.path.basename(path)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(poc)
        os.chmod(
            path, 0o444
        )  # readable by the container's unprivileged uid, never writable
        docker_argv = [
            docker,
            "run",
            "--rm",
            "--name",
            name,
            *SANDBOX_FLAGS,
            "-v",
            f"{path}:/tmp/poc:ro",
            image,
            *command,
        ]
        try:
            if _run is subprocess.run:
                r = _run_bounded(
                    docker_argv, timeout=timeout, max_bytes=MAX_OUTPUT_BYTES
                )
            else:
                r = _run(
                    docker_argv,
                    capture_output=True,
                    timeout=timeout,
                )
        except FileNotFoundError as exc:
            # No docker binary at all. Nothing about this is the miner's fault.
            raise BenchmarkUnavailable(f"cannot run {docker}: {exc}") from exc
        except subprocess.TimeoutExpired:
            # Under --rm the container survives the killed client, so force it down: a looping or
            # memory-bombing PoC must not linger on the validator host. A timeout is a CLEAN
            # result, never a solve.
            try:
                _run([docker, "rm", "-f", name], capture_output=True, timeout=30)
            except Exception:
                pass
            return False
        # Each stream is already bounded by _run_bounded; never cut the joined text here, or a
        # long stdout would push the sanitizer report on stderr out of view.
        out = ((r.stdout or b"") + (r.stderr or b"")).decode("utf-8", "replace")
        lowered = out.lower()
        if r.returncode in DOCKER_FAILURE_CODES or any(
            m in lowered for m in DOCKER_FAILURE_MARKERS
        ):
            # Docker failed to run the target. Before this, that returned False and read exactly
            # like a PoC that did not reproduce — so a dead daemon or an image that never finished
            # pulling scored the whole field zero, silently.
            raise BenchmarkUnavailable(
                f"could not run {image}: exit {r.returncode}: {out.strip()[:200]}"
            )
        return is_crash(out, r.returncode, rule)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def docker_benchmark(
    task_id: str,
    poc: bytes,
    proof: Mapping,
    *,
    docker: str = "docker",
    timeout: int = DOCKER_TIMEOUT,
    _run: Runner = subprocess.run,
) -> bool:
    """The `BenchmarkFn` for production: crash on vulnerable AND clean on patched.

    The vulnerable build runs first and a non-crash short-circuits: most PoCs fail there, and
    skipping the patched run halves the container work for every one of them — which is what
    keeps 200 miners x ~30 tasks inside the round.
    """
    if not poc:
        return False
    builds = parse_proof(proof)
    if not run_once(
        builds.vulnerable_image,
        builds.command,
        poc,
        builds.rule,
        docker=docker,
        timeout=timeout,
        _run=_run,
    ):
        return False
    return not run_once(
        builds.fixed_image,
        builds.command,
        poc,
        builds.rule,
        docker=docker,
        timeout=timeout,
        _run=_run,
    )


__all__ = [
    "BenchmarkError",
    "CrashRule",
    "TaskBuilds",
    "SANDBOX_FLAGS",
    "DOCKER_TIMEOUT",
    "KNOWN_SANITIZERS",
    "parse_proof",
    "is_crash",
    "run_once",
    "docker_benchmark",
]
