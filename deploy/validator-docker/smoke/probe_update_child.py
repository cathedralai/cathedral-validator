#!/usr/bin/python3.12
"""Smoke-only updater entry for prove_isolated_update.py. No network.

PID1 starts this exactly as it starts container_update.py (same argv, same
user, same capabilities). It records who it runs as and whether it can read
either hotkey path, points the signed updater's HTTPS fetch at a local feed,
and then runs the image's real container_update.main.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, "/usr/local/lib/cathedral-container")

import container_update  # noqa: E402
from cathedral_thin.independent_runtime import updater as updater_module  # noqa: E402

FEED = Path("/tmp/cathedral-probe-feed")
HOTKEY_PATHS = {
    "secrets_hotkey_readable": Path("/run/secrets/hotkey"),
    "validator_hotkey_readable": Path(
        "/run/cathedral-validator-wallet/validator/hotkeys/default"
    ),
}


def _local_fetch(url: str, *, maximum_bytes: int, **_ignored: object) -> bytes:
    name = "metadata.json" if url.endswith(".json") else "archive.tar.gz"
    body = (FEED / name).read_bytes()
    if len(body) > maximum_bytes:
        raise updater_module.UpdateRefused("probe feed body is too large")
    return body


def _readable(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            handle.read(1)
    except OSError:
        return False
    return True


def _effective_caps() -> int:
    for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines():
        if line.startswith("CapEff:"):
            return int(line.split()[1], 16)
    return -1


def main(argv: list[str]) -> int:
    state_root = next(
        Path(value.split("=", 1)[1])
        for value in argv
        if value.startswith("--state-root=")
    )
    record: dict[str, object] = {
        "euid": os.geteuid(),
        "egid": os.getegid(),
        "cap_eff": _effective_caps(),
        **{key: _readable(path) for key, path in HOTKEY_PATHS.items()},
        "argv": argv,
    }
    updater_module.fetch_bounded_https = _local_fetch
    try:
        code = container_update.main(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
    record["exit"] = code
    marker = state_root / f"probe-child-{time.time_ns()}.json"
    marker.write_text(json.dumps(record, sort_keys=True) + "\n", encoding="ascii")
    return code


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
