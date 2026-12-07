"""Regression tests for VAL-SCF-005: bounded LRU caches and refresh concurrency cap."""

from __future__ import annotations

import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

from scaffold.publisher.app import _SoftTtlCache, build_app


def test_soft_ttl_cache_evicts_lru_entries_above_max_entries() -> None:
    cache = _SoftTtlCache("lru-test", ttl_secs=60.0, max_entries=3)
    for key in ("k1", "k2", "k3"):
        val, status = cache.get(key, lambda k=key: {"k": k})
        assert status == "cold"
        assert val == {"k": key}

    # Touch k1 so k2 becomes least-recently used
    val, status = cache.get("k1", lambda: {"k": "unexpected"})
    assert status == "hit"
    assert val == {"k": "k1"}

    # Inserting k4 must evict k2 and keep cache bounded at 3
    val, status = cache.get("k4", lambda: {"k": "k4"})
    assert status == "cold"
    assert val == {"k": "k4"}
    assert len(cache._entries) == 3
    assert "k2" not in cache._entries
    assert set(cache._entries) == {"k1", "k3", "k4"}


def test_soft_ttl_cache_bounds_concurrent_cold_async_refreshes() -> None:
    gate = threading.Event()
    started = threading.Event()
    lock = threading.Lock()
    active = {"now": 0, "peak": 0, "total": 0}

    def slow_builder(key: str) -> dict[str, str]:
        with lock:
            active["now"] += 1
            active["total"] += 1
            active["peak"] = max(active["peak"], active["now"])
            if active["total"] >= 2:
                started.set()
        try:
            gate.wait(5.0)
            return {"key": key}
        finally:
            with lock:
                active["now"] -= 1

    cache = _SoftTtlCache(
        "cap-test",
        ttl_secs=60.0,
        max_entries=16,
        max_concurrent_refreshes=2,
    )

    statuses = []
    for i in range(20):
        k = f"hotkey-{i}"
        _val, status = cache.get(
            k,
            lambda key=k: slow_builder(key),
            cold_async=True,
            cold_value={"warming": True},
        )
        statuses.append(status)

    assert started.wait(2.0)
    # Only 2 refreshes were spawned; the remaining 18 returned degraded immediately
    assert statuses.count("warming") == 2
    assert statuses.count("degraded") == 18
    assert active["peak"] <= 2
    assert len(cache._entries) == 2

    gate.set()
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and cache._inflight_refreshes > 0:
        time.sleep(0.02)
    assert cache._inflight_refreshes == 0

    # Positive control: once slots free up, a new key warms and completes cleanly
    val, status = cache.get(
        "hotkey-fresh",
        lambda: {"key": "hotkey-fresh"},
        cold_async=True,
        cold_value={"warming": True},
    )
    assert status == "warming"
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        val, status = cache.get(
            "hotkey-fresh",
            lambda: {"key": "hotkey-fresh"},
            cold_async=True,
            cold_value={"warming": True},
        )
        if status == "hit":
            break
        time.sleep(0.02)
    assert status == "hit"
    assert val == {"key": "hotkey-fresh"}


def test_leaderboard_explain_rejects_malformed_hotkey_and_accepts_valid(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("CATHEDRAL_SERVICE_ROLE", "all")
    monkeypatch.setenv("CATHEDRAL_RATELIMIT_RPM", "0")
    monkeypatch.setenv("CATHEDRAL_CNF_TOKEN_SECRET", "test-secret")
    app = build_app(
        database_path=str(tmp_path / "pub.sqlite"),
        signing_key_hex="11" * 32,
    )
    client = TestClient(app)

    for bad_hk in ("a" * 129, "bad hotkey with spaces", "bad\nkey", "../etc/passwd"):
        resp = client.get("/v1/leaderboard/explain", params={"miner_hotkey": bad_hk})
        assert resp.status_code == 400

    # Positive control: valid hotkey format succeeds
    ok = client.get(
        "/v1/leaderboard/explain",
        params={"miner_hotkey": "5FQsFkui1UvS7S7Sf3JAqN9FPCR7RmufSEZTGuVPPN5EDmsN"},
    )
    assert ok.status_code == 200
    assert (
        ok.json()["miner_hotkey"]
        == "5FQsFkui1UvS7S7Sf3JAqN9FPCR7RmufSEZTGuVPPN5EDmsN"
    )


def test_v2_receipts_epoch_rejects_negative_and_accepts_valid(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv("CATHEDRAL_SERVICE_ROLE", "all")
    monkeypatch.setenv("CATHEDRAL_RATELIMIT_RPM", "0")
    monkeypatch.setenv("CATHEDRAL_V2_ENABLED", "true")
    monkeypatch.setenv("CATHEDRAL_V2_ADMIN_TOKEN", "test-admin-token")
    monkeypatch.setenv("CATHEDRAL_CNF_TOKEN_SECRET", "test-secret")
    monkeypatch.setenv("CATHEDRAL_V2_PERMINER_ENABLED", "1")
    monkeypatch.setenv("CATHEDRAL_V2_PERMINER_SEED_SECRET", "receipts-test-seed")
    app = build_app(
        database_path=str(tmp_path / "pub-v2.sqlite"),
        signing_key_hex="22" * 32,
    )
    client = TestClient(app)

    bad = client.get("/v2/receipts/epochs/-1")
    assert bad.status_code == 400

    # Positive control: valid non-negative epoch works
    ok = client.get("/v2/receipts/epochs/0")
    assert ok.status_code == 200
    assert ok.json()["epoch"] == 0
