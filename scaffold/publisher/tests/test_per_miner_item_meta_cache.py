"""Tests for VAL-SCF-020: memory-bounded per_miner.item_meta cache and complete cache key."""
from __future__ import annotations

from scaffold.publisher import per_miner as pm


def test_item_meta_cache_is_bounded_and_supports_cache_clear(monkeypatch):
    monkeypatch.setenv("CATHEDRAL_PUBLISHER_SEED_SECRET", "seed-bound-test-1")
    monkeypatch.setenv("CATHEDRAL_V2_REAL_FRACTION", "0")
    pm.item_meta.cache_clear()

    info = pm.item_meta.cache_info()
    assert info.maxsize is not None
    assert info.maxsize <= 2048
    assert info.maxsize == pm._ITEM_META_CACHE_MAXSIZE  # noqa: SLF001

    first = pm.item_meta("hk-bound", 100, 1, 0)
    second = pm.item_meta("hk-bound", 100, 1, 0)
    assert first == second
    assert pm.item_meta.cache_info().hits >= 1
    assert pm.item_meta.cache_info().currsize == 1

    pm.item_meta.cache_clear()
    assert pm.item_meta.cache_info().currsize == 0


def test_item_meta_cache_invalidates_on_seed_secret_rotation(monkeypatch):
    monkeypatch.setenv("CATHEDRAL_V2_REAL_FRACTION", "0")
    monkeypatch.setenv("CATHEDRAL_PUBLISHER_SEED_SECRET", "secret-alpha")
    pm.item_meta.cache_clear()

    cid_a, sha_a, nvars_a, is_real_a, cnf_a = pm.item_meta("hk-rot", 200, 1, 1)
    assert is_real_a is False

    # Rotate seed secret WITHOUT calling cache_clear() -> must NOT return stale CNF/cid
    monkeypatch.setenv("CATHEDRAL_PUBLISHER_SEED_SECRET", "secret-beta")
    cid_b, sha_b, nvars_b, is_real_b, cnf_b = pm.item_meta("hk-rot", 200, 1, 1)
    assert cid_b != cid_a
    assert sha_b != sha_a
    assert cnf_b != cnf_a
    assert nvars_a == nvars_b


def test_item_meta_cache_invalidates_on_real_fraction_and_shape_and_method(monkeypatch):
    monkeypatch.setenv("CATHEDRAL_PUBLISHER_SEED_SECRET", "secret-dims")
    monkeypatch.setenv("CATHEDRAL_V2_REAL_FRACTION", "0.0")
    pm.item_meta.cache_clear()

    _, sha_planted, nvars_1, is_real_1, _ = pm.item_meta("hk-dim", 300, 1, 2)
    assert is_real_1 is False

    # Flip real_fraction -> 1.0 without clearing cache
    monkeypatch.setenv("CATHEDRAL_V2_REAL_FRACTION", "1.0")
    _, sha_real, _, is_real_2, _ = pm.item_meta("hk-dim", 300, 1, 2)
    assert is_real_2 is True
    assert sha_real != sha_planted

    # Flip back to planted and change shape_for(tier) without clearing cache
    monkeypatch.setenv("CATHEDRAL_V2_REAL_FRACTION", "0.0")
    monkeypatch.setattr(pm, "shape_for", lambda tier: (nvars_1 + 10, (nvars_1 + 10) * 4))
    _, sha_resized, nvars_resized, _, _ = pm.item_meta("hk-dim", 300, 1, 2)
    assert nvars_resized == nvars_1 + 10
    assert sha_resized != sha_planted

    # Change method_for(tier) without clearing cache
    monkeypatch.setattr(pm, "method_for", lambda tier: "ajm" if tier == 1 else "biased")
    _, sha_method, _, _, _ = pm.item_meta("hk-dim", 300, 1, 2)
    assert sha_method != sha_resized
