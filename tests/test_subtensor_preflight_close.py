"""Regression tests for VAL-SCF-004: deterministic Subtensor close on preflight paths."""

from __future__ import annotations

import contextlib
import sys
import types
from types import SimpleNamespace

import pytest

from scaffold import validator_thin as vt


class _FakeSubtensor:
    def __init__(self, *, fail_close: bool = False) -> None:
        self.closed = 0
        self.fail_close = fail_close

    def close(self) -> None:
        self.closed += 1
        if self.fail_close:
            raise RuntimeError("close failed")


class _SubstrateOnlySubtensor:
    def __init__(self) -> None:
        self.substrate = _FakeSubtensor()


def test_close_subtensor_handles_close_and_substrate_fallback_and_suppresses_errors():
    st = _FakeSubtensor()
    vt._close_subtensor(st)
    assert st.closed == 1

    st_err = _FakeSubtensor(fail_close=True)
    vt._close_subtensor(st_err)
    assert st_err.closed == 1

    sub_only = _SubstrateOnlySubtensor()
    vt._close_subtensor(sub_only)
    assert sub_only.substrate.closed == 1

    vt._close_subtensor(None)


def test_prepare_tick_preflight_closes_prior_and_closes_on_validation_error(monkeypatch):
    first = _FakeSubtensor()
    second = _FakeSubtensor()
    third = _FakeSubtensor()
    queue = [
        SimpleNamespace(subtensor=first),
        SimpleNamespace(subtensor=second),
        SimpleNamespace(subtensor=third),
    ]
    monkeypatch.setattr(vt, "chain_preflight", lambda **_: queue.pop(0))
    monkeypatch.setattr(vt, "_validate_resolved_chain_contract", lambda *a, **kw: None)
    monkeypatch.setattr(vt, "_bind_submission_identity", lambda *a, **kw: None)

    args = SimpleNamespace(
        offline=False,
        network="finney",
        netuid=94,
        wallet_name="w",
        wallet_hotkey="hk",
    )

    vt._prepare_tick_preflight(args)
    assert args._tick_preflight.subtensor is first
    assert first.closed == 0

    # Second call closes the previous preflight's subtensor before replacing it.
    vt._prepare_tick_preflight(args)
    assert first.closed == 1
    assert args._tick_preflight.subtensor is second
    assert second.closed == 0

    # Validation failure closes both the prior and the newly created preflight.
    def _boom(*_a, **_kw):
        raise vt.wire.VectorError("bad contract")

    monkeypatch.setattr(vt, "_validate_resolved_chain_contract", _boom)
    with pytest.raises(vt.wire.VectorError, match="bad contract"):
        vt._prepare_tick_preflight(args)
    assert second.closed == 1
    assert third.closed == 1
    assert args._tick_preflight is None


def test_tick_closes_preflight_on_success_and_exception(monkeypatch):
    created: list[_FakeSubtensor] = []

    def _fake_preflight(**_):
        st = _FakeSubtensor()
        created.append(st)
        return SimpleNamespace(subtensor=st)

    monkeypatch.setattr(vt, "chain_preflight", _fake_preflight)
    monkeypatch.setattr(vt, "_validate_resolved_chain_contract", lambda *a, **kw: None)
    monkeypatch.setattr(vt, "_bind_submission_identity", lambda *a, **kw: None)
    monkeypatch.setattr(vt, "_thin_tick_lock", lambda _a: contextlib.nullcontext())

    args = SimpleNamespace(
        provenance="shadow",
        publisher_url="https://example.invalid/vector.json",
        offline=False,
        broadcast=False,
        network="finney",
        netuid=94,
        wallet_name="w",
        wallet_hotkey="hk",
    )

    monkeypatch.setattr(vt, "_thin_tick_locked", lambda _a: True)
    assert vt.tick(args) is True
    assert len(created) == 1
    assert created[0].closed == 1
    assert args._tick_preflight is None

    def _fail_locked(_a):
        raise RuntimeError("boom inside tick")

    monkeypatch.setattr(vt, "_thin_tick_locked", _fail_locked)
    with pytest.raises(RuntimeError, match="boom inside tick"):
        vt.tick(args)
    assert len(created) == 2
    assert created[1].closed == 1
    assert args._tick_preflight is None


def test_chain_preflight_unbounded_closes_subtensor_on_mid_preflight_error(monkeypatch):
    fake_st = _FakeSubtensor()
    fake_bt = types.SimpleNamespace(
        wallet=lambda **_: SimpleNamespace(hotkey=SimpleNamespace(ss58_address="hk")),
        subtensor=lambda **_: fake_st,
    )
    monkeypatch.setitem(sys.modules, "bittensor", fake_bt)
    monkeypatch.setattr(
        vt,
        "_finalized_chain_head",
        lambda _st: (_ for _ in ()).throw(RuntimeError("rpc error")),
    )

    with pytest.raises(RuntimeError, match="rpc error"):
        vt._chain_preflight_unbounded(
            network="finney",
            netuid=94,
            wallet_name="w",
            wallet_hotkey="hk",
        )
    assert fake_st.closed == 1


def test_reconcile_launch_transition_closes_preflight_on_error(monkeypatch):
    fake_st = _FakeSubtensor()
    monkeypatch.setattr(
        vt,
        "chain_preflight",
        lambda **_: SimpleNamespace(subtensor=fake_st),
    )
    monkeypatch.setattr(
        vt,
        "_validate_resolved_chain_contract",
        lambda *a, **kw: (_ for _ in ()).throw(vt.wire.VectorError("stop")),
    )
    args = SimpleNamespace(
        network="finney", netuid=94, wallet_name="w", wallet_hotkey="hk"
    )
    with pytest.raises(vt.wire.VectorError, match="stop"):
        vt.reconcile_launch_transition(args)
    assert fake_st.closed == 1
