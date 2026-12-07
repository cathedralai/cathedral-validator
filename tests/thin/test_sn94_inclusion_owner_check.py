"""SN94 receipt proof checks the subnet owner at the inclusion block; UID30 descendant reads use netuid 94."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from cathedral_thin.independent_runtime.direct_contract import (
    NETUID,
    SUBNET_OWNER_BURN_HOTKEYS,
)
from scaffold import validator_thin as vt

# Test fixture only: the live SN94 owner as the shipped direct contract pins it.
# The validator itself never uses a constant; it reads the owner from chain.
SN94_OWNER = SUBNET_OWNER_BURN_HOTKEYS[NETUID]


def _fake_finalized_subtensor(
    *,
    block_number: int,
    block_hash: str,
    extrinsic_hash: str,
    validator_hotkey: str,
    version_key: int,
    wire_uids: list[int],
    wire_weights: list[int],
    uid_hotkeys: dict[int, str],
    inclusion_owner_hotkey: str,
) -> SimpleNamespace:
    ordered_uids = sorted(uid_hotkeys)
    ordered_hotkeys = [uid_hotkeys[u] for u in ordered_uids]
    permits = [hk == validator_hotkey for hk in ordered_hotkeys]
    metagraph = SimpleNamespace(
        uids=ordered_uids,
        hotkeys=ordered_hotkeys,
        validator_permit=permits,
        block=block_number,
    )
    extrinsic_entry = {
        "extrinsic_hash": extrinsic_hash,
        "address": validator_hotkey,
        "call": {
            "call_module": "SubtensorModule",
            "call_function": "set_mechanism_weights",
            "call_args": [
                {"name": "netuid", "value": 94},
                {"name": "mecid", "value": 0},
                {"name": "version_key", "value": version_key},
                {"name": "dests", "value": wire_uids},
                {"name": "weights", "value": wire_weights},
            ],
        },
    }

    class _FakeSubstrate:
        def get_chain_finalised_head(self) -> str:
            return block_hash

        def get_block_number(self, _hash: str) -> int:
            return block_number

        def get_block_hash(self, _num: int) -> str:
            return block_hash

        def get_block(self, *, block_hash: str) -> dict[str, Any]:
            return {"extrinsics": [SimpleNamespace(value=extrinsic_entry)]}

        def retrieve_extrinsic_by_hash(self, _bh: str, _eh: str) -> SimpleNamespace:
            return SimpleNamespace(
                is_success=True,
                error_message=None,
                extrinsic_idx=0,
            )

    class _FakeSubtensor:
        def __init__(self) -> None:
            self.substrate = _FakeSubstrate()
            self.owner_queries: list[tuple[int, int]] = []

        def metagraph(self, _netuid: int, *, block: int) -> SimpleNamespace:
            assert block == block_number
            return metagraph

        def get_subnet_owner_hotkey(self, netuid: int, *, block: int) -> str:
            self.owner_queries.append((netuid, block))
            return inclusion_owner_hotkey

    return _FakeSubtensor()  # type: ignore[return-value]


def _run_sn94_set_weights(
    monkeypatch: pytest.MonkeyPatch,
    *,
    inclusion_owner_hotkey: str,
    preflight_owner_hotkey: str = SN94_OWNER,
) -> tuple[vt.ChainSubmission, Any]:
    block_number = 9_671_086
    block_hash = "0x" + "ab" * 32
    extrinsic_hash = "0x" + "cd" * 32
    attempt_id = "sha256:" + "11" * 32
    validator_hotkey = "5ValidatorHotkeyForTest11111111111111111111111111"
    miner_hotkey = "5MinerHotkeyForTest111111111111111111111111111111"
    uid_weights = {7: 1.0}
    wire_uids, wire_values = vt._wire_weights([7], [1.0])
    uid_hotkeys = {1: validator_hotkey, 7: miner_hotkey}

    subtensor = _fake_finalized_subtensor(
        block_number=block_number,
        block_hash=block_hash,
        extrinsic_hash=extrinsic_hash,
        validator_hotkey=validator_hotkey,
        version_key=vt._weight_version_key(),
        wire_uids=wire_uids,
        wire_weights=wire_values,
        uid_hotkeys=uid_hotkeys,
        inclusion_owner_hotkey=inclusion_owner_hotkey,
    )
    preflight = vt.ChainPreflight(
        wallet=object(),
        subtensor=subtensor,
        hotkey_to_uid={validator_hotkey: 1, miner_hotkey: 7},
        validator_hotkey=validator_hotkey,
        validator_uid=1,
        block=block_number - 1,
        min_allowed_weights=1,
        max_weight_limit=1.0,
        commit_reveal_enabled=False,
        genesis_hash=vt.FINNEY_GENESIS_HASH,
        subnet_owner_hotkey=preflight_owner_hotkey,
    )
    contract_kwargs: dict[str, Any] = {
        "state_file": "/tmp/nonexistent-state.json",
        "netuid": 94,
        "network": "finney",
        "wallet_name": "validator",
        "wallet_hotkey": "default",
    }
    runtime_contract = SimpleNamespace(**contract_kwargs)

    monkeypatch.setattr(
        vt,
        "_submission_state_path",
        lambda _args: Path("/tmp/nonexistent-journal.json"),
    )
    monkeypatch.setattr(
        vt,
        "_read_state",
        lambda _path: {"submission_pending_id": attempt_id},
    )
    monkeypatch.setattr(vt, "_authorize_sn94_chain_submission", lambda *_a, **_k: None)
    monkeypatch.setattr(vt, "_validate_chain_constraints", lambda *_a, **_k: None)
    monkeypatch.setattr(
        vt,
        "_submit_exact_sn94_extrinsic",
        lambda *_a, **_k: SimpleNamespace(
            is_success=True,
            error_message=None,
            extrinsic_hash=extrinsic_hash,
            block_hash=block_hash,
            block_number=block_number,
        ),
    )
    monkeypatch.setattr(
        vt, "_record_pending_submission_receipt", lambda *_a, **_k: None
    )
    monkeypatch.setattr(vt, "_record_pending_proof_status", lambda *_a, **_k: None)

    submission = vt.set_weights_on_chain(
        uid_weights,
        network="finney",
        netuid=94,
        wallet_name="validator",
        wallet_hotkey="default",
        broadcast=True,
        preflight=preflight,
        uid_hotkeys=uid_hotkeys,
        runtime_contract=runtime_contract,
    )
    return submission, subtensor


def test_expected_inclusion_owner_comes_from_preflight_chain_read() -> None:
    assert (
        vt._expected_inclusion_subnet_owner_hotkey(netuid=39, preflight=None)
        == vt.SN39_BURN_HOTKEY
    )
    other = "5OtherOwnerHotkeyForTest11111111111111111111111111"
    assert (
        vt._expected_inclusion_subnet_owner_hotkey(
            netuid=94, preflight=SimpleNamespace(subnet_owner_hotkey=other)
        )
        == other
    )
    # No owner in the preflight: the check stays off, as before.
    assert (
        vt._expected_inclusion_subnet_owner_hotkey(
            netuid=94, preflight=SimpleNamespace(subnet_owner_hotkey="")
        )
        is None
    )
    assert vt._expected_inclusion_subnet_owner_hotkey(netuid=94, preflight=None) is None
    assert (
        vt._expected_inclusion_subnet_owner_hotkey(
            netuid=1, preflight=SimpleNamespace(subnet_owner_hotkey=other)
        )
        is None
    )
    assert not hasattr(vt, "SN94_SUBNET_OWNER_HOTKEY")


def test_set_weights_on_chain_sn94_passes_when_inclusion_owner_matches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    submission, subtensor = _run_sn94_set_weights(
        monkeypatch,
        inclusion_owner_hotkey=SN94_OWNER,
    )
    assert submission.success is True
    assert submission.finalized is True
    assert subtensor.owner_queries == [(94, 9_671_086)]


def test_set_weights_on_chain_sn94_follows_a_rotated_owner_from_preflight(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rotated = "5RotatedOwnerHotkeyForTest111111111111111111111111"
    submission, _ = _run_sn94_set_weights(
        monkeypatch,
        inclusion_owner_hotkey=rotated,
        preflight_owner_hotkey=rotated,
    )
    assert submission.finalized is True


def test_set_weights_on_chain_sn94_fails_closed_when_inclusion_owner_mismatches(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(
        vt._PostSignedSubmissionMismatch,
        match="subnet owner at inclusion",
    ):
        _run_sn94_set_weights(
            monkeypatch,
            inclusion_owner_hotkey=vt.SN39_BURN_HOTKEY,
        )


def test_set_weights_on_chain_sn94_without_preflight_owner_keeps_old_behaviour(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    submission, subtensor = _run_sn94_set_weights(
        monkeypatch,
        inclusion_owner_hotkey=vt.SN39_BURN_HOTKEY,
        preflight_owner_hotkey="",
    )
    assert submission.finalized is True
    assert subtensor.owner_queries == []


def test_require_reviewed_uid30_finalized_descendant_queries_netuid_94(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = datetime.now(UTC)
    mapping_block = 9_671_000
    mapping_hash = "0x" + "11" * 32
    latest_block = mapping_block + 1
    latest_hash = "0x" + "22" * 32
    target_uid = 42
    mortal = 64
    next_epoch = mapping_block + 500
    preview_digest = "a" * 64
    attempt_id = "sha256:" + "33" * 32

    recorded_queries: list[dict[str, Any]] = []

    class _FakeSubstrate:
        def get_block_hash(self, block_num: int) -> str:
            assert block_num == mapping_block
            return mapping_hash

        def get_block_header(self, *, block_hash: str) -> dict[str, Any]:
            assert block_hash == latest_hash
            return {"header": {"parentHash": mapping_hash}}

        def query(
            self,
            *,
            module: str,
            storage_function: str,
            params: list[Any],
            block_hash: str,
        ) -> Any:
            recorded_queries.append(
                {
                    "module": module,
                    "storage_function": storage_function,
                    "params": params,
                    "block_hash": block_hash,
                }
            )
            if (
                storage_function == "Uids"
                and params[1] == vt.SN39_UID30_LAUNCH_VALIDATOR_HOTKEY
            ):
                return SimpleNamespace(value=vt.SN39_UID30_LAUNCH_VALIDATOR_UID)
            if (
                storage_function == "Keys"
                and params[1] == vt.SN39_UID30_LAUNCH_VALIDATOR_UID
            ):
                return SimpleNamespace(value=vt.SN39_UID30_LAUNCH_VALIDATOR_HOTKEY)
            if (
                storage_function == "Uids"
                and params[1] == vt.SN39_UID30_LAUNCH_MINER_HOTKEY
            ):
                return SimpleNamespace(value=target_uid)
            if storage_function == "Keys" and params[1] == target_uid:
                return SimpleNamespace(value=vt.SN39_UID30_LAUNCH_MINER_HOTKEY)
            raise AssertionError(f"unexpected query: {storage_function} {params}")

    preflight = vt.ChainPreflight(
        wallet=SimpleNamespace(
            hotkey=SimpleNamespace(ss58_address=vt.SN39_UID30_LAUNCH_VALIDATOR_HOTKEY)
        ),
        subtensor=SimpleNamespace(substrate=_FakeSubstrate()),
        hotkey_to_uid={
            vt.SN39_UID30_LAUNCH_VALIDATOR_HOTKEY: vt.SN39_UID30_LAUNCH_VALIDATOR_UID,
            vt.SN39_UID30_LAUNCH_MINER_HOTKEY: target_uid,
        },
        validator_hotkey=vt.SN39_UID30_LAUNCH_VALIDATOR_HOTKEY,
        validator_uid=vt.SN39_UID30_LAUNCH_VALIDATOR_UID,
        block=mapping_block,
        finalized_hash=mapping_hash,
        min_allowed_weights=1,
        max_weight_limit=1.0,
        commit_reveal_enabled=False,
        genesis_hash=vt.FINNEY_GENESIS_HASH,
        subnet_owner_hotkey=SN94_OWNER,
        next_epoch_start_block=next_epoch,
        replacement_safe_hotkeys=frozenset({vt.SN39_UID30_LAUNCH_MINER_HOTKEY}),
    )
    identity = {
        "uid30_launch_preview_sha256": "sha256:" + preview_digest,
        "continuous_authorization": None,
        "zero_burn_uid30_launch": True,
        "subnet_owner_hotkey": SN94_OWNER,
        "mapping_block": mapping_block,
        "source_epoch": mapping_block,
        "uid_weights": [[target_uid, 1.0]],
        "uid_hotkeys": [[target_uid, vt.SN39_UID30_LAUNCH_MINER_HOTKEY]],
        "uid_safety": {
            "schema": "cathedral_sn39_uid_safety_v2",
            "stability_basis": "operator_controlled_coldkeys",
            "excluded_hotkeys": [],
            "registration": {
                "replacement_safe_hotkeys": [vt.SN39_UID30_LAUNCH_MINER_HOTKEY],
            },
            "rotation": {
                "status": vt.PASS,
                "mapping_block": mapping_block,
                "mapping_block_hash": mapping_hash,
                "mortal_period_blocks": mortal,
                "era_last_block": mapping_block + mortal - 1,
                "targets": [
                    {
                        "uid": target_uid,
                        "hotkey": vt.SN39_UID30_LAUNCH_MINER_HOTKEY,
                        "registration_replacement_safe": True,
                        "pending_coldkey_swap": None,
                    }
                ],
            },
        },
        "inclusion_policy": {
            "valid_from_block": mapping_block,
            "valid_until_block": mapping_block + mortal * 4,
            "valid_from_time": (now - timedelta(minutes=5)).strftime(
                "%Y-%m-%dT%H:%M:%S.000Z"
            ),
            "valid_until_time": (now + timedelta(minutes=30)).strftime(
                "%Y-%m-%dT%H:%M:%S.000Z"
            ),
            "require_commit_reveal_disabled": True,
            "expected_next_epoch_start_block": next_epoch,
            "mortal_period_blocks": mortal,
        },
        "next_epoch_start_block": next_epoch,
    }
    state = {
        "submission_pending_id": attempt_id,
        "submission_pending_phase": "unsigned_reserved",
        "submission_pending_broadcast_intent": None,
        "submission_pending_receipt_candidate": None,
        "submission_pending_proof_status": None,
        "submission_launch_attempt_ids": [],
        "submission_pending_lane": "authority",
        "submission_pending_identity": identity,
        "submission_genesis_hash": vt.FINNEY_GENESIS_HASH,
        "provenance_netuid": 94,
        "submission_validator_hotkey": vt.SN39_UID30_LAUNCH_VALIDATOR_HOTKEY,
        "submission_pending_launch_attempt": True,
        "submission_pending_launch_budget_limit": 1,
        "submission_pending_budget_scope": "launch_full_gate",
        "submission_pending_budget_limit": 1,
    }
    runtime_contract = SimpleNamespace(
        require_full_provenance_for_broadcast=True,
        max_submissions=1,
        _continuous_submission_authorization=None,
        _uid30_reviewed_preview_sha256=preview_digest,
    )
    monkeypatch.setattr(
        vt,
        "_submission_state_path",
        lambda _args: Path("/tmp/nonexistent-journal.json"),
    )
    monkeypatch.setattr(vt, "_read_state", lambda _path: state)
    monkeypatch.setattr(
        vt, "_strict_zero_burn_uid30_owner", lambda _id, lane: SN94_OWNER
    )

    vt._require_reviewed_uid30_finalized_descendant(
        preflight,
        runtime_contract=runtime_contract,
        attempt_id=attempt_id,
        latest_finalized_block=latest_block,
        latest_finalized_hash=latest_hash,
        wire_uids=[target_uid],
        wire_weights=[65535],
        version_key=vt.SN39_UID30_LAUNCH_VERSION_KEY,
        mortal_period_blocks=mortal,
    )
    assert len(recorded_queries) == 4
    assert all(q["params"][0] == 94 for q in recorded_queries)
