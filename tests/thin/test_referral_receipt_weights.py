"""Refer and Earn receipts as an SN94 weight source (off in this release)."""

from __future__ import annotations

import base64
import json
from dataclasses import replace
from fractions import Fraction
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import test_direct_validator as base
from cathedral_thin.independent.constants import W
from cathedral_thin.independent_runtime import direct_contract as contract
from cathedral_thin.independent_runtime import direct_validator as runtime
from cathedral_thin.independent_runtime import referral_receipts as referrals
from cathedral_thin.independent_runtime.direct_contract import DirectValidatorError
from cathedral_thin.independent_runtime.direct_writer import STATUS_CONFIRMED
from cathedral_thin.independent_runtime.escape_receipts import (
    CONTEST_SIGNER_SET_SCHEMA,
    EscapeReceiptError,
    canonical_bytes,
    parse_contest_signers,
)

GOLDEN = Path(__file__).parent / "fixtures" / "referral_feed_golden.json"
NOW = 1_800_000_000
DAY = 24 * 3600
ALPHA = 1_000_000_000  # rao
EARNER, EARNER_UID = "5Earner", 23
OTHER, OTHER_UID = "5Other", 24
TEST_KEY = Ed25519PrivateKey.from_private_bytes(b"\x07" * 32)
BUDGET = int(contract.REFERRAL_LANE_SHARE * W)
WINDOW_RAO = contract.MINER_ALPHA_RAO_PER_BLOCK * contract.REFERRAL_PAY_WINDOW_BLOCKS
SIGNERS = parse_contest_signers(
    {
        "schema": CONTEST_SIGNER_SET_SCHEMA,
        "keys": [
            {
                "id": "test",
                "not_before": 0,
                "pubkey_b64": base64.b64encode(
                    TEST_KEY.public_key().public_bytes_raw()
                ).decode("ascii"),
            }
        ],
    }
)


def receipt(
    number: int = 1, *, person: int = 1, key: Ed25519PrivateKey = TEST_KEY, **changes
) -> dict[str, object]:
    body: dict[str, object] = {
        "schema": "cathedral_referral_receipt_v0",
        "receipt_id": f"receipt{number:012d}",
        "person_id": f"person{person:012d}",
        "miner_hotkey": EARNER,
        "offer": "customer",
        "usd_cents": 1_000,
        "person_total_usd_cents": 1_000,
        "alpha_rao": 10 * ALPHA,
        "approved_at": NOW - DAY,
        **changes,
    }
    sig = base64.b64encode(key.sign(canonical_bytes(body))).decode("ascii")
    return {**body, "sig": sig, "key_id": "test", "signer": "control_plane"}


def score(*receipts, now: float = NOW):
    return referrals.score_referral_receipts(
        receipts,
        registered={EARNER: EARNER_UID, OTHER: OTHER_UID, base.VALIDATOR: 7},
        validator_uid=7,
        now=now,
        signers=SIGNERS,
    )


@pytest.fixture
def test_signer(monkeypatch) -> None:
    monkeypatch.setattr(referrals, "PINNED_CONTEST_SIGNERS", SIGNERS)


@pytest.fixture
def enforced(monkeypatch, test_signer) -> None:
    monkeypatch.setattr(contract, "REFERRAL_LANE_MODE", "enforce")


def machine_plan():
    snap = base.snapshot()
    snap = replace(
        snap,
        registered_hotkeys={
            **snap.registered_hotkeys,
            EARNER: EARNER_UID,
            OTHER: OTHER_UID,
        },
    )
    return base.build_direct_plan(snap, base.round_result(base.machine_row("1")))


def apply(plan, *receipts, mode: str = "enforce", **kwargs):
    kwargs.setdefault("load", lambda _source: list(receipts))
    return runtime.apply_referral_receipts(
        plan, "/unused", mode=mode, now=NOW, **kwargs
    )


def vector(plan) -> dict[int, int]:
    return dict(zip(plan.wire_uids, plan.wire_weights, strict=True))


# --- what this release ships -------------------------------------------------


def test_the_lane_ships_off_with_a_one_hundred_dollar_cap() -> None:
    assert contract.REFERRAL_LANE_MODE == "off"
    assert contract.REFERRAL_FEED_DEFAULT_SOURCE is None
    assert referrals.MAX_USD_CENTS_PER_PERSON == 100 * 100
    assert contract.REFERRAL_LANE_SHARE == Fraction(1, 20)


def test_an_off_lane_never_reads_the_feed() -> None:
    with pytest.raises(DirectValidatorError, match="does not read the feed"):
        runtime.apply_referral_receipts(machine_plan(), "/unused", mode="off")


def test_a_plan_that_owes_nothing_names_no_referral() -> None:
    planned = machine_plan()
    assert "referral" not in planned.identity()
    assert planned.expected_vector() == (planned.wire_uids, planned.wire_weights)


# --- the amount paid ---------------------------------------------------------


def test_one_small_claim_is_paid_its_amount_not_the_whole_lane() -> None:
    lane = contract.referral_lane_weights([(EARNER_UID, 10 * ALPHA)], {EARNER_UID: "a"})
    assert 0 < lane[EARNER_UID] < BUDGET // 50
    paid = Fraction(lane[EARNER_UID], W) * WINDOW_RAO
    one_unit = Fraction(WINDOW_RAO, W)
    assert 10 * ALPHA - one_unit < paid <= 10 * ALPHA


def test_an_over_full_lane_is_split_by_amount_and_never_grows() -> None:
    capacity = contract.referral_lane_capacity_rao()
    rows = [(EARNER_UID, capacity), (OTHER_UID, capacity * 3)]
    lane = contract.referral_lane_weights(rows, {EARNER_UID: "a", OTHER_UID: "b"})
    assert sum(lane.values()) == BUDGET
    assert abs(lane[OTHER_UID] - 3 * lane[EARNER_UID]) <= 3


def test_an_amount_too_small_to_weigh_pays_zero_not_more() -> None:
    assert contract.referral_lane_weights([(EARNER_UID, 1)], {EARNER_UID: "a"}) == {
        EARNER_UID: 0
    }


# --- who may be paid ---------------------------------------------------------


def test_receipts_add_up_per_hotkey() -> None:
    scored = score(
        receipt(1),
        receipt(2, offer="video", usd_cents=5_000, person_total_usd_cents=6_000),
        receipt(3, person=2, miner_hotkey=OTHER, alpha_rao=5 * ALPHA),
    )
    assert scored.rao_by_uid == ((EARNER_UID, 20 * ALPHA), (OTHER_UID, 5 * ALPHA))
    assert scored.refused == {}


def test_a_person_total_over_one_hundred_dollars_is_refused() -> None:
    scored = score(
        receipt(1, person_total_usd_cents=10_000),
        receipt(2, person=2, person_total_usd_cents=10_001),
    )
    assert len(scored.accepted_digests) == 1
    assert scored.refused == {"over_cap": 1}


def test_the_cap_holds_when_the_signer_understates_the_running_total() -> None:
    fifty = {"usd_cents": 5_000, "person_total_usd_cents": 5_000}
    # The same person on two hotkeys.
    same_person = score(
        receipt(1, **fifty),
        receipt(2, **fifty, approved_at=NOW - DAY + 1),
        receipt(3, **fifty, approved_at=NOW - DAY + 2, miner_hotkey=OTHER),
    )
    assert same_person.rao_by_uid == ((EARNER_UID, 20 * ALPHA),)
    assert same_person.refused == {"over_cap": 1}
    # Three people on one hotkey.
    same_hotkey = score(*(receipt(n, person=n, **fifty) for n in (1, 2, 3)))
    assert same_hotkey.rao_by_uid == ((EARNER_UID, 20 * ALPHA),)
    assert same_hotkey.refused == {"over_cap": 1}


def test_one_receipt_id_pays_once_whatever_it_says_the_second_time() -> None:
    scored = score(receipt(1), receipt(1), receipt(1, alpha_rao=11 * ALPHA))
    assert len(scored.accepted_digests) == 1
    assert scored.refused == {"replay": 2}


def test_the_window_opens_at_approval_and_closes_after_seven_days() -> None:
    end = NOW - DAY + contract.REFERRAL_PAY_WINDOW_SECONDS
    assert score(receipt(), now=end - 1).rao_by_uid
    assert score(receipt(), now=end).refused == {"expired": 1}
    assert score(receipt(approved_at=NOW + 3600)).refused == {"future": 1}


def test_an_unregistered_hotkey_and_the_validator_itself_are_not_paid() -> None:
    scored = score(
        receipt(1, miner_hotkey="5Nobody"),
        receipt(2, person=2, miner_hotkey=base.VALIDATOR),
    )
    assert scored.rao_by_uid == ()
    assert scored.refused == {"unregistered": 1, "validator_self": 1}
    assert scored.unregistered_hotkeys == ("5Nobody",)


@pytest.mark.parametrize(
    "changes",
    [
        {"person_id": "someone@example.com"},
        {"person_id": "short"},
        {"receipt_id": ""},
        {"offer": "Bring a customer"},
        {"miner_hotkey": ""},
        {"usd_cents": 0},
        {"usd_cents": 10.0},
        {"usd_cents": True},
        {"usd_cents": 2_000},  # above the person's own total
        {"alpha_rao": -1},
        {"alpha_rao": contract.referral_lane_capacity_rao() + 1},
        {"approved_at": 0},
        {"approved_at": float("inf")},
        {"schema": "cathedral_delivery_receipt_v0"},
        {"note": "an extra field"},
    ],
)
def test_a_signed_but_malformed_receipt_is_refused(changes) -> None:
    good = receipt(2, person=2, miner_hotkey=OTHER)
    scored = score(receipt(1, **changes), good)
    assert scored.refused == {"invalid": 1}
    assert scored.rao_by_uid == ((OTHER_UID, 10 * ALPHA),)


def test_a_changed_body_a_strange_key_and_junk_are_refused() -> None:
    changed = {**receipt(1), "alpha_rao": 11 * ALPHA}
    strange = receipt(2, key=Ed25519PrivateKey.from_private_bytes(b"\x08" * 32))
    unsigned = {**receipt(3), "sig": ""}
    scored = score(changed, strange, unsigned, None, 7, {})
    assert scored.rao_by_uid == ()
    assert scored.refused == {"invalid": 6}


def test_the_test_key_is_refused_by_the_pinned_production_set() -> None:
    with pytest.raises(EscapeReceiptError):
        referrals.verify_referral_receipt({**receipt(), "key_id": "contest-2026-11b"})


def test_the_golden_feed_is_the_format_the_control_plane_must_sign() -> None:
    feed = json.loads(GOLDEN.read_text(encoding="ascii"))
    assert feed["receipts"] == [
        receipt(1),
        receipt(2, offer="video", usd_cents=5_000, person_total_usd_cents=6_000),
    ]
    assert score(*feed["receipts"]).rao_by_uid == ((EARNER_UID, 20 * ALPHA),)


# --- the plan ----------------------------------------------------------------


def test_shadow_reports_the_payout_and_returns_the_same_plan(test_signer) -> None:
    planned = machine_plan()
    after, summary = apply(planned, receipt(), mode="shadow")
    assert after is planned
    assert summary["status"] == "SHADOW"
    assert summary["weight_by_uid"][0][0] == EARNER_UID
    assert summary["weight_by_uid"][0][1] > 0


def test_enforce_pays_from_the_burn_and_leaves_the_other_lanes_alone(
    test_signer,
) -> None:
    planned = machine_plan()
    after, summary = apply(planned, receipt())
    assert summary["status"] == "APPLIED"
    before, paid = vector(planned), vector(after)
    owed = paid.pop(EARNER_UID)
    assert owed == contract.referral_lane_weights(
        [(EARNER_UID, 10 * ALPHA)], {EARNER_UID: EARNER}
    ).get(EARNER_UID)
    assert paid.pop(base.BURN_UID) == before.pop(base.BURN_UID) - owed
    assert paid == before
    assert sum(after.wire_weights) == W
    assert after.evidence_digest != planned.evidence_digest
    assert after.identity()["referral"]["rao_by_uid"] == [[EARNER_UID, 10 * ALPHA]]


def test_a_feed_failure_leaves_the_plan_unchanged(test_signer, monkeypatch) -> None:
    planned = machine_plan()

    def broken(_source):
        raise EscapeReceiptError("escape receipt feed HTTP 404")

    for kwargs, status in (
        ({"load": broken}, "SOURCE_UNAVAILABLE"),
        ({"deadline_monotonic": 0.0}, "SOURCE_UNAVAILABLE"),
        ({"load": lambda _source: []}, "NOTHING_OWED"),
    ):
        after, summary = apply(planned, **kwargs)
        assert after is planned
        assert summary["status"] == status
    monkeypatch.setattr(runtime, "score_referral_receipts", broken)
    after, summary = apply(planned, receipt())
    assert after is planned
    assert summary["status"] == "SCORING_UNAVAILABLE"
    after, summary = runtime.apply_referral_receipts(planned, None, mode="enforce")
    assert after is planned
    assert summary["status"] == "DISABLED"


def test_the_source_setting() -> None:
    read = referrals.referral_source_from_environment
    name = referrals.REFERRAL_RECEIPTS_SOURCE_ENV
    assert read({}) is None
    assert read({name: "off"}) is read({name: " "}) is None
    assert read({name: "/srv/feed.json"}) == "/srv/feed.json"
    assert read({name: "https://api.example/feed"}) == "https://api.example/feed"
    for bad in ("http://api.example/feed", "feed.json", "https://api.example/?a=1"):
        with pytest.raises(EscapeReceiptError):
            read({name: bad})


# --- the writer --------------------------------------------------------------


class EarnerSubtensor(base.WriterSubtensor):
    """Chain double where the earner is registered but serves no axon."""

    earner_hotkey = EARNER

    def metagraph(self, netuid: int, *, block: int):
        graph = super().metagraph(netuid, block=block)
        graph.uids.append(EARNER_UID)
        graph.hotkeys.append(self.earner_hotkey)
        graph.validator_permit.append(False)
        graph.axons.append(base.Axon("0.0.0.0", 0, serving=False))
        graph.last_update.append(0)
        graph.total_stake.append(SimpleNamespace(rao=0))
        return graph


def earner_writer(tmp_path: Path, monkeypatch, planned):
    instance, _subtensor, _ = base.writer(tmp_path, monkeypatch, planned=planned)
    subtensor = EarnerSubtensor(miners=planned.snapshot.miners)
    subtensor.substrate.expected_uids = list(planned.wire_uids)
    subtensor.substrate.expected_weights = list(planned.wire_weights)
    instance.subtensor = subtensor
    return instance, subtensor


def test_the_writer_signs_and_confirms_a_referral(
    tmp_path, monkeypatch, enforced
) -> None:
    planned, _summary = apply(machine_plan(), receipt())
    instance, subtensor = earner_writer(tmp_path, monkeypatch, planned)
    result = base.submit_before_deadline(instance, planned)
    assert result.status == STATUS_CONFIRMED
    attempt = json.loads(instance.state_path.read_text(encoding="ascii"))[
        "last_attempt"
    ]
    assert EARNER_UID in attempt["intent"]["kwargs"]["dests"]
    assert attempt["identity"]["referral"]["uid_hotkeys"] == [[EARNER_UID, EARNER]]
    assert subtensor.substrate.submit_calls == 1


def test_the_writer_refuses_a_referral_while_the_release_is_off(
    tmp_path, monkeypatch, test_signer
) -> None:
    planned, _summary = apply(machine_plan(), receipt())
    instance, subtensor = earner_writer(tmp_path, monkeypatch, planned)
    with pytest.raises(DirectValidatorError, match="referral rows are inconsistent"):
        base.submit_before_deadline(instance, planned)
    assert subtensor.substrate.submit_calls == 0


def test_the_writer_refuses_a_recycled_earner_uid(
    tmp_path, monkeypatch, enforced
) -> None:
    planned, _summary = apply(machine_plan(), receipt())
    instance, subtensor = earner_writer(tmp_path, monkeypatch, planned)
    subtensor.earner_hotkey = "5NewHolder"
    with pytest.raises(DirectValidatorError, match="referral receipt UID changed"):
        base.submit_before_deadline(instance, planned)
    assert subtensor.substrate.submit_calls == 0


@pytest.mark.parametrize(
    "changes",
    [
        {"referral_rao_by_uid": ((EARNER_UID, 900 * ALPHA),)},  # vector disagrees
        {"referral_rao_by_uid": ((EARNER_UID, 0),)},
        {"referral_rao_by_uid": ((OTHER_UID, 10 * ALPHA),)},
        {"referral_rao_by_uid": ()},
        {"referral_uid_hotkeys": ((EARNER_UID, EARNER), (EARNER_UID, EARNER))},
    ],
)
def test_the_writer_refuses_a_plan_whose_referral_rows_do_not_match(
    tmp_path, monkeypatch, enforced, changes
) -> None:
    planned, _summary = apply(machine_plan(), receipt())
    tampered = replace(planned, **changes)
    instance, subtensor = earner_writer(tmp_path, monkeypatch, planned)
    with pytest.raises(DirectValidatorError):
        base.submit_before_deadline(instance, tampered)
    assert subtensor.substrate.submit_calls == 0


# --- the cycle ---------------------------------------------------------------


class EarnerMetagraphSubtensor(base.SnapshotSubtensor):
    def metagraph(self, netuid: int, *, block: int):
        graph = super().metagraph(netuid, block=block)
        graph.uids.append(EARNER_UID)
        graph.hotkeys.append(EARNER)
        graph.validator_permit.append(False)
        graph.axons.append(base.Axon("0.0.0.0", 0, serving=False))
        return graph


def test_a_cycle_reads_the_lane_only_when_the_release_turns_it_on(
    tmp_path, monkeypatch, test_signer
) -> None:
    feed = tmp_path / "feed.json"
    feed.write_text(json.dumps({"receipts": [receipt()]}), encoding="ascii")
    monkeypatch.setattr(runtime.time, "time", lambda: float(NOW))
    monkeypatch.setattr(
        runtime,
        "score_multicompute_round",
        lambda **_kwargs: base.round_result(base.machine_row("1")),
    )

    def cycle(mode: str):
        monkeypatch.setattr(contract, "REFERRAL_LANE_MODE", mode)
        submitted: list = []
        done = SimpleNamespace(
            status=STATUS_CONFIRMED, as_document=lambda: {"status": STATUS_CONFIRMED}
        )
        event = runtime.run_direct_cycle(
            subtensor=EarnerMetagraphSubtensor(base.Metagraph()),
            keypair=base.FakeKeypair(),
            verifier_adapter=SimpleNamespace(
                qvl_digest=base.qvl_runtime.DIRECT_VALIDATOR_QVL_DIGEST
            ),
            writer=SimpleNamespace(
                recover=lambda: None,
                submit=lambda plan, **_kwargs: submitted.append(plan) or done,
            ),
            report_recovery=base.no_expired_recovery,
            referral_source=str(feed),
        )
        return event, submitted[0]

    off_event, off_plan = cycle("off")
    shadow_event, shadow_plan = cycle("shadow")
    paid_event, paid_plan = cycle("enforce")
    assert "referral_receipts" not in off_event
    assert shadow_event["referral_receipts"]["status"] == "SHADOW"
    assert shadow_plan == off_plan
    assert shadow_plan.identity() == off_plan.identity()
    assert paid_event["referral_receipts"]["status"] == "APPLIED"
    assert EARNER_UID not in off_plan.wire_uids
    assert vector(paid_plan)[EARNER_UID] > 0
