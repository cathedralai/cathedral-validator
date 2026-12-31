"""Shared data contract for the relay-free validator and its chain writer."""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Mapping, Sequence

from cathedral_thin.independent.constants import MAX_NETUID, NETUID, VERSION_KEY, W
from cathedral_thin.independent.submit import build_mechanism_weights_kwargs

from . import approved_miners
from .axon import ServingAxon
from .errors import IndependentLiveError
from .testnet import TESTNET_NETUID

DIRECT_PLAN_SCHEMA = "cathedral_direct_validator_plan_v1"

# The owner set both shares on 12 Nov 2026: about 10 percent of the weight
# vector to the approved-miner compute lane, about 10 percent to the escape
# room lane, and the rest burned. A lane with no eligible recipient in a cycle
# is burned too; its share never moves to the other lane or to an unlisted
# miner.
COMPUTE_LANE_SHARE = Fraction(1, 10)
ESCAPE_LANE_SHARE = Fraction(1, 10)
# Refer and Earn lane. Unlike the other two it pays amounts, not a split: each
# signed receipt names the Alpha it owes, this share is only the ceiling for
# everyone together, and whatever is not owed is burned. The share comes out of
# the burn, never out of another lane. PROPOSED, not yet set by the owner.
REFERRAL_LANE_SHARE = Fraction(1, 20)
# "off" reads nothing and changes nothing. "shadow" reads the feed and reports
# what it would pay in the cycle event; the plan and the vector are unchanged.
# "enforce" pays it.
REFERRAL_LANE_MODES = frozenset({"off", "shadow", "enforce"})
REFERRAL_LANE_MODE = "off"
# None until the control plane serves the feed.
REFERRAL_FEED_DEFAULT_SOURCE: str | None = None
# Each receipt is paid at a level rate over this long, from its approval.
REFERRAL_PAY_WINDOW_SECONDS = 7 * 24 * 3600
REFERRAL_PAY_WINDOW_BLOCKS = REFERRAL_PAY_WINDOW_SECONDS // 12
# Alpha the subnet gives its miners in one block: 41 percent of one Alpha, the
# network default. An Alpha halving or an owner change to the emission split
# changes it, so check it on chain before "enforce". Too high here underpays,
# too low overpays.
MINER_ALPHA_RAO_PER_BLOCK = 410_000_000
# Uptime factors (AB#327) are basis points; a full factor is never listed.
UPTIME_BPS = 10_000

# Compute anchor (AB#822): pay the compute lane by customer room-seconds
# delivered on the anchored hotel, not by a bare verified machine. A release
# constant, like the shares, so every validator on a release applies one rule.
# "off" never reads the delivery feed. "shadow" reads it and reports what it
# would pay in the cycle event; the plan and the vector are unchanged.
# "enforce" splits the compute lane over delivered room-seconds of approved
# hotkeys with a verified machine, and burns it on a feed error.
COMPUTE_ANCHOR_MODES = frozenset({"off", "shadow", "enforce"})
COMPUTE_ANCHOR_MODE = "shadow"
# The signed delivery feed (AB#319). An operator file may override it with
# CATHEDRAL_DELIVERY_RECEIPTS_SOURCE; outside validators read this default.
DELIVERY_FEED_DEFAULT_SOURCE = (
    "https://api.polaris.computer/v1/miners/delivery/published"
)
# The public escape receipt feed (AB#830). The escape lane is on by default:
# a validator with no CATHEDRAL_ESCAPE_RECEIPTS_SOURCE reads this feed, so a
# verified break is scored by every validator, not only by Cathedral's own.
# An operator file may override it, or turn the lane off with
# CATHEDRAL_ESCAPE_WEIGHT_FRACTION=0.
ESCAPE_FEED_DEFAULT_SOURCE = "https://api.polaris.computer/v1/escape/receipts/published"

# The version key the direct writer stamps on every weight call. Raised 12 Nov
# 2026 with the gated compute split, so the owner can set the subnet's
# weights_version to this value and refuse weights from validators on older
# releases.
DIRECT_VERSION_KEY = 10005001
# The key every earlier direct release signed with (the shared launch pin).
# Only the writer's recovery reads this, so a call or commit journalled before
# an upgrade is still confirmed exactly as it was signed.
PRIOR_DIRECT_VERSION_KEYS = frozenset({VERSION_KEY})

# Burn destination per subnet: the chain's SubnetOwnerHotkey, whose miner
# emission the chain burns or recycles. A hotkey, never a UID; the UID is
# resolved at the anchor and the writer refuses to sign unless the chain still
# names this hotkey as the subnet owner at the sign head. Read on 12 Nov 2026
# (Finney block 9489091: netuid 94 UID 0; public testnet netuid 584 UID 0).
# independent.constants.BURN_HOTKEY is the older SN39 owner hotkey, which is
# not registered on netuid 94, so the direct path does not use it.
SUBNET_OWNER_BURN_HOTKEYS: Mapping[int, str] = {
    NETUID: "5FQsFkui1UvS7S7Sf3JAqN9FPCR7RmufSEZTGuVPPN5EDmsN",  # pragma: allowlist secret
    TESTNET_NETUID: "5DtRy5F5QBHQ8XAWueVSnUqXH8cfHTv2cGWFhCcUB4tH5Nu3",  # pragma: allowlist secret
}


class DirectValidatorError(IndependentLiveError):
    """The direct path refused before a chain result became ambiguous."""


def require_netuid(value: object) -> int:
    """Return ``value`` if it can name a subnet, or refuse.

    Every layer of the direct path that receives a netuid checks it here, so a
    bool, a string, or an out-of-range integer never reaches a chain read, a
    journal path, or a signed call.
    """

    if isinstance(value, bool) or not isinstance(value, int):
        raise DirectValidatorError("netuid is not an integer")
    if not 0 <= value <= MAX_NETUID:
        raise DirectValidatorError("netuid is outside the u16 range")
    return value


def zero_burn_vector(
    raw_scores: Sequence[tuple[int, int]],
    uid_hotkeys: Mapping[int, str],
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Normalize positive integer machine counts with deterministic remainders."""

    if isinstance(raw_scores, (str, bytes)) or not isinstance(raw_scores, Sequence):
        raise DirectValidatorError("raw machine scores are not a sequence")
    seen: set[int] = set()
    positive: list[tuple[int, int]] = []
    for row in raw_scores:
        if not isinstance(row, tuple) or len(row) != 2:
            raise DirectValidatorError("raw machine score row is malformed")
        uid, count = row
        if (
            isinstance(uid, bool)
            or not isinstance(uid, int)
            or not 0 <= uid <= W
            or uid in seen
            or isinstance(count, bool)
            or not isinstance(count, int)
            or count < 0
            or not isinstance(uid_hotkeys.get(uid), str)
            or not uid_hotkeys[uid]
        ):
            raise DirectValidatorError("raw machine score identity is invalid")
        seen.add(uid)
        if count > 0:
            positive.append((uid, count))
    total = sum(count for _uid, count in positive)
    if total <= 0:
        raise DirectValidatorError("no miner has a verified machine")
    base = {uid: count * W // total for uid, count in positive}
    remainder = {uid: count * W % total for uid, count in positive}
    bonuses = W - sum(base.values())
    ordered = sorted(
        positive,
        key=lambda row: (-remainder[row[0]], uid_hotkeys[row[0]], row[0]),
    )
    weights = dict(base)
    for uid, _count in ordered[:bonuses]:
        weights[uid] += 1
    uids = tuple(sorted(uid for uid, weight in weights.items() if weight > 0))
    values = tuple(weights[uid] for uid in uids)
    if not uids or sum(values) != W:
        raise DirectValidatorError("zero-burn machine counts did not normalize to u16")
    return uids, values


def _lane_weights(
    rows: Sequence[tuple[int, int]],
    budget: int,
    uid_hotkeys: Mapping[int, str],
) -> dict[int, int]:
    """Split ``budget`` over ``rows`` by units, largest remainder first.

    Ties break by hotkey, then UID, the order ``zero_burn_vector`` uses. The
    result sums to ``budget`` exactly, or is empty when there is no row.
    """

    seen: set[int] = set()
    for row in rows:
        if not isinstance(row, tuple) or len(row) != 2:
            raise DirectValidatorError("lane row is malformed")
        uid, units = row
        if (
            isinstance(uid, bool)
            or not isinstance(uid, int)
            or not 0 <= uid <= W
            or uid in seen
            or isinstance(units, bool)
            or not isinstance(units, int)
            or units <= 0
            or not isinstance(uid_hotkeys.get(uid), str)
            or not uid_hotkeys[uid]
        ):
            raise DirectValidatorError("lane row identity is invalid")
        seen.add(uid)
    total = sum(units for _uid, units in rows)
    if total <= 0:
        return {}
    weights = {uid: units * budget // total for uid, units in rows}
    remainder = {uid: units * budget % total for uid, units in rows}
    ordered = sorted(weights, key=lambda uid: (-remainder[uid], uid_hotkeys[uid], uid))
    for uid in ordered[: budget - sum(weights.values())]:
        weights[uid] += 1
    return weights


def referral_lane_capacity_rao() -> int:
    """The most Alpha, in rao, the whole referral lane can pay in one window."""

    return int(
        REFERRAL_LANE_SHARE * MINER_ALPHA_RAO_PER_BLOCK * REFERRAL_PAY_WINDOW_BLOCKS
    )


def referral_lane_weights(
    rao_by_uid: Sequence[tuple[int, int]],
    uid_hotkeys: Mapping[int, str],
) -> dict[int, int]:
    """Weight that pays each UID its owed Alpha evenly over the pay window.

    Rounded down, so nobody is weighted above what they are owed. If everyone
    together is owed more than the lane share, the share is split by amount
    owed and each is paid less; the lane never grows.
    """

    budget = int(REFERRAL_LANE_SHARE * W)
    # Validates every row, and is the answer when the lane is over its share.
    scaled = _lane_weights(rao_by_uid, budget, uid_hotkeys)
    window_rao = MINER_ALPHA_RAO_PER_BLOCK * REFERRAL_PAY_WINDOW_BLOCKS
    owed = {uid: rao * W // window_rao for uid, rao in rao_by_uid}
    return owed if sum(owed.values()) <= budget else scaled


def gated_split_vector(
    raw_scores: Sequence[tuple[int, int]],
    uid_hotkeys: Mapping[int, str],
    *,
    approved_hotkeys: frozenset[str],
    escape_units: Sequence[tuple[int, int]],
    escape_uid_hotkeys: Mapping[int, str],
    burn_uid: int,
    uptime_bps: Mapping[int, int] | None = None,
    referral_rao: Sequence[tuple[int, int]] = (),
    referral_uid_hotkeys: Mapping[int, str] | None = None,
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """The only vector the direct path signs: the gated lanes and the burn.

    The compute lane splits ``COMPUTE_LANE_SHARE`` of W over the verified
    machine counts of approved hotkeys only. The escape lane splits
    ``ESCAPE_LANE_SHARE`` of W over the verified breaks. Each lane is an
    integer budget apportioned on its own, so rounding never reaches a UID
    outside the lane, and everything not paid goes to ``burn_uid``.

    ``uptime_bps`` (AB#327) scales a compute-lane UID's weight by its uptime
    factor in basis points after the split. What it cuts goes to the burn,
    never to another miner, so one miner's downtime cannot raise another's pay.

    ``referral_rao`` is the Alpha owed to each UID by Refer and Earn receipts.
    It is empty unless the referral lane is enforced.
    """

    if isinstance(burn_uid, bool) or not isinstance(burn_uid, int) or burn_uid < 0:
        raise DirectValidatorError("burn UID is invalid")
    if isinstance(raw_scores, (str, bytes)) or not isinstance(raw_scores, Sequence):
        raise DirectValidatorError("raw machine scores are not a sequence")
    seen: set[int] = set()
    compute_rows: list[tuple[int, int]] = []
    for row in raw_scores:
        if not isinstance(row, tuple) or len(row) != 2:
            raise DirectValidatorError("raw machine score row is malformed")
        uid, count = row
        if (
            isinstance(uid, bool)
            or not isinstance(uid, int)
            or not 0 <= uid <= W
            or uid in seen
            or isinstance(count, bool)
            or not isinstance(count, int)
            or count < 0
            or not isinstance(uid_hotkeys.get(uid), str)
            or not uid_hotkeys[uid]
        ):
            raise DirectValidatorError("raw machine score identity is invalid")
        seen.add(uid)
        # The gate: a verified machine earns compute weight only when its
        # hotkey is on the approved list.
        if count > 0 and uid_hotkeys[uid] in approved_hotkeys:
            compute_rows.append((uid, count))
    if any(
        uid == burn_uid for uid, _units in (*compute_rows, *escape_units, *referral_rao)
    ):
        raise DirectValidatorError("the burn UID cannot be paid by a lane")
    weights = _lane_weights(compute_rows, int(COMPUTE_LANE_SHARE * W), uid_hotkeys)
    for uid, bps in (uptime_bps or {}).items():
        if (
            isinstance(bps, bool)
            or not isinstance(bps, int)
            or not 0 <= bps < UPTIME_BPS
            or not isinstance(uid_hotkeys.get(uid), str)
        ):
            raise DirectValidatorError("uptime factor row is invalid")
        if uid in weights:
            weights[uid] = weights[uid] * bps // UPTIME_BPS
    escape = _lane_weights(
        tuple(escape_units), int(ESCAPE_LANE_SHARE * W), escape_uid_hotkeys
    )
    referral = referral_lane_weights(tuple(referral_rao), referral_uid_hotkeys or {})
    for lane in (escape, referral):
        for uid, weight in lane.items():
            weights[uid] = weights.get(uid, 0) + weight
    weights[burn_uid] = W - sum(weights.values())
    uids = tuple(sorted(uid for uid, weight in weights.items() if weight > 0))
    values = tuple(weights[uid] for uid in uids)
    if burn_uid not in uids or sum(values) != W:
        raise DirectValidatorError("gated split did not normalize to u16")
    return uids, values


def escape_blended_vector(
    base_uids: Sequence[int],
    base_weights: Sequence[int],
    escape_units: Sequence[tuple[int, int]],
    fraction: Fraction,
    uid_hotkeys: Mapping[int, str],
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Blend the zero-burn machine vector with escape breaks by ``fraction``.

    Each UID's exact target is ``(1 - f) * base / W + f * units / total`` of
    W. Floors are taken, and the remainder is handed out by largest fractional
    part, then hotkey, then UID, the same order ``zero_burn_vector`` uses, so
    the result is deterministic and sums to W.
    """

    if not isinstance(fraction, Fraction) or not 0 < fraction < 1:
        raise DirectValidatorError("escape fraction must be in (0, 1)")
    if len(base_uids) != len(base_weights) or sum(base_weights) != W:
        raise DirectValidatorError("escape blend needs a normalized base vector")
    total = 0
    seen: set[int] = set()
    for uid, units in escape_units:
        if (
            isinstance(uid, bool)
            or not isinstance(uid, int)
            or not 0 <= uid <= W
            or uid in seen
            or isinstance(units, bool)
            or not isinstance(units, int)
            or units <= 0
            or not isinstance(uid_hotkeys.get(uid), str)
            or not uid_hotkeys[uid]
        ):
            raise DirectValidatorError("escape unit row is invalid")
        seen.add(uid)
        total += units
    if total <= 0:
        raise DirectValidatorError("escape blend has no verified break")
    targets: dict[int, Fraction] = {}
    for uid, weight in zip(base_uids, base_weights, strict=True):
        targets[uid] = targets.get(uid, Fraction(0)) + (1 - fraction) * weight
    for uid, units in escape_units:
        targets[uid] = targets.get(uid, Fraction(0)) + fraction * W * units / total
    base = {uid: int(value) for uid, value in targets.items()}
    remainder = {uid: value - base[uid] for uid, value in targets.items()}
    bonuses = W - sum(base.values())
    ordered = sorted(targets, key=lambda uid: (-remainder[uid], uid_hotkeys[uid], uid))
    for uid in ordered[:bonuses]:
        base[uid] += 1
    uids = tuple(sorted(uid for uid, weight in base.items() if weight > 0))
    values = tuple(base[uid] for uid in uids)
    if not uids or sum(values) != W:
        raise DirectValidatorError("escape blend did not normalize to u16")
    return uids, values


@dataclass(frozen=True)
class FinalizedMetagraphSnapshot:
    """Validator and serving-miner identities read at one finalized head.

    ``netuid`` records the subnet whose metagraph was read, so every later
    step takes it from the snapshot rather than from a module constant.
    """

    block_number: int
    block_hash: str
    validator_uid: int
    validator_hotkey: str
    miners: tuple[ServingAxon, ...]
    skipped_axons: Mapping[str, int]
    netuid: int
    # Every registered hotkey at the anchor, serving or not. Only the escape
    # receipt source reads it (a breaker need not run an axon); it is left out
    # of identity() so journalled anchors stay byte-identical.
    registered_hotkeys: Mapping[str, int] | None = None

    def identity(self) -> dict[str, object]:
        # The netuid is deliberately absent. A plan's identity already binds it
        # through the call kwargs, and leaving the anchor document unchanged
        # keeps every journalled identity and evidence digest for the compiled
        # netuid byte-identical to what earlier releases wrote.
        return {
            "block_number": self.block_number,
            "block_hash": self.block_hash,
            "validator": {
                "uid": self.validator_uid,
                "hotkey": self.validator_hotkey,
            },
            "miners": [
                {
                    "uid": miner.uid,
                    "hotkey": miner.hotkey,
                    "ip": miner.ip,
                    "port": miner.port,
                }
                for miner in self.miners
            ],
        }

    def miner_by_uid(self) -> dict[int, ServingAxon]:
        return {miner.uid: miner for miner in self.miners}


@dataclass(frozen=True)
class DirectWeightPlan:
    """Locally derived multi-UID vector and the evidence identity behind it."""

    snapshot: FinalizedMetagraphSnapshot
    qvl_digest: str
    evidence_digest: str
    machine_ids_by_uid: tuple[tuple[int, tuple[str, ...]], ...]
    raw_scores: tuple[tuple[int, int], ...]
    uid_hotkeys: tuple[tuple[int, str], ...]
    wire_uids: tuple[int, ...]
    wire_weights: tuple[int, ...]
    # Escape receipt share. Empty when the source is off or found no break,
    # and then identity() and the vector are exactly the machine-only plan.
    escape_units: tuple[tuple[int, int], ...] = ()
    escape_uid_hotkeys: tuple[tuple[int, str], ...] = ()
    escape_fraction: str = "0"
    # Burn destination resolved at the anchor: the pinned subnet owner hotkey
    # and the UID it held there. A plan without one is never signed.
    burn_uid: int | None = None
    burn_hotkey: str = ""
    # Compute anchor (AB#822). Only an enforce plan carries units; every other
    # plan is "off" here (shadow never touches the plan), and then identity()
    # and the vector are exactly the machine-count plan. ``raw_scores`` and
    # ``machine_ids_by_uid`` keep counting verified machines in every mode.
    compute_anchor_units: tuple[tuple[int, int], ...] = ()
    compute_anchor_mode: str = "off"
    compute_anchor_accepted_digests: tuple[str, ...] = ()
    compute_anchor_refused: tuple[tuple[str, int], ...] = ()
    # Uptime factors below full, per compute-lane UID (AB#327). Empty when
    # every approved miner is at full uptime or the rule could not run, and
    # then identity() and the vector are exactly the plan without it.
    uptime_bps_by_uid: tuple[tuple[int, int], ...] = ()
    uptime_rule: str = ""
    # Alpha owed by Refer and Earn receipts, in rao per UID. Empty unless the
    # lane is enforced and someone is owed, and then identity() and the vector
    # are exactly the plan without it.
    referral_rao_by_uid: tuple[tuple[int, int], ...] = ()
    referral_uid_hotkeys: tuple[tuple[int, str], ...] = ()

    @property
    def compute_anchor_enforced(self) -> bool:
        return self.compute_anchor_mode == "enforce"

    @property
    def escape_active(self) -> bool:
        return bool(self.escape_units)

    def approved_uids(self) -> tuple[int, ...]:
        """Scored UIDs whose hotkey is on the release's approved list."""

        approved = approved_miners.APPROVED_COMPUTE_HOTKEYS
        return tuple(uid for uid, hotkey in self.uid_hotkeys if hotkey in approved)

    def expected_vector(self) -> tuple[tuple[int, ...], tuple[int, ...]]:
        """The only vector this plan may sign, recomputed from its inputs."""

        if self.burn_uid is None:
            raise DirectValidatorError("direct plan names no burn destination")
        miner_hotkeys = dict(self.uid_hotkeys)
        for uid, hotkey in self.escape_uid_hotkeys:
            if miner_hotkeys.get(uid, hotkey) != hotkey:
                raise DirectValidatorError(
                    "escape UID hotkey disagrees with the miner row"
                )
        for uid, hotkey in self.referral_uid_hotkeys:
            if miner_hotkeys.get(uid, hotkey) != hotkey:
                raise DirectValidatorError(
                    "referral UID hotkey disagrees with the miner row"
                )
        if self.compute_anchor_mode not in COMPUTE_ANCHOR_MODES:
            raise DirectValidatorError("direct plan names an unknown anchor mode")
        return gated_split_vector(
            self.compute_anchor_units
            if self.compute_anchor_enforced
            else self.raw_scores,
            miner_hotkeys,
            approved_hotkeys=approved_miners.APPROVED_COMPUTE_HOTKEYS,
            escape_units=self.escape_units,
            escape_uid_hotkeys=dict(self.escape_uid_hotkeys),
            burn_uid=self.burn_uid,
            uptime_bps=dict(self.uptime_bps_by_uid),
            referral_rao=self.referral_rao_by_uid,
            referral_uid_hotkeys=dict(self.referral_uid_hotkeys),
        )

    def burn_weight(self) -> int:
        """The u16 weight this plan's vector gives the burn destination."""

        return dict(zip(self.wire_uids, self.wire_weights, strict=True)).get(
            self.burn_uid, 0
        )

    @property
    def netuid(self) -> int:
        """The subnet this vector is for: the one its anchor was read on."""

        return self.snapshot.netuid

    def kwargs(self) -> dict[str, Any]:
        return build_mechanism_weights_kwargs(
            dests=self.wire_uids,
            weights=self.wire_weights,
            netuid=self.netuid,
            expected_netuid=self.netuid,
            version_key=DIRECT_VERSION_KEY,
            expected_version_key=DIRECT_VERSION_KEY,
        )

    def identity(self) -> dict[str, object]:
        document = self._base_identity()
        if self.escape_active:
            document["escape"] = {
                "fraction": self.escape_fraction,
                "units_by_uid": [list(row) for row in self.escape_units],
                "uid_hotkeys": [list(row) for row in self.escape_uid_hotkeys],
            }
        if self.compute_anchor_enforced:
            document["compute_anchor"] = self.compute_anchor_identity()
        if self.uptime_bps_by_uid:
            document["uptime"] = {
                "rule": self.uptime_rule,
                "bps_by_uid": [list(row) for row in self.uptime_bps_by_uid],
            }
        if self.referral_rao_by_uid:
            document["referral"] = {
                "share": str(REFERRAL_LANE_SHARE),
                "miner_alpha_rao_per_block": MINER_ALPHA_RAO_PER_BLOCK,
                "pay_window_blocks": REFERRAL_PAY_WINDOW_BLOCKS,
                "rao_by_uid": [list(row) for row in self.referral_rao_by_uid],
                "uid_hotkeys": [list(row) for row in self.referral_uid_hotkeys],
            }
        return document

    def compute_anchor_identity(self) -> dict[str, object]:
        return {
            "mode": self.compute_anchor_mode,
            "units_by_uid": [list(row) for row in self.compute_anchor_units],
            "feed": {
                "accepted_digests": list(self.compute_anchor_accepted_digests),
                "refused": dict(self.compute_anchor_refused),
            },
        }

    def _base_identity(self) -> dict[str, object]:
        return {
            "schema": DIRECT_PLAN_SCHEMA,
            "anchor": self.snapshot.identity(),
            "qvl_digest": self.qvl_digest,
            "evidence_digest": self.evidence_digest,
            "machine_ids_by_uid": [
                [uid, list(machine_ids)] for uid, machine_ids in self.machine_ids_by_uid
            ],
            "raw_scores": [list(row) for row in self.raw_scores],
            "uid_hotkeys": [list(row) for row in self.uid_hotkeys],
            "burn_uid": self.burn_uid,
            "burn_hotkey": self.burn_hotkey,
            "burn_weight": self.burn_weight(),
            "compute_lane": {
                "share": str(COMPUTE_LANE_SHARE),
                "approved_uids": list(self.approved_uids()),
            },
            "call": "SubtensorModule.set_mechanism_weights",
            "kwargs": self.kwargs(),
        }


@dataclass(frozen=True)
class DirectSubmissionReceipt:
    status: str
    attempt_id: str
    extrinsic_hash: str
    block_hash: str | None
    block_number: int | None
    recovered: bool
    confirmation_heads: tuple[tuple[int, str], ...] = ()

    def as_document(self) -> dict[str, object]:
        return {
            "status": self.status,
            "attempt_id": self.attempt_id,
            "extrinsic_hash": self.extrinsic_hash,
            "block_hash": self.block_hash,
            "block_number": self.block_number,
            "recovered": self.recovered,
            "confirmation_heads": [list(row) for row in self.confirmation_heads],
        }


__all__ = [
    "COMPUTE_ANCHOR_MODE",
    "COMPUTE_ANCHOR_MODES",
    "COMPUTE_LANE_SHARE",
    "DELIVERY_FEED_DEFAULT_SOURCE",
    "DIRECT_PLAN_SCHEMA",
    "ESCAPE_FEED_DEFAULT_SOURCE",
    "DIRECT_VERSION_KEY",
    "DirectSubmissionReceipt",
    "DirectValidatorError",
    "DirectWeightPlan",
    "ESCAPE_LANE_SHARE",
    "FinalizedMetagraphSnapshot",
    "MINER_ALPHA_RAO_PER_BLOCK",
    "PRIOR_DIRECT_VERSION_KEYS",
    "REFERRAL_FEED_DEFAULT_SOURCE",
    "REFERRAL_LANE_MODE",
    "REFERRAL_LANE_MODES",
    "REFERRAL_LANE_SHARE",
    "REFERRAL_PAY_WINDOW_BLOCKS",
    "REFERRAL_PAY_WINDOW_SECONDS",
    "SUBNET_OWNER_BURN_HOTKEYS",
    "UPTIME_BPS",
    "escape_blended_vector",
    "gated_split_vector",
    "referral_lane_capacity_rao",
    "referral_lane_weights",
    "require_netuid",
    "zero_burn_vector",
]
