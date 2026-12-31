"""Small direct SN94 validator built from the independent fleet primitives.

One cycle reads one finalized metagraph, sends a signed validator request to
every serving miner for its fleet, verifies every machine, runs the existing
SAT challenge, applies the existing order-independent duplicate rules, and
builds one mechanism-weight vector. The vector is derived locally: a fixed
share for the verified machines of owner-approved hotkeys, a fixed share for
escape breaks, and the rest to the subnet owner hotkey, which the chain burns.
"""

from __future__ import annotations

import argparse
import dataclasses
import grp
import hashlib
import json
import math
import os
import socket
import sys
import time
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

import bittensor as bt

from cathedral_thin.bt_compat import make_subtensor, make_wallet
from cathedral_thin.chain_target import (
    ChainTarget,
    ChainTargetError,
    add_chain_arguments,
    redact_endpoint,
    resolve_chain_target,
    scrub,
)
from cathedral_thin.independent.collect import EVIDENCE_KIND_SEV_SNP, EVIDENCE_KIND_TDX
from cathedral_thin.independent.compute import ComputeAdapter, QuoteVerdict
from cathedral_thin.independent.constants import (
    CANARY_HOTKEY,
    INTEL_COLLATERAL,
    NETUID,
    REFUSE_HOTKEYS,
)
from cathedral_thin.independent.sat import SAT_WORK_UNIT_RULE
from .capacity_shadow import (
    CAPACITY_POLICY_ENV,
    CapacityPolicyError,
    CapacityShadow,
    load_capacity_policy,
)
from . import approved_miners
from .axon import (
    AXON_SKIP_REASONS,
    ServingAxon,
    finalized_head,
    metagraph_view,
    observed_genesis_hash,
    scan_axons,
)
from .commit_reveal import COMMIT_REVEAL_OPT_IN_ENV, parse_commit_reveal_opt_in
from . import direct_contract
from .delivery_receipts import (
    AnchorDelivery,
    delivery_source_from_environment,
    read_anchor_delivery,
)
from .direct_contract import (
    DIRECT_PLAN_SCHEMA,
    ESCAPE_LANE_SHARE,
    SUBNET_OWNER_BURN_HOTKEYS,
    UPTIME_BPS,
    DirectValidatorError,
    DirectWeightPlan,
    FinalizedMetagraphSnapshot,
    require_netuid,
)
from .errors import ChainClientError, IndependentLiveError
from .escape_receipts import (
    FEED_DEADLINE_SLACK_SECONDS,
    FEED_TOTAL_TIMEOUT_SECONDS,
    EscapeReceiptConfig,
    EscapeReceiptError,
    escape_config_from_environment,
    load_receipt_feed,
    score_escape_receipts,
)
from .referral_receipts import (
    referral_source_from_environment,
    score_referral_receipts,
)
from .fleet_score import (
    DISCOVERY_RESPONSE_DEADLINE_SECONDS,
    FULL_CYCLE_RESPONSE_DEADLINE_SECONDS,
    MAX_CONCURRENT_MINERS,
    MINER_RESPONSE_DEADLINE_SECONDS,
    MultiComputeRound,
    PHASE_TIMING_FIELDS,
    score_multicompute_round,
)
from .preview_io import canonical_document_bytes
from .testnet import (
    configured_netuid,
    expected_genesis_hash,
    request_network,
    require_testnet_network,
    testnet_active,
)
from .qvl import DIRECT_VALIDATOR_QVL_DIGEST, load_direct_validator_verifier
from .snp_production import SnpProductionError, SnpProductionVerifier, load_snp_policy
from .snp_roster import SnpRosterExport, snp_roster_from_environment
from . import tdx_measurement
from .tdx_measurement import (
    TDX_MEASUREMENT_MODE_OVERRIDE_ENV,
    TDX_MEASUREMENT_MODE_OVERRIDES,
    TDX_MEASUREMENT_POLICY_ENV,
    TdxMeasurementPolicy,
    TdxMeasurementPolicyError,
    load_tdx_measurement_policy,
    read_policy_source,
)
from .telemetry import (
    PendingTelemetryStore,
    TelemetryError,
    TelemetrySpool,
    applied_reveal_receipt,
    build_telemetry_candidate,
    history_rounds,
    journal_pending_plan_matches,
    journal_receipt_for_plan,
)
from .uptime_weight import UPTIME_RULE, uptime_factors

DEFAULT_INTERVAL_SECONDS = 1500.0
STATUS_NO_PERMIT = "NO_PERMIT"
STATUS_NOT_REGISTERED = "NOT_REGISTERED"
_CYCLE_STATUS_WORD = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ_")
# Exit codes of a deliberate stop. The unit's RestartPreventExitStatus= lists
# both, so systemd never restarts either one.
EXIT_CONTRADICTION_STOPPED = 2
# The exact signed weight call was included in a finalized block and its
# dispatch failed. Only the record-failed-write command clears it.
EXIT_FINALIZED_FAILED_STOPPED = 3
# The unit sets this to "3" to declare that it keeps exit 3 stopped. A unit
# from an older bootstrap keeps only exit 2 stopped and would restart exit 3
# every RestartSec, so without the declaration this stop exits 2 as well.
FAILED_WRITE_EXIT_CODE_ENV = "CATHEDRAL_VALIDATOR_FAILED_WRITE_EXIT_CODE"
STATUS_FINALIZED_FAILED_STOPPED = "FINALIZED_FAILED_STOPPED"
RECORD_FAILED_WRITE_COMMAND = "record-failed-write"
POOL_INVENTORY_COMMAND = "pool-inventory"
WEEKLY_REPORT_COMMAND = "weekly-report"
# The operator event names at most this many distinct TDX measurements per
# cycle (the most common first); the rest are counted in observed_omitted.
MAX_REPORTED_TDX_MEASUREMENTS = 32
_REPORTED_EXCLUSION_CATEGORIES = (
    "fleet",
    "duplicate_endpoint",
    "duplicate_channel",
    "duplicate_hardware",
    "other",
)


def _expected_hotkey(value: object) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 64
        or not value.isascii()
        or not value.isalnum()
    ):
        raise SystemExit("--expected-hotkey must be a path-safe public SS58 address")
    return value


def _notify_address() -> str | None:
    notify_socket = os.environ.get("NOTIFY_SOCKET")
    if not notify_socket:
        return None
    return "\0" + notify_socket[1:] if notify_socket.startswith("@") else notify_socket


def _notify_ready() -> None:
    """Tell systemd initialization finished before any cycle or chain write."""

    address = _notify_address()
    if address is None:
        return
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
            client.connect(address)
            client.sendall(
                b"READY=1\nSTATUS=initialized; waiting for the next direct cycle"
            )
    except OSError as exc:
        raise SystemExit("systemd readiness notification failed") from exc


def _cycle_status_text(event: dict[str, Any]) -> str:
    """Return the one-line systemd status for the latest cycle event.

    The local status tool reads this line to tell an operator why a running
    validator is not writing. Eligibility states carry the hotkey and block so
    the tool can bind them to the configured identity; every other state is the
    bare status word, and anything unexpected collapses to ``NOT_PROVEN``.
    """

    status = event.get("status")
    if status in {STATUS_NO_PERMIT, STATUS_NOT_REGISTERED}:
        hotkey = event.get("hotkey")
        block_number = event.get("block_number")
        if (
            isinstance(hotkey, str)
            and 1 <= len(hotkey) <= 64
            and hotkey.isascii()
            and hotkey.isalnum()
            and type(block_number) is int
            and block_number >= 0
        ):
            return f"{status} hotkey={hotkey} block={block_number}"
        return "NOT_PROVEN"
    if (
        isinstance(status, str)
        and 1 <= len(status) <= 64
        and set(status) <= _CYCLE_STATUS_WORD
    ):
        return status
    return "NOT_PROVEN"


def _notify_cycle_status(event: dict[str, Any]) -> None:
    """Publish the latest cycle outcome as the unit's systemd status line.

    Every cycle overwrites the line, so a permit granted at a later epoch
    clears an earlier ``NO_PERMIT``. The line is an operator projection like
    telemetry: the journal and the chain stay authoritative, so a failed
    datagram is ignored rather than allowed to stop a validator that can write.
    """

    address = _notify_address()
    if address is None:
        return
    try:
        payload = ("STATUS=" + _cycle_status_text(event)).encode("ascii")
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as client:
            client.connect(address)
            client.sendall(payload)
    except (OSError, UnicodeEncodeError):
        pass


def _print_event(event: dict[str, Any]) -> None:
    """Write one cycle event as its own line of the operator stream."""

    print(json.dumps(event, sort_keys=True, default=str), flush=True)


def _stop_on_finalized_failure(exc: BaseException) -> int:
    """Report a failed on-chain write and name the only command that clears it."""

    print(
        json.dumps(
            {
                "status": STATUS_FINALIZED_FAILED_STOPPED,
                "error": str(exc),
                "action": (
                    "prove and record it with `cathedral-validator "
                    f"{RECORD_FAILED_WRITE_COMMAND}`, then start the service; "
                    "see docs/AUTO_UPDATE.md"
                ),
            },
            sort_keys=True,
        ),
        flush=True,
    )
    if os.environ.get(FAILED_WRITE_EXIT_CODE_ENV) == str(EXIT_FINALIZED_FAILED_STOPPED):
        return EXIT_FINALIZED_FAILED_STOPPED
    return EXIT_CONTRADICTION_STOPPED


def _strict_bool(value: Any, *, label: str) -> bool:
    value = getattr(value, "value", value)
    item = getattr(value, "item", None)
    if callable(item):
        value = item()
    if type(value) is not bool:
        raise DirectValidatorError(f"{label} is not an explicit boolean")
    return value


def _metagraph_block(metagraph: Any) -> int:
    raw = getattr(metagraph, "block", None)
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise DirectValidatorError("finalized metagraph has no exact block") from exc
    if isinstance(raw, bool) or value < 0:
        raise DirectValidatorError("finalized metagraph block is invalid")
    return value


class ValidatorNotEligible(DirectValidatorError):
    """The validator's own hotkey cannot set weights at this finalized block.

    This is chain state, not a local fault. Registration can happen at any
    time and a permit is granted at an epoch once stake qualifies, so the
    recurring loop reports it and checks again next cycle. Exiting instead
    would either leave the unit stopped, so a later permit is never used, or
    become a systemd restart loop.
    """

    def __init__(
        self,
        status: str,
        message: str,
        *,
        hotkey: str,
        block_number: int,
        block_hash: str,
    ) -> None:
        if status not in {STATUS_NO_PERMIT, STATUS_NOT_REGISTERED}:
            raise ValueError("validator eligibility status is unknown")
        super().__init__(message)
        self.status = status
        self.hotkey = hotkey
        self.block_number = block_number
        self.block_hash = block_hash

    def event(self) -> dict[str, object]:
        return {
            "status": self.status,
            "error": str(self),
            "hotkey": self.hotkey,
            "block_number": self.block_number,
            "block_hash": self.block_hash,
        }


def finalized_serving_miners_snapshot(
    subtensor: Any,
    keypair: Any,
    netuid: int = NETUID,
) -> FinalizedMetagraphSnapshot:
    """Read every serving miner at one finalized head.

    A miner is any serving UID but this validator's own. Holding a validator
    permit does not make a UID a validator: see the comment at the filter.

    The snapshot records ``netuid``, so the plan, writer, and telemetry built
    from it name the subnet that was actually read. The default is the compiled
    netuid for callers that predate the setting; the validator's entry point
    always passes the value it resolved.
    """

    netuid = require_netuid(netuid)
    observed_genesis_hash(subtensor)
    block_number, block_hash = finalized_head(subtensor)
    try:
        metagraph = subtensor.metagraph(netuid, block=block_number)
    except Exception as exc:
        raise DirectValidatorError("finalized SN94 metagraph is unavailable") from exc
    if _metagraph_block(metagraph) != block_number:
        raise DirectValidatorError("SN94 metagraph is not at the finalized head")

    view = metagraph_view(metagraph)
    validator_hotkey = str(getattr(keypair, "ss58_address", ""))
    validator_uid = view.hotkey_to_uid.get(validator_hotkey)
    if isinstance(validator_uid, bool) or not isinstance(validator_uid, int):
        raise ValidatorNotEligible(
            STATUS_NOT_REGISTERED,
            "validator hotkey is not registered on this subnet",
            hotkey=validator_hotkey,
            block_number=block_number,
            block_hash=block_hash,
        )
    try:
        uids = [int(value) for value in list(metagraph.uids)]
        permits = list(metagraph.validator_permit)
    except Exception as exc:
        raise DirectValidatorError(
            "finalized validator permits are unavailable"
        ) from exc
    if len(uids) != len(permits) or validator_uid not in uids:
        raise DirectValidatorError("finalized validator permit rows are inconsistent")
    strict_permits = tuple(
        _strict_bool(value, label="finalized validator permit") for value in permits
    )
    if strict_permits[uids.index(validator_uid)] is not True:
        raise ValidatorNotEligible(
            STATUS_NO_PERMIT,
            "validator hotkey lacks a finalized permit",
            hotkey=validator_hotkey,
            block_number=block_number,
            block_hash=block_hash,
        )

    # A permit says a UID may set weights, not that it is a validator. The
    # chain gives one to the top stakes above its threshold, and a miner is
    # paid in stake on its own hotkey, so a miner that keeps what it earns
    # comes to hold one. Leaving permit holders out would drop exactly the
    # miners that were paid. Only this validator's own UID is left out: every
    # other serving UID is a candidate, and verification decides what it earns.
    scan = scan_axons(metagraph)
    miners = tuple(
        sorted(
            (axon for axon in scan.serving if axon.uid != validator_uid),
            key=lambda axon: (axon.uid, axon.hotkey),
        )
    )
    # No serving miner is not a refusal: the cycle still writes the burn (and
    # any escape share), so weights set before the gated split never stay in
    # force just because nobody serves.
    for miner in miners:
        if view.uid_to_hotkey.get(miner.uid) != miner.hotkey:
            raise DirectValidatorError(
                "serving miner UID and hotkey are not bidirectional"
            )
    return FinalizedMetagraphSnapshot(
        block_number=block_number,
        block_hash=block_hash,
        validator_uid=validator_uid,
        validator_hotkey=validator_hotkey,
        miners=miners,
        skipped_axons=dict(scan.skipped),
        netuid=netuid,
        registered_hotkeys=dict(view.hotkey_to_uid),
    )


INFRA_HALT_ENV = "CATHEDRAL_INFRA_HALT"
INFRA_HALT_DEFAULT_ENV = "CATHEDRAL_INFRA_HALT_DEFAULT"
INFRA_HALT_SCOPED = "scoped"
INFRA_HALT_GLOBAL = "global"


def resolve_infra_halt_mode(
    env: Mapping[str, str] | None = None,
) -> tuple[str, str]:
    """Return ``(effective_mode, source)`` for the compute-lane infra-halt rule.

    Explicit ``CATHEDRAL_INFRA_HALT`` always wins (``scoped`` or ``global``;
    any other non-empty value fails safe to ``global``). When unset or empty,
    ``CATHEDRAL_INFRA_HALT_DEFAULT=scoped`` enables the per-lane/scoped default
    for canary rollout; otherwise the fleet default remains ``global``.
    """

    source_env = os.environ if env is None else env
    explicit = source_env.get(INFRA_HALT_ENV, "").strip()
    if explicit == INFRA_HALT_SCOPED:
        return INFRA_HALT_SCOPED, "env"
    if explicit == INFRA_HALT_GLOBAL:
        return INFRA_HALT_GLOBAL, "env"
    if explicit:
        return INFRA_HALT_GLOBAL, "invalid_fallback"
    default_setting = source_env.get(INFRA_HALT_DEFAULT_ENV, "").strip()
    if default_setting == INFRA_HALT_SCOPED:
        return INFRA_HALT_SCOPED, "canary_default"
    return INFRA_HALT_GLOBAL, "default"


# Time the escape read leaves for the writer, as the shadow anchor read does.
ESCAPE_FEED_WRITER_RESERVE_SECONDS = 40.0
_ESCAPE_WARNINGS = {
    "SOURCE_UNAVAILABLE": "escape feed unreadable; no escape units this cycle,"
    " weights written as normal",
    "SCORING_UNAVAILABLE": "escape receipts could not be scored; no escape"
    " units this cycle, weights written as normal",
}


def _warn_escape_lane_burned(summary: dict[str, object]) -> None:
    """One WARN line when the escape share is burned by a failure this cycle.

    The cycle itself is unaffected: the plan was returned unchanged, so the
    escape share is burned and the weights are written as normal.
    """

    status = summary.get("status")
    if status not in _ESCAPE_WARNINGS:
        return
    _print_event(
        {
            "level": "WARN",
            "escape_receipts": {
                "status": status,
                "error": str(summary.get("error", ""))[:200],
                "warning": _ESCAPE_WARNINGS[status],
            },
        }
    )


def apply_uptime_rule(
    plan: DirectWeightPlan,
    history: Callable[[], Sequence[Mapping[str, Any]]] | None,
    *,
    now: datetime | None = None,
) -> tuple[DirectWeightPlan, dict[str, object]]:
    """Scale each approved miner's compute weight by its uptime (AB#327).

    ``history`` reads the validator's own spooled, finalized rounds. Without
    a spool, or when it cannot be read or scored, the plan is returned
    unchanged and the summary says why: telemetry never stops a write. A plan
    with a factor below full binds the factors into its evidence digest, so
    the journal names what cut each miner.
    """

    summary: dict[str, object] = {"rule": UPTIME_RULE}
    if history is None:
        return plan, {**summary, "status": "NO_HISTORY"}
    try:
        when = now or datetime.now(timezone.utc)
        hotkeys = dict(plan.uid_hotkeys)
        compute_uids = [
            uid
            for uid, score in plan.raw_scores
            if score > 0
            and hotkeys.get(uid) in approved_miners.APPROVED_COMPUTE_HOTKEYS
        ]
        factors = uptime_factors(
            history_rounds(history()),
            hotkeys=[hotkeys[uid] for uid in compute_uids],
            now=when,
        )
        summary["hotkeys"] = {
            hotkeys[uid]: factors[hotkeys[uid]].as_document() for uid in compute_uids
        }
        cut = tuple(
            sorted(
                (uid, factors[hotkeys[uid]].factor_bps)
                for uid in compute_uids
                if factors[hotkeys[uid]].factor_bps < UPTIME_BPS
            )
        )
        if not cut:
            return plan, {**summary, "status": "FULL"}
        evidence_digest = (
            "sha256:"
            + hashlib.sha256(
                canonical_document_bytes(
                    {
                        "direct_evidence_digest": plan.evidence_digest,
                        "uptime": {
                            "rule": UPTIME_RULE,
                            "bps_by_uid": [list(row) for row in cut],
                        },
                    }
                )
            ).hexdigest()
        )
        scaled = dataclasses.replace(
            plan,
            evidence_digest=evidence_digest,
            uptime_bps_by_uid=cut,
            uptime_rule=UPTIME_RULE,
        )
        wire_uids, wire_weights = scaled.expected_vector()
        scaled = dataclasses.replace(
            scaled, wire_uids=wire_uids, wire_weights=wire_weights
        )
        scaled.kwargs()
        return scaled, {**summary, "status": "APPLIED"}
    except Exception as exc:  # noqa: BLE001 - never fails the cycle
        error = (
            str(exc)
            if isinstance(exc, (TelemetryError, DirectValidatorError, ValueError))
            else type(exc).__name__
        )
        return plan, {**summary, "status": "UNAVAILABLE", "error": error[:200]}


def apply_escape_receipts(
    plan: DirectWeightPlan,
    config: EscapeReceiptConfig,
    *,
    now: float | None = None,
    load: Callable[[str], list[object]] | None = None,
    deadline_monotonic: float | None = None,
) -> tuple[DirectWeightPlan, dict[str, object]]:
    """Pay verified escape breaks the escape lane share of the plan.

    The share is the owner-set ``ESCAPE_LANE_SHARE``; the configured fraction
    only switches the lane on. A source that cannot be read leaves the plan
    unchanged and says so: the escape share is then burned and the cycle still
    writes. A plan with escape units binds the receipt digests into its
    evidence digest, so the journal names which receipts paid. Scoring
    failures do the same: the escape share is burned.
    """

    snapshot = plan.snapshot
    summary: dict[str, object] = {
        "fraction": str(ESCAPE_LANE_SHARE),
        "window_seconds": config.window_seconds,
        "source_kind": "https" if config.source.startswith("https://") else "file",
    }
    fetch_timeout = FEED_TOTAL_TIMEOUT_SECONDS
    if deadline_monotonic is not None:
        remaining = deadline_monotonic - time.monotonic()
        # The read never takes the time the writer needs for its pre-sign
        # RPCs (AB#830): a hung feed after a slow round would otherwise skip
        # the weight set. With the lane on by default every validator makes
        # this read, so it reads only with the writer reserve left.
        budget = remaining - max(
            FEED_DEADLINE_SLACK_SECONDS, ESCAPE_FEED_WRITER_RESERVE_SECONDS
        )
        if budget <= 0:
            return plan, {
                **summary,
                "status": "SOURCE_UNAVAILABLE",
                "error": "cycle deadline",
            }
        fetch_timeout = min(FEED_TOTAL_TIMEOUT_SECONDS, budget)
    # One clock for the feed's since and for scoring, so the read covers the
    # same window the scorer pays.
    clock = time.time() if now is None else now
    loader = load or (
        lambda source: load_receipt_feed(
            source,
            timeout=fetch_timeout,
            window_seconds=config.window_seconds,
            now=clock,
        )
    )
    try:
        receipts = loader(config.source)
    except Exception as exc:  # noqa: BLE001 - never fails the cycle
        error = str(exc) if isinstance(exc, EscapeReceiptError) else type(exc).__name__
        return plan, {**summary, "status": "SOURCE_UNAVAILABLE", "error": error[:200]}
    try:
        registered = {
            hotkey: uid
            for hotkey, uid in (snapshot.registered_hotkeys or {}).items()
            if hotkey not in REFUSE_HOTKEYS
            and hotkey != CANARY_HOTKEY
            # The burn destination is never a lane recipient.
            and hotkey != plan.burn_hotkey
        }
        escape_round = score_escape_receipts(
            receipts,
            registered=registered,
            validator_uid=snapshot.validator_uid,
            now=clock,
            window_seconds=config.window_seconds,
        )
        summary.update(escape_round.summary())
        if not escape_round.units_by_uid:
            return plan, {**summary, "status": "NO_BREAKS"}
        evidence_digest = (
            "sha256:"
            + hashlib.sha256(
                canonical_document_bytes(
                    {
                        "direct_evidence_digest": plan.evidence_digest,
                        "escape": escape_round.evidence(),
                    }
                )
            ).hexdigest()
        )
        blended = dataclasses.replace(
            plan,
            evidence_digest=evidence_digest,
            escape_units=escape_round.units_by_uid,
            escape_uid_hotkeys=escape_round.uid_hotkeys,
            escape_fraction=str(ESCAPE_LANE_SHARE),
        )
        wire_uids, wire_weights = blended.expected_vector()
        blended = dataclasses.replace(
            blended, wire_uids=wire_uids, wire_weights=wire_weights
        )
        blended.kwargs()
        return blended, {**summary, "status": "APPLIED"}
    except Exception as exc:  # noqa: BLE001 - never fails the cycle
        error = (
            str(exc)
            if isinstance(exc, (EscapeReceiptError, DirectValidatorError))
            else type(exc).__name__
        )
        return plan, {
            **summary,
            "status": "SCORING_UNAVAILABLE",
            "error": error[:200],
        }


COMPUTE_ANCHOR_FEED_OK = "OK"
# Shadow mode: the anchor read is capped and keeps time back for the writer.
SHADOW_ANCHOR_FEED_TIMEOUT_SECONDS = 10.0
SHADOW_ANCHOR_WRITER_RESERVE_SECONDS = 40.0
COMPUTE_ANCHOR_FEED_ERROR = "ERROR"
COMPUTE_ANCHOR_FEED_DISABLED = "DISABLED"


def apply_compute_anchor(
    plan: DirectWeightPlan,
    source: str | None,
    *,
    mode: str | None = None,
    now: float | None = None,
    read: Callable[..., AnchorDelivery] | None = None,
    deadline_monotonic: float | None = None,
) -> tuple[DirectWeightPlan, dict[str, object]]:
    """Anchor the compute lane to delivered customer room-seconds (AB#822).

    Runs after the escape lane, so a slow delivery feed never starves the
    escape read. The read gets the cycle deadline with the escape lane's
    slack; running out of time is a feed error.

    Shadow returns ``plan`` itself, so the plan, its identity and the vector
    are byte-identical to a release without the anchor; the summary is for the
    cycle event only, and a feed error changes nothing. Enforce pays the
    compute lane over delivered room-seconds of approved hotkeys with a
    verified machine this cycle, and burns the lane on a feed error (the
    summary then names ``compute_lane_burned``). The approval gate itself
    stays inside ``gated_split_vector``.
    """

    mode = direct_contract.COMPUTE_ANCHOR_MODE if mode is None else mode
    if mode not in direct_contract.COMPUTE_ANCHOR_MODES or mode == "off":
        raise DirectValidatorError("compute anchor mode does not read the feed")
    clock = time.time() if now is None else now
    delivery: AnchorDelivery | None = None
    error: str | None = None
    if source is None:
        feed_status = COMPUTE_ANCHOR_FEED_DISABLED
    else:
        feed_status = COMPUTE_ANCHOR_FEED_ERROR
        fetch_timeout = FEED_TOTAL_TIMEOUT_SECONDS
        if deadline_monotonic is not None:
            remaining = deadline_monotonic - time.monotonic()
            fetch_timeout = min(
                FEED_TOTAL_TIMEOUT_SECONDS, remaining - FEED_DEADLINE_SLACK_SECONDS
            )
            if mode == "shadow":
                # A shadow read informs nothing, so it never takes the time the
                # writer needs to sign: it reads only with a writer reserve left.
                fetch_timeout = min(
                    fetch_timeout, remaining - SHADOW_ANCHOR_WRITER_RESERVE_SECONDS
                )
        if mode == "shadow":
            fetch_timeout = min(fetch_timeout, SHADOW_ANCHOR_FEED_TIMEOUT_SECONDS)
        if fetch_timeout <= 0:
            error = "cycle deadline"
        else:
            try:
                delivery = (read or read_anchor_delivery)(
                    source, clock=clock, timeout=fetch_timeout
                )
                feed_status = COMPUTE_ANCHOR_FEED_OK
            except Exception as exc:  # noqa: BLE001 - never fails the cycle
                error = (
                    str(exc)
                    if isinstance(exc, (EscapeReceiptError, DirectValidatorError))
                    else type(exc).__name__
                )[:200]
    verified = dict(plan.raw_scores)
    delivered = dict(delivery.seconds_by_hotkey) if delivery is not None else {}
    summary: dict[str, object] = {
        "mode": mode,
        "feed_status": feed_status,
        "body_bytes": delivery.body_bytes if delivery is not None else None,
        "uids": {
            str(uid): {
                "hotkey": hotkey,
                "verified_machines": verified.get(uid, 0),
                "delivered_room_seconds": (
                    delivered.get(hotkey, 0) if delivery is not None else None
                ),
            }
            for uid, hotkey in plan.uid_hotkeys
        },
    }
    if delivery is not None:
        summary.update(
            {
                "since": delivery.since,
                "until": delivery.until,
                "accepted": len(delivery.delivery_round.accepted_digests),
                "refused": dict(sorted(delivery.delivery_round.refused.items())),
            }
        )
    if error is not None:
        summary["error"] = error
    if mode != "enforce":
        return plan, summary

    approved = approved_miners.APPROVED_COMPUTE_HOTKEYS
    burned_reason: str | None = None
    units: tuple[tuple[int, int], ...] = ()
    digests: tuple[str, ...] = ()
    refused: tuple[tuple[str, int], ...] = ()
    if delivery is None:
        burned_reason = (
            "delivery feed is disabled"
            if feed_status == COMPUTE_ANCHOR_FEED_DISABLED
            else "delivery feed is unavailable"
        )
    else:
        units = tuple(
            (uid, delivered[hotkey])
            for uid, hotkey in plan.uid_hotkeys
            if hotkey in approved
            and verified.get(uid, 0) > 0
            and delivered.get(hotkey, 0) > 0
        )
        digests = delivery.delivery_round.accepted_digests
        refused = tuple(sorted(delivery.delivery_round.refused.items()))
    anchored = dataclasses.replace(
        plan,
        compute_anchor_mode="enforce",
        compute_anchor_units=units,
        compute_anchor_accepted_digests=digests,
        compute_anchor_refused=refused,
    )
    evidence = {
        **anchored.compute_anchor_identity(),
        "feed_status": feed_status,
        "since": delivery.since if delivery is not None else None,
        "until": delivery.until if delivery is not None else None,
        "signer_set_sha256": (
            delivery.delivery_round.evidence()["signer_set_sha256"]
            if delivery is not None
            else None
        ),
    }
    evidence_digest = (
        "sha256:"
        + hashlib.sha256(
            canonical_document_bytes(
                {
                    "direct_evidence_digest": plan.evidence_digest,
                    "compute_anchor": evidence,
                }
            )
        ).hexdigest()
    )
    anchored = dataclasses.replace(anchored, evidence_digest=evidence_digest)
    wire_uids, wire_weights = anchored.expected_vector()
    anchored = dataclasses.replace(
        anchored, wire_uids=wire_uids, wire_weights=wire_weights
    )
    anchored.kwargs()
    summary["units_by_uid"] = [list(row) for row in units]
    if burned_reason is not None:
        summary["compute_lane_burned"] = burned_reason
    return anchored, summary


def apply_referral_receipts(
    plan: DirectWeightPlan,
    source: str | None,
    *,
    mode: str | None = None,
    now: float | None = None,
    load: Callable[[str], list[object]] | None = None,
    deadline_monotonic: float | None = None,
) -> tuple[DirectWeightPlan, dict[str, object]]:
    """Pay Refer and Earn receipts the Alpha they name, from the referral lane.

    Shadow returns ``plan`` itself, so the plan, its identity and the vector
    are byte-identical to a release without the lane; the summary is for the
    cycle event only. Enforce adds the lane and binds the receipt digests into
    the evidence digest. A feed that cannot be read, or a scoring failure,
    leaves the plan unchanged in both: that part of the vector stays burned and
    the cycle still writes. The read keeps the writer's time back, as the
    escape read does.
    """

    mode = direct_contract.REFERRAL_LANE_MODE if mode is None else mode
    if mode not in direct_contract.REFERRAL_LANE_MODES or mode == "off":
        raise DirectValidatorError("referral lane mode does not read the feed")
    summary: dict[str, object] = {
        "mode": mode,
        "share": str(direct_contract.REFERRAL_LANE_SHARE),
    }
    if source is None:
        return plan, {**summary, "status": "DISABLED"}
    timeout = FEED_TOTAL_TIMEOUT_SECONDS
    if deadline_monotonic is not None:
        timeout = min(
            timeout,
            deadline_monotonic - time.monotonic() - ESCAPE_FEED_WRITER_RESERVE_SECONDS,
        )
    if timeout <= 0:
        return plan, {
            **summary,
            "status": "SOURCE_UNAVAILABLE",
            "error": "cycle deadline",
        }
    clock = time.time() if now is None else now
    loader = load or (
        lambda path: load_receipt_feed(
            path,
            timeout=timeout,
            window_seconds=direct_contract.REFERRAL_PAY_WINDOW_SECONDS,
            now=clock,
        )
    )
    try:
        receipts = loader(source)
    except Exception as exc:  # noqa: BLE001 - never fails the cycle
        error = str(exc) if isinstance(exc, EscapeReceiptError) else type(exc).__name__
        return plan, {**summary, "status": "SOURCE_UNAVAILABLE", "error": error[:200]}
    try:
        referral_round = score_referral_receipts(
            receipts,
            registered={
                hotkey: uid
                for hotkey, uid in (plan.snapshot.registered_hotkeys or {}).items()
                if hotkey not in REFUSE_HOTKEYS
                and hotkey != CANARY_HOTKEY
                # The burn destination is never a lane recipient.
                and hotkey != plan.burn_hotkey
            },
            validator_uid=plan.snapshot.validator_uid,
            now=clock,
        )
        summary.update(referral_round.summary())
        if not referral_round.rao_by_uid:
            return plan, {**summary, "status": "NOTHING_OWED"}
        lane = direct_contract.referral_lane_weights(
            referral_round.rao_by_uid, dict(referral_round.uid_hotkeys)
        )
        summary["weight_by_uid"] = [list(row) for row in sorted(lane.items())]
        paid = dataclasses.replace(
            plan,
            evidence_digest="sha256:"
            + hashlib.sha256(
                canonical_document_bytes(
                    {
                        "direct_evidence_digest": plan.evidence_digest,
                        "referral": referral_round.evidence(),
                    }
                )
            ).hexdigest(),
            referral_rao_by_uid=referral_round.rao_by_uid,
            referral_uid_hotkeys=referral_round.uid_hotkeys,
        )
        wire_uids, wire_weights = paid.expected_vector()
        paid = dataclasses.replace(paid, wire_uids=wire_uids, wire_weights=wire_weights)
        paid.kwargs()
    except Exception as exc:  # noqa: BLE001 - never fails the cycle
        error = (
            str(exc)
            if isinstance(exc, (EscapeReceiptError, DirectValidatorError))
            else type(exc).__name__
        )
        return plan, {**summary, "status": "SCORING_UNAVAILABLE", "error": error[:200]}
    if mode != "enforce":
        return plan, {**summary, "status": "SHADOW"}
    return paid, {**summary, "status": "APPLIED"}


def _verifier_outage(result: MultiComputeRound) -> bool:
    """True when an INFRA verdict may mean this validator's verifier is down.

    INFRA means the verifier could not reach a verdict (collateral fetch, a
    timeout, unreadable verifier output), which says nothing about the machine,
    so a round with INFRA verdicts is not written: it would zero machines for
    this validator's own outage. But one machine's evidence is miner-supplied,
    and a miner whose evidence alone ends in INFRA must not stop every other
    miner's weights. A verifier that returned PASS for another machine of the
    same TEE kind in this same round was at least partly working, so an INFRA
    row of that kind can earn zero (it is never paid) and the round can be
    written. It is not proof: collateral is per platform (Intel) or per chip
    (AMD), so a partial outage looks the same, and then honest machines lose
    the round. With no PASS of that kind the INFRA cannot be told apart from
    an outage at all, and the round halts as before.

    This decides who is paid, so it ships opt-in: only with
    ``CATHEDRAL_INFRA_HALT=scoped`` does a round with proven-up verifiers get
    written. Otherwise any INFRA verdict halts, as it always has, and the halt
    says when the scoped rule would have written the round.
    """

    for kind, infra in (
        (EVIDENCE_KIND_TDX, result.qvl_infra_count),
        (EVIDENCE_KIND_SEV_SNP, result.snp_infra_count),
    ):
        if infra and not any(
            row.get("tee_kind") == kind
            and row.get("verdict") == QuoteVerdict.PASS.value
            for row in result.rows
        ):
            return True
    return False


def compute_lane_unproven(result: MultiComputeRound) -> str | None:
    """Why this round cannot pay the compute lane, or None when it can.

    Before the gated split an unproven round refused the whole write. That
    would now leave the previous on-chain row in force, and any miner could
    cause it by returning evidence that ends in INFRA. So an unproven round
    never stops the write: it burns the compute lane for this cycle instead.

    An INFRA verdict on a hotkey that is not on the approved list is ignored
    altogether. That hotkey earns no compute weight whatever its verdict, so
    its evidence must not decide what approved miners are paid. Only an INFRA
    verdict on an approved hotkey, or one that cannot be tied to a hotkey, is
    judged by the existing halt rule, and where that rule used to refuse, the
    lane is burned. Nobody is paid another approved miner's share because of
    this validator's own verifier outage.
    """

    if result.feature_blocked or result.blockers:
        return "machine verification round is not fully proven"
    infra_rows = [
        row for row in result.rows if row.get("verdict") == QuoteVerdict.INFRA.value
    ]
    approved = approved_miners.APPROVED_COMPUTE_HOTKEYS
    if len(infra_rows) == result.qvl_infra_count + result.snp_infra_count and not any(
        row.get("hotkey") in approved for row in infra_rows
    ):
        return None
    if _verifier_outage(result):
        return "machine verification round is not fully proven"
    mode, _source = resolve_infra_halt_mode()
    if mode != INFRA_HALT_SCOPED:
        return (
            "machine verification round is not fully proven (the verifiers "
            "passed other machines of each INFRA kind this round, so "
            f"{INFRA_HALT_ENV}={INFRA_HALT_SCOPED} would pay it)"
        )
    return None


def _positive_machine_rows(
    result: MultiComputeRound,
    miners: Sequence[ServingAxon],
) -> tuple[dict[str, Any], ...]:
    if compute_lane_unproven(result) is not None:
        # No machine is counted, so the compute lane is burned this cycle.
        return ()
    identities = {miner.uid: miner.hotkey for miner in miners}
    fleet_ok: set[int] = set()
    for uid, hotkey in identities.items():
        matching = [
            row
            for row in result.fleet
            if row.get("uid") == uid and row.get("hotkey") == hotkey
        ]
        if len(matching) != 1:
            raise DirectValidatorError("scoring round has no unique miner fleet row")
        if (
            matching[0].get("ok") is True
            and matching[0].get("singleton_compatibility") is False
        ):
            fleet_ok.add(uid)

    rows: list[dict[str, Any]] = []
    observed_sat_units: dict[str, int] = {}
    for source in result.rows:
        uid = source.get("uid")
        hotkey = source.get("hotkey")
        if not isinstance(uid, int) or identities.get(uid) != hotkey:
            raise DirectValidatorError(
                "machine result belongs to another UID or hotkey"
            )
        counted = source.get("counted_units")
        sat_units = source.get("sat_units")
        paid = (
            source.get("verdict") == "PASS"
            and source.get("platform_identity_verified") is True
            and source.get("sat_rule") == SAT_WORK_UNIT_RULE
            and isinstance(sat_units, int)
            and not isinstance(sat_units, bool)
            and sat_units > 0
            and counted == sat_units
            and not source.get("score_reasons")
            and not source.get("sat_error")
            and uid in fleet_ok
        )
        if not paid:
            continue
        for field in ("endpoint", "channel_id", "machine_id"):
            if not isinstance(source.get(field), str) or not source[field]:
                raise DirectValidatorError(f"verified machine is missing {field}")
        rows.append(dict(source))
        observed_sat_units[str(hotkey)] = observed_sat_units.get(str(hotkey), 0) + (
            sat_units
        )

    for field in ("endpoint", "channel_id", "machine_id"):
        values = [row[field] for row in rows]
        if len(values) != len(set(values)):
            raise DirectValidatorError(
                f"positive machine rows survived duplicate {field} rejection"
            )
    known_hotkeys = set(identities.values())
    if set(result.verified_units) - known_hotkeys or any(
        result.verified_units.get(identities[uid], 0)
        != observed_sat_units.get(identities[uid], 0)
        for uid in fleet_ok
    ):
        raise DirectValidatorError("SAT unit aggregation differs from positive rows")
    rows.sort(key=lambda row: (row["uid"], row["machine_id"], row["endpoint"]))
    return tuple(rows)


def build_direct_plan(
    snapshot: FinalizedMetagraphSnapshot,
    result: MultiComputeRound,
    *,
    scored_miners: Sequence[ServingAxon] | None = None,
    tdx_policy: TdxMeasurementPolicy | None = None,
) -> DirectWeightPlan:
    """Count unique verified machines per UID and build the gated vector.

    Only hotkeys on the release's approved list earn compute weight; the rest
    of the vector goes to the subnet owner hotkey, resolved here from the
    anchor metagraph. With no approved machine verified the compute share is
    burned and the vector is still built.

    With a TDX measurement policy the evidence document names its mode and
    digest, so the evidence digest binds which policy produced the vector
    (enforce drops refused machines from ``machines``). Without one the
    document is exactly as before.
    """

    miners = tuple(snapshot.miners if scored_miners is None else scored_miners)
    miner_by_uid = {miner.uid: miner for miner in miners}
    if len(miner_by_uid) != len(miners) or any(
        snapshot.miner_by_uid().get(uid) != miner for uid, miner in miner_by_uid.items()
    ):
        raise DirectValidatorError("scored miners do not belong to the anchor")
    rows = _positive_machine_rows(result, miners)
    grouped: dict[int, list[str]] = {miner.uid: [] for miner in miners}
    for row in rows:
        grouped[int(row["uid"])].append(str(row["machine_id"]))
    raw_scores = tuple((uid, len(grouped[uid])) for uid in sorted(grouped))
    uid_hotkeys = {uid: miner_by_uid[uid].hotkey for uid in sorted(miner_by_uid)}
    burn_hotkey = SUBNET_OWNER_BURN_HOTKEYS.get(snapshot.netuid)
    burn_uid = (snapshot.registered_hotkeys or {}).get(burn_hotkey or "")
    if (
        burn_hotkey is None
        or isinstance(burn_uid, bool)
        or not isinstance(burn_uid, int)
    ):
        # There is no fallback destination for the burn share.
        raise DirectValidatorError(
            "the pinned subnet owner burn hotkey is not registered at the anchor"
        )
    evidence = {
        "schema": "cathedral_direct_validator_evidence_v1",
        "anchor": snapshot.identity(),
        "qvl_digest": DIRECT_VALIDATOR_QVL_DIGEST,
        "fleet": list(result.fleet),
        "machines": rows,
        "exclusions": list(result.exclusions),
        "sat_rule": SAT_WORK_UNIT_RULE,
        "response_deadlines_seconds": {
            "discovery": DISCOVERY_RESPONSE_DEADLINE_SECONDS,
            "miner_total": MINER_RESPONSE_DEADLINE_SECONDS,
            "full_cycle": FULL_CYCLE_RESPONSE_DEADLINE_SECONDS,
        },
        "max_concurrent_miners": MAX_CONCURRENT_MINERS,
        "scheduling_order": "finalized_anchor_hash_rotation",
    }
    if tdx_policy is not None:
        evidence["tdx_measurement_policy"] = {
            "mode": tdx_policy.mode,
            "digest": tdx_policy.digest,
        }
    evidence_digest = (
        "sha256:" + hashlib.sha256(canonical_document_bytes(evidence)).hexdigest()
    )
    plan = DirectWeightPlan(
        snapshot=snapshot,
        qvl_digest=DIRECT_VALIDATOR_QVL_DIGEST,
        evidence_digest=evidence_digest,
        machine_ids_by_uid=tuple(
            (uid, tuple(sorted(grouped[uid]))) for uid in sorted(grouped)
        ),
        raw_scores=raw_scores,
        uid_hotkeys=tuple(sorted(uid_hotkeys.items())),
        wire_uids=(),
        wire_weights=(),
        burn_uid=burn_uid,
        burn_hotkey=burn_hotkey,
    )
    wire_uids, wire_weights = plan.expected_vector()
    plan = dataclasses.replace(plan, wire_uids=wire_uids, wire_weights=wire_weights)
    plan.kwargs()
    return plan


def _reported_exclusion_category(value: object) -> str:
    if not isinstance(value, str):
        return "other"
    if value.startswith("fleet uid "):
        return "fleet"
    if value.startswith("duplicate endpoints:"):
        return "duplicate_endpoint"
    if value.startswith("duplicate channels:"):
        return "duplicate_channel"
    if value.startswith("duplicate hardware:"):
        return "duplicate_hardware"
    return "other"


def _tdx_measurement_summary(
    result: MultiComputeRound, tdx_policy: TdxMeasurementPolicy
) -> dict[str, object]:
    """What the TDX measurement policy saw this cycle, for the operator.

    Built from every TDX row the policy judged (each QVL PASS), paid or not,
    so shadow mode shows the measurements to review before enforcing, and
    enforce shows what it refused. Bounded: at most
    MAX_REPORTED_TDX_MEASUREMENTS distinct measurements, the most common first.
    ``registry_release`` appears only when the policy file's source record
    names this exact file; this summary never enters the evidence digest.
    """

    judged = [
        row
        for row in result.rows
        if row.get("measurement_policy_digest") == tdx_policy.digest
    ]
    counts: dict[str, int] = {}
    image_counts: dict[str, int] = {}
    for row in judged:
        measurement = row.get("measurement")
        if isinstance(measurement, str):
            counts[measurement] = counts.get(measurement, 0) + 1
        image = row.get("image_measurement")
        if isinstance(image, str):
            image_counts[image] = image_counts.get(image, 0) + 1
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    reported = ranked[:MAX_REPORTED_TDX_MEASUREMENTS]
    summary: dict[str, object] = {
        "mode": tdx_policy.mode,
        "policy_digest": tdx_policy.digest,
        "machines": len(judged),
        "allowed_machines": sum(
            row.get("measurement_allowed") is True for row in judged
        ),
        "missing_measurement": sum(
            not isinstance(row.get("measurement"), str) for row in judged
        ),
        "observed": {
            measurement: {
                # A machine is admitted by its v1 value or its v2 image
                # identity, so a v1 value counts as allowed when any machine
                # reporting it was.
                "allowed": tdx_policy.admits(measurement)
                or any(
                    row.get("measurement") == measurement
                    and row.get("measurement_allowed") is True
                    for row in judged
                ),
                "machines": machines,
            }
            for measurement, machines in sorted(reported)
        },
        "observed_omitted": len(ranked) - len(reported),
    }
    if image_counts:
        # The v2 image identities (cathedral-sandbox docs/MRTD.md), the values
        # to list on a provider that sets MROWNER per VM. Present only when
        # the pinned verifier emits them.
        ranked_images = sorted(
            image_counts.items(), key=lambda item: (-item[1], item[0])
        )
        reported_images = ranked_images[:MAX_REPORTED_TDX_MEASUREMENTS]
        summary["observed_images"] = {
            image: {"allowed": tdx_policy.admits(None, image), "machines": machines}
            for image, machines in sorted(reported_images)
        }
        summary["observed_images_omitted"] = len(ranked_images) - len(reported_images)
    if tdx_policy.registry_release is not None:
        summary["registry_release"] = tdx_policy.registry_release
    return summary


def _evidence_cycle_summary(
    snapshot: FinalizedMetagraphSnapshot,
    result: MultiComputeRound,
    plan: DirectWeightPlan,
    tdx_policy: TdxMeasurementPolicy | None = None,
) -> dict[str, object]:
    """Return fixed-shape telemetry which never enters scoring.

    ``sample_sum`` is cumulative task time across concurrent miners. The event's
    ``evidence_cycle_elapsed_ms`` remains the sole end-to-end wall duration.
    With a TDX measurement policy it also carries ``tdx_measurement``.
    """

    phase_summary: dict[str, dict[str, int | None]] = {}
    for phase in PHASE_TIMING_FIELDS:
        values: list[int] = []
        sources = result.fleet if phase == "fleet" else result.rows
        for row in sources:
            timings = row.get("phase_timings_ms")
            if not isinstance(timings, dict):
                continue
            value = timings.get(phase)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                values.append(value)
        phase_summary[phase] = {
            "samples": len(values),
            "minimum": min(values) if values else None,
            "maximum": max(values) if values else None,
            "sample_sum": sum(values),
        }

    reported_categories = {name: 0 for name in _REPORTED_EXCLUSION_CATEGORIES}
    for exclusion in result.exclusions:
        reported_categories[_reported_exclusion_category(exclusion)] += 1
    skipped_axons = {}
    for reason in AXON_SKIP_REASONS:
        value = snapshot.skipped_axons.get(reason, 0)
        skipped_axons[reason] = (
            value
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0
            else 0
        )
    admitted_machine_rows = sum(count for _uid, count in plan.raw_scores)
    summary: dict[str, object] = {
        "phase_timings_ms": phase_summary,
        "exclusions": {
            "skipped_axons": skipped_axons,
            "failed_fleets": sum(row.get("ok") is not True for row in result.fleet),
            "excluded_machine_rows": max(0, len(result.rows) - admitted_machine_rows),
            "reported": len(result.exclusions),
            "reported_categories": reported_categories,
        },
    }
    if tdx_policy is not None:
        summary["tdx_measurement"] = _tdx_measurement_summary(result, tdx_policy)
    return summary


def _run_direct_cycle_unlocked(
    *,
    subtensor: Any,
    keypair: Any,
    verifier_adapter: ComputeAdapter,
    writer: Any,
    report_recovery: Callable[[dict[str, Any]], None],
    netuid: int,
    snp_verifier: SnpProductionVerifier | None = None,
    tdx_policy: TdxMeasurementPolicy | None = None,
    telemetry_sink: TelemetrySpool | None = None,
    pool_inventory: tuple[Path, str] | None = None,
    snp_roster: SnpRosterExport | None = None,
    escape_config: EscapeReceiptConfig | None = None,
    compute_anchor_source: str | None = None,
    referral_source: str | None = None,
) -> dict[str, Any]:
    """Recover first, otherwise derive and submit at most one fresh vector.

    A recovery that proves the pending hash expired without inclusion wrote
    nothing and leaves no pending intent, so this cycle goes on to score and
    submit instead of spending a whole interval on bookkeeping. Its event goes
    to ``report_recovery`` first, so it is still reported on its own even when
    the fresh cycle then fails. The reporter is required: a caller that could
    omit it would silently lose that event. Every other recovery outcome ends
    the cycle exactly as before.
    """

    from .direct_writer import (
        STATUS_COMMITTED,
        STATUS_EXPIRED,
        STATUS_REVEAL_UNPROVEN,
        STATUS_REVEALED,
    )

    pending_telemetry = (
        PendingTelemetryStore(telemetry_sink) if telemetry_sink is not None else None
    )
    recovered = writer.recover()
    if recovered is not None:
        recovery_event = _recovered_cycle_event(
            recovered=recovered,
            writer=writer,
            keypair=keypair,
            telemetry_sink=telemetry_sink,
        )
        # A proven reveal, like a proven expiry, leaves nothing to wait for,
        # so this cycle goes on to score and commit, as it does once a commit
        # is gone and its reveal can no longer be read. A commit still
        # awaiting its reveal ends the cycle: nothing is signed until then.
        if getattr(recovered, "status", None) not in {
            STATUS_EXPIRED,
            STATUS_REVEALED,
            STATUS_REVEAL_UNPROVEN,
        }:
            return recovery_event
        report_recovery(recovery_event)
    if getattr(verifier_adapter, "qvl_digest", None) != DIRECT_VALIDATOR_QVL_DIGEST:
        raise DirectValidatorError(
            "direct validator adapter does not use the pinned QVL digest"
        )
    cycle_started = time.monotonic()
    cycle_deadline = cycle_started + FULL_CYCLE_RESPONSE_DEADLINE_SECONDS
    snapshot = finalized_serving_miners_snapshot(subtensor, keypair, netuid)
    if snapshot.netuid != netuid:
        raise DirectValidatorError(
            "finalized snapshot was read on another netuid than this cycle"
        )
    if time.monotonic() >= cycle_deadline:
        raise DirectValidatorError("full evidence cycle expired during discovery")
    # Miners are challenged for the subnet whose metagraph named them, which
    # the checks above have tied to this cycle and to its writer.
    if snapshot.miners:
        result = score_multicompute_round(
            axons=snapshot.miners,
            keypair=keypair,
            anchor_hash=snapshot.block_hash,
            verifier_adapter=verifier_adapter,
            snp_verifier=snp_verifier,
            tdx_policy=tdx_policy,
            cycle_deadline_monotonic=cycle_deadline,
            netuid=snapshot.netuid,
        )
    else:
        # Nobody serves, so there is nothing to challenge. The plan below is
        # the burn, plus the escape share when there are verified breaks.
        result = MultiComputeRound(
            rows=(),
            fleet=(),
            verified_units={},
            pass_count=0,
            qvl_infra_count=0,
            feature_blocked=False,
            exclusions=(),
            blockers=(),
        )
    plan = build_direct_plan(snapshot, result, tdx_policy=tdx_policy)
    plan, uptime_summary = apply_uptime_rule(
        plan, telemetry_sink.history if telemetry_sink is not None else None
    )
    compute_unproven = compute_lane_unproven(result)
    evidence_summary = _evidence_cycle_summary(
        snapshot, result, plan, tdx_policy=tdx_policy
    )
    escape_summary: dict[str, object] | None = None
    if escape_config is not None:
        plan, escape_summary = apply_escape_receipts(
            plan, escape_config, deadline_monotonic=cycle_deadline
        )
        _warn_escape_lane_burned(escape_summary)
    # After the escape read, so a slow delivery feed cannot starve it.
    anchor_summary: dict[str, object] | None = None
    if direct_contract.COMPUTE_ANCHOR_MODE != "off":
        plan, anchor_summary = apply_compute_anchor(
            plan, compute_anchor_source, deadline_monotonic=cycle_deadline
        )
    # Last, so a slow referral feed cannot starve the reads that pay miners.
    referral_summary: dict[str, object] | None = None
    if direct_contract.REFERRAL_LANE_MODE != "off":
        plan, referral_summary = apply_referral_receipts(
            plan, referral_source, deadline_monotonic=cycle_deadline
        )
    evidence_completed = time.monotonic()
    if evidence_completed >= cycle_deadline:
        raise DirectValidatorError("full evidence cycle expired before submission")
    evidence_cycle_elapsed_ms = max(0, int((evidence_completed - cycle_started) * 1000))
    reconciled_event_id: str | None = None
    prepared_before_commit = False
    if (
        pending_telemetry is not None
        and getattr(writer, "commit_reveal", None) is not None
    ):
        # A hard kill cannot run the ambiguity handler below. Keep only the
        # sanitized facts before a timelocked write can sign; the journal is
        # still authoritative and no event is signed/published until reveal.
        # Plain writes retain their existing post-submission projection order.
        try:
            prior_event = pending_telemetry.finalize(keypair=keypair)
            if prior_event is not None:
                reconciled_event_id = str(prior_event["event_id"])
        except Exception:
            pass
        try:
            pending_telemetry.prepare(
                build_telemetry_candidate(result_rows=result.rows, plan=plan),
                plan,
                None,
            )
            prepared_before_commit = True
        except Exception:
            # Telemetry availability never controls scoring or chain writes.
            # The post-submit path retries and reports a projection failure.
            pass
    try:
        receipt = writer.submit(plan, cycle_deadline_monotonic=cycle_deadline)
    except Exception as exc:
        # The writer owns the chain ambiguity boundary. Only after it returns
        # control may telemetry persist the in-memory candidate for recovery.
        from .direct_writer import (
            DirectSubmissionAmbiguous,
            DirectSubmissionContradiction,
        )

        if (
            pending_telemetry is not None
            and isinstance(exc, DirectSubmissionAmbiguous)
            and not isinstance(exc, DirectSubmissionContradiction)
        ):
            try:
                plan_identity_sha256 = (
                    "sha256:"
                    + hashlib.sha256(
                        canonical_document_bytes(plan.identity())
                    ).hexdigest()
                )
                if journal_pending_plan_matches(
                    writer.state_path,
                    plan_identity_sha256,
                ):
                    pending_telemetry.prepare(
                        build_telemetry_candidate(
                            result_rows=result.rows,
                            plan=plan,
                        ),
                        plan,
                        None,
                    )
            except Exception:
                pass
        raise
    event = {
        "status": receipt.status,
        "anchor": snapshot.identity(),
        "raw_scores": [list(row) for row in plan.raw_scores],
        "wire_uids": list(plan.wire_uids),
        "wire_weights": list(plan.wire_weights),
        "evidence_digest": plan.evidence_digest,
        "evidence_cycle_elapsed_ms": evidence_cycle_elapsed_ms,
        "evidence_summary": evidence_summary,
        "receipt": receipt.as_document(),
    }
    event["uptime"] = uptime_summary
    if escape_summary is not None:
        event["escape_receipts"] = escape_summary
    if anchor_summary is not None:
        event["compute_anchor"] = anchor_summary
    if referral_summary is not None:
        event["referral_receipts"] = referral_summary
    anchor_burned = (
        anchor_summary.get("compute_lane_burned")
        if anchor_summary is not None
        else None
    )
    if compute_unproven is not None or anchor_burned is not None:
        # An enforce anchor without a readable feed burns the lane as an
        # INFRA verdict does: nobody is paid on unproven delivery.
        event["compute_lane"] = {
            "status": "BURNED_UNPROVEN",
            "reason": compute_unproven or anchor_burned,
        }
    if pool_inventory is not None:
        try:
            from .pool_inventory import publish_cycle_inventory

            inventory_path, inventory_network = pool_inventory
            inventory_id = publish_cycle_inventory(
                inventory_path,
                snapshot=snapshot,
                result=result,
                healthy_rows=_positive_machine_rows(result, snapshot.miners),
                network=inventory_network,
                keypair=keypair,
            )
            event["pool_inventory"] = {
                "status": "PUBLISHED",
                "inventory_id": inventory_id,
            }
        except Exception:
            # The inventory is a public projection of this round. Failing to
            # write it never changes the round, its weights, or its receipt.
            event["pool_inventory"] = {"status": "FAILED"}
    if snp_roster is not None:
        # After the write returned, whatever its status: the roster reports
        # what this round verified, which a commit awaiting its reveal or an
        # expired extrinsic does not change. Never raises into the cycle.
        try:
            from .snp_roster import export_cycle_roster
            from .testnet import request_network

            event["snp_roster"] = export_cycle_roster(
                snp_roster,
                healthy_rows=_positive_machine_rows(result, snapshot.miners),
                network=request_network(),
                netuid=snapshot.netuid,
                block_number=snapshot.block_number,
                validator_uid=snapshot.validator_uid,
                keypair=keypair,
            )
        except Exception as exc:  # noqa: BLE001 - never fails the cycle
            from .snp_roster import SnpRosterError

            event["snp_roster"] = {
                "status": "FAILED",
                "error": str(exc)[:200]
                if isinstance(exc, SnpRosterError)
                else type(exc).__name__,
            }
    if getattr(receipt, "status", None) == STATUS_EXPIRED:
        # The writer proved these bytes can never land and nothing was
        # written, so there is no finalized receipt for telemetry; a prior
        # pending candidate keeps waiting for the next confirmed write.
        return event
    if pending_telemetry is not None and not prepared_before_commit:
        try:
            # A prior candidate contains its own finalized receipt. Reconcile
            # only after this cycle's authoritative chain write has finished.
            prior_event = pending_telemetry.finalize(keypair=keypair)
            if prior_event is not None:
                reconciled_event_id = str(prior_event["event_id"])
        except Exception:
            pass
    if getattr(receipt, "status", None) == STATUS_COMMITTED:
        # A timelocked commit has written no weights yet, so nothing is
        # published. The round's sanitized facts exist only in this cycle, so
        # they are kept for the cycle that proves the reveal: that one
        # publishes them with the block in which the chain applied the vector.
        if pending_telemetry is not None:
            try:
                if not prepared_before_commit:
                    pending_telemetry.prepare(
                        build_telemetry_candidate(result_rows=result.rows, plan=plan),
                        plan,
                        None,
                    )
                event["telemetry"] = {"status": "AWAITING_REVEAL"}
            except Exception:
                # As for a plain write: a local projection failure is
                # reported and never changes the commit.
                event["telemetry"] = {"status": "FAILED"}
        if reconciled_event_id is not None:
            event["reconciled_telemetry_event_id"] = reconciled_event_id
        return event
    if telemetry_sink is not None:
        try:
            if pending_telemetry is None:
                raise TelemetryError("telemetry pending store is absent")
            # Every telemetry filesystem operation happens only after the
            # authoritative writer has returned a finalized receipt.
            telemetry_candidate = build_telemetry_candidate(
                result_rows=result.rows,
                plan=plan,
            )
            pending_telemetry.prepare(telemetry_candidate, plan, receipt)
            telemetry = pending_telemetry.finalize(
                keypair=keypair,
                expected_receipt=receipt,
            )
            if telemetry is None:
                raise TelemetryError("finalized telemetry event is absent")
            event["telemetry"] = {
                "status": "SPOOLED",
                "event_id": telemetry["event_id"],
            }
        except Exception:
            # The scoring result and finalized chain receipt are authoritative.
            # A local projection failure is reported but never changes them.
            event["telemetry"] = {"status": "FAILED"}
    if reconciled_event_id is not None:
        event["reconciled_telemetry_event_id"] = reconciled_event_id
    return event


def _recovered_cycle_event(
    *,
    recovered: Any,
    writer: Any,
    keypair: Any,
    telemetry_sink: TelemetrySpool | None,
) -> dict[str, Any]:
    """Project one already-finalized writer recovery without chain access."""

    event = {"status": recovered.status, "recovery": recovered.as_document()}
    if telemetry_sink is None:
        return event
    event["telemetry"] = _reconcile_pending_telemetry(
        writer=writer,
        keypair=keypair,
        telemetry_sink=telemetry_sink,
        # A proven reveal is published as the write it is: confirmed at the
        # block the chain applied the vector.
        expected_receipt=applied_reveal_receipt(recovered),
    ) or {"status": "NO_FINALIZED_EVENT"}
    return event


def _reconcile_pending_telemetry(
    *,
    writer: Any,
    keypair: Any,
    telemetry_sink: TelemetrySpool,
    expected_receipt: Any | None = None,
) -> dict[str, Any] | None:
    """Retry one plan-bound telemetry projection from finalized journal state."""

    pending_telemetry = PendingTelemetryStore(telemetry_sink)
    try:
        pending_plan = pending_telemetry.plan_identity_sha256()
        if pending_plan is None:
            return None
        journal_receipt = journal_receipt_for_plan(writer.state_path, pending_plan)
        if journal_receipt is None or (
            expected_receipt is not None and journal_receipt != expected_receipt
        ):
            return {"status": "NO_FINALIZED_EVENT"}
        if not pending_telemetry.bind_receipt(pending_plan, journal_receipt):
            return {"status": "NO_FINALIZED_EVENT"}
        telemetry = pending_telemetry.finalize(
            keypair=keypair,
            expected_receipt=journal_receipt,
        )
        return (
            {"status": "SPOOLED", "event_id": telemetry["event_id"]}
            if telemetry is not None
            else {"status": "NO_FINALIZED_EVENT"}
        )
    except Exception:
        return {"status": "FAILED"}


def run_direct_cycle(
    *,
    subtensor: Any,
    keypair: Any,
    verifier_adapter: ComputeAdapter,
    writer: Any,
    report_recovery: Callable[[dict[str, Any]], None],
    snp_verifier: SnpProductionVerifier | None = None,
    tdx_policy: TdxMeasurementPolicy | None = None,
    telemetry_sink: TelemetrySpool | None = None,
    netuid: int = NETUID,
    pool_inventory: tuple[Path, str] | None = None,
    snp_roster: SnpRosterExport | None = None,
    escape_config: EscapeReceiptConfig | None = None,
    compute_anchor_source: str | None = None,
    referral_source: str | None = None,
) -> dict[str, Any]:
    """Run one complete cycle while excluding a release activation.

    Test doubles without a cycle lock remain usable, while the installed
    ``DirectWeightWriter`` always supplies the per-signer flock.

    ``netuid`` is the subnet this cycle reads, challenges on behalf of, and
    hands to the writer, which refuses a plan for any subnet but its own. The
    default is the compiled netuid for callers that predate the setting;
    ``main`` always passes the value it resolved.

    ``compute_anchor_source`` is the delivery feed the compute anchor reads
    (``main`` resolves it from the environment). None means no read: in shadow
    the event says DISABLED, in enforce the compute lane burns.
    """

    netuid = require_netuid(netuid)
    # The writer would refuse this cycle's plan anyway, but only after every
    # miner had been challenged on behalf of the wrong subnet. Refuse before
    # recovery, discovery, or any signed request instead. Like the cycle lock,
    # a test double may omit the attribute; the installed writer always has it.
    writer_netuid = getattr(writer, "netuid", netuid)
    if isinstance(writer_netuid, bool) or writer_netuid != netuid:
        raise DirectValidatorError(
            "direct writer signs for another netuid than this cycle"
        )
    lock = getattr(writer, "cycle_locked", None)
    context = lock() if callable(lock) else nullcontext()
    with context:
        return _run_direct_cycle_unlocked(
            subtensor=subtensor,
            keypair=keypair,
            verifier_adapter=verifier_adapter,
            writer=writer,
            report_recovery=report_recovery,
            netuid=netuid,
            snp_verifier=snp_verifier,
            tdx_policy=tdx_policy,
            telemetry_sink=telemetry_sink,
            pool_inventory=pool_inventory,
            snp_roster=snp_roster,
            escape_config=escape_config,
            compute_anchor_source=compute_anchor_source,
            referral_source=referral_source,
        )


def _add_network_argument(parser: argparse.ArgumentParser) -> None:
    """The chain options, shared with record-failed-write and weekly-report.

    ``--network`` (alias ``--subtensor.network``) names the chain and stays
    pinned to Finney. ``--subtensor.chain_endpoint`` (or
    ``SUBTENSOR_CHAIN_ENDPOINT``) only changes where the connection goes,
    for example the operator's own subtensor node. See ``chain_target``.
    """

    add_chain_arguments(
        parser,
        network_help=(
            "chain network; this release accepts only finney (default), also "
            "SUBTENSOR_NETWORK"
        ),
    )


def _chain_target(options: argparse.Namespace) -> ChainTarget:
    """Resolve flags and environment into the one pinned chain target."""

    try:
        target = resolve_chain_target(
            getattr(options, "network", None),
            getattr(options, "chain_endpoint", None),
            default_network=request_network(),
        )
    except ChainTargetError as exc:
        raise SystemExit(f"chain endpoint refused: {exc}") from exc
    _pinned_network(target.network)
    return target


def _connect(target: ChainTarget) -> Any:
    """Connect; an operator's own node must serve the pinned chain at start.

    The pinned genesis is also checked every cycle and again before each
    signature; this makes a wrong node fail at start, before readiness,
    instead of at the first cycle. Every refusal is a status 1 message with
    the endpoint redacted. The default entrypoint path is unchanged.
    """

    if target.endpoint is None:
        return make_subtensor(bt, network=target.connect_to)
    shown = redact_endpoint(target.endpoint)
    try:
        subtensor = make_subtensor(bt, network=target.connect_to)
    except Exception as exc:
        raise SystemExit(
            f"chain endpoint {shown} refused: could not connect: {type(exc).__name__}"
        ) from exc
    try:
        genesis = observed_genesis_hash(subtensor)
    except ChainClientError as exc:
        raise SystemExit(
            f"chain endpoint {shown} refused: {scrub(str(exc), target.endpoint)}"
        ) from exc
    _print_event({"chain": {**target.event(), "genesis": genesis}})
    return subtensor


def _pinned_network(value: object) -> str:
    """Refuse any network the direct validator is not pinned to."""

    if testnet_active():
        return require_testnet_network(value)
    if value != "finney":
        raise SystemExit("direct validator is pinned to the Finney network")
    return value


def _add_netuid_argument(parser: argparse.ArgumentParser) -> None:
    """The one --netuid option, shared with the record-failed-write command.

    It is read as a string and resolved by ``_configured_netuid``, so a bad
    value is a configuration refusal rather than an argparse error.
    """

    parser.add_argument(
        "--netuid",
        action="append",
        metavar="NETUID",
        help=(
            "subnet to validate; this release accepts only the netuid it was "
            "built for, which is also what omitting the flag selects"
        ),
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cathedral-validator")
    _add_network_argument(parser)
    _add_netuid_argument(parser)
    parser.add_argument("--wallet-name", default="validator")
    parser.add_argument("--wallet-hotkey", default="default")
    parser.add_argument("--wallet-path", type=Path)
    parser.add_argument(
        "--expected-hotkey",
        required=True,
        help="public SS58 address which the loaded hotkey credential must match",
    )
    parser.add_argument("--qvl", required=True)
    parser.add_argument(
        "--snp-policy",
        required=True,
        help="owner-controlled AMD SEV-SNP production policy JSON",
    )
    parser.add_argument(
        "--snpguest",
        required=True,
        help="pinned AMD snpguest verifier",
    )
    parser.add_argument(
        "--pool-inventory",
        type=Path,
        help="publish a signed inventory of the scored pool to this path each cycle",
    )
    parser.add_argument(
        "--telemetry-spool",
        type=Path,
        help="sanitized telemetry path shared with the isolated exporter",
    )
    parser.add_argument(
        "--telemetry-reader-group",
        help="group allowed to read only the sanitized telemetry spool",
    )
    parser.add_argument(
        "--interval-seconds", type=float, default=DEFAULT_INTERVAL_SECONDS
    )
    parser.add_argument("--once", action="store_true")
    parser.add_argument(
        "--confirm-direct-write",
        action="store_true",
        help="required acknowledgement that this process signs SN94 weights",
    )
    return parser


def _configured_netuid(values: Sequence[str] | None) -> int:
    """Resolve ``--netuid`` for a release that runs only its compiled netuid.

    An absent flag behaves exactly as before the flag existed. A value is
    parsed here rather than by argparse because an argparse error exits with
    status 2, which the unit's ``RestartPreventExitStatus=2`` never restarts.
    Every refusal below is a ``SystemExit`` message, status 1, like the other
    configuration refusals in ``main``.

    Any value other than the compiled netuid is refused for now. The updater
    and the status tool still spell out the journal directory for the compiled
    netuid, and the updater's cycle lock sits beside that journal. A writer on
    another netuid would journal and lock where neither of them looks, so an
    update could activate in the middle of a signing cycle.
    """

    return configured_netuid(list(values) if values is not None else None)


def _capacity_shadow_from_environment() -> CapacityShadow | None:
    """Load the optional capacity receipt policy (shadow scoring only).

    Named by an environment variable for the same rollback reason as the other
    optional policies. A policy that does not load is reported and skipped,
    never fatal: shadow scoring must not stop a validator that pays today.
    """

    path = os.environ.get(CAPACITY_POLICY_ENV, "").strip()
    if not path:
        return None
    try:
        policy = load_capacity_policy(path, now=datetime.now(timezone.utc))
    except Exception as exc:  # noqa: BLE001 - never fatal, see above
        error = str(exc) if isinstance(exc, CapacityPolicyError) else type(exc).__name__
        _print_event({"capacity_shadow": {"status": "DISABLED", "error": error[:200]}})
        return None
    if policy.price_table_digest is None:
        # Said once, at start: without a pinned digest the rollback floor is
        # only minimum_price_table_sequence (docs/CAPACITY_RECEIPTS.md).
        _print_event(
            {
                "capacity_shadow": {
                    "status": "LOADED",
                    "warning": "price_table_digest is not pinned: any validly signed"
                    " price table at or above sequence"
                    f" {policy.minimum_price_table_sequence} is accepted",
                }
            }
        )
    return CapacityShadow(policy)


def _capacity_shadow_event(
    event: dict[str, Any], capacity_shadow: CapacityShadow | None, netuid: int
) -> dict[str, Any] | None:
    """This cycle's shadow capacity record, as its own event line.

    It runs after the cycle has returned and its event is printed: after the
    weight write and its telemetry, and outside the cycle lock, so neither a
    slow feed nor a recheck can delay a write, lose its telemetry or its log
    line, or hold off an update. Recovery events get no record.
    """

    anchor = event.get("anchor")
    if (
        capacity_shadow is None
        or "wire_uids" not in event
        or not isinstance(anchor, dict)
    ):
        return None
    shadow_event: dict[str, Any] = {"anchor_block": anchor.get("block_number")}
    try:
        hotkey_to_uid = {
            str(miner["hotkey"]): int(miner["uid"]) for miner in anchor["miners"]
        }
        shadow_event["capacity_shadow"] = capacity_shadow.record(
            netuid=netuid, hotkey_to_uid=hotkey_to_uid
        )
    except Exception as exc:  # noqa: BLE001 - a shadow record never fails the cycle
        shadow_event["capacity_shadow"] = {
            "status": "FAILED",
            "error": type(exc).__name__,
        }
    return shadow_event


def _tdx_measurement_policy_from_environment() -> TdxMeasurementPolicy | None:
    """Load the optional owner TDX measurement allowlist.

    It is named by an environment variable, not a flag: the unit reads it from
    an optional file, and a runtime from before this setting ignores an unknown
    variable, where it would exit with status 2 on an unknown flag and never be
    restarted after an update rollback. Unset or empty means no policy.

    It prints one startup line: ``LOADED`` with the mode and digest and which
    signed list release the file was exported from (``source``: ``recorded``,
    ``unrecorded`` or ``unreadable``, from ``<path>.source.json``; advisory,
    with a ``warning`` when it names another file or an expired release), or
    ``NOT_LOADED`` when the env file exists but the variable is absent from
    this process (most likely a unit from an older bootstrap that does not read
    the file). A variable set to empty is a deliberate "no policy" and prints
    nothing, as does having neither.
    """

    path = os.environ.get(TDX_MEASUREMENT_POLICY_ENV, "").strip()
    if not path:
        env_file = tdx_measurement.TDX_MEASUREMENT_ENV_FILE
        if TDX_MEASUREMENT_POLICY_ENV not in os.environ and os.path.lexists(env_file):
            # The operator installed the env file, but the variable never
            # reached us: units come only from the bootstrap, and one from
            # before this policy has no EnvironmentFile line for it
            # (docs/AUTO_UPDATE.md). A file with the line commented out looks
            # the same from here, so the warning names both.
            _print_event(
                {
                    "tdx_measurement_policy": {
                        "status": "NOT_LOADED",
                        "warning": f"{env_file} exists but"
                        f" {TDX_MEASUREMENT_POLICY_ENV} is not set, so no TDX"
                        " measurement policy applies; if the file sets it, the"
                        " unit does not load it: add the EnvironmentFile"
                        " drop-in from docs/AUTO_UPDATE.md",
                    }
                }
            )
        return None
    try:
        policy = load_tdx_measurement_policy(path)
    except TdxMeasurementPolicyError as exc:
        raise SystemExit(f"TDX measurement policy refused: {exc}") from exc
    mode_override = os.environ.get(TDX_MEASUREMENT_MODE_OVERRIDE_ENV, "").strip()
    policy_file_mode = policy.mode
    if mode_override:
        if mode_override not in TDX_MEASUREMENT_MODE_OVERRIDES:
            raise SystemExit(
                f"TDX measurement policy override refused: "
                f"{TDX_MEASUREMENT_MODE_OVERRIDE_ENV} must be 'shadow'"
            )
        policy = dataclasses.replace(policy, mode=mode_override)
    source = read_policy_source(path, policy)
    if source.matches:
        policy = dataclasses.replace(policy, registry_release=source.registry_release)
    event_fields: dict[str, Any] = {
        "status": "LOADED",
        "mode": policy.mode,
        "digest": policy.digest,
        "allowed_measurements": len(policy.allowed_measurements),
        **source.event_fields(),
    }
    if mode_override:
        event_fields["mode_override"] = mode_override
        event_fields["policy_file_mode"] = policy_file_mode
    _print_event({"tdx_measurement_policy": event_fields})
    return policy


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if arguments[:1] == [POOL_INVENTORY_COMMAND]:
        # Read-only: serves or verifies the published file; loads no key.
        from .pool_inventory import main as pool_inventory_main

        return pool_inventory_main(arguments[1:])
    if arguments[:1] == [WEEKLY_REPORT_COMMAND]:
        # Read-only: telemetry and, on request, chain storage; loads no key.
        from .weekly_report import main as weekly_report_main

        return weekly_report_main(arguments[1:])
    if arguments[:1] == [RECORD_FAILED_WRITE_COMMAND]:
        # The operator's recovery command ships in the same signed release
        # entrypoint. It loads no key and never signs or broadcasts.
        from .failed_write_recovery import main as record_failed_write

        return record_failed_write(arguments[1:])
    options = _parser().parse_args(arguments)
    if options.confirm_direct_write is not True:
        raise SystemExit("--confirm-direct-write is required before any chain access")
    chain_target = _chain_target(options)
    netuid = _configured_netuid(options.netuid)
    try:
        commit_reveal = parse_commit_reveal_opt_in(
            os.environ.get(COMMIT_REVEAL_OPT_IN_ENV)
        )
    except DirectValidatorError as exc:
        raise SystemExit(f"commit-reveal opt-in refused: {exc}") from exc
    expected_hotkey = _expected_hotkey(options.expected_hotkey)
    if (
        not isinstance(options.interval_seconds, float)
        or not math.isfinite(options.interval_seconds)
        or options.interval_seconds <= 0
    ):
        raise SystemExit("interval must be positive")

    verifier = load_direct_validator_verifier(options.qvl)
    adapter = ComputeAdapter(
        verifier,
        collateral_base_url=INTEL_COLLATERAL,
        qvl_digest=verifier.digest,
    )
    try:
        snp_verifier = SnpProductionVerifier(
            policy=load_snp_policy(options.snp_policy),
            snpguest_path=options.snpguest,
        )
    except SnpProductionError as exc:
        raise SystemExit(f"AMD SEV-SNP production verifier refused: {exc}") from exc
    if testnet_active():
        _print_event(
            {
                "status": "TESTNET_REHEARSAL_MODE",
                "network": "test",
                "netuid": netuid,
                "genesis": expected_genesis_hash(),
                "qvl_digest": verifier.digest,
                "warning": "Public testnet only; release verifiers unchanged",
            }
        )
    capacity_shadow = _capacity_shadow_from_environment()
    tdx_policy = _tdx_measurement_policy_from_environment()
    infra_halt_mode, infra_halt_source = resolve_infra_halt_mode()
    # Printed only when a setting is present, so a validator with neither
    # setting keeps exactly today's startup output.
    if infra_halt_source != "default":
        _print_event(
            {
                "infra_halt_policy": {
                    "mode": infra_halt_mode,
                    "source": infra_halt_source,
                }
            }
        )
    # On by default with the release feed (AB#830). The operator turns it
    # off with CATHEDRAL_ESCAPE_WEIGHT_FRACTION=0; a set value always wins. A
    # malformed setting refuses to start rather than silently paying nobody.
    try:
        escape_config = escape_config_from_environment()
    except EscapeReceiptError as exc:
        raise SystemExit(f"escape receipt source refused: {exc}") from exc
    if escape_config is not None:
        _print_event(
            {
                "escape_receipts": {
                    "status": "ENABLED",
                    "source": escape_config.source,
                    "source_origin": escape_config.source_origin,
                    # The configured fraction only switches the lane on; the
                    # share paid is the owner-set constant.
                    "fraction": str(ESCAPE_LANE_SHARE),
                    "window_seconds": escape_config.window_seconds,
                }
            }
        )

    # The compute anchor's delivery feed: the release default unless the
    # operator file overrides it ("off" or empty disables the read). A
    # malformed source refuses to start, as the escape source does. Each
    # cycle event reports the mode and the feed status.
    try:
        compute_anchor_source = delivery_source_from_environment()
    except EscapeReceiptError as exc:
        raise SystemExit(f"delivery receipt source refused: {exc}") from exc
    # An off lane ignores the setting, so a stray line cannot stop a validator.
    referral_source: str | None = None
    if direct_contract.REFERRAL_LANE_MODE != "off":
        try:
            referral_source = referral_source_from_environment()
        except EscapeReceiptError as exc:
            raise SystemExit(f"referral receipt source refused: {exc}") from exc
    snp_roster, snp_roster_event = snp_roster_from_environment()
    if snp_roster_event is not None:
        _print_event(snp_roster_event)
    wallet = make_wallet(
        bt,
        name=options.wallet_name,
        hotkey=options.wallet_hotkey,
        path=str(options.wallet_path) if options.wallet_path is not None else None,
    )
    keypair = wallet.hotkey
    if str(getattr(keypair, "ss58_address", "")) != expected_hotkey:
        raise SystemExit("loaded validator hotkey does not match --expected-hotkey")
    if not callable(getattr(keypair, "sign", None)):
        raise SystemExit("validator hotkey cannot sign")
    subtensor = _connect(chain_target)
    from .direct_writer import (
        DirectSubmissionAmbiguous,
        DirectSubmissionContradiction,
        DirectSubmissionFinalizedFailure,
        DirectWeightWriter,
        STATUS_COMMITTED,
        STATUS_CONFIRMED,
        STATUS_RECOVERED,
        STATUS_REVEALED,
        bound_rpc_waits,
    )

    # A --once run succeeds on a proven write. Under the commit-reveal opt-in
    # that is a proven commit or a proven reveal; neither status exists
    # otherwise.
    once_success = {
        STATUS_CONFIRMED,
        STATUS_RECOVERED,
        STATUS_COMMITTED,
        STATUS_REVEALED,
    }

    try:
        bound_rpc_waits(subtensor)
    except DirectValidatorError as exc:
        raise SystemExit(f"direct validator chain client refused: {exc}") from exc

    writer = DirectWeightWriter(
        subtensor=subtensor,
        keypair=keypair,
        netuid=netuid,
        # Passed only when opted in, so the default construction is unchanged.
        **({} if commit_reveal is None else {"commit_reveal": commit_reveal}),
    )
    pool_inventory: tuple[Path, str] | None = None
    if options.pool_inventory is not None:
        if (
            not options.pool_inventory.is_absolute()
            or ".." in options.pool_inventory.parts
            or not options.pool_inventory.parent.is_dir()
        ):
            raise SystemExit(
                "--pool-inventory must be an absolute path in an existing directory"
            )
        pool_inventory = (options.pool_inventory, chain_target.network)
    if bool(options.telemetry_spool) != bool(options.telemetry_reader_group):
        raise SystemExit(
            "--telemetry-spool and --telemetry-reader-group must be supplied together"
        )
    if options.telemetry_spool is None:
        telemetry_sink = None
    else:
        if not options.telemetry_spool.is_absolute():
            raise SystemExit("--telemetry-spool must be absolute")
        try:
            reader_gid = grp.getgrnam(options.telemetry_reader_group).gr_gid
        except KeyError as exc:
            raise SystemExit("telemetry reader group does not exist") from exc
        telemetry_sink = TelemetrySpool(
            options.telemetry_spool,
            reader_gid=reader_gid,
            netuid=netuid,
        )
    process_lock = getattr(writer, "process_locked", None)
    process_context = process_lock() if callable(process_lock) else nullcontext()
    with process_context:
        # This read-only recovery preflight validates the durable journal and
        # any unresolved chain identity before systemd treats the release as
        # ready.  During an update, the root updater still owns cycle.lock, so
        # no fresh scoring or signing cycle can begin before activation commits.
        startup_ambiguity: DirectSubmissionAmbiguous | None = None
        try:
            startup_recovery = writer.recover()
        except DirectSubmissionFinalizedFailure as exc:
            return _stop_on_finalized_failure(exc)
        except DirectSubmissionContradiction as exc:
            print(
                json.dumps(
                    {"status": "CONTRADICTION_STOPPED", "error": str(exc)},
                    sort_keys=True,
                ),
                flush=True,
            )
            return EXIT_CONTRADICTION_STOPPED
        except DirectSubmissionAmbiguous as exc:
            startup_recovery = None
            startup_ambiguity = exc
        if startup_ambiguity is not None:
            print(
                json.dumps(
                    {"status": "NOT_PROVEN", "error": str(startup_ambiguity)},
                    sort_keys=True,
                ),
                flush=True,
            )
            if options.once:
                return 2
            # A pending signed intent is never replaced. Keep the same process
            # alive so its next paced cycle calls recover() again instead of
            # letting a restart supervisor create a tight RPC loop.
            _notify_ready()
            time.sleep(options.interval_seconds)
        else:
            _notify_ready()
        if startup_recovery is not None:
            startup_event = _recovered_cycle_event(
                recovered=startup_recovery,
                writer=writer,
                keypair=keypair,
                telemetry_sink=telemetry_sink,
            )
            print(
                json.dumps(
                    startup_event,
                    sort_keys=True,
                    default=str,
                ),
                flush=True,
            )
            if options.once:
                return 0 if startup_recovery.status in once_success else 2
            time.sleep(options.interval_seconds)
        elif startup_ambiguity is None and telemetry_sink is not None:
            # A prior process can stop after writer recovery commits the
            # receipt but before the non-authoritative telemetry projection
            # succeeds. Retry that exact plan from last_attempt only during
            # startup, after readiness and before entering a fresh cycle.
            startup_telemetry = _reconcile_pending_telemetry(
                writer=writer,
                keypair=keypair,
                telemetry_sink=telemetry_sink,
            )
            if startup_telemetry is not None:
                print(
                    json.dumps(
                        {
                            "status": "STARTUP_TELEMETRY_RECOVERY",
                            "telemetry": startup_telemetry,
                        },
                        sort_keys=True,
                    ),
                    flush=True,
                )
        while True:
            try:
                event = run_direct_cycle(
                    subtensor=subtensor,
                    keypair=keypair,
                    verifier_adapter=adapter,
                    writer=writer,
                    snp_verifier=snp_verifier,
                    tdx_policy=tdx_policy,
                    telemetry_sink=telemetry_sink,
                    report_recovery=_print_event,
                    netuid=netuid,
                    pool_inventory=pool_inventory,
                    snp_roster=snp_roster,
                    escape_config=escape_config,
                    compute_anchor_source=compute_anchor_source,
                    referral_source=referral_source,
                )
                print(json.dumps(event, sort_keys=True, default=str), flush=True)
                shadow_event = _capacity_shadow_event(event, capacity_shadow, netuid)
                if shadow_event is not None:
                    _print_event(shadow_event)
            except DirectSubmissionFinalizedFailure as exc:
                return _stop_on_finalized_failure(exc)
            except DirectSubmissionContradiction as exc:
                print(
                    json.dumps(
                        {"status": "CONTRADICTION_STOPPED", "error": str(exc)},
                        sort_keys=True,
                    ),
                    flush=True,
                )
                return EXIT_CONTRADICTION_STOPPED
            except ValidatorNotEligible as exc:
                # A missing registration or permit is the chain's answer, not
                # a fault, so it gets its own status instead of NOT_PROVEN and
                # the loop keeps checking at the normal pace.
                event = exc.event()
                print(json.dumps(event, sort_keys=True), flush=True)
                if options.once:
                    return 2
            except (DirectSubmissionAmbiguous, IndependentLiveError) as exc:
                event = {"status": "NOT_PROVEN", "error": str(exc)}
                print(json.dumps(event, sort_keys=True), flush=True)
                if options.once:
                    return 2
            except Exception as exc:
                event = {
                    "status": "NOT_PROVEN",
                    "error": f"{type(exc).__name__}: {exc}",
                }
                print(json.dumps(event, sort_keys=True), flush=True)
                if options.once:
                    return 2
            _notify_cycle_status(event)
            if options.once:
                return 0 if event.get("status") in once_success else 2
            time.sleep(options.interval_seconds)


__all__ = [
    "DIRECT_PLAN_SCHEMA",
    "EXIT_CONTRADICTION_STOPPED",
    "EXIT_FINALIZED_FAILED_STOPPED",
    "FAILED_WRITE_EXIT_CODE_ENV",
    "RECORD_FAILED_WRITE_COMMAND",
    "WEEKLY_REPORT_COMMAND",
    "STATUS_FINALIZED_FAILED_STOPPED",
    "DirectValidatorError",
    "DirectWeightPlan",
    "FinalizedMetagraphSnapshot",
    "STATUS_NOT_REGISTERED",
    "STATUS_NO_PERMIT",
    "ValidatorNotEligible",
    "build_direct_plan",
    "finalized_serving_miners_snapshot",
    "main",
    "run_direct_cycle",
]
