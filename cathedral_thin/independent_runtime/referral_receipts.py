"""Signed Refer and Earn payouts as a weight source for the direct validator.

The control plane checks each claim, turns its dollar amount into Alpha at the
price of the moment, and signs one receipt: this hotkey is owed this much
Alpha. The validator pays that amount over a fixed window from the referral
lane, and burns whatever the lane does not owe.

This lane differs from the other two on purpose. The compute and escape lanes
hand their whole share to whoever qualified, so one qualifier takes all of it.
Here that would pay a single small claim the whole lane, so each receipt names
an amount and the lane never pays above it.

Limits a receipt cannot get past:

* ``MAX_USD_CENTS_PER_PERSON`` for one person, over every kind of claim. The
  signer states the person's running total in the signed body, and this module
  also adds up what is live for each person and for each hotkey.
* ``REFERRAL_LANE_SHARE`` for everyone together.

``person_id`` is a random id. The feed is public, so it is never an email, a
name, or a hash of one.

The receipt shape is the escape feed's: a signed body plus ``sig``, ``key_id``
and ``signer``, signed by the same pinned key set. ``schema`` keeps the kinds
apart. ``REFERRAL_LANE_MODE`` is ``off`` in this release: nothing here runs in
a cycle, and the plan and the vector are unchanged.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import os
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidSignature

from .direct_contract import (
    REFERRAL_FEED_DEFAULT_SOURCE,
    REFERRAL_PAY_WINDOW_SECONDS,
    referral_lane_capacity_rao,
)
from .escape_receipts import (
    MAX_FUTURE_SKEW_SECONDS,
    MAX_REPORTED_HOTKEYS,
    PINNED_CONTEST_SIGNERS,
    ContestSignerSet,
    EscapeReceiptError,
    _candidate_signers,
    _require_source,
    canonical_bytes,
)

REFERRAL_RECEIPTS_SOURCE_ENV = "CATHEDRAL_REFERRAL_RECEIPTS_SOURCE"

RECEIPT_SCHEMA = "cathedral_referral_receipt_v0"
# Owner decision, 31 Dec 2026: 100 dollars for one person across every offer.
MAX_USD_CENTS_PER_PERSON = 10_000
MAX_HOTKEY_CHARS = 64

_BODY_FIELDS = frozenset(
    {
        "schema",
        "receipt_id",
        "person_id",
        "miner_hotkey",
        "offer",
        "usd_cents",
        "person_total_usd_cents",
        "alpha_rao",
        "approved_at",
    }
)
_OUTER_FIELDS = frozenset({"sig", "key_id", "signer"})
_OPAQUE_ID = re.compile(r"[a-z0-9]{16,64}")
_OFFER_ID = re.compile(r"[a-z][a-z0-9_-]{0,31}")


class ReferralReceiptError(EscapeReceiptError):
    """One referral receipt, or the referral feed setting, is refused."""


@dataclass(frozen=True)
class VerifiedReferral:
    digest: str
    receipt_id: str
    person_id: str
    hotkey: str
    offer: str
    usd_cents: int
    alpha_rao: int
    approved_at: int
    key_id: str


def _positive_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ReferralReceiptError(f"{label} must be a positive integer")
    return value


def _matching(value: object, pattern: re.Pattern[str], label: str) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ReferralReceiptError(f"{label} is malformed")
    return value


def signed_body(receipt: Mapping[str, Any]) -> dict[str, Any]:
    return {name: receipt.get(name) for name in sorted(_BODY_FIELDS)}


def verify_referral_receipt(
    receipt: object,
    *,
    signers: ContestSignerSet | None = None,
) -> VerifiedReferral:
    """Verify one receipt's shape, its limits, and its signature."""

    if not isinstance(receipt, dict):
        raise ReferralReceiptError("receipt must be an object")
    if receipt.get("schema") != RECEIPT_SCHEMA:
        raise ReferralReceiptError("bad referral receipt schema")
    if set(receipt) - _OUTER_FIELDS != _BODY_FIELDS:
        raise ReferralReceiptError("referral receipt fields do not match the schema")
    if receipt.get("signer") != "control_plane":
        raise ReferralReceiptError("signer must be control_plane")
    receipt_id = _matching(receipt["receipt_id"], _OPAQUE_ID, "receipt_id")
    person_id = _matching(receipt["person_id"], _OPAQUE_ID, "person_id")
    offer = _matching(receipt["offer"], _OFFER_ID, "offer")
    hotkey = receipt["miner_hotkey"]
    if not isinstance(hotkey, str) or not hotkey or len(hotkey) > MAX_HOTKEY_CHARS:
        raise ReferralReceiptError("miner_hotkey required")
    usd_cents = _positive_int(receipt["usd_cents"], "usd_cents")
    total = _positive_int(receipt["person_total_usd_cents"], "person_total_usd_cents")
    if total < usd_cents:
        raise ReferralReceiptError("person total is below this receipt")
    if total > MAX_USD_CENTS_PER_PERSON:
        raise ReferralReceiptError("person total is over the cap")
    alpha_rao = _positive_int(receipt["alpha_rao"], "alpha_rao")
    # More than the whole lane can pay in one window is a signing mistake.
    if alpha_rao > referral_lane_capacity_rao():
        raise ReferralReceiptError("alpha_rao is more than the lane can pay")
    approved_at = _positive_int(receipt["approved_at"], "approved_at")
    sig_b64 = receipt.get("sig")
    if not isinstance(sig_b64, str) or not sig_b64:
        raise ReferralReceiptError("sig required")
    try:
        sig = base64.b64decode(sig_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ReferralReceiptError("sig is not valid base64") from exc
    body = canonical_bytes(signed_body(receipt))
    for key in _candidate_signers(
        receipt,
        signers=PINNED_CONTEST_SIGNERS if signers is None else signers,
        planted_at=float(approved_at),
    ):
        try:
            key.public_key.verify(sig, body)
        except InvalidSignature:
            continue
        return VerifiedReferral(
            digest="sha256:" + hashlib.sha256(body).hexdigest(),
            receipt_id=receipt_id,
            person_id=person_id,
            hotkey=hotkey,
            offer=offer,
            usd_cents=usd_cents,
            alpha_rao=alpha_rao,
            approved_at=approved_at,
            key_id=key.key_id,
        )
    raise ReferralReceiptError("referral signature rejected (non-pinned key)")


@dataclass(frozen=True)
class ReferralRound:
    """Verified, deduplicated payouts that are inside their window this cycle."""

    rao_by_uid: tuple[tuple[int, int], ...]
    uid_hotkeys: tuple[tuple[int, str], ...]
    accepted_digests: tuple[str, ...]
    refused: Mapping[str, int] = field(default_factory=dict)
    unregistered_hotkeys: tuple[str, ...] = ()
    signer_set_sha256: str = ""

    def evidence(self) -> dict[str, object]:
        return {
            "schema": "cathedral_referral_receipts_v1",
            "signer_set_sha256": self.signer_set_sha256,
            "accepted_digests": list(self.accepted_digests),
            "rao_by_uid": [list(row) for row in self.rao_by_uid],
            "uid_hotkeys": [list(row) for row in self.uid_hotkeys],
        }

    def summary(self) -> dict[str, object]:
        return {
            "accepted": len(self.accepted_digests),
            "rao_by_uid": [list(row) for row in self.rao_by_uid],
            "refused": dict(sorted(self.refused.items())),
            "unregistered_hotkeys": list(
                self.unregistered_hotkeys[:MAX_REPORTED_HOTKEYS]
            ),
        }


def score_referral_receipts(
    receipts: Iterable[object],
    *,
    registered: Mapping[str, int],
    validator_uid: int,
    now: float,
    signers: ContestSignerSet | None = None,
) -> ReferralRound:
    """Alpha owed to each registered hotkey from receipts still in their window.

    A receipt that does not verify is skipped and counted, never fatal. One
    ``receipt_id`` pays once, whatever its body says the second time. A receipt
    that would take a person, or a hotkey, over the cap is refused whole. The
    order is approval time, then digest, so every validator that reads the same
    feed refuses the same receipts.
    """

    if not math.isfinite(now):
        raise ReferralReceiptError("now must be finite")
    signer_set = PINNED_CONTEST_SIGNERS if signers is None else signers
    refused: dict[str, int] = {}

    def refuse(reason: str) -> None:
        refused[reason] = refused.get(reason, 0) + 1

    verified: list[VerifiedReferral] = []
    for receipt in receipts:
        try:
            verified.append(verify_referral_receipt(receipt, signers=signer_set))
        except EscapeReceiptError as exc:
            refuse("over_cap" if "over the cap" in str(exc) else "invalid")
        except (OverflowError, ValueError, TypeError, UnicodeError):
            # One malformed feed entry must not abort miner weights.
            refuse("invalid")
    verified.sort(key=lambda item: (item.approved_at, item.digest))

    seen: set[str] = set()
    person_cents: dict[str, int] = {}
    hotkey_cents: dict[str, int] = {}
    unregistered: list[str] = []
    rao: dict[int, int] = {}
    hotkeys: dict[int, str] = {}
    accepted: list[str] = []
    for item in verified:
        if item.receipt_id in seen:
            refuse("replay")
            continue
        seen.add(item.receipt_id)
        if item.approved_at > now + MAX_FUTURE_SKEW_SECONDS:
            refuse("future")
            continue
        if now - item.approved_at >= REFERRAL_PAY_WINDOW_SECONDS:
            refuse("expired")
            continue
        uid = registered.get(item.hotkey)
        if isinstance(uid, bool) or not isinstance(uid, int):
            refuse("unregistered")
            if item.hotkey not in unregistered:
                unregistered.append(item.hotkey)
            continue
        if uid == validator_uid:
            refuse("validator_self")
            continue
        person = person_cents.get(item.person_id, 0) + item.usd_cents
        key = hotkey_cents.get(item.hotkey, 0) + item.usd_cents
        if max(person, key) > MAX_USD_CENTS_PER_PERSON:
            refuse("over_cap")
            continue
        person_cents[item.person_id] = person
        hotkey_cents[item.hotkey] = key
        rao[uid] = rao.get(uid, 0) + item.alpha_rao
        hotkeys[uid] = item.hotkey
        accepted.append(item.digest)
    return ReferralRound(
        rao_by_uid=tuple(sorted(rao.items())),
        uid_hotkeys=tuple(sorted(hotkeys.items())),
        accepted_digests=tuple(accepted),
        refused=refused,
        unregistered_hotkeys=tuple(unregistered),
        signer_set_sha256=signer_set.source_sha256,
    )


def referral_source_from_environment(
    environ: Mapping[str, str] | None = None,
) -> str | None:
    """The referral feed, or None when there is nothing to read.

    Unset means the release default, which is None until the control plane
    serves the feed. ``off`` or an empty value disables the read. Any other
    value must be an https URL or an absolute path, or this raises.
    """

    env = os.environ if environ is None else environ
    if REFERRAL_RECEIPTS_SOURCE_ENV not in env:
        return REFERRAL_FEED_DEFAULT_SOURCE
    source = env[REFERRAL_RECEIPTS_SOURCE_ENV].strip()
    if not source or source.lower() == "off":
        return None
    _require_source(source)
    return source


__all__ = [
    "MAX_USD_CENTS_PER_PERSON",
    "RECEIPT_SCHEMA",
    "REFERRAL_RECEIPTS_SOURCE_ENV",
    "ReferralReceiptError",
    "ReferralRound",
    "VerifiedReferral",
    "referral_source_from_environment",
    "score_referral_receipts",
    "signed_body",
    "verify_referral_receipt",
]
