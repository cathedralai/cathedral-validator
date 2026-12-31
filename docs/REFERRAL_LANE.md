# Refer and Earn lane (SN94)

**Status: draft. The lane is off in this release.** `REFERRAL_LANE_MODE` is
`"off"`: the validator reads no feed and signs exactly the vector it signed
before.

Refer and Earn pays people who bring customers to Cathedral, or who teach
others to use it. This lane pays them in Alpha through SN94 weight. The control
plane checks each claim and signs a receipt. Every validator verifies the
receipt and pays the amount it names.

## Rules

- **One person can earn 100 dollars in total**, over every kind of claim.
- Everyone together can earn at most `REFERRAL_LANE_SHARE` of miner emission.
  The draft proposes 5 percent. The owner sets it.
- The share comes out of the burn. It never touches the compute or escape
  lane.
- What the lane does not owe is burned.
- A payout goes to a hotkey that is registered on the subnet. An unregistered
  hotkey is paid nothing, and its window keeps running.
- The subnet owner hotkey and the validator's own hotkey are never paid.

## Why it pays amounts

The compute and escape lanes hand their whole share to whoever qualified that
cycle. Done that way here, one small claim in a quiet week would collect the
whole lane. So each receipt names an amount of Alpha, and the lane never pays
above it.

A receipt pays at a level rate for 7 days from `approved_at`:

```
weight = floor(alpha_rao * 65535 / (MINER_ALPHA_RAO_PER_BLOCK * 50400))
```

50400 is the number of 12 second blocks in 7 days. With miners receiving 0.41
Alpha a block:

| Owed | Weight for 7 days | Share of the vector |
|---|---|---|
| 1 Alpha | 3 | 0.005 percent |
| 10 Alpha | 31 | 0.047 percent |
| 100 Alpha | 317 | 0.484 percent |
| The whole lane, about 1033 Alpha | 3276 | 5 percent |

If more is owed than the lane can pay, the lane is split by amount owed and
everyone is paid less. The control plane should not approve more than that in
any 7 days.

The amount is a target. The chain pays by consensus, so a payout arrives in
full only while validators holding most of the stake run a release that
enforces the lane.

## The receipt

The feed is a JSON list, or `{"receipts": [...], "next_cursor": ...}`, read the
same way as the escape feed. A signed example is in
`tests/thin/fixtures/referral_feed_golden.json`.

| Field | Meaning |
|---|---|
| `schema` | `cathedral_referral_receipt_v0` |
| `receipt_id` | Random, 16 to 64 lowercase letters and digits. Pays once |
| `person_id` | Random, same form, the same for all of one person's receipts |
| `miner_hotkey` | The hotkey to pay |
| `offer` | Which offer was claimed, for example `customer` |
| `usd_cents` | What this claim is worth |
| `person_total_usd_cents` | That person's total so far, with this receipt. At most 10000 |
| `alpha_rao` | What to pay, fixed at the price when the claim was approved |
| `approved_at` | Unix seconds, a whole number. The 7 days start here |

`sig` is an Ed25519 signature over the nine fields above as compact JSON with
sorted keys, in ASCII. `key_id` names the signing key and `signer` is
`control_plane`. The key must be in `config/escape/contest-signers.json`, the
set the escape and delivery feeds already use.

**The feed is public.** `person_id` must be random. Never use an email, a name,
or a hash of one: anyone can hash a list of emails and compare.

The validator adds up what is live for each person and for each hotkey, and
refuses a receipt that would take either over the cap. It cannot see receipts
older than 7 days, or tell that two `person_id` values are one human. Those two
checks belong to the control plane.

## Modes

| Mode | Reads the feed | Changes weights |
|---|---|---|
| `off` | No | No |
| `shadow` | Yes | No. The cycle event says what it would pay |
| `enforce` | Yes | Yes |

The mode is a release constant, so every validator on a release applies one
rule. The writer refuses a plan with referral rows in any mode but `enforce`.

In `shadow` and `enforce`, `CATHEDRAL_REFERRAL_RECEIPTS_SOURCE` sets the feed:
an https URL, or an absolute path to a JSON file. `off` or an empty value reads
nothing. There is no default until the control plane serves the feed.

Each cycle event then carries `referral_receipts` with a `status`:

- `APPLIED`: paid. `rao_by_uid` and `weight_by_uid` are the audit.
- `SHADOW`: would have been paid.
- `NOTHING_OWED`: the feed was read and nobody is owed.
- `DISABLED`: no feed is set.
- `SOURCE_UNAVAILABLE` or `SCORING_UNAVAILABLE`: nothing paid this cycle, and
  the weights are written as normal.

## Before it can pay

1. The owner sets `REFERRAL_LANE_SHARE`.
2. The control plane signs receipts and serves the feed. Its URL becomes
   `REFERRAL_FEED_DEFAULT_SOURCE`.
3. `MINER_ALPHA_RAO_PER_BLOCK` is checked on chain for netuid 94, or read there
   each cycle. An Alpha halving or a change to the subnet's emission split
   makes the constant wrong: too high underpays, too low overpays.
4. A release runs in `shadow` for at least 7 days, and the reported payouts
   match the approved claims.
5. The release that sets `enforce` raises `DIRECT_VERSION_KEY`, as the gated
   split did.
