# Validator auto-update

Status: the release channel passed live resilience testing on 2026-09-02 and
the public bootstrap artifacts are published; the README carries the exact
install commands. Do not install
or enable updater units from a source checkout.

The repository home page is the only operator install guide. This page explains
why the updater is safe, what it changes, and what to inspect when recovery is
in progress.

This guide is for an independent validator operator. Your validator keeps its
own hotkey, computes its own weights, and signs its own chain writes.

## What updates automatically

One signed runtime release contains all three of these:

- the Cathedral validator
- the pinned Intel TDX verifier
- the pinned AMD SEV-SNP verifier

The stable timer checks for a release 15 minutes after startup and every hour,
with up to five minutes of random delay. It schedules a fresh first check whenever the timer is
re-enabled on a running host. It verifies signed metadata, sequence, expiry,
archive digest, and extracted tree before activation. It waits for the current
validator cycle and writer journal to become safe. The new release must report
ready before the update commits.

If verification or a normal startup attempt fails, the prior healthy release
remains active. If power is lost after a new release was authorized to start, a
boot gate will not roll back code that might have run. It reconciles durable
state before the validator starts. A later, higher signed sequence pointing to
a different archive repairs an activation whose execution became uncertain.

These host trust settings do not change in a routine release:

- bootstrap updater and systemd units
- CPython and other host packages
- offline bootstrap signing key
- runtime release public key
- validator hotkey
- AMD SEV-SNP policy
- operator environment files

Changing one of those items requires a separately authenticated bootstrap
migration. Routine validator and verifier changes do not require operator
action.

## Release channel

Public setup follows `stable`. Cathedral uses a separate internal canary host
to test the same signed archive before publishing its signed stable record.
Your validator never receives Cathedral wallet keys and Cathedral never
receives yours.

## Before installation

On Ubuntu 24.04, install the required host packages first:

```bash
sudo apt-get update
sudo apt-get install -y python3.12 python3.12-venv openssl
```

Prepare these operator-owned inputs:

1. The hotkey file from
   `~/.bittensor/wallets/YOUR_WALLET/hotkeys/YOUR_HOTKEY`. It must be the
   unencrypted keyfile `btcli` writes for hotkeys by default, readable only by
   its owner (mode `0600`, as `btcli` writes it), and it must contain a signing
   secret. An encrypted
   hotkey is refused because the unattended service has no password to decrypt
   it. A public-only file is refused because it cannot sign weights.
2. The public SS58 address belonging to that hotkey.
3. Optional: your own AMD SEV-SNP policy file. Without one, setup uses the
   reviewed SN94 policy shipped in the signed bootstrap
   (`deploy/validator-update/sn94-snp-policy.json`).

Do not place the coldkey file, mnemonic, or coldkey password on this host.

The SNP policy admits only the measurements and TCB floors it lists. The
shipped SN94 policy lists the measurements of the SN94 miner image. A policy
you supply instead must hold only values you reviewed; there is no wildcard.
Its shape is:

```json
{
  "schema": "cathedral_amd_sev_snp_policy_v1",
  "generations": {
    "genoa": {
      "allowed_measurements": ["REPLACE_WITH_96_LOWERCASE_HEX"],
      "minimum_tcb": "0xREPLACE_WITH_16_LOWERCASE_HEX"
    }
  }
}
```

Use `milan`, `genoa`, or `turin` only when it matches the reviewed report. Keep
measurements sorted. Never use the placeholder values, accept an unobserved
measurement, add a wildcard, or lower the observed TCB floor to admit a machine.

## Bootstrap trust

The bootstrap uses two distinct Ed25519 keys. You independently obtain and pin
the rare offline bootstrap signing public key and its fingerprint. That key
authenticates the bootstrap manifest. The signed manifest binds the exact
runtime release public key inside the bundle. The installer accepts no caller
replacement for the runtime key. It checks the signature, both fingerprints,
manifest, file set, and wheel hashes before installing anything. It installs no
release and enables no service by itself.

The signed manifest also records the authenticated stable-release floor: the
minimum stable sequence and the digest of the exact signed stable record the
bootstrap was built from. The installer persists that floor and refuses any
later bootstrap that would lower it, whatever its bootstrap sequence. Until the
host commits its first stable record, that bound record stands in for it: a
different signed record at the same sequence is refused as equivocation, and a
strictly higher signed stable release is accepted as its successor. A bootstrap
therefore stays usable for new hosts after later stable publications, and
routine updates follow the monotonic signed release contract from the start.

<!-- BEGIN GENERATED UPDATER BOOTSTRAP -->
Published bootstrap, sequence 6, signed 2026-12-02T19:50:49Z, valid until
2027-01-01T19:50:49Z, immutable release tag `validator-bootstrap-production-s6-46da260ec0460d3305420149f09bced27dbbb9461116d39b2df4d00773045b58`:

- bundle: `https://github.com/cathedralai/cathedral-validator/releases/download/validator-bootstrap-production-s6-46da260ec0460d3305420149f09bced27dbbb9461116d39b2df4d00773045b58/updater-bootstrap.tar.gz`
  (`29896c8e0c12edf45f4325e566de713fbd81b12c6f31d03e8986ff887b6395e4`)
- manifest: `https://github.com/cathedralai/cathedral-validator/releases/download/validator-bootstrap-production-s6-46da260ec0460d3305420149f09bced27dbbb9461116d39b2df4d00773045b58/updater-bootstrap.manifest.json`
  (`46da260ec0460d3305420149f09bced27dbbb9461116d39b2df4d00773045b58`)
- signature: `https://github.com/cathedralai/cathedral-validator/releases/download/validator-bootstrap-production-s6-46da260ec0460d3305420149f09bced27dbbb9461116d39b2df4d00773045b58/updater-bootstrap.manifest.sig`
  (`d1ad1a57c1d10910c71512676863ef2eaf74ca1a57a9ead1435fa1f7d971f697`)
- bootstrap public key: `https://github.com/cathedralai/cathedral-validator/releases/download/validator-bootstrap-production-s6-46da260ec0460d3305420149f09bced27dbbb9461116d39b2df4d00773045b58/bootstrap-signing-public-key.pem`
  (`390a10b2e18f1d9eeffd5146e166cc518cc13bb03c6f2784c101456d8042809e`)
- bootstrap signing key fingerprint, to be pinned independently: `sha256:9339edaba134edcea3b7f84e15a1f3b853b173be2cc645dbc6898c06ba996013`
- runtime release key fingerprint bound inside the signed manifest: `sha256:56a0284790edac88e6b62e8256c43900ff3a43e590e0696c62ad224b5e0766bf`
- bootstrap sequence checkpoint: 6
- stable metadata URL: `https://raw.githubusercontent.com/cathedralai/cathedral-validator/validator-release-channel/validator/stable.json`
- authenticated stable minimum sequence: 14, bound metadata SHA-256 `804c0bd8017d290bc6140306e4ddfdb6498faa1fd30825a7038b29af227b14fc`

The install script, `scripts/install.sh`, is pinned by digest on the README.
It passes the bootstrap key only through `--bootstrap-public-key`, its pin
through `--expected-bootstrap-key-fingerprint`, and the replay checkpoint
through `--minimum-bootstrap-sequence`. There is no runtime-key argument.
<!-- END GENERATED UPDATER BOOTSTRAP -->

## Set up and start

After installing the authenticated bootstrap, run its guided command:

```bash
sudo cathedral-validator-setup \
  --hotkey-file "$HOME/.bittensor/wallets/YOUR_WALLET/hotkeys/YOUR_HOTKEY" \
  --expected-hotkey YOUR_PUBLIC_HOTKEY_SS58 \
  --confirm-direct-write
```

Add `--snp-policy /path/to/your-policy.json` only to replace the shipped SN94
policy.

The command verifies the inputs, checks that the hotkey file is an unencrypted
owner-only keyfile naming the public address you supplied, installs the signed
stable release the bootstrap was built from or a later signed stable release,
and enables only the stable update timer. It refuses files outside a Bittensor `hotkeys` directory, unsafe
existing files, or unresolved updater state. It never prints the hotkey.

Setup never starts or restarts the direct validator itself. The first signed
install starts it, and setup only records the boot dependency afterwards. If
setup is interrupted after that first start, re-run it while the validator is
still running. Once the installation is committed, a stopped validator, whether
stopped by a reboot, an operator, a contradiction stop, or a failed-write stop,
makes every setup rerun refuse. Review `sudo cathedral-validator-status`, the
journal, and finalized chain state before starting anything. The one exception is a first
install the updater never committed: re-running setup resumes the updater's own
durable recovery, which starts the writer only while the journal is idle and
never after a contradiction.

## Check it

```bash
sudo cathedral-validator-status
```

The result separates local service health, signed release state, updater state,
and the latest recorded weight result. A locally confirmed record does not by
itself prove current finalized chain state.

`release_metadata` shows when the installed channel's signed metadata expires.
Its state is `VALID`, `EXPIRES_SOON` (within 5 days), `EXPIRED`, or `UNKNOWN`
(the updater has not yet recorded a verified copy of the committed record).
A `warning:` line appears under the result for the two expiry states. The
validator keeps running its installed release after expiry, but the updater
refuses every update until the maintainers re-sign the channel. Only the
maintainers can fix it. The field ships with the signed bootstrap, so a host
shows it only after it installs a bootstrap that carries it.

The updater reports one of these normal results:

- `CATHEDRAL_VALIDATOR_UPDATE_ACTIVATED`: a new archive became active.
- `CATHEDRAL_VALIDATOR_UPDATE_CURRENT`: the current signed record is unchanged.
- `CATHEDRAL_VALIDATOR_UPDATE_ADVANCED`: newer signed metadata renewed the
  current archive without a restart.
- `CATHEDRAL_VALIDATOR_UPDATE_PAUSED`: the pause file blocked new fetches or
  activations after pending recovery became safe.
- `CATHEDRAL_VALIDATOR_UPDATE_REFUSED`: a safety check failed. The message states
  which check failed.

Updater success proves release activation and startup readiness. It does not
prove a successful scoring round or chain write. Confirm those separately from
the validator status and finalized chain state.

The boot and start gates report these control results:

- `RECONCILED`: the host restarted while an update outcome was uncertain, and
  the boot reconcile service finished the durable recovery checks.
- `START_AUTHORIZED`: systemd launched the exact updater-controlled nested
  restart, and the start gate proved both updater locks and the durable
  `may_have_run` authorization still matched that one target.
- `PAUSED`: the updater saw `/etc/cathedral-validator/update.pause` and skipped
  fetching a new release. It does not hide unresolved recovery.

## Pause and resume

Pause new release fetches and activations:

```bash
sudo install -o root -g root -m 0600 /dev/null \
  /etc/cathedral-validator/update.pause
```

The validator keeps running. Boot reconciliation and recovery of an already
pending activation also keep running. The pause applies only after pending state
is safe. If recovery is still unresolved, the updater keeps reconciling and the
start gate still blocks unsafe starts.

Resume updates:

```bash
sudo rm /etc/cathedral-validator/update.pause
```

## Journal

The direct writer keeps its journal at:

```text
/var/lib/cathedral-validator/.local/state/cathedral-validator/
  direct-writer/finney-sn94-mechanism-0/<validator-hotkey>/state.json
```

Never delete or replace the journal to clear an error. The service uses
`RestartPreventExitStatus=2 3`, so a contradiction (exit code 2) and a failed
on-chain write (exit code 3) both remain stopped for review.
If the host reboots during an update, inspect
`cathedral-validator-boot-reconcile.service` before taking action.

## Failed weight write

A weight write the chain refuses ends in one of two ways.

- The transaction pool refuses it. It is never included, it expires, and the
  validator moves on by itself (`EXPIRED_WITHOUT_INCLUSION`).
- It is included in a finalized block and its dispatch fails. Examples are a
  validator permit lost between the pre-sign check and inclusion, or a weight
  version key raised in that window. The validator prints
  `FINALIZED_FAILED_STOPPED` and exits with code 3. The journal keeps the
  write pending, so every later cycle, setup rerun and update refuses.
  `sudo cathedral-validator-status` reports `FINALIZED_FAILED_STOPPED`.

These exit codes stop the service for good:

| Exit code | Service log line | Meaning |
|---|---|---|
| 2 | `CONTRADICTION_STOPPED` | The journal or finalized chain contradicts the signed write. Review it. |
| 3 | `FINALIZED_FAILED_STOPPED` | The exact signed write is in a finalized block and its dispatch failed. |

The unit sets `CATHEDRAL_VALIDATOR_FAILED_WRITE_EXIT_CODE=3` to tell the
validator that it keeps exit code 3 stopped. A unit from an older bootstrap
keeps only exit code 2 stopped and does not set it, so under that unit the
validator stops a failed write with exit code 2. The service log line still
names `FINALIZED_FAILED_STOPPED`, and the same command clears it. The status
tool from that older bootstrap reports the stopped service as `NEEDS_REVIEW`.
After a record, that older status tool reads the new last attempt as invalid.
It shows `NOT_PROVEN` with the "Inspect" action until the next confirmed write
replaces the record, about one interval after the service starts again.

Clear a `FINALIZED_FAILED_STOPPED` stop with this command, never by editing
the journal. It runs as the validator's service user while the validator is
stopped:

```bash
sudo systemd-run --pipe --wait --collect \
  --uid=cathedral-validator --gid=cathedral-validator \
  --setenv=HOME=/var/lib/cathedral-validator \
  --setenv=PEX_ROOT=/var/lib/cathedral-validator/pex \
  /opt/cathedral-validator/current/bin/cathedral-validator record-failed-write \
  --network=finney --expected-hotkey=YOUR_PUBLIC_HOTKEY_SS58
```

`--network` takes the same value as the unit's `ExecStart` and is checked the
same way the validator checks it. `--netuid` is accepted exactly as the
validator accepts it; leave it out unless the unit passes one, so the command
reads the same journal the validator writes. The command loads no key, and
never signs or broadcasts. It:

1. refuses unless the validator process, the cycle lock it shares with the
   updater, and the journal lock are all free;
2. refuses unless the pending write is in the `finalized_failed` state, so it
   never clears a write that the validator's own recovery can still resolve;
3. reads finalized chain state only. It checks the pinned Finney genesis. It
   requires the write's whole mortal era to be finalized. It requires the
   signed hash, as the exact journaled call from the journaled hotkey, in
   exactly one block of that era. The hash covers the whole signed extrinsic,
   signature included. For that extrinsic index in that block it requires
   exactly one `System.ExtrinsicFailed` event and no success;
4. only then moves the write to the journal's last attempt as
   `FINALIZED_FAILED`. The record keeps the signed intent and adds the block
   hash, the extrinsic index and the decoded dispatch error. An error the
   block's runtime cannot name is kept as the node sent it
   (`"type": "Undecoded"`). The command prints `FINALIZED_FAILED_RECORDED`
   with those values and exits with code 0.

`RECORD_REFUSED` (exit code 1) names the check that failed and changes nothing.

- A busy lock, or a lock or journal this user cannot open, means the command
  ran as the wrong user or while the validator or an update is still running.
  Run it again as shown once neither is running.
- The write's era is finalized about 3 to 4 minutes after the write was
  signed. Before that, the command refuses; run it again then.
- `journal has no pending intent` means there is nothing to clear.
- `dispatch succeeded` means the write landed and succeeded. Start the
  service: its recovery reads the write again and confirms it. If it stops
  again with the same error, keep it stopped and open an issue.
- Any other refusal means finalized chain state shows something other than a
  failed dispatch of that exact write. Keep the service stopped, do not edit
  the journal, and open an issue with the output.

`RECORD_RETRY_WITH_ARCHIVE` (exit code 75) is not a refusal and changes
nothing. The node could not serve the history the proof needs: an RPC failed,
or the node no longer holds the inclusion block's state. A node that prunes
state keeps it for only a few hundred blocks, so a command run hours after the
stop usually needs an archive node. Run the same command with
`--archive-endpoint` added:

```bash
sudo systemd-run --pipe --wait --collect \
  --uid=cathedral-validator --gid=cathedral-validator \
  --setenv=HOME=/var/lib/cathedral-validator \
  --setenv=PEX_ROOT=/var/lib/cathedral-validator/pex \
  /opt/cathedral-validator/current/bin/cathedral-validator record-failed-write \
  --network=finney --expected-hotkey=YOUR_PUBLIC_HOTKEY_SS58 \
  --archive-endpoint=wss://archive.chain.opentensor.ai:443
```

The endpoint must be `wss://`, or `ws://` on this host. The pinned Finney
genesis still applies to it, so an endpoint on another chain is refused.

Then start the validator:

```bash
sudo systemctl start cathedral-validator-direct.service
```

Its next cycle re-runs every pre-sign chain check, then signs fresh weights at
a newer anchor with a fresh nonce. The recorded attempt keeps its anchor, so that
anchor is never signed again. The next confirmed write replaces the record as
the journal's last attempt.

A release older than this command stopped the same failure as
`CONTRADICTION_STOPPED` with the error `finalized with failure`, and its
journal holds the same `finalized_failed` pending write. Such a host cannot
receive the new release through the updater, which refuses while a write is
pending. The stable timer still verifies and unpacks the newest signed stable
release under `/opt/cathedral-validator/releases/` before that refusal. Run
the command with that release's `bin/cathedral-validator` in place of the
`current` path.

The bootstrap ships no alert unit, so the direct service sets no `OnFailure=`.
To be alerted, point a drop-in at your own alert unit, then run
`sudo systemctl daemon-reload`:

```ini
# /etc/systemd/system/cathedral-validator-direct.service.d/alert.conf
[Unit]
OnFailure=YOUR-ALERT.service
```

systemd starts that unit when the service enters the failed state. Exit codes
2 and 3 always do, because systemd never restarts them.
Any other failure, including a validator that exits at start because an
optional policy doesn't load, is restarted every 15 seconds. That is slower
than systemd's default start limit (5 starts in 10 seconds), so the service
keeps restarting and never enters the failed state, and `OnFailure=` does not
fire for it. Watch the service log for those.

## Optional unit settings

Units come only from the signed bootstrap; a signed release never rewrites
them. When a release adds an optional unit setting, a host keeps its current
unit until it installs a bootstrap that carries the setting. Until then, add
it with a drop-in.

The TDX measurement allowlist (README, "Optional: TDX measurement allowlist")
reads `/etc/cathedral-validator/direct-tdx-measurement.env`. The unit from
bootstrap sequence 3 has no line for it, so on such a host a release with the
allowlist still runs with no policy, even with the env file installed. The
validator says so at start with `"tdx_measurement_policy": {"status":
"NOT_LOADED"}`. Add the line with a drop-in, then reload and restart:

```bash
sudo install -d -o root -g root -m 0755 \
  /etc/systemd/system/cathedral-validator-direct.service.d
printf '[Service]\nEnvironmentFile=-/etc/cathedral-validator/direct-tdx-measurement.env\n' |
  sudo tee /etc/systemd/system/cathedral-validator-direct.service.d/tdx-measurement.conf \
  >/dev/null
sudo systemctl daemon-reload
sudo systemctl restart cathedral-validator-direct
```

The `-` makes the file optional, and the unit's `ExecStart` is unchanged, so a
rollback to a release from before the allowlist ignores the variable instead
of refusing to start. Such a release applies no policy, and prints no
`tdx_measurement_policy` line and no `evidence_summary.tdx_measurement`; the
updater can roll back to it when a new release fails to become ready. Once
the host installs a bootstrap whose unit carries the line, the drop-in is
redundant and harmless (the same file is read twice); remove it at leisure.

An operator's own subtensor node is set the same way: the optional
`/etc/cathedral-validator/direct-subtensor.env` holds
`SUBTENSOR_CHAIN_ENDPOINT=ws://127.0.0.1:9944`, and a drop-in adds the
`EnvironmentFile=-` line until the host's bootstrap carries it. Exact command:
"Use your own subtensor node" in [VALIDATOR.md](../VALIDATOR.md).
The pinned Finney genesis still refuses a node on any other chain.

## Commit-reveal subnets

Live Finney SN94 has commit-reveal enabled. The writer defaults to timelocked
commits. It reads `SubtensorModule.RevealPeriodEpochs` at the sign head (the
same storage it already used to refuse a mismatch) and does not guess a
number. No systemd drop-in is required for SN94.

To pin a period, set `CATHEDRAL_VALIDATOR_COMMIT_REVEAL=timelocked-v4-reveal-period-N`
and keep the chain check. A mismatch refuses the sign. On a systemd host put
that value in a drop-in, not in `/etc/cathedral-validator/direct.env`, which
setup compares byte for byte:

```bash
sudo install -d -o root -g root -m 0755 \
  /etc/systemd/system/cathedral-validator-direct.service.d
printf '[Service]\nEnvironment=CATHEDRAL_VALIDATOR_COMMIT_REVEAL=timelocked-v4-reveal-period-N\n' |
  sudo tee /etc/systemd/system/cathedral-validator-direct.service.d/commit-reveal.conf \
  >/dev/null
sudo systemctl daemon-reload
sudo systemctl restart cathedral-validator-direct.service
```

Set `CATHEDRAL_VALIDATOR_COMMIT_REVEAL=off` only to restore the plain writer.
On a subnet that still has commit-reveal on, that setting refuses every cycle
and names the subnet owner's command:

```bash
btcli sudo set --netuid 94 --param commit_reveal_weights_enabled --value false
```

The validator signs `commit_timelocked_mechanism_weights` carrying the same
vector, encrypted to a drand round, with the same journal and
recovery rules as a plain write. The chain decrypts and applies it about one
epoch later by itself; there is no reveal transaction. The validator refuses
to sign unless commit-reveal is on, an explicit period matches chain storage
when one was set, the payload version is 4, and the host clock agrees with
the chain's drand round.

A cycle reports `COMMITTED` once the commit is proven stored, then
`COMMITTED_AWAITING_REVEAL` until the reveal, then `REVEALED_CONFIRMED` once
finalized state proves the exact vector applied, and signs the next commit.
After an outage longer than the RPC node keeps state (about 256 blocks), the
blocks that prove a reveal may be gone; the validator then records
`REVEAL_UNPROVEN` for a commit the chain no longer holds and continues.

If the chain consumes the commit without applying it, the validator records
`REVEAL_NOT_APPLIED`, prints `CONTRADICTION_STOPPED` and exits with code 2.
Nothing was written. The journal keeps this stop, as it keeps a
`FINALIZED_FAILED_STOPPED` write: every later start stops the same way before
it reports ready, nothing is signed (commit or plain), and the updater
refuses. `sudo cathedral-validator-status` reports
`REVEAL_NOT_APPLIED_STOPPED`. Find the cause (permit, stake, version key,
drand) first. Then clear the stop with the `record-failed-write` command
from [Failed weight write](#failed-weight-write), run the same way, as the
validator's service user while the validator is stopped. For this stop the
command reads no chain history: the validator already proved it from
finalized state, and the chain never reveals a commit it no longer holds. It
refuses unless the locks are free and the journal holds exactly that stop for
`--expected-hotkey`. It then changes only the attempt's status, to
`REVEAL_NOT_APPLIED_RECORDED`, prints `REVEAL_NOT_APPLIED_RECORDED` and exits
with code 0. Start the service; its next cycle signs a fresh commit at a newer
anchor.

With private telemetry on, a round is published when its weights apply, not
when its commit lands. The `COMMITTED` cycle keeps the round's sanitized
snapshot locally and reports `telemetry: AWAITING_REVEAL`. The cycle that
proves the reveal signs and spools it with the block in which the chain
applied the vector, so an event is about one epoch older than its write. A
commit that is not applied, that landed on a re-registered UID, or whose
reveal cannot be proven publishes nothing.

If the subnet owner turns commit-reveal off, the validator refuses until the
drop-in is removed (then `sudo systemctl daemon-reload` and restart), and then
writes plain weights again. A commit already signed is still recovered and
proven after the drop-in is removed.

## Recovery rules

- Do not delete the validator journal or updater state.
- Do not replace the `current` link by hand.
- Do not run both channel timers.
- A first release that never reaches readiness after an updater crash is
  rescued only by a strictly higher signed stable release, never by a
  re-signed record at the same sequence.
- Do not retry a chain write whose outcome is unresolved.
- Keep the pause file in place while investigating repeated update refusal.
- A `CONTRADICTION_STOPPED` validator needs journal and finalized-chain review.
- A `FINALIZED_FAILED_STOPPED` validator is cleared only by
  `record-failed-write` ([Failed weight write](#failed-weight-write)).
- A `REVEAL_NOT_APPLIED` stop is cleared only by `record-failed-write`
  ([Commit-reveal subnets](#commit-reveal-subnets)).

## Docker migration

Do not run the Docker container and a systemd validator against the same
hotkey. Two writers on one key fork the journal and can contradict chain
state.

1. On the systemd host, stop the writer and the update timer:
   `sudo systemctl stop cathedral-validator-direct.service cathedral-validator-update.timer`
2. Copy the journal, updater state, and current release tree into the Docker
   named volume at `/var/lib/cathedral/validator`, `/var/lib/cathedral/update`,
   and `/var/lib/cathedral/releases`. Keep ownership and mode.
3. Start the container with the same hotkey file and the same SNP policy.
4. Confirm with `docker exec cathedral-validator cathedral-validator-status`.

Never delete the `cathedral-state` volume. That volume holds the journal,
the last healthy release, and the anti-rollback floor. Deleting it is the
same class of mistake as deleting the systemd journal.

The image is the bootstrap, pinned by digest in the README. Runtime releases
keep using the signed `stable` channel. There is no Watchtower path and no
Docker-socket access.

## Docker notes

- Bootstrap expiry is checked only on first install, when the state volume
  has no updater `state.json`. The current published bootstrap expires
  2026-11-15T01:51:09Z. A later restart of an installed volume does not
  re-check that expiry.
- Exit codes 2 and 3 keep the validator stopped inside a running container.
  The container itself stays up so `docker exec` still works. After
  `record-failed-write`, `docker restart cathedral-validator`.
- `docker exec cathedral-validator cathedral-validator-status` reads local
  state only. `docker exec -u cathedral-validator -e HOME=/var/lib/cathedral-validator`
  is the record-failed-write path.

The updater has no access to the hotkey. The root updater verifies and switches
files. The unprivileged validator service alone receives the hotkey through a
systemd credential, or through the container supervisor's 0400 tmpfs copy, and
signs its own weights. In the container the updater runs as its own
unprivileged user, `cathedral-updater`, with no capabilities; PID1 opens the
validator's journal and cycle lock for it over the control socket.

The root-owned updater environment contains only the updater and its exact
cryptographic dependency closure. It does not install Bittensor, NumPy, or the
validator runtime dependency set. Those stay inside the signed validator PEX.

Release signing, bootstrap publication, and key custody are in
[Release maintainer guide](RELEASE_MAINTAINER.md).
