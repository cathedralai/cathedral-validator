<p align="center"><img src="docs/assets/cathedral-mark.png" alt="Cathedral" width="112"></p>
<h1 align="center">Cathedral Validator</h1>
<p align="center"><em>Run a validator for Bittensor SN94</em></p>
<p align="center"><sub>3 November 2026 · <a href="https://cathedral.computer">cathedral.computer</a> · <a href="https://x.com/cathedralhq">X (@cathedralhq)</a></sub></p>

Cathedral rewards people who break out of its sealed sandboxes. A verified escape earns SN94 weight, and each one makes the Cathedral runtime harder to break. Cathedral also rewards owner-approved miners for sealed compute; the rest of the weight is burned ([Gated compute](docs/GATED_COMPUTE.md)).

Your validator checks escape claims and miner machines (AMD SEV-SNP or Intel TDX evidence plus a test task), rejects duplicate claims and writes the weights to Bittensor SN94 with your hotkey. It does not download a weight vector, use a relay or send your key to Cathedral. Signed updates install themselves.

## System Requirements

- An SN94 hotkey with a validator permit: its hotkey file and SS58 address
- Linux/amd64 with systemd, Ubuntu 24.04 LTS
- CPython 3.12, `python3.12-venv`, OpenSSL 3
- 2 vCPU, 4 GB RAM, 20 GB disk
- No inbound ports
- No GPU

Never copy a coldkey, mnemonic, or coldkey password to this host.

## Run it

1. Install. The script checks the signed bootstrap and enables nothing.

```bash
curl -fsSL --proto '=https' --tlsv1.2 -o install.sh \
  https://raw.githubusercontent.com/cathedralai/cathedral-validator/main/scripts/install.sh &&
echo 'bfa1e23b7c85a735000d7f31912c3b1f7b1142bbe9a53e19c51994fc5d0aa017  install.sh' | sha256sum -c &&
sudo bash install.sh
```

If the digest line prints `FAILED`, nothing runs; retry in five minutes. See
[Bootstrap trust](docs/AUTO_UPDATE.md#bootstrap-trust).

2. Set up with your hotkey.

```bash
sudo cathedral-validator-setup \
  --hotkey-file "$HOME/.bittensor/wallets/YOUR_WALLET/hotkeys/YOUR_HOTKEY" \
  --expected-hotkey YOUR_PUBLIC_HOTKEY_SS58 \
  --confirm-direct-write
sudo cathedral-validator-status
```

`SETUP_COMPLETE` means the host runs the signed stable release.

3. Watch it.

```bash
sudo journalctl -u cathedral-validator-direct.service -f
```

On SN94 a good cycle shows `COMMITTED`, then `REVEALED_CONFIRMED`.

Before you install, compare the install digest above and the bootstrap signing
key fingerprint `sha256:9339edaba134edcea3b7f84e15a1f3b853b173be2cc645dbc6898c06ba996013` with an independent source.

## More

- [Operator guide](docs/OPERATOR_GUIDE.md): what it checks, Docker, every
  status code, updates and trust.
- [Operator runbook](docs/OPERATOR_RUNBOOK.md): step by step, with the chain rules.
- [Validator auto-update](docs/AUTO_UPDATE.md): updates, recovery and pause.
- [Use your own subtensor node](VALIDATOR.md): one `.env` line instead of
  the public Finney entrypoint.

**The Cathedral map.** Three public repositories, each linked to the other two:
- **cathedral-validator** (this one): how SN94 weights are set and paid.
- [cathedral-escape](https://github.com/cathedralai/cathedral-escape): break out of a sealed sandbox, prove it, earn. Open to any SN94 hotkey.
- [cathedral-sandbox](https://github.com/cathedralai/cathedral-sandbox): the sandbox and compute mining. Compute is gated: only owner-approved miners earn.
