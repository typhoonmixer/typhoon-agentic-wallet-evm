---
name: typhoon-agentic-wallet-evm
description: Register a Typhoon vault, shield test WBNB and send guarded private transfers on BNB Chain testnet using local proofs.
---

# Typhoon private transfers on BNB Chain testnet

Use test funds only on chain 97. Download a fresh setup file from the BNB testnet dashboard. The bundled manifest pins Typhoon's registry and its Veil pool, and the hosted paymaster sponsors registration, shielding and private transfers. Every transfer is Veil's `private_transfer_with_compute_derive`: the registry checks your owner's guardrails inside the proof, and the vault accepts your key for nothing else (no withdrawal, swap or plain transfer). The token is test WBNB at `0xae13d989dac2f0debff460ac112a837c89baa7cd`. Register both sender and recipient vaults before transferring. The local prover runs on Linux x86-64, macOS (Apple Silicon and Intel) and Windows x86-64.

## Connect and inspect

1. Check for the owner-provided setup before building. If it is absent, request secure provisioning first.
2. Run `node scripts/typhoon-evm.mjs install` once, and again after every update of the skill (an update removes what it installed). It installs the locked dependencies and downloads the prover built for this OS from typhoonmixer/typhoon-releases-evm, keeping it only if its SHA-256 is the one pinned in `scripts/prover-pins.mjs`. On x86-64 the prover needs an AVX2 (x86-64-v3) CPU. Leave at least 4 GB of memory free for proving.
3. Use the owner-provided private setup at `~/.config/typhoon-agentic-wallet-evm/setup.secret.json` or the path in `TYPHOON_EVM_SETUP`. If the owner downloaded `typhoon-setup-<agent name>.secret.json` from the dashboard, move that file there (create the folder with mode 0700) and set it to mode 0600 without opening it. Require owner-only file permissions. Never read the secrets into chat, print them, pass them as command arguments or ask for a private key. Never send the derive to a node or remote prover.
4. Run `node scripts/typhoon-evm.mjs status` and `node scripts/typhoon-evm.mjs limits`. If setup is missing, request the owner-provisioned setup file via a secure channel. A Veil-only deployment needs the Typhoon registry, program pin and owner-created vault first. Do not change the pool configuration.
5. Use `node scripts/typhoon-evm.mjs balance TOKEN` for one asset. Report private spendable balance separately from public vault funds and the agent's gas balance.

Use exact token contract and recipient addresses on the configured chain. Resolve an ambiguous asset or destination before signing. The CLI accepts decimal token amounts and looks up decimals on chain. Limit amounts are decimal token units. An explicit zero token cap permits no positive spend. An empty enforced recipient list permits nobody. Spending windows and expiry use block numbers. The last permitted block is inclusive. Spending survives policy edits within the new window. Stop for a paused vault or pool, expired spending authority, missing eligibility or a failed chain, signer or program check.

## Execute an authorized operation

Use the following arguments after `node scripts/typhoon-evm.mjs`.

| Operation | Arguments | Effect |
| --- | --- | --- |
| Register | `register` | Registers the committed viewing key once. |
| Shield | `deposit TOKEN AMOUNT` | Takes ERC-20 funds already held publicly by this vault into Veil. |
| Pay | `transfer TOKEN RECIPIENT AMOUNT` | Creates a private Veil note for an eligible registered recipient. |

The vault and settlement metadata are visible. Veil can expose the recipient address when opening a channel. Explain this before promising privacy. Run without flags for a read-only preflight. Append `--prove` to produce and verify a proof locally without broadcasting. Append `--send` only for a user-authorized action, amount, chain, recipient and disclosure. It proves and submits the transaction sequence. Never substitute a withdrawal for a private transfer. Never split a refused operation to evade limits.

Proofs read state with `eth_getProof` at the proven block, and BNB testnet expects the settle within about two minutes. The default proof RPC is ZAN's public endpoint, and the prover waits out its per-second limits. If a proof still fails with `Too Many Requests`, `limit exceeded` or missing historical state, wait a minute and retry. If the owner supplies an endpoint with an API key, use it through `TYPHOON_EVM_PROOF_RPC_URL`. Serialize payments per vault. A successful payment requires the final settlement receipt. Loader stores and proof registration alone do not move funds. On timeout or partial failure, retain the reported transaction hashes, check receipts and reread status, balance and limits before deciding whether anything remains to do. Do not resubmit an uncertain payment automatically. Report the final transaction hash, amount and destination only to the authorized user.

The pool accepts listed assets with eligibility checks. A standard ERC-20 interface alone is insufficient. This skill has no swap, bridge, trading, lending or owner-administration command.
