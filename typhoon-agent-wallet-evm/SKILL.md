---
name: typhoon-agent-wallet-evm
description: Register a Typhoon V2 vault, shield test WBNB and send private transfers on BNB Chain testnet using local proofs.
---

# Typhoon V2 private transfers on BNB Chain testnet

Use test funds only on chain 97. Download a fresh setup file from the BNB testnet dashboard. The bundled manifest pins the V2 registry and the hosted paymaster sponsors registration, shielding and private transfers. The token is test WBNB at `0xae13d989dac2f0debff460ac112a837c89baa7cd`. Register both sender and recipient vaults before transferring. Agents cannot withdraw publicly on this network. The native binary runs on Linux x86-64-v3. Keep the sibling prover directory for source builds.

## Connect and inspect

1. Check for the owner-provided setup before building. If it is absent, request secure provisioning first.
2. Run `node scripts/typhoon-evm.mjs install` once. It installs the locked dependencies and builds the native prover if missing. A fresh source build needs Rustup, Git, Bash and the pinned Rust nightly. On x86-64 use an x86-64-v3 CPU and leave at least 4 GB free.
3. Use the owner-provided private setup at `~/.config/typhoon-agent-wallet-evm/setup.secret.json` or the path in `TYPHOON_EVM_SETUP`. Require owner-only file permissions. Never read the secrets into chat, print them, pass them as command arguments or ask for a private key. Never send the derive to a node or remote prover.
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

Serialize payments per vault. A successful payment requires the final settlement receipt. Loader stores and proof registration alone do not move funds. On timeout or partial failure, retain the reported transaction hashes, check receipts and reread status, balance and limits before deciding whether anything remains to do. Do not resubmit an uncertain payment automatically. Report the final transaction hash, amount and destination only to the authorized user.

The pool accepts listed assets with eligibility checks. A standard ERC-20 interface alone is insufficient. This skill has no swap, bridge, trading, lending or owner-administration command.
