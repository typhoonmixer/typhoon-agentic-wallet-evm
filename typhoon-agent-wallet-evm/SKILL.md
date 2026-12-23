---
name: typhoon-agent-wallet-evm
description: Use a configured Typhoon EVM vault on Veil to check private balances and spending limits, register the vault, shield its public ERC-20 balance, send private payments, or withdraw to a public EVM address. Use for the native EVM wallet, including BNB Smart Chain testnet and Ethereum Sepolia. Starknet Typhoon has a separate skill.
---

# Typhoon agent wallet for EVM

Run commands from this skill directory. The bundled native prover is for Linux x86-64. Keep the sibling `prover/` directory for source builds. Use Node 22+, curl and a local release build. On BNB testnet the Typhoon paymaster sponsors settlement by default. Other networks require a separate agent gas balance. Only the vault owner changes policy or keys.

## BNB Smart Chain testnet

Use chain 97 and the bundled [deployment](bnb-testnet.json). The registry is `0xc1bb5cf63d1322e9fe5918f67fad4d37e758950d`. The listed asset is WBNB at `0xae13d989dac2f0debff460ac112a837c89baa7cd` with 18 decimals. Wrap faucet tBNB in the owner wallet before funding. Do not send native tBNB to a vault.

Download the private setup from the BNB network in the Typhoon app. Move it into a private directory and set permissions to 0600. The CLI creates a public, vault-specific manifest next to it, including when the creation receipt is recovered on first use. Never share the setup, derive, witness or viewing key. The prover runs on the agent machine. Only public chain data comes from RPCs. The default proof data RPC is OnFinality. Set TYPHOON_EVM_PROOF_RPC_URL to a trusted HTTPS RPC supporting recent historical eth_getProof if needed.

For --send the agent signs a relay request for the finished public statement. The testnet relay pays the loader, verifier and settlement gas. No remote proving or external screening service is used. On rejection or timeout check receipts and status before retrying. The relay has limited test funds. Only set sponsor to false in the private setup when the owner authorizes the agent to pay gas itself.

## Connect and inspect

1. Check for the owner-provided setup before building. If it is absent, request secure provisioning first.
2. Run `node scripts/typhoon-evm.mjs install` once. It installs the locked dependencies and builds the native prover if missing. A fresh source build needs Rustup, Git, Bash and the pinned Rust nightly. On x86-64 use an x86-64-v3 CPU and leave at least 4 GB free.
3. Use the owner-provided private setup at `~/.config/typhoon-agent-wallet-evm/setup.secret.json` or the path in `TYPHOON_EVM_SETUP`. Require owner-only file permissions. Never read the secrets into chat, print them, pass them as command arguments or ask for a private key. Never send the derive to a node or remote prover.
4. Run `node scripts/typhoon-evm.mjs status` and `node scripts/typhoon-evm.mjs limits`. If setup is missing, request the owner-provisioned setup file via a secure channel. A Veil-only deployment needs the Typhoon registry, program pin and owner-created vault first. Do not change the pool configuration.
5. Use `node scripts/typhoon-evm.mjs balance TOKEN` for one asset. Report private spendable balance separately from public vault funds and the agent's gas balance.

Use exact token contract and recipient addresses on the configured chain. Resolve an ambiguous asset or destination before signing. The CLI accepts decimal token amounts and looks up decimals on chain. Limit amounts are decimal token units. A null limit is unlimited, a zero remaining amount is exhausted, and an empty enforced recipient list permits nobody. Window and expiry times are Unix seconds. Stop for a paused vault or pool, expired spending authority, missing eligibility or a failed chain, signer or program check.

## Execute an authorized operation

Use the following arguments after `node scripts/typhoon-evm.mjs`.

| Operation | Arguments | Effect |
| --- | --- | --- |
| Register | `register` | Registers the committed viewing key once. |
| Shield | `deposit TOKEN AMOUNT` | Takes ERC-20 funds already held publicly by this vault into Veil. |
| Pay | `transfer TOKEN RECIPIENT AMOUNT` | Creates a private Veil note for an eligible registered recipient. |
| Withdraw | `withdraw TOKEN RECIPIENT AMOUNT` | Sends public ERC-20 funds. Token, recipient and amount become public. |

The vault and settlement metadata are visible. Veil can expose the recipient address when opening a channel. Explain this before promising privacy. Run without flags for a read-only preflight. Append `--prove` to produce and verify a proof locally without broadcasting. Append `--send` only for a user-authorized action, amount, chain, recipient and disclosure. It proves and submits the transaction sequence. Never substitute a withdrawal for a private transfer. Never split a refused operation to evade limits.

Serialize payments per vault. A successful payment requires the final settlement receipt. Loader stores and proof registration alone do not move funds. On timeout or partial failure, retain the reported transaction hashes, check receipts and reread status, balance and limits before deciding whether anything remains to do. Do not resubmit an uncertain payment automatically. Report the final transaction hash, amount and destination only to the authorized user.

The pool accepts listed assets with eligibility checks. A standard ERC-20 interface alone is insufficient. This skill has no swap, bridge, trading, lending or owner-administration command.
