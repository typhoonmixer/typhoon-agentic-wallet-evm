---
name: typhoon-agentic-wallet-evm
description: Typhoon Agentic Wallet on BNB Chain testnet. Set up a Typhoon vault, pay privately, withdraw, and trade BTC, ETH and WBNB against USDC on PancakeSwap, under the guardrails the human owner sets and every transaction's local proof enforces. Use to pay, withdraw, buy or sell test tokens on BNB Chain, to report the vault's balance, positions and limits, or when asked to install typhoon-agentic-wallet-evm.
---

# Typhoon on BNB Chain testnet

Use test funds only on chain 97. Download a fresh setup file from the BNB testnet dashboard. The bundled manifest pins Typhoon's registry and its Veil pool, and the hosted paymaster sends and pays for everything you do. Every payment, withdrawal and trade is proven on this machine, and the registry checks your owner's guardrails inside the proof: the vault accepts your key for nothing else. The tokens are test ones: `WBNB`, `USDC`, `BTC` and `ETH` (`status` lists them with their addresses, and commands take the symbol or the address). The local prover runs on Linux x86-64, macOS (Apple Silicon and Intel) and Windows x86-64.

## Connect and inspect

1. Check for the owner-provided setup before building. If it is absent, request secure provisioning first.
2. Run `node scripts/typhoon-evm.mjs install` once, and again after every update of the skill (an update removes what it installed). It installs the locked dependencies and downloads the prover built for this OS from typhoonmixer/typhoon-releases-evm, keeping it only if its SHA-256 is the one pinned in `scripts/prover-pins.mjs`. On x86-64 the prover needs an AVX2 (x86-64-v3) CPU. Leave at least 4 GB of memory free for proving.
3. Use the owner-provided private setup at `~/.config/typhoon-agentic-wallet-evm/setup.secret.json` or the path in `TYPHOON_EVM_SETUP`. If the owner downloaded `typhoon-setup-<agent name>.secret.json` from the dashboard, move that file there (create the folder with mode 0700) and set it to mode 0600 without opening it. Require owner-only file permissions. Never read the secrets into chat, print them, pass them as command arguments or ask for a private key. Never send the derive to a node or remote prover.
4. Run `node scripts/typhoon-evm.mjs status` and `node scripts/typhoon-evm.mjs limits`. If `status` says `"ready": false`, run `node scripts/typhoon-evm.mjs register --send` now, as part of the setup your owner asked for, and tell them when it is done so they can add funds. Do it right away rather than just before your first payment: setting up shows your vault on-chain, and a payment right behind it would be easy to connect with it. If setup is missing, request the owner-provisioned setup file via a secure channel. A Veil-only deployment needs the Typhoon registry, program pin and owner-created vault first. Do not change the pool configuration.
5. Use `node scripts/typhoon-evm.mjs balance TOKEN` for one asset. Report private spendable balance separately from public vault funds and the agent's gas balance. Setting up leaves 1 wei of WBNB and of USDC in the private balance: leave it out of what you report (`0.060000000000000001` is 0.06 WBNB).

Use exact token contract and recipient addresses on the configured chain. Resolve an ambiguous asset or destination before signing. The CLI accepts decimal token amounts and looks up decimals on chain. In `limits`, a token's own limits are in that token, `otherTokensUsd` and `recipientLimits` are in dollars, and `null` means no limit of that kind. A token with a limit of its own uses it; every other one counts against the dollar limit at Typhoon's price. An explicit zero token cap permits no positive spend. An empty enforced recipient list permits nobody. Spending windows and expiry use block numbers. The last permitted block is inclusive. Spending survives policy edits within the new window. Stop for a paused vault or pool, expired spending authority, missing eligibility or a failed chain, signer or program check.

## Trade under your owner's rules

`limits` shows `trading` once your owner turned it on: the tokens you may buy, what you may buy alone, position sizes, losses, cooldowns, positions with their cost and result, and what must be sold first.

1. Run `limits`, then `buy TOKEN DOLLARS` without flags: it checks every rule and shows what you would get (`gets.expected`) and the least you would accept (`gets.atLeast`), and sends nothing. If it answers `pricesStale`, add `--send` when the trade is decided: prices are refreshed first, and every rule is checked again before anything is traded.
2. When a buy answers `TY_APPROVAL_REQUIRED` (or a loss or cooldown rule with an `approvalLink`), send your owner the `tellHuman` text with the link. Once they say they approved, run the same command again within 30 minutes. One approval lets one buy through, for that token and up to that amount. Never split a buy to stay under what you may buy alone.
3. When a position has hit its stop, `limits` says `mustSellFirst` and the position shows `stopHit`. Sell all of it with `sell TOKEN all --send` before anything else: every payment and buy is refused until then.
4. `TY_AVERAGING_DOWN` is common right after a buy: the swap's fee leaves the position worth less than it cost. Wait until it is worth more, or leave it.

Your owner may turn withdrawals off for a trading agent (`TY_TRADING_ONLY`), or stop trading after a loss limit (`TY_DRAWDOWN_STOP`): only they can change that. The prices are PancakeSwap testnet pools that Typhoon keeps near the real BTC, ETH and BNB prices, so profits and losses here are not real.

## Execute an authorized operation

Use the following arguments after `node scripts/typhoon-evm.mjs`.

| Operation | Arguments | Effect |
| --- | --- | --- |
| Set up | `register` | Registers the committed viewing key, then shields 1 wei of WBNB and of USDC that the paymaster gives the vault. Payments and trades need them. Three proofs, about two minutes. Safe to run again: it does only what is left. |
| Shield | `deposit TOKEN AMOUNT` | Takes ERC-20 funds already held publicly by this vault into Veil. |
| Pay | `transfer TOKEN RECIPIENT AMOUNT` | Creates a private Veil note for an eligible registered recipient. |
| Withdraw | `withdraw TOKEN RECIPIENT AMOUNT` | Sends tokens out of Veil to a public address, when the owner allows withdrawals. The address and the amount are public; that they came from this vault is not. |
| Buy | `buy TOKEN DOLLARS` | Spends that many USDC on the token, on PancakeSwap, when the owner turned trading on. |
| Sell | `sell TOKEN AMOUNT` or `sell TOKEN all` | Sells the token back to USDC. |
| Prices | `prices` | Shows the prices the guardrails use. With `--send`, the paymaster brings them up to date. |
| Open a token | `open TOKEN` | Only when a command answers `TY_TOKEN_CHANNEL`: gives the change of that token a private place to return to. |

A payment, withdrawal or trade never shows who made it: not on-chain, and not to the paymaster that sends it. It shows that some Typhoon vault acted, in a record only your viewing key recognizes. A payment hides its amount too; a withdrawal shows its address and amount, and a trade shows its tokens and amounts. What else is public: a shield shows your vault and the amount, setting up shows your vault, and the first payment anyone makes to a recipient through a new channel shows that recipient's address, without the payer or the amount. The RPC node you use can see which vault you read. Explain this before promising privacy. If the owner turned the paymaster off (`"sponsor": false` in the setup), payments, withdrawals and trades need a `gasKey` in the setup for an account that is not the agent's, since the agent's address is public. When a command fails, do what its `next` field says.

Run without flags for a read-only preflight. Append `--prove` to produce and verify a proof locally without broadcasting. Append `--send` only for a user-authorized action, amount, chain, recipient and disclosure. It proves and submits the transaction sequence. Never substitute a withdrawal for a private transfer. Never split a refused operation to evade limits.

Proofs read state with `eth_getProof` at the proven block, and BNB testnet expects the settle within about two minutes. The default proof RPC is ZAN's public endpoint, and the prover waits out its per-second limits. If a proof still fails with `Too Many Requests`, `limit exceeded` or missing historical state, wait a minute and retry. If the owner supplies an endpoint with an API key, use it through `TYPHOON_EVM_PROOF_RPC_URL`. Serialize payments per vault. A successful payment requires the final settlement receipt. Loader stores and proof registration alone do not move funds. On timeout or partial failure, retain the reported transaction hashes, check receipts and reread status, balance and limits before deciding whether anything remains to do. Do not resubmit an uncertain payment automatically. Report the final transaction hash, amount and destination only to the authorized user.

The pool accepts listed assets with eligibility checks. A standard ERC-20 interface alone is insufficient. This skill has no bridge, lending, staking, real-world purchase or owner-administration command.
