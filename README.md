# Typhoon EVM V2 development branch

**Local development only.** This branch is incompatible with the existing BNB and Sepolia deployments. Their addresses, transaction logs, and activation scripts refer to V1. Use the [V1 release](https://github.com/typhoonmixer/typhoon-agentic-wallet-evm/tree/1e9128418229b8b19f850627c59d2d44d67aa31e) to reproduce that deployment. V2 has no public registry or hosted paymaster.

## What has been tested

The local flow uses a real Veil pool, two vaults, the proof2-evm verifier and the native V2 prover. Each settlement is checked on Anvil. The tests cover registration, deposit, private transfer, withdrawal, remaining spend, over-budget rejection inside the proof, and replay rejection.

The V2 policy envelope prefixes a private blinding word to the Cairo policy layout. Block-based windows carry spend by token address. A zero cap forbids positive spend. Replacing the policy preserves the encrypted counters. Expiry is inclusive at the proving block. The vault includes the height in its proof output, and settlement requires equality with the authenticated header height. The original payment-only proof domain cannot authorize these messages.

| Area | Status |
| --- | --- |
| Encrypted payment guardrails | Local payment proofs. Missing price data blocks payments that require a price. |
| Names, pause and ownership | Eight encrypted name words, owner controls, agent revocation, registry pause and two-step admin transfer. No complete owner-signature or identity derivation flow. |
| Spending and tighter trading rules | Foundry compares selected outputs with vectors generated directly from the Cairo tests. |
| Trading | Isolated validation, token lists, cool-off, exposure, position limits, stops, slippage and approval decisions. No live trading. A payment with V7 rules fails closed pending portfolio, price, fill and approval integration. |
| Services and treasury | Isolated tests for destination, purchase limits, approval thresholds, two-step ownership and withdrawals. No CCTP settlement, fee collection or signed approval consumption. |
| Protocols and administration | Adapter execution, shadow accounts, reservations, upgrade delays, registry price feeds and full fee handling remain incomplete. |

Only WBNB was requested for the BNB test pool. The Cairo real-world route uses USDC and a Base CCTP destination. [Circle lists BNB Smart Chain for USYC only](https://developers.circle.com/crosschain-transfers/supported-blockchains). No WBNB to USDC conversion or alternative bridge has been assumed.

## Reproduce locally

Use Foundry with Solidity 0.8.28, Node 24, the pinned Rust toolchain and an x86-64-v3 CPU. The full flow also needs the matching proof2-evm Solidity artifacts, Yul runtime files and its chain_program example binary. Set VEIL_SOURCE if that checkout is outside the default sibling directory.

```sh
(cd typhoon-agent-wallet-evm && npm ci --ignore-scripts && npm test)
(cd contracts && forge test)
prover/scripts/build.sh
(cd prover && cargo test --release --locked --lib)
node tests/check-typhoon-program.mjs
node tests/local.mjs
```

The Foundry suite includes checked-in Cairo reference values. To regenerate them, put Scarb 2.22.0, snforge 0.63.0 and universal-sierra-compiler on PATH and run the following. The generator copies the source into a temporary directory and runs two reference scenarios. It leaves the Cairo checkout unchanged.

```sh
python3 tests/cairo-reference.py ../contracts
(cd contracts && forge test --match-contract CairoReferenceTest)
```

## Proof performance

The native client requests public runtime code in groups of eight at one block, checks response identifiers and restores manifest order. It falls back to individual requests when batching is unavailable. The private execution and policy stay local. Neither verification nor the cryptographic proof configuration was relaxed. Compare like-for-like networks and action types before attributing a timing difference to batching.
