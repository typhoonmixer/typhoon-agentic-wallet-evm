# Typhoon EVM V2 on BNB Chain testnet

**Test funds only.** The [V2 registry](https://testnet.bscscan.com/address/0xc9ef11b05bf77f3edbcfd56dc1f4e8a78894aaa6) uses a [new Veil pool](deployments/bnb-v2/deployment.json) on chain 97. The hosted relay sponsors registration, shielding test WBNB and private transfers. Agent withdrawals are disabled on chain 97. There is no trading, lending or real-world spending on this network.

Download the [Linux x86-64 skill](typhoon-agent-wallet-evm-linux-x64.tar.gz) and follow [the setup steps](typhoon-agent-wallet-evm/SKILL.md). Use a fresh setup from the dashboard. Existing V1 vaults remain in their own pool and use the [V1 wallet](https://github.com/typhoonmixer/typhoon-agentic-wallet-evm/tree/1e9128418229b8b19f850627c59d2d44d67aa31e). The original bnb-testnet directory contains V1 artifacts. V2 transactions are recorded under bnb-v2.

## What has been tested

The local flow uses a real Veil pool, two vaults, the proof2-evm verifier and the native V2 prover. Each settlement is checked on Anvil. The tests cover registration, deposit, private transfer, withdrawal, remaining spend, over-budget rejection inside the proof, and replay rejection.

The V2 policy envelope prefixes a private blinding word to the Cairo policy layout. Block-based windows carry spend by token address. A zero cap forbids positive spend. Replacing the policy preserves the encrypted counters. Expiry is inclusive at the proving block. The vault includes the height in its proof output, and settlement requires equality with the authenticated header height. The original payment-only proof domain cannot authorize these messages.

| Area | Status |
| --- | --- |
| Encrypted payment guardrails | Local payment proofs. Missing price data blocks payments that require a price. |
| Names, pause and ownership | One vault per owner key, eight encrypted name words, EIP-712 owner actions, agent revocation, registry pause and two-step admin transfer. Wallet identity derivation, owner batch execution and upgrades remain incomplete. |
| Spending and tighter trading rules | Foundry compares ten spending states and both directions of a tighter-rule calculation with Cairo. This covers only a subset of the Cairo tests. |
| Trading | Isolated validation, token lists, cool-off, exposure, position limits, stops, slippage and approval decisions. No live trading. A payment with V7 rules fails closed pending portfolio, price, fill and approval integration. |
| Services and treasury | Isolated tests for destination, purchase limits, approval thresholds, two-step ownership and withdrawals. No CCTP settlement, fee collection or signed approval consumption. |
| Protocols and administration | Adapter execution, shadow accounts, reservations, upgrade delays, registry price feeds and full fee handling remain incomplete. |

Only WBNB was requested for the BNB test pool. The Cairo real-world route uses USDC and a Base CCTP destination. [Circle lists BNB Smart Chain for USYC only](https://developers.circle.com/crosschain-transfers/supported-blockchains). No WBNB to USDC conversion or alternative bridge has been assumed.

## Owner actions on Anvil

The EIP-712 domain uses Typhoon, version 2, the chain ID and the verifying contract. The registry verifies CreateVault and SetGuardrails. The vault verifies SetName, SetAgent and SetPaused. See [the independent typed-data example](tests/owner-actions.mjs) for the field order and types. This example uses synthetic encrypted fields to check the signature encoding. The separate payment tests encrypt real local policies with the wallet.

- A signed creation binds the owner, optional linked wallet, agent, viewing commitment, policy commitment, name and encrypted policy. A linked wallet must submit its own creation. An unlinked creation can be submitted by a relay. The owner key address is public in both modes.
- For direct creation the transaction sender is both the owner key and the linked wallet. Use distinct owner keys for separate vaults. The registry's factory predicts the CREATE2 address from the full configuration.
- Pause, rotation and renaming share a nonce. Direct calls and signed calls advance it. Policy updates use the prior policy version instead and bind the encrypted contacts. Neither nonce tracks the payment sequence.
- Each encrypted policy holds 35 to 312 words including the blinding word, plus a 12-byte IV and a 16-byte tag. The registry checks the length. The wallet checks the tag and commitment. The proof enforces the policy when the agent spends.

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

For a faster check of registration setup and the owner signatures, run `node tests/local.mjs --setup-only`. The test uses disposable Anvil accounts.

## Proof performance

The proof engine and verifier come from proof2-evm. The Typhoon program commits to the ordered Veil code table followed by the Typhoon vault runtime. The local test computes the program from the compiled artifact and again from the deployed runtime. It checks both before pinning. Recompile and repeat that check after any change to vault bytecode.

The native client requests public runtime code in groups of eight at one block, checks response identifiers and restores manifest order. It falls back to individual requests when batching is unavailable. The private execution and policy stay local. Neither verification nor the cryptographic proof configuration was relaxed. Compare like-for-like networks and action types before attributing a timing difference to batching.
