# Typhoon EVM on BNB Chain testnet

**Test funds only.** Typhoon on BNB Chain works the way it works on Starknet: the agent's private transfer goes through a Veil pool, and Typhoon's guardrails run inside the proof of that transfer.

| Starknet (STRK20) | BNB Chain (Veil EVM) |
| --- | --- |
| `ComputeAndInvoke` client action | `private_transfer_with_compute_derive` |
| registry `privacy_compute` (in the proof) | registry `privacyCompute` (in the proof) |
| registry `privacy_invoke_with_computation` (settle) | registry `privacyInvokeWithComputation` (settle) |
| vault `is_custom_signature_valid` sees the calls | vault `isValidVeilAuthorization` is told the derive and its target |

Install it with `npx skills add typhoonmixer/typhoon-agentic-wallet-evm` (or download [the skill](typhoon-agentic-wallet-evm.tar.gz)) and follow [the setup steps](typhoon-agentic-wallet-evm/SKILL.md). Its `install` downloads the prover for Linux, macOS or Windows from typhoonmixer/typhoon-releases-evm, built from typhoonmixer/typhoon-agentic-prover-evm. The deployment is in [deployments/bnb/deployment.json](deployments/bnb/deployment.json).

## How a guarded transfer works

1. **Derive, inside the proof.** The agent proves Veil's `private_transfer_with_compute_derive` with the registry as target. The pool calls `registry.privacyCompute(identityKey, token, amount, recipient, blockNumber, [vault, viewingKey, policy])` before anything else. The token, amount and recipient come from the transfer being proven, not from a declaration. The registry checks that the pool's identity key is this vault's, that the policy matches the vault's commitment, and every rule against the decrypted spend record. It returns the next record, masked under a fresh salt. A broken rule fails the derive, so no proof can exist.
2. **Settle, on-chain.** `privateTransferWithComputeSettle` verifies the proof, applies the transfer and calls `registry.privacyInvokeWithComputation(record)`. The vault writes it only from the sequence the proof computed at. A stale record or the registry's brake reverts the whole transaction, transfer included.
3. **The vault's account rule.** The vault is a Veil account (`IVeilAccount`). The pool tells it which derive and compute target it is authorizing. The agent's key is accepted only to register the vault, shield its public funds, and send transfers computed by its own registry. Through ERC-1271, which shows only a hash, the vault accepts the owner alone. So the agent cannot make a plain transfer, a withdrawal, a swap or a transfer computed elsewhere.

The pool keeps its own SNIP-36 verifier and program. An EVM proof commits to the code it may run, so Typhoon's **compute program** is the pool's universe, then the registry, then the shared vault runtime. It uses the compute frame layout, where frame 4, the registry's `privacyCompute`, gets the derive module's capacity. The pool owner allows it beside the pool's program with `setProgramAllowed`. Every vault has the same runtime, so one program covers them all.

## Veil sources

- EVM: `../../proof2-evm` (branch `main`). The pool, its Yul derive modules (module 8 is the compute transfer), the Solidity reference port, the compute frame layout in the prover and `chain_program` for compute programs. Set `VEIL_SOURCE` if that checkout is elsewhere.
- Cairo: `../../veil_contracts` (branch `main`). `VeilERC3643.private_transfer_with_compute_derive` / `_settle`, `IVeilComputeTarget`, `IVeilAccount`.

## Tested

- **Live on BNB testnet** (`node tests/live-bnb.mjs`, results in [deployments/bnb/live.json](deployments/bnb/live.json)). Two vaults were set up: one created by its owner's wallet, the other signed by an owner key with no BNB and relayed. Both agents registered their vaults. One shielded 0.00002 WBNB and sent three guarded private transfers to the other: 0.000007, 0.000003 and 0.000001 WBNB. The first two settled in [0x21926ce0…d4dc](https://testnet.bscscan.com/tx/0x21926ce0c66d3462c7c5ed031b96bcd7c7b90beeb5ffc64d114cae7fca60d4dc) and [0x04741494…09f3](https://testnet.bscscan.com/tx/0x047414940a530c6d20443f82061c1dbb974992cad33cc5fb891ade2ad44509f3) with 2.13M and 1.72M gas. The hosted paymaster relayed the third exactly as the skill sends it, and it settled in [0x5aed20f5…8034](https://testnet.bscscan.com/tx/0x5aed20f5ca39f316f773ed3a37d3696a401a3edb0828936707aab4ed1ee88034) with 1.72M gas. The vaults now hold 0.000009 and 0.000011 WBNB privately, and the sender's encrypted record shows 0.000011 spent. Proofs read their state from ZAN's public RPC in 40–44 s (14 discovery runs) and took 64–69 s in all with a 2.56 GB peak. The second settled 176 blocks after its base block.
- **Private owners, hosted** (2026-12-24): the dashboard's Private mode derives the owner key from the connect signature and signs every change locally. The paymaster's `POST /bnb/owner` sends it: `createVaultSigned` with no linked wallet, `replacePolicySigned`, `setNameSigned`, `setPausedSigned` and `rotateAgentSigned`, only for vaults with no linked wallet. Each call is simulated first, so a wrong signature or a reused nonce costs nothing. A live run from an unfunded wallet created [0x128b16f8…1587](https://testnet.bscscan.com/address/0x128b16f8AdD3f6eAcdd1eF5248d8F447D72F1587), then paused, resumed, renamed, saved guardrails with a named recipient and replaced the agent key. The relay sent every transaction, and it refused a wrong signer and a stale nonce. A deposit from the owner's wallet is still a public transfer to the vault, and the dashboard says so.
- **Real proofs, local chain** (`node tests/local.mjs`). Anvil runs the real pool with its 9 Yul modules, the on-chain SNIP-36 verifier and the native prover. The flow covers 2 vault registrations by the agent (one through the CLI), a shield, 2 guarded transfers, the in-proof `TY_WINDOW` refusal, counters, the transaction count limit, policy replacement with window carry, the registry brake and replay refusal. Each proof took 25–28 s and peaked at 2.40–2.46 GB. The settles of the guarded transfers used 1.7–2.1M gas.
- **Foundry**: `contracts` 38/38. proof2-evm 192/192, including `PoolCompute` (pool derive equal to the port, settle refusals and the `IVeilAccount` scoping). **snforge**: `test_privacy_compute` 15/15.
- **Units**: wallet 11/11, paymaster relay 2/2, app 122/122.

## Limits

- BSC testnet's blocks are fast. A proof must settle within 256 blocks of its base block, about two minutes, and its state must be read while the proof RPC still serves `eth_getProof` for that block. The default is ZAN's public endpoint, which serves about the last 110 blocks (50 s); the prover resends the requests it throttles after a short pause. OnFinality's public endpoint keeps history but is often over its quota, and publicnode and dRPC serve proofs for the latest block only. For regular use set `TYPHOON_EVM_PROOF_RPC_URL` to an endpoint with an API key.
- The derive calldata must stay under the state verifier's 8 KB. That leaves room for a policy of about 200 words, around 80 listed recipients.
- The derive's public output is capped at 128 words. The registry's record is 15 of them.
- Agents never withdraw publicly. The owner can, with their own signature.

## Reproduce locally

Use Foundry with Solidity 0.8.28, Node 24, the pinned Rust toolchain and an x86-64-v3 CPU. The full flow also needs the proof2-evm Solidity artifacts, the Yul module hex files and its `chain_program` example binary.

```sh
(cd typhoon-agentic-wallet-evm && npm ci --ignore-scripts && npm test)
(cd contracts && forge test)
prover/scripts/build.sh
node tests/local.mjs
```

Deploy on BNB testnet with `node tests/deploy-bnb.mjs`. Without arguments it does a read-only dry run. With `--broadcast` it reads `DEPLOYER_ENV` or `.env`.
