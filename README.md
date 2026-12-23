# Typhoon on Veil EVM

This is a testnet implementation of guarded ERC-20 payments. It uses Veil’s existing note pool, Yul derives, SNIP-36 loader and verifier. Typhoon adds a vault, a registry that routes proofs, a native Rust prover and an agent wallet. The existing Starknet project stays separate.

## BNB Smart Chain testnet · chain 97

Open [Typhoon on BNB testnet](https://www.typhoon-finance.com/app/?network=bnb-testnet) with an EVM wallet. Create a vault, save the private setup securely and install the [wallet skill](typhoon-agent-wallet-evm/SKILL.md). The owner pays deployment and funding gas. Get test funds from the [BNB faucet](https://www.bnbchain.org/en/testnet-faucet), wrap tBNB and send WBNB to your vault. Use only test assets. This deployment is unaudited. Its test eligibility contract accepts every nonzero address.

| Contract | Address |
| --- | --- |
| Active Typhoon registry | [0xc1bb5cf63d1322e9fe5918f67fad4d37e758950d](https://testnet.bscscan.com/address/0xc1bb5cf63d1322e9fe5918f67fad4d37e758950d) |
| Veil pool | [0x1e5585f2909c6ff3ebc0fce0a41f706a9bf309eb](https://testnet.bscscan.com/address/0x1e5585f2909c6ff3ebc0fce0a41f706a9bf309eb) |
| Test WBNB | [0xae13d989dac2f0debff460ac112a837c89baa7cd](https://testnet.bscscan.com/token/0xae13d989dac2f0debff460ac112a837c89baa7cd) |

The [deployment manifest](deployments/bnb-testnet/deployment.json) uses registryTyphoon for the vault registry. The registry field is Veil's test eligibility contract. The first registry in the transaction journal was superseded because its preview treated the zero address as a virtual account. The corrected preview and real vault now produce the same program hash. Only the active registry above is supported.

On 23 December 2026 the native prover generated a registration proof locally and the paymaster sponsored [four transactions](deployments/bnb-testnet/registration.json) through [final settlement](https://testnet.bscscan.com/tx/0xe2df5421bc33f69e4415a2529510370e48feec4c29a419524b82b58a3fb9b3aa). Run `node tests/verify-bnb.mjs` after installing dependencies for a read-only check. Deposits, transfers and withdrawals have not been live-tested on this chain. A proof expires in 256 blocks. Slow machines or rate-limited RPCs can miss that window.

## Ethereum Sepolia

**Status on 2026-12-22** — Local proofs and settlements passed on Anvil. The [Typhoon registry](https://sepolia.etherscan.io/address/0x22db86cc18a0455e34c7167a483736ae95c074dd) is active on an [isolated Veil pool](https://sepolia.etherscan.io/address/0x24eb54f21d4c5b3217ae0bb003b61356e2244888) on Ethereum Sepolia. The original shared pool retains its original verifier. This code has not been audited. Use test assets only.

| Directory | Entry point |
| --- | --- |
| [contracts](contracts/src/) | [TyphoonVault](contracts/src/TyphoonVault.sol), [Guardrails](contracts/src/Guardrails.sol) and [TyphoonRegistry](contracts/src/TyphoonRegistry.sol) |
| [prover](prover/) | [Native prover](prover/src/main.rs) and [program pin calculator](prover/src/bin/typhoon-program.rs) |
| [typhoon-agent-wallet-evm](typhoon-agent-wallet-evm/SKILL.md) | Agent skill, locked Node dependencies, Veil SDK and Linux x86-64 executable |
| [deployments/sepolia-i](deployments/sepolia-i/) | Original public Veil manifests, live read results and proposed Typhoon program |
| [deployments/sepolia-e2e](deployments/sepolia-e2e/) | Separate live test pool, actual program pins, vaults and transaction receipts |
| [tests](tests/) | Read-only Sepolia checks, live test driver and isolated local payment flow |

## Install the skill on an agent machine

The [standalone Linux x86-64 archive](typhoon-agent-wallet-evm-linux-x64.tar.gz) includes the native prover and the skill. It needs a CPU with x86-64-v3 support, Node 22+, npm and curl. Transfer the archive and its [checksum](typhoon-agent-wallet-evm-linux-x64.tar.gz.sha256) to the machine. In a fresh directory run the following commands.

```bash
sha256sum --check typhoon-agent-wallet-evm-linux-x64.tar.gz.sha256
tar -xzf typhoon-agent-wallet-evm-linux-x64.tar.gz
cd typhoon-agent-wallet-evm
node scripts/typhoon-evm.mjs install
npm test
```

Place the extracted directory in the agent's skill directory. Provision the vault separately as described below. The package contains no keys or owner setup. To regenerate it on Linux, run `prover/scripts/package-skill.sh` after building the prover.

## Which ERC-20s work?

**A plain ERC-20 can be the underlying asset. The current pool requires a permissioned listing.** There is no unrestricted token kind. Veil's owner lists the token under one of three modes. Kind 1 uses an identity registry with optional compliance and external token controls. Kind 2 uses a permission manager and whitelist role. Kind 3 uses a transfer-rules contract. Direct access enables deposits and withdrawals subject to the checks for the chosen mode.

At Ethereum Sepolia block **12,391,403**, [the pool](https://sepolia.etherscan.io/address/0x002522Fb553A55A7e1335601A978dac43432c400) was unpaused. All four assets in the latest local manifest were enabled with 18 decimals, direct access and kind 1. They share identity registry `0x9Ff087B6EFd900a9389a871db64A6dAB1F1C9A23` and controls `0x2ca9608119dF438c93506A665EaDb831747D4ff6`. All 20 code hashes matched [Veil's program manifest](deployments/sepolia-i/program.json). The [recorded read](deployments/sepolia-i/inspection.json) covers those four addresses. It is not an enumeration of every listing.

Veil's `solidity/script/testnet/TestnetMocks.sol` defines TestnetToken as a mintable OpenZeppelin ERC-20. All four token runtimes had the same Keccak-256 hash as that compiled contract, `0x706a50f0f24b36221cf1c025dd0694c265b9903a6afa4e416ae40eb65e59c727`. Its registry and controls are separate contracts. The test deployer connects them in `solidity/script/testnet/Deploy.s.sol`. The listing and eligibility rules are in `solidity/src/pool/VeilPoolAdmin.sol`, `VeilPoolBase.sol` and `solidity/yul/VeilDerive*.yul` in the source checkout.

The local test exercises this arrangement with a plain ERC-20. The vault itself and other relevant accounts must satisfy issuer checks. A new token or new issuer code may require updated proof programs. Use exact-transfer tokens only. Fee-on-transfer and rebasing assets need separate accounting review.

## Build and verify

Run from this directory. The tested environment uses Foundry 1.10, solc 0.8.28, Node 24, curl, jq and Rustup with nightly-2026-01-15. The native x86-64 build targets x86-64-v3. Budget at least 4 GB free for a proof. The build may need more memory.

```bash
node typhoon-agent-wallet-evm/scripts/typhoon-evm.mjs install
prover/scripts/build.sh
(cd contracts && forge build --sizes && forge test)
(cd prover && cargo test --locked --release --lib)
(cd typhoon-agent-wallet-evm && npm test)
node tests/local.mjs
```

The local end-to-end test uses the real artifacts, Yul runtime files and original `target/release/examples/chain_program` in `../../proof2-evm`. Set `VEIL_SOURCE` to use another checkout of the same revision. If missing, build in that checkout with `(cd solidity && forge build)` and `cargo build --release --example chain_program` after its low-memory setup. The wallet and Typhoon prover run independently of that checkout. The test launches its own loopback-only Anvil, uses temporary accounts and removes its temporary configuration on exit. Pass `--setup-only` for a short owner provisioning test.

The test registers two vaults, deposits 100 base units, transfers 35 privately and withdraws 20. It checks the resulting private balances of 45 and 35, the public payout of 20, a cleared allowance, exhausted counters and rejection of replay. A request for 21 after the transfer exceeds the window by one unit. The native derive rejects it even with the client-side preflight disabled.

In the first full local run the Keccak outer proofs took 24.6–29.4 seconds end to end, with 2.39–2.41 GB peak RSS as reported by the native CLI. The largest verification transaction used 14,684,042 gas on Anvil Osaka with the 16,777,216 transaction cap enabled. Those figures describe the tested single-input examples. Mainnet cost, public testnet proving time and maximum history sizes remain unmeasured for Typhoon.

## Why Veil needs an owner configuration change

Veil pins a code table and execution layout. The live program excludes the new ERC-1271 vault. A proof from a new vault cannot be submitted directly as an ordinary Veil proof. Adding the vault to the unguarded program would also lose the guarantee that its policy ran.

The registry is a verifier adapter for one existing pool. The owner keeps the **original Veil program and OS hashes** and selects this registry as the pool's verifier. Ordinary Veil verifier calls forward to the original verifier. The registry separately pins the Typhoon program once. This is a change to the trust boundary of the whole pool. Review the adapter before activating it, or rehearse on a separate pool from the existing factory. Never add the vault runtime to the ordinary Veil program. Replacing the adapter or changing the original pin can block further vault operations, including owner exits.

1. The SDK discovers notes and hints at a fixed block. The agent signs the Veil authorization hash wrapped with chain, pool, vault, sequence and signing role. The private call is passed through stdin to the local prover. Do not use Veil's remote `previewDerive` for this call.
2. The native executor fetches public code, headers and account/storage proofs via RPC. It proves the vault's `derive(bytes,uint256[])` running the deployed Veil derive and the policy checks. The shared vault runtime comes last after Veil's address-sorted code table, so new vaults share the same program. The frame capacities account for the additional vault call. The original AIR, recursive verifier circuit and Keccak verifier key are reused.
3. The owner commits to a randomly blinded policy and stores AES-256-GCM ciphertext. The agent opens the policy locally using the viewing key. The proof checks the commitment and updates masked counters. The public message contains the action, sequence, deadline, new counter ciphertext and the exact nested Veil payload.
4. Veil's loader submits proof chunks and records verification against the **vault**. The final registry transaction checks the recorded statement, consumes the live sequence, and authorizes only the matching nested payload during Veil settlement. Veil enforces the original block hash, age, note and nullifier rules. If settlement fails, the sequence, allowance and budget changes roll back. Previously paid gas remains spent.

## Live Ethereum Sepolia test

**Passed at block 12,391,602.** All 34 transactions succeeded, including five native proofs verified and settled on Sepolia. The deployment and test cost 0.000001056353354557 Sepolia ETH in total. See the [test result](deployments/sepolia-e2e/result.json), [independent public check](deployments/sepolia-e2e/verification.json) and [limit test](deployments/sepolia-e2e/guardrail.json).

| Action | Local proving time including RPC reads | Settlement block |
| --- | ---: | ---: |
| Register vault A | 34.7 s | [12,391,576](https://sepolia.etherscan.io/tx/0xacda6b157d08df1ff94e41debef57a5c3d3c875d4df49efe449c75a3f4476ddd) |
| Register vault B | 37.1 s | [12,391,580](https://sepolia.etherscan.io/tx/0xa07007b1d9c338f87af2f768834a27951b1f6bff6efa17fc3e4a3439d69c032b) |
| Deposit 100 VTA | 40.7 s | [12,391,586](https://sepolia.etherscan.io/tx/0xcc9b3b5c0308fc6fd02b49ac117040fc406159d65fbf996965699fdf4f7b96b5) |
| Private payment of 35 VTA from A to B | 45.5 s | [12,391,594](https://sepolia.etherscan.io/tx/0xc1ddb0c038704d4899520e841159779b485aeb5bb4e1d9b5e973c907df08fe9c) |
| Withdraw 20 VTA from A | 43.8 s | [12,391,602](https://sepolia.etherscan.io/tx/0x02fdb4afabed3744fe14a821d26599393e825314f8b5a2b04241e347f5f150b6) |

The CLI confirmed 45 VTA in A and 35 VTA in B. The public pool held 80 VTA, the payout address received 20 VTA and the remaining ERC-20 allowance was zero. A exhausted both the 55 VTA window and two-payment limit. With only 20 VTA remaining, a proposed 21 VTA withdrawal failed locally in the wallet and again inside the prover against authenticated Sepolia state. No over-budget transaction was submitted. Read-only replays of all five settlements returned `TY_STALE`.

The [live driver](tests/sepolia.mjs) used Veil's existing Sepolia factory, implementation, SNIP-36 verifier, loader, token controls and VTA. It created a separate pool and test identity registry. Only the new pool uses the Typhoon adapter. Its note balances, liquidity and eligibility are separate from the original pool. Use the [actual deployment](deployments/sepolia-e2e/deployment.json) and [Typhoon program](deployments/sepolia-e2e/typhoon-program.json) together. The shared pool preview below has different code and a different pin.

The two test agents sign their own authorizations. The project Sepolia deployer owns the vaults and pays the transaction fees as a relayer. Each transaction sends zero native value. The test uses newly minted VTA. Test addresses, amounts and the final test balances are deliberately disclosed for reproducibility.

Run `node tests/verify-sepolia.mjs` for a public, read-only receipt and event check. Pass `--progress` during a run. It checks the verifier and settlement events for each action, both pool configurations and the final token flows. Private balances require the test viewing keys. The agent configurations are under `~/.config/typhoon-agent-wallet-evm/sepolia-e2e/a/` and `b/` on the test machine. Keep that directory private. For example, run this read-only query from `EVM/`.

```bash
TYPHOON_EVM_SETUP="$HOME/.config/typhoon-agent-wallet-evm/sepolia-e2e/a/setup.secret.json" \
  node typhoon-agent-wallet-evm/scripts/typhoon-evm.mjs balance 0x435a60e51F7bCD8f598124b0b51FfB9b8553681f
```

The live driver requires `--broadcast`, the Veil testnet checkout and its configured Sepolia deployer. It resumes using [the receipt journal](deployments/sepolia-e2e/receipts.json) and local state. Run only one instance. Keep both sets of files together when resuming. A send with an uncertain result is checked by its original transaction hash. Rechecking the public results never needs the deployer or any signing key.

## Original shared pool inspection and deployment preview

```bash
export TYPHOON_EVM_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com
node tests/inspect-veil.mjs
# Reproduce the saved block using an RPC with historical state.
node tests/inspect-veil.mjs 12391403
prover/target/release/typhoon-program deployments/sepolia-i/deployment.json contracts/out/TyphoonVault.sol/TyphoonVault.json
contracts/script/preview-sepolia.sh
```

These commands only read Sepolia and simulate the deployment. The [preview](deployments/sepolia-i/typhoon-preview.json) uses the 20 live runtimes checked against Veil and the local vault build. The last address is null until a vault exists. Recompute after code, build or deployment changes. The simulated registry address is not a deployed address.

For actual activation, the installer runs [Deploy.s.sol](contracts/script/Deploy.s.sol) with a signing wallet and the exact settings from [the preview script](contracts/script/preview-sepolia.sh). It deploys and pins only. Check the resulting registry's `pool()`, `verifier()`, `veilProgram()`, `osConfig()` and `typhoonProgram()` against the reviewed manifests. The Veil **pool owner** must separately sign `setProofConfig((address,uint256,uint256))` on the pool with the real registry address, original Veil program hash and original OS hash. Use the actual deployment result for that address. Each vault then needs issuer eligibility. After creation, recompute the pin with `typhoon-program path/to/deployment.json` using the live vault and compare it to the preview.

## Owner and agent setup

The owner helper never needs an owner signing key. After activation, start with [the example policy](contracts/script/policy.example.json). All amounts there are strings in integer base units. The example permits up to 1 VTA per payment and 3 VTA per day, subject to a five-payment count. Its empty recipient list denies every recipient until the owner specifies addresses. Use JSON `null` to allow any eligible recipient. Zero caps mean unlimited, and a missing token is denied. Use a private local policy file outside the repository.

```bash
export TYPHOON_PROGRAM=$(jq -r .program_hash deployments/sepolia-i/typhoon-preview.json)
DIR="$HOME/.config/typhoon-agent-wallet-evm"
node contracts/script/owner.mjs prepare deployments/sepolia-i/deployment.json "$REGISTRY" "$TYPHOON_PROGRAM" "$OWNER" "$POLICY_FILE" "$DIR"
# Sign the unsigned create.json with the owner wallet and read the VaultCreated event.
node contracts/script/owner.mjs finish "$DIR" "$VAULT"
node typhoon-agent-wallet-evm/scripts/typhoon-evm.mjs status
node typhoon-agent-wallet-evm/scripts/typhoon-evm.mjs limits
```

Use a new directory under an existing private parent. Back up the viewing key securely before funding. Keep `setup.secret.json` private and transfer it with `deployment.json` to the intended agent through a secure channel. Set `TYPHOON_EVM_SETUP` if the file is elsewhere. Use a dedicated, minimally funded agent gas account. Send listed ERC-20s to the vault address before shielding. See [the skill](typhoon-agent-wallet-evm/SKILL.md) for the preflight, proof and submission commands.

For policy updates, `node contracts/script/owner.mjs policy "$DIR" "$POLICY_FILE"` produces unsigned calldata. A policy replacement starts a new budget. Owner calls to `setPaused(bool)` or `rotateAgent(address)` invalidate in-flight proofs and preserve counters. Rotation also requires provisioning the new signing key. The owner can recover public ERC-20s with `recoverPublic`. The contracts support an owner EOA signature with role 1 for private exits. The agent CLI uses only role 0.

## Scope and privacy

- The port covers registration, deposits, transfers, withdrawals, balances and per-token guardrails. There are up to four token rules, 100 allowlisted recipients, fixed time windows, one transaction-count limit, a withdrawal toggle and expiry. The EVM windows use authenticated block timestamps. Amount and count budgets apply to outgoing agent payments and withdrawals.
- Vault address, owner, agent, settlement type, sequencing, deadline, gas payer and ciphertext lengths are visible. Veil can publish the recipient on first channel opening. Deposits and withdrawals expose public amounts. Veil's configured auditor retains its existing visibility. The RPC can observe read patterns. The agent can read the viewing key and policy.
- The checked policy commitment and encrypted counters depend on versioned local encoding. Key rotation does not revoke previously learned viewing information. The Veil issuer and pool administration retain all their original powers.
- The Starknet app, paymaster, global USD pricing, protocol adapters, swaps, services, trading and bridges are outside this payment port. There is no browser or WASM build. Verify limits and privacy before any production use.

## Source revisions

The Rust source, virtual precompiles, low-memory patches, Poseidon constants and deployment manifests were adapted from `proof2-evm` at `8a00fb067d53c9595bcb407efdf07e18f2d202b9`. The native prover uses the patched Stwo revision `e0035ffc8e08da270b8cb4a71f3708af70c2c775`. The skill vendors the top-level JavaScript modules from `veil-evm-sdk` at `d972b5d36d2d8f40ea5707543d2bc6ce7f1712f8`, excluding its browser prover. The native executable is generated by `prover/scripts/build.sh`. Its adjacent checksum detects a corrupt local copy. Rebuild from reviewed source before distributing binaries.
