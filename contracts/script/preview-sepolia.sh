#!/usr/bin/env bash
# Read-only simulation. No private key, broadcast flag or pool mutation.
set -euo pipefail
cd "$(dirname "$0")/.."
base=../deployments/sepolia-i
export VEIL_POOL="$(jq -er .pool "$base/deployment.json")"
export VEIL_CHAIN_ID="$(jq -er .chain_id "$base/deployment.json")"
export VEIL_VERIFIER="$(jq -er .snip36_verifier "$base/deployment.json")"
export VEIL_PROGRAM="$(jq -er .program_hash "$base/program.json")"
export VEIL_OS_CONFIG="$(jq -er .os_config_hash "$base/program.json")"
export TYPHOON_PROGRAM="$(jq -er .program_hash "$base/typhoon-preview.json")"
forge build --offline --silent
runtime="$(jq -er .deployedBytecode.object out/TyphoonVault.sol/TyphoonVault.json)"
test "$(cast keccak "$runtime")" = "$(jq -er '.universe[-1].code_hash' "$base/typhoon-preview.json")" || {
  echo 'Vault runtime changed. Recompute the Typhoon program first.' >&2
  exit 1
}
forge script script/Deploy.s.sol:Deploy --rpc-url "${TYPHOON_EVM_RPC_URL:-https://ethereum-sepolia-rpc.publicnode.com}" --non-interactive
