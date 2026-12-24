#!/usr/bin/env bash
# Builds the prover from source (target/release/typhoon-evm-prover), which a source checkout of the
# skill runs when no published build is pinned for its OS (scripts/native.mjs).
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/setup-low-memory-stwo.sh
cargo build --release --locked --bins
