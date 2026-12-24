#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bash scripts/setup-low-memory-stwo.sh
cargo build --release --locked --bins
platform=$(node -p 'process.platform + "-" + process.arch')
dir=../typhoon-agentic-wallet-evm/bin
mkdir -p "$dir"
dest="$dir/typhoon-evm-prover-$platform"
install -m 755 target/release/typhoon-evm-prover "$dest"
node --input-type=module -e 'import {createHash} from "node:crypto"; import {readFileSync} from "node:fs"; console.log(createHash("sha256").update(readFileSync(process.argv[1])).digest("hex"))' "$dest" > "$dest.sha256"
