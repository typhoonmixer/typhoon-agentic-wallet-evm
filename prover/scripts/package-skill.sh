#!/usr/bin/env bash
# Package a single native build. Keep local wallet state and dependency trees out.
set -euo pipefail
cd "$(dirname "$0")/../.."
skill=typhoon-agentic-wallet-evm
platform=$(node -p 'process.platform + "-" + process.arch')
binary="$skill/bin/typhoon-evm-prover-$platform"
archive="$skill-$platform.tar.gz"
test -x "$binary"
echo "$(cat "$binary.sha256")  $binary" | sha256sum --check
cmp prover/target/release/typhoon-evm-prover "$binary"
"$binary" --help >/dev/null
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf "$archive" \
  "$skill/SKILL.md" "$skill/agents/openai.yaml" "$skill/bnb-testnet.json" "$skill"/package{,-lock}.json \
  "$skill"/scripts/*.mjs "$skill"/test/*.test.mjs "$skill"/vendor/veil/*.js \
  "$binary" "$binary.sha256"
sha256sum "$archive" > "$archive.sha256"
sha256sum --check "$archive.sha256"
