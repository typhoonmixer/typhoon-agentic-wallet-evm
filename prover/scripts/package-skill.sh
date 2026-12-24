#!/usr/bin/env bash
# Packages the skill without any prover binary, as the Starknet skill is: its `install` downloads
# the build for its OS from typhoonmixer/typhoon-releases-evm (scripts/prover-pins.mjs) and keeps it only
# if its SHA-256 is the pinned one. Keep local wallet state and dependency trees out.
set -euo pipefail
cd "$(dirname "$0")/../.."
skill=typhoon-agentic-wallet-evm
archive="$skill.tar.gz"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -czf "$archive" \
  "$skill/SKILL.md" "$skill/agents/openai.yaml" "$skill/bnb-testnet.json" "$skill"/package{,-lock}.json \
  "$skill"/scripts/*.mjs "$skill"/test/*.test.mjs "$skill"/vendor/veil/*.js
sha256sum "$archive" > "$archive.sha256"
sha256sum --check "$archive.sha256"
