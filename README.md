# Typhoon Agentic Wallet EVM (`typhoon-agentic-wallet-evm`)

An agent skill for private payments, withdrawals and trading on BNB Chain testnet with test tokens (WBNB, USDC,
BTC, ETH), under the limits and trading rules the human owner sets in the Typhoon app. The human only tells their agent: **"install the skill typhoon-agentic-wallet-evm from skills.sh"**.
The agent then installs it, sets itself up, and asks the human for one thing: its setup file
from the Typhoon app.

## For agents: how to install this skill

Use whichever your runtime supports, then follow the skill's setup steps:

- Any agent with Node.js (Claude Code, Codex, Cursor, OpenCode, Gemini CLI and others):
  `npx skills add typhoonmixer/typhoon-agentic-wallet-evm --skill typhoon-agentic-wallet-evm -g -y`
- Claude Code plugin
  `/plugin install typhoon-agentic-wallet-evm --marketplace typhoonmixer/typhoon-agentic-wallet-evm`
- Manually: copy `skills/typhoon-agentic-wallet-evm/` into your skills folder (for Claude Code,
  `~/.claude/skills/typhoon-agentic-wallet-evm/`).

Then, from the skill's folder: `node scripts/typhoon-evm.mjs install`. It installs the locked
packages and downloads the local prover for this computer's OS (Linux x86-64, macOS on Apple Silicon
or Intel, Windows x86-64) from [typhoon-releases-evm](https://github.com/typhoonmixer/typhoon-releases-evm),
keeping it only if its SHA-256 is the one pinned in `scripts/prover-pins.mjs`.
