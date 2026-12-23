#!/bin/bash
# Makes deps/proving-lowmem-e0035ffc, the patched stwo that Cargo.toml's [patch] section builds
# against: starkware-libs/proving @ e0035ffc (the revision this repo pins)
#   + vendor/low-memory-prover/proving-v2.patch     third-party low-memory port (HANDOFF.md §4 M19)
#   + vendor/low-memory-prover/proof2-evm-m20.patch this repo's additions on top (HANDOFF.md §4 M20)
# Both change how memory is scheduled and freed, not what is proven: the proofs are byte-identical.
# vendor/low-memory-prover/patched-tree.sha256 is the exact content of every file they touch.
#   scripts/setup-low-memory-stwo.sh
# An existing tree made by the M19 version of this script (only the first patch) is upgraded.
set -euo pipefail
cd "$(dirname "$0")/.."
REV=e0035ffc8e08da270b8cb4a71f3708af70c2c775
PATCH=vendor/low-memory-prover/proving-v2.patch
SHA=88132044b4a11cd3369d193d568eaf97d80cd9556b81e1c9445a6fa0d32359d4
PATCH2=vendor/low-memory-prover/proof2-evm-m20.patch
SHA2=edea288cd382dbd6258820e50408b971fc37e71636fdb63d0000e6993e7e81de
SUMS="$PWD/vendor/low-memory-prover/patched-tree.sha256"
DEST=deps/proving-lowmem-e0035ffc

echo "$SHA  $PATCH" | sha256sum -c --quiet || { echo "error: $PATCH is not the reviewed patch (SHA-256 $SHA)"; exit 1; }
echo "$SHA2  $PATCH2" | sha256sum -c --quiet || { echo "error: $PATCH2 is not this repo's M20 patch (SHA-256 $SHA2)"; exit 1; }
tree_ok() { (cd "$DEST" && sha256sum -c --quiet "$SUMS" >/dev/null 2>&1); }
if [ -e "$DEST" ]; then
  if [ "$(git -C "$DEST" rev-parse HEAD 2>/dev/null)" != "$REV" ]; then
    echo "error: $DEST exists but is not a checkout of $REV; move it away and re-run"
    exit 1
  fi
  if tree_ok; then
    echo "$DEST: already $REV + $(basename "$PATCH") + $(basename "$PATCH2")"
    exit 0
  fi
  if git -C "$DEST" apply --reverse --check "$PWD/$PATCH" 2>/dev/null && git -C "$DEST" apply --check "$PWD/$PATCH2" 2>/dev/null; then
    git -C "$DEST" apply "$PWD/$PATCH2"
    echo "$DEST: upgraded with $(basename "$PATCH2")"
  else
    echo "error: $DEST exists but is not exactly $REV + $PATCH (+ $PATCH2); move it away and re-run"
    exit 1
  fi
else
  mkdir -p deps
  git init --quiet "$DEST"
  git -C "$DEST" fetch --quiet --depth 1 https://github.com/starkware-libs/proving "$REV"
  git -C "$DEST" checkout --quiet --detach FETCH_HEAD
  [ "$(git -C "$DEST" rev-parse HEAD)" = "$REV" ] || { echo "error: fetched commit is not $REV"; exit 1; }
  git -C "$DEST" apply "$PWD/$PATCH"
  git -C "$DEST" apply "$PWD/$PATCH2"
fi
tree_ok || { echo "error: $DEST does not match $SUMS after patching"; exit 1; }
echo "$DEST: $REV + $(basename "$PATCH") + $(basename "$PATCH2") ($(git -C "$DEST" diff --shortstat))"
