# Low-memory stwo for the proof2-evm prover

Two patches on exactly the stwo revision this repo pins,
`starkware-libs/proving @ e0035ffc8e08da270b8cb4a71f3708af70c2c775`, applied in this order by
`scripts/setup-low-memory-stwo.sh` (→ `deps/proving-lowmem-e0035ffc`, which `Cargo.toml`'s `[patch]`
section builds against):

| patch | what | result |
|---|---|---|
| `proving-v2.patch` | the [provably.fast](https://stwo.provably.fast/) memory frontier (third party) | M19: every derive under 4 GB (3.72–3.86 GB, was 12.10–12.68 GB) |
| `proof2-evm-m20.patch` | this repo's additions (3 files, below) | M20, with `src/p2k_lean.rs`: every derive under 3 GB (2.35–2.46 GB) |

Both change how memory is scheduled and freed, never what is computed: the proofs are byte-identical
(all 18 exported proofs re-made byte for byte after each step; HANDOFF.md §4 M19, M20;
`results/all18_prove_evm_lowmem.txt`, `results/all18_prove_evm_m20.txt`).
`patched-tree.sha256` is the exact content of every file the two patches touch; the setup script
checks it.

## `proving-v2.patch` — provenance

| | |
|---|---|
| file | `vendor/low-memory-prover/proving-v2.patch` of [starknet-innovation/snip-36-prover-backend](https://github.com/starknet-innovation/snip-36-prover-backend) (`main` @ `cf28b2be9b936a6243ea91967ef45a6671fd406a`; the file was last changed in `020fee3a73`, PR #153) |
| SHA-256 | `88132044b4a11cd3369d193d568eaf97d80cd9556b81e1c9445a6fa0d32359d4` (the hash its own `SAFETY-REVIEW-V2-2026-11-12.md` records for the reviewed patch) |
| applies to | `starkware-libs/proving` @ `e0035ffc…` only (36 files, +5,419 / −715 lines: stwo prover backend, PCS, Merkle, FFT, FRI quotients, memory pool; constraint-framework prover kernels; `circuit_prover`; `circuits` (`FinalizedContext::into_values`); `privacy_prove`, unused here) |
| license | Apache-2.0, as stwo / `starkware-libs/proving` and the snip-36 repo (`LICENSE-APACHE-2.0` here) |

What it changes (from the patch and its README):

- **Striped commitments + reconstruction**: a column's low-degree extension (2^blowup independent
  FFTs, one per subdomain) is committed one stripe at a time; the column keeps only stripe 0 (the
  size of its coefficients) and the other stripes are regrown where they are read (composition,
  DEEP quotients, decommitment). No column's full extension is ever resident.
- **Sparse Merkle layers** (`MerkleOpsLifted::build_layers_sparse` / `leaf_hashes_at`): the lowest
  layers are not stored; a decommitment recomputes the few hashes it reads (implemented by the
  patch for Blake2s, by `src/p2k_fast.rs` for this repo's Keccak hasher).
- **Sourced columns** (`TraceSource`, `CommitmentTreeProver::new_with_sources`): a column can store
  nothing and be regrown from a source where it is read (unused by the patch's own callers; this
  repo uses it for the outer proof's preprocessed tree since M20).
- Pooled interpolation, bounded-lifetime buffers, lazy preprocessing, the circuit's values owned by
  the proof and released after the base trace (`prove_circuit_with_precompute_owned`, mirrored in
  `src/p2k.rs`).

## `proof2-evm-m20.patch` — this repo's additions (SHA-256 `edea288c…7e81de`, in the setup script)

1. `circuit_common`: `PreProcessedTrace::from_columns` (additive constructor). `src/p2k_lean.rs` hands
   the generated `blake_g_gate` witness code one row chunk of its preprocessed columns at a time.
2. `stwo` `BaseColumnPool::take_or_alloc`: a fresh buffer has exactly the size asked for. The patch
   above reserved room for the next size "only reserved, its pages are not touched", but
   `BaseColumn::zeros` writes every element (`vec![PackedBaseField::zeroed(); n]`; and Rust's
   `alloc_zeroed` memsets 64-byte-aligned blocks), so the room was resident. Measured: 16 fresh 2^21
   buffers after a 2^23 request held 269 MB instead of 134 MB.
3. `stwo` PCS prover: at most `COLUMNS_IN_FLIGHT` = 16 columns at once in the three column-parallel
   passes over a tree (striped commitment, coefficients → stripe 0, striped decommitment). Each
   column holds stripe-sized temporaries while it is processed, and the FFTs inside it steal the
   other columns' tasks, so one parallel pass over all columns kept dozens in flight
   (≈ 0.4–0.65 GB on the outer proof). Each column's result does not depend on the batching.

## Setup

```bash
scripts/setup-low-memory-stwo.sh      # -> deps/proving-lowmem-e0035ffc (gitignored); Cargo.toml [patch] uses it
```

The script fetches exactly `e0035ffc` from `starkware-libs/proving`, checks both patches' SHA-256,
applies them and checks `patched-tree.sha256`. A tree made by its M19 version (only the first
patch) is upgraded in place. `git -C deps/proving-lowmem-e0035ffc diff` shows both patches.

## Caveat

`proving-v2.patch` is about 7,000 lines of prover code written for the provably.fast competition
(several contributors and agents), with unsafe SIMD / FFT code; reviewed by its authors' own
(agent-led) safety review, not by a third party. `proof2-evm-m20.patch` is ~80 changed lines,
reviewed only by its author. Byte-identical proofs show both prove the same thing on the inputs
tested; they do not review what else the code does. The prover's input holds private witness data.
