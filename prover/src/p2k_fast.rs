//! Fast Keccak-256 plumbing for the EVM outer proof (`p2k`): the same proof bytes, at the cost of
//! the Blake2s outer proof instead of 3-10x more.
//!
//! The EVM verifies the KECCAK outer proof (`solidity/src/verifier`): Blake2s has no precompile and
//! verifying the Blake2s proof would cost 67-98M gas, over the 16,777,216 per-transaction cap
//! (EIP-7825). stwo @ e0035ffc ships placeholder SIMD-backend code for Keccak (its own comments
//! say so), which made the Keccak outer proof take 41-144 s / 17.5 GB against 6-9 s / 12.6 GB:
//!   - `GrindOps<Keccak256Channel> for SimdBackend`: one thread, nonce 0, 1, 2, ..., the prefix
//!     hash recomputed per attempt; the 26-bit FRI PoW needs 2^26 attempts on average;
//!   - `MerkleOpsLifted<Keccak256MerkleHasher> for SimdBackend`: copies every column to a CPU
//!     vector, then hashes the leaves on one thread with a full Keccak state (~350 B) per leaf.
//! Those impls belong to stwo's types and cannot be replaced from here (orphan rule), so this
//! module defines local twins — [`FastKeccakChannel`], [`FastKeccakHasher`],
//! [`FastKeccakMerkleChannel`] — that delegate every byte to stwo's Keccak channel / hasher, and
//! gives them:
//!   - [`grind_keccak`]: the SAME nonce as stwo's sequential loop (the smallest valid one), found
//!     in parallel over consecutive chunks;
//!   - [`lifted_leaves`]: stwo's lifted leaves (`CpuBackend::build_leaves`), each leaf hashed in one
//!     pass over its values, in parallel, reading the SIMD columns in place;
//!   - `build_layers_sparse` / `leaf_hashes_at` (the low-memory stack's Merkle API): the leaves and
//!     the 4 layers above them are never stored, only recomputed where a decommitment reads them.
//! So the proof is byte-identical to stwo's Keccak path (checked: unit tests below against stwo's
//! own code, and the 18 exported proofs re-made bit for bit); the native verifier
//! (`p2k::verify_outer_keccak_parts`, stwo's `Keccak256MerkleChannel`) and the Solidity verifier
//! are unchanged.
use keccak::simd::{f1600x4, u64x4};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use stwo::core::channel::{Channel, Keccak256Channel, MerkleChannel};
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::{FriLayerProof, FriLayerProofAux, FriProof, FriProofAux};
use stwo::core::pcs::quotients::{CommitmentSchemeProof, CommitmentSchemeProofAux};
use stwo::core::pcs::TreeVec;
use stwo::core::proof::{ExtendedStarkProof, StarkProof};
use stwo::core::proof_of_work::GrindOps;
use stwo::core::vcs::keccak256_hash::{Keccak256Hash, Keccak256Hasher};
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::core::vcs_lifted::verifier::{MerkleDecommitmentLifted, MerkleDecommitmentLiftedAux};
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::BackendForChannel;
use stwo::prover::vcs_lifted::ops::MerkleOpsLifted;

/// stwo's `Keccak256Channel`, every call delegated (same transcript bytes); a local type so that
/// its grinding can be [`grind_keccak`].
#[derive(Default, Clone, Debug)]
pub struct FastKeccakChannel(pub Keccak256Channel);

impl Channel for FastKeccakChannel {
    const BYTES_PER_HASH: usize = Keccak256Channel::BYTES_PER_HASH;
    fn verify_pow_nonce(&self, n_bits: u32, nonce: u64) -> bool {
        self.0.verify_pow_nonce(n_bits, nonce)
    }
    fn mix_u32s(&mut self, data: &[u32]) {
        self.0.mix_u32s(data)
    }
    fn mix_felts(&mut self, felts: &[SecureField]) {
        self.0.mix_felts(felts)
    }
    fn mix_u64(&mut self, value: u64) {
        self.0.mix_u64(value)
    }
    fn draw_secure_felt(&mut self) -> SecureField {
        self.0.draw_secure_felt()
    }
    fn draw_secure_felts(&mut self, n_felts: usize) -> Vec<SecureField> {
        self.0.draw_secure_felts(n_felts)
    }
    fn draw_u32s(&mut self) -> Vec<u32> {
        self.0.draw_u32s()
    }
}

/// stwo's Keccak Merkle hasher, every call delegated (same node and leaf hashes); a local type so
/// that its leaf building can be [`lifted_leaves`].
#[derive(Default, Clone, Debug)]
pub struct FastKeccakHasher(Keccak256Hasher);

impl MerkleHasherLifted for FastKeccakHasher {
    type Hash = Keccak256Hash;
    fn hash_children(children_hashes: (Keccak256Hash, Keccak256Hash)) -> Keccak256Hash {
        <Keccak256MerkleHasher as MerkleHasherLifted>::hash_children(children_hashes)
    }
    fn update_leaf(&mut self, column_values: &[BaseField]) {
        <Keccak256MerkleHasher as MerkleHasherLifted>::update_leaf(&mut self.0, column_values)
    }
    fn finalize(self) -> Keccak256Hash {
        <Keccak256MerkleHasher as MerkleHasherLifted>::finalize(self.0)
    }
}

/// As stwo does for `Keccak256Hasher`: proof types derive serde with the hasher as a type
/// parameter; only `Hash` values are ever serialized.
impl Serialize for FastKeccakHasher {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        serializer.serialize_struct("FastKeccakHasher", 0)?.end()
    }
}
impl<'de> Deserialize<'de> for FastKeccakHasher {
    fn deserialize<D: serde::Deserializer<'de>>(_deserializer: D) -> Result<Self, D::Error> {
        Ok(Self::default())
    }
}

/// stwo's `Keccak256MerkleChannel` with the local channel / hasher.
#[derive(Default)]
pub struct FastKeccakMerkleChannel;

impl MerkleChannel for FastKeccakMerkleChannel {
    type C = FastKeccakChannel;
    type H = FastKeccakHasher;
    fn mix_root(channel: &mut FastKeccakChannel, root: Keccak256Hash) {
        <Keccak256MerkleChannel as MerkleChannel>::mix_root(&mut channel.0, root)
    }
}

impl BackendForChannel<FastKeccakMerkleChannel> for SimdBackend {}

impl GrindOps<FastKeccakChannel> for SimdBackend {
    fn grind(channel: &FastKeccakChannel, pow_bits: u32) -> u64 {
        grind_keccak(&channel.0, pow_bits)
    }
}

/// Nonces per work unit of [`grind_keccak`].
const GRIND_CHUNK: u64 = 1 << 16;

/// The smallest `nonce >= 0` with `channel.verify_pow_nonce(pow_bits, nonce)`, i.e. exactly what
/// stwo's sequential Keccak grinder returns, searched by all threads.
///
/// `verify_pow_nonce` = leading zeros of `H(H(POW_PREFIX_BE || 0^12 || digest || pow_bits_BE) ||
/// nonce_BE)` (first 16 bytes, big-endian) >= `pow_bits`; the inner hash is computed once here.
/// Work units are the consecutive chunks `[k * GRIND_CHUNK, (k + 1) * GRIND_CHUNK)`, handed out in
/// increasing `k`; a chunk is always scanned to its first solution or its end, and a worker stops
/// only before a chunk at or above the lowest chunk with a solution. So every chunk below the
/// first solution's chunk is fully scanned and the minimum over the workers' results is the
/// smallest solution overall.
pub fn grind_keccak(channel: &Keccak256Channel, pow_bits: u32) -> u64 {
    assert!(pow_bits <= 128, "the PoW check reads 128 bits");
    let mut h = Keccak256Hasher::new();
    h.update(&Keccak256Channel::POW_PREFIX.to_be_bytes());
    h.update(&[0_u8; 12]);
    h.update(&channel.digest().0);
    h.update(&pow_bits.to_be_bytes());
    let prefixed = lanes4(&h.finalize());
    // H(prefixed || nonce_BE): one 40-byte block. Lanes 0-3 = prefixed, lane 4 = the nonce's
    // big-endian bytes read little-endian, then the padding (0x01 at byte 40, 0x80 at byte 135).
    // The first 16 output bytes read big-endian are (lane0.swap_bytes(), lane1.swap_bytes()).
    // Four consecutive nonces per permutation call, checked in increasing order.
    let mut base = [u64x4::splat(0); 25];
    for k in 0..4 {
        base[k] = u64x4::splat(prefixed[k]);
    }
    base[5] = u64x4::splat(0x01);
    base[16] = u64x4::splat(0x80 << 56);
    let first_valid = |start: u64| -> Option<u64> {
        (start..start + GRIND_CHUNK).step_by(4).find_map(|n| {
            let mut st = base;
            st[4] = u64x4::from_array(std::array::from_fn(|t| (n + t as u64).swap_bytes()));
            f1600x4(&mut st);
            let (hi, lo) = (st[0].to_array(), st[1].to_array());
            (0..4).find_map(|t| {
                let (h, l) = (hi[t].swap_bytes(), lo[t].swap_bytes());
                let zeros = if h != 0 { h.leading_zeros() } else { 64 + l.leading_zeros() };
                (zeros >= pow_bits).then_some(n + t as u64)
            })
        })
    };
    let n_workers = rayon::current_num_threads().max(1) as u64;
    let next_chunk = AtomicU64::new(n_workers);
    let first_solution_chunk = AtomicU64::new(u64::MAX);
    let nonce = (0..n_workers)
        .into_par_iter()
        .filter_map(|worker| {
            let mut chunk = worker;
            loop {
                if chunk >= first_solution_chunk.load(Relaxed) {
                    return None;
                }
                if let Some(n) = first_valid(chunk * GRIND_CHUNK) {
                    first_solution_chunk.fetch_min(chunk, Relaxed);
                    return Some(n);
                }
                chunk = next_chunk.fetch_add(1, Relaxed);
            }
        })
        .min()
        .expect("Keccak grind: no nonce found");
    debug_assert!(channel.verify_pow_nonce(pow_bits, nonce));
    nonce
}

impl MerkleOpsLifted<FastKeccakHasher> for SimdBackend {
    fn build_leaves(columns: &[&BaseColumn], lifting_log_size: u32) -> Vec<Keccak256Hash> {
        let cols: Vec<&[BaseField]> = columns.iter().map(|c| c.as_slice()).collect();
        lifted_leaves(&cols, lifting_log_size)
    }

    fn build_next_layer(prev_layer: &Vec<Keccak256Hash>) -> Vec<Keccak256Hash> {
        // as stwo's CpuBackend::build_next_layer: node i = hash_children(prev[2i], prev[2i + 1])
        let n = 1_usize << (prev_layer.len().ilog2() - 1);
        if n < 4 {
            return (0..n).map(|i| keccak_node(&prev_layer[2 * i], &prev_layer[2 * i + 1])).collect();
        }
        let mut out = vec![Keccak256Hash::default(); n];
        out.par_chunks_mut(4).enumerate().for_each(|(g, dst)| dst.copy_from_slice(&nodes4(&prev_layer[8 * g..8 * g + 8])));
        out
    }

    /// The low-memory Merkle commitment (as the low-memory stack does for Blake2s,
    /// `blake2s_lifted.rs`): the leaves and the inner layers below [`OMITTED_LEVELS`] are never
    /// stored. Each node of layer [`OMITTED_LEVELS`] is computed from its 2^OMITTED_LEVELS leaves in
    /// a stack buffer ([`lifted_tile_roots`]); a decommitment recomputes the few omitted hashes it
    /// reads ([`Self::leaf_hashes_at`], or the striped decommitment from the regrown rows). Every
    /// stored layer is identical to the one `build_layers` builds, so the root and the proof are.
    fn build_layers_sparse(columns: &[&BaseColumn], lifting_log_size: u32) -> Vec<Vec<Keccak256Hash>> {
        if columns.is_empty() || lifting_log_size < OMITTED_LEVELS + 2 {
            return <Self as MerkleOpsLifted<FastKeccakHasher>>::build_layers(columns, lifting_log_size);
        }
        let cols: Vec<&[BaseField]> = columns.iter().map(|c| c.as_slice()).collect();
        let mut layers: Vec<Vec<Keccak256Hash>> = (0..OMITTED_LEVELS).map(|_| Vec::new()).collect();
        layers.push(lifted_tile_roots(&cols, lifting_log_size));
        for _ in OMITTED_LEVELS..lifting_log_size {
            let next = <Self as MerkleOpsLifted<FastKeccakHasher>>::build_next_layer(layers.last().unwrap());
            layers.push(next);
        }
        layers
    }

    /// The leaves at `positions` of the tree `build_leaves` builds, each hashed on its own (no
    /// full leaf layer).
    fn leaf_hashes_at(columns: &[&BaseColumn], lifting_log_size: u32, positions: &[usize]) -> Vec<Keccak256Hash> {
        let cols: Vec<&[BaseField]> = columns.iter().map(|c| c.as_slice()).collect();
        lifted_leaves_at(&cols, lifting_log_size, positions)
    }
}

/// Lowest Merkle levels (the leaves and the next 4 layers) that [`build_layers_sparse`] does not
/// store: as stwo's low-memory Blake2s path (`FUSED_LEVELS`). A tree of 2^23 leaves keeps 2^18 +
/// 2^17 + ... hashes (≈ 16 MB) instead of ≈ 2^24 (≈ 0.54 GB); a decommitment rehashes, per
/// query, the 2^5 leaves of its block.
///
/// [`build_layers_sparse`]: MerkleOpsLifted::build_layers_sparse
const OMITTED_LEVELS: u32 = 5;

/// `keccak256(left || right)` of 4 consecutive pairs `prev[2t], prev[2t + 1]` (t = 0..4), one
/// 4-way permutation: the 4 parents of `prev[..8]`.
#[inline]
fn nodes4(prev: &[Keccak256Hash]) -> [Keccak256Hash; 4] {
    let mut st = [u64x4::splat(0); 25];
    let (l, r): ([[u64; 4]; 4], [[u64; 4]; 4]) = (std::array::from_fn(|t| lanes4(&prev[2 * t])), std::array::from_fn(|t| lanes4(&prev[2 * t + 1])));
    for k in 0..4 {
        st[k] = u64x4::from_array(std::array::from_fn(|t| l[t][k]));
        st[4 + k] = u64x4::from_array(std::array::from_fn(|t| r[t][k]));
    }
    st[8] = u64x4::splat(0x01);
    st[16] = u64x4::splat(0x80 << 56);
    f1600x4(&mut st);
    digests4(&st)
}

/// stwo's lifted Merkle leaves for the Keccak hasher (`CpuBackend::build_leaves`), without its
/// vector of per-leaf Keccak states and without copying the columns.
///
/// stwo's algorithm (columns sorted by increasing size, values absorbed big-endian, 4 bytes each):
/// start with 2 empty states; for each group of equal-size columns of log size `s`, lift the
/// states to `2^s` by `new[i] = old[((i >> (s - s_old + 1)) << 1) + (i & 1)]` and absorb
/// `col[i]` into state `i`; finally lift to `2^lifting_log_size` the same way and finalize. The
/// lift maps compose, so leaf `i` is the hash of, for every column `c` of log size `s_c` in order,
/// `c[((i >> (lifting_log_size - s_c + 1)) << 1) + (i & 1)]` — computed here leaf by leaf.
pub fn lifted_leaves(columns: &[&[BaseField]], lifting_log_size: u32) -> Vec<Keccak256Hash> {
    if columns.is_empty() {
        return vec![Keccak256Hasher::new().finalize()];
    }
    let logs = lift_shifts(columns, lifting_log_size);
    let n = 1_usize << lifting_log_size;
    if n < 4 {
        return (0..n)
            .map(|i| {
                let mut sponge = U32Sponge::new();
                for (c, &shift) in columns.iter().zip(&logs) {
                    sponge.absorb(c[((i >> shift) << 1) + (i & 1)].0);
                }
                sponge.finish()
            })
            .collect();
    }
    // four consecutive leaves per permutation call
    let mut out = vec![Keccak256Hash::default(); n];
    out.par_chunks_mut(4).enumerate().for_each(|(g, dst)| {
        let mut sponge = U32Sponge4::new();
        for (c, &shift) in columns.iter().zip(&logs) {
            sponge.absorb(std::array::from_fn(|t| {
                let i = 4 * g + t;
                c[((i >> shift) << 1) + (i & 1)].0
            }));
        }
        dst.copy_from_slice(&sponge.finish());
    });
    out
}

/// For each column (sorted by increasing size, lengths powers of two, >= 2, <= the lifting size)
/// the shift of [`lifted_leaves`]: leaf `i` reads `c[((i >> shift) << 1) + (i & 1)]`.
fn lift_shifts(columns: &[&[BaseField]], lifting_log_size: u32) -> Vec<u32> {
    assert!(columns[0].len() >= 2, "A column must be of length >= 2.");
    let mut logs = Vec::with_capacity(columns.len());
    let mut prev_log = 0;
    for c in columns {
        assert!(c.len().is_power_of_two(), "column length must be a power of two");
        let s = c.len().ilog2();
        assert!(prev_log <= s, "columns must be sorted by increasing size");
        assert!(s <= lifting_log_size, "column larger than the lifting size");
        prev_log = s;
        logs.push(lifting_log_size - s + 1);
    }
    logs
}

/// Layer [`OMITTED_LEVELS`] of the lifted Merkle tree over `columns` (the leaves of
/// [`lifted_leaves`], then `build_next_layer` OMITTED_LEVELS times), computed tile by tile: the
/// 2^OMITTED_LEVELS leaves under each node are hashed (4 per permutation, as `lifted_leaves`) and
/// reduced to it in a stack buffer, so neither the leaves nor the layers below are stored.
/// Needs `columns` non-empty and `lifting_log_size >= OMITTED_LEVELS + 2`.
fn lifted_tile_roots(columns: &[&[BaseField]], lifting_log_size: u32) -> Vec<Keccak256Hash> {
    const TILE: usize = 1 << OMITTED_LEVELS;
    assert!(!columns.is_empty() && lifting_log_size >= OMITTED_LEVELS + 2);
    let shifts = lift_shifts(columns, lifting_log_size);
    let mut out = vec![Keccak256Hash::default(); 1 << (lifting_log_size - OMITTED_LEVELS)];
    out.par_iter_mut().enumerate().for_each(|(tile, dst)| {
        let mut buf = [Keccak256Hash::default(); TILE];
        for (q, quad) in buf.chunks_exact_mut(4).enumerate() {
            let first = tile * TILE + 4 * q;
            let mut sponge = U32Sponge4::new();
            for (c, &shift) in columns.iter().zip(&shifts) {
                sponge.absorb(std::array::from_fn(|t| {
                    let i = first + t;
                    c[((i >> shift) << 1) + (i & 1)].0
                }));
            }
            quad.copy_from_slice(&sponge.finish());
        }
        // node k of the next level = hash_children(buf[2k], buf[2k + 1]); written over the
        // consumed prefix (k + 4 <= 2k for k >= 4; nodes4 reads before it writes for k = 0)
        let mut n = TILE;
        while n > 1 {
            n /= 2;
            if n >= 4 {
                for k in (0..n).step_by(4) {
                    let parents = nodes4(&buf[2 * k..2 * k + 8]);
                    buf[k..k + 4].copy_from_slice(&parents);
                }
            } else {
                for k in 0..n {
                    buf[k] = keccak_node(&buf[2 * k], &buf[2 * k + 1]);
                }
            }
        }
        *dst = buf[0];
    });
    out
}

/// The leaves of [`lifted_leaves`] at `positions` (any order, repeats allowed), each hashed on its
/// own.
pub fn lifted_leaves_at(columns: &[&[BaseField]], lifting_log_size: u32, positions: &[usize]) -> Vec<Keccak256Hash> {
    if columns.is_empty() {
        // the tree of no columns: one leaf, the hash of nothing
        let h = Keccak256Hasher::new().finalize();
        return positions.iter().map(|_| h).collect();
    }
    let shifts = lift_shifts(columns, lifting_log_size);
    positions
        .par_iter()
        .map(|&i| {
            assert!(i < 1 << lifting_log_size, "leaf position {i} out of range");
            let mut sponge = U32Sponge::new();
            for (c, &shift) in columns.iter().zip(&shifts) {
                sponge.absorb(c[((i >> shift) << 1) + (i & 1)].0);
            }
            sponge.finish()
        })
        .collect()
}

/// The digests of 4 Keccak-256 states side by side.
#[inline]
fn digests4(st: &[u64x4; 25]) -> [Keccak256Hash; 4] {
    let l: [[u64; 4]; 4] = std::array::from_fn(|k| st[k].to_array());
    std::array::from_fn(|t| {
        let mut out = [0_u8; 32];
        for k in 0..4 {
            out[8 * k..8 * k + 8].copy_from_slice(&l[k][t].to_le_bytes());
        }
        Keccak256Hash(out)
    })
}

/// [`U32Sponge`] for 4 messages of the same length at once (one AVX2 register per lane).
pub struct U32Sponge4 {
    st: [u64x4; 25],
    pos: usize,
}

impl Default for U32Sponge4 {
    fn default() -> Self {
        Self::new()
    }
}

impl U32Sponge4 {
    #[inline]
    pub fn new() -> Self {
        Self { st: [u64x4::splat(0); 25], pos: 0 }
    }

    #[inline]
    pub fn absorb(&mut self, v: [u32; 4]) {
        let x = u64x4::from_array(v.map(|w| w.swap_bytes() as u64));
        self.st[self.pos >> 1] ^= if self.pos & 1 == 1 { x << u64x4::splat(32) } else { x };
        self.pos += 1;
        if self.pos == 34 {
            f1600x4(&mut self.st);
            self.pos = 0;
        }
    }

    #[inline]
    pub fn finish(mut self) -> [Keccak256Hash; 4] {
        let byte = 4 * self.pos;
        self.st[byte / 8] ^= u64x4::splat(0x01 << (8 * (byte % 8)));
        self.st[16] ^= u64x4::splat(0x80 << 56);
        f1600x4(&mut self.st);
        digests4(&self.st)
    }
}

/// The 32 bytes of a hash as 4 little-endian Keccak lanes.
#[inline]
fn lanes4(h: &Keccak256Hash) -> [u64; 4] {
    std::array::from_fn(|k| u64::from_le_bytes(h.0[8 * k..8 * k + 8].try_into().unwrap()))
}

/// The digest of a Keccak-256 state: its first 32 bytes.
#[inline]
fn digest_of(st: &[u64; 25]) -> Keccak256Hash {
    let mut out = [0_u8; 32];
    for k in 0..4 {
        out[8 * k..8 * k + 8].copy_from_slice(&st[k].to_le_bytes());
    }
    Keccak256Hash(out)
}

/// `keccak256(left || right)` (stwo's Keccak node hash): one 64-byte block, one permutation.
#[inline]
pub fn keccak_node(left: &Keccak256Hash, right: &Keccak256Hash) -> Keccak256Hash {
    let mut st = [0_u64; 25];
    st[..4].copy_from_slice(&lanes4(left));
    st[4..8].copy_from_slice(&lanes4(right));
    st[8] = 0x01;
    st[16] = 0x80 << 56;
    keccak::f1600(&mut st);
    digest_of(&st)
}

/// Keccak-256 (Ethereum's: padding 0x01 ... 0x80, rate 136 bytes) of the big-endian bytes of a
/// sequence of u32 values (stwo's Keccak leaf encoding), absorbed straight into the lanes: value
/// `k` of a block is the half-lane `k / 2` (low half for even `k`), its big-endian bytes read
/// little-endian, i.e. `v.swap_bytes()`; 34 values fill a block.
pub struct U32Sponge {
    st: [u64; 25],
    pos: usize,
}

impl Default for U32Sponge {
    fn default() -> Self {
        Self::new()
    }
}

impl U32Sponge {
    #[inline]
    pub fn new() -> Self {
        Self { st: [0; 25], pos: 0 }
    }

    #[inline]
    pub fn absorb(&mut self, v: u32) {
        self.st[self.pos >> 1] ^= (v.swap_bytes() as u64) << ((self.pos & 1) * 32);
        self.pos += 1;
        if self.pos == 34 {
            keccak::f1600(&mut self.st);
            self.pos = 0;
        }
    }

    /// Pads (0x01 at the next byte, 0x80 at byte 135 of the block; a full last block gets a new
    /// padding block) and squeezes the 32-byte digest.
    #[inline]
    pub fn finish(mut self) -> Keccak256Hash {
        let byte = 4 * self.pos;
        self.st[byte / 8] ^= 0x01 << (8 * (byte % 8));
        self.st[16] ^= 0x80 << 56;
        keccak::f1600(&mut self.st);
        digest_of(&self.st)
    }
}

fn std_decommitment(d: MerkleDecommitmentLifted<FastKeccakHasher>) -> MerkleDecommitmentLifted<Keccak256MerkleHasher> {
    MerkleDecommitmentLifted { hash_witness: d.hash_witness }
}

fn std_decommitment_aux(a: MerkleDecommitmentLiftedAux<FastKeccakHasher>) -> MerkleDecommitmentLiftedAux<Keccak256MerkleHasher> {
    MerkleDecommitmentLiftedAux { all_node_values: a.all_node_values }
}

fn std_layer(l: FriLayerProof<FastKeccakHasher>) -> FriLayerProof<Keccak256MerkleHasher> {
    let FriLayerProof { fri_witness, decommitment, commitment } = l;
    FriLayerProof { fri_witness, decommitment: std_decommitment(decommitment), commitment }
}

fn std_layer_aux(a: FriLayerProofAux<FastKeccakHasher>) -> FriLayerProofAux<Keccak256MerkleHasher> {
    let FriLayerProofAux { all_values, decommitment } = a;
    FriLayerProofAux { all_values, decommitment: std_decommitment_aux(decommitment) }
}

/// The proof under stwo's own Keccak hasher type. Both hashers have `Hash = Keccak256Hash` and the
/// same bytes, so this only re-types the containers (every field moved, none dropped: the
/// destructuring patterns name them all, so a new stwo field fails to compile here).
pub fn to_stwo_keccak(p: ExtendedStarkProof<FastKeccakHasher>) -> ExtendedStarkProof<Keccak256MerkleHasher> {
    let ExtendedStarkProof { proof: StarkProof(proof), aux } = p;
    let CommitmentSchemeProof { config, commitments, oods_proof_of_work, sampled_values, decommitments, queried_values, fri_proof } = proof;
    let FriProof { first_layer, inner_layers, last_layer_poly, proof_of_work } = fri_proof;
    let proof = StarkProof(CommitmentSchemeProof {
        config,
        commitments,
        oods_proof_of_work,
        sampled_values,
        decommitments: TreeVec(decommitments.0.into_iter().map(std_decommitment).collect()),
        queried_values,
        fri_proof: FriProof {
            first_layer: std_layer(first_layer),
            inner_layers: inner_layers.into_iter().map(std_layer).collect(),
            last_layer_poly,
            proof_of_work,
        },
    });
    let CommitmentSchemeProofAux { unsorted_query_locations, trace_decommitment, fri } = aux;
    let FriProofAux { first_layer, inner_layers } = fri;
    let aux = CommitmentSchemeProofAux {
        unsorted_query_locations,
        trace_decommitment: TreeVec(trace_decommitment.0.into_iter().map(std_decommitment_aux).collect()),
        fri: FriProofAux { first_layer: std_layer_aux(first_layer), inner_layers: inner_layers.into_iter().map(std_layer_aux).collect() },
    };
    ExtendedStarkProof { proof, aux }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stwo::core::fields::m31::M31;
    use stwo::prover::backend::CpuBackend;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            // splitmix64
            self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
            z ^ (z >> 31)
        }
        fn m31(&mut self) -> BaseField {
            M31::from_u32_unchecked((self.next() % ((1 << 31) - 1)) as u32)
        }
    }

    #[test]
    fn grind_returns_stwos_sequential_nonce() {
        let mut rng = Rng(7);
        for round in 0..24 {
            let mut ch = Keccak256Channel::default();
            ch.mix_u32s(&[rng.next() as u32, rng.next() as u32, round]);
            for bits in [0, 1, 3, 8, 12, 15] {
                let stwo_nonce = <SimdBackend as GrindOps<Keccak256Channel>>::grind(&ch, bits);
                assert_eq!(grind_keccak(&ch, bits), stwo_nonce, "round {round}, {bits} bits");
                let fast = <SimdBackend as GrindOps<FastKeccakChannel>>::grind(&FastKeccakChannel(ch.clone()), bits);
                assert_eq!(fast, stwo_nonce);
            }
        }
    }

    #[test]
    fn grind_finds_a_solution_beyond_the_first_chunks() {
        // 20 bits: the smallest solution is ~2^20 on average, i.e. past the first worker chunks
        let mut ch = Keccak256Channel::default();
        ch.mix_u32s(&[0xdead_beef]);
        let n = grind_keccak(&ch, 20);
        assert!(ch.verify_pow_nonce(20, n));
        // smallest: no smaller nonce verifies (checked in parallel)
        assert!((0..n).into_par_iter().all(|m| !ch.verify_pow_nonce(20, m)));
    }

    fn check_leaves(sizes: &[u32], lifting: u32, rng: &mut Rng) {
        let cols: Vec<Vec<BaseField>> = sizes.iter().map(|&s| (0..1 << s).map(|_| rng.m31()).collect()).collect();
        let cpu_refs: Vec<&Vec<BaseField>> = cols.iter().collect();
        let expected = <CpuBackend as MerkleOpsLifted<Keccak256MerkleHasher>>::build_leaves(&cpu_refs, lifting);
        let simd: Vec<BaseColumn> = cols.iter().map(|c| c.iter().copied().collect()).collect();
        let simd_refs: Vec<&BaseColumn> = simd.iter().collect();
        let got = <SimdBackend as MerkleOpsLifted<FastKeccakHasher>>::build_leaves(&simd_refs, lifting);
        assert_eq!(got, expected, "sizes {sizes:?}, lifting {lifting}");
        let stwo_simd = <SimdBackend as MerkleOpsLifted<Keccak256MerkleHasher>>::build_leaves(&simd_refs, lifting);
        assert_eq!(got, stwo_simd);
        // the next layers too
        let (mut a, mut b) = (got, stwo_simd);
        while a.len() > 1 {
            a = <SimdBackend as MerkleOpsLifted<FastKeccakHasher>>::build_next_layer(&a);
            b = <SimdBackend as MerkleOpsLifted<Keccak256MerkleHasher>>::build_next_layer(&b);
            assert_eq!(a, b);
        }
    }

    #[test]
    fn leaves_equal_stwos_lifted_keccak_leaves() {
        let mut rng = Rng(11);
        check_leaves(&[], 0, &mut rng);
        check_leaves(&[1], 1, &mut rng);
        check_leaves(&[1], 5, &mut rng);
        check_leaves(&[4], 4, &mut rng);
        check_leaves(&[4, 4, 4], 7, &mut rng);
        check_leaves(&[1, 2, 3, 4, 5, 6, 7, 8], 8, &mut rng);
        check_leaves(&[1, 2, 3, 4, 5, 6, 7, 8], 10, &mut rng);
        check_leaves(&[3, 3, 5, 5, 5, 9, 9, 10], 12, &mut rng);
        // more than 16 columns per size group (stwo absorbs groups in chunks of 16) and more than
        // 34 columns per leaf (one Keccak block)
        let many: Vec<u32> = [vec![6; 20], vec![7; 37], vec![9; 3], vec![11; 40]].concat();
        check_leaves(&many, 11, &mut rng);
        check_leaves(&many, 13, &mut rng);
        // the shape of the outer circuit's trees: many columns, several sizes, lifted by 1-2
        let shape: Vec<u32> = [vec![12; 9], vec![13; 30], vec![14; 75]].concat();
        check_leaves(&shape, 16, &mut rng);
        // exactly one and two full Keccak blocks per leaf (34 / 68 values: the padding goes in a
        // block of its own), and one value either side
        for n in [33, 34, 35, 67, 68, 69] {
            check_leaves(&vec![8; n], 9, &mut rng);
        }
    }

    /// The sparse commitment keeps exactly `build_layers`' layers from OMITTED_LEVELS up (same
    /// root); `leaf_hashes_at` recomputes the omitted leaves exactly; and through stwo's lifted
    /// Merkle prover the sparse Keccak tree has the same root and decommitment (queried values,
    /// hash witness) as stwo's own Keccak hasher, which stores every layer.
    fn check_sparse(sizes: &[u32], lifting: u32, rng: &mut Rng) {
        use stwo::prover::vcs_lifted::prover::MerkleProverLifted;
        let cols: Vec<BaseColumn> = sizes.iter().map(|&s| (0..1 << s).map(|_| rng.m31()).collect()).collect();
        let refs: Vec<&BaseColumn> = cols.iter().collect();
        let full = <SimdBackend as MerkleOpsLifted<FastKeccakHasher>>::build_layers(&refs, lifting);
        let sparse = <SimdBackend as MerkleOpsLifted<FastKeccakHasher>>::build_layers_sparse(&refs, lifting);
        assert_eq!(sparse.len(), full.len());
        let omitted = sparse.iter().take_while(|l| l.is_empty()).count();
        assert_eq!(omitted, if !sizes.is_empty() && lifting >= OMITTED_LEVELS + 2 { OMITTED_LEVELS as usize } else { 0 }, "sizes {sizes:?}, lifting {lifting}");
        for (level, (s, f)) in sparse.iter().zip(&full).enumerate().skip(omitted) {
            assert_eq!(s, f, "sizes {sizes:?}, lifting {lifting}, level {level}");
        }
        let positions: Vec<usize> = (0..50).map(|_| rng.next() as usize % full[0].len()).collect();
        let at = <SimdBackend as MerkleOpsLifted<FastKeccakHasher>>::leaf_hashes_at(&refs, lifting, &positions);
        assert_eq!(at, positions.iter().map(|&p| full[0][p]).collect::<Vec<_>>(), "sizes {sizes:?}, lifting {lifting}");
        if sizes.is_empty() {
            return;
        }
        let queries: Vec<usize> = (0..35).map(|_| rng.next() as usize % (1 << lifting)).collect();
        let ours = MerkleProverLifted::<SimdBackend, FastKeccakHasher>::commit(refs.clone(), lifting, 0);
        let stwos = MerkleProverLifted::<SimdBackend, Keccak256MerkleHasher>::commit(refs.clone(), lifting, 0);
        assert_eq!(ours.root(), stwos.root(), "sizes {sizes:?}, lifting {lifting}");
        let (qa, da) = ours.decommit(&queries, refs.clone());
        let (qb, db) = stwos.decommit(&queries, refs.clone());
        assert_eq!(qa, qb);
        assert_eq!(da.decommitment.hash_witness, db.decommitment.hash_witness, "sizes {sizes:?}, lifting {lifting}");
    }

    /// The packed-leaf trees of FRI (4 coordinate columns, 4 rows per leaf), likewise.
    fn check_sparse_packed(log_size: u32, extra_lift: u32, rng: &mut Rng) {
        use stwo::core::fields::qm31::SECURE_EXTENSION_DEGREE;
        use stwo::core::vcs_lifted::verifier::PACKED_LEAF_SIZE;
        use stwo::prover::vcs_lifted::prover::MerkleProverLifted;
        let cols: Vec<BaseColumn> = (0..SECURE_EXTENSION_DEGREE).map(|_| (0..1 << log_size).map(|_| rng.m31()).collect()).collect();
        let refs: Vec<&BaseColumn> = cols.iter().collect();
        let lifting = log_size - PACKED_LEAF_SIZE.ilog2() + extra_lift;
        let queries: Vec<usize> = (0..35).map(|_| rng.next() as usize % (1 << lifting)).collect();
        let ours = MerkleProverLifted::<SimdBackend, FastKeccakHasher>::commit(refs.clone(), lifting, 2);
        let stwos = MerkleProverLifted::<SimdBackend, Keccak256MerkleHasher>::commit(refs.clone(), lifting, 2);
        assert_eq!(ours.root(), stwos.root(), "packed, log size {log_size}, lifting {lifting}");
        let omitted = ours.layers.iter().filter(|l| l.is_empty()).count();
        assert_eq!(omitted, if lifting >= OMITTED_LEVELS + 2 { OMITTED_LEVELS as usize } else { 0 }, "packed, lifting {lifting}");
        let (_, da) = ours.decommit_packed(&queries, refs.clone());
        let (_, db) = stwos.decommit_packed(&queries, refs.clone());
        assert_eq!(da.decommitment.hash_witness, db.decommitment.hash_witness, "packed, log size {log_size}, lifting {lifting}");
    }

    #[test]
    fn sparse_layers_equal_stwos_full_keccak_tree() {
        let mut rng = Rng(19);
        check_sparse(&[], 0, &mut rng);
        check_sparse(&[1], 1, &mut rng);
        check_sparse(&[4], 4, &mut rng);
        check_sparse(&[6], 6, &mut rng); // below OMITTED_LEVELS + 2: every layer stored
        check_sparse(&[7], 7, &mut rng); // the smallest sparse tree
        check_sparse(&[4, 4, 4], 9, &mut rng); // lifted by 5
        check_sparse(&[1, 2, 3, 4, 5, 6, 7, 8], 10, &mut rng);
        let many: Vec<u32> = [vec![6; 20], vec![7; 37], vec![9; 3], vec![11; 40]].concat();
        check_sparse(&many, 11, &mut rng);
        // the shape of the outer circuit's trees: many columns, several sizes, lifted by 1-2
        let shape: Vec<u32> = [vec![12; 9], vec![13; 30], vec![14; 75]].concat();
        check_sparse(&shape, 16, &mut rng);
        for (log_size, extra) in [(4, 0), (9, 0), (10, 0), (12, 1), (14, 0)] {
            check_sparse_packed(log_size, extra, &mut rng);
        }
    }

    #[test]
    fn sponge_and_node_equal_sha3_keccak256() {
        let mut rng = Rng(3);
        for n in 0..300 {
            let vals: Vec<u32> = (0..n).map(|_| rng.next() as u32).collect();
            let mut sponge = U32Sponge::new();
            let mut bytes = vec![];
            for &v in &vals {
                sponge.absorb(v);
                bytes.extend_from_slice(&v.to_be_bytes());
            }
            assert_eq!(sponge.finish(), Keccak256Hasher::hash(&bytes), "{n} values");
            // the 4-way sponge: 4 different messages of n values each
            let msgs: [Vec<u32>; 4] = std::array::from_fn(|_| (0..n).map(|_| rng.next() as u32).collect());
            let mut s4 = U32Sponge4::new();
            for k in 0..n {
                s4.absorb(std::array::from_fn(|t| msgs[t][k]));
            }
            let want: [Keccak256Hash; 4] = std::array::from_fn(|t| Keccak256Hasher::hash(&msgs[t].iter().flat_map(|v| v.to_be_bytes()).collect::<Vec<u8>>()));
            assert_eq!(s4.finish(), want, "{n} values x4");
        }
        for _ in 0..1000 {
            let a = Keccak256Hash(std::array::from_fn(|_| rng.next() as u8));
            let b = Keccak256Hash(std::array::from_fn(|_| rng.next() as u8));
            assert_eq!(keccak_node(&a, &b), Keccak256Hasher::concat_and_hash(&a, &b));
        }
    }
}
