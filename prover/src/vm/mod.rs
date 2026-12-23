//! Milestone 5+: the EVM AIR, PROOF2-style — many small components ("families"), one per
//! opcode group or chip, wired together only through LogUp lookups on a single bus relation.
//!
//! Design (see HANDOFF.md §"EVM AIR"):
//! * Every executed instruction is one row in its family. A row *consumes* the VM state
//!   tuple `STATE(ctx, code, pc, sp, clk, rd_ctx, rd_off, rd_len)` and *produces* the next one
//!   (clk + 1). The chain starts at the `Entry` row and ends at the top frame's RETURN; since
//!   clk strictly increases along every produced/consumed pair, no detached cycle can balance.
//! * The instruction itself is looked up in the public bytecode table `CODE(code, pc, op, imm)`.
//! * Stack and memory are read/write memories with timestamps (offline memory checking):
//!   an access consumes `(addr, old, t_old)` and produces `(addr, new, t)` with
//!   `t = 4*clk + k`, and `t - t_old - 1 ∈ [0, 2^24)` (range-checked). Init/final tables
//!   produce `(addr, init, 0)` and consume the final value once per address of a public layout.
//! * Arithmetic is delegated to chips through `CHIP(op, arity, a, b, c, r)` lookups.
//!
//! Every family is written once, generically over `Expr`, and used three ways: as the AIR
//! (stwo `EvalAtRow`), to compute LogUp columns and table multiplicities on concrete rows,
//! and as a self-check of the witness (which the soundness tests bypass).
pub mod dishonest;
pub mod fam;
pub mod attest;
pub mod fam6;
pub mod keccak;
pub mod prove;
pub mod seg;
pub mod virt;
pub mod wit;

use num_traits::{One, Zero};
use std::ops::{Add, Mul, Neg, Sub};
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval, RelationEntry, relation};

pub type F = BaseField;
pub type SF = SecureField;

/// rustc's FxHash: a fast non-cryptographic hasher for the prover's internal maps (small integer
/// keys produced by our own execution, no adversarial input). Only speed depends on it: no output
/// depends on a map's iteration order (std's hash seeds are random per run and the proofs are
/// deterministic).
#[derive(Default, Clone, Copy)]
pub struct FxHasher(u64);
impl FxHasher {
    #[inline]
    fn add(&mut self, w: u64) {
        self.0 = (self.0.rotate_left(5) ^ w).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
}
impl std::hash::Hasher for FxHasher {
    /// murmur3's fmix64 avalanche: hashbrown takes the bucket from the LOW bits, which the
    /// multiply-based state alone mixes poorly (similar tuples would collide).
    #[inline]
    fn finish(&self) -> u64 {
        let mut x = self.0;
        x ^= x >> 33;
        x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
        x ^= x >> 33;
        x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        x ^ (x >> 33)
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            self.add(u64::from_le_bytes(c.try_into().unwrap()));
        }
        let r = chunks.remainder();
        if !r.is_empty() {
            let mut b = [0u8; 8];
            b[..r.len()].copy_from_slice(r);
            self.add(u64::from_le_bytes(b));
        }
    }
    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add(i as u64)
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add(i as u64)
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add(i)
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(i as u64)
    }
}
pub type FxHashMap<K, V> = std::collections::HashMap<K, V, std::hash::BuildHasherDefault<FxHasher>>;

/// Longest tuple: KST = tag, clk, block, round, 100 state limbs = 104 (M15 keccak sponge).
pub const BUS_LEN: usize = 104;
relation!(Bus, 104);

pub mod tag {
    pub const STATE: u32 = 1;
    pub const STACK: u32 = 2;
    pub const MEM: u32 = 3;
    pub const CODE: u32 = 4;
    pub const RC16: u32 = 5;
    pub const RB2: u32 = 6; // two bytes
    pub const AND8: u32 = 7;
    pub const FRAME: u32 = 8;
    pub const RET: u32 = 9;
    pub const CHIP: u32 = 10;
    pub const SUSPEND: u32 = 11;
    pub const COPY: u32 = 12;
    pub const ACCT: u32 = 13;
    pub const STORE: u32 = 14;
    pub const CODEBYTE: u32 = 15;
    pub const OUT: u32 = 16;
    pub const OUTBASE: u32 = 17;
    /// keccak sponge state (clk of the KECCAK256, block, round, 100 limbs) — M15
    pub const KST: u32 = 21;
    /// one lane of the sponge state before absorbing: (clk, block, lane, 4 limbs, is lane 16)
    pub const KSL: u32 = 22;
    /// a KECCAK256 call: (clk, ctx, offset, size)
    pub const KCALL: u32 = 23;
    /// public round-constant table (round, 7 bits)
    pub const KRC: u32 = 24;
    /// one lane after absorbing its 8 message bytes: (clk, block, lane, 4 limbs)
    pub const KXL: u32 = 25;
    /// M16 public code-hash table: (code id, keccak(code) limbs, code size)
    pub const CODEHASH: u32 = 26;
    /// M16 storage-id ownership: (sid) — the public table `sids` provides each at most once
    pub const SIDOWN: u32 = 27;
    /// M16 storage root of the account owning sid: (sid, root limbs)
    pub const SROOT: u32 = 28;
}

pub trait Expr:
    Clone + Zero + One + Add<Output = Self> + Sub<Output = Self> + Mul<Output = Self> + Neg<Output = Self> + From<F>
{
}
impl<T> Expr for T where
    T: Clone + Zero + One + Add<Output = T> + Sub<Output = T> + Mul<Output = T> + Neg<Output = T> + From<F>
{
}

pub const P: u32 = (1 << 31) - 1;
pub fn f(x: u64) -> F {
    F::from_u32_unchecked((x % P as u64) as u32)
}
/// Field constant from a signed integer.
pub fn k<T: Expr>(x: i64) -> T {
    let v = x.rem_euclid(P as i64) as u32;
    T::from(F::from_u32_unchecked(v))
}

/// Where a family's constraints and lookups go.
pub trait Sink<T: Expr> {
    fn constrain(&mut self, e: T);
    /// `mult` > 0: the row uses the tuple; < 0: the row provides it. `t[0]` = tag.
    fn lookup(&mut self, mult: T, t: Vec<T>);
    /// A public parameter of the statement (block env, entry frame, code ids). In the AIR it is
    /// the constant `v`; in the PROOF2 verifier circuit it is a public-input variable, so one
    /// verifier circuit serves every proof (`src/p2`).
    fn param(&mut self, _name: &str, v: F) -> T {
        T::from(v)
    }
}

/// One AIR component. `eval` sees the row's main columns `m` and preprocessed columns `pp`.
pub trait Family: Clone + Send + Sync + 'static {
    fn name(&self) -> String;
    fn n_cols(&self) -> usize;
    fn pp(&self) -> Vec<String> {
        vec![]
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], pp: &[T], s: &mut S);
}

#[derive(Clone)]
pub struct Comp<Fm: Family> {
    pub fam: Fm,
    pub log: u32,
    pub rel: Bus,
}

struct ESink<'a, E: EvalAtRow> {
    e: E,
    rel: &'a Bus,
}
impl<E: EvalAtRow> Sink<E::F> for ESink<'_, E> {
    fn constrain(&mut self, x: E::F) {
        self.e.add_constraint(x);
    }
    fn lookup(&mut self, mult: E::F, t: Vec<E::F>) {
        self.e.add_to_relation(RelationEntry::new(self.rel, E::EF::from(mult), &t));
    }
}

impl<Fm: Family> FrameworkEval for Comp<Fm> {
    fn log_size(&self) -> u32 {
        self.log
    }
    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log + 1
    }
    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let pp: Vec<E::F> = self
            .fam
            .pp()
            .into_iter()
            .map(|id| eval.get_preprocessed_column(PreProcessedColumnId { id }))
            .collect();
        let m: Vec<E::F> = (0..self.fam.n_cols()).map(|_| eval.next_trace_mask()).collect();
        let mut s = ESink { e: eval, rel: &self.rel };
        self.fam.eval(&m, &pp, &mut s);
        let mut eval = s.e;
        // lookups batched in pairs: one interaction column (4 base columns) per two lookups;
        // constraint degree 3 (≤ the log+1 composition bound).
        eval.finalize_logup_in_pairs();
        eval
    }
}
pub type Component<Fm> = FrameworkComponent<Comp<Fm>>;

/// Concrete evaluation of one row: constraint values and lookups (mult, tuple).
pub struct CSink {
    pub bad: Vec<usize>,
    pub n_constraints: usize,
    pub lookups: Vec<(F, Vec<F>)>,
}
impl Sink<F> for CSink {
    fn constrain(&mut self, e: F) {
        if !e.is_zero() {
            self.bad.push(self.n_constraints);
        }
        self.n_constraints += 1;
    }
    fn lookup(&mut self, mult: F, t: Vec<F>) {
        self.lookups.push((mult, t));
    }
}

pub fn eval_row<Fm: Family>(fam: &Fm, m: &[F], pp: &[F]) -> CSink {
    let mut s = CSink { bad: vec![], n_constraints: 0, lookups: vec![] };
    fam.eval(m, pp, &mut s);
    s
}

// ───────────── shared building blocks ─────────────

/// Column allocator.
#[derive(Default, Clone)]
pub struct Alloc(pub usize);
impl Alloc {
    pub fn one(&mut self) -> usize {
        self.0 += 1;
        self.0 - 1
    }
    pub fn n<const N: usize>(&mut self) -> [usize; N] {
        std::array::from_fn(|_| self.one())
    }
}

pub fn col<T: Expr>(m: &[T], i: usize) -> T {
    m[i].clone()
}
pub fn word<T: Expr>(m: &[T], w: &[usize; 16]) -> Vec<T> {
    w.iter().map(|&i| m[i].clone()).collect()
}
pub fn sum<T: Expr>(v: impl IntoIterator<Item = T>) -> T {
    v.into_iter().fold(T::zero(), |a, b| a + b)
}
/// Word from 32 big-endian byte expressions: limb j = 256*B[30-2j] + B[31-2j].
pub fn word_from_bytes<T: Expr>(b: &[T]) -> Vec<T> {
    (0..16).map(|j| b[30 - 2 * j].clone() * k::<T>(256) + b[31 - 2 * j].clone()).collect()
}

/// The VM state prefix shared by instruction families.
/// `nf` (M14) is the next free frame id: frames are numbered 0 (top), 1, 2, ... in call order,
/// so memory regions / stack contexts do not reveal execution timing (they used to be the clk
/// of the call).
#[derive(Clone, Copy)]
pub struct StateCols {
    pub en: usize,
    pub ctx: usize,
    pub code: usize,
    pub pc: usize,
    pub sp: usize,
    pub clk: usize,
    pub rdc: usize,
    pub rdo: usize,
    pub rdl: usize,
    pub nf: usize,
}
impl StateCols {
    pub fn new(a: &mut Alloc) -> Self {
        let [en, ctx, code, pc, sp, clk, rdc, rdo, rdl, nf] = a.n();
        StateCols { en, ctx, code, pc, sp, clk, rdc, rdo, rdl, nf }
    }
    pub fn get<T: Expr>(&self, m: &[T]) -> [T; 9] {
        [self.en, self.ctx, self.code, self.pc, self.sp, self.clk, self.rdc, self.rdo, self.rdl].map(|i| m[i].clone())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn state_tuple<T: Expr>(ctx: T, code: T, pc: T, sp: T, clk: T, rdc: T, rdo: T, rdl: T, nf: T) -> Vec<T> {
    vec![k(tag::STATE as i64), ctx, code, pc, sp, clk, rdc, rdo, rdl, nf]
}

/// Consume the current state; produce the next with pc' = pc + dpc (or `npc`), sp' = sp + dsp, clk+1.
pub fn step<T: Expr, S: Sink<T>>(s: &mut S, m: &[T], c: &StateCols, npc: T, dsp: i64) {
    let [en, ctx, code, pc, sp, clk, rdc, rdo, rdl] = c.get(m);
    let nf = m[c.nf].clone();
    s.lookup(en.clone(), state_tuple(ctx.clone(), code.clone(), pc, sp.clone(), clk.clone(), rdc.clone(), rdo.clone(), rdl.clone(), nf.clone()));
    s.lookup(-en.clone(), state_tuple(ctx, code, npc, sp + k(dsp), clk + T::one(), rdc, rdo, rdl, nf));
}

/// Look up the instruction at (code, pc). Every instruction family calls this once, so it also
/// makes the row's enable boolean: with en = −1 a row would run its STATE / stack / memory
/// tuples backwards, and a cancelling pair (en = 1, en = −1) at one state could replace a memory
/// tuple by a forged one (M16 audit fix).
pub fn code_lookup<T: Expr, S: Sink<T>>(s: &mut S, m: &[T], c: &StateCols, op: T, imm: Vec<T>) {
    let en = m[c.en].clone();
    s.constrain(en.clone() * (en - T::one()));
    let mut t = vec![k(tag::CODE as i64), m[c.code].clone(), m[c.pc].clone(), op];
    t.extend(imm);
    while t.len() < 4 + 16 {
        t.push(T::zero());
    }
    s.lookup(m[c.en].clone(), t);
}

/// Timestamp witness of one memory access.
#[derive(Clone, Copy)]
pub struct Acc {
    pub told: usize,
    pub dlo: usize,
    pub dhi: usize,
}
impl Acc {
    pub fn new(a: &mut Alloc) -> Self {
        let [told, dlo, dhi] = a.n();
        Acc { told, dlo, dhi }
    }
}

/// One access to a timestamped memory (tag STACK or MEM): consume (key.., old, t_old), produce
/// (key.., new, t). `mult` is the row's enable expression (0 or 1).
#[allow(clippy::too_many_arguments)]
pub fn access<T: Expr, S: Sink<T>>(
    s: &mut S,
    m: &[T],
    mult: T,
    tg: u32,
    key: Vec<T>,
    old: Vec<T>,
    new: Vec<T>,
    t: T,
    a: &Acc,
) {
    let told = m[a.told].clone();
    let mut c = vec![k(tg as i64)];
    c.extend(key.clone());
    c.extend(old);
    c.push(told.clone());
    s.lookup(mult.clone(), c);
    let mut p = vec![k(tg as i64)];
    p.extend(key);
    p.extend(new);
    p.push(t.clone());
    s.lookup(-mult.clone(), p);
    // t - t_old - 1 = dlo + 2^16 dhi, dlo < 2^16, dhi < 2^13 (d < 2^29); with every t < 2^28
    // (verifier bounds the total row count, MAX_ROWS) this gives t_old < t.
    s.constrain(mult.clone() * (t - told - T::one() - m[a.dlo].clone() - m[a.dhi].clone() * k(65536)));
    rc16(s, mult.clone(), m[a.dlo].clone());
    rc16(s, mult, m[a.dhi].clone() * k(8));
}

pub fn rc16<T: Expr, S: Sink<T>>(s: &mut S, mult: T, v: T) {
    s.lookup(mult, vec![k(tag::RC16 as i64), v]);
}
/// Two bytes in one lookup.
pub fn rb2<T: Expr, S: Sink<T>>(s: &mut S, mult: T, x: T, y: T) {
    s.lookup(mult, vec![k(tag::RB2 as i64), x, y]);
}

pub fn chip_tuple<T: Expr>(op: T, arity: T, a: Vec<T>, b: Vec<T>, c: Vec<T>, r: Vec<T>) -> Vec<T> {
    let mut t = vec![k(tag::CHIP as i64), op, arity];
    for w in [a, b, c, r] {
        assert_eq!(w.len(), 16);
        t.extend(w);
    }
    t
}
pub fn zero_word<T: Expr>() -> Vec<T> {
    vec![T::zero(); 16]
}
pub fn small_word<T: Expr>(lo: T, hi: T) -> Vec<T> {
    let mut v = zero_word::<T>();
    v[0] = lo;
    v[1] = hi;
    v
}
pub fn sf_zero() -> SF {
    SF::zero()
}
