//! M12 — PROOF2 recursion and zero knowledge for the EVM AIR.
//!
//! Exactly PROOF2's privacy architecture, with the EVM AIR in place of the Cairo AIR:
//!
//! 1. **Inner proof** (`prove_inner`): the EVM AIR (`crate::vm`) proven with stwo using PROOF2's
//!    transcript (channel salt, FRI params, preprocessed root, public claim, main trace,
//!    interaction proof of work, LogUp claimed sums, interaction trace) and PROOF2's inner
//!    parameters (blowup 2^3, 23 queries, PoW 27, fold step 4, fixed trace size 2^20). It is
//!    never published: it contains the private witness (calldata = the derive's private inputs).
//! 2. **Verifier circuit** (`build_circuit`): PROOF2's in-circuit STARK verifier
//!    (`circuits_stark_verifier::verify`) checks the inner proof. Our 43 AIR families are
//!    evaluated in the circuit by compiling the same `Family::eval` (expression trees, `Ex`)
//!    into circuit gates, in stwo's order — no constraint is written twice.
//!    [`EvmStatement`] fixes what is public: the statement parameters (entry frame, block
//!    env, code ids), the payload (`OUT` words of the public LogUp sum), the sizes of the public
//!    tables and the inner preprocessed root (which commits to the public code / account /
//!    storage tables). Their Blake2s digest is the circuit's only public output.
//! 3. **ZK + outer proof**: PROOF2's ZK blinding (`add_zk_blinding`, one unit per revealed query
//!    value), then the outer proof of the filled circuit (blowup 2^2, 35 queries, PoW 26, fold
//!    step 4) with Keccak commitments — the form the EVM verifies: `crate::p2k`
//!    (`prove_outer_keccak`, `verify_outer_keccak`), `examples/prove_evm.rs`. (The Blake2s outer
//!    proof was removed on 2026-11-26: no chain accepts it — the EVM cannot afford its 4,700
//!    Blake2s hashes per check.)
use crate::vm::prove::{fam_list, interaction, preprocessed, public_sum, to_eval, virtual_code_check, Traces};
use crate::vm::wit::{self, PubIn, Wit};
use crate::vm::{tag, Bus, Sink, F, SF};
use circuit_common::finalize::add_zk_blinding;
use circuit_common::N_RESERVED;
use circuit_prover::prover::BaseColumnPool;
use circuits::blake::{blake2s_u32s, m31_to_u32, HashValue};
use circuits::context::{Context, FinalizedContext, TraceContext, Var};
use circuits::ivalue::{IValue, NoValue};
use circuits::ops::{mul, sub, Guess};
use circuits::simd::Simd;
use circuits::wrappers::{M31Wrapper, U32Wrapper};
use circuits_stark_verifier::constraint_eval::{CircuitEval, ComponentDataTrait, CompositionConstraintAccumulator, RelationUse};
use circuits_stark_verifier::logup::logup_use_term;
use circuits_stark_verifier::order_hash_map::OrderedHashMap;
use circuits_stark_verifier::proof::{empty_proof, ProofConfig};
use circuits_stark_verifier::proof_from_stark_proof::proof_from_stark_proof;
use circuits_stark_verifier::statement::Statement;
use indexmap::IndexMap;
use num_traits::{One, Zero};
use rayon::prelude::*;
use std::collections::HashMap;
use std::ops::{Add, Mul, Neg, Sub};
use std::rc::Rc;
use stwo::core::channel::{Blake2sChannel, Channel};
use stwo::core::fields::m31::M31;
use stwo::core::fields::qm31::QM31;
use stwo::core::fri::{FriConfig, FriParams};
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::ExtendedStarkProof;
use stwo::core::proof_of_work::GrindOps;
use stwo::core::utils::MaybeOwned;
use stwo::core::vcs::blake2_hash::Blake2sHash;
use stwo::core::vcs_lifted::blake2_merkle::{Blake2sMerkleChannel, Blake2sMerkleHasher};
use stwo::core::verifier::verify_ex;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::poly::circle::PolyOps;
use stwo::prover::poly::twiddles::TwiddleTree;
use stwo::prover::{prove_ex, CommitmentSchemeProver, CommitmentTreeProver, ComponentProver};
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::TraceLocationAllocator;

// ───────────────────────────── parameters ─────────────────────────────

/// Fixed inner trace size (every component <= 2^20 rows; with 43 components the total row count
/// stays below `vm::prove::MAX_ROWS` = 2^26, which the memory-checking argument needs).
pub const INNER_LOG_TRACE: u32 = 20;
/// LogUp soundness: PROOF2's value for the Cairo AIR.
pub const INTERACTION_POW_BITS: u32 = 24;
/// Public payload capacity (32-byte return words) of one statement.
pub const MAX_OUT_WORDS: usize = 128;
/// PROOF2: revealed values besides the query answers (2 OODS samples + margin).
pub const NON_QUERY_INFO_LEAK: usize = 10;

/// Inner proof parameters = PROOF2's Cairo parameters (`privacy_common::consts::CAIRO_FRI_CONFIG`):
/// 23 queries × 3 bits + 27 bits of PoW = 96 bits.
pub const fn inner_fri() -> FriParams {
    FriParams { pow_bits: 27, log_blowup_factor: 3, log_last_layer_degree_bound: 0, n_queries: 23, fold_step: 4 }
}
pub const fn inner_pcs() -> PcsConfig {
    PcsConfig::from_fri_config(FriConfig { params: inner_fri(), trace_log_size: INNER_LOG_TRACE })
}
/// Outer (circuit) proof parameters = PROOF2's `CIRCUIT_FRI_CONFIG`: 35 × 2 + 26 = 96 bits.
pub const fn circuit_fri() -> FriParams {
    FriParams { pow_bits: 26, log_blowup_factor: 2, log_last_layer_degree_bound: 0, n_queries: 35, fold_step: 4 }
}
pub fn circuit_pcs(trace_log_size: u32) -> PcsConfig {
    PcsConfig::from_fri_config(FriConfig { params: circuit_fri(), trace_log_size })
}

// ───────────────────────────── expression trees ─────────────────────────────

/// A family's constraint / lookup expression, recorded by evaluating `Family::eval` over `Ex`.
#[derive(Debug)]
pub enum Node {
    Col(usize),
    Pp(usize),
    Param(String),
    Const(F),
    Add(Ex, Ex),
    Sub(Ex, Ex),
    Mul(Ex, Ex),
    Neg(Ex),
}
#[derive(Clone, Debug)]
pub struct Ex(pub Rc<Node>);
impl Ex {
    pub fn col(i: usize) -> Ex {
        Ex(Rc::new(Node::Col(i)))
    }
    pub fn pp(i: usize) -> Ex {
        Ex(Rc::new(Node::Pp(i)))
    }
    fn c(v: F) -> Ex {
        Ex(Rc::new(Node::Const(v)))
    }
    fn konst(&self) -> Option<F> {
        if let Node::Const(v) = &*self.0 { Some(*v) } else { None }
    }
}
impl From<F> for Ex {
    fn from(v: F) -> Ex {
        Ex::c(v)
    }
}
impl Zero for Ex {
    fn zero() -> Ex {
        Ex::c(F::zero())
    }
    fn is_zero(&self) -> bool {
        self.konst().is_some_and(|v| v.is_zero())
    }
}
impl One for Ex {
    fn one() -> Ex {
        Ex::c(F::one())
    }
}
impl Add for Ex {
    type Output = Ex;
    fn add(self, o: Ex) -> Ex {
        match (self.konst(), o.konst()) {
            (Some(a), Some(b)) => Ex::c(a + b),
            (Some(a), _) if a.is_zero() => o,
            (_, Some(b)) if b.is_zero() => self,
            _ => Ex(Rc::new(Node::Add(self, o))),
        }
    }
}
impl Sub for Ex {
    type Output = Ex;
    fn sub(self, o: Ex) -> Ex {
        match (self.konst(), o.konst()) {
            (Some(a), Some(b)) => Ex::c(a - b),
            (_, Some(b)) if b.is_zero() => self,
            _ => Ex(Rc::new(Node::Sub(self, o))),
        }
    }
}
impl Mul for Ex {
    type Output = Ex;
    fn mul(self, o: Ex) -> Ex {
        match (self.konst(), o.konst()) {
            (Some(a), Some(b)) => Ex::c(a * b),
            (Some(a), _) if a.is_zero() => Ex::c(F::zero()),
            (_, Some(b)) if b.is_zero() => Ex::c(F::zero()),
            (Some(a), _) if a.is_one() => o,
            (_, Some(b)) if b.is_one() => self,
            _ => Ex(Rc::new(Node::Mul(self, o))),
        }
    }
}
impl Neg for Ex {
    type Output = Ex;
    fn neg(self) -> Ex {
        match self.konst() {
            Some(a) => Ex::c(-a),
            None => Ex(Rc::new(Node::Neg(self))),
        }
    }
}

/// Records constraints and lookups in evaluation order (the order stwo accumulates them).
#[derive(Default)]
pub struct AstSink {
    pub constraints: Vec<Ex>,
    pub lookups: Vec<(Ex, Vec<Ex>)>,
}
impl Sink<Ex> for AstSink {
    fn constrain(&mut self, e: Ex) {
        self.constraints.push(e);
    }
    fn lookup(&mut self, mult: Ex, t: Vec<Ex>) {
        self.lookups.push((mult, t));
    }
    fn param(&mut self, name: &str, _v: F) -> Ex {
        Ex(Rc::new(Node::Param(name.to_string())))
    }
}

struct Compiler<'a> {
    cols: &'a [Var],
    pps: &'a [Var],
    params: &'a HashMap<String, Var>,
    memo: HashMap<usize, Var>,
}
impl Compiler<'_> {
    fn go<V: IValue>(&mut self, ctx: &mut Context<V>, e: &Ex) -> Var {
        let key = Rc::as_ptr(&e.0) as usize;
        if let Some(v) = self.memo.get(&key) {
            return *v;
        }
        let v = match &*e.0 {
            Node::Col(i) => self.cols[*i],
            Node::Pp(i) => self.pps[*i],
            Node::Param(n) => *self.params.get(n).unwrap_or_else(|| panic!("statement parameter {n} missing")),
            Node::Const(c) => ctx.constant(QM31::from(*c)),
            Node::Add(a, b) => {
                let (x, y) = (self.go(ctx, a), self.go(ctx, b));
                circuits::ops::add(ctx, x, y)
            }
            Node::Sub(a, b) => {
                let (x, y) = (self.go(ctx, a), self.go(ctx, b));
                sub(ctx, x, y)
            }
            Node::Mul(a, b) => {
                let (x, y) = (self.go(ctx, a), self.go(ctx, b));
                mul(ctx, x, y)
            }
            Node::Neg(a) => {
                let x = self.go(ctx, a);
                let z = ctx.zero();
                sub(ctx, z, x)
            }
        };
        self.memo.insert(key, v);
        v
    }
}

/// One EVM AIR family as a PROOF2 circuit component.
pub struct FamCircuit {
    name: String,
    fam: Box<dyn crate::vm::prove::DynFam>,
    n_cols: usize,
    n_lookups: usize,
    pp_ids: Vec<PreProcessedColumnId>,
    uses: Vec<RelationUse>,
}
impl<V: IValue> CircuitEval<V> for FamCircuit {
    fn name(&self) -> String {
        self.name.clone()
    }
    fn evaluate(&self, context: &mut Context<V>, data: &dyn ComponentDataTrait<V>, acc: &mut CompositionConstraintAccumulator) {
        let pps: Vec<Var> = self.pp_ids.iter().map(|id| acc.get_preprocessed_column(id)).collect();
        let params = acc.public_params.clone();
        let sink = self.fam.eval_ast();
        let mut c = Compiler { cols: data.trace_columns(), pps: &pps, params: &params, memo: HashMap::new() };
        for e in &sink.constraints {
            let v = c.go(context, e);
            acc.add_constraint(context, v);
        }
        for (m, t) in &sink.lookups {
            let mv = c.go(context, m);
            let tv: Vec<Var> = t.iter().map(|x| c.go(context, x)).collect();
            acc.add_to_relation(context, mv, &tv);
        }
    }
    fn trace_columns(&self) -> usize {
        self.n_cols
    }
    fn interaction_columns(&self) -> usize {
        4 * self.n_lookups.div_ceil(2)
    }
    fn relation_uses_per_row(&self) -> &[RelationUse] {
        &self.uses
    }
    fn log_size(&self, _: &OrderedHashMap<PreProcessedColumnId, u32>) -> Option<u32> {
        None
    }
}

fn structural_fams() -> wit::Fams {
    // the AIR's structure does not depend on these values: they enter as statement parameters
    wit::Fams::new(
        crate::vm::fam::EntryPub { code: 0, sid: 0, cd_region: wit::CD_REGION, cd_len: 0, out_words: 0 },
        crate::vm::fam6::EnvPub::default(),
    )
}

/// The AIR's components, in proof order.
pub fn components<V: IValue>() -> IndexMap<&'static str, Box<dyn CircuitEval<V>>> {
    let mut out: IndexMap<&'static str, Box<dyn CircuitEval<V>>> = IndexMap::new();
    for fam in fam_list(&structural_fams()) {
        let sink = fam.eval_ast();
        let name: &'static str = Box::leak(fam.name().into_boxed_str());
        let fc = FamCircuit {
            name: fam.name(),
            n_cols: fam.n_cols(),
            n_lookups: sink.lookups.len(),
            pp_ids: fam.pp_ids().into_iter().map(|id| PreProcessedColumnId { id }).collect(),
            uses: vec![RelationUse { relation_id: "Bus", uses: sink.lookups.len() as u64 }],
            fam,
        };
        out.insert(name, Box::new(fc));
    }
    out
}

/// Commit order of the preprocessed columns: (family index, column index), ascending by the
/// tables' fixed capacity (stable) — the order stwo's lifted Merkle tree commits them in.
pub fn pp_order() -> Vec<(usize, usize)> {
    let fams = fam_list(&structural_fams());
    let mut v: Vec<(u32, usize, usize)> = vec![];
    for (i, f) in fams.iter().enumerate() {
        let cap = crate::vm::prove::table_cap(&f.name());
        for j in 0..f.pp_ids().len() {
            v.push((cap.expect("preprocessed column of a table without capacity"), i, j));
        }
    }
    v.sort_by_key(|x| x.0);
    v.into_iter().map(|(_, i, j)| (i, j)).collect()
}

pub fn pp_ids() -> Vec<PreProcessedColumnId> {
    let fams = fam_list(&structural_fams());
    pp_order().into_iter().map(|(i, j)| PreProcessedColumnId { id: fams[i].pp_ids()[j].clone() }).collect()
}

/// Table families (preprocessed public tables, incl. `entry`): their sizes are public.
fn is_table(name: &str) -> bool {
    !structural_fams_pp_names().iter().all(|n| n != name)
}
fn structural_fams_pp_names() -> Vec<String> {
    fam_list(&structural_fams()).iter().filter(|f| !f.pp_ids().is_empty()).map(|f| f.name()).collect()
}

// ───────────────────────────── public statement ─────────────────────────────

pub fn param_names() -> Vec<String> {
    let mut v: Vec<String> = ["entry_code", "entry_sid", "entry_cd_region", "entry_cd_len", "entry_out_words"].iter().map(|s| s.to_string()).collect();
    for n in ["env_gasprice", "env_timestamp", "env_chainid", "env_root"] {
        for j in 0..16 {
            v.push(format!("{n}_{j}"));
        }
    }
    v.push("state_code".into());
    v
}

/// The public statement of one derive proof, as the u32 words the circuit hashes.
#[derive(Clone, Debug, PartialEq)]
pub struct PublicWords {
    pub params: Vec<u32>,
    /// log sizes of the table families (fam order), 0 for row families (those stay private)
    pub table_logs: Vec<u32>,
    pub out_words: u32,
    pub used: Vec<u32>,
    pub limbs: Vec<u32>,
    pub pp_root: [u32; 8],
}
impl PublicWords {
    /// From the public input and the inner preprocessed root.
    pub fn new(p: &PubIn, pp_root: [u32; 8]) -> Result<Self, String> {
        let e = &p.entry;
        let mut params = vec![e.code, e.sid, e.cd_region, e.cd_len, e.out_words];
        for limbs in [&p.env.gasprice, &p.env.timestamp, &p.env.chainid, &p.env.root] {
            params.extend(limbs.iter().copied());
        }
        params.push(p.env.state_code);
        let nw = p.output.len() / 32;
        if nw > MAX_OUT_WORDS || p.output.len() % 32 != 0 {
            return Err(format!("payload of {nw} words exceeds the statement capacity {MAX_OUT_WORDS}"));
        }
        let mut used = vec![0u32; MAX_OUT_WORDS];
        let mut limbs = vec![0u32; 16 * MAX_OUT_WORDS];
        for (k, ch) in p.output.chunks(32).enumerate() {
            used[k] = 1;
            limbs[16 * k..16 * k + 16].copy_from_slice(&wit::limbs(wit::from_be(ch)));
        }
        let fs = wit::Fams::new(p.entry.clone(), p.env.clone());
        let ppm = preprocessed(p, &fs);
        let table_logs = fam_list(&fs).iter().map(|f| if is_table(&f.name()) { ppm.get(&f.name()).map(|x| x.0).unwrap_or(0) } else { 0 }).collect();
        Ok(PublicWords { params, table_logs, out_words: nw as u32, used, limbs, pp_root })
    }
    pub fn all(&self) -> Vec<u32> {
        let mut v = self.params.clone();
        v.extend(&self.table_logs);
        v.push(self.out_words);
        v.extend(&self.used);
        v.extend(&self.limbs);
        v.extend(self.pp_root);
        v
    }
    /// The statement digest = the outer proof's public output, computed by running the very
    /// circuit function the verifier circuit runs (no second implementation of the encoding).
    pub fn digest(&self) -> [u32; 8] {
        let mut ctx = TraceContext::default();
        let words: Vec<U32Wrapper<Var>> = self.all().iter().map(|&w| U32Wrapper::const_u32(&mut ctx, w)).collect();
        let n = 4 * words.len();
        let h = blake2s_u32s(&mut ctx, words, n);
        std::array::from_fn(|i| ctx.get(*h.0[i].get()).unpack_u32())
    }
}

fn pad4(mut v: Vec<u32>) -> Vec<u32> {
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v
}

/// The claim groups mixed into the inner transcript (one `mix_u32s` per group): component log
/// sizes; statement parameters; table sizes; payload.
fn claim_groups(logs: &[u32], w: &PublicWords) -> Vec<Vec<u32>> {
    let mut g3 = vec![w.out_words];
    g3.extend(&w.used);
    g3.extend(&w.limbs);
    vec![pad4(logs.to_vec()), pad4(w.params.clone()), pad4(w.table_logs.clone()), pad4(g3)]
}

/// [`Statement`] of the EVM AIR for PROOF2's in-circuit verifier.
pub struct EvmStatement<V: IValue> {
    components: IndexMap<&'static str, Box<dyn CircuitEval<V>>>,
    log_sizes: Vec<M31Wrapper<Var>>,
    packed: Simd,
    params: Vec<M31Wrapper<Var>>,
    param_map: HashMap<String, Var>,
    table_logs: Vec<M31Wrapper<Var>>,
    out_words: M31Wrapper<Var>,
    used: Vec<M31Wrapper<Var>>,
    limbs: Vec<M31Wrapper<Var>>,
    pp_root: HashValue<Var>,
}

/// Witness values of the statement (None = topology only).
pub struct StatementValues {
    pub logs: Vec<u32>,
    pub words: PublicWords,
}

impl<V: IValue> EvmStatement<V> {
    pub fn new(ctx: &mut Context<V>, vals: Option<&StatementValues>) -> Self {
        let components = components::<V>();
        let n = components.len();
        let names = param_names();
        let get = |x: Option<u32>| -> V { V::from_qm31(QM31::from(M31::from(x.unwrap_or(0)))) };
        let g = |ctx: &mut Context<V>, x: Option<u32>| M31Wrapper::new_unsafe(get(x)).guess(ctx);
        // table families' log sizes ARE the public table sizes (same variable)
        let table_logs: Vec<M31Wrapper<Var>> = (0..n).map(|i| g(ctx, vals.map(|v| v.words.table_logs[i]))).collect();
        let tables: Vec<bool> = components.keys().map(|k| is_table(k)).collect();
        let log_sizes: Vec<M31Wrapper<Var>> =
            (0..n).map(|i| if tables[i] { table_logs[i].clone() } else { g(ctx, vals.map(|v| v.logs[i])) }).collect();
        let packed = Simd::pack(ctx, &log_sizes);
        let params: Vec<M31Wrapper<Var>> = (0..names.len()).map(|i| g(ctx, vals.map(|v| v.words.params[i]))).collect();
        let param_map = names.iter().cloned().zip(params.iter().map(|p| *p.get())).collect();
        let out_words = g(ctx, vals.map(|v| v.words.out_words));
        let used: Vec<M31Wrapper<Var>> = (0..MAX_OUT_WORDS).map(|k| g(ctx, vals.map(|v| v.words.used[k]))).collect();
        let limbs: Vec<M31Wrapper<Var>> = (0..16 * MAX_OUT_WORDS).map(|k| g(ctx, vals.map(|v| v.words.limbs[k]))).collect();
        let pp_root = HashValue::<V>(std::array::from_fn(|i| {
            U32Wrapper::<V>::from_u32wrapper_qm31(U32Wrapper::<QM31>::from(vals.map(|v| v.words.pp_root[i]).unwrap_or(0)))
        }))
        .guess(ctx);
        let st = EvmStatement { components, log_sizes, packed, params, param_map, table_logs, out_words, used, limbs, pp_root };
        // public output: Blake2s of every public word (same order as `PublicWords::all`)
        let mut words: Vec<U32Wrapper<Var>> = vec![];
        for x in st.params.iter().chain(&st.table_logs).chain([&st.out_words]).chain(&st.used).chain(&st.limbs) {
            words.push(m31_to_u32(ctx, *x.get()));
        }
        words.extend(st.pp_root.0.iter().copied());
        let nb = 4 * words.len();
        let digest = blake2s_u32s(ctx, words, nb);
        ctx.set_outputs(&digest.0.iter().map(|w| *w.get()).collect::<Vec<_>>());
        st
    }
}

fn u32_words<V: IValue>(ctx: &mut Context<V>, xs: &[M31Wrapper<Var>]) -> Vec<U32Wrapper<Var>> {
    let mut v: Vec<U32Wrapper<Var>> = xs.iter().map(|x| m31_to_u32(ctx, *x.get())).collect();
    while v.len() % 4 != 0 {
        v.push(U32Wrapper::const_u32(ctx, 0));
    }
    v
}

impl<V: IValue> Statement<V> for EvmStatement<V> {
    fn claims_to_mix(&self, ctx: &mut Context<V>) -> Vec<Vec<U32Wrapper<Var>>> {
        let mut g3 = vec![self.out_words.clone()];
        g3.extend(self.used.iter().cloned());
        g3.extend(self.limbs.iter().cloned());
        vec![u32_words(ctx, &self.log_sizes), u32_words(ctx, &self.params), u32_words(ctx, &self.table_logs), u32_words(ctx, &g3)]
    }
    fn get_components(&self) -> &IndexMap<&'static str, Box<dyn CircuitEval<V>>> {
        &self.components
    }
    fn get_component_log_sizes(&self) -> &Simd {
        &self.packed
    }
    fn get_preprocessed_column_ids(&self) -> Vec<PreProcessedColumnId> {
        pp_ids()
    }
    fn get_preprocessed_root(&self, _ctx: &mut Context<V>) -> HashValue<Var> {
        self.pp_root.clone()
    }
    /// The verifier provides OUT(k, word_k) for every payload word (`vm::prove::public_sum`).
    fn public_logup_sum(&self, ctx: &mut Context<V>, ie: [Var; 2]) -> Var {
        let mut s = ctx.zero();
        let tg = ctx.constant(QM31::from(M31::from(tag::OUT)));
        for k in 0..MAX_OUT_WORDS {
            let kk = ctx.constant(QM31::from(M31::from(k as u32)));
            let mut el = vec![tg, kk];
            el.extend(self.limbs[16 * k..16 * k + 16].iter().map(|x| *x.get()));
            let inv = logup_use_term(ctx, &el, ie);
            let term = mul(ctx, *self.used[k].get(), inv);
            s = sub(ctx, s, term);
        }
        s
    }
    fn public_params(&self, _ctx: &mut Context<V>) -> HashMap<String, Var> {
        self.param_map.clone()
    }
}

// ───────────────────────────── inner proof ─────────────────────────────

#[derive(Clone)]
pub struct InnerProof {
    pub logs: Vec<u32>,
    pub sums: Vec<SF>,
    pub interaction_pow: u64,
    pub channel_salt: u32,
    pub proof: ExtendedStarkProof<Blake2sMerkleHasher>,
}
impl InnerProof {
    pub fn pp_root(&self) -> [u32; 8] {
        le_words(self.proof.proof.commitments[0])
    }
}
fn le_words(h: Blake2sHash) -> [u32; 8] {
    std::array::from_fn(|i| u32::from_le_bytes(h.0[4 * i..4 * i + 4].try_into().unwrap()))
}

fn pp_evals(t_pp: &[Vec<Vec<F>>], logs: &[u32]) -> Vec<crate::vm::prove::Eval> {
    pp_order().into_par_iter().map(|(i, j)| to_eval(&t_pp[i][j], logs[i])).collect()
}

/// Canonical execution layout of PROOF2 statements (M14, M16, M17): frames are numbered 0 (top)
/// .. 255 in call order and every frame gets a FIXED stack / memory capacity, so the public
/// layout (part of the preprocessed tables) is the same for every execution — it reveals neither
/// the number of calls nor their timing nor how much memory they used. Frame 0 is the state
/// verifier, frame 1 the pool (its EIP-1167 clone), frame 2 the implementation's dispatcher, frame 3
/// the Yul derive module, frames 4.. its calls (`Layout`).
pub const MAX_FRAMES: u32 = 256;
pub const STATE_STACK: u32 = 128;
pub const STATE_MEM: u32 = 65536;
pub const TOP_STACK: u32 = 512;
pub const FRAME_STACK: u32 = 64;
pub const TOP_MEM: u32 = 32768;
pub const FRAME_MEM: u32 = 2048;
/// the pool's proxy and dispatcher frames: the derive calldata (< 8 KB, the state verifier's
/// bound) or its return data, copied to memory
pub const PROXY_MEM: u32 = 12288;
pub const CD_CAP: u32 = 65536;

/// Which frames get the derive module's capacity (proof2-evm `p2::Layout`, the same code).
///   * `Stock`: frame 3, the Yul derive module (every Veil program).
///   * `Compute`: frames 3 and 4. Typhoon's compute program: `private_transfer_with_compute_derive`
///     calls the registry's `privacyCompute` before anything else, so the guardrails derive is frame
///     4 and runs with the module's capacity. One TOP frame replaces one FRAME frame: same table
///     logs, AIR, recursion key and verifier; a different public layout, hence its own program hash,
///     which the pool owner allows with `setProgramAllowed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    Stock,
    Compute,
}
static LAYOUT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
pub fn set_layout(layout: Layout) {
    LAYOUT.store(layout as u8, std::sync::atomic::Ordering::SeqCst);
}
pub fn layout() -> Layout {
    if LAYOUT.load(std::sync::atomic::Ordering::SeqCst) == Layout::Compute as u8 {
        Layout::Compute
    } else {
        Layout::Stock
    }
}

fn caps(frame: u32) -> (u32, u32) {
    match (frame, layout()) {
        (0, _) => (STATE_STACK, STATE_MEM),
        (1 | 2, _) => (FRAME_STACK, PROXY_MEM),
        (3, _) | (4, Layout::Compute) => (TOP_STACK, TOP_MEM),
        _ => (FRAME_STACK, FRAME_MEM),
    }
}

/// Mark a witness as a PROOF2 statement: fixed public-table capacities and the canonical layout.
/// Call before building the traces. Fails if the execution exceeds the statement capacity.
pub fn prepare(w: &mut Wit) -> Result<(), String> {
    let p = w.pubin.as_mut().ok_or("witness without public input")?;
    p.fixed_tables = true;
    for &(ctx, n) in &p.stack_layout {
        if ctx >= MAX_FRAMES || n > caps(ctx).0 {
            return Err(format!("frame {ctx} uses {n} stack slots: over the statement capacity"));
        }
    }
    let mut cd = None;
    for &(reg, n) in &p.mem_layout {
        if reg == wit::CD_REGION {
            if n > CD_CAP {
                return Err(format!("calldata of {n} bytes: over the statement capacity {CD_CAP}"));
            }
            cd = Some((reg, n));
            continue;
        }
        if reg >= MAX_FRAMES || n > caps(reg).1 {
            return Err(format!("frame {reg} uses {n} bytes of memory: over the statement capacity"));
        }
    }
    p.stack_layout = (0..MAX_FRAMES).map(|f| (f, caps(f).0)).collect();
    p.mem_layout = (0..MAX_FRAMES).map(|f| (f, caps(f).1)).chain(cd).collect();
    Ok(())
}

/// The inner preprocessed root, recomputed from the public input (verifier side).
pub fn expected_pp_root(p: &PubIn) -> [u32; 8] {
    assert!(p.fixed_tables, "PROOF2 statements use fixed table capacities (p2::prepare / public_words_for)");
    let tw = inner_twiddles();
    let root = le_words(pp_tree(p, &tw, false).commitment.root());
    remember_pp_root(pp_key(p), root);
    root
}

// ─────────────── precomputed, derive-independent data (Veil-specific setup) ───────────────
//
// Every PROOF2 statement of one deployment has the same public tables (the code universe, the
// virtual accounts, no public storage, the canonical layout: `prepare`) and the same verifier
// circuit, so their commitments are constants of the deployment, e.g. the inner preprocessed tree
// (~21M cells, LDE 2^3 + Merkle). [`InnerSetup`] computes it once; every inner proof borrows it
// (stwo's `commit_tree(MaybeOwned::Borrowed)`). The proofs are unchanged (same transcript, same
// roots).

/// What defines the inner preprocessed (public) tables: `preprocessed()` reads exactly these.
#[derive(Clone, PartialEq)]
pub struct PpKey {
    codes: Vec<Vec<u8>>,
    acct: Vec<([u8; 20], u32, u32, u32)>,
    store: Vec<(u32, crate::exec::Word, crate::exec::Word)>,
    stack_layout: Vec<(u32, u32)>,
    mem_layout: Vec<(u32, u32)>,
    cd_region: u32,
    fixed_tables: bool,
}
pub fn pp_key(p: &PubIn) -> PpKey {
    PpKey {
        codes: p.codes.clone(),
        acct: p.acct.clone(),
        store: p.store.clone(),
        stack_layout: p.stack_layout.clone(),
        mem_layout: p.mem_layout.clone(),
        cd_region: p.entry.cd_region,
        fixed_tables: p.fixed_tables,
    }
}

/// Process-wide cache of inner preprocessed roots (32 bytes each), keyed by the full public
/// tables' definition: the statement of every derive of a deployment reuses one computation.
static PP_ROOTS: std::sync::Mutex<Vec<(PpKey, [u32; 8])>> = std::sync::Mutex::new(Vec::new());
fn remember_pp_root(k: PpKey, root: [u32; 8]) {
    let mut c = PP_ROOTS.lock().unwrap();
    if !c.iter().any(|(x, _)| *x == k) {
        c.push((k, root));
    }
}
/// The inner preprocessed root of a (canonical) statement: cached, else [`expected_pp_root`].
pub fn pp_root(p: &PubIn) -> [u32; 8] {
    let k = pp_key(p);
    if let Some((_, r)) = PP_ROOTS.lock().unwrap().iter().find(|(x, _)| *x == k) {
        return *r;
    }
    expected_pp_root(p)
}

fn inner_twiddles() -> TwiddleTree<SimdBackend> {
    SimdBackend::precompute_twiddles(CanonicCoset::new(inner_pcs().trace_lifting_log_size).circle_domain().half_coset)
}

/// The inner preprocessed tree of a statement, committed as the inner prover's commitment scheme
/// commits tree 0 (same columns, order, blowup and lifting size, hence the same root).
fn pp_tree(p: &PubIn, tw: &TwiddleTree<SimdBackend>, store_coeffs: bool) -> CommitmentTreeProver<SimdBackend, Blake2sMerkleChannel> {
    let fs = wit::Fams::new(p.entry.clone(), p.env.clone());
    let fams = fam_list(&fs);
    let ppm = preprocessed(p, &fs);
    let evals: Vec<_> = pp_order().into_par_iter().map(|(i, j)| {
        let (l, cols) = &ppm[&fams[i].name()];
        to_eval(&cols[j], *l)
    }).collect();
    drop(ppm);
    let polys = SimdBackend::interpolate_columns(evals, tw);
    let cfg = inner_pcs();
    CommitmentTreeProver::new(polys, cfg.fri_params.log_blowup_factor, tw, store_coeffs, cfg.lifting_log_size(0), &BaseColumnPool::new())
}

/// Precomputed inner-proof data of one deployment: the preprocessed tree (public tables) and the
/// twiddles. Valid for every statement with the same [`PpKey`] (all derives of a deployment).
pub struct InnerSetup {
    key: PpKey,
    twiddles: TwiddleTree<SimdBackend>,
    tree: CommitmentTreeProver<SimdBackend, Blake2sMerkleChannel>,
    pub root: [u32; 8],
}
impl InnerSetup {
    /// From any statement of the deployment (prover's witness or the verifier's public input).
    pub fn new(p: &PubIn) -> Result<Self, String> {
        let p = if p.fixed_tables { p.clone() } else { canonical(p)? };
        let twiddles = inner_twiddles();
        let tree = pp_tree(&p, &twiddles, true);
        let root = le_words(tree.commitment.root());
        let key = pp_key(&p);
        remember_pp_root(key.clone(), root);
        Ok(InnerSetup { key, twiddles, tree, root })
    }
    pub fn matches(&self, p: &PubIn) -> bool {
        pp_key(p) == self.key
    }
}

/// Prove the EVM AIR with PROOF2's transcript and parameters (builds the preprocessed tree; to
/// prove several statements, build an [`InnerSetup`] once and use [`prove_inner_with`]).
pub fn prove_inner(w: &Wit, t: &Traces) -> Result<InnerProof, String> {
    let tw = inner_twiddles();
    prove_inner_on(CommitmentSchemeProver::new(inner_pcs(), &tw), None, w, TracesIn::Borrowed(t))
}

/// [`prove_inner`], taking the traces: each component's columns are freed as soon as its
/// interaction columns are written, before the proof's composition and FRI (M21: the CPU copy of
/// the trace, ≈ 0.3–0.4 GB on the larger derives, is otherwise resident to the end). Same proof.
pub fn prove_inner_consuming(w: &Wit, t: Traces) -> Result<InnerProof, String> {
    let tw = inner_twiddles();
    prove_inner_on(CommitmentSchemeProver::new(inner_pcs(), &tw), None, w, TracesIn::Owned(t))
}

/// The traces an inner proof reads: borrowed, or owned (freed component by component, [`prove_inner_consuming`]).
enum TracesIn<'t> {
    Borrowed(&'t Traces),
    Owned(Traces),
}

impl TracesIn<'_> {
    fn get(&self) -> &Traces {
        match self {
            TracesIn::Borrowed(t) => t,
            TracesIn::Owned(t) => t,
        }
    }
}

/// [`prove_inner`] with the precomputed preprocessed tree and twiddles of `s`.
pub fn prove_inner_with(s: &InnerSetup, w: &Wit, t: &Traces) -> Result<InnerProof, String> {
    if !s.matches(w.pubin.as_ref().ok_or("witness without public input")?) {
        return Err("the inner setup is for other public tables (code universe / layout)".into());
    }
    prove_inner_on(CommitmentSchemeProver::new(inner_pcs(), &s.twiddles), Some(&s.tree), w, TracesIn::Borrowed(t))
}

fn prove_inner_on<'a>(
    mut pcs: CommitmentSchemeProver<'a, SimdBackend, Blake2sMerkleChannel>,
    pp: Option<&'a CommitmentTreeProver<SimdBackend, Blake2sMerkleChannel>>,
    w: &Wit,
    mut traces: TracesIn<'_>,
) -> Result<InnerProof, String> {
    let p = w.pubin.as_ref().unwrap();
    let fams = fam_list(&w.f);
    let t = traces.get();
    if let Some(l) = t.logs.iter().find(|&&l| l > INNER_LOG_TRACE) {
        return Err(format!("a component has 2^{l} rows > 2^{INNER_LOG_TRACE}"));
    }
    let cfg = inner_pcs();
    let ch = &mut Blake2sChannel::default();
    let channel_salt = 0u32;
    ch.mix_felts(&[SF::from(F::from(channel_salt))]);
    cfg.fri_params.mix_into(ch);
    pcs.set_store_polynomials_coefficients();
    match pp {
        Some(tree) => pcs.commit_tree(MaybeOwned::Borrowed(tree), ch),
        None => {
            let mut b = pcs.tree_builder();
            b.extend_evals(pp_evals(&t.pp, &t.logs));
            b.commit(ch);
        }
    }
    let words = PublicWords::new(p, le_words(pcs.roots()[0]))?;
    for g in claim_groups(&t.logs, &words) {
        ch.mix_u32s(&g);
    }
    let mut b = pcs.tree_builder();
    let evals: Vec<Vec<_>> = t.main.par_iter().enumerate().map(|(i, m)| m.par_iter().map(|c| to_eval(c, t.logs[i])).collect()).collect();
    for e in evals {
        b.extend_evals(e);
    }
    b.commit(ch);
    let interaction_pow = SimdBackend::grind(ch, INTERACTION_POW_BITS);
    ch.mix_u64(interaction_pow);
    let rel = Bus::draw(ch);
    let mut sums = vec![];
    let mut b = pcs.tree_builder();
    let logs = t.logs.clone();
    for (i, fm) in fams.iter().enumerate() {
        let t = traces.get();
        let (tr, s) = interaction(fm.as_ref(), t.logs[i], &t.main[i], &t.pp[i], &rel);
        if let TracesIn::Owned(o) = &mut traces {
            // this component's trace is dead now (its committed columns are in the tree)
            o.main[i] = Vec::new();
            o.pp[i] = Vec::new();
        }
        b.extend_evals(tr);
        sums.push(s);
    }
    drop(traces);
    let t_logs = &logs;
    ch.mix_felts(&sums);
    b.commit(ch);
    if !p.fixed_tables {
        return Err("call p2::prepare(&mut witness) before building the traces".into());
    }
    let ids = pp_ids();
    let mut al = TraceLocationAllocator::new_with_preprocessed_columns(&ids);
    let comps: Vec<Box<dyn ComponentProver<SimdBackend>>> = fams.iter().enumerate().map(|(i, fm)| fm.comp(&mut al, t_logs[i], rel.clone(), sums[i])).collect();
    let refs: Vec<&dyn ComponentProver<SimdBackend>> = comps.iter().map(|c| c.as_ref()).collect();
    let proof = prove_ex::<SimdBackend, Blake2sMerkleChannel>(&refs, ch, pcs, true).map_err(|e| format!("{e:?}"))?;
    Ok(InnerProof { logs, sums, interaction_pow, channel_salt, proof })
}

/// Native verification of an inner proof (the same checks the verifier circuit performs, for
/// tests and debugging; the deployed verifier is the circuit).
pub fn verify_inner(p: &PubIn, pr: &InnerProof) -> Result<(), String> {
    virtual_code_check(p)?;
    let pf = canonical(p)?;
    let p = &pf;
    let fs = wit::Fams::new(p.entry.clone(), p.env.clone());
    let fams = fam_list(&fs);
    let words = PublicWords::new(p, pp_root(p))?;
    if pr.logs.len() != fams.len() || pr.sums.len() != fams.len() || pr.logs.iter().any(|&l| l > INNER_LOG_TRACE) {
        return Err("bad component sizes".into());
    }
    for (i, &tl) in words.table_logs.iter().enumerate() {
        if tl != 0 && pr.logs[i] != tl {
            return Err(format!("{}: table size mismatch", fams[i].name()));
        }
    }
    if pr.pp_root() != words.pp_root {
        return Err("wrong preprocessed commitment (public tables)".into());
    }
    let cfg = inner_pcs();
    if pr.proof.proof.config != cfg {
        return Err("wrong PCS config".into());
    }
    let ch = &mut Blake2sChannel::default();
    ch.mix_felts(&[SF::from(F::from(pr.channel_salt))]);
    cfg.fri_params.mix_into(ch);
    let pcs = &mut CommitmentSchemeVerifier::<Blake2sMerkleChannel>::new(cfg);
    let ids = pp_ids();
    let dummy = |sums: &[SF], rel: Bus| -> Vec<Box<dyn stwo::core::air::Component>> {
        let mut al = TraceLocationAllocator::new_with_preprocessed_columns(&ids);
        fams.iter().enumerate().map(|(i, fm)| fm.comp_v(&mut al, pr.logs[i], rel.clone(), sums[i])).collect()
    };
    let bounds: Vec<_> = dummy(&pr.sums, Bus::dummy()).iter().map(|c| c.trace_log_degree_bounds()).collect();
    let c = &pr.proof.proof.commitments;
    // preprocessed column sizes in commit order (pp_order), not component order
    let pp_sizes: Vec<u32> = pp_order().into_iter().map(|(i, _)| pr.logs[i]).collect();
    pcs.commit(c[0], &pp_sizes, ch);
    for g in claim_groups(&pr.logs, &words) {
        ch.mix_u32s(&g);
    }
    pcs.commit(c[1], &bounds.iter().flat_map(|b| b[1].clone()).collect::<Vec<_>>(), ch);
    if !ch.verify_pow_nonce(INTERACTION_POW_BITS, pr.interaction_pow) {
        return Err("interaction proof of work".into());
    }
    ch.mix_u64(pr.interaction_pow);
    let rel = Bus::draw(ch);
    let total = pr.sums.iter().fold(SF::zero(), |a, b| a + *b) + public_sum(p, &rel);
    if total != SF::zero() {
        return Err("bus does not balance (LogUp sums)".into());
    }
    ch.mix_felts(&pr.sums);
    pcs.commit(c[2], &bounds.iter().flat_map(|b| b[2].clone()).collect::<Vec<_>>(), ch);
    let comps = dummy(&pr.sums, rel);
    let refs: Vec<&dyn stwo::core::air::Component> = comps.iter().map(|c| c.as_ref()).collect();
    verify_ex(&refs, ch, pcs, pr.proof.proof.clone(), true).map_err(|e| format!("{e:?}"))
}

// ───────────────────────────── verifier circuit + outer proof ─────────────────────────────

pub fn proof_config() -> ProofConfig {
    let comps = components::<NoValue>();
    ProofConfig::new(&comps, pp_ids().len(), &inner_pcs(), INTERACTION_POW_BITS)
}

/// ZK blinding amount: one unit per value an outer query reveals (PROOF2's rule).
pub fn zk_amount() -> usize {
    circuit_fri().n_queries + NON_QUERY_INFO_LEAK
}

/// The verifier circuit filled with an inner proof (its witness), ZK-blinded.
pub fn build_circuit(inner: &InnerProof, words: &PublicWords, cfg: &ProofConfig) -> FinalizedContext<QM31> {
    let mut ctx = Context::<QM31>::new(N_RESERVED);
    let vals = StatementValues { logs: inner.logs.clone(), words: words.clone() };
    let st = EvmStatement::new(&mut ctx, Some(&vals));
    let proof = proof_from_stark_proof(&inner.proof, cfg, inner.sums.clone(), inner.interaction_pow, inner.channel_salt);
    let pv = proof.guess(&mut ctx);
    circuits_stark_verifier::verify::verify(&mut ctx, &pv, cfg, &st);
    let mut fc = ctx.finalize(false);
    let seed: [u8; 32] = std::array::from_fn(|i| inner.proof.proof.commitments[1].0[i] ^ (i as u8).wrapping_mul(0x9d));
    add_zk_blinding(&mut fc, seed, zk_amount());
    fc
}

/// The verifier circuit's topology (no witness): defines the circuit's preprocessed trace,
/// i.e. the "program" an outer proof is a proof of.
pub fn build_circuit_topology(cfg: &ProofConfig) -> FinalizedContext<NoValue> {
    let mut ctx = Context::<NoValue>::new(N_RESERVED);
    let st = EvmStatement::new(&mut ctx, None);
    let pv = empty_proof(cfg).guess(&mut ctx);
    circuits_stark_verifier::verify::verify(&mut ctx, &pv, cfg, &st);
    let mut fc = ctx.finalize(false);
    add_zk_blinding(&mut fc, [0; 32], zk_amount());
    fc
}

/// The public universe of a fixture directory: every account WITH CODE that any derive step
/// touched (union over the steps' execution witnesses). It is the same set for every step, so it
/// reveals nothing about one step; in production it is the pool's dependency set (pool, DvP
/// module, venue, adapters, every allowed token's issuer contracts). Its code is the public code
/// table of every statement (M16: each attested account's code hash must be one of these).
pub fn universe(dir: &std::path::Path) -> std::collections::BTreeSet<[u8; 20]> {
    let mut texts = vec![];
    for e in std::fs::read_dir(dir).expect("fixture dir") {
        let path = e.unwrap().path();
        if path.to_string_lossy().ends_with(".prestate.txt") {
            texts.push(std::fs::read_to_string(&path).unwrap());
        }
    }
    universe_of(texts.iter().map(|s| s.as_str()))
}

/// [`universe`] from the contents of a fixture directory's `*.prestate.txt` files (in any order: the
/// universe is their union), for callers without a file system (the browser prover, `wasm/`).
pub fn universe_of<'a>(prestates: impl IntoIterator<Item = &'a str>) -> std::collections::BTreeSet<[u8; 20]> {
    let mut u = std::collections::BTreeSet::new();
    for text in prestates {
        let st = crate::exec::state::State::from_prestate_txt(text);
        u.extend(st.accounts.iter().filter(|(_, a)| !a.code.is_empty()).map(|(k, _)| *k));
    }
    u
}

/// Virtual address of the state verifier (top account of anchored runs).
pub const STATE_ADDR: u8 = 0x5e;

/// A block-anchored derive run (M16, M17): the world the AIR runs (state verifier on top, the
/// universe's real accounts: the pool, its implementation and derive modules, issuer contracts),
/// the verifier's PRIVATE calldata (proofs, the pool's address, the derive calldata, padded to
/// CD_CAP), the expected public output (uint256(pool) ++ the derive's return data), and the
/// anchoring block's state.
pub struct Anchored {
    pub world: wit::World,
    pub top: usize,
    pub calldata: Vec<u8>,
    pub expected: Vec<u8>,
    /// the contract the derive was called on (the pool)
    pub target: [u8; 20],
    /// the reference state (the block's state trie) and its root
    pub state: crate::mpt::WorldState,
    pub root: [u8; 32],
    /// read set the verifier proves: (account, code id), (sid, key)
    pub accts: Vec<([u8; 20], u32)>,
    pub slots: Vec<(u32, crate::exec::Word)>,
}

/// Build the anchored run of fixture step `name`: the reference state is the universe's full
/// state at this step (`<step>.fullstate.txt`) plus the EOAs of the step's pre-state, as the
/// state trie of a block (contracts nonce 1). Pass 1 runs the derive (a call to the pool) on
/// public tables to learn its read set; the verifier then gets Merkle-Patricia proofs of exactly
/// that read set and calls the pool itself.
pub fn anchored_world(dir: &std::path::Path, name: &str) -> Result<Anchored, String> {
    let u = universe(dir);
    let full = std::fs::read_to_string(dir.join(format!("{name}.fullstate.txt"))).map_err(|e| format!("full-state witness: {e}"))?;
    let pre = std::fs::read_to_string(dir.join(format!("{name}.prestate.txt"))).map_err(|e| e.to_string())?;
    let tx = std::fs::read_to_string(dir.join(format!("{name}.tx.json"))).map_err(|e| e.to_string())?;
    anchored_world_of(&u, &full, &pre, &tx)
}

/// [`anchored_world`] from the step's file contents (`<step>.fullstate.txt`, `<step>.prestate.txt`,
/// `<step>.tx.json`) and the directory's [`universe`] ([`universe_of`]): the same run, for callers
/// without a file system (the browser prover, `wasm/`).
pub fn anchored_world_of(u: &std::collections::BTreeSet<[u8; 20]>, fullstate: &str, prestate: &str, tx_json: &str) -> Result<Anchored, String> {
    use crate::exec::state;
    use crate::mpt;
    let full = state::State::from_prestate_txt(fullstate);
    let pre = state::State::from_prestate_txt(prestate);
    let (env, tx, expected) = state::load_tx_json(tx_json, 1_000_000_000);
    let pool = tx.to;
    // the block's state: universe contracts (full storage) + the pre-state's EOAs
    let mut ws = mpt::WorldState::default();
    for (a, acc) in &full.accounts {
        if u.contains(a) && !acc.code.is_empty() {
            ws.accounts.insert(*a, mpt::Account { nonce: 1, balance: acc.balance, code: acc.code.clone(), storage: acc.storage.iter().map(|(k, v)| (*k, *v)).collect() });
        }
    }
    for (a, acc) in &pre.accounts {
        if acc.code.is_empty() && !wit::is_virtual(a) {
            ws.accounts.entry(*a).or_insert(mpt::Account { nonce: acc.nonce, balance: acc.balance, ..Default::default() });
        }
    }
    let root = ws.root();
    // pass 1: the derive on public tables (a call to the pool), to learn the read set
    let real: Vec<wit::WAcct> = ws
        .accounts
        .iter()
        .filter(|(_, x)| !x.code.is_empty())
        .map(|(a, x)| wit::WAcct { addr: *a, code: x.code.clone(), storage: x.storage.iter().map(|(k, v)| (*k, *v)).collect() })
        .collect();
    let top1 = real.iter().position(|x| x.addr == pool).ok_or("the called pool is not a contract of the state")?;
    let w1 = wit::World { accounts: real.clone(), timestamp: env.timestamp, chainid: crate::exec::Word::from(env.chain_id), gasprice: env.gas_price, anchor: None };
    let wit1 = wit::run_world(&w1, top1, tx.data.clone(), 50_000_000).map_err(|e| format!("pass 1: {e:?}"))?;
    let p1 = wit1.pubin.as_ref().unwrap();
    if p1.output != expected {
        return Err("pass 1: output differs from the expected payload".into());
    }
    // pass 2 world: precompiles, the real accounts (code ids in this order), the state verifier
    let virt_acct = |id: u8, code: Vec<u8>| {
        let mut a = [0u8; 20];
        a[19] = id;
        wit::WAcct { addr: a, code, storage: Default::default() }
    };
    let mut accounts = vec![virt_acct(1, crate::vm::virt::precompile_code(1).unwrap()), virt_acct(5, crate::vm::virt::precompile_code(5).unwrap())];
    accounts.extend(real);
    accounts.push(virt_acct(STATE_ADDR, crate::vm::virt::state_code()));
    let mut cid = std::collections::HashMap::new();
    let mut n = 0u32;
    for a in &accounts {
        if !a.code.is_empty() {
            cid.insert(a.addr, n);
            n += 1;
        }
    }
    // read set: the pool (the verifier calls it) and every real account the derive touched
    // (sid = position); slots read (pass-1 sids -> addresses)
    let mut touched: std::collections::BTreeSet<[u8; 20]> = wit1.touched.iter().filter(|a| !wit::is_virtual(a)).copied().collect();
    touched.insert(pool);
    let accts: Vec<([u8; 20], u32)> = touched.iter().map(|a| (*a, cid.get(a).copied().unwrap_or(crate::vm::fam6::NOCODE))).collect();
    let mut slots = vec![];
    for (sid1, key, _) in &p1.store {
        let a = w1.accounts[*sid1 as usize].addr;
        let sid = accts.iter().position(|x| x.0 == a).ok_or("storage read of an account the derive never called")? as u32;
        slots.push((sid, *key));
    }
    slots.sort();
    slots.dedup();
    let calldata = mpt::state_calldata(&ws, &accts, &slots, pool, &tx.data, CD_CAP as usize)?;
    let top = accounts.len() - 1;
    let world = wit::World { accounts, timestamp: env.timestamp, chainid: crate::exec::Word::from(env.chain_id), gasprice: env.gas_price, anchor: Some(wit::Anchor { root }) };
    let mut out = wit::from_be(&pool).to_be_bytes::<32>().to_vec();
    out.extend(expected);
    Ok(Anchored { world, top, calldata, expected: out, target: pool, state: ws, root, accts, slots })
}

/// Everything the verifier of an outer proof needs besides the proof: the public statement.
pub fn public_words_for(p: &PubIn) -> Result<PublicWords, String> {
    virtual_code_check(p)?;
    let p = canonical(p)?;
    PublicWords::new(&p, pp_root(&p))
}

/// The public input as a PROOF2 statement sees it: fixed table capacities, canonical layout.
pub fn canonical(p: &PubIn) -> Result<PubIn, String> {
    let mut w = Wit::empty_with(p.clone());
    prepare(&mut w)?;
    Ok(w.pubin.unwrap())
}

/// The public input of an anchored statement built by the VERIFIER from public data only: the
/// code of the world's accounts (precompiles, universe, state verifier — the AIR's code ids
/// follow this order), the block env + state root, and the public output (uint256(called
/// contract) ++ its return data). No witness, no private
/// input: `tests/p2.rs` checks it equals the prover's statement.
pub fn public_input(world: &wit::World, top: usize, payload: &[u8]) -> Result<PubIn, String> {
    use crate::vm::fam::EntryPub;
    use crate::vm::fam6::{EnvPub, NOCODE, VSID};
    let anchor = world.anchor.as_ref().ok_or("not an anchored world")?;
    let mut codes: Vec<Vec<u8>> = vec![];
    let mut acct = vec![];
    let mut top_cid = NOCODE;
    for (i, a) in world.accounts.iter().enumerate() {
        let cid = if a.code.is_empty() {
            NOCODE
        } else {
            codes.push(a.code.clone());
            (codes.len() - 1) as u32
        };
        if i == top {
            top_cid = cid;
        }
        if wit::is_virtual(&a.addr) {
            acct.push((a.addr, cid, a.code.len() as u32, VSID));
        }
    }
    if payload.len() % 32 != 0 {
        return Err("payload length".into());
    }
    let l = |w: crate::exec::Word| wit::limbs(w);
    let env = EnvPub { timestamp: l(world.timestamp), chainid: l(world.chainid), gasprice: l(world.gasprice), root: l(wit::from_be(&anchor.root)), state_code: top_cid };
    let entry = EntryPub { code: top_cid, sid: VSID, cd_region: wit::CD_REGION, cd_len: CD_CAP, out_words: (payload.len() / 32) as u32 };
    canonical(&PubIn { codes, entry, output: payload.to_vec(), acct, store: vec![], env, stack_layout: vec![], fixed_tables: false, mem_layout: vec![(wit::CD_REGION, CD_CAP)] })
}
