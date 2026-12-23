//! proof2-evm: a PROOF2-style prover for EVM bytecode on S-two (Circle STARK, M31), no Cairo.
//! Milestone 1: one EVM-step AIR (straight-line subset) + a 16-bit range-check table, proved and
//! verified with the same stwo revision PROOF2 uses. See HANDOFF.md.
#![feature(portable_simd)] // src/p2k_fast.rs: 4 Keccak states per AVX2 register (pinned nightly, as stwo)
pub mod air;
pub mod chain;
pub mod evm;
pub mod exec;
pub mod vm;
pub mod mpt;
pub mod p2;
pub mod poseidon;
pub mod p2k;
pub mod p2k_air;
pub mod p2k_fast;
pub mod p2k_lean;
pub mod p2k_sol;

use num_traits::{One, Zero};
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::FriParams;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::utils::bit_reverse_coset_to_circle_domain_order;
use stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleChannel;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::core::verifier::verify;
use stwo::core::{ColumnVec, air::Component};
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::m31::PackedBaseField;
use stwo::prover::backend::simd::qm31::PackedSecureField;
use stwo::prover::backend::{BackendForChannel, Col, Column};
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::{CircleEvaluation, PolyOps};
use stwo::prover::{CommitmentSchemeProver, prove};
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{LogupTraceGenerator, Relation, TraceLocationAllocator};

use air::{EVM_N_COLS, EvmStepComponent, EvmStepEval, FLAGS, RC16_ID, RC16_LOG, Rc16Component, Rc16Eval, Rc16Rel};
use evm::{N_LIMBS, Op, Program, STACK_DEPTH, Word};

pub type DefaultMC = Blake2sMerkleChannel;
pub type Trace = ColumnVec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>;

/// FRI parameters = PROOF2's recursion-stage profile (pow 26, blowup 2^2, 35 queries = 96 bits).
pub fn fri() -> FriParams { FriParams::new(26, 0, 2, 35, 1) }
pub fn config(log_rows: u32) -> PcsConfig {
    let f = fri();
    PcsConfig::from_fri_and_lifting_size(f, log_rows.max(RC16_LOG) + f.log_blowup_factor)
}

/// Rows = executed instructions + 1 (final state), padded to a power of two (>= 16 for SIMD).
pub fn log_rows(p: &Program) -> u32 {
    let mut k = 4;
    while (1usize << k) < p.ops.len() + 1 { k += 1; }
    k
}

fn bf(x: u32) -> BaseField { BaseField::from_u32_unchecked(x) }

/// Build columns (natural row order) into a bit-reversed circle-domain evaluation.
fn to_eval(mut v: Vec<BaseField>, log: u32) -> CircleEvaluation<SimdBackend, BaseField, BitReversedOrder> {
    bit_reverse_coset_to_circle_domain_order(&mut v);
    let mut col = Col::<SimdBackend, BaseField>::zeros(1 << log);
    for (i, x) in v.into_iter().enumerate() { col.set(i, x); }
    CircleEvaluation::new(CanonicCoset::new(log).circle_domain(), col)
}

/// Public, program-dependent preprocessed columns (natural order), in `air::pp_ids()` order.
fn program_columns(p: &Program) -> Vec<Vec<BaseField>> {
    let n = 1usize << log_rows(p);
    let mut cols = vec![vec![BaseField::zero(); n]; FLAGS.len() + 2 + N_LIMBS];
    let one = BaseField::one();
    for (i, op) in p.ops.iter().enumerate() {
        let fi = match op { Op::Push(_) => 0, Op::Add => 1, Op::Sub => 2, Op::Pop => 3, Op::Dup1 => 4, Op::Dup2 => 5, Op::Swap1 => 6 };
        cols[fi][i] = one;
        if let Op::Push(w) = op { for j in 0..N_LIMBS { cols[FLAGS.len() + 2 + j][i] = bf(w[j]); } }
    }
    // STOP padding: keep the state, except on the last row (no transition across the wrap).
    for i in p.ops.len()..n - 1 { cols[7][i] = one; }
    cols[8][0] = one;
    cols[9][n - 1] = one;
    cols
}

fn rc16_column() -> Vec<BaseField> { (0..1u32 << RC16_LOG).map(bf).collect() }

/// Preprocessed tree = program columns (log_rows) + rc16 values (2^16). rc16 is stored in
/// natural storage order, matching how its multiplicities are written.
fn preprocessed(p: &Program) -> Trace {
    let log = log_rows(p);
    let mut t: Trace = program_columns(p).into_iter().map(|c| to_eval(c, log)).collect();
    let mut col = Col::<SimdBackend, BaseField>::zeros(1 << RC16_LOG);
    for (i, x) in rc16_column().into_iter().enumerate() { col.set(i, x); }
    t.push(CircleEvaluation::new(CanonicCoset::new(RC16_LOG).circle_domain(), col));
    t
}

fn pp_column_ids() -> Vec<PreProcessedColumnId> {
    let mut v: Vec<PreProcessedColumnId> = air::pp_ids().into_iter().map(|id| PreProcessedColumnId { id }).collect();
    v.push(PreProcessedColumnId { id: RC16_ID.into() });
    v
}

fn components(p: &Program, output: Word, rel: Rc16Rel, sums: [SecureField; 2]) -> (EvmStepComponent, Rc16Component) {
    let mut alloc = TraceLocationAllocator::new_with_preprocessed_columns(&pp_column_ids());
    let e = EvmStepComponent::new(&mut alloc, EvmStepEval { log_rows: log_rows(p), output, rel: rel.clone() }, sums[0]);
    let r = Rc16Component::new(&mut alloc, Rc16Eval { rel }, sums[1]);
    (e, r)
}

fn channel<MC: MerkleChannel>(code: &[u8], output: &Word, log: u32) -> MC::C {
    let mut ch = MC::C::default();
    ch.mix_u32s(&[0x45564d31 /* "EVM1" */, STACK_DEPTH as u32, log, code.len() as u32]);
    fri().mix_into(&mut ch);
    ch.mix_u32s(&code.iter().map(|b| *b as u32).collect::<Vec<_>>());
    ch.mix_u32s(output);
    ch
}

#[derive(Clone)]
pub struct EvmProof<H: MerkleHasherLifted = <DefaultMC as MerkleChannel>::H> {
    pub proof: StarkProof<H>,
    pub sums: [SecureField; 2],
}

thread_local! {
    /// TEST ONLY: corrupt one main-trace cell after honest witness generation, to check that
    /// the verifier (not the prover) rejects an invalid execution.
    pub static TAMPER_TRACE: std::cell::Cell<Option<(usize, usize, u32)>> = const { std::cell::Cell::new(None) };
}

/// Main trace (natural row order): per row s[k][j], r[j], c[j].
fn witness(p: &Program) -> (Vec<Vec<BaseField>>, Vec<u32>) {
    let n = 1usize << log_rows(p);
    let states = evm::execute(p);
    let mut cols = vec![vec![BaseField::zero(); n]; EVM_N_COLS];
    let mut rc_mult = vec![0u32; 1 << RC16_LOG];
    for i in 0..n {
        let st = states[i.min(states.len() - 1)];
        for k in 0..STACK_DEPTH { for j in 0..N_LIMBS { cols[k * N_LIMBS + j][i] = bf(st[k][j]); } }
        if let Some(op @ (Op::Add | Op::Sub)) = p.ops.get(i) {
            let (r, c) = match op {
                Op::Add => evm::add_with_carries(&st[0], &st[1]),
                _ => { let r = evm::sub(&st[0], &st[1]); let (a, c) = evm::add_with_carries(&r, &st[1]); debug_assert_eq!(a, st[0]); (r, c) }
            };
            for j in 0..N_LIMBS {
                cols[STACK_DEPTH * N_LIMBS + j][i] = bf(r[j]);
                cols[STACK_DEPTH * N_LIMBS + N_LIMBS + j][i] = bf(c[j]);
                rc_mult[r[j] as usize] += 1;
            }
        }
    }
    if let Some((col, row, v)) = TAMPER_TRACE.with(|t| t.get()) { cols[col][row] = bf(v); }
    (cols, rc_mult)
}

/// LogUp interaction columns for the EvmStep side (one column per looked-up limb).
fn evm_interaction(pp: &[Vec<BaseField>], main: &[Vec<BaseField>], log: u32, rel: &Rc16Rel) -> (Trace, SecureField) {
    // Work in storage (bit-reversed) order, consistent with the committed columns.
    let br = |v: &Vec<BaseField>| { let mut v = v.clone(); bit_reverse_coset_to_circle_domain_order(&mut v); v };
    let mult: Vec<BaseField> = { let a = br(&pp[1]); let s = br(&pp[2]); a.iter().zip(&s).map(|(x, y)| *x + *y).collect() };
    let mut g = LogupTraceGenerator::new(log);
    for j in 0..N_LIMBS {
        let r = br(&main[STACK_DEPTH * N_LIMBS + j]);
        g.col_from_iter((0..1usize << (log - 4)).map(|v| {
            let m = PackedBaseField::from_array(std::array::from_fn(|k| mult[16 * v + k]));
            let x = PackedBaseField::from_array(std::array::from_fn(|k| r[16 * v + k]));
            (PackedSecureField::from(m), rel.combine(&[x]))
        }));
    }
    g.finalize_last()
}

fn rc_interaction(mult: &[u32], rel: &Rc16Rel) -> (Trace, SecureField) {
    let mut g = LogupTraceGenerator::new(RC16_LOG);
    g.col_from_iter((0..1usize << (RC16_LOG - 4)).map(|v| {
        let m = PackedBaseField::from_array(std::array::from_fn(|k| bf(mult[16 * v + k])));
        let x = PackedBaseField::from_array(std::array::from_fn(|k| bf((16 * v + k) as u32)));
        (-PackedSecureField::from(m), rel.combine(&[x]))
    }));
    g.finalize_last()
}

/// Prove that executing `code` ends with `output` on top of the stack.
pub fn prove_evm(code: &[u8]) -> Result<(Word, EvmProof), String> { prove_evm_with::<DefaultMC>(code) }

pub fn prove_evm_with<MC: MerkleChannel>(code: &[u8]) -> Result<(Word, EvmProof<MC::H>), String>
where SimdBackend: BackendForChannel<MC> {
    let p = evm::parse(code).map_err(|e| format!("{e:?}"))?;
    let output = *evm::execute(&p).last().unwrap().first().unwrap();
    let log = log_rows(&p);
    let cfg = config(log);
    let twiddles = SimdBackend::precompute_twiddles(CanonicCoset::new(log.max(RC16_LOG) + 1 + cfg.fri_params.log_blowup_factor).circle_domain().half_coset);
    let ch = &mut channel::<MC>(code, &output, log);
    let mut pcs = CommitmentSchemeProver::<SimdBackend, MC>::new(cfg, &twiddles);
    pcs.set_store_polynomials_coefficients();

    let pp_nat = program_columns(&p);
    let mut b = pcs.tree_builder(); b.extend_evals(preprocessed(&p)); b.commit(ch);

    let (main, rc_mult) = witness(&p);
    let mut rc_col = Col::<SimdBackend, BaseField>::zeros(1 << RC16_LOG);
    for (i, m) in rc_mult.iter().enumerate() { rc_col.set(i, bf(*m)); }
    let mut b = pcs.tree_builder();
    b.extend_evals(main.iter().cloned().map(|c| to_eval(c, log)).collect::<Vec<_>>());
    b.extend_evals(vec![CircleEvaluation::new(CanonicCoset::new(RC16_LOG).circle_domain(), rc_col)]);
    b.commit(ch);

    let rel = Rc16Rel::draw(ch);
    let (ie, se) = evm_interaction(&pp_nat, &main, log, &rel);
    let (ir, sr) = rc_interaction(&rc_mult, &rel);
    ch.mix_felts(&[se, sr]);
    let mut b = pcs.tree_builder(); b.extend_evals(ie); b.extend_evals(ir); b.commit(ch);

    let (e, r) = components(&p, output, rel, [se, sr]);
    let proof = prove::<SimdBackend, MC>(&[&e, &r], ch, pcs).map_err(|e| format!("{e:?}"))?;
    Ok((output, EvmProof { proof, sums: [se, sr] }))
}

/// Root of the preprocessed tree for `code`. The verifier recomputes it from the bytecode (an
/// on-chain verifier would pin it per contract, like PROOF2 pins its program hash).
pub fn expected_preprocessed_root<MC: MerkleChannel>(p: &Program) -> <MC::H as MerkleHasherLifted>::Hash
where SimdBackend: BackendForChannel<MC> {
    let log = log_rows(p);
    let cfg = config(log);
    let twiddles = SimdBackend::precompute_twiddles(CanonicCoset::new(log.max(RC16_LOG) + 1 + cfg.fri_params.log_blowup_factor).circle_domain().half_coset);
    let mut pcs = CommitmentSchemeProver::<SimdBackend, MC>::new(cfg, &twiddles);
    let ch = &mut MC::C::default();
    let mut b = pcs.tree_builder(); b.extend_evals(preprocessed(p)); b.commit(ch);
    pcs.roots()[0]
}

pub fn verify_evm(code: &[u8], output: &Word, proof: &EvmProof) -> Result<(), String> { verify_evm_with::<DefaultMC>(code, output, proof) }

pub fn verify_evm_with<MC: MerkleChannel>(code: &[u8], output: &Word, bundle: &EvmProof<MC::H>) -> Result<(), String>
where SimdBackend: BackendForChannel<MC> {
    let p = evm::parse(code).map_err(|e| format!("{e:?}"))?;
    let log = log_rows(&p);
    if output.iter().any(|l| *l >= 1 << 16) { return Err("output limb out of range".into()); }
    if bundle.proof.config != config(log) { return Err("wrong PCS config".into()); }
    if bundle.proof.commitments.len() != 4 || bundle.proof.commitments[0] != expected_preprocessed_root::<MC>(&p) {
        return Err("wrong preprocessed (program) commitment".into());
    }
    if bundle.sums[0] + bundle.sums[1] != SecureField::zero() { return Err("unbalanced range-check lookup".into()); }
    let ch = &mut channel::<MC>(code, output, log);
    let pcs = &mut CommitmentSchemeVerifier::<MC>::new(config(log));
    let (e, r) = components(&p, *output, Rc16Rel::dummy(), bundle.sums);
    let (se, sr) = (e.trace_log_degree_bounds(), r.trace_log_degree_bounds());
    for i in 0..2 { pcs.commit(bundle.proof.commitments[i], &[se[i].clone(), sr[i].clone()].concat(), ch); }
    let rel = Rc16Rel::draw(ch);
    ch.mix_felts(&bundle.sums);
    pcs.commit(bundle.proof.commitments[2], &[se[2].clone(), sr[2].clone()].concat(), ch);
    let (e, r) = components(&p, *output, rel, bundle.sums);
    verify(&[&e, &r], ch, pcs, bundle.proof.clone()).map_err(|e| format!("{e:?}"))
}

/// Directory of the derive execution fixtures (`<step>.prestate.txt` + `<step>.tx.json`):
/// `solidity/test/fixtures/exec` (Solidity derives) by default, or `$FIXTURES` —
/// `FIXTURES=yul` selects `solidity/test/fixtures/exec_yul` (the Yul derives, M11).
pub fn fixture_dir() -> std::path::PathBuf {
    let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("solidity/test/fixtures");
    match std::env::var("FIXTURES").as_deref() {
        Ok("yul") => base.join("exec_yul"),
        // M17: derives called on VeilPool (its Yul modules), solidity/test/PoolFlow.t.sol DUMP_EXEC=1
        Ok("pool") => base.join("exec_pool"),
        // M21: the steps beyond the Cairo vectors (carol, a third user), DUMP_EXEC_MORE=1
        Ok("pool_more") => base.join("exec_pool_more"),
        // the same two sets with derive hints (DERIVE_HINTS.md): calldata + module code of today
        Ok("pool_h") => base.join("exec_pool_h"),
        Ok("pool_more_h") => base.join("exec_pool_more_h"),
        Ok(d) if !d.is_empty() => std::path::PathBuf::from(d),
        _ => base.join("exec"),
    }
}
