//! M20: the outer (Keccak) proof's witness in bounded memory, the same proof bytes.
//!
//! What it replaces, measured on `prove_evm venue_fill` (HANDOFF §4 M20): circuit_prover's
//! `write_trace` builds the base trace of all 11 circuit components at once AND the lookup data of
//! their interaction trace, and that lookup data stays alive until `write_interaction_trace`, i.e.
//! across the main commitment — 3.59 GB of live heap at its peak (the process peak), of which the
//! `blake_g_gate` component (2^21 rows) alone is ≈ 1.9 GB: its 52 base columns (436 MB), its
//! lookup data (26 tuples per row, 872 MB) and its xor sub-component inputs (403 MB).
//!
//! Here, with the same public component functions of `circuit_prover::witness::components`:
//!   - pass 1 ([`base_trace`]): one component at a time; `blake_g_gate` a chunk of rows at a time
//!     — its witness is row-local (a row reads only its own preprocessed addresses and the circuit
//!     values they point to), so each chunk's base trace is copied into the full columns and its
//!     lookup data is dropped. The xor tables count the chunks' sub-component inputs exactly as
//!     they count the whole component's (sums of multiplicities). `qm_31_ops`' lookup data is
//!     dropped as well; the small components keep theirs.
//!   - pass 2 ([`interaction_trace`], after the main commitment): `qm_31_ops`' and
//!     `blake_g_gate`'s lookup data are generated again (`blake_g_gate` a chunk at a time, its xor
//!     inputs counted into throwaway tables) and turned into LogUp columns. Every LogUp column but
//!     the last holds row-local sums of fractions; the last one is a cumulative sum over the whole
//!     column, shifted by the claimed sum (`LogupTraceGenerator::finalize_last`). So each chunk's
//!     last column is un-summed back to its per-row values and the column is finalized once over
//!     all rows, with stwo's own `inclusive_prefix_sum`, exactly as `finalize_last` does it.
//!   - the preprocessed tree ([`preprocessed_tree`]) stores no column: each of its 45 columns is
//!     regrown from the verification key's preprocessed trace (resident anyway) where the proof
//!     reads it (the low-memory stwo's `TraceSource`), instead of keeping its stripe 0 (≈ 0.19 GB).
//! M31 / QM31 arithmetic is exact, so every column, root and proof byte is the one circuit_prover
//! produces (checked: the 18 exported proofs re-made byte for byte, HANDOFF §4 M20).
//!
//! Needs `PreProcessedTrace::from_columns` (`vendor/low-memory-prover/proof2-evm-witness-chunks.patch`,
//! applied by `scripts/setup-low-memory-stwo.sh`) to hand the generated code one row chunk of a
//! component's preprocessed columns.
use circuit_common::preprocessed::{PreProcessedTrace, PreprocessedCircuit};
use circuit_common::Qm31OpsTraceGenerator;
use circuit_prover::circuit_air::components as air;
use circuit_prover::witness::components::{
    blake_g_gate, eq, m_31_to_u_32, qm_31_ops, range_check_16, triple_xor, verify_bitwise_xor_12, verify_bitwise_xor_4, verify_bitwise_xor_7,
    verify_bitwise_xor_8, verify_bitwise_xor_9,
};
use circuit_verifier::circuit_claim::{CircuitClaim, CircuitInteractionClaim, CircuitInteractionElements};
use circuit_verifier::circuit_components::PerComponent;
use circuits::context::OUTPUT_START;
use num_traits::Zero;
use rayon::prelude::*;
use std::sync::Arc;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::{SecureField, QM31};
use stwo::core::pcs::PcsConfig;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::utils::{bit_reverse_index, circle_domain_index_to_coset_index};
use stwo::core::channel::MerkleChannel;
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::backend::simd::m31::{PackedBaseField, N_LANES};
use stwo::prover::backend::simd::prefix_sum::inclusive_prefix_sum;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::{BackendForChannel, Column};
use stwo::prover::mempool::BaseColumnPool;
use stwo::prover::poly::circle::{CircleCoefficients, CircleEvaluation, PolyOps};
use stwo::prover::poly::twiddles::TwiddleTree;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::{CommitmentTreeProver, SharedTraceSource, TraceSource};
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;

type Evals = Vec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>;
/// The polynomials (coefficients) of one component's columns, in its column order.
pub type Polys = Vec<CircleCoefficients<SimdBackend>>;

/// glibc's malloc serves blocks of at least this size with their own `mmap`, so a freed block goes
/// back to the kernel at once ([`release_freed_memory_at_once`]).
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const MMAP_THRESHOLD: i32 = 1 << 20;

/// Makes glibc's malloc hand freed large blocks back to the kernel when they are freed: a fixed
/// mmap threshold of 1 MiB (`mallopt(M_MMAP_THRESHOLD)`; a fixed threshold also turns off glibc's
/// dynamic one, which grows up to 32 MiB as blocks are freed). The prover's columns are 1–32 MiB
/// buffers that live for one phase; with the default, the freed ones stay in malloc's arenas as
/// holes under the next phase (measured: up to 1.1 GB of RSS over the live heap during the outer
/// proof). Allocation-only: what is computed, and the proof, does not change. Call it once, before
/// proving; a no-op off glibc.
pub fn release_freed_memory_at_once() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        unsafe extern "C" {
            safe fn mallopt(param: core::ffi::c_int, value: core::ffi::c_int) -> core::ffi::c_int;
        }
        const M_MMAP_THRESHOLD: core::ffi::c_int = -3;
        mallopt(M_MMAP_THRESHOLD, MMAP_THRESHOLD);
    }
}

// ───────────────────────────── preprocessed tree ─────────────────────────────

/// One preprocessed column of the circuit, reproduced on demand from the verification key's
/// preprocessed trace (the values `PreProcessedTrace::get_trace` commits).
struct KeyColumn {
    trace: Arc<PreProcessedTrace>,
    id: PreProcessedColumnId,
    log_size: u32,
}

impl TraceSource for KeyColumn {
    fn log_size(&self) -> u32 {
        self.log_size
    }
    fn write_values(&self, dst: &mut [BaseField]) {
        let column = self.trace.get_column(&self.id);
        assert_eq!(dst.len(), column.len());
        dst.par_iter_mut().zip(column.par_iter()).for_each(|(d, &v)| *d = BaseField::from(v));
    }
}

/// The circuit's preprocessed tree (the same root as `CommitmentTreeProver::new` over
/// `get_trace`'s columns: the same values are hashed), with no column stored: each is regrown from
/// `circuit`'s preprocessed trace where the proof reads it. It must be committed BORROWED
/// (`commit_tree(MaybeOwned::Borrowed(..))`): the scheme turns the columns of the trees it owns
/// back into coefficients for the composition.
pub fn preprocessed_tree<MC: MerkleChannel>(
    circuit: &PreprocessedCircuit,
    twiddles: &TwiddleTree<SimdBackend>,
    pool: &BaseColumnPool<SimdBackend>,
    pcs: PcsConfig,
) -> CommitmentTreeProver<SimdBackend, MC>
where
    SimdBackend: BackendForChannel<MC>,
{
    let pp = &circuit.preprocessed_trace;
    let sources: Vec<Option<SharedTraceSource>> = pp
        .ids()
        .into_iter()
        .zip(pp.log_sizes().values().copied())
        .map(|(id, log_size)| Some(Arc::new(KeyColumn { trace: pp.clone(), id, log_size }) as SharedTraceSource))
        .collect();
    let polys = SimdBackend::interpolate_columns(pp.get_trace::<SimdBackend>(), twiddles);
    CommitmentTreeProver::new_with_sources(polys, pcs.fri_params.log_blowup_factor, twiddles, false, pcs.preprocessed_lifting_log_size, pool, sources)
}

// ───────────────────────────── blake_g_gate in row chunks ─────────────────────────────

/// Rows of `blake_g_gate` generated at once (of its 2^21): a chunk's witness is ≈ 0.9 KB per row
/// (base trace, lookup data, xor inputs), ≈ 0.24 GB per chunk instead of ≈ 1.9 GB.
const BLAKE_CHUNK_LOG_ROWS: u32 = 18;

/// The preprocessed columns `blake_g_gate::write_trace` reads (circuit_common's `BlakeGGateColumns`).
const BLAKE_COLUMNS: [&str; 11] = [
    "blake_g_gate_input_addr_a",
    "blake_g_gate_input_addr_b",
    "blake_g_gate_input_addr_c",
    "blake_g_gate_input_addr_d",
    "blake_g_gate_input_addr_f0",
    "blake_g_gate_input_addr_f1",
    "blake_g_gate_output_addr_a",
    "blake_g_gate_output_addr_b",
    "blake_g_gate_output_addr_c",
    "blake_g_gate_output_addr_d",
    "blake_g_gate_multiplicity",
];

/// `blake_g_gate`'s rows and the rows of one chunk (powers of two; the chunk divides the rows).
fn blake_rows(pp: &PreProcessedTrace) -> (usize, usize) {
    let rows = pp.get_column(&PreProcessedColumnId { id: BLAKE_COLUMNS[0].to_owned() }).len();
    assert!(rows.is_power_of_two() && rows >= N_LANES, "blake_g_gate has {rows} rows");
    (rows, rows.min(1 << BLAKE_CHUNK_LOG_ROWS))
}

/// Rows `start .. start + len` of `blake_g_gate`'s preprocessed columns, as a trace of their own.
fn blake_chunk(pp: &PreProcessedTrace, start: usize, len: usize) -> PreProcessedTrace {
    PreProcessedTrace::from_columns(BLAKE_COLUMNS.iter().map(|id| {
        let id = PreProcessedColumnId { id: (*id).to_owned() };
        let column = pp.get_column(&id)[start..start + len].to_vec();
        (id, column)
    }))
}

/// The xor tables `blake_g_gate::write_trace` counts its sub-component inputs into.
struct XorTables {
    x8: verify_bitwise_xor_8::ClaimGenerator,
    x12: verify_bitwise_xor_12::ClaimGenerator,
    x4: verify_bitwise_xor_4::ClaimGenerator,
    x7: verify_bitwise_xor_7::ClaimGenerator,
    x9: verify_bitwise_xor_9::ClaimGenerator,
}

impl XorTables {
    fn new(pp: &Arc<PreProcessedTrace>) -> Self {
        XorTables {
            x8: verify_bitwise_xor_8::ClaimGenerator::new(pp.clone()),
            x12: verify_bitwise_xor_12::ClaimGenerator::new(pp.clone()),
            x4: verify_bitwise_xor_4::ClaimGenerator::new(pp.clone()),
            x7: verify_bitwise_xor_7::ClaimGenerator::new(pp.clone()),
            x9: verify_bitwise_xor_9::ClaimGenerator::new(pp.clone()),
        }
    }
}

/// Copies `src` into rows `start ..` of `dst` (whole packed words: `start` and the length are
/// multiples of `N_LANES`).
fn copy_rows(dst: &mut BaseColumn, start: usize, src: &BaseColumn) {
    assert!(start % N_LANES == 0 && src.len() % N_LANES == 0 && start + src.len() <= dst.len());
    dst.data[start / N_LANES..(start + src.len()) / N_LANES].copy_from_slice(&src.data);
}

fn evals_of(columns: Vec<BaseColumn>, log_size: u32) -> Evals {
    columns.into_iter().map(|c| CircleEvaluation::new(CanonicCoset::new(log_size).circle_domain(), c)).collect()
}

/// `blake_g_gate`'s base trace, a chunk of rows at a time; its xor inputs counted into `xor`.
fn blake_base_trace(values: &[QM31], pp: &PreProcessedTrace, xor: &XorTables) -> (Evals, u32) {
    let (rows, chunk) = blake_rows(pp);
    let mut columns: Vec<BaseColumn> = (0..air::blake_g_gate::N_TRACE_COLUMNS).map(|_| BaseColumn::zeros(rows)).collect();
    for start in (0..rows).step_by(chunk) {
        let part = blake_chunk(pp, start, chunk);
        let (trace, _claim, _lookups) = blake_g_gate::write_trace(values, &part, &xor.x8, &xor.x12, &xor.x4, &xor.x9, &xor.x7);
        drop(_lookups);
        let trace = trace.to_evals();
        assert_eq!(trace.len(), columns.len());
        for (dst, src) in columns.iter_mut().zip(&trace) {
            copy_rows(dst, start, &src.values);
        }
    }
    // the component's log size as `blake_g_gate::write_trace` computes it for all its rows
    let log_size = std::cmp::max(rows.next_power_of_two(), N_LANES).ilog2();
    (evals_of(columns, log_size), log_size)
}

/// The per-row values a column of `LogupTraceGenerator::finalize_last` was made from: its
/// cumulative sum (in coset order, see stwo's `inclusive_prefix_sum`) taken back, plus the shift
/// (`claimed_sum / 2^log_size`, one coordinate) it subtracted.
fn undo_cumsum(column: &BaseColumn, shift: BaseField) -> BaseColumn {
    let n = column.len();
    let log = n.ilog2();
    let stored = column.to_cpu();
    let coset_index = |s: usize| circle_domain_index_to_coset_index(bit_reverse_index(s, log), log);
    let mut cumsum = vec![BaseField::zero(); n];
    for (s, &v) in stored.iter().enumerate() {
        cumsum[coset_index(s)] = v;
    }
    (0..n)
        .map(|s| {
            let t = coset_index(s);
            let prev = if t == 0 { BaseField::zero() } else { cumsum[t - 1] };
            cumsum[t] - prev + shift
        })
        .collect()
}

/// `blake_g_gate`'s interaction trace, its lookup data generated again a chunk of rows at a time.
fn blake_interaction_trace(values: &[QM31], pp: &Arc<PreProcessedTrace>, lookup: &circuit_verifier::relations::CommonLookupElements) -> (Evals, SecureField) {
    let (rows, chunk) = blake_rows(pp);
    let log_rows = rows.ilog2();
    // the chunks' xor inputs were counted in pass 1: these tables are thrown away
    let scratch_xor = XorTables::new(pp);
    let mut columns: Vec<BaseColumn> = vec![];
    let mut chunk_sums = SecureField::zero();
    for start in (0..rows).step_by(chunk) {
        let part = blake_chunk(pp, start, chunk);
        let (trace, _claim, lookups) =
            blake_g_gate::write_trace(values, &part, &scratch_xor.x8, &scratch_xor.x12, &scratch_xor.x4, &scratch_xor.x9, &scratch_xor.x7);
        drop(trace);
        let (interaction, claim) = lookups.write_interaction_trace(lookup);
        let n = interaction.len();
        assert!(n >= 4 && n % 4 == 0);
        if columns.is_empty() {
            columns = (0..n).map(|_| BaseColumn::zeros(rows)).collect();
        }
        assert_eq!(n, columns.len());
        // the last QM31 column (4 coordinates) is this chunk's own cumulative sum
        let shift = (claim.claimed_sum / BaseField::from_u32_unchecked(chunk as u32)).to_m31_array();
        for (j, (dst, src)) in columns.iter_mut().zip(&interaction).enumerate() {
            if j >= n - 4 {
                copy_rows(dst, start, &undo_cumsum(&src.values, shift[j - (n - 4)]));
            } else {
                copy_rows(dst, start, &src.values);
            }
        }
        chunk_sums += claim.claimed_sum;
    }
    drop(scratch_xor);
    // the last column over all rows: LogupTraceGenerator::finalize_last
    let n = columns.len();
    let coordinate_sums: [BaseField; 4] = std::array::from_fn(|i| columns[n - 4 + i].data.iter().copied().sum::<PackedBaseField>().pointwise_sum());
    let claimed_sum = SecureField::from_m31_array(coordinate_sums);
    assert_eq!(claimed_sum, chunk_sums, "blake_g_gate: the chunks' claimed sums do not add up");
    let cumsum_shift = (claimed_sum / BaseField::from_u32_unchecked(1 << log_rows)).to_m31_array();
    for i in 0..4 {
        let mut column = std::mem::replace(&mut columns[n - 4 + i], BaseColumn::zeros(0));
        let shift = PackedBaseField::broadcast(cumsum_shift[i]);
        column.data.par_iter_mut().for_each(|x| *x -= shift);
        columns[n - 4 + i] = inclusive_prefix_sum(column);
    }
    (evals_of(columns, log_rows), claimed_sum)
}

// ───────────────────────────── the two passes ─────────────────────────────

/// What pass 2 needs from pass 1: the lookup data of the components small enough to keep (all
/// but `qm_31_ops` and `blake_g_gate`, which pass 2 regenerates).
pub struct KeptLookups {
    eq: eq::LookupData,
    triple_xor: triple_xor::InteractionClaimGenerator,
    m_31_to_u_32: m_31_to_u_32::InteractionClaimGenerator,
    verify_bitwise_xor_8: verify_bitwise_xor_8::InteractionClaimGenerator,
    verify_bitwise_xor_12: verify_bitwise_xor_12::InteractionClaimGenerator,
    verify_bitwise_xor_4: verify_bitwise_xor_4::InteractionClaimGenerator,
    verify_bitwise_xor_7: verify_bitwise_xor_7::InteractionClaimGenerator,
    verify_bitwise_xor_9: verify_bitwise_xor_9::InteractionClaimGenerator,
    range_check_16: range_check_16::InteractionClaimGenerator,
}

/// The base trace: what circuit_prover's `write_trace` returns (claim, component log sizes, the
/// polynomials it extends the tree builder with, in this order) plus [`KeptLookups`].
pub struct BaseTrace {
    pub claim: CircuitClaim,
    pub log_sizes: PerComponent<u32>,
    pub polys: PerComponent<Polys>,
    pub kept: KeptLookups,
}

/// Pass 1: circuit_prover's `write_trace` (the same columns, claim and log sizes), one component
/// at a time, `blake_g_gate` in row chunks, the big lookup data dropped.
pub fn base_trace(values: &[QM31], pp: &Arc<PreProcessedTrace>, n_outputs: usize, qm31: &Qm31OpsTraceGenerator, twiddles: &TwiddleTree<SimdBackend>) -> BaseTrace {
    let ppr = pp.as_ref();
    let interpolate = |evals: Evals| SimdBackend::interpolate_columns(evals, twiddles);
    let xor = XorTables::new(pp);
    let rc = range_check_16::ClaimGenerator::new(pp.clone());
    // blake_g_gate, triple_xor and m_31_to_u_32 count their inputs into the xor / range-check
    // tables, which are written after them (as in `write_trace`)
    let (blake, blake_log_size) = blake_base_trace(values, ppr, &xor);
    let blake = interpolate(blake);
    let (trace, triple_xor_claim, triple_xor_lookups) = triple_xor::write_trace(values, ppr, &xor.x8);
    let triple_xor = interpolate(trace.to_evals());
    let (trace, m_31_to_u_32_claim, m_31_to_u_32_lookups) = m_31_to_u_32::write_trace(values, ppr, &rc);
    let m_31_to_u_32 = interpolate(trace.to_evals());
    let (trace, qm_31_ops_log_size, qm_31_ops_lookups) = qm_31_ops::write_trace(values, ppr, qm31);
    drop(qm_31_ops_lookups);
    let qm_31_ops = interpolate(trace.to_evals());
    let (trace, eq_log_size, eq_lookups) = eq::write_trace(values, ppr);
    let eq = interpolate(trace.to_evals());
    let XorTables { x8, x12, x4, x7, x9 } = xor;
    let (trace, _, x8_lookups) = x8.write_trace();
    let verify_bitwise_xor_8 = interpolate(trace.to_evals());
    let (trace, _, x12_lookups) = x12.write_trace();
    let verify_bitwise_xor_12 = interpolate(trace);
    let (trace, _, x4_lookups) = x4.write_trace();
    let verify_bitwise_xor_4 = interpolate(trace.to_evals());
    let (trace, _, x7_lookups) = x7.write_trace();
    let verify_bitwise_xor_7 = interpolate(trace.to_evals());
    let (trace, _, x9_lookups) = x9.write_trace();
    let verify_bitwise_xor_9 = interpolate(trace.to_evals());
    let (trace, _, rc_lookups) = rc.write_trace();
    let range_check_16 = interpolate(trace.to_evals());
    let log_sizes = PerComponent {
        eq: eq_log_size,
        qm_31_ops: qm_31_ops_log_size,
        triple_xor: triple_xor_claim.log_size,
        m_31_to_u_32: m_31_to_u_32_claim.log_size,
        blake_g_gate: blake_log_size,
        verify_bitwise_xor_8: air::verify_bitwise_xor_8::LOG_SIZE,
        verify_bitwise_xor_12: air::verify_bitwise_xor_12::LOG_SIZE,
        verify_bitwise_xor_4: air::verify_bitwise_xor_4::LOG_SIZE,
        verify_bitwise_xor_7: air::verify_bitwise_xor_7::LOG_SIZE,
        verify_bitwise_xor_9: air::verify_bitwise_xor_9::LOG_SIZE,
        range_check_16: air::range_check_16::LOG_SIZE,
    };
    let polys = PerComponent {
        eq,
        qm_31_ops,
        triple_xor,
        m_31_to_u_32,
        blake_g_gate: blake,
        verify_bitwise_xor_8,
        verify_bitwise_xor_12,
        verify_bitwise_xor_4,
        verify_bitwise_xor_7,
        verify_bitwise_xor_9,
        range_check_16,
    };
    let kept = KeptLookups {
        eq: eq_lookups,
        triple_xor: triple_xor_lookups,
        m_31_to_u_32: m_31_to_u_32_lookups,
        verify_bitwise_xor_8: x8_lookups,
        verify_bitwise_xor_12: x12_lookups,
        verify_bitwise_xor_4: x4_lookups,
        verify_bitwise_xor_7: x7_lookups,
        verify_bitwise_xor_9: x9_lookups,
        range_check_16: rc_lookups,
    };
    let output_values = (OUTPUT_START..(OUTPUT_START + n_outputs)).map(|addr| values[addr]).collect();
    BaseTrace { claim: CircuitClaim { output_values }, log_sizes, polys, kept }
}

/// Pass 2: circuit_prover's `write_interaction_trace` (the same columns and claimed sums), the
/// lookup data of `qm_31_ops` and `blake_g_gate` generated again.
pub fn interaction_trace(
    values: &[QM31],
    pp: &Arc<PreProcessedTrace>,
    qm31: &Qm31OpsTraceGenerator,
    log_sizes: &PerComponent<u32>,
    kept: KeptLookups,
    elements: &CircuitInteractionElements,
    twiddles: &TwiddleTree<SimdBackend>,
) -> (PerComponent<Polys>, CircuitInteractionClaim) {
    let interpolate = |evals: Evals| SimdBackend::interpolate_columns(evals, twiddles);
    let lookup = &elements.common_lookup_elements;
    let (trace, qm_31_ops_log_size, qm_31_ops_lookups) = qm_31_ops::write_trace(values, pp.as_ref(), qm31);
    assert_eq!(qm_31_ops_log_size, log_sizes.qm_31_ops);
    drop(trace);
    let (trace, qm_31_ops_sum) = qm_31_ops::write_interaction_trace(qm_31_ops_log_size, qm_31_ops_lookups, lookup);
    let qm_31_ops = interpolate(trace);
    let (trace, blake_g_gate_sum) = blake_interaction_trace(values, pp, lookup);
    let blake_g_gate = interpolate(trace);
    let KeptLookups { eq: eq_lookups, triple_xor, m_31_to_u_32, verify_bitwise_xor_8, verify_bitwise_xor_12, verify_bitwise_xor_4, verify_bitwise_xor_7, verify_bitwise_xor_9, range_check_16 } =
        kept;
    let (trace, eq_sum) = eq::write_interaction_trace(log_sizes.eq, eq_lookups, lookup);
    let eq = interpolate(trace);
    let (trace, triple_xor_claim) = triple_xor.write_interaction_trace(lookup);
    let triple_xor = interpolate(trace);
    let (trace, m_31_to_u_32_claim) = m_31_to_u_32.write_interaction_trace(lookup);
    let m_31_to_u_32 = interpolate(trace);
    let (trace, x8_claim) = verify_bitwise_xor_8.write_interaction_trace(lookup);
    let verify_bitwise_xor_8 = interpolate(trace);
    let (trace, x12_claim) = verify_bitwise_xor_12.write_interaction_trace(lookup);
    let verify_bitwise_xor_12 = interpolate(trace);
    let (trace, x4_claim) = verify_bitwise_xor_4.write_interaction_trace(lookup);
    let verify_bitwise_xor_4 = interpolate(trace);
    let (trace, x7_claim) = verify_bitwise_xor_7.write_interaction_trace(lookup);
    let verify_bitwise_xor_7 = interpolate(trace);
    let (trace, x9_claim) = verify_bitwise_xor_9.write_interaction_trace(lookup);
    let verify_bitwise_xor_9 = interpolate(trace);
    let (trace, rc_claim) = range_check_16.write_interaction_trace(lookup);
    let range_check_16 = interpolate(trace);
    let polys = PerComponent {
        eq,
        qm_31_ops,
        triple_xor,
        m_31_to_u_32,
        blake_g_gate,
        verify_bitwise_xor_8,
        verify_bitwise_xor_12,
        verify_bitwise_xor_4,
        verify_bitwise_xor_7,
        verify_bitwise_xor_9,
        range_check_16,
    };
    let claimed_sums = PerComponent {
        eq: eq_sum,
        qm_31_ops: qm_31_ops_sum,
        triple_xor: triple_xor_claim.claimed_sum,
        m_31_to_u_32: m_31_to_u_32_claim.claimed_sum,
        blake_g_gate: blake_g_gate_sum,
        verify_bitwise_xor_8: x8_claim.claimed_sum,
        verify_bitwise_xor_12: x12_claim.claimed_sum,
        verify_bitwise_xor_4: x4_claim.claimed_sum,
        verify_bitwise_xor_7: x7_claim.claimed_sum,
        verify_bitwise_xor_9: x9_claim.claimed_sum,
        range_check_16: rc_claim.claimed_sum,
    };
    (polys, CircuitInteractionClaim { claimed_sums })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `undo_cumsum` inverts `finalize_last`'s shift + prefix sum (stwo's `inclusive_prefix_sum`,
    /// both its fast and slow paths) exactly.
    #[test]
    fn undo_cumsum_inverts_the_logup_cumulative_sum() {
        let mut x = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            BaseField::from_u32_unchecked((x % ((1 << 31) - 1)) as u32)
        };
        for log in [4, 5, 6, 10, 14] {
            let values: BaseColumn = (0..1 << log).map(|_| next()).collect();
            let shift = next();
            let mut shifted = values.clone();
            shifted.data.iter_mut().for_each(|v| *v -= PackedBaseField::broadcast(shift));
            let cumsum = inclusive_prefix_sum(shifted);
            assert_eq!(undo_cumsum(&cumsum, shift).to_cpu(), values.to_cpu(), "log size {log}");
        }
    }
}
