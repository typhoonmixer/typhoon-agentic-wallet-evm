//! M18 — the Solidity verifier's side of Keccak outer proofs (`p2k`).
//!
//! - [`Layout`]: what the Solidity verifier hardcodes, derived from the verification key: the
//!   VK root, the circuit hash, the component log sizes, the column layout of the four committed
//!   trees (preprocessed, main, interaction, composition), the sample structure (mask offsets)
//!   and the FRI layer structure.
//! - [`encode_proof`] / [`decode_proof`]: the calldata format the Solidity verifier reads. Every
//!   integer is big-endian and every value is laid out exactly as it is hashed (a Merkle leaf is
//!   the contiguous row of a query; a channel mix is a contiguous calldata slice), so the
//!   contract hashes calldata in place.
//! - [`check_mirrors`]: the verifier's DEEP-quotient and FRI algorithms as the Solidity code
//!   computes them (batched quotients, coset folds), checked against stwo's own functions.
//! - [`checkpoints`]: the transcript of a verification replayed with stwo's primitives
//!   (channel digest after each step, challenges, OODS point, queries, quotients, FRI folds),
//!   for step-by-step comparison in Foundry.
//! - [`gen_air`]: the composition-polynomial evaluation at the OODS point, generated from
//!   stwo's symbolic `ExprEvaluator` for the circuit's 11 components (Yul), with a Rust
//!   evaluator of the same IR checked against stwo's `eval_composition_polynomial_at_point`.
use crate::p2::circuit_pcs;
use crate::p2k::KeccakKey;
use circuit_prover::circuit_air::circuit_components::CircuitComponents;
use circuit_prover::circuit_hash::compute_circuit_hash;
use circuit_verifier::circuit_claim::{column_log_sizes_per_tree, CircuitInteractionClaim, CircuitInteractionElements};
use circuit_verifier::circuit_components::{PerComponent, COMPONENT_NAMES, N_COMPONENTS};
use circuit_verifier::relations::CommonLookupElements;
use circuit_verifier::statement::{all_circuit_components, circuit_component_log_sizes};
use circuits::ivalue::NoValue;
use num_traits::{One, Zero};
use serde_json::{json, Value};
use stwo::core::air::Components;
use stwo::core::channel::{Channel, Keccak256Channel, MerkleChannel};
use stwo::core::circle::{CirclePoint, Coset};
use stwo::core::constraints::coset_vanishing;
use stwo::core::fields::cm31::CM31;
use stwo::core::fields::m31::{M31, P};
use stwo::core::fields::qm31::{SecureField, QM31};
use stwo::core::fields::{ComplexConjugate, FieldExpOps};
use stwo::core::fri::{fold_circle_into_line, fold_coset, FriLayerProof, FriProof};
use stwo::core::pcs::quotients::{fri_answers, CommitmentSchemeProof, PointSample};
use stwo::core::pcs::TreeVec;
use stwo::core::poly::circle::{CanonicCoset, CircleDomain};
use stwo::core::poly::line::{LineDomain, LinePoly};
use stwo::core::proof::StarkProof;
use stwo::core::queries::{draw_queries, Queries};
use stwo::core::utils::bit_reverse_index;
use stwo::core::vcs::blake2_hash::Blake2sHash;
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
use stwo::core::vcs_lifted::verifier::MerkleDecommitmentLifted;

pub const N_TREES: usize = 4;
/// Number of FRI inner layers of the outer proof (fixed by the PCS config and the trace size).
pub const N_INNER: usize = 5;

/// What the Solidity verifier hardcodes about the outer circuit.
#[derive(Clone, Debug)]
pub struct Layout {
    pub vk_root: [u8; 32],
    /// blake2s(log_blowup || component log sizes || VK root): mixed into the transcript.
    pub circuit_hash: [u8; 32],
    pub log_blowup: u32,
    /// Largest trace log size (the composition / vanishing domain): 21.
    pub trace_log: u32,
    /// Height of every committed tree: trace_log + log_blowup = 23.
    pub lifting: u32,
    pub comp_names: Vec<String>,
    pub comp_log_sizes: Vec<u32>,
    pub comp_trace_cols: Vec<usize>,
    pub comp_inter_cols: Vec<usize>,
    pub pp_ids: Vec<String>,
    /// [tree][column] trace log size (before blowup), in commit (column) order.
    pub col_log: Vec<Vec<u32>>,
    /// [tree][column] mask offsets: one sampled value per offset (0 = OODS point, -1 = previous row).
    pub offsets: Vec<Vec<Vec<isize>>>,
    /// [tree][leaf position] -> column: a Merkle leaf lists the columns sorted by log size (stable).
    pub leaf_order: Vec<Vec<usize>>,
    /// [tree][column] -> leaf position.
    pub leaf_pos: Vec<Vec<usize>>,
    /// [tree][column] -> flat index of the column's first sampled value.
    pub sv_index: Vec<Vec<usize>>,
    pub n_sv: usize,
    pub fri: FriShape,
}

/// FRI layer structure: first layer on the lifting domain, then the inner layers.
#[derive(Clone, Debug)]
pub struct FriShape {
    pub fold_step: u32,
    pub n_queries: usize,
    pub pow_bits: u32,
    /// (line-domain log size, fold step) of each inner layer
    pub inner: Vec<(u32, u32)>,
    pub last_domain_log: u32,
}

pub fn layout(key: &KeccakKey) -> Layout {
    let pp = key.circuit.preprocessed_trace.log_sizes();
    let comps = all_circuit_components::<NoValue>();
    let logs = circuit_component_log_sizes(&comps, &pp);
    let trace_log = key.circuit.trace_log_size();
    let pcs = circuit_pcs(trace_log);
    let log_blowup = pcs.fri_params.log_blowup_factor;
    let lifting = pcs.trace_lifting_log_size;
    assert_eq!(pcs.preprocessed_lifting_log_size, lifting, "preprocessed tree lifted like the others");
    assert_eq!(lifting, trace_log + log_blowup);
    let circuit_hash = compute_circuit_hash(&logs, log_blowup, Blake2sHash(key.root.0)).0;
    let mut comp_trace_cols = vec![];
    let mut comp_inter_cols = vec![];
    for c in all_circuit_components::<NoValue>().into_array() {
        comp_trace_cols.push(c.trace_columns());
        comp_inter_cols.push(c.interaction_columns());
    }
    let [tl, il] = column_log_sizes_per_tree(&logs);
    let pp_log: Vec<u32> = pp.values().copied().collect();
    let col_log = vec![pp_log.clone(), tl.clone(), il.clone(), vec![trace_log; 8]];

    // mask structure, from stwo's own components (dummy elements / sums: only the shape is read)
    let ie = CircuitInteractionElements { common_lookup_elements: CommonLookupElements::dummy() };
    let ic = CircuitInteractionClaim { claimed_sums: PerComponent::default() };
    let cc = CircuitComponents::new(&ie, &ic, &logs, &key.circuit.preprocessed_trace.ids());
    let cv = Components { components: cc.components(), n_preprocessed_columns: pp_log.len() };
    let z = CirclePoint::<SecureField>::get_point(98765);
    let g = CanonicCoset::new(trace_log).step();
    let zm = z + g.conjugate().into_ef();
    let mp = cv.mask_points(z, trace_log, true);
    assert_eq!(mp.len(), 3);
    let off = |pts: &Vec<CirclePoint<SecureField>>| -> Vec<isize> {
        pts.iter().map(|p| if *p == z { 0 } else if *p == zm { -1 } else { panic!("unexpected mask point") }).collect()
    };
    let mut offsets: Vec<Vec<Vec<isize>>> = mp.iter().map(|t| t.iter().map(off).collect()).collect();
    offsets.push(vec![vec![0]; 8]);
    for t in 0..N_TREES {
        assert_eq!(offsets[t].len(), col_log[t].len(), "tree {t}: mask columns vs committed columns");
        for o in &offsets[t] {
            assert!(*o == vec![0] || *o == vec![-1, 0], "tree {t}: unsupported mask offsets {o:?}");
        }
    }
    let mut leaf_order = vec![];
    let mut leaf_pos = vec![];
    for t in 0..N_TREES {
        let mut ord: Vec<usize> = (0..col_log[t].len()).collect();
        ord.sort_by_key(|&c| col_log[t][c]); // stable, as the lifted Merkle tree sorts its columns
        let mut inv = vec![0; ord.len()];
        for (k, &c) in ord.iter().enumerate() {
            inv[c] = k;
        }
        leaf_order.push(ord);
        leaf_pos.push(inv);
    }
    let mut sv_index = vec![];
    let mut n_sv = 0;
    for t in 0..N_TREES {
        let mut v = vec![];
        for o in &offsets[t] {
            v.push(n_sv);
            n_sv += o.len();
        }
        sv_index.push(v);
    }
    // FRI shape (FriVerifier::commit)
    let fp = pcs.fri_params;
    let mut inner = vec![];
    let mut bound = (lifting - log_blowup) - fp.fold_step;
    let mut dom = bound + log_blowup;
    while bound > fp.log_last_layer_degree_bound {
        let f = std::cmp::min(fp.fold_step, bound - fp.log_last_layer_degree_bound);
        inner.push((dom, f));
        bound -= f;
        dom -= f;
    }
    assert_eq!(inner.len(), N_INNER);
    let fri = FriShape { fold_step: fp.fold_step, n_queries: fp.n_queries, pow_bits: fp.pow_bits, inner, last_domain_log: dom };
    Layout {
        vk_root: key.root.0,
        circuit_hash,
        log_blowup,
        trace_log,
        lifting,
        comp_names: COMPONENT_NAMES.iter().map(|s| s.to_string()).collect(),
        comp_log_sizes: logs.into_array().to_vec(),
        comp_trace_cols,
        comp_inter_cols,
        pp_ids: key.circuit.preprocessed_trace.ids().iter().map(|i| i.id.clone()).collect(),
        col_log,
        offsets,
        leaf_order,
        leaf_pos,
        sv_index,
        n_sv,
        fri,
    }
}

// ───────────────────────────── calldata encoding ─────────────────────────────

fn put_qm31(o: &mut Vec<u8>, q: &QM31) {
    for m in q.to_m31_array() {
        o.extend(m.0.to_be_bytes());
    }
}

/// The parts of an outer proof the Solidity verifier reads (the claim is not one: the verifier
/// rebuilds it from the statement digest it computes).
#[derive(Clone, Debug)]
pub struct Parts {
    pub interaction_pow: u64,
    pub claimed_sums: [QM31; N_COMPONENTS],
    pub stark: StarkProof<Keccak256MerkleHasher>,
}

pub fn parts_of(p: &crate::p2k::KeccakCircuitProof) -> Parts {
    assert_eq!(p.channel_salt, 0, "the Solidity verifier fixes the channel salt to 0");
    Parts { interaction_pow: p.interaction_pow_nonce, claimed_sums: p.interaction_claim.claimed_sums.into_array(), stark: p.stark_proof.proof.clone() }
}

/// The calldata format of the Solidity verifier (`solidity/src/verifier/StwoVerifier.sol`):
///
/// ```text
///   u64  interaction PoW nonce
///   11 × QM31  claimed sums (component order)            QM31 = 4 × u32 (c0, c1, c2, c3)
///   4 × bytes32  commitments (preprocessed, main, interaction, composition)
///   u64  OODS PoW nonce
///   N_SV × QM31  sampled values (tree, column, sample)
///   bytes32  FRI first-layer commitment, 5 × bytes32 inner-layer commitments
///   QM31  last-layer polynomial (1 coefficient), u64 FRI PoW nonce
///   u32  nq = number of distinct queries
///   per tree: nq rows × n_cols × u32  queried values (row = Merkle leaf: columns by log size)
///   per tree: u32 n, n × bytes32  Merkle witness
///   FRI first layer, then each inner layer: u32 n, n × QM31 witness; u32 m, m × bytes32 Merkle witness
/// ```
pub fn encode_proof(lay: &Layout, parts: &Parts) -> Vec<u8> {
    let sp = &parts.stark;
    let mut o = vec![];
    o.extend(parts.interaction_pow.to_be_bytes());
    for q in &parts.claimed_sums {
        put_qm31(&mut o, q);
    }
    assert_eq!(sp.commitments.len(), N_TREES);
    for c in sp.commitments.iter() {
        o.extend(c.0);
    }
    o.extend(sp.oods_proof_of_work.to_be_bytes());
    assert_eq!(sp.sampled_values.len(), N_TREES);
    for t in 0..N_TREES {
        assert_eq!(sp.sampled_values[t].len(), lay.offsets[t].len());
        for (c, vals) in sp.sampled_values[t].iter().enumerate() {
            assert_eq!(vals.len(), lay.offsets[t][c].len(), "sample structure");
            for v in vals {
                put_qm31(&mut o, v);
            }
        }
    }
    let fri = &sp.fri_proof;
    assert_eq!(fri.inner_layers.len(), N_INNER);
    o.extend(fri.first_layer.commitment.0);
    for l in &fri.inner_layers {
        o.extend(l.commitment.0);
    }
    assert_eq!(fri.last_layer_poly.len(), 1, "last layer degree bound 1");
    put_qm31(&mut o, &fri.last_layer_poly[0]);
    o.extend(fri.proof_of_work.to_be_bytes());
    let nq = sp.queried_values[0][0].len();
    o.extend((nq as u32).to_be_bytes());
    for t in 0..N_TREES {
        assert_eq!(sp.queried_values[t].len(), lay.col_log[t].len());
        for q in 0..nq {
            for &c in &lay.leaf_order[t] {
                assert_eq!(sp.queried_values[t][c].len(), nq);
                o.extend(sp.queried_values[t][c][q].0.to_be_bytes());
            }
        }
    }
    for t in 0..N_TREES {
        let w = &sp.decommitments[t].hash_witness;
        o.extend((w.len() as u32).to_be_bytes());
        for h in w {
            o.extend(h.0);
        }
    }
    for l in std::iter::once(&fri.first_layer).chain(fri.inner_layers.iter()) {
        o.extend((l.fri_witness.len() as u32).to_be_bytes());
        for q in &l.fri_witness {
            put_qm31(&mut o, q);
        }
        o.extend((l.decommitment.hash_witness.len() as u32).to_be_bytes());
        for h in &l.decommitment.hash_witness {
            o.extend(h.0);
        }
    }
    o
}

struct Rd<'a> {
    b: &'a [u8],
    i: usize,
}
impl Rd<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        let s = self.b.get(self.i..self.i + n).ok_or("truncated proof")?;
        self.i += n;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn m31(&mut self) -> Result<M31, String> {
        let v = self.u32()?;
        if v >= P {
            return Err("non-canonical field element".into());
        }
        Ok(M31::from_u32_unchecked(v))
    }
    fn qm31(&mut self) -> Result<QM31, String> {
        Ok(QM31::from_m31_array([self.m31()?, self.m31()?, self.m31()?, self.m31()?]))
    }
    fn hash(&mut self) -> Result<Keccak256Hash, String> {
        Ok(Keccak256Hash(self.take(32)?.try_into().unwrap()))
    }
}

/// Inverse of [`encode_proof`] (the stwo types the native verifier takes).
pub fn decode_proof(lay: &Layout, bytes: &[u8]) -> Result<Parts, String> {
    let r = &mut Rd { b: bytes, i: 0 };
    let interaction_pow = r.u64()?;
    let mut claimed_sums = [QM31::zero(); N_COMPONENTS];
    for s in claimed_sums.iter_mut() {
        *s = r.qm31()?;
    }
    let commitments = TreeVec((0..N_TREES).map(|_| r.hash()).collect::<Result<Vec<_>, _>>()?);
    let oods_proof_of_work = r.u64()?;
    let mut sampled_values = TreeVec(vec![]);
    for t in 0..N_TREES {
        let mut tree = vec![];
        for o in &lay.offsets[t] {
            tree.push((0..o.len()).map(|_| r.qm31()).collect::<Result<Vec<_>, _>>()?);
        }
        sampled_values.push(tree);
    }
    let first_commitment = r.hash()?;
    let inner_commitments: Vec<_> = (0..N_INNER).map(|_| r.hash()).collect::<Result<_, _>>()?;
    let last = r.qm31()?;
    let fri_pow = r.u64()?;
    let nq = r.u32()? as usize;
    if nq == 0 || nq > lay.fri.n_queries {
        return Err("query count".into());
    }
    let mut queried_values = TreeVec(vec![]);
    for t in 0..N_TREES {
        let n = lay.col_log[t].len();
        let mut cols = vec![vec![M31::zero(); nq]; n];
        for q in 0..nq {
            for k in 0..n {
                cols[lay.leaf_order[t][k]][q] = r.m31()?;
            }
        }
        queried_values.push(cols);
    }
    let mut decommitments = TreeVec(vec![]);
    for _ in 0..N_TREES {
        let n = r.u32()? as usize;
        decommitments.push(MerkleDecommitmentLifted { hash_witness: (0..n).map(|_| r.hash()).collect::<Result<_, _>>()? });
    }
    let mut layers = vec![];
    for k in 0..=N_INNER {
        let n = r.u32()? as usize;
        let fri_witness = (0..n).map(|_| r.qm31()).collect::<Result<Vec<_>, _>>()?;
        let m = r.u32()? as usize;
        let hash_witness = (0..m).map(|_| r.hash()).collect::<Result<Vec<_>, _>>()?;
        let commitment = if k == 0 { first_commitment } else { inner_commitments[k - 1] };
        layers.push(FriLayerProof { fri_witness, decommitment: MerkleDecommitmentLifted { hash_witness }, commitment });
    }
    if r.i != bytes.len() {
        return Err("trailing bytes".into());
    }
    let first_layer = layers.remove(0);
    let fri_proof = FriProof { first_layer, inner_layers: layers, last_layer_poly: LinePoly::new(vec![last]), proof_of_work: fri_pow };
    let stark = StarkProof(CommitmentSchemeProof {
        config: circuit_pcs(lay.trace_log),
        commitments,
        oods_proof_of_work,
        sampled_values,
        decommitments,
        queried_values,
        fri_proof,
    });
    Ok(Parts { interaction_pow, claimed_sums, stark })
}

// ───────────────────────────── the verifier's algorithms, mirrored ─────────────────────────────

/// One DEEP-quotient batch: all samples at one point. `offset` is added to the OODS point.
#[derive(Clone, Debug)]
pub struct Batch {
    pub offset: CirclePoint<M31>,
    /// what the point is (for the generated tables): 0 = OODS point, -1 = previous row,
    /// k > 0 = periodicity sample of columns of extended log size k
    pub kind: i64,
}

/// One sample in the order the quotients assign random-coefficient powers to them
/// (`build_samples_with_randomness_and_periodicity`): tree by tree, column by column; a column
/// with two samples first gets its periodicity sample (the OODS value at the OODS point shifted
/// by the column's period), then its samples in mask order.
#[derive(Clone, Debug)]
pub struct Sample {
    pub tree: usize,
    pub col: usize,
    pub batch: usize,
    /// flat index of the sampled value
    pub sv: usize,
}

pub fn batches_and_samples(lay: &Layout) -> (Vec<Batch>, Vec<Sample>) {
    let lift_gen = CanonicCoset::new(lay.lifting).step();
    let g = CanonicCoset::new(lay.trace_log).step();
    let mut batches = vec![Batch { offset: CirclePoint::zero(), kind: 0 }, Batch { offset: g.conjugate(), kind: -1 }];
    let mut samples = vec![];
    for t in 0..N_TREES {
        for (c, o) in lay.offsets[t].iter().enumerate() {
            let sv0 = lay.sv_index[t][c];
            if o.len() == 2 {
                let ext = lay.col_log[t][c] + lay.log_blowup;
                let h = lift_gen.repeated_double(ext);
                let b = if h == CirclePoint::zero() {
                    0
                } else {
                    match batches.iter().position(|x| x.kind == ext as i64) {
                        Some(i) => i,
                        None => {
                            batches.push(Batch { offset: h, kind: ext as i64 });
                            batches.len() - 1
                        }
                    }
                };
                samples.push(Sample { tree: t, col: c, batch: b, sv: sv0 + 1 });
            }
            for (k, off) in o.iter().enumerate() {
                let b = if *off == 0 { 0 } else { 1 };
                samples.push(Sample { tree: t, col: c, batch: b, sv: sv0 + k });
            }
        }
    }
    (batches, samples)
}

fn add_m31(z: CirclePoint<SecureField>, h: CirclePoint<M31>) -> CirclePoint<SecureField> {
    z + h.into_ef()
}

/// The DEEP quotients at the query positions, computed as the Solidity verifier does: per batch
/// (sample point Z), numerator(p) = c_Z·Σ_i α^{k_i} v_i(p) − (A_Z·p.y + B_Z) with
/// c_Z = conj(Z).y − Z.y, A_Z = Σ α^{k_i}(conj(s_i) − s_i), B_Z = c_Z·Σ α^{k_i} s_i − Z.y·A_Z,
/// divided by the line through Z and conj(Z) at p.
pub fn quotients_mirror(lay: &Layout, z: CirclePoint<SecureField>, sp: &StarkProof<Keccak256MerkleHasher>, alpha: SecureField, positions: &[usize]) -> Vec<SecureField> {
    let (batches, samples) = batches_and_samples(lay);
    let sv: Vec<SecureField> = sp.sampled_values.clone().flatten_cols();
    let nb = batches.len();
    let pts: Vec<CirclePoint<SecureField>> = batches.iter().map(|b| add_m31(z, b.offset)).collect();
    // coefficient of each (batch, tree, column), and A, B per batch
    let mut coef: Vec<std::collections::BTreeMap<(usize, usize), SecureField>> = vec![Default::default(); nb];
    let mut sum_v = vec![SecureField::zero(); nb];
    let mut sum_a = vec![SecureField::zero(); nb];
    let mut pw = SecureField::one();
    for s in &samples {
        let v = sv[s.sv];
        *coef[s.batch].entry((s.tree, s.col)).or_insert(SecureField::zero()) += pw;
        sum_v[s.batch] += pw * v;
        sum_a[s.batch] += pw * (v.complex_conjugate() - v);
        pw *= alpha;
    }
    let c: Vec<SecureField> = pts.iter().map(|p| p.complex_conjugate().y - p.y).collect();
    let bsum: Vec<SecureField> = (0..nb).map(|b| c[b] * sum_v[b] - pts[b].y * sum_a[b]).collect();
    let dom = CanonicCoset::new(lay.lifting).circle_domain();
    let mut out = vec![];
    for (qi, &pos) in positions.iter().enumerate() {
        let p = dom.at(bit_reverse_index(pos, lay.lifting));
        let mut acc = SecureField::zero();
        for b in 0..nb {
            let mut s = SecureField::zero();
            for (&(t, col), cf) in &coef[b] {
                s += *cf * sp.queried_values[t][col][qi];
            }
            let num = c[b] * s - (sum_a[b] * p.y + bsum[b]);
            let (prx, pix, pry, piy) = (pts[b].x.0, pts[b].x.1, pts[b].y.0, pts[b].y.1);
            let den: CM31 = (prx - p.x) * piy - (pry - p.y) * pix;
            acc += num.mul_cm31(den.inverse());
        }
        out.push(acc);
    }
    out
}

/// FRI decommitment as the Solidity verifier computes it: per layer, the folded evaluations at
/// the folded query positions. Returns [(positions, evals)] for the first layer's input and after
/// each fold; errors if the witness is short / long or the last layer does not match.
pub fn fri_mirror(lay: &Layout, fri: &FriProof<Keccak256MerkleHasher>, alphas: &[SecureField], positions: &[usize], answers: &[SecureField]) -> Result<Vec<(Vec<usize>, Vec<SecureField>)>, String> {
    fn rebuild(pos: &[usize], evals: &[SecureField], witness: &[SecureField], f: u32) -> Result<Vec<(usize, Vec<SecureField>)>, String> {
        let mut w = witness.iter();
        let mut e = evals.iter();
        let mut out = vec![];
        let mut i = 0;
        while i < pos.len() {
            let start = (pos[i] >> f) << f;
            let mut sub = vec![];
            for p in start..start + (1 << f) {
                if i < pos.len() && pos[i] == p {
                    sub.push(*e.next().unwrap());
                    i += 1;
                } else {
                    sub.push(*w.next().ok_or("FRI witness too short")?);
                }
            }
            out.push((start, sub));
        }
        if w.next().is_some() {
            return Err("FRI witness too long".into());
        }
        Ok(out)
    }
    let fs = lay.fri.fold_step;
    let mut trace = vec![(positions.to_vec(), answers.to_vec())];
    let dom = CanonicCoset::new(lay.lifting).circle_domain();
    let mut pos = vec![];
    let mut ev = vec![];
    for (start, e) in rebuild(positions, answers, &fri.first_layer.fri_witness, fs)? {
        let init = dom.index_at(bit_reverse_index(start, lay.lifting));
        let cd = CircleDomain::new(Coset::new(init, fs - 1));
        let buf = fold_circle_into_line(&e, cd, alphas[0]);
        ev.push(fold_coset(buf, LineDomain::new(Coset::new(init, fs - 1)), alphas[0] * alphas[0]));
        pos.push(start >> fs);
    }
    trace.push((pos.clone(), ev.clone()));
    let mut ld = LineDomain::new(Coset::half_odds(lay.fri.inner[0].0));
    for (k, &(dlog, f)) in lay.fri.inner.iter().enumerate() {
        assert_eq!(ld.log_size(), dlog);
        let mut np = vec![];
        let mut ne = vec![];
        for (start, e) in rebuild(&pos, &ev, &fri.inner_layers[k].fri_witness, f)? {
            let init = ld.coset().index_at(bit_reverse_index(start, dlog));
            ne.push(fold_coset(e, LineDomain::new(Coset::new(init, f)), alphas[k + 1]));
            np.push(start >> f);
        }
        pos = np;
        ev = ne;
        trace.push((pos.clone(), ev.clone()));
        ld = ld.repeated_double(f);
    }
    for e in &ev {
        if *e != fri.last_layer_poly[0] {
            return Err("last layer mismatch".into());
        }
    }
    Ok(trace)
}

// ───────────────────────────── transcript checkpoints ─────────────────────────────

pub fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
pub fn q4(q: &SecureField) -> Value {
    json!(q.to_m31_array().map(|m| m.0))
}
fn digest(ch: &Keccak256Channel) -> Value {
    json!(hx(&ch.digest().0))
}

/// Everything the verifier derives from the transcript, recorded step by step, plus the
/// results of the mirrored algorithms (checked against stwo's own functions).
pub fn checkpoints(key: &KeccakKey, lay: &Layout, words: [u32; 8], parts: &Parts) -> Result<Value, String> {
    use circuit_verifier::circuit_claim::mix_circuit_hash;
    use stwo::core::proof_of_work::OODS_POW_BITS;
    let sp = &parts.stark;
    let pcs = circuit_pcs(lay.trace_log);
    let mut cp = serde_json::Map::new();
    let ch = &mut Keccak256Channel::default();
    ch.mix_felts(&[SecureField::from(M31::from(0u32))]);
    cp.insert("d_salt".into(), digest(ch));
    pcs.fri_params.mix_into(ch);
    cp.insert("d_fri_params".into(), digest(ch));
    Keccak256MerkleChannel::mix_root(ch, sp.commitments[0]);
    cp.insert("d_pp_root".into(), digest(ch));
    mix_circuit_hash(ch, &Blake2sHash(lay.circuit_hash));
    cp.insert("d_circuit_hash".into(), digest(ch));
    ch.mix_u32s(&words);
    cp.insert("d_claim".into(), digest(ch));
    Keccak256MerkleChannel::mix_root(ch, sp.commitments[1]);
    cp.insert("d_main_root".into(), digest(ch));
    if !ch.verify_pow_nonce(circuit_verifier::statement::INTERACTION_POW_BITS, parts.interaction_pow) {
        return Err("interaction PoW".into());
    }
    ch.mix_u64(parts.interaction_pow);
    cp.insert("d_interaction_pow".into(), digest(ch));
    let ie = CircuitInteractionElements::draw(ch);
    let le = &ie.common_lookup_elements;
    // the relation's z and alpha (LookupElements fields are private: read them through `combine`)
    let zz = -<CommonLookupElements as stwo_constraint_framework::Relation<M31, SecureField>>::combine(le, &[]);
    let alpha = <CommonLookupElements as stwo_constraint_framework::Relation<M31, SecureField>>::combine(le, &[M31::zero(), M31::one()]) + zz;
    cp.insert("lookup_z".into(), q4(&zz));
    cp.insert("lookup_alpha".into(), q4(&alpha));
    cp.insert("d_interaction_elements".into(), digest(ch));
    ch.mix_felts(&parts.claimed_sums);
    Keccak256MerkleChannel::mix_root(ch, sp.commitments[2]);
    cp.insert("d_interaction_root".into(), digest(ch));
    let rc = ch.draw_secure_felt();
    cp.insert("composition_coeff".into(), q4(&rc));
    Keccak256MerkleChannel::mix_root(ch, sp.commitments[3]);
    if !ch.verify_pow_nonce(OODS_POW_BITS, sp.oods_proof_of_work) {
        return Err("OODS PoW".into());
    }
    ch.mix_u64(sp.oods_proof_of_work);
    cp.insert("d_oods_pow".into(), digest(ch));
    let z = CirclePoint::<SecureField>::get_random_point(ch);
    cp.insert("oods_x".into(), q4(&z.x));
    cp.insert("oods_y".into(), q4(&z.y));
    // composition at the OODS point
    let logs = circuit_component_log_sizes(&all_circuit_components::<NoValue>(), &key.circuit.preprocessed_trace.log_sizes());
    let ic = CircuitInteractionClaim { claimed_sums: per_component(parts.claimed_sums) };
    let cc = CircuitComponents::new(&ie, &ic, &logs, &key.circuit.preprocessed_trace.ids());
    let cv = Components { components: cc.components(), n_preprocessed_columns: lay.pp_ids.len() };
    let eval = cv.eval_composition_polynomial_at_point(z, &sp.sampled_values, rc, lay.trace_log);
    let van = coset_vanishing(CanonicCoset::new(lay.trace_log).coset(), z);
    cp.insert("composition_numerator".into(), q4(&(eval * van)));
    cp.insert("vanishing".into(), q4(&van));
    // the generated constraint code (its Rust IR) computes the same numerator
    let air = crate::p2k_air::gen_air(lay);
    let svf: Vec<SecureField> = sp.sampled_values.clone().flatten_cols();
    let num = air.eval(&crate::p2k_air::AirInputs { sv: &svf, claimed: &parts.claimed_sums, z: zz, alpha }, rc);
    if num != eval * van {
        return Err("generated constraint IR differs from stwo's composition evaluation".into());
    }
    // FRI / PCS
    ch.mix_felts(&sp.sampled_values.clone().flatten_cols());
    cp.insert("d_sampled_values".into(), digest(ch));
    let alpha_q = ch.draw_secure_felt();
    cp.insert("quotient_coeff".into(), q4(&alpha_q));
    let fri = &sp.fri_proof;
    let mut alphas = vec![];
    Keccak256MerkleChannel::mix_root(ch, fri.first_layer.commitment);
    alphas.push(ch.draw_secure_felt());
    for l in &fri.inner_layers {
        Keccak256MerkleChannel::mix_root(ch, l.commitment);
        alphas.push(ch.draw_secure_felt());
    }
    ch.mix_felts(&fri.last_layer_poly);
    cp.insert("fri_alphas".into(), json!(alphas.iter().map(q4).collect::<Vec<_>>()));
    cp.insert("d_fri_commit".into(), digest(ch));
    if !ch.verify_pow_nonce(lay.fri.pow_bits, fri.proof_of_work) {
        return Err("FRI PoW".into());
    }
    ch.mix_u64(fri.proof_of_work);
    cp.insert("d_fri_pow".into(), digest(ch));
    let raw = draw_queries(ch, lay.lifting, lay.fri.n_queries);
    let positions = Queries::new(&raw, lay.lifting).positions;
    cp.insert("queries_raw".into(), json!(raw));
    cp.insert("queries".into(), json!(positions));
    // DEEP quotients: stwo's fri_answers == the batched form the Solidity code computes
    let ext_logs = TreeVec(lay.col_log.iter().map(|t| t.iter().map(|l| l + lay.log_blowup).collect::<Vec<u32>>()).collect::<Vec<_>>());
    let g = CanonicCoset::new(lay.trace_log).step();
    let samples = TreeVec(
        (0..N_TREES)
            .map(|t| {
                lay.offsets[t]
                    .iter()
                    .enumerate()
                    .map(|(c, o)| {
                        o.iter()
                            .enumerate()
                            .map(|(k, off)| PointSample { point: if *off == 0 { z } else { z + g.conjugate().into_ef() }, value: sp.sampled_values[t][c][k] })
                            .collect::<Vec<_>>()
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>(),
    );
    let answers = fri_answers(ext_logs, samples, alpha_q, &positions, sp.queried_values.clone(), lay.lifting).map_err(|e| format!("{e:?}"))?;
    let mirror = quotients_mirror(lay, z, sp, alpha_q, &positions);
    if mirror != answers {
        return Err("batched quotients differ from stwo's fri_answers".into());
    }
    cp.insert("fri_answers".into(), json!(answers.iter().map(q4).collect::<Vec<_>>()));
    let folds = fri_mirror(lay, fri, &alphas, &positions, &answers)?;
    cp.insert("fri_layers".into(), json!(folds.iter().map(|(p, e)| json!({"positions": p, "evals": e.iter().map(q4).collect::<Vec<_>>()})).collect::<Vec<_>>()));
    Ok(Value::Object(cp))
}

pub fn per_component<T: Copy>(a: [T; N_COMPONENTS]) -> PerComponent<T> {
    PerComponent {
        eq: a[0],
        qm_31_ops: a[1],
        triple_xor: a[2],
        m_31_to_u_32: a[3],
        blake_g_gate: a[4],
        verify_bitwise_xor_8: a[5],
        verify_bitwise_xor_12: a[6],
        verify_bitwise_xor_4: a[7],
        verify_bitwise_xor_7: a[8],
        verify_bitwise_xor_9: a[9],
        range_check_16: a[10],
    }
}

pub use crate::p2k_air::{gen_air, AirGen};

// ───────────────────────────── Solidity generation ─────────────────────────────

const SOL_HEADER: &str = "// SPDX-License-Identifier: MIT\n// GENERATED by `cargo run --release --example gen_sol_verifier` (src/p2k_sol.rs, src/p2k_air.rs)\n// from the outer circuit's verification key. Do not edit.\npragma solidity ^0.8.24;\n";

fn hexs(b: &[u8]) -> String {
    hex::encode(b)
}

/// The circle point of index `k·2^(7+6j)` tables: point(i) for i a multiple of 2^7 is
/// T0[i>>7 & 63] + T1[i>>13 & 63] + T2[i>>19 & 63] + T3[i>>25 & 63] (every domain point the
/// verifier needs has an index that is a multiple of 2^7: the lifting domain is 2^23 points).
pub fn point_table() -> Vec<u8> {
    use stwo::core::circle::CirclePointIndex;
    let mut b = vec![];
    for j in 0..4 {
        for k in 0..64usize {
            let p = CirclePointIndex(k << (7 + 6 * j)).reduce().to_point();
            b.extend(p.x.0.to_be_bytes());
            b.extend(p.y.0.to_be_bytes());
        }
    }
    b
}

/// `CircuitConsts.sol`: the verification key and every table the verifier reads.
pub fn gen_consts_sol(lay: &Layout) -> String {
    let (batches, samples) = batches_and_samples(lay);
    let ncols: Vec<usize> = lay.col_log.iter().map(|t| t.len()).collect();
    let gbase: Vec<usize> = (0..N_TREES).map(|t| ncols[..t].iter().sum()).collect();
    let n_entries0: usize = ncols.iter().sum();
    // entries of the batches after the OODS one: (tree, leaf position), sorted
    let mut entries: Vec<Vec<(usize, usize)>> = vec![vec![]; batches.len()];
    for s in &samples {
        if s.batch != 0 {
            let e = (s.tree, lay.leaf_pos[s.tree][s.col]);
            if !entries[s.batch].contains(&e) {
                entries[s.batch].push(e);
            }
        }
    }
    for e in entries.iter_mut() {
        e.sort();
    }
    // sample table: sv index (u16), batch (u8), entry (u16: global leaf column for batch 0)
    let mut st = vec![];
    for s in &samples {
        let lp = lay.leaf_pos[s.tree][s.col];
        let entry = if s.batch == 0 { gbase[s.tree] + lp } else { entries[s.batch].iter().position(|x| *x == (s.tree, lp)).unwrap() };
        st.extend((s.sv as u16).to_be_bytes());
        st.push(s.batch as u8);
        st.extend((entry as u16).to_be_bytes());
    }
    // batch table: offset point (x, y), entry count, byte offset of its entries in ENTRIES
    let mut bt = vec![];
    let mut et = vec![];
    for (b, x) in batches.iter().enumerate() {
        bt.extend(x.offset.x.0.to_be_bytes());
        bt.extend(x.offset.y.0.to_be_bytes());
        let n = if b == 0 { n_entries0 } else { entries[b].len() };
        bt.extend((n as u16).to_be_bytes());
        bt.extend(((et.len() / 3) as u16).to_be_bytes());
        if b != 0 {
            for &(t, lp) in &entries[b] {
                et.push(t as u8);
                et.extend((lp as u16).to_be_bytes());
            }
        }
    }
    let mix: Vec<u8> = lay.circuit_hash.chunks(4).flat_map(|c| u32::from_le_bytes(c.try_into().unwrap()).to_be_bytes()).collect();
    let comp_sv = lay.sv_index[3][0];
    let mut s = String::from(SOL_HEADER);
    s.push_str("\n/// The outer (PROOF2 verifier-circuit) proof's verification key and layout, as the\n/// Solidity verifier hardcodes it. See src/p2k_sol.rs `Layout` for the meaning of each table.\nlibrary CircuitConsts {\n");
    s.push_str(&format!("    /// Preprocessed-trace commitment (Keccak lifted Merkle root) of the outer circuit.\n    bytes32 internal constant VK_ROOT = 0x{};\n", hexs(&lay.vk_root)));
    s.push_str(&format!("    /// blake2s(log_blowup || component log sizes || VK_ROOT), as `mix_circuit_hash` mixes it (8 LE words, BE).\n    bytes32 internal constant CIRCUIT_HASH_MIX = 0x{};\n", hexs(&mix)));
    s.push_str(&format!("    uint256 internal constant LOG_BLOWUP = {};\n    uint256 internal constant TRACE_LOG = {};\n    uint256 internal constant LIFTING = {};\n", lay.log_blowup, lay.trace_log, lay.lifting));
    s.push_str(&format!(
        "    uint256 internal constant N_QUERIES = {};\n    uint256 internal constant FRI_POW_BITS = {};\n    uint256 internal constant FOLD_STEP = {};\n    uint256 internal constant N_INNER = {};\n    uint256 internal constant LAST_DOMAIN_LOG = {};\n",
        lay.fri.n_queries, lay.fri.pow_bits, lay.fri.fold_step, N_INNER, lay.fri.last_domain_log
    ));
    for (k, (d, f)) in lay.fri.inner.iter().enumerate() {
        s.push_str(&format!("    uint256 internal constant INNER{k}_LOG = {d};\n    uint256 internal constant INNER{k}_FOLD = {f};\n"));
    }
    s.push_str(&format!("    uint256 internal constant N_SV = {};\n    uint256 internal constant SV_COMPOSITION = {};\n", lay.n_sv, comp_sv));
    for t in 0..N_TREES {
        s.push_str(&format!("    uint256 internal constant N_COLS_{t} = {};\n", ncols[t]));
    }
    s.push_str(&format!("    uint256 internal constant N_COLS_ALL = {};\n", n_entries0));
    s.push_str(&format!("    uint256 internal constant N_COMPONENTS = {};\n", lay.comp_names.len()));
    s.push_str(&format!("    uint256 internal constant N_BATCHES = {};\n    uint256 internal constant N_SAMPLES = {};\n", batches.len(), samples.len()));
    s.push_str("    /// Quotient samples in random-coefficient order: sv index (u16), batch (u8), entry (u16).\n");
    s.push_str(&format!("    bytes internal constant SAMPLES = hex\"{}\";\n", hexs(&st)));
    s.push_str("    /// Per batch: offset point x, y (u32, added to the OODS point), entry count (u16), first entry (u16, bytes into ENTRIES / 3).\n");
    s.push_str(&format!("    bytes internal constant BATCHES = hex\"{}\";\n", hexs(&bt)));
    s.push_str("    /// Entries of the batches after the OODS one: tree (u8), leaf position (u16).\n");
    s.push_str(&format!("    bytes internal constant ENTRIES = hex\"{}\";\n", hexs(&et)));
    s.push_str("    /// Circle points k·2^(7+6j), j = 0..3, k = 0..63: x, y (u32).\n");
    s.push_str(&format!("    bytes internal constant POINTS = hex\"{}\";\n", hexs(&point_table())));
    s.push_str("}\n");
    s
}

/// `CircuitAir.sol`: the composition numerator, generated (see src/p2k_air.rs). A contract of its
/// own (EIP-170) that copies its inputs to fixed memory addresses, so the generated code reads
/// literal addresses only (no pointer variables: no stack pressure).
pub fn gen_air_sol(lay: &Layout) -> String {
    let air = crate::p2k_air::gen_air(lay);
    let m = crate::p2k_air::Mem::new(air.max_alpha, lay.comp_names.len(), lay.n_sv);
    let n_in = 1 + 2 + air.max_alpha + lay.comp_names.len() + lay.n_sv;
    let mut s = String::from(SOL_HEADER);
    s.push_str(&format!(
        "\n/// The outer circuit's composition numerator at the OODS point z: Σ_i rc^(N-1-i)·C_i(z) over the\n/// {} constraints of the {} components (component order: {}), generated from stwo's symbolic\n/// ExprEvaluator of each component's `evaluate` (LogUp in pairs included). Values are packed QM31\n/// words (4 × 64-bit lanes, c0 lowest, each < p).\ncontract CircuitAir {{\n",
        air.n_constraints(),
        air.comps.len(),
        lay.comp_names.join(", ")
    ));
    s.push_str(&format!("    /// the verification key these constraints belong to (StwoVerifier checks it when linking)\n    bytes32 public constant VK_ROOT = 0x{};\n", hexs(&lay.vk_root)));
    s.push_str(&format!("    uint256 public constant MAX_ALPHA = {};\n    uint256 public constant N_CONSTRAINTS = {};\n    uint256 public constant N_INPUT = {n_in};\n\n", air.max_alpha, air.n_constraints()));
    s.push_str("    /// input = [rc, z, alpha^0, ..., alpha^MAX_ALPHA, the claimed sums (component order), the\n    /// sampled values (tree, column, sample)], packed QM31 words (each lane < p: the caller's values).\n");
    s.push_str("    function numerator(uint256[] calldata input) external pure returns (uint256) {\n        require(input.length == N_INPUT, \"input length\");\n        assembly {\n");
    s.push_str(YUL_QM31);
    s.push_str("            calldatacopy(0x80, input.offset, shl(5, input.length))\n            let rc := mload(0x80)\n            let acc := 0\n");
    s.push_str(&air.yul(&m));
    s.push_str("            mstore(0, acc)\n            return(0, 32)\n        }\n    }\n}\n");
    s
}

/// Packed-QM31 helpers (4 × 64-bit lanes, each < P): qadd, qsub, qneg, qred, qmul, qfpe.
pub const YUL_QM31: &str = r#"            // lanes of 64 bits: P, 1, 2^33-1, 7 in each lane
            function qadd(a, b) -> r {
                let s := add(a, b)
                r := and(add(s, and(shr(31, add(s, 0x0000000000000001000000000000000100000000000000010000000000000001)), 0x0000000000000001000000000000000100000000000000010000000000000001)), 0x000000007fffffff000000007fffffff000000007fffffff000000007fffffff)
            }
            function qsub(a, b) -> r {
                r := qadd(a, sub(0x000000007fffffff000000007fffffff000000007fffffff000000007fffffff, b))
            }
            function qneg(a) -> r {
                r := qadd(0, sub(0x000000007fffffff000000007fffffff000000007fffffff000000007fffffff, a))
            }
            function qred(a) -> r {
                let s := add(and(a, 0x000000007fffffff000000007fffffff000000007fffffff000000007fffffff), and(shr(31, a), 0x00000001ffffffff00000001ffffffff00000001ffffffff00000001ffffffff))
                s := add(and(s, 0x000000007fffffff000000007fffffff000000007fffffff000000007fffffff), and(shr(31, s), 0x0000000000000007000000000000000700000000000000070000000000000007))
                r := and(add(s, and(shr(31, add(s, 0x0000000000000001000000000000000100000000000000010000000000000001)), 0x0000000000000001000000000000000100000000000000010000000000000001)), 0x000000007fffffff000000007fffffff000000007fffffff000000007fffffff)
            }
            function qmulm(a, k) -> r {
                r := qred(mul(a, k))
            }
            function qmul(x, y) -> r {
                let x0 := and(x, 0x7fffffff)
                let x1 := and(shr(64, x), 0x7fffffff)
                let x2 := and(shr(128, x), 0x7fffffff)
                let x3 := shr(192, x)
                r := add(mul(and(y, 0x7fffffff), x), mul(and(shr(64, y), 0x7fffffff), or(or(sub(0x7fffffff, x1), shl(64, x0)), or(shl(128, sub(0x7fffffff, x3)), shl(192, x2)))))
                let r0 := addmod(add(x2, x2), sub(0x7fffffff, x3), 0x7fffffff)
                let r1 := addmod(x2, add(x3, x3), 0x7fffffff)
                r := add(r, mul(and(shr(128, y), 0x7fffffff), or(or(r0, shl(64, r1)), or(shl(128, x0), shl(192, x1)))))
                r := qred(add(r, mul(shr(192, y), or(or(sub(0x7fffffff, r1), shl(64, r0)), or(shl(128, sub(0x7fffffff, x1)), shl(192, x0))))))
            }
            // a + b·i + c·u + d·iu  (QM31::from_partial_evals)
            function qfpe(a, b, c, d) -> r {
                let b0 := and(b, 0x7fffffff)
                let b1 := and(shr(64, b), 0x7fffffff)
                r := add(a, or(or(sub(0x7fffffff, b1), shl(64, b0)), or(shl(128, sub(0x7fffffff, shr(192, b))), shl(192, and(shr(128, b), 0x7fffffff)))))
                let c2 := and(shr(128, c), 0x7fffffff)
                let c3 := shr(192, c)
                r := add(r, or(or(addmod(add(c2, c2), sub(0x7fffffff, c3), 0x7fffffff), shl(64, addmod(c2, add(c3, c3), 0x7fffffff))), shl(128, and(c, 0x00000000000000007fffffff000000007fffffff))))
                let d2 := and(shr(128, d), 0x7fffffff)
                let d3 := shr(192, d)
                r := add(r, or(or(sub(0x7fffffff, addmod(d2, add(d3, d3), 0x7fffffff)), shl(64, addmod(add(d2, d2), sub(0x7fffffff, d3), 0x7fffffff))), or(shl(128, sub(0x7fffffff, and(shr(64, d), 0x7fffffff))), shl(192, and(d, 0x7fffffff)))))
                r := qred(r)
            }
"#;

// ───────────────────────────── SNIP-36 facts (Snip36Verifier.sol) ─────────────────────────────

/// The program part of a statement, as `Snip36Verifier` reads it: entry code, entry storage id,
/// calldata region, calldata length, state-verifier code id, the 45 table log sizes, the 8 inner
/// preprocessed root words — 58 × u32 BE.
pub fn program_bytes(w: &crate::p2::PublicWords) -> Vec<u8> {
    let mut v: Vec<u32> = w.params[..4].to_vec();
    v.push(*w.params.last().unwrap());
    v.extend(&w.table_logs);
    v.extend(w.pp_root);
    assert_eq!(v.len(), 58);
    v.iter().flat_map(|x| x.to_be_bytes()).collect()
}

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    use sha3::{Digest, Keccak256};
    let mut h = Keccak256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn felt250(mut h: [u8; 32]) -> [u8; 32] {
    h[0] &= 0x03;
    h
}

/// `Snip36Verifier.programHash`: keccak("PROOF2_EVM_PROGRAM_V1" || outer VK root || program) mod 2^250.
pub fn program_hash(vk_root: &[u8; 32], program: &[u8]) -> [u8; 32] {
    felt250(keccak(&[b"PROOF2_EVM_PROGRAM_V1", vk_root, program]))
}

/// `Snip36Verifier.osConfigHash`: keccak("PROOF2_EVM_OS_CONFIG_V1" || chain id (u256 BE)) mod 2^250.
pub fn os_config_hash(chain_id: u64) -> [u8; 32] {
    let mut c = [0u8; 32];
    c[24..].copy_from_slice(&chain_id.to_be_bytes());
    felt250(keccak(&[b"PROOF2_EVM_OS_CONFIG_V1", &c]))
}
