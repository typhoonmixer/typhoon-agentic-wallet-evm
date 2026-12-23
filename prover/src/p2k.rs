//! M18: the outer (PROOF2 verifier-circuit) proof with Keccak-256 Merkle commitments and
//! Keccak-256 Fiat-Shamir — stwo's `Keccak256MerkleChannel`, the form an EVM contract can verify
//! (the KECCAK256 opcode; Blake2s has no precompile). Same circuit, same FRI / PCS parameters,
//! same ZK blinding as PROOF2's own (Blake2s) outer proof; only the commitment hash and the
//! transcript hash change.
//!
//! Prover: circuit_prover's `prove_circuit_assignment_with_channel` / `prove_circuit_with_precompute`
//! for this channel, run with `p2k_fast`'s twins of stwo's Keccak channel / Merkle hasher (all
//! threads for the PoW grinding and the Merkle leaves; stwo's own SIMD Keccak code there is a
//! single-threaded placeholder). Same transcript, same proof bytes. Memory as the low-memory stack's
//! `prove_circuit_with_precompute_owned` (Cargo.toml `[patch]`): no stored polynomial coefficients;
//! `p2k_fast` stores no low Merkle layers; and since M20 the witness is `p2k_lean`'s (circuit_prover's
//! `write_trace` / `write_interaction_trace` in bounded memory, the same columns): the gate lists
//! freed first, one component at a time, `blake_g_gate` in row chunks, the big lookup data
//! regenerated after the main commitment, the preprocessed tree regrown from the key.
//! Their only Blake2s-typed step is the circuit hash over the preprocessed root, which takes the root's 32 bytes (circuit_prover requires `Hash: Into<Blake2sHash>`, which
//! stwo does not implement for Keccak256Hash — the conversion is that byte copy).
//! Native verifier: circuit_prover's `stwo_verify` procedure for this channel, plus the statement:
//! the preprocessed root is the verification key's, the public output values are the statement
//! digest. It is the reference the Solidity verifier (`solidity/src/verifier`) is tested against.
use crate::p2::{build_circuit_topology, circuit_pcs, PublicWords};
use crate::p2k_fast::{to_stwo_keccak, FastKeccakChannel, FastKeccakMerkleChannel};
use crate::p2k_lean;
use circuit_common::preprocessed::PreprocessedCircuit;
use circuit_common::Qm31OpsTraceGenerator;
use circuit_prover::circuit_air::circuit_components::CircuitComponents;
use circuit_prover::circuit_hash::compute_circuit_hash;
use circuit_prover::prover::BaseColumnPool;
use circuit_verifier::circuit_claim::{column_log_sizes_per_tree, logup_sum, mix_circuit_hash, CircuitClaim, CircuitInteractionClaim, CircuitInteractionElements};
use circuit_verifier::circuit_proof::CircuitProof;
use circuit_verifier::statement::{all_circuit_components, circuit_component_log_sizes, INTERACTION_POW_BITS};
use circuits::context::FinalizedContext;
use circuits::ivalue::{IValue, NoValue};
use circuits_stark_verifier::proof::ProofConfig;
use num_traits::Zero;
use stwo::core::channel::{Channel, Keccak256Channel};
use stwo::core::fields::qm31::QM31;
use stwo::core::pcs::CommitmentSchemeVerifier;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::proof_of_work::GrindOps;
use stwo::core::utils::MaybeOwned;
use stwo::core::vcs::blake2_hash::Blake2sHash;
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
use stwo::core::verifier::verify_ex;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::poly::circle::PolyOps;
use stwo::prover::{prove_ex, CommitmentSchemeProver, CommitmentTreeProver};

/// as circuit_prover::prover (the composition polynomial is split in two)
const COMPOSITION_POLYNOMIAL_LOG_DEGREE_BOUND: u32 = 1;

pub type KeccakCircuitProof = CircuitProof<Keccak256MerkleHasher>;

/// Verification key of Keccak outer proofs: the verifier circuit's topology and its preprocessed
/// trace committed with the Keccak Merkle hasher.
pub struct KeccakKey {
    pub circuit: PreprocessedCircuit,
    pub root: Keccak256Hash,
}

fn twiddles_for(circuit: &PreprocessedCircuit, log_blowup: u32) -> stwo::prover::poly::twiddles::TwiddleTree<SimdBackend> {
    SimdBackend::precompute_twiddles(
        CanonicCoset::new(circuit.trace_log_size() + std::cmp::max(log_blowup, COMPOSITION_POLYNOMIAL_LOG_DEGREE_BOUND)).circle_domain().half_coset,
    )
}

fn preprocessed_tree(
    circuit: &PreprocessedCircuit,
    twiddles: &stwo::prover::poly::twiddles::TwiddleTree<SimdBackend>,
    pool: &BaseColumnPool<SimdBackend>,
    pcs: stwo::core::pcs::PcsConfig,
) -> CommitmentTreeProver<SimdBackend, FastKeccakMerkleChannel> {
    let trace = circuit.preprocessed_trace.get_trace::<SimdBackend>();
    let polys = SimdBackend::interpolate_columns(trace, twiddles);
    // no stored coefficients: as the low-memory stack's circuit prover
    // (CIRCUIT_STORE_POLYNOMIALS_COEFFICIENTS = false); the root and the proof are the same
    CommitmentTreeProver::<SimdBackend, FastKeccakMerkleChannel>::new(polys, pcs.fri_params.log_blowup_factor, twiddles, false, pcs.preprocessed_lifting_log_size, pool)
}

pub fn keccak_key(cfg: &ProofConfig) -> KeccakKey {
    let mut topo = build_circuit_topology(cfg);
    let circuit = PreprocessedCircuit::preprocess_circuit(&mut topo);
    let pcs = circuit_pcs(circuit.trace_log_size());
    let twiddles = twiddles_for(&circuit, pcs.fri_params.log_blowup_factor);
    let pool = BaseColumnPool::<SimdBackend>::new();
    let root = preprocessed_tree(&circuit, &twiddles, &pool, pcs).commitment.root();
    KeccakKey { circuit, root }
}

/// The ZK outer proof of the filled verifier circuit `fc`, Keccak commitments.
///
/// circuit_prover's `prove_circuit_with_precompute` for this channel, with its witness written in
/// bounded memory (`p2k_lean`, M20: the same columns, so the same proof bytes): the filled
/// circuit's gate lists freed once its topology is checked, the base trace written one component
/// at a time and `blake_g_gate` a chunk of rows at a time, the big lookup data generated again
/// after the main commitment instead of kept across it, the preprocessed columns regrown from the
/// key where they are read, and freed blocks handed back to the kernel at once.
pub fn prove_outer_keccak(key: &KeccakKey, mut fc: FinalizedContext<QM31>) -> Result<KeccakCircuitProof, String> {
    p2k_lean::release_freed_memory_at_once();
    // what the earlier phases (statement, inner proof, verifier circuit) freed into malloc's arenas
    stwo::prover::backend::simd::column::trim_heap();
    if !fc.is_circuit_valid() {
        return Err("the inner proof does not verify (verifier circuit not satisfied)".into());
    }
    circuit_common::finalize::pad_context(&mut fc);
    if PreprocessedCircuit::from_finalized_circuit(fc.circuit()) != key.circuit {
        return Err("filled circuit differs from the verification-key topology".into());
    }
    // from here on only the circuit's values are read (the gate lists are ≈ 0.24 GB)
    let values = fc.into_values();
    let circuit = &key.circuit;
    let pcs_config = circuit_pcs(circuit.trace_log_size());
    let twiddles = twiddles_for(circuit, pcs_config.fri_params.log_blowup_factor);
    let pool = BaseColumnPool::<SimdBackend>::new();
    // committed borrowed: its columns stay regrown from the key's preprocessed trace (p2k_lean)
    let ptree = p2k_lean::preprocessed_tree::<FastKeccakMerkleChannel>(circuit, &twiddles, &pool, pcs_config);
    if ptree.commitment.root() != key.root {
        return Err("preprocessed commitment differs from the verification key".into());
    }
    let PreprocessedCircuit { preprocessed_trace, first_permutation_row, n_outputs } = circuit;
    let qm31_ops_trace_generator = Qm31OpsTraceGenerator { first_permutation_row: *first_permutation_row };
    // the base trace (circuit_prover's write_trace), before any commitment: it reads no transcript
    let p2k_lean::BaseTrace { claim, log_sizes: component_log_sizes, polys, kept } =
        p2k_lean::base_trace(&values, preprocessed_trace, *n_outputs, &qm31_ops_trace_generator, &twiddles);

    // circuit_prover::prover::prove_circuit_with_precompute, MC = Keccak256MerkleChannel (its fast
    // twin: same bytes)
    let channel = &mut FastKeccakChannel::default();
    let channel_salt = 0_u32;
    channel.mix_felts(&[channel_salt.into()]);
    pcs_config.fri_params.mix_into(channel);
    let mut commitment_scheme = CommitmentSchemeProver::<SimdBackend, FastKeccakMerkleChannel>::with_memory_pool(pcs_config, &twiddles, &pool);
    // no stored polynomial coefficients (as circuit_prover's low-memory owned path,
    // `prove_circuit_with_precompute_owned`): same proof bytes, less memory
    let preprocessed_root = Blake2sHash(ptree.commitment.root().0);
    commitment_scheme.commit_tree(MaybeOwned::Borrowed(&ptree), channel);
    let mut tree_builder = commitment_scheme.tree_builder();
    for component_polys in polys.into_array() {
        tree_builder.extend_polys(component_polys);
    }
    let circuit_hash = compute_circuit_hash(&component_log_sizes, pcs_config.fri_params.log_blowup_factor, preprocessed_root);
    mix_circuit_hash(channel, &circuit_hash);
    claim.mix_into(channel);
    tree_builder.commit(channel);
    let interaction_pow_nonce = SimdBackend::grind(channel, INTERACTION_POW_BITS);
    channel.mix_u64(interaction_pow_nonce);
    let interaction_elements = CircuitInteractionElements::draw(channel);
    // the interaction trace (circuit_prover's write_interaction_trace); the values are dead after it
    let (interaction_polys, interaction_claim) =
        p2k_lean::interaction_trace(&values, preprocessed_trace, &qm31_ops_trace_generator, &component_log_sizes, kept, &interaction_elements, &twiddles);
    drop(values);
    let mut tree_builder = commitment_scheme.tree_builder();
    for component_polys in interaction_polys.into_array() {
        tree_builder.extend_polys(component_polys);
    }
    if logup_sum(&claim, &interaction_claim, &interaction_elements) != QM31::zero() {
        return Err("logup sum is not zero".into());
    }
    interaction_claim.mix_into(channel);
    tree_builder.commit(channel);
    let circuit_components = CircuitComponents::new(&interaction_elements, &interaction_claim, &component_log_sizes, &preprocessed_trace.ids());
    let components = circuit_components.component_provers();
    let stark_proof = prove_ex::<SimdBackend, _>(&components, channel, commitment_scheme, true).map_err(|e| format!("{e:?}"))?;
    let stark_proof = to_stwo_keccak(stark_proof);
    Ok(KeccakCircuitProof { pcs_config, claim, interaction_pow_nonce, interaction_claim, stark_proof, channel_salt, circuit_hash })
}

/// The public output values a Keccak outer proof claims (the statement digest words).
pub fn statement_digest(proof: &KeccakCircuitProof) -> [u32; 8] {
    std::array::from_fn(|i| proof.claim.output_values.get(i).map(|q| q.unpack_u32()).unwrap_or(0))
}

/// Native verification (the reference for the Solidity verifier): the proof is a valid Keccak
/// outer proof of the verification key's circuit whose public output is `expected`'s digest.
pub fn verify_outer_keccak(key: &KeccakKey, proof: KeccakCircuitProof, expected: &PublicWords) -> Result<(), String> {
    let KeccakCircuitProof { claim, interaction_claim, pcs_config, stark_proof, interaction_pow_nonce, channel_salt, circuit_hash: _ } = proof;
    if pcs_config != circuit_pcs(key.circuit.trace_log_size()) {
        return Err("wrong outer PCS config".into());
    }
    let words: [u32; 8] = std::array::from_fn(|i| claim.output_values.get(i).map(|q| q.unpack_u32()).unwrap_or(0));
    if claim.output_values.len() != 8 || words != expected.digest() {
        return Err("public output is not the expected statement digest".into());
    }
    verify_outer_keccak_parts(key, words, &interaction_claim, interaction_pow_nonce, channel_salt, stark_proof.proof)
}

/// [`verify_outer_keccak`] on the parts of a proof, as the Solidity verifier receives them: the
/// public output `words` is the statement digest the VERIFIER computed (not a proof field), and
/// the claim is rebuilt from it (`pack_u32`, the circuit's output encoding).
pub fn verify_outer_keccak_parts(
    key: &KeccakKey,
    words: [u32; 8],
    interaction_claim: &CircuitInteractionClaim,
    interaction_pow_nonce: u64,
    channel_salt: u32,
    stark_proof: StarkProof<Keccak256MerkleHasher>,
) -> Result<(), String> {
    let pcs_config = circuit_pcs(key.circuit.trace_log_size());
    if stark_proof.config != pcs_config {
        return Err("wrong outer PCS config".into());
    }
    let claim = CircuitClaim { output_values: words.iter().map(|&w| *<QM31 as IValue>::pack_u32(w).get()).collect() };
    if stark_proof.commitments.len() != 4 || stark_proof.commitments[0] != key.root {
        return Err("preprocessed commitment is not the verification key".into());
    }
    let preprocessed_column_log_sizes = key.circuit.preprocessed_trace.log_sizes();
    let log_sizes = circuit_component_log_sizes(&all_circuit_components::<NoValue>(), &preprocessed_column_log_sizes);
    let channel = &mut Keccak256Channel::default();
    channel.mix_felts(&[channel_salt.into()]);
    pcs_config.fri_params.mix_into(channel);
    let commitment_scheme = &mut CommitmentSchemeVerifier::<Keccak256MerkleChannel>::new(pcs_config);
    let [trace_log_sizes, interaction_log_sizes] = column_log_sizes_per_tree(&log_sizes);
    commitment_scheme.commit(stark_proof.commitments[0], &preprocessed_column_log_sizes.values().copied().collect::<Vec<_>>(), channel);
    let circuit_hash = compute_circuit_hash(&log_sizes, pcs_config.fri_params.log_blowup_factor, Blake2sHash(key.root.0));
    mix_circuit_hash(channel, &circuit_hash);
    claim.mix_into(channel);
    commitment_scheme.commit(stark_proof.commitments[1], &trace_log_sizes, channel);
    if !channel.verify_pow_nonce(INTERACTION_POW_BITS, interaction_pow_nonce) {
        return Err("interaction proof of work".into());
    }
    channel.mix_u64(interaction_pow_nonce);
    let interaction_elements = CircuitInteractionElements::draw(channel);
    interaction_claim.mix_into(channel);
    commitment_scheme.commit(stark_proof.commitments[2], &interaction_log_sizes, channel);
    let components = CircuitComponents::new(&interaction_elements, interaction_claim, &log_sizes, &key.circuit.preprocessed_trace.ids());
    verify_ex(&components.components(), channel, commitment_scheme, stark_proof, true).map_err(|e| format!("{e:?}"))?;
    if logup_sum(&claim, interaction_claim, &interaction_elements) != QM31::zero() {
        return Err("logup sum is not zero".into());
    }
    Ok(())
}
