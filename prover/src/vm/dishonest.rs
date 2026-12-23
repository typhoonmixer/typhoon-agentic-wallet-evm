//! A dishonest prover for soundness tests: stwo's `prove_ex` with its final sanity check
//! (composition OODS == constraint evaluation) removed, so a proof of an invalid trace is
//! emitted anyway and the VERIFIER has to reject it.
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::circle::CirclePoint;
use stwo::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::proof::StarkProof;
use stwo::core::proof_of_work::OODS_POW_BITS;
use stwo::core::verifier::PREPROCESSED_TRACE_IDX;
use stwo::prover::backend::BackendForChannel;
use stwo::prover::{CommitmentSchemeProver, ComponentProver, ComponentProvers};

pub fn prove_unchecked<B: BackendForChannel<MC>, MC: MerkleChannel>(
    components: &[&dyn ComponentProver<B>],
    channel: &mut MC::C,
    mut commitment_scheme: CommitmentSchemeProver<'_, B, MC>,
) -> StarkProof<MC::H> {
    let n_preprocessed_columns = commitment_scheme.trees[PREPROCESSED_TRACE_IDX].polynomials.len();
    let component_provers = ComponentProvers { components: components.to_vec(), n_preprocessed_columns };
    let trace = commitment_scheme.trace();
    let random_coeff = channel.draw_secure_felt();
    let composition_poly = component_provers.compute_composition_polynomial(
        random_coeff,
        &trace,
        commitment_scheme.twiddles,
        commitment_scheme.config.fri_params.log_blowup_factor,
    );
    let mut tree_builder = commitment_scheme.tree_builder();
    let (l, r) = composition_poly.split_at_mid();
    tree_builder.extend_polys(l.into_coordinate_polys());
    tree_builder.extend_polys(r.into_coordinate_polys());
    tree_builder.commit(channel);
    let pow = B::grind(channel, OODS_POW_BITS);
    channel.mix_u64(pow);
    let oods_point = CirclePoint::<SecureField>::get_random_point(channel);
    let lifting_log_size = commitment_scheme.trees.last().unwrap().commitment.layers.len() as u32 - 1;
    let max_log_degree_bound = lifting_log_size - commitment_scheme.config.fri_params.log_blowup_factor;
    let mut sample_points = component_provers.components().mask_points(oods_point, max_log_degree_bound, false);
    sample_points.push(vec![vec![oods_point]; 2 * SECURE_EXTENSION_DEGREE]);
    let p = commitment_scheme.prove_values(sample_points, channel, pow);
    StarkProof(p.proof)
}
