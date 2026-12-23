//! AIR components (stwo-constraint-framework). All constraints have degree <= 2, which this
//! stwo revision requires (lifted protocol, composition split 1).
//!
//! `EvmStep` (one row per executed instruction, the state *before* it):
//!   preprocessed (program-dependent, recomputed by the verifier from the bytecode):
//!     evm_f_{push,add,sub,pop,dup1,dup2,swap1,keep}, evm_is_first, evm_is_last, evm_imm_0..15
//!   main trace: s[k][j] (k < STACK_DEPTH slots, j < 16 limbs of 16 bits), r[j], c[j].
//!   - transition (row i -> i+1): next stack = f_op(current stack), selected by the one-hot
//!     preprocessed flags; the last row has all flags 0 so the cyclic wrap is unconstrained.
//!   - ADD/SUB use one 16x16-bit adder with boolean carries: ADD r = s0 + s1, SUB s0 = r + s1.
//!   - r limbs are range-checked to [0, 2^16) via LogUp against `Rc16`.
//!   - first row: all stack slots 0; last row: s0 = public output.
//! `Rc16`: preprocessed column 0..2^16-1 with a multiplicity column (the LogUp table side).

use num_traits::{One, Zero};
use stwo::core::fields::m31::BaseField;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval, ORIGINAL_TRACE_IDX, RelationEntry, relation};

use crate::evm::{N_LIMBS, STACK_DEPTH, Word};

relation!(Rc16Rel, 1);

pub const FLAGS: [&str; 8] = ["push", "add", "sub", "pop", "dup1", "dup2", "swap1", "keep"];
pub const RC16_LOG: u32 = 16;

pub fn pp_ids() -> Vec<String> {
    let mut v: Vec<String> = FLAGS.iter().map(|f| format!("evm_f_{f}")).collect();
    v.push("evm_is_first".into());
    v.push("evm_is_last".into());
    for j in 0..N_LIMBS { v.push(format!("evm_imm_{j}")); }
    v
}
pub const RC16_ID: &str = "rc16_values";

/// Main-trace columns of EvmStep, in allocation order.
pub const EVM_N_COLS: usize = STACK_DEPTH * N_LIMBS + 2 * N_LIMBS;

#[derive(Clone)]
pub struct EvmStepEval {
    pub log_rows: u32,
    pub output: Word,
    pub rel: Rc16Rel,
}

impl FrameworkEval for EvmStepEval {
    fn log_size(&self) -> u32 { self.log_rows }
    fn max_constraint_log_degree_bound(&self) -> u32 { self.log_rows + 1 }
    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let ids = pp_ids();
        let mut pp = |id: &str| eval.get_preprocessed_column(PreProcessedColumnId { id: id.into() });
        let f: Vec<E::F> = FLAGS.iter().map(|n| pp(&format!("evm_f_{n}"))).collect();
        let is_first = pp("evm_is_first");
        let is_last = pp("evm_is_last");
        let imm: Vec<E::F> = (0..N_LIMBS).map(|j| pp(&format!("evm_imm_{j}"))).collect();
        debug_assert_eq!(ids.len(), FLAGS.len() + 2 + N_LIMBS);
        let (f_push, f_add, f_sub, f_pop, f_dup1, f_dup2, f_swap1, f_keep) =
            (f[0].clone(), f[1].clone(), f[2].clone(), f[3].clone(), f[4].clone(), f[5].clone(), f[6].clone(), f[7].clone());

        // s[k][j] = [current, next]
        let s: Vec<Vec<[E::F; 2]>> = (0..STACK_DEPTH)
            .map(|_| (0..N_LIMBS).map(|_| eval.next_interaction_mask(ORIGINAL_TRACE_IDX, [0, 1])).collect())
            .collect();
        let r: Vec<E::F> = (0..N_LIMBS).map(|_| eval.next_trace_mask()).collect();
        let c: Vec<E::F> = (0..N_LIMBS).map(|_| eval.next_trace_mask()).collect();

        let two16 = E::F::from(BaseField::from(1u32 << 16));
        let cur = |k: usize, j: usize| -> E::F { if k < STACK_DEPTH { s[k][j][0].clone() } else { E::F::zero() } };

        for j in 0..N_LIMBS {
            // Boolean carries.
            eval.add_constraint(c[j].clone() * (c[j].clone() - E::F::one()));
            let cin = if j == 0 { E::F::zero() } else { c[j - 1].clone() };
            let (a, b) = (cur(0, j), cur(1, j));
            eval.add_constraint(
                f_add.clone() * (a.clone() + b.clone() + cin.clone() - r[j].clone() - c[j].clone() * two16.clone())
                    + f_sub.clone() * (r[j].clone() + b + cin - a - c[j].clone() * two16.clone()),
            );
        }

        for k in 0..STACK_DEPTH {
            for j in 0..N_LIMBS {
                let t = s[k][j][1].clone();
                let down = if k == 0 { E::F::zero() } else { cur(k - 1, j) }; // value shifted in from above
                let push_v = if k == 0 { imm[j].clone() } else { down.clone() };
                let arith_v = if k == 0 { r[j].clone() } else { cur(k + 1, j) };
                let pop_v = cur(k + 1, j);
                let dup1_v = if k == 0 { cur(0, j) } else { down.clone() };
                let dup2_v = if k == 0 { cur(1, j) } else { down.clone() };
                let swap_v = match k { 0 => cur(1, j), 1 => cur(0, j), _ => cur(k, j) };
                let keep_v = cur(k, j);
                eval.add_constraint(
                    f_push.clone() * (t.clone() - push_v)
                        + (f_add.clone() + f_sub.clone()) * (t.clone() - arith_v)
                        + f_pop.clone() * (t.clone() - pop_v)
                        + f_dup1.clone() * (t.clone() - dup1_v)
                        + f_dup2.clone() * (t.clone() - dup2_v)
                        + f_swap1.clone() * (t.clone() - swap_v)
                        + f_keep.clone() * (t - keep_v),
                );
                eval.add_constraint(is_first.clone() * cur(k, j));
            }
        }
        for j in 0..N_LIMBS {
            eval.add_constraint(is_last.clone() * (cur(0, j) - E::F::from(BaseField::from(self.output[j]))));
        }
        let mult = f_add + f_sub;
        for j in 0..N_LIMBS {
            eval.add_to_relation(RelationEntry::new(&self.rel, E::EF::from(mult.clone()), &[r[j].clone()]));
        }
        eval.finalize_logup();
        eval
    }
}
pub type EvmStepComponent = FrameworkComponent<EvmStepEval>;

#[derive(Clone)]
pub struct Rc16Eval { pub rel: Rc16Rel }
impl FrameworkEval for Rc16Eval {
    fn log_size(&self) -> u32 { RC16_LOG }
    fn max_constraint_log_degree_bound(&self) -> u32 { RC16_LOG + 1 }
    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let v = eval.get_preprocessed_column(PreProcessedColumnId { id: RC16_ID.into() });
        let m = eval.next_trace_mask();
        eval.add_to_relation(RelationEntry::new(&self.rel, -E::EF::from(m), &[v]));
        eval.finalize_logup();
        eval
    }
}
pub type Rc16Component = FrameworkComponent<Rc16Eval>;
