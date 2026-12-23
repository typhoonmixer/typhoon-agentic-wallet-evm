//! M18 — the outer circuit's composition evaluation for the Solidity verifier, GENERATED from
//! the components' own constraint code: each component's `FrameworkEval::evaluate` is run
//! through stwo's symbolic `ExprEvaluator` (constraints + LogUp-in-pairs constraints, the
//! relation's `combine` as named intermediates), converted to a small IR whose leaves are the
//! sampled values of the four trees, the claimed sums and the lookup elements, then
//!   - evaluated in Rust ([`AirGen::eval`]) and checked against stwo's
//!     `eval_composition_polynomial_at_point` on real proofs (`p2k_sol::checkpoints`), and
//!   - emitted as Yul ([`AirGen::yul`]): straight-line QM31 code, every compound node through a
//!     memory temporary (no deep expression nesting, no stack-too-deep).
//!
//! The evaluated quantity is Σ_i rc^{N-1-i}·C_i(z) over the 52 constraints in component order
//! (stwo's `PointEvaluationAccumulator` order); the verifier compares it with
//! V(z)·(left(z) + V(z)·right(z)) where V is the vanishing polynomial of the max trace domain
//! (one denominator for every component under the lifted protocol).
use crate::p2k_sol::Layout;
use circuit_prover::circuit_air::components as c;
use circuit_verifier::relations::CommonLookupElements;
use num_traits::{One, Zero};
use std::collections::HashMap;
use stwo::core::fields::m31::M31;
use stwo::core::fields::qm31::{SecureField, QM31};
use stwo_constraint_framework::expr::{BaseExpr, ExprEvaluator, ExtExpr};
use stwo_constraint_framework::FrameworkEval;

#[derive(Clone, Debug, PartialEq)]
pub enum Ir {
    /// sampled value (flat index: tree, column, sample)
    Sv(usize),
    Const(QM31),
    /// claimed sum of component k
    Claimed(usize),
    /// the lookup elements: z, alpha^i
    Z,
    Alpha(usize),
    /// intermediate (global slot)
    Tmp(usize),
    Add(Box<Ir>, Box<Ir>),
    Sub(Box<Ir>, Box<Ir>),
    Mul(Box<Ir>, Box<Ir>),
    Neg(Box<Ir>),
    /// a + b·i + c·u + d·iu (QM31::from_partial_evals)
    Fpe(Box<[Ir; 4]>),
}

fn konst(x: &Ir) -> Option<QM31> {
    if let Ir::Const(q) = x { Some(*q) } else { None }
}
fn add(a: Ir, b: Ir) -> Ir {
    match (konst(&a), konst(&b)) {
        (Some(x), Some(y)) => Ir::Const(x + y),
        (Some(x), _) if x.is_zero() => b,
        (_, Some(y)) if y.is_zero() => a,
        _ => Ir::Add(Box::new(a), Box::new(b)),
    }
}
fn sub(a: Ir, b: Ir) -> Ir {
    match (konst(&a), konst(&b)) {
        (Some(x), Some(y)) => Ir::Const(x - y),
        (_, Some(y)) if y.is_zero() => a,
        (Some(x), _) if x.is_zero() => neg(b),
        _ => Ir::Sub(Box::new(a), Box::new(b)),
    }
}
fn mul(a: Ir, b: Ir) -> Ir {
    match (konst(&a), konst(&b)) {
        (Some(x), Some(y)) => Ir::Const(x * y),
        (Some(x), _) if x.is_zero() => Ir::Const(QM31::zero()),
        (_, Some(y)) if y.is_zero() => Ir::Const(QM31::zero()),
        (Some(x), _) if x.is_one() => b,
        (_, Some(y)) if y.is_one() => a,
        _ => match (&a, &b) {
            (Ir::Alpha(0), _) => b,
            (_, Ir::Alpha(0)) => a,
            _ => Ir::Mul(Box::new(a), Box::new(b)),
        },
    }
}
fn neg(a: Ir) -> Ir {
    match a {
        Ir::Const(x) => Ir::Const(-x),
        Ir::Neg(x) => *x,
        _ => Ir::Neg(Box::new(a)),
    }
}

/// One component's generated constraints.
pub struct CompAir {
    pub name: String,
    /// (global tmp slot, expression) in creation order
    pub intermediates: Vec<(usize, Ir)>,
    pub constraints: Vec<Ir>,
}

pub struct AirGen {
    pub comps: Vec<CompAir>,
    pub n_tmp: usize,
    /// largest alpha power used
    pub max_alpha: usize,
}

struct Ctx<'a> {
    lay: &'a Layout,
    k: usize,
    trace_base: usize,
    inter_base: usize,
    n_trace: usize,
    pp: &'a HashMap<String, usize>,
    names: HashMap<String, usize>,
    log_size: u32,
    max_alpha: usize,
}

impl Ctx<'_> {
    fn col(&self, s: &str) -> Ir {
        // "trace_{interaction}_column_{idx}_offset_{0|neg_1}"
        let rest = s.strip_prefix("trace_").unwrap();
        let (inter, rest) = rest.split_once("_column_").unwrap();
        let (idx, off) = rest.split_once("_offset_").unwrap();
        let (inter, idx): (usize, usize) = (inter.parse().unwrap(), idx.parse().unwrap());
        let off: isize = if off == "0" { 0 } else if off == "neg_1" { -1 } else { panic!("offset {off}") };
        let (tree, col) = match inter {
            1 => {
                assert!(idx < self.n_trace, "trace column after the interaction columns");
                (1, self.trace_base + idx)
            }
            2 => {
                assert!(idx >= self.n_trace, "interaction column before the trace columns");
                (2, self.inter_base + idx - self.n_trace)
            }
            _ => panic!("interaction {inter}"),
        };
        let offs = &self.lay.offsets[tree][col];
        let k = offs.iter().position(|o| *o == off).unwrap_or_else(|| panic!("tree {tree} col {col}: no sample at offset {off}"));
        Ir::Sv(self.lay.sv_index[tree][col] + k)
    }
    fn param(&mut self, p: &str) -> Ir {
        if let Some(&c) = self.pp.get(p) {
            return Ir::Sv(self.lay.sv_index[0][c]);
        }
        if let Some(&t) = self.names.get(p) {
            return Ir::Tmp(t);
        }
        if p == "claimed_sum" {
            return Ir::Claimed(self.k);
        }
        if p == "CommonLookupElements_z" {
            return Ir::Z;
        }
        if let Some(i) = p.strip_prefix("CommonLookupElements_alpha") {
            let i: usize = i.parse().unwrap();
            self.max_alpha = self.max_alpha.max(i);
            return Ir::Alpha(i);
        }
        panic!("unknown parameter {p}")
    }
    fn base(&mut self, e: &BaseExpr) -> Ir {
        match e {
            BaseExpr::Col(_) => self.col(&e.format_expr()),
            BaseExpr::Const(m) => Ir::Const(QM31::from(*m)),
            BaseExpr::Param(p) => self.param(p),
            BaseExpr::Add(a, b) => {
                let (a, b) = (self.base(a), self.base(b));
                add(a, b)
            }
            BaseExpr::Sub(a, b) => {
                let (a, b) = (self.base(a), self.base(b));
                sub(a, b)
            }
            BaseExpr::Mul(a, b) => {
                let (a, b) = (self.base(a), self.base(b));
                mul(a, b)
            }
            BaseExpr::Neg(a) => {
                let a = self.base(a);
                neg(a)
            }
            BaseExpr::Inv(a) => match &**a {
                BaseExpr::Param(p) if p == "column_size" => Ir::Const(QM31::from(M31::from(1u32 << self.log_size).inverse())),
                other => panic!("inverse of {other:?}"),
            },
        }
    }
    fn ext(&mut self, e: &ExtExpr) -> Ir {
        match e {
            ExtExpr::SecureCol([a, b, c, d]) => {
                let v = [self.base(a), self.base(b), self.base(c), self.base(d)];
                let zero = |x: &Ir| konst(x).is_some_and(|q| q.is_zero());
                if zero(&v[1]) && zero(&v[2]) && zero(&v[3]) {
                    return v[0].clone();
                }
                if v.iter().all(|x| konst(x).is_some()) {
                    return Ir::Const(QM31::from_partial_evals(v.map(|x| konst(&x).unwrap())));
                }
                Ir::Fpe(Box::new(v))
            }
            ExtExpr::Const(q) => Ir::Const(*q),
            ExtExpr::Param(p) => self.param(p),
            ExtExpr::Add(a, b) => {
                let (a, b) = (self.ext(a), self.ext(b));
                add(a, b)
            }
            ExtExpr::Sub(a, b) => {
                let (a, b) = (self.ext(a), self.ext(b));
                sub(a, b)
            }
            ExtExpr::Mul(a, b) => {
                let (a, b) = (self.ext(a), self.ext(b));
                mul(a, b)
            }
            ExtExpr::Neg(a) => {
                let a = self.ext(a);
                neg(a)
            }
        }
    }
}

fn eval_of(name: &str, log: u32) -> ExprEvaluator {
    let el = CommonLookupElements::dummy();
    let ev = ExprEvaluator::new();
    match name {
        "eq" => c::eq::Eval { log_size: log, common_lookup_elements: el }.evaluate(ev),
        "qm_31_ops" => c::qm_31_ops::Eval { claim: c::qm_31_ops::Claim { log_size: log }, common_lookup_elements: el }.evaluate(ev),
        "triple_xor" => c::triple_xor::Eval { claim: c::triple_xor::Claim { log_size: log }, common_lookup_elements: el }.evaluate(ev),
        "m_31_to_u_32" => c::m_31_to_u_32::Eval { claim: c::m_31_to_u_32::Claim { log_size: log }, common_lookup_elements: el }.evaluate(ev),
        "blake_g_gate" => c::blake_g_gate::Eval { claim: c::blake_g_gate::Claim { log_size: log }, common_lookup_elements: el }.evaluate(ev),
        "range_check_16" => c::range_check_16::Eval { claim: c::range_check_16::Claim {}, common_lookup_elements: el }.evaluate(ev),
        "verify_bitwise_xor_4" => c::verify_bitwise_xor_4::Eval { claim: c::verify_bitwise_xor_4::Claim {}, common_lookup_elements: el }.evaluate(ev),
        "verify_bitwise_xor_7" => c::verify_bitwise_xor_7::Eval { claim: c::verify_bitwise_xor_7::Claim {}, common_lookup_elements: el }.evaluate(ev),
        "verify_bitwise_xor_8" => c::verify_bitwise_xor_8::Eval { claim: c::verify_bitwise_xor_8::Claim {}, common_lookup_elements: el }.evaluate(ev),
        "verify_bitwise_xor_9" => c::verify_bitwise_xor_9::Eval { claim: c::verify_bitwise_xor_9::Claim {}, common_lookup_elements: el }.evaluate(ev),
        "verify_bitwise_xor_12" => c::verify_bitwise_xor_12::Eval { claim: c::verify_bitwise_xor_12::Claim {}, common_lookup_elements: el }.evaluate(ev),
        other => panic!("unknown component {other}"),
    }
}

/// Build the IR of every component (in commit order) from its symbolic evaluation.
pub fn gen_air(lay: &Layout) -> AirGen {
    let pp: HashMap<String, usize> = lay.pp_ids.iter().enumerate().map(|(i, s)| (s.clone(), i)).collect();
    let mut comps = vec![];
    let (mut tb, mut ib) = (0, 0);
    let mut n_tmp = 0;
    let mut max_alpha = 0;
    for k in 0..lay.comp_names.len() {
        let name = &lay.comp_names[k];
        let log = lay.comp_log_sizes[k];
        let ev = eval_of(name, log);
        assert_eq!(ev.cur_var_index, lay.comp_trace_cols[k] + lay.comp_inter_cols[k], "{name}: column count");
        // intermediates in creation order ("intermediate{N}")
        let mut inames: Vec<(usize, String)> = ev
            .intermediates
            .keys()
            .chain(ev.ext_intermediates.keys())
            .map(|n| (n.strip_prefix("intermediate").unwrap().parse::<usize>().unwrap(), n.clone()))
            .collect();
        inames.sort();
        let mut ctx = Ctx { lay, k, trace_base: tb, inter_base: ib, n_trace: lay.comp_trace_cols[k], pp: &pp, names: HashMap::new(), log_size: log, max_alpha: 0 };
        let mut intermediates = vec![];
        for (_, n) in &inames {
            let ir = if let Some(e) = ev.intermediates.get(n) { ctx.base(e) } else { ctx.ext(&ev.ext_intermediates[n]) };
            ctx.names.insert(n.clone(), n_tmp);
            intermediates.push((n_tmp, ir));
            n_tmp += 1;
        }
        let constraints: Vec<Ir> = ev.constraints.iter().map(|e| ctx.ext(e)).collect();
        max_alpha = max_alpha.max(ctx.max_alpha);
        comps.push(CompAir { name: name.clone(), intermediates, constraints });
        tb += lay.comp_trace_cols[k];
        ib += lay.comp_inter_cols[k];
    }
    assert_eq!(tb, lay.col_log[1].len());
    assert_eq!(ib, lay.col_log[2].len());
    AirGen { comps, n_tmp, max_alpha }
}

/// Values the generated code reads.
pub struct AirInputs<'a> {
    pub sv: &'a [SecureField],
    pub claimed: &'a [SecureField],
    pub z: SecureField,
    pub alpha: SecureField,
}

impl AirGen {
    pub fn n_constraints(&self) -> usize {
        self.comps.iter().map(|c| c.constraints.len()).sum()
    }

    /// Σ_i rc^{N-1-i}·C_i(z) with the IR (Rust reference of the generated Yul).
    pub fn eval(&self, x: &AirInputs, rc: SecureField) -> SecureField {
        let mut powers = vec![SecureField::one()];
        for _ in 0..self.max_alpha {
            let l = *powers.last().unwrap();
            powers.push(l * x.alpha);
        }
        let mut tmp = vec![SecureField::zero(); self.n_tmp];
        fn ev(ir: &Ir, x: &AirInputs, pw: &[SecureField], tmp: &[SecureField]) -> SecureField {
            match ir {
                Ir::Sv(i) => x.sv[*i],
                Ir::Const(q) => *q,
                Ir::Claimed(k) => x.claimed[*k],
                Ir::Z => x.z,
                Ir::Alpha(i) => pw[*i],
                Ir::Tmp(t) => tmp[*t],
                Ir::Add(a, b) => ev(a, x, pw, tmp) + ev(b, x, pw, tmp),
                Ir::Sub(a, b) => ev(a, x, pw, tmp) - ev(b, x, pw, tmp),
                Ir::Mul(a, b) => ev(a, x, pw, tmp) * ev(b, x, pw, tmp),
                Ir::Neg(a) => -ev(a, x, pw, tmp),
                Ir::Fpe(v) => QM31::from_partial_evals([ev(&v[0], x, pw, tmp), ev(&v[1], x, pw, tmp), ev(&v[2], x, pw, tmp), ev(&v[3], x, pw, tmp)]),
            }
        }
        let mut acc = SecureField::zero();
        for c in &self.comps {
            for (slot, e) in &c.intermediates {
                tmp[*slot] = ev(e, x, &powers, &tmp);
            }
            for e in &c.constraints {
                acc = acc * rc + ev(e, x, &powers, &tmp);
            }
        }
        acc
    }

    /// The Yul body computing `acc` from the inputs at the fixed addresses of [`Mem`] (packed QM31
    /// words) and `rc`. Helpers: qadd, qsub, qneg, qmul, qmulm, qfpe. Expressions nest up to depth
    /// `MAX_DEPTH`; deeper subtrees go through memory temporaries.
    pub fn yul(&self, m: &Mem) -> String {
        let mut out = String::new();
        for c in &self.comps {
            out.push_str(&format!("            // ── {} ──\n", c.name));
            for (slot, e) in &c.intermediates {
                let mut next = self.n_tmp;
                let (s, _) = emit(e, &mut out, &mut next, m);
                out.push_str(&format!("            mstore({:#x}, {})\n", m.tmp + slot * 32, s));
            }
            for e in &c.constraints {
                let mut next = self.n_tmp;
                let (s, _) = emit(e, &mut out, &mut next, m);
                out.push_str(&format!("            acc := qadd(qmul(acc, rc), {s})\n"));
            }
        }
        out
    }
}

const MAX_DEPTH: usize = 2;

pub fn qlit(q: &QM31) -> String {
    let [a, b, c, d] = q.to_m31_array().map(|m| m.0 as u128);
    let w: [u128; 2] = [a | (b << 64), c | (d << 64)];
    format!("0x{:032x}{:032x}", w[1], w[0])
}

/// Memory layout of the generated CircuitAir contract (inputs copied there from calldata):
/// rc at 0x80, then z, alpha^0..alpha^MAX, the claimed sums, the sampled values, scratch.
pub struct Mem {
    pub le: usize,
    pub cs: usize,
    pub sv: usize,
    pub tmp: usize,
}
impl Mem {
    pub fn new(max_alpha: usize, n_comp: usize, n_sv: usize) -> Mem {
        let le = 0xa0;
        let cs = le + 32 * (2 + max_alpha);
        let sv = cs + 32 * n_comp;
        let tmp = sv + 32 * n_sv;
        Mem { le, cs, sv, tmp }
    }
}

fn simple(ir: &Ir, m: &Mem) -> Option<String> {
    match ir {
        Ir::Sv(i) => Some(format!("mload({:#x})", m.sv + i * 32)),
        Ir::Const(q) => Some(qlit(q)),
        Ir::Claimed(k) => Some(format!("mload({:#x})", m.cs + k * 32)),
        Ir::Z => Some(format!("mload({:#x})", m.le)),
        Ir::Alpha(i) => Some(format!("mload({:#x})", m.le + (i + 1) * 32)),
        Ir::Tmp(t) => Some(format!("mload({:#x})", m.tmp + t * 32)),
        _ => None,
    }
}

/// A base-field constant (only c0 nonzero): multiplied with the cheap scalar product.
fn base_const(ir: &Ir) -> Option<u32> {
    let q = konst(ir)?;
    let [a, b, c, d] = q.to_m31_array().map(|m| m.0);
    if b == 0 && c == 0 && d == 0 { Some(a) } else { None }
}

/// Emit statements computing `ir`; return (Yul expression, nesting depth).
fn emit(ir: &Ir, out: &mut String, next: &mut usize, m: &Mem) -> (String, usize) {
    if let Some(s) = simple(ir, m) {
        return (s, 0);
    }
    let arg = |x: &Ir, out: &mut String, next: &mut usize| -> (String, usize) {
        let (e, d) = emit(x, out, next, m);
        if d >= MAX_DEPTH {
            let slot = *next;
            *next += 1;
            out.push_str(&format!("            mstore({:#x}, {e})\n", m.tmp + slot * 32));
            (format!("mload({:#x})", m.tmp + slot * 32), 0)
        } else {
            (e, d)
        }
    };
    let (call, d) = match ir {
        Ir::Mul(a, b) if base_const(b).is_some() || base_const(a).is_some() => {
            let (k, x) = if let Some(k) = base_const(b) { (k, a) } else { (base_const(a).unwrap(), b) };
            let (e, d) = arg(x, out, next);
            (format!("qmulm({e}, {k})"), d)
        }
        Ir::Add(a, b) | Ir::Sub(a, b) | Ir::Mul(a, b) => {
            let f = match ir {
                Ir::Add(..) => "qadd",
                Ir::Sub(..) => "qsub",
                _ => "qmul",
            };
            let (ea, da) = arg(a, out, next);
            let (eb, db) = arg(b, out, next);
            (format!("{f}({ea}, {eb})"), da.max(db))
        }
        Ir::Neg(a) => {
            let (e, d) = arg(a, out, next);
            (format!("qneg({e})"), d)
        }
        Ir::Fpe(v) => {
            let mut a = vec![];
            let mut d = 0;
            for x in v.iter() {
                let (e, dx) = arg(x, out, next);
                a.push(e);
                d = d.max(dx);
            }
            (format!("qfpe({}, {}, {}, {})", a[0], a[1], a[2], a[3]), d)
        }
        _ => unreachable!(),
    };
    (call, d + 1)
}
