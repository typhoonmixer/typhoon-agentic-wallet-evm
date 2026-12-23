//! Segmented proving (M9): the execution is cut into clk ranges ("segments"), each proven by
//! its own S-two proof, plus one "table" proof (entry, init/final stack + memory tables, the
//! public lookup tables). Peak memory is one segment, not the whole execution.
//!
//! Linking (soundness): all proofs share ONE LogUp bus. Its challenges are drawn from a global
//! transcript that absorbs the public input, the segment plan (instances, cut states) and the
//! preprocessed + main trace commitments of EVERY part; only then does each part commit its
//! interaction trace and finish its own transcript (seeded from the global one). The verifier
//! checks Σ_parts claimed_sum + public_sum = 0. Every tuple that crosses a cut — the STATE at
//! the cut, stack/memory cells written in one segment and read in another (offline memory
//! checking with timestamps), call frames (FRAME/SUSPEND/RET), copy chains, keccak sponge chains, chip
//! calls — balances only if both sides are in committed traces, exactly as within one proof.
//! The STATE at every cut is published (`cuts`) and absorbed by every transcript, so the plan
//! is fixed before the challenges; it is an audit record — the binding between segments is the
//! shared bus above (a forged cut, a dropped/replaced/spliced segment or an edited boundary
//! row leaves the global sum unbalanced; see `tests/vm_seg.rs`).
use super::prove::*;
use super::wit::{PubIn, Wit};
use super::*;
use crate::{DefaultMC, fri};
use rayon::prelude::*;
use std::collections::HashMap;
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::pcs::CommitmentSchemeVerifier;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::verifier::verify;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::poly::circle::PolyOps;
use stwo::prover::{CommitmentSchemeProver, ComponentProver, prove};
use stwo_constraint_framework::TraceLocationAllocator;

type MC = DefaultMC;
type H = <MC as MerkleChannel>::H;
type Root = <H as stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted>::Hash;

/// One component instance of a part: (family index in `fam_list`, log size).
pub type Inst = (usize, u32);

/// Traces of one part.
pub struct Part {
    pub insts: Vec<Inst>,
    pub main: Vec<Vec<Vec<F>>>,
    pub pp: Vec<Vec<Vec<F>>>,
}

#[derive(Clone, Debug)]
pub struct Plan {
    /// bounds[0] = 0 < bounds[1] < … < bounds[S] = u32::MAX; segment k = rows emitted at clk in
    /// [bounds[k], bounds[k+1]).
    pub bounds: Vec<u32>,
    /// STATE tuple (tag, ctx, code, pc, sp, clk, rdc, rdo, rdl) consumed at clk bounds[k], k = 1..S-1.
    pub cuts: Vec<Vec<u32>>,
}

#[derive(Clone)]
pub struct PartProof {
    pub insts: Vec<Inst>,
    pub sums: Vec<SF>,
    pub proof: StarkProof<H>,
}

#[derive(Clone)]
pub struct SegProof {
    pub cuts: Vec<Vec<u32>>,
    /// execution segments, then the table part (last)
    pub parts: Vec<PartProof>,
}

/// Families proven in execution segments (rows, no preprocessed columns).
pub fn exec_fams(fams: &[Box<dyn DynFam>]) -> Vec<usize> {
    let n = fams.len() - N_TABLES;
    (0..n).filter(|&i| fams[i].name() != "entry").collect()
}
/// Families of the table part, in order.
pub fn table_fams(fams: &[Box<dyn DynFam>]) -> Vec<usize> {
    let n = fams.len() - N_TABLES;
    let mut v: Vec<usize> = (0..n).filter(|&i| fams[i].name() == "entry").collect();
    v.extend(n..fams.len());
    v
}

fn n_lookups(fm: &dyn DynFam, npp: usize) -> usize {
    fm.eval_c(&vec![F::zero(); fm.n_cols()], &vec![F::zero(); npp]).lookups.len()
}
/// Cells per row of a family: main + interaction (lookups in pairs, 4 base columns each).
pub fn row_cost(fm: &dyn DynFam, npp: usize) -> u64 {
    (fm.n_cols() + npp + 4 * n_lookups(fm, npp).div_ceil(2)) as u64
}

/// Power-of-two instances covering n rows: at most 3, the last one padded.
pub fn chunks(n: usize) -> Vec<(usize, u32)> {
    let mut v = vec![];
    let mut rem = n;
    while rem > 0 {
        if v.len() == 2 || rem <= 16 {
            v.push((rem, log_for(rem)));
            break;
        }
        let l = usize::BITS - 1 - rem.leading_zeros();
        if (1usize << l) == rem || rem - (1 << l) <= (1 << l) / 16 {
            // exact, or the remainder is small enough to pad
            v.push((rem, log_for(rem)));
            break;
        }
        v.push((1 << l, l));
        rem -= 1 << l;
    }
    v
}

/// FRAME multiplicities (how often each frame is looked up) are patched into the witness rows
/// of the entry / call rows; needs every row, so it is done once before cutting.
pub fn patch_frames(w: &mut Wit) {
    let fams = fam_list(&w.f);
    let mut uses: HashMap<u32, u64> = HashMap::new();
    for fm in fams.iter() {
        let Some(r) = w.rows.get(&fm.name()) else { continue };
        let npp = fm.pp_ids().len();
        let loc: Vec<(u32, u64)> = r
            .rows
            .par_iter()
            .flat_map_iter(|row| {
                let pp = vec![F::one(); npp]; // only `entry` has pp (selector, row 0)
                fm.eval_c(row, &pp).lookups.into_iter().filter(|(mu, t)| t[0].0 == tag::FRAME && !mu.is_zero() && mu.0 < (1 << 30)).map(|(mu, t)| (t[1].0, mu.0 as u64))
            })
            .collect();
        for (c, m) in loc {
            *uses.entry(c).or_insert(0) += m;
        }
    }
    let (e, c) = (w.f.entry.mf, (w.f.call.st, w.f.call.mf));
    if let Some(r) = w.rows.get_mut("entry") {
        r.rows[0][e] = f(uses.get(&0).copied().unwrap_or(0));
    }
    for (name, (st, mf)) in [("call", c)] {
        if let Some(r) = w.rows.get_mut(name) {
            for row in r.rows.iter_mut() {
                if !row[st.en].is_zero() {
                    row[mf] = f(uses.get(&row[st.nf].0).copied().unwrap_or(0)); // callee frame id
                }
            }
        }
    }
}

/// The STATE tuple consumed at clk `b` by a row emitted at clk `b`, if any.
fn cut_state(w: &Wit, fams: &[Box<dyn DynFam>], ex: &[usize], b: u32) -> Option<Vec<u32>> {
    for &i in ex {
        let Some(r) = w.rows.get(&fams[i].name()) else { continue };
        let lo = r.clk.partition_point(|&c| c < b);
        let hi = r.clk.partition_point(|&c| c <= b);
        for row in &r.rows[lo..hi] {
            for (mu, t) in fams[i].eval_c(row, &[]).lookups {
                if mu == F::one() && t[0].0 == tag::STATE && t[5].0 == b {
                    return Some(t.iter().map(|x| x.0).collect());
                }
            }
        }
    }
    None
}

/// Cut the execution into segments of at most ≈ `max_cells` trace cells each.
pub fn plan(w: &Wit, max_cells: u64) -> Plan {
    let fams = fam_list(&w.f);
    let ex = exec_fams(&fams);
    let maxclk = ex.iter().filter_map(|&i| w.rows.get(&fams[i].name())).filter_map(|r| r.clk.last().copied()).max().unwrap_or(0) as usize;
    let mut cost = vec![0u64; maxclk + 2];
    for &i in &ex {
        let Some(r) = w.rows.get(&fams[i].name()) else { continue };
        let c = row_cost(fams[i].as_ref(), 0);
        for &t in &r.clk {
            cost[t as usize] += c;
        }
    }
    let total: u64 = cost.iter().sum();
    // 10% headroom for power-of-two padding of the instances
    let nseg = ((total as f64 * 1.10) / max_cells as f64).ceil().max(1.0) as u64;
    let target = total.div_ceil(nseg);
    let mut bounds = vec![0u32];
    let mut cuts = vec![];
    let mut acc = 0u64;
    let mut clk = 0usize;
    while clk <= maxclk && (bounds.len() as u64) < nseg {
        acc += cost[clk];
        clk += 1;
        if acc >= target * bounds.len() as u64 {
            // first clk ≥ here where a step consumes STATE(clk)
            let mut b = clk as u32;
            while (b as usize) <= maxclk {
                if let Some(st) = cut_state(w, &fams, &ex, b) {
                    bounds.push(b);
                    cuts.push(st);
                    break;
                }
                b += 1;
            }
            while clk < b as usize {
                acc += cost[clk];
                clk += 1;
            }
        }
    }
    bounds.push(u32::MAX);
    Plan { bounds, cuts }
}

fn to_cols(rows: &[Vec<F>], nc: usize, log: u32) -> Vec<Vec<F>> {
    let n = 1usize << log;
    let mut cols = vec![vec![F::zero(); n]; nc];
    for (r, row) in rows.iter().enumerate() {
        for c in 0..nc {
            cols[c][r] = row[c];
        }
    }
    cols
}

/// Instances of execution segment k (from the row counts only).
pub fn seg_insts(w: &Wit, fams: &[Box<dyn DynFam>], plan: &Plan, k: usize) -> Vec<Inst> {
    let mut v = vec![];
    for i in exec_fams(fams) {
        let Some(r) = w.rows.get(&fams[i].name()) else { continue };
        let lo = r.clk.partition_point(|&c| c < plan.bounds[k]);
        let hi = r.clk.partition_point(|&c| c < plan.bounds[k + 1]);
        v.extend(chunks(hi - lo).into_iter().map(|(_, l)| (i, l)));
    }
    v
}

/// Traces of execution segment k (row families only).
pub fn build_exec(w: &Wit, fams: &[Box<dyn DynFam>], plan: &Plan, k: usize) -> Part {
    let (lo_clk, hi_clk) = (plan.bounds[k], plan.bounds[k + 1]);
    let mut part = Part { insts: vec![], main: vec![], pp: vec![] };
    for i in exec_fams(fams) {
        let Some(r) = w.rows.get(&fams[i].name()) else { continue };
        let lo = r.clk.partition_point(|&c| c < lo_clk);
        let hi = r.clk.partition_point(|&c| c < hi_clk);
        let mut at = lo;
        for (n, l) in chunks(hi - lo) {
            part.insts.push((i, l));
            part.main.push(to_cols(&r.rows[at..at + n], fams[i].n_cols(), l));
            part.pp.push(vec![]);
            at += n;
        }
    }
    part
}

/// Lookups into the public tables made by a part (to size the table multiplicities).
pub fn count_tables(fams: &[Box<dyn DynFam>], part: &Part, counts: &mut HashMap<Vec<u32>, i64>) {
    for (j, &(i, l)) in part.insts.iter().enumerate() {
        let fm = &fams[i];
        let nc = fm.n_cols();
        let m = &part.main[j];
        let pp = &part.pp[j];
        let loc: HashMap<Vec<u32>, i64> = (0..1usize << l)
            .into_par_iter()
            .fold(HashMap::new, |mut h: HashMap<Vec<u32>, i64>, r| {
                let row: Vec<F> = (0..nc).map(|c| m[c][r]).collect();
                let pr: Vec<F> = pp.iter().map(|c| c[r]).collect();
                for (mu, t) in fm.eval_c(&row, &pr).lookups {
                    if !mu.is_zero() && TABLE_TAGS.contains(&t[0].0) {
                        *h.entry(key(&t)).or_insert(0) += signed(mu);
                    }
                }
                h
            })
            .reduce(HashMap::new, |mut a, b| {
                for (k, v) in b {
                    *a.entry(k).or_insert(0) += v;
                }
                a
            });
        for (k, v) in loc {
            *counts.entry(k).or_insert(0) += v;
        }
    }
}

/// The table part: entry row, stack/memory init-final tables, lookup tables with the
/// multiplicities counted over all execution segments (and the entry row).
pub fn build_tables(w: &Wit, fams: &[Box<dyn DynFam>], mut counts: HashMap<Vec<u32>, i64>) -> Part {
    let p = w.pubin.as_ref().unwrap();
    let ppm = preprocessed(p, &w.f);
    let mut part = Part { insts: vec![], main: vec![], pp: vec![] };
    for &i in &table_fams(fams) {
        let fm = &fams[i];
        let name = fm.name();
        let (l, ppc) = ppm.get(&name).cloned().unwrap();
        let n = 1usize << l;
        let cols = if name == "entry" {
            let rows = &w.rows.get("entry").unwrap().rows;
            let c = to_cols(rows, fm.n_cols(), l);
            let tmp = Part { insts: vec![(i, l)], main: vec![c.clone()], pp: vec![ppc.clone()] };
            count_tables(fams, &tmp, &mut counts);
            c
        } else if name == Family::name(&w.f.stack_t) {
            let mut c = vec![vec![F::zero(); n]; 17];
            for r in 0..n {
                if ppc[18][r].is_zero() {
                    continue;
                }
                let (v, t) = w.stack_final(ppc[0][r].0, ppc[1][r].0);
                let lv = wit::limbs(v);
                for j in 0..16 {
                    c[j][r] = f(lv[j] as u64);
                }
                c[16][r] = f(t as u64);
            }
            c
        } else if name == Family::name(&w.f.mem_t) {
            super::prove::mem_table_cols(w, &ppc, n, &mut counts)
        } else {
            let tg = table_tag(&name).unwrap();
            let wd = table_width(&w.f, &name);
            let mut c = vec![F::zero(); n];
            for r in 0..n {
                if ppc.len() > wd && ppc[wd][r].is_zero() {
                    continue;
                }
                let mut kk = vec![tg];
                kk.extend(ppc.iter().take(wd).map(|x| x[r].0));
                if let Some(v) = counts.remove(&kk) {
                    c[r] = if v >= 0 { f(v as u64) } else { -f((-v) as u64) };
                }
            }
            vec![c]
        };
        part.insts.push((i, l));
        part.main.push(cols);
        part.pp.push(ppc);
    }
    super::prove::prune(&mut counts);
    assert!(counts.is_empty(), "lookups into tables with no matching row: {:?}", counts.keys().take(3).collect::<Vec<_>>());
    part
}

fn plan_digest(insts: &[Vec<Inst>], cuts: &[Vec<u32>]) -> Vec<u32> {
    let mut v = vec![insts.len() as u32];
    for p in insts {
        v.push(p.len() as u32);
        for &(i, l) in p {
            v.push(i as u32);
            v.push(l);
        }
    }
    v.push(cuts.len() as u32);
    for c in cuts {
        v.extend(c);
    }
    v
}

/// Part index of the global transcript: 2^31 − 1, the value `usize::MAX >> 33` had on 64-bit hosts
/// (every segmented proof so far), the same on wasm32.
const GLOBAL_PART: usize = 0x7fff_ffff;

fn part_channel(p: &PubIn, digest: &[u32], k: usize) -> <MC as MerkleChannel>::C {
    let mut ch = <MC as MerkleChannel>::C::default();
    ch.mix_u32s(&pub_digest(p));
    fri().mix_into(&mut ch);
    ch.mix_u32s(digest);
    ch.mix_u32s(&[k as u32]);
    ch
}

fn max_log(insts: &[Inst]) -> u32 {
    insts.iter().map(|x| x.1).max().unwrap_or(4)
}

fn pp_ids(fams: &[Box<dyn DynFam>], insts: &[Inst]) -> Vec<stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId> {
    let mut v: Vec<String> = insts.iter().flat_map(|&(i, _)| fams[i].pp_ids()).collect();
    if v.is_empty() {
        v.push("seg_dummy".into());
    }
    v.into_iter().map(|id| stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId { id }).collect()
}

/// Commit preprocessed + main of one part.
fn commit_part<'a>(
    part: &Part,
    tw: &'a stwo::prover::poly::twiddles::TwiddleTree<SimdBackend>,
    ch: &mut <MC as MerkleChannel>::C,
) -> CommitmentSchemeProver<'a, SimdBackend, MC> {
    let cfg = config(max_log(&part.insts));
    let mut pcs = CommitmentSchemeProver::<SimdBackend, MC>::new(cfg, tw);
    pcs.set_store_polynomials_coefficients();
    let mut b = pcs.tree_builder();
    for (j, pp) in part.pp.iter().enumerate() {
        b.extend_evals(pp.iter().map(|c| to_eval(c, part.insts[j].1)).collect::<Vec<_>>());
    }
    if part.pp.iter().all(|x| x.is_empty()) {
        // stwo cannot commit an empty tree: one unused all-zero preprocessed column
        b.extend_evals(vec![to_eval(&[F::zero(); 16], 4)]);
    }
    b.commit(ch);
    let mut b = pcs.tree_builder();
    for (j, m) in part.main.iter().enumerate() {
        b.extend_evals(m.iter().map(|c| to_eval(c, part.insts[j].1)).collect::<Vec<_>>());
    }
    b.commit(ch);
    pcs
}

pub struct SegOpts {
    /// target max trace cells per execution segment
    pub max_cells: u64,
    /// dishonest prover (tests): skip stwo's OODS sanity check
    pub unchecked: bool,
    /// print progress
    pub verbose: bool,
}

/// Prove a witness in segments. `tamper(k, part)` lets the soundness tests edit execution
/// segment k's traces (before table multiplicities are counted).
pub fn prove_seg(w: &mut Wit, o: &SegOpts, tamper: &dyn Fn(usize, &mut Part), plan_override: Option<Plan>) -> Result<(SegProof, Plan), String> {
    patch_frames(w);
    let pl = plan_override.unwrap_or_else(|| plan(w, o.max_cells));
    let w = &*w;
    let p = w.pubin.as_ref().unwrap();
    let fams = fam_list(&w.f);
    let s = pl.bounds.len() - 1;
    let t0 = std::time::Instant::now();
    // pass 1: every execution segment — instances, table counts, commitments (pp + main).
    // The plan digest needs every segment's instance list, which is known from the row counts
    // before building anything.
    let mut insts: Vec<Vec<Inst>> = (0..s).map(|k| seg_insts(w, &fams, &pl, k)).collect();
    let ppm = preprocessed(p, &w.f);
    insts.push(table_fams(&fams).iter().map(|&i| (i, ppm.get(&fams[i].name()).unwrap().0)).collect());
    drop(ppm);
    let total_rows: u64 = insts.iter().flatten().map(|x| 1u64 << x.1).sum();
    if total_rows >= MAX_ROWS {
        return Err("too many rows".into());
    }
    let digest = plan_digest(&insts, &pl.cuts);
    let gmax = insts.iter().map(|x| max_log(x)).max().unwrap();
    let tw = SimdBackend::precompute_twiddles(CanonicCoset::new(gmax + 1 + fri().log_blowup_factor).circle_domain().half_coset);
    let mut counts = HashMap::new();
    let mut roots: Vec<(Root, Root)> = vec![];
    let mut kept = vec![];
    for k in 0..s {
        let mut part = build_exec(w, &fams, &pl, k);
        tamper(k, &mut part);
        assert_eq!(part.insts, insts[k]);
        count_tables(&fams, &part, &mut counts);
        let mut ch = part_channel(p, &digest, k);
        let pcs = commit_part(&part, &tw, &mut ch);
        let r = pcs.roots();
        roots.push((r[0], r[1]));
        if k + 1 == s {
            // the last segment stays committed: it is proven first in pass 3 (no rebuild)
            kept.push((k, part, pcs, ch));
        }
        if o.verbose {
            eprintln!("  commit segment {k}/{s}: {:.1} s", t0.elapsed().as_secs_f64());
        }
    }
    let tables = build_tables(w, &fams, counts);
    let tables: Part = tables;
    assert_eq!(tables.insts, insts[s]);
    {
        let mut ch = part_channel(p, &digest, s);
        let pcs = commit_part(&tables, &tw, &mut ch);
        let r = pcs.roots();
        roots.push((r[0], r[1]));
        kept.push((s, tables, pcs, ch));
    }
    // global challenges
    let mut g = part_channel(p, &digest, GLOBAL_PART);
    for (a, b) in &roots {
        MC::mix_root(&mut g, *a);
        MC::mix_root(&mut g, *b);
    }
    let rel = Bus::draw(&mut g);
    let seed = g.draw_secure_felt();
    // pass 3: prove each part (the kept ones first, then rebuild the others)
    let mut parts: Vec<Option<PartProof>> = (0..=s).map(|_| None).collect();
    let mut kept: Vec<_> = kept.into_iter().map(Some).collect();
    let order: Vec<usize> = std::iter::once(s - 1).chain(std::iter::once(s)).chain(0..s - 1).collect();
    for k in order {
        let (part, mut pcs, mut ch) = if let Some(i) = kept.iter().position(|x| x.as_ref().is_some_and(|y| y.0 == k)) {
            let (_, part, pcs, ch) = kept[i].take().unwrap();
            (part, pcs, ch)
        } else {
            let mut part = build_exec(w, &fams, &pl, k);
            tamper(k, &mut part);
            let mut ch = part_channel(p, &digest, k);
            let pcs = commit_part(&part, &tw, &mut ch);
            let r = pcs.roots();
            assert!(r[0] == roots[k].0 && r[1] == roots[k].1, "non-deterministic trace");
            (part, pcs, ch)
        };
        ch.mix_felts(&[seed]);
        let mut sums = vec![];
        let mut b = pcs.tree_builder();
        for (j, &(i, l)) in part.insts.iter().enumerate() {
            let (tr, sm) = interaction(fams[i].as_ref(), l, &part.main[j], &part.pp[j], &rel);
            b.extend_evals(tr);
            sums.push(sm);
        }
        ch.mix_felts(&sums);
        b.commit(&mut ch);
        let ids = pp_ids(&fams, &part.insts);
        let mut al = TraceLocationAllocator::new_with_preprocessed_columns(&ids);
        let comps: Vec<Box<dyn ComponentProver<SimdBackend>>> = part.insts.iter().enumerate().map(|(j, &(i, l))| fams[i].comp(&mut al, l, rel.clone(), sums[j])).collect();
        let refs: Vec<&dyn ComponentProver<SimdBackend>> = comps.iter().map(|c| c.as_ref()).collect();
        drop(part);
        let proof = if o.unchecked {
            super::dishonest::prove_unchecked::<SimdBackend, MC>(&refs, &mut ch, pcs)
        } else {
            prove::<SimdBackend, MC>(&refs, &mut ch, pcs).map_err(|e| format!("part {k}: {e:?}"))?
        };
        parts[k] = Some(PartProof { insts: insts[k].clone(), sums, proof });
        if o.verbose {
            eprintln!("  prove part {k}/{s}: {:.1} s", t0.elapsed().as_secs_f64());
        }
    }
    Ok((SegProof { cuts: pl.cuts.clone(), parts: parts.into_iter().map(|x| x.unwrap()).collect() }, pl))
}

pub fn verify_seg(p: &PubIn, sp: &SegProof) -> Result<(), String> {
    virtual_code_check(p)?;
    let fams_s = wit::Fams::new(p.entry.clone(), p.env.clone());
    let fams = fam_list(&fams_s);
    let np = sp.parts.len();
    if np < 2 || sp.cuts.len() != np - 2 {
        return Err("bad number of parts / cuts".into());
    }
    let ppm = preprocessed(p, &fams_s);
    let ex = exec_fams(&fams);
    // the table part is exactly the table families at their public sizes
    let tf = table_fams(&fams);
    let want: Vec<Inst> = tf.iter().map(|&i| (i, ppm.get(&fams[i].name()).unwrap().0)).collect();
    if sp.parts[np - 1].insts != want {
        return Err("table part: wrong components".into());
    }
    for pt in &sp.parts[..np - 1] {
        for &(i, l) in &pt.insts {
            if !ex.contains(&i) || !(4..=26).contains(&l) {
                return Err("execution segment: bad component".into());
            }
        }
    }
    for pt in &sp.parts {
        if pt.sums.len() != pt.insts.len() || pt.proof.commitments.len() != 4 {
            return Err("malformed part".into());
        }
        if pt.proof.config != config(max_log(&pt.insts)) {
            return Err("wrong PCS config".into());
        }
    }
    let total_rows: u64 = sp.parts.iter().flat_map(|x| x.insts.iter()).map(|x| 1u64 << x.1).sum();
    if total_rows >= MAX_ROWS {
        return Err("too many rows".into());
    }
    // cut states: well-formed STATE tuples at strictly increasing clk
    for (j, c) in sp.cuts.iter().enumerate() {
        if c.len() != 10 || c[0] != tag::STATE || (j > 0 && c[5] <= sp.cuts[j - 1][5]) || c.iter().any(|&x| x >= P) {
            return Err("bad cut state".into());
        }
    }
    let insts: Vec<Vec<Inst>> = sp.parts.iter().map(|x| x.insts.clone()).collect();
    let digest = plan_digest(&insts, &sp.cuts);
    // expected preprocessed roots
    let gmax = insts.iter().map(|x| max_log(x)).max().unwrap();
    let tw = SimdBackend::precompute_twiddles(CanonicCoset::new(gmax + 1 + fri().log_blowup_factor).circle_domain().half_coset);
    let expected_pp = |pt: &PartProof, is_table: bool| -> Root {
        let mut pcsp = CommitmentSchemeProver::<SimdBackend, MC>::new(config(max_log(&pt.insts)), &tw);
        let chp = &mut <MC as MerkleChannel>::C::default();
        let mut b = pcsp.tree_builder();
        if is_table {
            for &(i, l) in &pt.insts {
                let (_, cols) = ppm.get(&fams[i].name()).cloned().unwrap();
                b.extend_evals(cols.iter().map(|c| to_eval(c, l)).collect::<Vec<_>>());
            }
        } else {
            b.extend_evals(vec![to_eval(&[F::zero(); 16], 4)]);
        }
        b.commit(chp);
        pcsp.roots()[0]
    };
    let mut chans = vec![];
    let mut pcss = vec![];
    let mut boundss = vec![];
    for (k, pt) in sp.parts.iter().enumerate() {
        let want = expected_pp(pt, k == np - 1);
        if pt.proof.commitments[0] != want {
            return Err(format!("part {k}: wrong preprocessed commitment"));
        }
        let mut ch = part_channel(p, &digest, k);
        let mut pcs = CommitmentSchemeVerifier::<MC>::new(config(max_log(&pt.insts)));
        let ids = pp_ids(&fams, &pt.insts);
        let mut al = TraceLocationAllocator::new_with_preprocessed_columns(&ids);
        let comps: Vec<_> = pt.insts.iter().enumerate().map(|(j, &(i, l))| fams[i].comp_v(&mut al, l, Bus::dummy(), pt.sums[j])).collect();
        let bounds: Vec<_> = comps.iter().map(|c| c.trace_log_degree_bounds()).collect();
        for tree in 0..2 {
            let mut v: Vec<u32> = bounds.iter().flat_map(|b| b[tree].clone()).collect();
            if tree == 0 && k < np - 1 {
                v = vec![4];
            }
            pcs.commit(pt.proof.commitments[tree], &v, &mut ch);
        }
        chans.push(ch);
        pcss.push(pcs);
        boundss.push(bounds);
    }
    let mut g = part_channel(p, &digest, GLOBAL_PART);
    for pt in &sp.parts {
        MC::mix_root(&mut g, pt.proof.commitments[0]);
        MC::mix_root(&mut g, pt.proof.commitments[1]);
    }
    let rel = Bus::draw(&mut g);
    let seed = g.draw_secure_felt();
    let mut total = public_sum(p, &rel);
    for pt in &sp.parts {
        for s in &pt.sums {
            total += *s;
        }
    }
    if total != SF::zero() {
        return Err("bus does not balance across segments (LogUp sums)".into());
    }
    for (k, pt) in sp.parts.iter().enumerate() {
        let ch = &mut chans[k];
        let pcs = &mut pcss[k];
        ch.mix_felts(&[seed]);
        ch.mix_felts(&pt.sums);
        let v: Vec<u32> = boundss[k].iter().flat_map(|b| b[2].clone()).collect();
        pcs.commit(pt.proof.commitments[2], &v, ch);
        let ids = pp_ids(&fams, &pt.insts);
        let mut al = TraceLocationAllocator::new_with_preprocessed_columns(&ids);
        let comps: Vec<_> = pt.insts.iter().enumerate().map(|(j, &(i, l))| fams[i].comp_v(&mut al, l, rel.clone(), pt.sums[j])).collect();
        let refs: Vec<&dyn stwo::core::air::Component> = comps.iter().map(|c| c.as_ref()).collect();
        verify(&refs, ch, pcs, pt.proof.clone()).map_err(|e| format!("part {k}: {e:?}"))?;
    }
    Ok(())
}
