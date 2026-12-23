//! Prover / verifier for the VM AIR.
use super::wit::{PubIn, Wit, code_rows, limbs};
use crate::exec::Word;
use super::*;
use crate::{DefaultMC, fri};
use rayon::prelude::*;
use std::collections::HashMap;
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::core::verifier::verify;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::simd::qm31::PackedSecureField;
use stwo::prover::backend::Col;
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::{CircleEvaluation, PolyOps};
use stwo::prover::{CommitmentSchemeProver, ComponentProver, prove};
use stwo_constraint_framework::{LogupTraceGenerator, Relation, TraceLocationAllocator};

pub(crate) type Eval = CircleEvaluation<SimdBackend, F, BitReversedOrder>;

/// Object-safe view of a family.
pub trait DynFam: Send + Sync {
    fn name(&self) -> String;
    fn n_cols(&self) -> usize;
    fn pp_ids(&self) -> Vec<String>;
    fn eval_c(&self, m: &[F], pp: &[F]) -> CSink;
    fn comp(&self, al: &mut TraceLocationAllocator, log: u32, rel: Bus, sum: SF) -> Box<dyn ComponentProver<SimdBackend>>;
    fn comp_v(&self, al: &mut TraceLocationAllocator, log: u32, rel: Bus, sum: SF) -> Box<dyn stwo::core::air::Component>;
    /// The family's constraints and lookups as expression trees over its columns (PROOF2
    /// verifier circuit, `crate::p2`).
    fn eval_ast(&self) -> crate::p2::AstSink;
}
impl<Fm: Family> DynFam for Fm {
    fn eval_ast(&self) -> crate::p2::AstSink {
        use crate::p2::Ex;
        let m: Vec<Ex> = (0..Family::n_cols(self)).map(Ex::col).collect();
        let pp: Vec<Ex> = (0..self.pp().len()).map(Ex::pp).collect();
        let mut s = crate::p2::AstSink::default();
        Family::eval(self, &m, &pp, &mut s);
        s
    }
    fn name(&self) -> String {
        Family::name(self)
    }
    fn n_cols(&self) -> usize {
        Family::n_cols(self)
    }
    fn pp_ids(&self) -> Vec<String> {
        self.pp()
    }
    fn eval_c(&self, m: &[F], pp: &[F]) -> CSink {
        eval_row(self, m, pp)
    }
    fn comp(&self, al: &mut TraceLocationAllocator, log: u32, rel: Bus, sum: SF) -> Box<dyn ComponentProver<SimdBackend>> {
        Box::new(Component::<Fm>::new(al, Comp { fam: self.clone(), log, rel }, sum))
    }
    fn comp_v(&self, al: &mut TraceLocationAllocator, log: u32, rel: Bus, sum: SF) -> Box<dyn stwo::core::air::Component> {
        Box::new(Component::<Fm>::new(al, Comp { fam: self.clone(), log, rel }, sum))
    }
}

pub fn fam_list(f: &wit::Fams) -> Vec<Box<dyn DynFam>> {
    vec![
        Box::new(f.push.clone()),
        Box::new(f.dup.clone()),
        Box::new(f.swap.clone()),
        Box::new(f.nop.clone()),
        Box::new(f.jump.clone()),
        Box::new(f.jumpi.clone()),
        Box::new(f.alu1.clone()),
        Box::new(f.alu2.clone()),
        Box::new(f.alu3.clone()),
        Box::new(f.memw.clone()),
        Box::new(f.ret.clone()),
        Box::new(f.entry.clone()),
        Box::new(f.output.clone()),
        Box::new(f.addsub.clone()),
        Box::new(f.cmp.clone()),
        Box::new(f.bit.clone()),
        Box::new(f.arith.clone()),
        Box::new(f.shl.clone()),
        Box::new(f.shr.clone()),
        Box::new(f.call.clone()),
        Box::new(f.resume.clone()),
        Box::new(f.copy.clone()),
        Box::new(f.copyop.clone()),
        Box::new(f.cdload.clone()),
        Box::new(f.env.clone()),
        Box::new(f.sload.clone()),
        Box::new(f.extcs.clone()),
        Box::new(f.acctok.clone()),
        Box::new(f.storok.clone()),
        Box::new(f.khash.clone()),
        Box::new(f.kin.clone()),
        Box::new(f.kabs.clone()),
        Box::new(f.kround.clone()),
        // tables (pp-defined size, multiplicities/final values in main)
        Box::new(f.stack_t.clone()),
        Box::new(f.mem_t.clone()),
        Box::new(f.code_t.clone()),
        Box::new(f.rc16_t.clone()),
        Box::new(f.rb2_t.clone()),
        Box::new(f.and8_t.clone()),
        Box::new(f.acct_t.clone()),
        Box::new(f.store_t.clone()),
        Box::new(f.codebyte_t.clone()),
        Box::new(f.krc_t.clone()),
        Box::new(f.codehash_t.clone()),
        Box::new(f.sids_t.clone()),
    ]
}
pub(crate) const TABLE_TAGS: [u32; 10] = [tag::CODE, tag::RC16, tag::RB2, tag::AND8, tag::ACCT, tag::STORE, tag::CODEBYTE, tag::KRC, tag::CODEHASH, tag::SIDOWN];
const LOOKUP_TABLES: [(&str, u32); 10] = [
    ("code", tag::CODE),
    ("rc16", tag::RC16),
    ("rb2", tag::RB2),
    ("and8", tag::AND8),
    ("acct", tag::ACCT),
    ("store", tag::STORE),
    ("codebyte", tag::CODEBYTE),
    ("krc", tag::KRC),
    ("codehash", tag::CODEHASH),
    ("sids", tag::SIDOWN),
];
pub(crate) const N_TABLES: usize = 12; // the 10 lookup tables + stack/memory init-final tables
pub(crate) fn table_width(f: &wit::Fams, name: &str) -> usize {
    [&f.code_t, &f.rc16_t, &f.rb2_t, &f.and8_t, &f.acct_t, &f.store_t, &f.codebyte_t, &f.krc_t, &f.codehash_t, &f.sids_t].iter().find(|t| t.name == name).unwrap().width
}
pub(crate) fn table_tag(name: &str) -> Option<u32> {
    LOOKUP_TABLES.iter().find(|x| x.0 == name).map(|x| x.1)
}

pub(crate) fn log_for(n: usize) -> u32 {
    let mut l = 4;
    while (1usize << l) < n {
        l += 1;
    }
    l
}

/// The gaps of a sorted key list: (None, k1), (k1, k2), ..., (kn, None); one (None, None) gap
/// when the list is empty.
pub fn gaps(keys: &[Word]) -> Vec<(Option<Word>, Option<Word>)> {
    let mut v = vec![];
    let mut prev = None;
    for &k in keys {
        v.push((prev, Some(k)));
        prev = Some(k);
    }
    v.push((prev, None));
    v
}

/// Storage ids of attested accounts (M16): 0..SID_CAP.
pub const SID_CAP: u32 = 64;

/// Fixed log capacities of the public tables for PROOF2 statements (`PubIn::fixed_tables`), in
/// ascending order: the preprocessed tree is committed in this order (stwo's lifted Merkle tree
/// sorts columns by size; PROOF2's verifier circuit expects them already in that order).
pub const TABLE_CAPS: [(&str, u32); 13] = [
    ("entry", 4),
    ("acct", 4),
    ("store", 4),
    ("krc", 5),
    ("codehash", 6),
    ("sids", 6),
    ("memtable2", 15),
    ("rc16", 16),
    ("rb2", 16),
    ("and8", 16),
    ("code", 19),
    ("codebyte", 20),
    ("memtable3", 20),
];
pub fn table_cap(name: &str) -> Option<u32> {
    TABLE_CAPS.iter().find(|x| x.0 == name).map(|x| x.1)
}

/// Preprocessed columns of every family (natural row order), from the public input only.
pub fn preprocessed(p: &PubIn, fs: &wit::Fams) -> HashMap<String, (u32, Vec<Vec<F>>)> {
    let mut out = preprocessed_min(p, fs);
    if p.fixed_tables {
        for (name, (l, cols)) in out.iter_mut() {
            let cap = table_cap(name).unwrap_or_else(|| panic!("no capacity for table {name}"));
            assert!(*l <= cap, "public table {name} needs 2^{l} rows > capacity 2^{cap}");
            for c in cols.iter_mut() {
                c.resize(1 << cap, F::zero());
            }
            *l = cap;
        }
    }
    out
}

fn preprocessed_min(p: &PubIn, fs: &wit::Fams) -> HashMap<String, (u32, Vec<Vec<F>>)> {
    let mut out = HashMap::new();
    let pad_sel = |mut cols: Vec<Vec<F>>| -> (u32, Vec<Vec<F>>) {
        let n = cols.first().map(|c| c.len()).unwrap_or(0);
        cols.push(vec![F::one(); n]);
        let l = log_for(n);
        (l, cols.into_iter().map(|mut c| {
            c.resize(1 << l, F::zero());
            c
        }).collect())
    };
    let pad = |cols: Vec<Vec<F>>| -> (u32, Vec<Vec<F>>) {
        let n = cols.first().map(|c| c.len()).unwrap_or(0);
        let l = log_for(n);
        (l, cols.into_iter().map(|mut c| {
            c.resize(1 << l, F::zero());
            c
        }).collect())
    };
    // entry selector
    out.insert(Family::name(&fs.entry), (4, vec![{
        let mut c = vec![F::zero(); 16];
        c[0] = F::one();
        c
    }]));
    // stack table
    {
        let mut cols = vec![vec![]; 2 + 16 + 1];
        for &(ctx, n) in &p.stack_layout {
            for i in 0..n {
                cols[0].push(f(ctx as u64));
                cols[1].push(f(i as u64));
                for j in 0..16 {
                    cols[2 + j].push(F::zero());
                }
                cols[18].push(F::one());
            }
        }
        out.insert(Family::name(&fs.stack_t), pad(cols));
    }
    {
        // (region, addr, public init = 0, sel, is_cd): the calldata region's initial bytes are
        // the private column `cdv` of the memory table, not preprocessed (M12)
        let mut cols = vec![vec![]; 5];
        for &(reg, n) in &p.mem_layout {
            for i in 0..n {
                cols[0].push(f(reg as u64));
                cols[1].push(f(i as u64));
                cols[2].push(F::zero());
                cols[3].push(F::one());
                cols[4].push(f((reg == p.entry.cd_region) as u64));
            }
        }
        out.insert(Family::name(&fs.mem_t), pad(cols));
    }
    {
        let mut cols = vec![vec![]; 19];
        for (cid, code) in p.codes.iter().enumerate() {
            for (pc, op, imm) in code_rows(code) {
                cols[0].push(f(cid as u64));
                cols[1].push(f(pc as u64));
                cols[2].push(f(op as u64));
                let l = limbs(imm);
                for j in 0..16 {
                    cols[3 + j].push(f(l[j] as u64));
                }
            }
        }
        out.insert(fs.code_t.name.clone(), pad_sel(cols));
    }
    {
        let mut cols = vec![vec![]; 13];
        for (a, code, size, sid) in &p.acct {
            let l = limbs(wit::from_be(a));
            for j in 0..10 {
                cols[j].push(f(l[j] as u64));
            }
            cols[10].push(f(*code as u64));
            cols[11].push(f(*size as u64));
            cols[12].push(f(*sid as u64));
        }
        out.insert(fs.acct_t.name.clone(), pad_sel(cols));
    }
    {
        let mut cols = vec![vec![]; 33];
        for (sid, key, val) in &p.store {
            cols[0].push(f(*sid as u64));
            let (lk, lv) = (limbs(*key), limbs(*val));
            for j in 0..16 {
                cols[1 + j].push(f(lk[j] as u64));
                cols[17 + j].push(f(lv[j] as u64));
            }
        }
        out.insert(fs.store_t.name.clone(), pad_sel(cols));
    }
    {
        let mut cols = vec![vec![]; 3];
        for (cid, code) in p.codes.iter().enumerate() {
            for (i, b) in code.iter().enumerate() {
                cols[0].push(f(cid as u64));
                cols[1].push(f(i as u64));
                cols[2].push(f(*b as u64));
            }
        }
        out.insert(fs.codebyte_t.name.clone(), pad_sel(cols));
    }
    // M16 code hashes: (code id, keccak(code) limbs, size) for every public code, and the
    // "no code" row (accounts without code: keccak of the empty string)
    {
        let mut cols = vec![vec![]; 18];
        let rows = p.codes.iter().enumerate().map(|(i, c)| (i as u32, c.as_slice())).chain([(super::fam6::NOCODE, &[][..])]);
        for (cid, code) in rows {
            cols[0].push(f(cid as u64));
            let l = limbs(wit::from_be(&crate::exec::keccak(code)));
            for j in 0..16 {
                cols[1 + j].push(f(l[j] as u64));
            }
            cols[17].push(f(code.len() as u64));
        }
        out.insert(fs.codehash_t.name.clone(), pad_sel(cols));
    }
    // M16 storage ids an attested account may own (each at most once)
    out.insert(fs.sids_t.name.clone(), pad_sel(vec![(0..SID_CAP as u64).map(f).collect()]));
    // M15 keccak round constants: (round, the 7 possible bits)
    {
        let mut cols = vec![vec![]; 8];
        for (r, rc) in super::keccak::KRC.iter().enumerate() {
            cols[0].push(f(r as u64));
            for (j, &z) in super::keccak::RC_POS.iter().enumerate() {
                cols[1 + j].push(f((rc >> z) & 1));
            }
        }
        out.insert(fs.krc_t.name.clone(), pad_sel(cols));
    }
    out.insert(fs.rc16_t.name.clone(), (16, vec![(0..1u64 << 16).map(f).collect()]));
    out.insert(fs.rb2_t.name.clone(), (16, vec![(0..1u64 << 16).map(|i| f(i >> 8)).collect(), (0..1u64 << 16).map(|i| f(i & 255)).collect()]));
    out.insert(
        fs.and8_t.name.clone(),
        (16, vec![(0..1u64 << 16).map(|i| f(i >> 8)).collect(), (0..1u64 << 16).map(|i| f(i & 255)).collect(), (0..1u64 << 16).map(|i| f((i >> 8) & (i & 255))).collect()]),
    );
    out
}

/// Main trace columns (column-major, padded) of every family.
pub struct Traces {
    pub logs: Vec<u32>,
    pub main: Vec<Vec<Vec<F>>>,
    pub pp: Vec<Vec<Vec<F>>>,
}

/// A lookup multiplicity as a signed count (providers are negative field elements).
pub(crate) fn signed(mu: F) -> i64 {
    if mu.0 < (1 << 30) { mu.0 as i64 } else { mu.0 as i64 - P as i64 }
}
/// Drop the zero counts; the rest must be served by public table rows (consumers − providers
/// outside the tables: M16 attestation rows provide ACCT / STORE tuples themselves).
pub(crate) fn prune(counts: &mut HashMap<Vec<u32>, i64>) {
    counts.retain(|_, v| *v != 0);
}

pub(crate) fn key(t: &[F]) -> Vec<u32> {
    t.iter().map(|x| x.0).collect()
}

/// `cnt[t] += v`, allocating a key only for a tuple not counted yet.
fn add_count(cnt: &mut FxHashMap<Vec<u32>, i64>, t: &[F], v: i64) {
    let mut buf = [0u32; 64];
    if t.len() > buf.len() {
        *cnt.entry(key(t)).or_insert(0) += v;
        return;
    }
    for (b, x) in buf.iter_mut().zip(t) {
        *b = x.0;
    }
    let k = &buf[..t.len()];
    match cnt.get_mut(k) {
        Some(e) => *e += v,
        None => {
            cnt.insert(k.to_vec(), v);
        }
    }
}

/// Table-use counts and FRAME uses of one batch of rows.
type Counts = (FxHashMap<Vec<u32>, i64>, FxHashMap<u32, u64>);
fn merge_counts((mut a, mut fa): Counts, (b, fb): Counts) -> Counts {
    for (k, v) in b {
        *a.entry(k).or_insert(0) += v;
    }
    for (k, v) in fb {
        *fa.entry(k).or_insert(0) += v;
    }
    (a, fa)
}

/// Build all traces from the witness: instruction/chip rows as generated, then table
/// multiplicities counted from the lookups those rows make, then init/final tables.
pub fn build_traces(w: &Wit) -> Traces {
    let p = w.pubin.as_ref().unwrap();
    let fams = fam_list(&w.f);
    let ppm = preprocessed(p, &w.f);
    let n_rowfams = fams.len() - N_TABLES;
    // non-table families
    let mut main: Vec<Vec<Vec<F>>> = vec![];
    let mut logs = vec![];
    let mut counts: HashMap<Vec<u32>, i64> = HashMap::new();
    let mut frame_uses: HashMap<u32, u64> = HashMap::new();
    for fm in fams.iter().take(n_rowfams) {
        let rows: &[Vec<F>] = w.rows.get(&fm.name()).map(|r| r.rows.as_slice()).unwrap_or(&[]);
        let (l, ppc) = ppm.get(&fm.name()).cloned().unwrap_or((log_for(rows.len()), vec![]));
        let l = l.max(log_for(rows.len()));
        let n = 1usize << l;
        let nc = fm.n_cols();
        let cols: Vec<Vec<F>> = (0..nc)
            .into_par_iter()
            .map(|c| {
                let mut col = vec![F::zero(); n];
                for (r, row) in rows.iter().enumerate() {
                    col[r] = row[c];
                }
                col
            })
            .collect();
        // count table uses: per-thread maps, then merged (integer sums: order-independent)
        let (cnt, fr) = (0..rows.len())
            .into_par_iter()
            .fold(
                || (FxHashMap::<Vec<u32>, i64>::default(), FxHashMap::<u32, u64>::default()),
                |(mut cnt, mut fr), r| {
                    let pr: Vec<F> = ppc.iter().map(|c| c[r]).collect();
                    for (mu, t) in fm.eval_c(&rows[r][..nc], &pr).lookups {
                        if mu.is_zero() {
                            continue;
                        }
                        if t[0].0 == tag::FRAME {
                            if mu.0 < (1 << 30) {
                                *fr.entry(t[1].0).or_insert(0) += mu.0 as u64;
                            }
                        } else if TABLE_TAGS.contains(&t[0].0) {
                            add_count(&mut cnt, &t, signed(mu));
                        }
                    }
                    (cnt, fr)
                },
            )
            .reduce(|| (FxHashMap::default(), FxHashMap::default()), |x, y| if x.0.len() < y.0.len() { merge_counts(y, x) } else { merge_counts(x, y) });
        for (k, v) in cnt {
            *counts.entry(k).or_insert(0) += v;
        }
        for (k, v) in fr {
            *frame_uses.entry(k).or_insert(0) += v;
        }
        logs.push(l);
        main.push(cols);
    }
    // patch the top frame's FRAME multiplicity
    {
        let i = fams.iter().position(|x| x.name() == "entry").unwrap();
        main[i][w.f.entry.mf][0] = f(frame_uses.get(&0).copied().unwrap_or(0));
        for (fname, st, mfc) in [("call", w.f.call.st, w.f.call.mf)] {
            let ci = fams.iter().position(|x| x.name() == fname).unwrap();
            for r in 0..(1usize << logs[ci]) {
                if !main[ci][st.en][r].is_zero() {
                    let ctx = main[ci][st.nf][r].0; // the callee frame id
                    main[ci][mfc][r] = f(frame_uses.get(&ctx).copied().unwrap_or(0));
                }
            }
        }
    }
    let mut pps: Vec<Vec<Vec<F>>> = vec![];
    for fm in fams.iter().take(n_rowfams) {
        let l = logs[pps.len()];
        let (_, mut ppc) = ppm.get(&fm.name()).cloned().unwrap_or((l, vec![]));
        for c in ppc.iter_mut() {
            c.resize(1 << l, F::zero());
        }
        pps.push(ppc);
    }
    // tables
    prune(&mut counts);
    for fm in fams.iter().skip(n_rowfams) {
        let (l, ppc) = ppm.get(&fm.name()).cloned().unwrap();
        let n = 1usize << l;
        let name = fm.name();
        let cols = if name == Family::name(&w.f.stack_t) {
            let mut c = vec![vec![F::zero(); n]; 17];
            for r in 0..n {
                if ppc[18][r].is_zero() {
                    continue;
                }
                let (v, t) = w.stack_final(ppc[0][r].0, ppc[1][r].0);
                let lv = limbs(v);
                for j in 0..16 {
                    c[j][r] = f(lv[j] as u64);
                }
                c[16][r] = f(t as u64);
            }
            c
        } else if name == Family::name(&w.f.mem_t) {
            mem_table_cols(w, &ppc, n, &mut counts)
        } else {
            let tg = table_tag(&name).unwrap();
            let mut c = vec![F::zero(); n];
            for r in 0..n {
                let mut kk = vec![tg];
                kk.extend(ppc.iter().take(table_width(&w.f, &name)).map(|x| x[r].0));
                let wd = table_width(&w.f, &name);
                if ppc.len() > wd && ppc[wd][r].is_zero() {
                    continue; // padding row
                }
                if let Some(v) = counts.remove(&kk) {
                    c[r] = if v >= 0 { f(v as u64) } else { -f((-v) as u64) };
                }
            }
            vec![c]
        };
        logs.push(l);
        main.push(cols);
        pps.push(ppc);
    }
    prune(&mut counts);
    assert!(counts.is_empty(), "lookups into tables with no matching row: {:?}", counts.keys().take(3).collect::<Vec<_>>());
    Traces { logs, main, pp: pps }
}

/// Main columns of the MEM init/final table: final value, final t, private calldata byte `cdv`
/// (on calldata rows; its RB2 byte check is added to `counts`).
pub(crate) fn mem_table_cols(w: &Wit, ppc: &[Vec<F>], n: usize, counts: &mut HashMap<Vec<u32>, i64>) -> Vec<Vec<F>> {
    let mut c = vec![vec![F::zero(); n]; 3];
    for r in 0..n {
        if ppc[3][r].is_zero() {
            continue;
        }
        let mut init = ppc[2][r];
        if !ppc[4][r].is_zero() {
            let b = w.calldata.get(ppc[1][r].0 as usize).copied().unwrap_or(0) as u64;
            c[2][r] = f(b);
            init += f(b);
            *counts.entry(vec![tag::RB2, b as u32, 0]).or_insert(0) += 1;
        }
        let (v, t) = w.mem_final(ppc[0][r].0, ppc[1][r].0);
        c[0][r] = if t == 0 { init } else { f(v as u64) };
        c[1][r] = f(t as u64);
    }
    c
}

/// Recompute the lookup-table multiplicities (CODE/RC16/RB2/AND8) from the current traces.
/// Used by the dishonest-prover tests: after editing a trace, the cheater rebalances every
/// table lookup it can, so what remains is caught by constraints or by genuinely unbalanced
/// tuples.
pub fn recount_tables(w: &Wit, t: &mut Traces) {
    let fams = fam_list(&w.f);
    let mut counts: HashMap<Vec<u32>, i64> = HashMap::new();
    for (i, fm) in fams.iter().enumerate() {
        if table_tag(&fm.name()).is_some() {
            continue;
        }
        let n = 1usize << t.logs[i];
        for r in 0..n {
            let m: Vec<F> = (0..fm.n_cols()).map(|c| t.main[i][c][r]).collect();
            let pr: Vec<F> = t.pp[i].iter().map(|c| c[r]).collect();
            for (mu, tp) in fm.eval_c(&m, &pr).lookups {
                if !mu.is_zero() && TABLE_TAGS.contains(&tp[0].0) {
                    *counts.entry(key(&tp)).or_insert(0) += signed(mu);
                }
            }
        }
    }
    for (i, fm) in fams.iter().enumerate() {
        let Some(tg) = table_tag(&fm.name()) else { continue };
        for r in 0..(1usize << t.logs[i]) {
            let wd = table_width(&w.f, &fm.name());
            if t.pp[i].len() > wd && t.pp[i][wd][r].is_zero() {
                t.main[i][0][r] = F::zero();
                continue;
            }
            let mut kk = vec![tg];
            kk.extend(t.pp[i].iter().take(wd).map(|x| x[r].0));
            let v = counts.remove(&kk).unwrap_or(0);
            t.main[i][0][r] = if v >= 0 { f(v as u64) } else { -f((-v) as u64) };
        }
    }
}

/// Self-check: every constraint holds on every row. Returns failures (family, row, constraint).
pub fn self_check(w: &Wit, t: &Traces) -> Vec<(String, usize, usize)> {
    let fams = fam_list(&w.f);
    let mut bad = vec![];
    for (i, fm) in fams.iter().enumerate() {
        let n = 1usize << t.logs[i];
        let nc = fm.n_cols();
        let b: Vec<(usize, usize)> = (0..n)
            .into_par_iter()
            .flat_map(|r| {
                let m: Vec<F> = (0..nc).map(|c| t.main[i][c][r]).collect();
                let pr: Vec<F> = t.pp[i].iter().map(|c| c[r]).collect();
                fm.eval_c(&m, &pr).bad.into_iter().map(move |x| (r, x)).collect::<Vec<_>>()
            })
            .collect();
        bad.extend(b.into_iter().take(5).map(|(r, x)| (fm.name(), r, x)));
    }
    bad
}

pub(crate) fn to_eval(c: &[F], log: u32) -> Eval {
    let n = 1usize << log;
    assert!(c.len() <= n, "column of {} values for a domain of {n}", c.len());
    // packed 16 values at a time (the SIMD layout); the tail is zero
    let col: Col<SimdBackend, F> = c.iter().copied().chain(std::iter::repeat(F::zero())).take(n).collect();
    CircleEvaluation::new(CanonicCoset::new(log).circle_domain(), col)
}

pub(crate) fn interaction(fm: &dyn DynFam, log: u32, main: &[Vec<F>], pp: &[Vec<F>], rel: &Bus) -> (Vec<Eval>, SF) {
    let n = 1usize << log;
    let nc = fm.n_cols();
    let eval = |m: &[F], pr: &[F]| -> Vec<(SF, SF)> {
        fm.eval_c(m, pr).lookups.into_iter().map(|(mu, t)| (SF::from(mu), <Bus as Relation<F, SF>>::combine(rel, &t))).collect()
    };
    // A family without preprocessed columns pads with all-zero rows: their lookups (a pure
    // function of the row) are evaluated once and shared (`None` below).
    let zero: Vec<(SF, SF)> = if pp.is_empty() { eval(&vec![F::zero(); nc], &[]) } else { vec![] };
    let per_row: Vec<Option<Vec<(SF, SF)>>> = (0..n)
        .into_par_iter()
        .map(|r| {
            let m: Vec<F> = (0..nc).map(|c| main[c][r]).collect();
            if pp.is_empty() && m.iter().all(|x| x.is_zero()) {
                return None;
            }
            let pr: Vec<F> = pp.iter().map(|c| c[r]).collect();
            Some(eval(&m, &pr))
        })
        .collect();
    fn row<'a>(per_row: &'a [Option<Vec<(SF, SF)>>], zero: &'a [(SF, SF)], r: usize) -> &'a [(SF, SF)] {
        per_row[r].as_deref().unwrap_or(zero)
    }
    let nl = row(&per_row, &zero, 0).len();
    let mut g = LogupTraceGenerator::new(log);
    // pairs (j, j+1): num = m_j·d_{j+1} + m_{j+1}·d_j, den = d_j·d_{j+1}; odd last lookup alone.
    // Each column's fractions are computed in parallel (exact field arithmetic: the same values
    // as a sequential pass).
    let mut j = 0;
    while j < nl {
        let two = j + 1 < nl;
        g.col_from_par_iter((0..n / 16).into_par_iter().map(|v| {
            let fr: [(SF, SF); 16] = std::array::from_fn(|i| {
                let r = row(&per_row, &zero, 16 * v + i);
                let a = r[j];
                if two {
                    let b = r[j + 1];
                    (a.0 * b.1 + b.0 * a.1, a.1 * b.1)
                } else {
                    a
                }
            });
            (PackedSecureField::from_array(fr.map(|x| x.0)), PackedSecureField::from_array(fr.map(|x| x.1)))
        }));
        j += if two { 2 } else { 1 };
    }
    let (tr, s) = g.finalize_last();
    (tr.into_iter().collect(), s)
}

#[derive(Clone)]
pub struct VmProof<H: MerkleHasherLifted = <DefaultMC as MerkleChannel>::H> {
    pub logs: Vec<u32>,
    pub sums: Vec<SF>,
    pub proof: StarkProof<H>,
}

pub fn config(max_log: u32) -> PcsConfig {
    let fr = fri();
    PcsConfig::from_fri_and_lifting_size(fr, max_log + fr.log_blowup_factor)
}

pub(crate) fn pub_digest(p: &PubIn) -> Vec<u32> {
    let mut b: Vec<u8> = b"proof2-evm/vm/v2".to_vec();
    let mut push = |x: &[u8]| {
        b.extend((x.len() as u64).to_le_bytes());
        b.extend(x);
    };
    for c in &p.codes {
        push(c);
    }
    push(&p.output);
    push(&p.acct.iter().flat_map(|(a, c, s, i)| [a.to_vec(), c.to_le_bytes().to_vec(), s.to_le_bytes().to_vec(), i.to_le_bytes().to_vec()].concat()).collect::<Vec<_>>());
    push(&p.store.iter().flat_map(|(s, k, v)| [s.to_le_bytes().to_vec(), k.to_be_bytes::<32>().to_vec(), v.to_be_bytes::<32>().to_vec()].concat()).collect::<Vec<_>>());
    push(&[p.env.timestamp, p.env.chainid, p.env.gasprice].iter().flatten().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>());
    let e = &p.entry;
    push(&[e.code, e.sid, e.cd_region, e.cd_len, e.out_words].iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>());
    push(&p.stack_layout.iter().flat_map(|(a, b)| [a.to_le_bytes(), b.to_le_bytes()].concat()).collect::<Vec<_>>());
    push(&p.mem_layout.iter().flat_map(|(a, b)| [a.to_le_bytes(), b.to_le_bytes()].concat()).collect::<Vec<_>>());
    let h = crate::exec::keccak(&b);
    h.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap()) & 0x7fff_ffff).collect()
}

/// Sum of the public side of the bus: the verifier provides OUT(k, word_k).
pub(crate) fn public_sum(p: &PubIn, rel: &Bus) -> SF {
    let mut s = SF::zero();
    for (kk, ch) in p.output.chunks(32).enumerate() {
        let w = wit::from_be(ch);
        let mut t = vec![f(tag::OUT as u64), f(kk as u64)];
        t.extend(limbs(w).iter().map(|&x| f(x as u64)));
        s -= SF::from(F::one()) / <Bus as Relation<F, SF>>::combine(rel, &t);
    }
    s
}

pub struct ProveOpts {
    pub self_check: bool,
    /// Dishonest-prover mode for soundness tests: also skip stwo's final OODS sanity check,
    /// so an invalid trace still yields a proof and only the verifier stands in the way.
    pub unchecked: bool,
}

pub fn prove_vm(w: &Wit, t: &Traces, o: &ProveOpts) -> Result<VmProof, String> {
    type MC = DefaultMC;
    let p = w.pubin.as_ref().unwrap();
    if o.self_check {
        let bad = self_check(w, t);
        if !bad.is_empty() {
            return Err(format!("self-check failed: {bad:?}"));
        }
    }
    let fams = fam_list(&w.f);
    let max_log = *t.logs.iter().max().unwrap();
    let cfg = config(max_log);
    let tw = SimdBackend::precompute_twiddles(CanonicCoset::new(max_log + 1 + cfg.fri_params.log_blowup_factor).circle_domain().half_coset);
    let ch = &mut <MC as MerkleChannel>::C::default();
    ch.mix_u32s(&pub_digest(p));
    fri().mix_into(ch);
    ch.mix_u32s(&t.logs);
    let mut pcs = CommitmentSchemeProver::<SimdBackend, MC>::new(cfg, &tw);
    pcs.set_store_polynomials_coefficients();
    let mut b = pcs.tree_builder();
    for (i, pp) in t.pp.iter().enumerate() {
        b.extend_evals(pp.iter().map(|c| to_eval(c, t.logs[i])).collect::<Vec<_>>());
    }
    b.commit(ch);
    let mut b = pcs.tree_builder();
    for (i, m) in t.main.iter().enumerate() {
        b.extend_evals(m.iter().map(|c| to_eval(c, t.logs[i])).collect::<Vec<_>>());
    }
    b.commit(ch);
    let rel = Bus::draw(ch);
    let mut sums = vec![];
    let mut b = pcs.tree_builder();
    for (i, fm) in fams.iter().enumerate() {
        let (tr, s) = interaction(fm.as_ref(), t.logs[i], &t.main[i], &t.pp[i], &rel);
        b.extend_evals(tr);
        sums.push(s);
    }
    ch.mix_felts(&sums);
    b.commit(ch);
    let ids: Vec<_> = fams.iter().flat_map(|x| x.pp_ids()).map(|id| stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId { id }).collect();
    let mut al = TraceLocationAllocator::new_with_preprocessed_columns(&ids);
    let comps: Vec<Box<dyn ComponentProver<SimdBackend>>> = fams.iter().enumerate().map(|(i, fm)| fm.comp(&mut al, t.logs[i], rel.clone(), sums[i])).collect();
    let refs: Vec<&dyn ComponentProver<SimdBackend>> = comps.iter().map(|c| c.as_ref()).collect();
    let proof = if o.unchecked {
        super::dishonest::prove_unchecked::<SimdBackend, MC>(&refs, ch, pcs)
    } else {
        prove::<SimdBackend, MC>(&refs, ch, pcs).map_err(|e| format!("{e:?}"))?
    };
    Ok(VmProof { logs: t.logs.clone(), sums, proof })
}

/// The virtual code must be the canonical one: every account at a precompile address
/// (0x01..=0x0a) must be a supported precompile running its virtual code. (KECCAK256 is an AIR
/// component since M15, no virtual code.)
pub fn virtual_code_check(p: &PubIn) -> Result<(), String> {
    // M16 block-anchored statements: the top program is the canonical state verifier (the only
    // code allowed to run STATEROOT / ATTEST_*), and only virtual accounts are public rows
    if p.env.state_code != super::fam6::NOCODE {
        if p.codes.get(p.env.state_code as usize) != Some(&super::virt::state_code()) {
            return Err("state code is not the canonical state verifier".into());
        }
        if p.entry.code != p.env.state_code {
            return Err("an anchored statement must start at the state verifier".into());
        }
        if p.acct.iter().any(|a| !super::wit::is_virtual(&a.0)) || !p.store.is_empty() {
            return Err("an anchored statement has public account / storage rows for real accounts".into());
        }
    }
    for (a, code, _, _) in &p.acct {
        if a[..19].iter().all(|&x| x == 0) && (1..=10).contains(&a[19]) {
            let want = super::virt::precompile_code(a[19]).ok_or("unsupported precompile in account table")?;
            if p.codes.get(*code as usize) != Some(&want) {
                return Err(format!("precompile {:#x}: not the canonical virtual code", a[19]));
            }
        }
    }
    Ok(())
}

/// Bound on the total number of rows of all components (see `verify_vm`).
pub const MAX_ROWS: u64 = 1 << 26;

pub fn verify_vm(p: &PubIn, pr: &VmProof) -> Result<(), String> {
    virtual_code_check(p)?;
    type MC = DefaultMC;
    let fams_s = wit::Fams::new(p.entry.clone(), p.env.clone());
    let fams = fam_list(&fams_s);
    if pr.logs.len() != fams.len() || pr.sums.len() != fams.len() {
        return Err("wrong number of components".into());
    }
    let ppm = preprocessed(p, &fams_s);
    for (i, fm) in fams.iter().enumerate() {
        if pr.logs[i] > 26 || pr.logs[i] < 4 {
            return Err("component size out of range".into());
        }
        if let Some((l, _)) = ppm.get(&fm.name()) {
            let is_table = !fm.pp_ids().is_empty() && fm.name() != "entry";
            if (is_table && pr.logs[i] != *l) || (!is_table && pr.logs[i] < *l) {
                return Err(format!("{}: preprocessed size mismatch", fm.name()));
            }
        }
    }
    // Every clk is reached along the single STATE chain from Entry (clk 1, +1 per row), so
    // clk < total rows; bounding the rows keeps every timestamp t = 4·clk + k < 2^28, which the
    // memory-checking gap range (d < 2^29) needs for t_old < t.
    if pr.logs.iter().map(|&l| 1u64 << l).sum::<u64>() >= MAX_ROWS {
        return Err("too many rows".into());
    }
    let max_log = *pr.logs.iter().max().unwrap();
    if pr.proof.config != config(max_log) {
        return Err("wrong PCS config".into());
    }
    let ch = &mut <MC as MerkleChannel>::C::default();
    ch.mix_u32s(&pub_digest(p));
    fri().mix_into(ch);
    ch.mix_u32s(&pr.logs);
    let pcs = &mut CommitmentSchemeVerifier::<MC>::new(config(max_log));
    // expected preprocessed root, recomputed from the public input
    let expected_pp = {
        let tw = SimdBackend::precompute_twiddles(CanonicCoset::new(max_log + 1 + fri().log_blowup_factor).circle_domain().half_coset);
        let mut pcsp = CommitmentSchemeProver::<SimdBackend, MC>::new(config(max_log), &tw);
        let chp = &mut <MC as MerkleChannel>::C::default();
        let mut b = pcsp.tree_builder();
        for (i, fm) in fams.iter().enumerate() {
            let (_, mut cols) = ppm.get(&fm.name()).cloned().unwrap_or((pr.logs[i], vec![]));
            for c in cols.iter_mut() {
                c.resize(1 << pr.logs[i], F::zero());
            }
            b.extend_evals(cols.iter().map(|c| to_eval(c, pr.logs[i])).collect::<Vec<_>>());
        }
        b.commit(chp);
        pcsp.roots()[0]
    };
    if pr.proof.commitments.len() != 4 || pr.proof.commitments[0] != expected_pp {
        return Err("wrong preprocessed (public tables / code) commitment".into());
    }
    let ids: Vec<_> = fams.iter().flat_map(|x| x.pp_ids()).map(|id| stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId { id }).collect();
    let dummy = |sums: &[SF], rel: Bus| -> Vec<Box<dyn stwo::core::air::Component>> {
        let mut al = TraceLocationAllocator::new_with_preprocessed_columns(&ids);
        fams.iter().enumerate().map(|(i, fm)| fm.comp_v(&mut al, pr.logs[i], rel.clone(), sums[i])).collect()
    };
    let comps0 = dummy(&pr.sums, Bus::dummy());
    let bounds: Vec<_> = comps0.iter().map(|c| c.trace_log_degree_bounds()).collect();
    for tree in 0..2 {
        let v: Vec<u32> = bounds.iter().flat_map(|b| b[tree].clone()).collect();
        pcs.commit(pr.proof.commitments[tree], &v, ch);
    }
    let rel = Bus::draw(ch);
    ch.mix_felts(&pr.sums);
    let v: Vec<u32> = bounds.iter().flat_map(|b| b[2].clone()).collect();
    pcs.commit(pr.proof.commitments[2], &v, ch);
    let total = pr.sums.iter().fold(SF::zero(), |a, b| a + *b) + public_sum(p, &rel);
    if total != SF::zero() {
        return Err("bus does not balance (LogUp sums)".into());
    }
    let comps = dummy(&pr.sums, rel);
    let refs: Vec<&dyn stwo::core::air::Component> = comps.iter().map(|c| c.as_ref()).collect();
    verify(&refs, ch, pcs, pr.proof.clone()).map_err(|e| format!("{e:?}"))
}
