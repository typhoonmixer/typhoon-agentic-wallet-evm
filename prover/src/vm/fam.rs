//! The AIR families. Each struct holds its column layout (shared with the witness builder).
use super::*;

pub type W = [usize; 16];
pub fn wcols(a: &mut Alloc) -> W {
    a.n::<16>()
}
pub fn t4<T: Expr>(clk: T, kk: i64) -> T {
    clk * k(4) + k(kk)
}
pub fn stk<T: Expr>(ctx: T, idx: T) -> Vec<T> {
    vec![ctx, idx]
}
/// n ∈ [lo, hi] for a small integer n, hi − lo < 256: one RB2 lookup (n − lo and hi − n are
/// bytes ⇒ n = lo + x with x ≤ hi − lo).
pub fn in_range<T: Expr, S: Sink<T>>(s: &mut S, en: T, n: T, lo: i64, hi: i64) {
    assert!(hi - lo < 256);
    rb2(s, en, n.clone() - k(lo), k::<T>(hi) - n);
}
/// limbs 2..15 of a word are zero and limb 1 < 2^14 (M16: one RC16 lookup); returns
/// limb0 + 2^16·limb1 < 2^30 < p, so the field value IS the word's integer value (without the
/// range limit, words in [p, 2^32) would alias small values mod p).
pub fn small<T: Expr, S: Sink<T>>(s: &mut S, m: &[T], w: &W, en: T) -> T {
    for j in 2..16 {
        s.constrain(m[w[j]].clone());
    }
    rc16(s, en, m[w[1]].clone() * k(4));
    m[w[0]].clone() + m[w[1]].clone() * k(65536)
}

// ───────────────────────── stack-only instructions ─────────────────────────

#[derive(Clone)]
pub struct Push {
    pub st: StateCols,
    pub n: usize,
    pub imm: W,
    pub old: W,
    pub acc: Acc,
    pub nc: usize,
}
impl Push {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let n = a.one();
        let imm = wcols(&mut a);
        let old = wcols(&mut a);
        let acc = Acc::new(&mut a);
        Push { st, n, imm, old, acc, nc: a.0 }
    }
}
impl Family for Push {
    fn name(&self) -> String {
        "push".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let (en, n) = (col(m, c.en), col(m, self.n));
        in_range(s, en.clone(), n.clone(), 0, 32);
        code_lookup(s, m, c, n.clone() + k(0x5f), word(m, &self.imm));
        access(s, m, en, tag::STACK, stk(col(m, c.ctx), col(m, c.sp)), word(m, &self.old), word(m, &self.imm), t4(col(m, c.clk), 0), &self.acc);
        step(s, m, c, col(m, c.pc) + k(1) + n, 1);
    }
}

#[derive(Clone)]
pub struct Dup {
    pub st: StateCols,
    pub n: usize,
    pub v: W,
    pub old: W,
    pub a1: Acc,
    pub a2: Acc,
    pub nc: usize,
}
impl Dup {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let n = a.one();
        let v = wcols(&mut a);
        let old = wcols(&mut a);
        let (a1, a2) = (Acc::new(&mut a), Acc::new(&mut a));
        Dup { st, n, v, old, a1, a2, nc: a.0 }
    }
}
impl Family for Dup {
    fn name(&self) -> String {
        "dup".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let (en, n, ctx, sp, clk) = (col(m, c.en), col(m, self.n), col(m, c.ctx), col(m, c.sp), col(m, c.clk));
        in_range(s, en.clone(), n.clone(), 1, 16);
        code_lookup(s, m, c, n.clone() + k(0x7f), vec![]);
        let v = word(m, &self.v);
        access(s, m, en.clone(), tag::STACK, stk(ctx.clone(), sp.clone() - n), v.clone(), v.clone(), t4(clk.clone(), 0), &self.a1);
        access(s, m, en, tag::STACK, stk(ctx, sp), word(m, &self.old), v, t4(clk, 1), &self.a2);
        step(s, m, c, col(m, c.pc) + k(1), 1);
    }
}

#[derive(Clone)]
pub struct Swap {
    pub st: StateCols,
    pub n: usize,
    pub a: W,
    pub b: W,
    pub a1: Acc,
    pub a2: Acc,
    pub nc: usize,
}
impl Swap {
    pub fn new() -> Self {
        let mut al = Alloc::default();
        let st = StateCols::new(&mut al);
        let n = al.one();
        let a = wcols(&mut al);
        let b = wcols(&mut al);
        let (a1, a2) = (Acc::new(&mut al), Acc::new(&mut al));
        Swap { st, n, a, b, a1, a2, nc: al.0 }
    }
}
impl Family for Swap {
    fn name(&self) -> String {
        "swap".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let (en, n, ctx, sp, clk) = (col(m, c.en), col(m, self.n), col(m, c.ctx), col(m, c.sp), col(m, c.clk));
        in_range(s, en.clone(), n.clone(), 1, 16);
        code_lookup(s, m, c, n.clone() + k(0x8f), vec![]);
        let (a, b) = (word(m, &self.a), word(m, &self.b));
        access(s, m, en.clone(), tag::STACK, stk(ctx.clone(), sp.clone() - k(1)), a.clone(), b.clone(), t4(clk.clone(), 0), &self.a1);
        access(s, m, en, tag::STACK, stk(ctx, sp - k(1) - n), b, a, t4(clk, 0), &self.a2);
        step(s, m, c, col(m, c.pc) + k(1), 0);
    }
}

/// POP / JUMPDEST.
#[derive(Clone)]
pub struct Nop {
    pub st: StateCols,
    pub is_pop: usize,
    pub nc: usize,
}
impl Nop {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let is_pop = a.one();
        Nop { st, is_pop, nc: a.0 }
    }
}
impl Family for Nop {
    fn name(&self) -> String {
        "nop".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let p = col(m, self.is_pop);
        s.constrain(p.clone() * (p.clone() - T::one()));
        code_lookup(s, m, c, k::<T>(0x5b) - p.clone() * k(11), vec![]);
        let [en, ctx, code, pc, sp, clk, rdc, rdo, rdl] = c.get(m);
        let nf = col(m, c.nf);
        s.lookup(en.clone(), state_tuple(ctx.clone(), code.clone(), pc.clone(), sp.clone(), clk.clone(), rdc.clone(), rdo.clone(), rdl.clone(), nf.clone()));
        s.lookup(-en, state_tuple(ctx, code, pc + k(1), sp - p, clk + k(1), rdc, rdo, rdl, nf));
    }
}

#[derive(Clone)]
pub struct Jump {
    pub st: StateCols,
    pub d: W,
    pub acc: Acc,
    pub nc: usize,
}
impl Jump {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let d = wcols(&mut a);
        let acc = Acc::new(&mut a);
        Jump { st, d, acc, nc: a.0 }
    }
}
impl Family for Jump {
    fn name(&self) -> String {
        "jump".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let (en, ctx, sp, clk) = (col(m, c.en), col(m, c.ctx), col(m, c.sp), col(m, c.clk));
        code_lookup(s, m, c, k(0x56), vec![]);
        let d = word(m, &self.d);
        access(s, m, en.clone(), tag::STACK, stk(ctx, sp - k(1)), d.clone(), d, t4(clk, 0), &self.acc);
        let dest = small(s, m, &self.d, en.clone());
        // destination must be a JUMPDEST instruction of this code
        let mut t = vec![k(tag::CODE as i64), col(m, c.code), dest.clone(), k(0x5b)];
        t.extend(zero_word::<T>());
        s.lookup(en, t);
        step(s, m, c, dest, -1);
    }
}

#[derive(Clone)]
pub struct Jumpi {
    pub st: StateCols,
    pub d: W,
    pub cnd: W,
    pub a1: Acc,
    pub a2: Acc,
    pub fl: usize,
    pub inv: usize,
    pub npc: usize,
    pub nc: usize,
}
impl Jumpi {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let d = wcols(&mut a);
        let cnd = wcols(&mut a);
        let (a1, a2) = (Acc::new(&mut a), Acc::new(&mut a));
        let [fl, inv, npc] = a.n();
        Jumpi { st, d, cnd, a1, a2, fl, inv, npc, nc: a.0 }
    }
}
impl Family for Jumpi {
    fn name(&self) -> String {
        "jumpi".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let (en, ctx, sp, clk, pc) = (col(m, c.en), col(m, c.ctx), col(m, c.sp), col(m, c.clk), col(m, c.pc));
        code_lookup(s, m, c, k(0x57), vec![]);
        let (d, cn) = (word(m, &self.d), word(m, &self.cnd));
        access(s, m, en.clone(), tag::STACK, stk(ctx.clone(), sp.clone() - k(1)), d.clone(), d, t4(clk.clone(), 0), &self.a1);
        access(s, m, en.clone(), tag::STACK, stk(ctx, sp - k(2)), cn.clone(), cn.clone(), t4(clk, 0), &self.a2);
        let dest = small(s, m, &self.d, en.clone());
        // fl = (cond != 0); limbs are < 2^16 so their sum (< 2^20) is 0 iff cond = 0.
        let sm = sum(cn);
        let (fl, inv, npc) = (col(m, self.fl), col(m, self.inv), col(m, self.npc));
        s.constrain(sm.clone() * inv - fl.clone());
        s.constrain(sm * (T::one() - fl.clone()));
        s.constrain(npc.clone() - en.clone() * (pc.clone() + k(1)) - fl.clone() * (dest.clone() - pc - k(1)));
        let mut t = vec![k(tag::CODE as i64), col(m, c.code), dest, k(0x5b)];
        t.extend(zero_word::<T>());
        s.lookup(fl, t);
        step(s, m, c, npc, -2);
    }
}

// ───────────────────────── chip-backed arithmetic ─────────────────────────

/// Unary (arity 1), binary (2) or ternary (3) op: reads `arity` words, writes one, via CHIP.
#[derive(Clone)]
pub struct Alu {
    pub arity: usize,
    pub st: StateCols,
    pub op: usize,
    pub ins: Vec<W>,
    pub r: W,
    pub accs: Vec<Acc>,
    pub nc: usize,
}
impl Alu {
    pub fn new(arity: usize) -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let op = a.one();
        let ins = (0..arity).map(|_| wcols(&mut a)).collect();
        let r = wcols(&mut a);
        let accs = (0..arity).map(|_| Acc::new(&mut a)).collect();
        Alu { arity, st, op, ins, r, accs, nc: a.0 }
    }
}
impl Family for Alu {
    fn name(&self) -> String {
        format!("alu{}", self.arity)
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let (en, ctx, sp, clk, op) = (col(m, c.en), col(m, c.ctx), col(m, c.sp), col(m, c.clk), col(m, self.op));
        code_lookup(s, m, c, op.clone(), vec![]);
        let n = self.arity;
        let r = word(m, &self.r);
        for i in 0..n {
            let v = word(m, &self.ins[i]);
            // the deepest operand's slot receives the result
            let new = if i == n - 1 { r.clone() } else { v.clone() };
            access(s, m, en.clone(), tag::STACK, stk(ctx.clone(), sp.clone() - k(1 + i as i64)), v, new, t4(clk.clone(), 0), &self.accs[i]);
        }
        let w = |i: usize| if i < n { word(m, &self.ins[i]) } else { zero_word() };
        s.lookup(en, chip_tuple(op, k(n as i64), w(0), w(1), w(2), r));
        step(s, m, c, col(m, c.pc) + k(1), 1 - n as i64);
    }
}

// ───────────────────────── memory words ─────────────────────────

/// MLOAD 0x51 / MSTORE 0x52 in one component (M15, `st` = is MSTORE): 32 byte accesses at
/// off..off+31 (old bytes `ob`, new bytes `nb`; MLOAD: ob = nb). The stack slot sp−1 goes from
/// off to `x` (MLOAD: the loaded word; MSTORE: unchanged); MSTORE also reads sp−2, whose value
/// must equal the stored bytes (the access tuple carries the word composed from `nb`).
#[derive(Clone)]
pub struct MemW {
    pub st: StateCols,
    pub is_st: usize,
    pub off: W,
    pub x: W,
    pub a1: Acc,
    pub a2: Acc,
    pub ob: [usize; 32],
    pub nb: [usize; 32],
    pub ab: [Acc; 32],
    pub nc: usize,
}
impl MemW {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let is_st = a.one();
        let off = wcols(&mut a);
        let x = wcols(&mut a);
        let (a1, a2) = (Acc::new(&mut a), Acc::new(&mut a));
        let ob = a.n::<32>();
        let nb = a.n::<32>();
        let ab = std::array::from_fn(|_| Acc::new(&mut a));
        MemW { st, is_st, off, x, a1, a2, ob, nb, ab, nc: a.0 }
    }
}
impl Default for MemW {
    fn default() -> Self {
        Self::new()
    }
}
impl Family for MemW {
    fn name(&self) -> String {
        "memw".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let [en, ctx, code, pc, sp, clk, rdc, rdo, rdl] = c.get(m);
        let nf = col(m, c.nf);
        let w = col(m, self.is_st);
        s.constrain(w.clone() * (w.clone() - T::one()));
        s.constrain(w.clone() * (T::one() - en.clone()));
        code_lookup(s, m, c, k::<T>(0x51) + w.clone(), vec![]);
        let off = word(m, &self.off);
        let x = word(m, &self.x);
        let base = small(s, m, &self.off, en.clone());
        let nb: Vec<T> = self.nb.iter().map(|&i| m[i].clone()).collect();
        let ob: Vec<T> = self.ob.iter().map(|&i| m[i].clone()).collect();
        let bw = word_from_bytes(&nb);
        // sp−1: off → x  (MLOAD x = loaded word, MSTORE x = off)
        for j in 0..16 {
            s.constrain(x[j].clone() - w.clone() * off[j].clone() - (T::one() - w.clone()) * bw[j].clone());
        }
        access(s, m, en.clone(), tag::STACK, stk(ctx.clone(), sp.clone() - k(1)), off, x, t4(clk.clone(), 0), &self.a1);
        // MSTORE: sp−2 holds the stored word (its bytes are nb, byte-checked)
        access(s, m, w.clone(), tag::STACK, stk(ctx.clone(), sp.clone() - k(2)), bw.clone(), bw, t4(clk.clone(), 0), &self.a2);
        for i in 0..16 {
            rb2(s, w.clone(), nb[2 * i].clone(), nb[2 * i + 1].clone());
        }
        for i in 0..32 {
            s.constrain((T::one() - w.clone()) * (ob[i].clone() - nb[i].clone()));
            access(s, m, en.clone(), tag::MEM, vec![ctx.clone(), base.clone() + k(i as i64)], vec![ob[i].clone()], vec![nb[i].clone()], t4(clk.clone(), 1), &self.ab[i]);
        }
        s.lookup(en.clone(), state_tuple(ctx.clone(), code.clone(), pc.clone(), sp.clone(), clk.clone(), rdc.clone(), rdo.clone(), rdl.clone(), nf.clone()));
        s.lookup(-en.clone(), state_tuple(ctx, code, pc + en.clone(), sp - w * k(2), clk + en, rdc, rdo, rdl, nf));
    }
}

/// RETURN: reads (off, len) and ends the frame with RET(ctx, off, len, clk).
#[derive(Clone)]
pub struct Return {
    pub st: StateCols,
    pub off: W,
    pub len: W,
    pub a1: Acc,
    pub a2: Acc,
    pub nc: usize,
}
impl Return {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let off = wcols(&mut a);
        let len = wcols(&mut a);
        let (a1, a2) = (Acc::new(&mut a), Acc::new(&mut a));
        Return { st, off, len, a1, a2, nc: a.0 }
    }
}
impl Family for Return {
    fn name(&self) -> String {
        "return".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let [en, ctx, code, pc, sp, clk, rdc, rdo, rdl] = c.get(m);
        code_lookup(s, m, c, k(0xf3), vec![]);
        let (o, l) = (word(m, &self.off), word(m, &self.len));
        access(s, m, en.clone(), tag::STACK, stk(ctx.clone(), sp.clone() - k(1)), o.clone(), o, t4(clk.clone(), 0), &self.a1);
        access(s, m, en.clone(), tag::STACK, stk(ctx.clone(), sp.clone() - k(2)), l.clone(), l, t4(clk.clone(), 0), &self.a2);
        let off = small(s, m, &self.off, en.clone());
        let len = small(s, m, &self.len, en.clone());
        let nf = col(m, c.nf);
        s.lookup(en.clone(), state_tuple(ctx.clone(), code, pc, sp, clk.clone(), rdc, rdo, rdl, nf.clone()));
        // RET carries the frame counter at return: the caller resumes with it
        s.lookup(-en, vec![k(tag::RET as i64), ctx, off, len, clk, nf]);
    }
}

// ───────────────────────── entry / output / init tables ─────────────────────────

/// Public parameters of the top frame.
#[derive(Clone, Debug)]
pub struct EntryPub {
    pub code: u32,
    pub sid: u32,
    pub cd_region: u32,
    pub cd_len: u32,
    pub out_words: u32,
}

/// One enabled row (preprocessed selector): starts the top frame and binds its RETURN.
#[derive(Clone)]
pub struct Entry {
    pub p: EntryPub,
    pub mf: usize,
    pub off: usize,
    pub clk_end: usize,
    /// frame counter at the top frame's RETURN (number of frames used: private)
    pub nfe: usize,
    pub nc: usize,
}
impl Entry {
    pub fn new(p: EntryPub) -> Self {
        let mut a = Alloc::default();
        let [mf, off, clk_end, nfe] = a.n();
        Entry { p, mf, off, clk_end, nfe, nc: a.0 }
    }
}
impl Family for Entry {
    fn name(&self) -> String {
        "entry".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn pp(&self) -> Vec<String> {
        vec!["entry_sel".into()]
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], pp: &[T], s: &mut S) {
        let sel = pp[0].clone();
        let p = &self.p;
        let code = s.param("entry_code", f(p.code as u64));
        let sid = s.param("entry_sid", f(p.sid as u64));
        let cd_region = s.param("entry_cd_region", f(p.cd_region as u64));
        let cd_len = s.param("entry_cd_len", f(p.cd_len as u64));
        let out_words = s.param("entry_out_words", f(p.out_words as u64));
        let (mf, off, ce) = (col(m, self.mf), col(m, self.off), col(m, self.clk_end));
        s.constrain((T::one() - sel.clone()) * mf.clone());
        // the top frame is frame 0; the next free frame id is 1
        s.lookup(-sel.clone(), state_tuple(T::zero(), code.clone(), T::zero(), T::zero(), T::one(), T::zero(), T::zero(), T::zero(), sel.clone()));
        s.lookup(-mf, vec![k(tag::FRAME as i64), T::zero(), code, sid, cd_region, T::zero(), cd_len]);
        s.lookup(sel.clone(), vec![k(tag::RET as i64), T::zero(), off.clone(), out_words.clone() * k(32), ce.clone(), col(m, self.nfe)]);
        s.lookup(-(sel * out_words), vec![k(tag::OUTBASE as i64), off, ce]);
    }
}

/// Reads output word `kk` of the top frame's return data and matches public OUT(kk, word).
#[derive(Clone)]
pub struct Output {
    pub en: usize,
    pub kk: usize,
    pub off: usize,
    pub ce: usize,
    pub b: [usize; 32],
    pub ab: [Acc; 32],
    pub nc: usize,
}
impl Output {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let [en, kk, off, ce] = a.n();
        let b = a.n::<32>();
        let ab = std::array::from_fn(|_| Acc::new(&mut a));
        Output { en, kk, off, ce, b, ab, nc: a.0 }
    }
}
impl Family for Output {
    fn name(&self) -> String {
        "output".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let (en, kk, off, ce) = (col(m, self.en), col(m, self.kk), col(m, self.off), col(m, self.ce));
        s.constrain(en.clone() * (en.clone() - T::one()));
        s.lookup(en.clone(), vec![k(tag::OUTBASE as i64), off.clone(), ce.clone()]);
        let b: Vec<T> = self.b.iter().map(|&i| m[i].clone()).collect();
        let mut t = vec![k(tag::OUT as i64), kk.clone()];
        t.extend(word_from_bytes(&b));
        s.lookup(en.clone(), t);
        for i in 0..32 {
            let a = off.clone() + kk.clone() * k(32) + k(i as i64);
            access(s, m, en.clone(), tag::MEM, vec![T::zero(), a], vec![b[i].clone()], vec![b[i].clone()], (ce.clone() + k(1)) * k(4), &self.ab[i]);
        }
    }
}

/// Init/final table of a timestamped memory over a public address layout.
/// pp: key columns (2), init value columns (`width`), selector. main: final value + final t.
///
/// The MEM table (`cd = true`) also initialises the top frame's calldata region from a PRIVATE
/// committed column `cdv` (M12): on rows of that region the public init is 0 and the initial
/// byte is `cdv`, byte-checked with RB2; a preprocessed `is_cd` selector forces `cdv = 0`
/// everywhere else. So calldata (the derive's private inputs) is witness, not public input.
#[derive(Clone)]
pub struct MemTable {
    pub tg: u32,
    pub width: usize,
    pub fv: Vec<usize>,
    pub ft: usize,
    pub cd: bool,
    pub cdv: usize,
    pub nc: usize,
}
impl MemTable {
    pub fn new(tg: u32, width: usize) -> Self {
        let mut a = Alloc::default();
        let fv = (0..width).map(|_| a.one()).collect();
        let ft = a.one();
        let cd = tg == tag::MEM;
        let cdv = if cd { a.one() } else { usize::MAX };
        MemTable { tg, width, fv, ft, cd, cdv, nc: a.0 }
    }
    pub fn pp_ids(&self) -> Vec<String> {
        let n = self.name();
        let mut v = vec![format!("{n}_k0"), format!("{n}_k1")];
        for i in 0..self.width {
            v.push(format!("{n}_init{i}"));
        }
        v.push(format!("{n}_sel"));
        if self.cd {
            v.push(format!("{n}_is_cd"));
        }
        v
    }
}
impl Family for MemTable {
    fn name(&self) -> String {
        format!("memtable{}", self.tg)
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn pp(&self) -> Vec<String> {
        self.pp_ids()
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], pp: &[T], s: &mut S) {
        let w = self.width;
        let sel = pp[2 + w].clone();
        let mut init = vec![k(self.tg as i64), pp[0].clone(), pp[1].clone()];
        if self.cd {
            // private calldata byte: only on calldata rows, and a byte
            let (is_cd, cdv) = (pp[3 + w].clone(), m[self.cdv].clone());
            s.constrain((T::one() - is_cd.clone()) * cdv.clone());
            rb2(s, is_cd, cdv.clone(), T::zero());
            init.push(pp[2].clone() + cdv);
        } else {
            init.extend(pp[2..2 + w].iter().cloned());
        }
        init.push(T::zero());
        s.lookup(-sel.clone(), init);
        let mut fin = vec![k(self.tg as i64), pp[0].clone(), pp[1].clone()];
        fin.extend(self.fv.iter().map(|&i| m[i].clone()));
        fin.push(m[self.ft].clone());
        s.lookup(sel, fin);
    }
}

/// A public lookup table: preprocessed tuple columns + a multiplicity column.
#[derive(Clone)]
pub struct Table {
    pub tg: u32,
    pub name: String,
    pub width: usize,
    /// padded table: a preprocessed selector forces the padding rows' multiplicity to 0
    /// (otherwise an all-zero padding row would be a valid tuple, e.g. "slot 0 of sid 0 is 0").
    pub sel: bool,
    /// every row is provided at most once (multiplicity 0 / 1): M16 `sids` (storage-id owners)
    pub boolean: bool,
}
impl Table {
    pub fn new(tg: u32, name: &str, width: usize, sel: bool) -> Self {
        Table { tg, name: name.into(), width, sel, boolean: false }
    }
    pub fn pp_ids(&self) -> Vec<String> {
        let mut v: Vec<String> = (0..self.width).map(|i| format!("{}_{i}", self.name)).collect();
        if self.sel {
            v.push(format!("{}_sel", self.name));
        }
        v
    }
}
impl Family for Table {
    fn name(&self) -> String {
        self.name.clone()
    }
    fn n_cols(&self) -> usize {
        1
    }
    fn pp(&self) -> Vec<String> {
        self.pp_ids()
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], pp: &[T], s: &mut S) {
        let mut t = vec![k(self.tg as i64)];
        t.extend(pp[..self.width].iter().cloned());
        if self.sel {
            s.constrain((T::one() - pp[self.width].clone()) * m[0].clone());
        }
        if self.boolean {
            s.constrain(m[0].clone() * (m[0].clone() - T::one()));
        }
        s.lookup(-m[0].clone(), t);
    }
}

// ───────────────────────── chips ─────────────────────────

/// ADD (0x01) / SUB (0x03) with 16-bit limbs and boolean carries.
#[derive(Clone)]
pub struct AddSub {
    pub en: usize,
    pub sub: usize,
    pub a: W,
    pub b: W,
    pub r: W,
    pub c: W,
    pub nc: usize,
}
impl AddSub {
    pub fn new() -> Self {
        let mut al = Alloc::default();
        let [en, sub] = al.n();
        let (a, b, r, c) = (wcols(&mut al), wcols(&mut al), wcols(&mut al), wcols(&mut al));
        AddSub { en, sub, a, b, r, c, nc: al.0 }
    }
}
impl Family for AddSub {
    fn name(&self) -> String {
        "addsub".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let (en, sb) = (col(m, self.en), col(m, self.sub));
        s.constrain(en.clone() * (en.clone() - T::one()));
        s.constrain(sb.clone() * (en.clone() - sb.clone()));
        let (a, b, r) = (word(m, &self.a), word(m, &self.b), word(m, &self.r));
        for j in 0..16 {
            let c = col(m, self.c[j]);
            s.constrain(c.clone() * (c.clone() - T::one()));
            let cin = if j == 0 { T::zero() } else { col(m, self.c[j - 1]) };
            // ADD: a + b = r ; SUB: r + b = a   (x + y + cin = z + 2^16 c)
            let x = a[j].clone() + sb.clone() * (r[j].clone() - a[j].clone());
            let z = r[j].clone() + sb.clone() * (a[j].clone() - r[j].clone());
            s.constrain(x + b[j].clone() + cin - z - c * k(65536));
            rc16(s, en.clone(), r[j].clone());
        }
        s.lookup(-en.clone(), chip_tuple(en.clone() + sb * k(2), en * k(2), a, b, zero_word(), r));
    }
}

/// LT 0x10, GT 0x11, SLT 0x12, EQ 0x14, ISZERO 0x15 (unary).
#[derive(Clone)]
pub struct Cmp {
    pub fl: [usize; 5],
    pub a: W,
    pub b: W,
    pub d: W,
    pub bw: W,
    pub sa: usize,
    pub sb: usize,
    pub ra: usize,
    pub rb: usize,
    pub inv: usize,
    pub z: usize,
    pub res: usize,
    pub nc: usize,
}
pub const CMP_OPS: [u32; 5] = [0x10, 0x11, 0x12, 0x14, 0x15];
impl Cmp {
    pub fn new() -> Self {
        let mut al = Alloc::default();
        let fl = al.n::<5>();
        let (a, b, d, bw) = (wcols(&mut al), wcols(&mut al), wcols(&mut al), wcols(&mut al));
        let [sa, sb, ra, rb, inv, z, res] = al.n();
        Cmp { fl, a, b, d, bw, sa, sb, ra, rb, inv, z, res, nc: al.0 }
    }
}
impl Family for Cmp {
    fn name(&self) -> String {
        "cmp".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let fl: Vec<T> = self.fl.iter().map(|&i| col(m, i)).collect();
        for x in &fl {
            s.constrain(x.clone() * (x.clone() - T::one()));
        }
        let en = sum(fl.clone());
        s.constrain(en.clone() * (en.clone() - T::one()));
        let (lt, gt, slt, eq, isz) = (fl[0].clone(), fl[1].clone(), fl[2].clone(), fl[3].clone(), fl[4].clone());
        let (a, b, d) = (word(m, &self.a), word(m, &self.b), word(m, &self.d));
        // sign bits (for SLT): a15 = sa*2^15 + ra, ra < 2^15
        let (sa, sb, ra, rb) = (col(m, self.sa), col(m, self.sb), col(m, self.ra), col(m, self.rb));
        s.constrain(sa.clone() * (sa.clone() - T::one()));
        s.constrain(sb.clone() * (sb.clone() - T::one()));
        s.constrain(a[15].clone() - sa.clone() * k(1 << 15) - ra.clone());
        s.constrain(b[15].clone() - sb.clone() * k(1 << 15) - rb.clone());
        rc16(s, en.clone(), ra * k(2));
        rc16(s, en.clone(), rb * k(2));
        for j in 0..16 {
            // x - y - bin = d - 2^16 bw  with (x, y) = (b, a) for GT, else (a, b);
            // SLT flips the sign bits of the top limbs.
            let mut x = a[j].clone() + gt.clone() * (b[j].clone() - a[j].clone());
            let mut y = b[j].clone() + gt.clone() * (a[j].clone() - b[j].clone());
            if j == 15 {
                x = x + slt.clone() * (k::<T>(1 << 15) - sa.clone() * k(1 << 16));
                y = y + slt.clone() * (k::<T>(1 << 15) - sb.clone() * k(1 << 16));
            }
            let bwj = col(m, self.bw[j]);
            s.constrain(bwj.clone() * (bwj.clone() - T::one()));
            let bin = if j == 0 { T::zero() } else { col(m, self.bw[j - 1]) };
            s.constrain(x - y - bin - d[j].clone() + bwj * k(65536));
            rc16(s, en.clone(), d[j].clone());
        }
        let (inv, z, res) = (col(m, self.inv), col(m, self.z), col(m, self.res));
        let sm = sum(d);
        s.constrain(sm.clone() * inv - (en.clone() - z.clone()));
        s.constrain(sm * z.clone());
        let b15 = col(m, self.bw[15]);
        s.constrain(res.clone() - (lt.clone() + gt.clone() + slt.clone()) * b15 - (eq.clone() + isz.clone()) * z);
        // ISZERO is unary: its b operand is 0.
        for j in 0..16 {
            s.constrain(isz.clone() * b[j].clone());
        }
        let op = lt * k(0x10) + gt * k(0x11) + slt * k(0x12) + eq * k(0x14) + isz.clone() * k(0x15);
        let arity = en.clone() * k(2) - isz;
        s.lookup(-en, chip_tuple(op, arity, a, b, zero_word(), small_word(res, T::zero())));
    }
}

/// AND 0x16, OR 0x17, XOR 0x18, NOT 0x19 (unary) via the byte AND table
/// (OR = a + b − c, XOR = a + b − 2c with c = a AND b).
#[derive(Clone)]
pub struct Bit {
    pub fl: [usize; 4],
    pub ab: [usize; 32],
    pub bb: [usize; 32],
    pub cb: [usize; 32],
    pub r: W,
    pub nc: usize,
}
impl Bit {
    pub fn new() -> Self {
        let mut al = Alloc::default();
        let fl = al.n::<4>();
        let (ab, bb, cb) = (al.n::<32>(), al.n::<32>(), al.n::<32>());
        let r = wcols(&mut al);
        Bit { fl, ab, bb, cb, r, nc: al.0 }
    }
}
impl Family for Bit {
    fn name(&self) -> String {
        "bit".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let fl: Vec<T> = self.fl.iter().map(|&i| col(m, i)).collect();
        for x in &fl {
            s.constrain(x.clone() * (x.clone() - T::one()));
        }
        let en = sum(fl.clone());
        s.constrain(en.clone() * (en.clone() - T::one()));
        let (fa, fo, fnot, fx) = (fl[0].clone(), fl[1].clone(), fl[2].clone(), fl[3].clone());
        let g = |c: &[usize; 32]| -> Vec<T> { c.iter().map(|&i| col(m, i)).collect() };
        let (ab, bb, cb) = (g(&self.ab), g(&self.bb), g(&self.cb));
        for i in 0..32 {
            s.lookup(en.clone(), vec![k(tag::AND8 as i64), ab[i].clone(), bb[i].clone(), cb[i].clone()]);
            s.constrain(fnot.clone() * bb[i].clone());
        }
        let (a, b, c, r) = (word_from_bytes(&ab), word_from_bytes(&bb), word_from_bytes(&cb), word(m, &self.r));
        for j in 0..16 {
            s.constrain(
                r[j].clone()
                    - fa.clone() * c[j].clone()
                    - fo.clone() * (a[j].clone() + b[j].clone() - c[j].clone())
                    - fx.clone() * (a[j].clone() + b[j].clone() - c[j].clone() * k(2))
                    - fnot.clone() * (k::<T>(65535) - a[j].clone()),
            );
        }
        let op = fa * k(0x16) + fo * k(0x17) + fx * k(0x18) + fnot.clone() * k(0x19);
        s.lookup(-en.clone(), chip_tuple(op, en * k(2) - fnot, a, b, zero_word(), r));
    }
}

// ───────────────────────── multiplicative chips ─────────────────────────
//
// All of MUL, DIV, MOD, ADDMOD, MULMOD, SHL, SHR are one integer identity over byte limbs
// (little-endian, byte i has weight 256^i), checked position by position with signed
// carries:  Σ_i coef_i·256^i = 0  ⇔  coef_i + c_{i-1} = 256·c_i, c_last = 0,
// c_i ∈ [-2^15, 2^15) (rc16(c+2^15)). Every |coef_i| < 32·255² + 2^16 ≈ 2^21, so each
// position equation holds over the integers (no wrap mod p) and the identity is exact.
// All byte columns are range-checked with the RB2 pair table.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AK {
    Mul,
    Div,
    Mod,
    AddMod,
    MulMod,
}
impl AK {
    pub const ALL: [AK; 5] = [AK::Mul, AK::Div, AK::Mod, AK::AddMod, AK::MulMod];
    pub fn idx(self) -> usize {
        AK::ALL.iter().position(|&x| x == self).unwrap()
    }
    pub fn op(self) -> u32 {
        match self {
            AK::Mul => 0x02,
            AK::Div => 0x04,
            AK::Mod => 0x06,
            AK::AddMod => 0x08,
            AK::MulMod => 0x09,
        }
    }
    pub fn arity(self) -> i64 {
        match self {
            AK::AddMod | AK::MulMod => 3,
            _ => 2,
        }
    }
    pub fn qlen(self) -> usize {
        match self {
            AK::Div | AK::Mod => 32,
            AK::AddMod => 33,
            AK::MulMod => 64,
            AK::Mul => 32,
        }
    }
    pub fn modular(self) -> bool {
        matches!(self, AK::Div | AK::Mod | AK::AddMod | AK::MulMod)
    }
}

/// MUL 0x02, DIV 0x04, MOD 0x06, ADDMOD 0x08, MULMOD 0x09 in ONE component (M15: one
/// component instead of five cuts ≈ 1.7K columns, i.e. the PROOF2 verifier circuit's per-column
/// work), the kind one-hot in `sel` (order of `AK::ALL`). One integer identity over byte
/// positions 0..94, checked by a carry chain over pairs of positions:
///   MUL     a·b − r − 2^256·Q              (Q = high half, in `q`)
///   DIV/MOD Q·y' + r − a                   (y' = b + z)
///   ADDMOD  a + b − Q·y' − r                (y' = n + z)
///   MULMOD  a·b − Q·y' − r                  (y' = n + z)
/// written as (s_mul+s_mulmod)·(a⊗b) + s_addmod·(a+b) − s_dm·a + Q⊗ys + (2·s_dm − en)·r
/// − s_mul·(Q≪32), with the signed divisor bytes ys = s_dm·b − s_amm·n ± z: degree ≤ 3. Only
/// one kind is active per row, so the carry bounds of each kind's identity apply unchanged.
/// z = [y = 0] for the modular kinds; DIV returns (1 − z)·Q; r < y' (lt check) for them.
#[derive(Clone)]
pub struct Arith {
    pub en: usize,
    /// one-hot kind: MUL, DIV, MOD, ADDMOD, MULMOD
    pub sel: [usize; 5],
    /// operand bytes (little endian): a (top of stack), b, n (third operand, 0 for arity 2)
    pub a: [usize; 32],
    pub b: [usize; 32],
    pub n: [usize; 32],
    /// quotient bytes (DIV/MOD/ADDMOD/MULMOD) or MUL's high half
    pub q: [usize; 64],
    /// remainder (modular kinds) / low half (MUL)
    pub r: [usize; 32],
    /// the result word pushed (limbs)
    pub res: W,
    /// divisor-is-zero flag and inverse of the divisor's byte sum
    pub z: usize,
    pub inv: usize,
    /// lt check  r + d + 1 = y' + 2^256·top (top = 0)
    pub d: W,
    pub lc: W,
    pub c: Vec<usize>,
    pub nc: usize,
}
/// byte positions of the identity (MULMOD: Q has 64 bytes, y' 32)
pub const ARITH_NPOS: usize = 95;
impl Arith {
    pub fn new() -> Self {
        let mut al = Alloc::default();
        let en = al.one();
        let sel = al.n::<5>();
        let (a, b, n) = (al.n::<32>(), al.n::<32>(), al.n::<32>());
        let q = al.n::<64>();
        let r = al.n::<32>();
        let res = wcols(&mut al);
        let [z, inv] = al.n();
        let (d, lc) = (wcols(&mut al), wcols(&mut al));
        let c = (0..ARITH_NPOS.div_ceil(2) - 1).map(|_| al.one()).collect();
        Arith { en, sel, a, b, n, q, r, res, z, inv, d, lc, c, nc: al.0 }
    }
}
impl Default for Arith {
    fn default() -> Self {
        Self::new()
    }
}

fn le_word<T: Expr>(b: &[T]) -> Vec<T> {
    (0..16).map(|j| b[2 * j].clone() + b[2 * j + 1].clone() * k(256)).collect()
}

impl Family for Arith {
    fn name(&self) -> String {
        "arith".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let g = |c: &[usize]| -> Vec<T> { c.iter().map(|&i| col(m, i)).collect() };
        let en = col(m, self.en);
        s.constrain(en.clone() * (en.clone() - T::one()));
        let sel = g(&self.sel);
        for x in &sel {
            s.constrain(x.clone() * (x.clone() - T::one()));
        }
        s.constrain(sum(sel.clone()) - en.clone());
        let (s_mul, s_div, s_mod, s_am, s_mm) = (sel[0].clone(), sel[1].clone(), sel[2].clone(), sel[3].clone(), sel[4].clone());
        let s_dm = s_div.clone() + s_mod;
        let s_amm = s_am.clone() + s_mm.clone();
        let men = en.clone() - s_mul.clone(); // modular kinds
        let (a, b, n, q, r) = (g(&self.a), g(&self.b), g(&self.n), g(&self.q), g(&self.r));
        // the third operand exists only for ADDMOD / MULMOD
        for x in &n {
            s.constrain((en.clone() - s_amm.clone()) * x.clone());
        }
        // byte checks (pairs)
        let bytes: Vec<T> = a.iter().chain(&b).chain(&n).chain(&q).chain(&r).cloned().collect();
        for p in bytes.chunks(2) {
            rb2(s, en.clone(), p[0].clone(), p[1].clone());
        }
        // divisor y = b (DIV/MOD) or n (ADDMOD/MULMOD); z = [y = 0]
        let (z, inv) = (col(m, self.z), col(m, self.inv));
        let yu: Vec<T> = (0..32).map(|i| s_dm.clone() * b[i].clone() + s_amm.clone() * n[i].clone()).collect();
        s.constrain(z.clone() * (z.clone() - T::one()));
        let ys = sum(yu.clone());
        s.constrain(z.clone() * ys.clone());
        s.constrain(ys * inv - (men.clone() - z.clone()));
        // identity
        let mut coef: Vec<T> = vec![T::zero(); ARITH_NPOS + 1];
        let s_ab = s_mul.clone() + s_mm;
        let mut ab: Vec<T> = vec![T::zero(); 63];
        for i in 0..32 {
            for j in 0..32 {
                ab[i + j] = ab[i + j].clone() + a[i].clone() * b[j].clone();
            }
        }
        for (kk, x) in ab.into_iter().enumerate() {
            coef[kk] = coef[kk].clone() + s_ab.clone() * x;
        }
        let sgn_z = (s_dm.clone() - s_amm.clone()) * z.clone();
        let ysg: Vec<T> = (0..32)
            .map(|i| {
                let v = s_dm.clone() * b[i].clone() - s_amm.clone() * n[i].clone();
                if i == 0 { v + sgn_z.clone() } else { v }
            })
            .collect();
        for i in 0..64 {
            for j in 0..32 {
                coef[i + j] = coef[i + j].clone() + q[i].clone() * ysg[j].clone();
            }
        }
        let r_coef = s_dm.clone() * k(2) - en.clone();
        let a_coef = s_am.clone() - s_dm.clone();
        for i in 0..32 {
            coef[i] = coef[i].clone() + a_coef.clone() * a[i].clone() + s_am.clone() * b[i].clone() + r_coef.clone() * r[i].clone();
        }
        for i in 0..64 {
            if i + 32 < ARITH_NPOS {
                coef[i + 32] = coef[i + 32].clone() - s_mul.clone() * q[i].clone();
            }
        }
        // MUL: Q byte 63 has no identity position (it would sit at 256^95): it must be zero
        // (bytes 32..62 of the high half are zero by the identity itself)
        s.constrain(s_mul.clone() * q[63].clone());
        // carry chain over pairs of positions: |coef| ≤ 32·255² + small < 2^21.1 for every kind
        // (only one is active), so |coef_2g + 256·coef_2g+1 + c_in| < 2^29.2, carries < 2^13.2,
        // range-checked to [−2^14, 2^14): every group equation holds over the integers
        let cs = g(&self.c);
        let ng = ARITH_NPOS.div_ceil(2);
        for gi in 0..ng {
            let mut e = coef[2 * gi].clone();
            if 2 * gi + 1 < ARITH_NPOS {
                e = e + coef[2 * gi + 1].clone() * k(256);
            }
            let cin = if gi == 0 { T::zero() } else { cs[gi - 1].clone() };
            let cout = if gi + 1 < ng { cs[gi].clone() * k(65536) } else { T::zero() };
            s.constrain(e + cin - cout);
        }
        for c in &cs {
            rc16(s, en.clone(), (c.clone() + k(1 << 14)) * k(2));
        }
        // r < y' = y + z for the modular kinds
        {
            let (d, lc) = (word(m, &self.d), word(m, &self.lc));
            let mut yp = yu.clone();
            yp[0] = yp[0].clone() + z.clone();
            let (x, y) = (le_word(&r), le_word(&yp));
            for j in 0..16 {
                let cj = lc[j].clone();
                s.constrain(cj.clone() * (cj.clone() - T::one()));
                let cin = if j == 0 { men.clone() } else { lc[j - 1].clone() };
                s.constrain(men.clone() * (x[j].clone() + d[j].clone() + cin - y[j].clone() - cj * k(65536)));
                rc16(s, men.clone(), d[j].clone());
            }
            s.constrain(men.clone() * lc[15].clone());
        }
        // result: DIV pushes (1 − z)·Q, the others r
        let (ql, rl) = (le_word(&q[..32]), le_word(&r));
        let res = word(m, &self.res);
        for j in 0..16 {
            s.constrain(res[j].clone() - s_div.clone() * (T::one() - z.clone()) * ql[j].clone() - (en.clone() - s_div.clone()) * rl[j].clone());
        }
        let op = sum(AK::ALL.iter().zip(&sel).map(|(kd, x)| x.clone() * k(kd.op() as i64)));
        let arity = en.clone() * k(2) + s_amm;
        s.lookup(-en, chip_tuple(op, arity, le_word(&a), le_word(&b), le_word(&n), res));
    }
}

/// SHL (0x1b) / SHR (0x1c) chip — a barrel shifter over 16-bit limbs (M10).
/// shift s = 8q + rr (q one-hot `qf`, rr one-hot `rf`), big = [s ≥ 256].
/// SHL: u = v·2^rr limb-wise with byte carries hi_j:  v_j·m + hi_{j−1} = u_j + 2^16·hi_j,
///      u_j = ul_j + 256·uh_j (bytes), hi_j bytes ⇒ (u, hi) is the unique base-2^16 expansion of
///      v·m; result = (u bytes) shifted up by q bytes (hi_15 dropped).
/// SHR: same with m' = 2^(8−rr) (w = v·2^(8−rr) has 33 bytes: u, hi_15); result = w >> (8 + 8q).
/// With big, m = 0 and every one-hot is 0 ⇒ u = hi = r = 0.
/// The operands' limbs come from the CHIP tuple (stack words are well-formed); only the low
/// two shift bytes are decomposed (RB2), so `big` is exact.
#[derive(Clone)]
pub struct Shift {
    pub left: bool,
    pub en: usize,
    pub a0: usize,
    pub a1: usize,
    pub al: [usize; 15],
    pub big: usize,
    pub binv: usize,
    pub qf: [usize; 32],
    pub rf: [usize; 8],
    pub b: [usize; 16],
    pub hi: [usize; 16],
    pub ul: [usize; 16],
    pub uh: [usize; 16],
    pub r: [usize; 16],
    pub nc: usize,
}
impl Shift {
    pub fn new(left: bool) -> Self {
        let mut a = Alloc::default();
        let [en, a0, a1] = a.n();
        let al = a.n::<15>();
        let [big, binv] = a.n();
        let qf = a.n::<32>();
        let rf = a.n::<8>();
        let (b, hi, ul, uh, r) = (a.n::<16>(), a.n::<16>(), a.n::<16>(), a.n::<16>(), a.n::<16>());
        Shift { left, en, a0, a1, al, big, binv, qf, rf, b, hi, ul, uh, r, nc: a.0 }
    }
    /// byte i of the (u, hi_15) expansion
    fn wbyte<T: Expr>(&self, m: &[T], i: isize) -> T {
        if i < 0 || i > 32 {
            T::zero()
        } else if i == 32 {
            if self.left { T::zero() } else { col(m, self.hi[15]) }
        } else {
            let j = (i / 2) as usize;
            if i % 2 == 0 { col(m, self.ul[j]) } else { col(m, self.uh[j]) }
        }
    }
}
impl Family for Shift {
    fn name(&self) -> String {
        if self.left { "shl".into() } else { "shr".into() }
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let en = col(m, self.en);
        s.constrain(en.clone() * (en.clone() - T::one()));
        let (a0, a1, big, binv) = (col(m, self.a0), col(m, self.a1), col(m, self.big), col(m, self.binv));
        rb2(s, en.clone(), a0.clone(), a1.clone());
        s.constrain(big.clone() * (big.clone() - T::one()));
        let hsum = a1.clone() + sum(self.al.iter().map(|&i| col(m, i)));
        s.constrain((en.clone() - big.clone()) * hsum.clone());
        s.constrain(hsum * binv - big.clone());
        let nb = en.clone() - big.clone();
        let qf: Vec<T> = self.qf.iter().map(|&i| col(m, i)).collect();
        let rf: Vec<T> = self.rf.iter().map(|&i| col(m, i)).collect();
        for x in qf.iter().chain(rf.iter()) {
            s.constrain(x.clone() * (x.clone() - T::one()));
        }
        s.constrain(sum(qf.clone()) - nb.clone());
        s.constrain(sum(rf.clone()) - nb.clone());
        let qi = sum(qf.iter().enumerate().map(|(j, x)| x.clone() * k(8 * j as i64)));
        let ri = sum(rf.iter().enumerate().map(|(j, x)| x.clone() * k(j as i64)));
        s.constrain(nb * (a0.clone() - qi - ri));
        let mult = if self.left {
            sum(rf.iter().enumerate().map(|(j, x)| x.clone() * k(1 << j)))
        } else {
            sum(rf.iter().enumerate().map(|(j, x)| x.clone() * k(1 << (8 - j))))
        };
        // v·m limb by limb
        for j in 0..16 {
            let u = col(m, self.ul[j]) + col(m, self.uh[j]) * k(256);
            let hin = if j == 0 { T::zero() } else { col(m, self.hi[j - 1]) };
            s.constrain(col(m, self.b[j]) * mult.clone() + hin - u - col(m, self.hi[j]) * k(65536));
        }
        let mut bytes: Vec<T> = vec![];
        for j in 0..16 {
            bytes.push(col(m, self.ul[j]));
            bytes.push(col(m, self.uh[j]));
        }
        for j in 0..16 {
            bytes.push(col(m, self.hi[j]));
        }
        for p in bytes.chunks(2) {
            rb2(s, en.clone(), p[0].clone(), p[1].clone());
        }
        // byte shift
        for j in 0..16 {
            let mut e = T::zero();
            for q in 0..32isize {
                let (lo, hi) = if self.left {
                    (2 * j as isize - q, 2 * j as isize + 1 - q)
                } else {
                    (2 * j as isize + q + 1, 2 * j as isize + q + 2)
                };
                let v = self.wbyte(m, lo) + self.wbyte(m, hi) * k(256);
                e = e + qf[q as usize].clone() * v;
            }
            s.constrain(col(m, self.r[j]) - e);
        }
        let mut a = vec![a0 + a1 * k(256)];
        a.extend(self.al.iter().map(|&i| col(m, i)));
        let b: Vec<T> = self.b.iter().map(|&i| col(m, i)).collect();
        let r: Vec<T> = self.r.iter().map(|&i| col(m, i)).collect();
        let op = if self.left { 0x1b } else { 0x1c };
        s.lookup(-en.clone(), chip_tuple(en.clone() * k(op), en * k(2), a, b, zero_word(), r));
    }
}
