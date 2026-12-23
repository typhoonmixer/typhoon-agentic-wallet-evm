//! Milestone 6 families: frames and calls (STATICCALL / DELEGATECALL / resume), copies
//! (CALLDATACOPY / CODECOPY / RETURNDATACOPY and the return-data copy of a resume),
//! CALLDATALOAD, environment opcodes, SLOAD, EXTCODESIZE.
//!
//! Tuples:
//!   FRAME   (ctx, code, sid, parent_region, cd_off, cd_len)
//!   SUSPEND (callee_ctx, ctx, code, pc, sp, ret_off, ret_len)
//!   RET     (ctx, off, len, clk_end)
//!   COPY    (id, i, n, nin, kind, src_region, src_off, dst_region, dst_off)
//!           kind 0 = memory, 1 = code; bytes i >= nin are zero (CALLDATACOPY zero-fill)
//!   ACCT    (addr limbs 0..9, code, code_size, sid)
//!   STORE   (sid, key limbs, value limbs)
//!   CODEBYTE (code, idx, byte)
use super::fam::*;
use super::*;

pub const NOCODE: u32 = 1 << 20;

/// x ∈ [0, 2^32): x = lo + 2^16 hi with two range checks (gated by `en`).
fn nn32<T: Expr, S: Sink<T>>(s: &mut S, m: &[T], en: T, x: T, c: [usize; 2]) {
    let (lo, hi) = (m[c[0]].clone(), m[c[1]].clone());
    s.constrain(en.clone() * (x - lo.clone() - hi.clone() * k(65536)));
    rc16(s, en.clone(), lo);
    rc16(s, en, hi);
}
fn frame_tuple<T: Expr>(ctx: T, code: T, sid: T, preg: T, cdo: T, cdl: T) -> Vec<T> {
    vec![k(tag::FRAME as i64), ctx, code, sid, preg, cdo, cdl]
}
#[allow(clippy::too_many_arguments)]
fn copy_tuple<T: Expr>(id: T, i: T, n: T, nin: T, kind: T, sreg: T, soff: T, dreg: T, doff: T) -> Vec<T> {
    vec![k(tag::COPY as i64), id, i, n, nin, kind, sreg, soff, dreg, doff]
}
/// Columns of the current frame (consumed from FRAME with the state's ctx/code).
#[derive(Clone, Copy)]
pub struct FrameCols {
    pub sid: usize,
    pub preg: usize,
    pub cdo: usize,
    pub cdl: usize,
}
impl FrameCols {
    fn new(a: &mut Alloc) -> Self {
        let [sid, preg, cdo, cdl] = a.n();
        FrameCols { sid, preg, cdo, cdl }
    }
    fn lookup<T: Expr, S: Sink<T>>(&self, s: &mut S, m: &[T], st: &StateCols) {
        s.lookup(m[st.en].clone(), frame_tuple(m[st.ctx].clone(), m[st.code].clone(), m[self.sid].clone(), m[self.preg].clone(), m[self.cdo].clone(), m[self.cdl].clone()));
    }
}

// ───────────────────────── calls ─────────────────────────

/// STATICCALL (0xfa) / DELEGATECALL (0xf4): pops gas, addr, argsOff, argsLen, retOff, retLen.
/// Starts the callee frame (ctx = this clk) and suspends the caller.
#[derive(Clone)]
pub struct Call {
    pub st: StateCols,
    pub dl: usize,
    pub ins: [W; 6],
    pub accs: [Acc; 6],
    pub fr: FrameCols,
    pub code2: usize,
    pub size2: usize,
    pub sid2: usize,
    pub nsid: usize,
    pub mf: usize,
    pub nc: usize,
}
impl Call {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let dl = a.one();
        let ins = std::array::from_fn(|_| wcols(&mut a));
        let accs = std::array::from_fn(|_| Acc::new(&mut a));
        let fr = FrameCols::new(&mut a);
        let [code2, size2, sid2, nsid, mf] = a.n();
        Call { st, dl, ins, accs, fr, code2, size2, sid2, nsid, mf, nc: a.0 }
    }
}
impl Family for Call {
    fn name(&self) -> String {
        "call".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let [en, ctx, code, pc, sp, clk, _, _, _] = c.get(m);
        let dl = col(m, self.dl);
        s.constrain(dl.clone() * (dl.clone() - T::one()));
        code_lookup(s, m, c, en.clone() * k(0xfa) - dl.clone() * k(6), vec![]);
        for i in 0..6 {
            let v = word(m, &self.ins[i]);
            access(s, m, en.clone(), tag::STACK, stk(ctx.clone(), sp.clone() - k(1 + i as i64)), v.clone(), v, t4(clk.clone(), 0), &self.accs[i]);
        }
        let addr = word(m, &self.ins[1]);
        for j in 10..16 {
            s.constrain(addr[j].clone());
        }
        let ao = small(s, m, &self.ins[2], en.clone());
        let al = small(s, m, &self.ins[3], en.clone());
        let ro = small(s, m, &self.ins[4], en.clone());
        let rl = small(s, m, &self.ins[5], en.clone());
        let (code2, size2, sid2, nsid, mf) = (col(m, self.code2), col(m, self.size2), col(m, self.sid2), col(m, self.nsid), col(m, self.mf));
        let mut at = vec![k(tag::ACCT as i64)];
        at.extend(addr[..10].iter().cloned());
        at.extend([code2.clone(), size2, sid2.clone()]);
        s.lookup(en.clone(), at);
        self.fr.lookup(s, m, c);
        let csid = col(m, self.fr.sid);
        s.constrain(nsid.clone() - sid2.clone() - dl * (csid - sid2));
        s.constrain((T::one() - en.clone()) * mf.clone());
        // the callee is frame `nf` (next free frame id); it starts with nf + 1
        let nf = col(m, c.nf);
        s.lookup(-mf, frame_tuple(nf.clone(), code2.clone(), nsid, ctx.clone(), ao, al));
        s.lookup(en.clone(), state_tuple(ctx.clone(), code.clone(), pc.clone(), sp.clone(), clk.clone(), col(m, c.rdc), col(m, c.rdo), col(m, c.rdl), nf.clone()));
        s.lookup(-en.clone(), state_tuple(nf.clone(), code2, T::zero(), T::zero(), clk.clone() + T::one(), T::zero(), T::zero(), T::zero(), nf.clone() + T::one()));
        s.lookup(-en, vec![k(tag::SUSPEND as i64), nf, ctx, code, pc, sp, ro, rl]);
    }
}

/// Resumes the caller after the callee's RETURN: copies min(retLen, len) bytes of return
/// data, writes success = 1, sets the return-data buffer.
#[derive(Clone)]
pub struct Resume {
    /// frame counter at the callee's RETURN (the caller continues with it)
    pub nfe: usize,
    pub en: usize,
    pub c: usize,
    pub ctx: usize,
    pub code: usize,
    pub pc: usize,
    pub sp: usize,
    pub ro: usize,
    pub rl: usize,
    pub off: usize,
    pub len: usize,
    pub e: usize,
    pub clk: usize,
    pub fl: usize,
    pub n: usize,
    pub dd: [usize; 2],
    pub old: W,
    pub acc: Acc,
    pub nc: usize,
}
impl Resume {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let [en, c, ctx, code, pc, sp, ro, rl, off, len, e, clk, fl, n, nfe] = a.n();
        let dd = a.n::<2>();
        let old = wcols(&mut a);
        let acc = Acc::new(&mut a);
        Resume { en, c, ctx, code, pc, sp, ro, rl, off, len, e, clk, fl, n, nfe, dd, old, acc, nc: a.0 }
    }
}
impl Family for Resume {
    fn name(&self) -> String {
        "resume".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let g = |i: usize| m[i].clone();
        let (en, c, ctx, code, pc, sp, ro, rl, off, len, e, clk, fl, n) =
            (g(self.en), g(self.c), g(self.ctx), g(self.code), g(self.pc), g(self.sp), g(self.ro), g(self.rl), g(self.off), g(self.len), g(self.e), g(self.clk), g(self.fl), g(self.n));
        s.constrain(en.clone() * (en.clone() - T::one()));
        s.constrain(fl.clone() * (fl.clone() - en.clone()));
        s.lookup(en.clone(), vec![k(tag::SUSPEND as i64), c.clone(), ctx.clone(), code.clone(), pc.clone(), sp.clone(), ro.clone(), rl.clone()]);
        let nfe = col(m, self.nfe);
        s.lookup(en.clone(), vec![k(tag::RET as i64), c.clone(), off.clone(), len.clone(), e.clone(), nfe.clone()]);
        s.constrain(clk.clone() - e - en.clone());
        // n = min(rl, len): fl = [rl <= len]
        s.constrain(n.clone() - fl.clone() * rl.clone() - (en.clone() - fl.clone()) * len.clone());
        let ddv = fl.clone() * (len.clone() - rl.clone()) + (en.clone() - fl.clone()) * (rl.clone() - len.clone() - T::one());
        let ddc = g(self.dd[0]) + g(self.dd[1]) * k(65536);
        s.constrain(ddc - ddv);
        rc16(s, en.clone(), g(self.dd[0]));
        rc16(s, en.clone(), g(self.dd[1]));
        access(s, m, en.clone(), tag::STACK, stk(ctx.clone(), sp.clone() - k(6)), word(m, &self.old), small_word(en.clone(), T::zero()), t4(clk.clone(), 0), &self.acc);
        s.lookup(-en.clone(), copy_tuple(clk.clone(), T::zero(), n.clone(), n.clone(), T::zero(), c.clone(), off.clone(), ctx.clone(), ro.clone()));
        s.lookup(en.clone(), copy_tuple(clk.clone(), n.clone(), n.clone(), n, T::zero(), c.clone(), off.clone(), ctx.clone(), ro));
        s.lookup(-en.clone(), state_tuple(ctx, code, pc + en.clone(), sp - en.clone() * k(5), clk + en, c, off, len, nfe));
    }
}

// ───────────────────────── copies ─────────────────────────

/// One copied byte of a COPY chain.
#[derive(Clone)]
pub struct CopyRow {
    pub en: usize,
    pub id: usize,
    pub i: usize,
    pub n: usize,
    pub nin: usize,
    pub kind: usize,
    pub sreg: usize,
    pub soff: usize,
    pub dreg: usize,
    pub doff: usize,
    pub b: usize,
    pub ob: usize,
    pub z: usize,
    pub dz: [usize; 2],
    pub asrc: Acc,
    pub adst: Acc,
    pub nc: usize,
}
impl CopyRow {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let [en, id, i, n, nin, kind, sreg, soff, dreg, doff, b, ob, z] = a.n();
        let dz = a.n::<2>();
        let (asrc, adst) = (Acc::new(&mut a), Acc::new(&mut a));
        CopyRow { en, id, i, n, nin, kind, sreg, soff, dreg, doff, b, ob, z, dz, asrc, adst, nc: a.0 }
    }
}
impl Family for CopyRow {
    fn name(&self) -> String {
        "copy".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let g = |i: usize| m[i].clone();
        let (en, id, i, n, nin, kind, sreg, soff, dreg, doff, b, ob, z) =
            (g(self.en), g(self.id), g(self.i), g(self.n), g(self.nin), g(self.kind), g(self.sreg), g(self.soff), g(self.dreg), g(self.doff), g(self.b), g(self.ob), g(self.z));
        s.constrain(en.clone() * (en.clone() - T::one()));
        s.constrain(kind.clone() * (kind.clone() - en.clone()));
        s.constrain(z.clone() * (z.clone() - en.clone()));
        s.constrain(z.clone() * kind.clone());
        // z = [i >= nin]
        let dz = (en.clone() - z.clone()) * (nin.clone() - i.clone() - T::one()) + z.clone() * (i.clone() - nin.clone());
        nn32(s, m, en.clone(), dz, self.dz);
        s.constrain(z.clone() * b.clone());
        s.lookup(en.clone(), copy_tuple(id.clone(), i.clone(), n.clone(), nin.clone(), kind.clone(), sreg.clone(), soff.clone(), dreg.clone(), doff.clone()));
        s.lookup(-en.clone(), copy_tuple(id.clone(), i.clone() + en.clone(), n, nin, kind.clone(), sreg.clone(), soff.clone(), dreg.clone(), doff.clone()));
        let mem = en.clone() - kind.clone() - z;
        access(s, m, mem, tag::MEM, vec![sreg.clone(), soff.clone() + i.clone()], vec![b.clone()], vec![b.clone()], id.clone() * k(4) + k(2), &self.asrc);
        s.lookup(kind, vec![k(tag::CODEBYTE as i64), sreg, soff + i.clone(), b.clone()]);
        access(s, m, en, tag::MEM, vec![dreg, doff + i], vec![ob], vec![b], id * k(4) + k(3), &self.adst);
    }
}

/// CALLDATACOPY 0x37 / CODECOPY 0x39 / RETURNDATACOPY 0x3e / MCOPY 0x5e: pops destOff, srcOff, len.
/// All reads of a copy happen at t = 4·clk+2 and all writes at 4·clk+3, so an overlapping
/// MCOPY behaves as if through a temporary buffer (EIP-5656).
#[derive(Clone)]
pub struct CopyOp {
    pub st: StateCols,
    pub fl: [usize; 4], // cd, code, rd, mcopy
    pub ins: [W; 3],
    pub accs: [Acc; 3],
    pub fr: FrameCols,
    pub sreg: usize,
    pub soff: usize,
    pub lim: usize,
    pub nin: usize,
    pub fu: usize,
    pub pp: usize,
    pub ze: usize,
    pub dd: [usize; 2],
    pub nc: usize,
}
impl CopyOp {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let fl = a.n::<4>();
        let ins = std::array::from_fn(|_| wcols(&mut a));
        let accs = std::array::from_fn(|_| Acc::new(&mut a));
        let fr = FrameCols::new(&mut a);
        let [sreg, soff, lim, nin, fu, pp, ze] = a.n();
        let dd = a.n::<2>();
        CopyOp { st, fl, ins, accs, fr, sreg, soff, lim, nin, fu, pp, ze, dd, nc: a.0 }
    }
}
impl Family for CopyOp {
    fn name(&self) -> String {
        "copyop".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let [en, ctx, code, _pc, sp, clk, rdc, rdo, rdl] = c.get(m);
        let (fcd, fco, frd, fmc) = (col(m, self.fl[0]), col(m, self.fl[1]), col(m, self.fl[2]), col(m, self.fl[3]));
        for x in [&fcd, &fco, &frd, &fmc] {
            s.constrain(x.clone() * (x.clone() - T::one()));
        }
        s.constrain(fcd.clone() + fco.clone() + frd.clone() + fmc.clone() - en.clone());
        code_lookup(s, m, c, fcd.clone() * k(0x37) + fco.clone() * k(0x39) + frd.clone() * k(0x3e) + fmc.clone() * k(0x5e), vec![]);
        for i in 0..3 {
            let v = word(m, &self.ins[i]);
            access(s, m, en.clone(), tag::STACK, stk(ctx.clone(), sp.clone() - k(1 + i as i64)), v.clone(), v, t4(clk.clone(), 0), &self.accs[i]);
        }
        let dst = small(s, m, &self.ins[0], en.clone());
        let so = small(s, m, &self.ins[1], en.clone());
        let len = small(s, m, &self.ins[2], en.clone());
        self.fr.lookup(s, m, c);
        let (preg, cdo, cdl) = (col(m, self.fr.preg), col(m, self.fr.cdo), col(m, self.fr.cdl));
        let (sreg, soff, lim) = (col(m, self.sreg), col(m, self.soff), col(m, self.lim));
        s.constrain(sreg.clone() - fcd.clone() * preg - frd.clone() * rdc - fco.clone() * code - fmc.clone() * ctx.clone());
        s.constrain(soff.clone() - fcd.clone() * (cdo + so.clone()) - frd.clone() * (rdo + so.clone()) - (fco.clone() + fmc.clone()) * so.clone());
        // code / mcopy: no source bound (code table / memory layout bound them): lim := so + len
        s.constrain(lim.clone() - fcd.clone() * cdl - frd * rdl - (fco.clone() + fmc) * (so.clone() + len.clone()));
        // fu: whole source inside (srcOff + len <= lim); calldata only: pp: partially inside
        // (srcOff + nin = lim), ze: entirely outside (srcOff >= lim, nin = 0); bytes >= nin are 0.
        let (nin, fu, pp, ze) = (col(m, self.nin), col(m, self.fu), col(m, self.pp), col(m, self.ze));
        for x in [&fu, &pp, &ze] {
            s.constrain(x.clone() * (x.clone() - T::one()));
        }
        s.constrain(fu.clone() + pp.clone() + ze.clone() - en.clone());
        s.constrain(pp.clone() * (T::one() - fcd.clone()));
        s.constrain(ze.clone() * (T::one() - fcd));
        s.constrain(fu.clone() * (nin.clone() - len.clone()));
        s.constrain(ze.clone() * nin.clone());
        s.constrain(pp * (so.clone() + nin.clone() - lim.clone()));
        let x = fu * (lim.clone() - so.clone() - len.clone()) + ze * (so - lim);
        nn32(s, m, en.clone(), x, self.dd);
        s.lookup(-en.clone(), copy_tuple(clk.clone(), T::zero(), len.clone(), nin.clone(), fco.clone(), sreg.clone(), soff.clone(), ctx.clone(), dst.clone()));
        s.lookup(en, copy_tuple(clk, len.clone(), len, nin, fco, sreg, soff, ctx, dst));
        step(s, m, c, col(m, c.pc) + k(1), -3);
    }
}

/// CALLDATALOAD 0x35 with EVM zero-fill: in_j = [i + j < cd_len] (monotone flags); bytes
/// outside are 0 and not read. Bound: full ⇒ cd_len − i − 32 ≥ 0; otherwise
/// i + Σ in_j − cd_len ≥ 0, and = 0 when partially inside.
#[derive(Clone)]
pub struct CdLoad {
    pub st: StateCols,
    pub i: W,
    pub acc: Acc,
    pub fr: FrameCols,
    pub b: [usize; 32],
    pub inb: [usize; 32],
    pub ab: [Acc; 32],
    pub dd: [usize; 2],
    pub nc: usize,
}
impl CdLoad {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let i = wcols(&mut a);
        let acc = Acc::new(&mut a);
        let fr = FrameCols::new(&mut a);
        let b = a.n::<32>();
        let inb = a.n::<32>();
        let ab = std::array::from_fn(|_| Acc::new(&mut a));
        let dd = a.n::<2>();
        CdLoad { st, i, acc, fr, b, inb, ab, dd, nc: a.0 }
    }
}
impl Family for CdLoad {
    fn name(&self) -> String {
        "cdload".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let [en, ctx, _code, _pc, sp, clk, _, _, _] = c.get(m);
        code_lookup(s, m, c, k(0x35), vec![]);
        let b: Vec<T> = self.b.iter().map(|&x| m[x].clone()).collect();
        let iw = word(m, &self.i);
        access(s, m, en.clone(), tag::STACK, stk(ctx, sp - k(1)), iw, word_from_bytes(&b), t4(clk.clone(), 0), &self.acc);
        let i = small(s, m, &self.i, en.clone());
        self.fr.lookup(s, m, c);
        let (preg, cdo, cdl) = (col(m, self.fr.preg), col(m, self.fr.cdo), col(m, self.fr.cdl));
        let inb: Vec<T> = self.inb.iter().map(|&x| m[x].clone()).collect();
        for j in 0..32 {
            s.constrain(inb[j].clone() * (inb[j].clone() - T::one()));
            if j + 1 < 32 {
                let d = inb[j].clone() - inb[j + 1].clone();
                s.constrain(d.clone() * (d - T::one()));
            }
            s.constrain((en.clone() - inb[j].clone()) * b[j].clone());
        }
        let (full, part) = (inb[31].clone(), inb[0].clone() - inb[31].clone());
        let cnt = sum(inb.clone());
        let dd = full.clone() * (cdl.clone() - i.clone() - k(32)) + (en.clone() - full) * (i.clone() + cnt.clone() - cdl.clone());
        let ddc = m[self.dd[0]].clone() + m[self.dd[1]].clone() * k(65536);
        s.constrain(dd - ddc);
        rc16(s, en.clone(), m[self.dd[0]].clone());
        rc16(s, en.clone(), m[self.dd[1]].clone());
        s.constrain(part * (i.clone() + cnt - cdl));
        for j in 0..32 {
            access(s, m, inb[j].clone(), tag::MEM, vec![preg.clone(), cdo.clone() + i.clone() + k(j as i64)], vec![b[j].clone()], vec![b[j].clone()], t4(clk.clone(), 1), &self.ab[j]);
        }
        step(s, m, c, col(m, c.pc) + k(1), 0);
    }
}

// ───────────────────────── environment ─────────────────────────

#[derive(Clone, Debug, Default)]
pub struct EnvPub {
    pub timestamp: [u32; 16],
    pub chainid: [u32; 16],
    pub gasprice: [u32; 16],
    /// M16: the reference block's state root (STATEROOT 0x0e, state verifier only)
    pub root: [u32; 16],
    /// M16: code id of the state verifier (the only code that may run 0x0e / 0x0c / 0x0d)
    pub state_code: u32,
}
pub const ENV_OPS: [u32; 9] = [0x34, 0x3a, 0x42, 0x46, 0x36, 0x3d, 0x5a, 0x0e, 0x30];
/// storage id of virtual accounts (precompiles, the deriver, the state verifier): never attested
pub const VSID: u32 = 1 << 20;

/// CALLVALUE (0), GASPRICE / TIMESTAMP / CHAINID / STATEROOT (public constants), CALLDATASIZE
/// (frame), RETURNDATASIZE (state), GAS (prover value < 2^30; see VM_AIR.md "gas"). GAS must be
/// immediately followed by STATICCALL or DELEGATECALL (looked up in the code table), which
/// consumes the value as its ignored gas argument — so execution cannot depend on it.
/// Constants are pinned limb by limb; the variable values are < 2^30 (two RC16 lookups), so
/// their two low limbs are unique (M16 fix: a 2-limb value was only fixed mod p before, e.g. a
/// pushed CHAINID 1 could be claimed as 2^31 = 1 + p).
/// ADDRESS (0x30, M17): the address of the account the frame runs as — through a DELEGATECALL
/// chain, the account whose storage it uses: the ACCT(addr, code, size, sid) tuple of the frame's
/// storage id (code / size are that account's own, free columns here). The sid must be < 2^16,
/// i.e. an attested account (anchored runs: SIDOWN gives each attested sid one ACCT tuple) or a
/// public account row (public runs: sid = its index) — never a virtual account (they share VSID).
#[derive(Clone)]
pub struct Env {
    pub p: EnvPub,
    pub st: StateCols,
    pub fl: [usize; 9],
    pub v: W,
    pub old: W,
    pub acc: Acc,
    pub fr: FrameCols,
    pub x: usize,
    /// ADDRESS: the frame account's code id and code size (its ACCT tuple)
    pub acid: usize,
    pub asize: usize,
    pub nc: usize,
}
impl Env {
    pub fn new(p: EnvPub) -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let fl = a.n::<9>();
        let (v, old) = (wcols(&mut a), wcols(&mut a));
        let acc = Acc::new(&mut a);
        let fr = FrameCols::new(&mut a);
        let [x, acid, asize] = a.n();
        Env { p, st, fl, v, old, acc, fr, x, acid, asize, nc: a.0 }
    }
}
impl Family for Env {
    fn name(&self) -> String {
        "env".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let [en, ctx, code, _pc, sp, clk, _, _, rdl] = c.get(m);
        let fl: Vec<T> = self.fl.iter().map(|&i| col(m, i)).collect();
        for x in &fl {
            s.constrain(x.clone() * (x.clone() - T::one()));
        }
        s.constrain(sum(fl.clone()) - en.clone());
        let op = sum(fl.iter().zip(ENV_OPS).map(|(f, o)| f.clone() * k(o as i64)));
        // GAS (fl[6]) must sit where the public code table marks it gas-safe (imm = 1): see
        // `wit::gas_safe` — its value can only reach the gas argument of a STATICCALL/DELEGATECALL.
        code_lookup(s, m, c, op, vec![fl[6].clone()]);
        // STATEROOT only inside the state verifier's code
        let sc = s.param("state_code", f(self.p.state_code as u64));
        s.constrain(fl[7].clone() * (code - sc));
        let v = word(m, &self.v);
        access(s, m, en.clone(), tag::STACK, stk(ctx, sp), word(m, &self.old), v.clone(), t4(clk, 0), &self.acc);
        self.fr.lookup(s, m, c);
        let consts = [&self.p.gasprice, &self.p.timestamp, &self.p.chainid, &self.p.root];
        let names = ["env_gasprice", "env_timestamp", "env_chainid", "env_root"];
        let pv: Vec<Vec<T>> = (0..4).map(|q| (0..16).map(|j| s.param(&format!("{}_{j}", names[q]), f(consts[q][j] as u64))).collect()).collect();
        let cf = [fl[1].clone(), fl[2].clone(), fl[3].clone(), fl[7].clone()];
        let (fcds, frds, fgas) = (fl[4].clone(), fl[5].clone(), fl[6].clone());
        let fvar = fcds.clone() + frds.clone() + fgas;
        let faddr = fl[8].clone();
        for j in 0..16 {
            let e = sum((0..4).map(|q| cf[q].clone() * pv[q][j].clone()));
            if j >= 10 {
                s.constrain(v[j].clone() - e);
            } else if j >= 2 {
                s.constrain((T::one() - faddr.clone()) * (v[j].clone() - e));
            } else {
                s.constrain((en.clone() - fvar.clone() - faddr.clone()) * (v[j].clone() - e));
            }
        }
        // ADDRESS: limbs 0..9 from the ACCT tuple of the frame's storage id (limbs 10..15 = 0 above)
        let fsid = col(m, self.fr.sid);
        let mut t = vec![k(tag::ACCT as i64)];
        t.extend(v[..10].iter().cloned());
        t.extend([col(m, self.acid), col(m, self.asize), fsid.clone()]);
        s.lookup(faddr.clone(), t);
        rc16(s, faddr, fsid);
        let x = col(m, self.x);
        s.constrain(x.clone() * (fcds.clone() + frds.clone()) - fcds * col(m, self.fr.cdl) - frds * rdl);
        s.constrain(fvar.clone() * (v[0].clone() + v[1].clone() * k(65536) - x));
        rc16(s, fvar.clone(), v[0].clone());
        rc16(s, fvar, v[1].clone() * k(4));
        step(s, m, c, col(m, c.pc) + k(1), 1);
    }
}

/// SLOAD 0x54 against STORE(sid, key, value) of the frame's storage id; EXTCODESIZE 0x3b against
/// ACCT(addr, code, size, sid). The tuples come from the public tables (public statements) or
/// from the state verifier's attestations (M16, block-anchored statements: `attest.rs`).
#[derive(Clone)]
pub struct Sload {
    pub ext: bool,
    pub st: StateCols,
    pub key: W,
    pub val: W,
    pub acc: Acc,
    pub fr: FrameCols,
    pub code2: usize,
    pub sid2: usize,
    pub nc: usize,
}
impl Sload {
    pub fn new(ext: bool) -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let (key, val) = (wcols(&mut a), wcols(&mut a));
        let acc = Acc::new(&mut a);
        let fr = FrameCols::new(&mut a);
        let [code2, sid2] = a.n();
        Sload { ext, st, key, val, acc, fr, code2, sid2, nc: a.0 }
    }
}
impl Family for Sload {
    fn name(&self) -> String {
        if self.ext { "extcodesize".into() } else { "sload".into() }
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let [en, ctx, _code, _pc, sp, clk, _, _, _] = c.get(m);
        code_lookup(s, m, c, k(if self.ext { 0x3b } else { 0x54 }), vec![]);
        let (key, val) = (word(m, &self.key), word(m, &self.val));
        access(s, m, en.clone(), tag::STACK, stk(ctx, sp - k(1)), key.clone(), val.clone(), t4(clk, 0), &self.acc);
        if self.ext {
            for j in 10..16 {
                s.constrain(key[j].clone());
            }
            let size = small(s, m, &self.val, en.clone());
            let mut at = vec![k(tag::ACCT as i64)];
            at.extend(key[..10].iter().cloned());
            at.extend([col(m, self.code2), size, col(m, self.sid2)]);
            s.lookup(en.clone(), at);
        } else {
            self.fr.lookup(s, m, c);
            let mut t = vec![k(tag::STORE as i64), col(m, self.fr.sid)];
            t.extend(key);
            t.extend(val);
            s.lookup(en.clone(), t);
        }
        step(s, m, c, col(m, c.pc) + k(1), 0);
    }
}

// KECCAK256: src/vm/keccak.rs (M15 AIR components; the M7 virtual-code call path is gone).
