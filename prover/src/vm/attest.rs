//! M16: the state verifier's attestation opcodes (`virtual/state.yul`). Only the canonical
//! state-verifier code may execute them (`code = state_code`, a statement parameter), and that
//! code executes them only after checking a Merkle-Patricia proof against the public state root
//! (STATEROOT). They turn verified facts into the bus tuples the derive's SLOAD / EXTCODESIZE /
//! CALL rows consume:
//!
//! * ATTEST_ACCT 0x0c pops (addr, codeHash, storageRoot, codeId, sid):
//!   - CODEHASH(codeId, codeHash, size) from the public code-hash table binds the account's
//!     on-chain code hash to a public code id (and its size);
//!   - SIDOWN(sid) from the public table `sids`, whose multiplicities are 0 / 1, so each storage
//!     id belongs to at most one attested account (no two accounts can share storage);
//!   - provides ACCT(addr, codeId, size, sid) and SROOT(sid, storageRoot), each as often as used;
//!   - addr ≥ 2^16: virtual accounts (precompiles, the deriver) live below and are public rows.
//! * ATTEST_STORE 0x0d pops (sid, storageRoot, key, value): consumes SROOT(sid, storageRoot) —
//!   the storage root of THE account owning sid — and provides STORE(sid, key, value).
//! A padding row (en = 0) provides nothing (its multiplicities are forced to 0).
use super::fam::*;
use super::*;

/// ATTEST_ACCT 0x0c
#[derive(Clone)]
pub struct AcctOk {
    pub sc: u32,
    pub st: StateCols,
    /// addr, codeHash, storageRoot, codeId, sid (stack order, top first)
    pub ins: [W; 5],
    pub accs: [Acc; 5],
    pub size: usize,
    /// ACCT / SROOT multiplicities (number of uses)
    pub m: usize,
    pub m2: usize,
    /// inverse of the sum of address limbs 1..9 (addr ≥ 2^16)
    pub ainv: usize,
    pub nc: usize,
}
impl AcctOk {
    pub fn new(sc: u32) -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let ins = std::array::from_fn(|_| wcols(&mut a));
        let accs = std::array::from_fn(|_| Acc::new(&mut a));
        let [size, m, m2, ainv] = a.n();
        AcctOk { sc, st, ins, accs, size, m, m2, ainv, nc: a.0 }
    }
}
impl Family for AcctOk {
    fn name(&self) -> String {
        "acctok".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let [en, ctx, code, _pc, sp, clk, _, _, _] = c.get(m);
        code_lookup(s, m, c, k(0x0c), vec![]);
        let sc = s.param("state_code", f(self.sc as u64));
        s.constrain(en.clone() * (code - sc));
        let w: Vec<Vec<T>> = (0..5).map(|i| word(m, &self.ins[i])).collect();
        for i in 0..5 {
            access(s, m, en.clone(), tag::STACK, stk(ctx.clone(), sp.clone() - k(1 + i as i64)), w[i].clone(), w[i].clone(), t4(clk.clone(), 0), &self.accs[i]);
        }
        let (addr, chash, sroot, cid, sid) = (&w[0], &w[1], &w[2], &w[3], &w[4]);
        for j in 10..16 {
            s.constrain(addr[j].clone());
        }
        for j in 2..16 {
            s.constrain(cid[j].clone());
        }
        for j in 1..16 {
            s.constrain(sid[j].clone());
        }
        // addr ≥ 2^16
        s.constrain(sum(addr[1..10].iter().cloned()) * col(m, self.ainv) - en.clone());
        let (mm, m2) = (col(m, self.m), col(m, self.m2));
        s.constrain((T::one() - en.clone()) * mm.clone());
        s.constrain((T::one() - en.clone()) * m2.clone());
        let cidv = cid[0].clone() + cid[1].clone() * k(65536);
        let size = col(m, self.size);
        let mut t = vec![k(tag::CODEHASH as i64), cidv.clone()];
        t.extend(chash.iter().cloned());
        t.push(size.clone());
        s.lookup(en.clone(), t);
        s.lookup(en.clone(), vec![k(tag::SIDOWN as i64), sid[0].clone()]);
        let mut t = vec![k(tag::ACCT as i64)];
        t.extend(addr[..10].iter().cloned());
        t.extend([cidv, size, sid[0].clone()]);
        s.lookup(-mm, t);
        let mut t = vec![k(tag::SROOT as i64), sid[0].clone()];
        t.extend(sroot.iter().cloned());
        s.lookup(-m2, t);
        step(s, m, c, col(m, c.pc) + k(1), -5);
    }
}

/// ATTEST_STORE 0x0d
#[derive(Clone)]
pub struct StorOk {
    pub sc: u32,
    pub st: StateCols,
    /// sid, storageRoot, key, value (stack order, top first)
    pub ins: [W; 4],
    pub accs: [Acc; 4],
    /// STORE multiplicity (number of SLOADs of the slot)
    pub m: usize,
    pub nc: usize,
}
impl StorOk {
    pub fn new(sc: u32) -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let ins = std::array::from_fn(|_| wcols(&mut a));
        let accs = std::array::from_fn(|_| Acc::new(&mut a));
        let [m] = a.n();
        StorOk { sc, st, ins, accs, m, nc: a.0 }
    }
}
impl Family for StorOk {
    fn name(&self) -> String {
        "storok".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let [en, ctx, code, _pc, sp, clk, _, _, _] = c.get(m);
        code_lookup(s, m, c, k(0x0d), vec![]);
        let sc = s.param("state_code", f(self.sc as u64));
        s.constrain(en.clone() * (code - sc));
        let w: Vec<Vec<T>> = (0..4).map(|i| word(m, &self.ins[i])).collect();
        for i in 0..4 {
            access(s, m, en.clone(), tag::STACK, stk(ctx.clone(), sp.clone() - k(1 + i as i64)), w[i].clone(), w[i].clone(), t4(clk.clone(), 0), &self.accs[i]);
        }
        let (sid, sroot, key, val) = (&w[0], &w[1], &w[2], &w[3]);
        for j in 1..16 {
            s.constrain(sid[j].clone());
        }
        let mm = col(m, self.m);
        s.constrain((T::one() - en.clone()) * mm.clone());
        let mut t = vec![k(tag::SROOT as i64), sid[0].clone()];
        t.extend(sroot.iter().cloned());
        s.lookup(en.clone(), t);
        let mut t = vec![k(tag::STORE as i64), sid[0].clone()];
        t.extend(key.iter().cloned());
        t.extend(val.iter().cloned());
        s.lookup(-mm, t);
        step(s, m, c, col(m, c.pc) + k(1), -4);
    }
}
