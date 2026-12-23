//! Witness generation: an interpreter of the AIR's execution model that emits one row per
//! instruction (and per chip use) into the families of `fam.rs`.
use super::fam::*;
use super::fam6::*;
use super::*;
use crate::exec::Word;
use std::collections::HashMap;

pub fn limbs(w: Word) -> [u32; 16] {
    let l = w.as_limbs(); // 4 x u64, little endian
    std::array::from_fn(|j| ((l[j / 4] >> (16 * (j % 4))) & 0xffff) as u32)
}
pub fn be_bytes(w: Word) -> [u8; 32] {
    w.to_be_bytes::<32>()
}
pub fn from_be(b: &[u8]) -> Word {
    let mut x = [0u8; 32];
    x[32 - b.len()..].copy_from_slice(b);
    Word::from_be_bytes(x)
}

/// All families of the VM, one instance each.
#[derive(Clone)]
pub struct Fams {
    pub push: Push,
    pub dup: Dup,
    pub swap: Swap,
    pub nop: Nop,
    pub jump: Jump,
    pub jumpi: Jumpi,
    pub alu1: Alu,
    pub alu2: Alu,
    pub alu3: Alu,
    pub memw: MemW,
    pub ret: Return,
    pub entry: Entry,
    pub output: Output,
    pub stack_t: MemTable,
    pub mem_t: MemTable,
    pub code_t: Table,
    pub rc16_t: Table,
    pub rb2_t: Table,
    pub and8_t: Table,
    pub addsub: AddSub,
    pub cmp: Cmp,
    pub bit: Bit,
    pub arith: Arith,
    pub shl: Shift,
    pub shr: Shift,
    pub call: Call,
    pub resume: Resume,
    pub copy: CopyRow,
    pub copyop: CopyOp,
    pub cdload: CdLoad,
    pub env: Env,
    pub sload: Sload,
    pub extcs: Sload,
    pub khash: super::keccak::KHash,
    pub kin: super::keccak::KIn,
    pub kabs: super::keccak::KAbs,
    pub kround: super::keccak::KRound,
    pub acct_t: Table,
    pub store_t: Table,
    pub codebyte_t: Table,
    pub acctok: super::attest::AcctOk,
    pub storok: super::attest::StorOk,
    pub codehash_t: Table,
    pub sids_t: Table,
    pub krc_t: Table,
}
impl Fams {
    pub fn new(e: EntryPub, env: EnvPub) -> Self {
        let sc = env.state_code;
        Fams {
            push: Push::new(),
            dup: Dup::new(),
            swap: Swap::new(),
            nop: Nop::new(),
            jump: Jump::new(),
            jumpi: Jumpi::new(),
            alu1: Alu::new(1),
            alu2: Alu::new(2),
            alu3: Alu::new(3),
            memw: MemW::new(),
            ret: Return::new(),
            entry: Entry::new(e),
            output: Output::new(),
            stack_t: MemTable::new(tag::STACK, 16),
            mem_t: MemTable::new(tag::MEM, 1),
            code_t: Table::new(tag::CODE, "code", 19, true),
            rc16_t: Table::new(tag::RC16, "rc16", 1, false),
            rb2_t: Table::new(tag::RB2, "rb2", 2, false),
            and8_t: Table::new(tag::AND8, "and8", 3, false),
            addsub: AddSub::new(),
            cmp: Cmp::new(),
            bit: Bit::new(),
            arith: Arith::new(),
            shl: Shift::new(true),
            shr: Shift::new(false),
            call: Call::new(),
            resume: Resume::new(),
            copy: CopyRow::new(),
            copyop: CopyOp::new(),
            cdload: CdLoad::new(),
            khash: super::keccak::KHash::new(),
            kin: super::keccak::KIn::new(),
            kabs: super::keccak::KAbs::new(),
            kround: super::keccak::KRound::new(),
            env: Env::new(env),
            sload: Sload::new(false),
            extcs: Sload::new(true),
            acct_t: Table::new(tag::ACCT, "acct", 13, true),
            store_t: Table::new(tag::STORE, "store", 33, true),
            codebyte_t: Table::new(tag::CODEBYTE, "codebyte", 3, true),
            acctok: super::attest::AcctOk::new(sc),
            storok: super::attest::StorOk::new(sc),
            codehash_t: Table::new(tag::CODEHASH, "codehash", 18, true),
            sids_t: Table { boolean: true, ..Table::new(tag::SIDOWN, "sids", 1, true) },
            krc_t: Table::new(tag::KRC, "krc", 8, true),
        }
    }
}

/// Rows of one family (row-major while building).
#[derive(Default, Clone)]
pub struct Rows {
    pub n_cols: usize,
    pub rows: Vec<Vec<F>>,
    /// clk of the interpreter step that emitted each row (non-decreasing; used to cut segments)
    pub clk: Vec<u32>,
}
impl Rows {
    fn new(n: usize) -> Self {
        Rows { n_cols: n, rows: vec![], clk: vec![] }
    }
}

pub struct Row(pub Vec<F>);
impl Row {
    fn set(&mut self, i: usize, v: u64) {
        self.0[i] = f(v);
    }
    fn setf(&mut self, i: usize, v: F) {
        self.0[i] = v;
    }
    fn word(&mut self, w: &W, v: Word) {
        let l = limbs(v);
        for j in 0..16 {
            self.0[w[j]] = f(l[j] as u64);
        }
    }
}

/// Public input of a run (everything the verifier needs besides the proof).
#[derive(Clone, Debug)]
pub struct PubIn {
    pub codes: Vec<Vec<u8>>,
    pub entry: EntryPub,
    pub output: Vec<u8>,
    /// accounts: (address, code id or NOCODE, code size, storage id)
    pub acct: Vec<([u8; 20], u32, u32, u32)>,
    /// storage reads: (storage id, key, value) — public until the MPT milestone
    pub store: Vec<(u32, Word, Word)>,
    pub env: EnvPub,
    /// (ctx, number of stack slots)
    pub stack_layout: Vec<(u32, u32)>,
    /// PROOF2 statements (M12): every public table is padded to its fixed capacity
    /// (`prove::TABLE_CAPS`), so the preprocessed trace has the same shape for every proof.
    pub fixed_tables: bool,
    /// (region, size) ; region `entry.cd_region` is initialised with the PRIVATE calldata
    /// (`Wit::calldata`, committed in the memory table, never public: M12).
    pub mem_layout: Vec<(u32, u32)>,
}

pub struct Wit {
    pub f: Fams,
    pub rows: HashMap<String, Rows>,
    stack: FxHashMap<(u32, u32), (Word, u32)>,
    mem: FxHashMap<(u32, u32), (u8, u32)>,
    stack_max: FxHashMap<u32, u32>,
    mem_max: FxHashMap<u32, u32>,
    pub pubin: Option<PubIn>,
    /// The top frame's calldata: private witness (memory table column `cdv`), not public input.
    pub calldata: Vec<u8>,
    /// clk of the step being executed (tags emitted rows)
    pub cur: u32,
    /// profiling only: code id executing at each clk (u32::MAX = no step at that clk)
    pub code_at: Vec<u32>,
    /// accounts the execution called / queried (EXTCODESIZE): the read set of M16 anchoring
    pub touched: std::collections::BTreeSet<[u8; 20]>,
}

impl Wit {
    /// Frees what only the execution and `prove::build_traces` read — the rows, the stack /
    /// memory state, the per-clk code ids — once the traces are built: the inner prover reads
    /// `f`, `pubin` and `calldata` only (M21: ≈ 0.3–0.5 GB on the larger derives).
    pub fn release_execution_state(&mut self) {
        self.rows = HashMap::new();
        self.stack = Default::default();
        self.mem = Default::default();
        self.stack_max = Default::default();
        self.mem_max = Default::default();
        self.code_at = Vec::new();
    }
}

pub const CD_REGION: u32 = 1 << 30;

#[derive(Clone, Copy)]
struct St {
    /// next free frame id (M14: frames are numbered in call order)
    nf: u32,
    ctx: u32,
    code: u32,
    pc: u32,
    sp: u32,
    clk: u32,
    rdc: u32,
    rdo: u32,
    rdl: u32,
}

impl Wit {
    /// A witness carrying only a public input (statement helpers, `p2::canonical`).
    pub fn empty_with(p: PubIn) -> Self {
        let mut w = Wit::new(Fams::new(p.entry.clone(), p.env.clone()));
        w.pubin = Some(p);
        w
    }
    fn new(f: Fams) -> Self {
        Wit { f, rows: HashMap::new(), stack: FxHashMap::default(), mem: FxHashMap::default(), stack_max: FxHashMap::default(), mem_max: FxHashMap::default(), pubin: None, calldata: vec![], cur: 0, code_at: vec![], touched: Default::default() }
    }
    fn row<Fm: Family>(fam: &Fm) -> Row {
        Row(vec![F::zero(); fam.n_cols()])
    }
    fn push_row<Fm: Family>(&mut self, fam: &Fm, r: Row) {
        let e = self.rows.entry(fam.name()).or_insert_with(|| Rows::new(fam.n_cols()));
        e.rows.push(r.0);
        e.clk.push(self.cur);
    }
    fn set_state(r: &mut Row, c: &StateCols, s: &St) {
        r.set(c.en, 1);
        for (i, v) in [(c.ctx, s.ctx), (c.code, s.code), (c.pc, s.pc), (c.sp, s.sp), (c.clk, s.clk), (c.rdc, s.rdc), (c.rdo, s.rdo), (c.rdl, s.rdl), (c.nf, s.nf)] {
            r.set(i, v as u64);
        }
    }
    fn ts(r: &mut Row, a: &Acc, told: u32, t: u32) {
        assert!(t > told && t - told - 1 < (1 << 29), "timestamp gap");
        let d = t - told - 1;
        r.set(a.told, told as u64);
        r.set(a.dlo, (d & 0xffff) as u64);
        r.set(a.dhi, (d >> 16) as u64);
    }
    /// Stack access: returns the old value; writes `new` (None = read).
    fn sacc(&mut self, r: &mut Row, a: &Acc, ctx: u32, idx: u32, new: Option<Word>, t: u32) -> Word {
        let (old, told) = self.stack.get(&(ctx, idx)).copied().unwrap_or((Word::ZERO, 0));
        Self::ts(r, a, told, t);
        self.stack.insert((ctx, idx), (new.unwrap_or(old), t));
        let e = self.stack_max.entry(ctx).or_insert(0);
        *e = (*e).max(idx + 1);
        old
    }
    fn macc(&mut self, r: &mut Row, a: &Acc, region: u32, addr: u32, new: Option<u8>, t: u32) -> u8 {
        let (old, told) = self.mem.get(&(region, addr)).copied().unwrap_or((0, 0));
        Self::ts(r, a, told, t);
        self.mem.insert((region, addr), (new.unwrap_or(old), t));
        let e = self.mem_max.entry(region).or_insert(0);
        *e = (*e).max(addr + 1);
        old
    }
    fn peek(&self, ctx: u32, idx: u32) -> Word {
        self.stack.get(&(ctx, idx)).map(|x| x.0).unwrap_or(Word::ZERO)
    }

    /// KECCAK256 of memory[off .. off + size) of frame `ctx` at clk `clk` (M15): emits the
    /// `kin` (memory reads at t = 4·clk + 1), `kabs` and `kround` rows; returns the final state.
    fn keccak_rows(&mut self, clk: u32, ctx: u32, off: u32, size: u32) -> [u64; 25] {
        use super::keccak::*;
        let (ki, ka, kr) = (self.f.kin.clone(), self.f.kabs.clone(), self.f.kround.clone());
        let msg: Vec<u8> = (0..size).map(|i| self.mem.get(&(ctx, off + i)).map(|x| x.0).unwrap_or(0)).collect();
        let nb = n_blocks(size as usize);
        let mut st = [0u64; 25];
        for j in 0..nb {
            let last = j == nb - 1;
            let l = &*ka.0;
            let mut ra = Self::row(&ka);
            for (i, v) in [(l.en, 1), (l.clk, clk), (l.j, j as u32), (l.first, (j == 0) as u32)] {
                ra.set(i, v as u64);
            }
            for q in 0..100 {
                ra.set(l.s[q], (st[q / 4] >> (16 * (q % 4))) & 0xffff);
            }
            for ln in 0..17 {
                let mut r = Self::row(&ki);
                let g0 = (RATE * j + 8 * ln) as u32;
                for (i, v) in [(ki.en, 1), (ki.clk, clk), (ki.ctx, ctx), (ki.off, off), (ki.size, size), (ki.j, j as u32), (ki.ln, ln as u32)] {
                    r.set(i, v as u64);
                }
                let mut lane = 0u64;
                for i in 0..8 {
                    let g = g0 + i as u32;
                    if g < size {
                        r.set(ki.d[i], 1);
                        let b = self.macc(&mut r, &ki.acc[i], ctx, off + g, None, 4 * clk + 1);
                        assert_eq!(b, msg[g as usize]);
                        r.set(ki.b[i], b as u64);
                    }
                    let mut mb = msg_byte(&msg, g as usize);
                    if last && ln == 16 && i == 7 {
                        mb |= 0x80;
                    }
                    let sb = (st[ln] >> (8 * i)) as u8;
                    r.set(ki.sb[i], sb as u64);
                    r.set(ki.x[i], (sb & mb) as u64);
                    lane |= (mb as u64) << (8 * i);
                }
                for q in 0..4 {
                    r.set(ki.s4[q], (st[ln] >> (16 * q)) & 0xffff);
                }
                let z0 = size == g0;
                r.set(ki.z0, z0 as u64);
                r.set(ki.ne, (g0 >= size && !z0) as u64);
                r.set(ki.f16, (ln == 16) as u64);
                r.set(ki.p80, (ln == 16 && last) as u64);
                if ln == 16 {
                    assert_eq!(g0 + 8 <= size, !last, "lane 16 is full iff the block is not the last");
                }
                self.push_row(&ki, r);
                st[ln] ^= lane;
                for q in 0..4 {
                    ra.set(l.xl[4 * ln + q], (st[ln] >> (16 * q)) & 0xffff);
                }
            }
            self.push_row(&ka, ra);
            for rr in 0..24 {
                let v = round(st, rr);
                let l = &*kr.0;
                let mut r = Self::row(&kr);
                for (i, x) in [(l.en, 1), (l.clk, clk), (l.blk, j as u32), (l.r, rr as u32)] {
                    r.set(i, x as u64);
                }
                for q in 0..100 {
                    r.set(l.a[q], (v.a[q / 4] >> (16 * (q % 4))) & 0xffff);
                    r.set(l.out[q], (v.out[q / 4] >> (16 * (q % 4))) & 0xffff);
                }
                for x in 0..5 {
                    for z in 0..64 {
                        r.set(l.c[64 * x + z], (v.c[x] >> z) & 1);
                        r.set(l.cp[64 * x + z], (v.cp[x] >> z) & 1);
                    }
                }
                for ln in 0..25 {
                    for z in 0..64 {
                        r.set(l.ap[64 * ln + z], (v.ap[ln] >> z) & 1);
                    }
                }
                for (jj, &z) in RC_POS.iter().enumerate() {
                    r.set(l.ib[jj], (v.chi[0] >> z) & 1);
                    r.set(l.rc[jj], (KRC[rr] >> z) & 1);
                }
                self.push_row(&kr, r);
                st = v.out;
            }
        }
        st
    }

    // ───────────── chip rows ─────────────
    fn chip_addsub(&mut self, sub: bool, a: Word, b: Word) -> Word {
        let ch = self.f.addsub.clone();
        let mut r = Self::row(&ch);
        let res = if sub { a.wrapping_sub(b) } else { a.wrapping_add(b) };
        r.set(ch.en, 1);
        r.set(ch.sub, sub as u64);
        r.word(&ch.a, a);
        r.word(&ch.b, b);
        r.word(&ch.r, res);
        let (x, y) = if sub { (limbs(res), limbs(b)) } else { (limbs(a), limbs(b)) };
        let mut c = 0u32;
        for j in 0..16 {
            let s = x[j] + y[j] + c;
            c = s >> 16;
            r.set(ch.c[j], c as u64);
        }
        self.push_row(&ch, r);
        res
    }
    fn chip_cmp(&mut self, op: u8, a: Word, b: Word) -> Word {
        let ch = self.f.cmp.clone();
        let mut r = Self::row(&ch);
        let i = CMP_OPS.iter().position(|&o| o == op as u32).unwrap();
        r.set(ch.fl[i], 1);
        r.word(&ch.a, a);
        r.word(&ch.b, b);
        let (la, lb) = (limbs(a), limbs(b));
        let (sa, sb) = (la[15] >> 15, lb[15] >> 15);
        r.set(ch.sa, sa as u64);
        r.set(ch.sb, sb as u64);
        r.set(ch.ra, (la[15] & 0x7fff) as u64);
        r.set(ch.rb, (lb[15] & 0x7fff) as u64);
        let (mut x, mut y) = if op == 0x11 { (la, lb) } else { (la, lb) };
        if op == 0x11 {
            std::mem::swap(&mut x, &mut y);
        }
        if op == 0x12 {
            x[15] ^= 0x8000;
            y[15] ^= 0x8000;
        }
        let mut bw = 0i64;
        let mut dsum = 0u64;
        for j in 0..16 {
            let v = x[j] as i64 - y[j] as i64 - bw;
            bw = (v < 0) as i64;
            let d = (v + 65536 * bw) as u32;
            r.set(ch.d[j], d as u64);
            r.set(ch.bw[j], bw as u64);
            dsum += d as u64;
        }
        let z = (dsum == 0) as u64;
        r.set(ch.z, z);
        r.setf(ch.inv, if dsum == 0 { F::zero() } else { f(dsum).inverse() });
        let res = match op {
            0x10..=0x12 => bw as u64,
            _ => z,
        };
        r.set(ch.res, res);
        self.push_row(&ch, r);
        Word::from(res)
    }
    fn chip_bit(&mut self, op: u8, a: Word, b: Word) -> Word {
        let ch = self.f.bit.clone();
        let mut r = Self::row(&ch);
        let i = [0x16u8, 0x17, 0x19, 0x18].iter().position(|&o| o == op).unwrap();
        r.set(ch.fl[i], 1);
        let (ab, bb) = (be_bytes(a), be_bytes(b));
        for i in 0..32 {
            r.set(ch.ab[i], ab[i] as u64);
            r.set(ch.bb[i], bb[i] as u64);
            r.set(ch.cb[i], (ab[i] & bb[i]) as u64);
        }
        let res = match op {
            0x16 => a & b,
            0x17 => a | b,
            0x18 => a ^ b,
            _ => !a,
        };
        r.word(&ch.r, res);
        self.push_row(&ch, r);
        res
    }
    fn chip_shift(&mut self, left: bool, a: Word, b: Word) -> Word {
        let ch = if left { self.f.shl.clone() } else { self.f.shr.clone() };
        let mut row = Self::row(&ch);
        row.set(ch.en, 1);
        let al = limbs(a);
        let (a0, a1) = (al[0] & 0xff, al[0] >> 8);
        row.set(ch.a0, a0 as u64);
        row.set(ch.a1, a1 as u64);
        for j in 1..16 {
            row.set(ch.al[j - 1], al[j] as u64);
        }
        let hsum: i64 = a1 as i64 + al[1..].iter().map(|&x| x as i64).sum::<i64>();
        let big = hsum != 0;
        row.set(ch.big, big as u64);
        row.setf(ch.binv, if hsum == 0 { F::zero() } else { f(hsum as u64).inverse() });
        let (q, rr) = ((a0 / 8) as usize, (a0 % 8) as usize);
        let mult: u64 = if big {
            0
        } else {
            row.set(ch.qf[q], 1);
            row.set(ch.rf[rr], 1);
            if left { 1 << rr } else { 1 << (8 - rr) }
        };
        let bl = limbs(b);
        let mut hin = 0u64;
        let mut wb = [0u8; 33];
        for j in 0..16 {
            row.set(ch.b[j], bl[j] as u64);
            let v = bl[j] as u64 * mult + hin;
            let u = v & 0xffff;
            let h = v >> 16;
            assert!(h < 256);
            row.set(ch.ul[j], u & 0xff);
            row.set(ch.uh[j], u >> 8);
            row.set(ch.hi[j], h);
            wb[2 * j] = (u & 0xff) as u8;
            wb[2 * j + 1] = (u >> 8) as u8;
            hin = h;
        }
        wb[32] = if left { 0 } else { hin as u8 };
        let res = if big {
            Word::ZERO
        } else if left {
            b << (8 * q + rr)
        } else {
            b >> (8 * q + rr)
        };
        // cross-check the byte formula used by the AIR
        let byte = |i: isize| -> u32 { if (0..=32).contains(&i) { wb[i as usize] as u32 } else { 0 } };
        let rl = limbs(res);
        for j in 0..16 {
            let (lo, hi) = if left { (2 * j as isize - q as isize, 2 * j as isize + 1 - q as isize) } else { (2 * j as isize + q as isize + 1, 2 * j as isize + q as isize + 2) };
            let v = if big { 0 } else { byte(lo) + 256 * byte(hi) };
            assert_eq!(v, rl[j], "shift byte formula");
            row.set(ch.r[j], rl[j] as u64);
        }
        self.push_row(&ch, row);
        res
    }
    fn chip_arith(&mut self, kd: AK, a: Word, b: Word, c: Word) -> Word {
        use ruint::aliases::U512;
        let ch = self.f.arith.clone();
        let mut row = Self::row(&ch);
        row.set(ch.en, 1);
        row.set(ch.sel[kd.idx()], 1);
        let le = |w: Word| -> Vec<i64> { w.to_le_bytes::<32>().iter().map(|&x| x as i64).collect() };
        let le512 = |w: U512, n: usize| -> Vec<i64> { w.to_le_bytes::<64>()[..n].iter().map(|&x| x as i64).collect() };
        let w512 = |w: Word| -> U512 { U512::from_limbs_slice(w.as_limbs()) };
        let lo256 = |w: U512| -> Word { Word::from_limbs_slice(&w.as_limbs()[..4]) };
        let hi256 = |w: U512| -> Word { Word::from_limbs_slice(&w.as_limbs()[4..]) };
        let set_bytes = |row: &mut Row, cols: &[usize], v: &[i64]| {
            for (i, &c) in cols.iter().enumerate().take(v.len()) {
                row.set(c, v[i] as u64);
            }
        };
        let (ab, bb) = (le(a), le(b));
        set_bytes(&mut row, &ch.a, &ab);
        set_bytes(&mut row, &ch.b, &bb);
        let np = ARITH_NPOS;
        let mut coef = vec![0i64; np + 64];
        let conv = |coef: &mut Vec<i64>, x: &[i64], y: &[i64], sg: i64| {
            for i in 0..x.len() {
                for j in 0..y.len() {
                    coef[i + j] += sg * x[i] * y[j];
                }
            }
        };
        let addv = |coef: &mut Vec<i64>, x: &[i64], sg: i64, sh: usize| {
            for i in 0..x.len() {
                coef[i + sh] += sg * x[i];
            }
        };
        let inv_of = |x: i64| if x == 0 { F::zero() } else { f(x as u64).inverse() };
        let res: Word;
        if kd.modular() {
            let y = if kd.arity() == 3 { c } else { b };
            let z = y.is_zero();
            row.set(ch.z, z as u64);
            row.setf(ch.inv, inv_of(le(y).iter().sum()));
            let yp = y + Word::from(z as u64);
            if kd.arity() == 3 {
                set_bytes(&mut row, &ch.n, &le(c));
            }
            let mut ypb = le(y);
            ypb[0] += z as i64;
            let num = match kd {
                AK::Div | AK::Mod => w512(a),
                AK::AddMod => w512(a) + w512(b),
                _ => w512(a) * w512(b),
            };
            let (q, r) = (num / w512(yp), num % w512(yp));
            let (qb, rb) = (le512(q, kd.qlen()), le(lo256(r)));
            set_bytes(&mut row, &ch.q, &qb);
            set_bytes(&mut row, &ch.r, &rb);
            match kd {
                AK::Div | AK::Mod => {
                    conv(&mut coef, &qb, &ypb, 1);
                    addv(&mut coef, &rb, 1, 0);
                    addv(&mut coef, &ab, -1, 0);
                }
                AK::AddMod => {
                    addv(&mut coef, &ab, 1, 0);
                    addv(&mut coef, &bb, 1, 0);
                    conv(&mut coef, &qb, &ypb, -1);
                    addv(&mut coef, &rb, -1, 0);
                }
                _ => {
                    conv(&mut coef, &ab, &bb, 1);
                    conv(&mut coef, &qb, &ypb, -1);
                    addv(&mut coef, &rb, -1, 0);
                }
            }
            // lt witness: r + d + 1 = y'
            let r = lo256(r);
            let d = lo256(w512(yp) - w512(r) - U512::from(1u64));
            row.word(&ch.d, d);
            let (xl, dl) = (limbs(r), limbs(d));
            let mut cc = 1u32;
            for j in 0..16 {
                let s = xl[j] + dl[j] + cc;
                cc = s >> 16;
                row.set(ch.lc[j], cc as u64);
            }
            assert_eq!(cc, 0, "r < y'");
            res = if kd == AK::Div {
                if z { Word::ZERO } else { lo256(q) }
            } else {
                r
            };
        } else {
            // MUL: a·b = r + 2^256·Q (Q in the q columns)
            let p = w512(a) * w512(b);
            let (rb, hb) = (le(lo256(p)), le(hi256(p)));
            set_bytes(&mut row, &ch.r, &rb);
            set_bytes(&mut row, &ch.q, &hb);
            conv(&mut coef, &ab, &bb, 1);
            addv(&mut coef, &rb, -1, 0);
            addv(&mut coef, &hb, -1, 32);
            res = lo256(p);
        }
        row.word(&ch.res, res);
        // carries over pairs of positions
        let mut cin = 0i64;
        let ng = np.div_ceil(2);
        assert!(coef[np..].iter().all(|&x| x == 0), "{kd:?}: identity longer than npos");
        for g in 0..ng {
            let mut v = coef[2 * g] + cin;
            if 2 * g + 1 < np {
                v += 256 * coef[2 * g + 1];
            }
            assert!(v % 65536 == 0, "{kd:?}: identity fails at group {g}");
            let co = v / 65536;
            if g + 1 < ng {
                assert!((-(1 << 14)..(1 << 14)).contains(&co), "carry range");
                row.setf(ch.c[g], f((co + (1 << 15)) as u64) - f(1 << 15));
            } else {
                assert_eq!(co, 0, "{kd:?}: top carry");
            }
            cin = co;
        }
        self.push_row(&ch, row);
        res
    }
    fn chip(&mut self, op: u8, a: Word, b: Word, _c: Word) -> Word {
        match op {
            0x01 => self.chip_addsub(false, a, b),
            0x03 => self.chip_addsub(true, a, b),
            0x10 | 0x11 | 0x12 | 0x14 | 0x15 => self.chip_cmp(op, a, b),
            0x16 | 0x17 | 0x18 | 0x19 => self.chip_bit(op, a, b),
            0x02 => self.chip_arith(AK::Mul, a, b, _c),
            0x04 => self.chip_arith(AK::Div, a, b, _c),
            0x06 => self.chip_arith(AK::Mod, a, b, _c),
            0x08 => self.chip_arith(AK::AddMod, a, b, _c),
            0x09 => self.chip_arith(AK::MulMod, a, b, _c),
            0x1b => self.chip_shift(true, a, b),
            0x1c => self.chip_shift(false, a, b),
            _ => panic!("no chip for op {op:#x}"),
        }
    }
}

pub fn arity(op: u8) -> Option<usize> {
    Some(match op {
        0x15 | 0x19 => 1,
        0x01 | 0x02 | 0x03 | 0x04 | 0x06 | 0x10 | 0x11 | 0x12 | 0x14 | 0x16 | 0x17 | 0x18 | 0x1b | 0x1c => 2,
        0x08 | 0x09 => 3,
        _ => return None,
    })
}

/// Code table rows: (pc, op, imm) for every instruction start + implicit STOP at the end.
/// Public static analysis of a GAS instruction at `pc`: follow the straight-line code after it
/// (only PUSHn / DUPn / SWAPn / POP) tracking the depth of the GAS value; it is safe iff the
/// value is never copied or popped and is the top of the stack (the gas argument) when a
/// STATICCALL / DELEGATECALL executes. Gas is not metered and these calls ignore their gas
/// argument in the AIR, so a safe GAS value cannot influence the proven output.
pub fn gas_safe(code: &[u8], pc: usize) -> bool {
    let mut d = 0usize;
    let mut p = pc + 1;
    for _ in 0..64 {
        let Some(&op) = code.get(p) else { return false };
        match op {
            0xfa | 0xf4 => return d == 0,
            0x5f..=0x7f => {
                d += 1;
                p += (op - 0x5f) as usize;
            }
            0x80..=0x8f => {
                if d == (op - 0x80) as usize {
                    return false;
                }
                d += 1;
            }
            0x90..=0x9f => {
                let n = (op - 0x8f) as usize;
                if d == 0 {
                    d = n
                } else if d == n {
                    d = 0
                }
            }
            0x50 => {
                if d == 0 {
                    return false;
                }
                d -= 1;
            }
            _ => return false,
        }
        p += 1;
    }
    false
}

pub fn code_rows(code: &[u8]) -> Vec<(u32, u8, Word)> {
    let mut v = vec![];
    let mut pc = 0;
    while pc < code.len() {
        let op = code[pc];
        let n = if (0x60..=0x7f).contains(&op) { (op - 0x5f) as usize } else { 0 };
        let mut imm = vec![0u8; n];
        for i in 0..n {
            imm[i] = code.get(pc + 1 + i).copied().unwrap_or(0);
        }
        let imm = if op == 0x5a { Word::from(gas_safe(code, pc) as u64) } else { from_be(&imm) };
        v.push((pc as u32, op, imm));
        pc += 1 + n;
    }
    v.push((code.len() as u32, 0, Word::ZERO));
    v
}

#[derive(Debug)]
pub enum WitErr {
    Unsupported(u8, u32),
    StackUnderflow,
    BadJump,
    Other(&'static str),
}

/// Run `codes[0]` as the top frame with `calldata`; returns the witness (rows + public input).
/// An account of the execution world.
#[derive(Clone, Debug, Default)]
pub struct WAcct {
    pub addr: [u8; 20],
    pub code: Vec<u8>,
    pub storage: HashMap<Word, Word>,
}
/// Everything the top call executes against.
#[derive(Clone, Debug, Default)]
pub struct World {
    pub accounts: Vec<WAcct>,
    pub timestamp: Word,
    pub chainid: Word,
    pub gasprice: Word,
    /// M16 block-anchored run: the top account is the state verifier (`virtual/state.yul`), its
    /// calldata carries the Merkle-Patricia proofs, the called pool and the derive calldata. Only
    /// virtual accounts (address < 2^16: precompiles, the verifier) are public ACCT rows; every other account
    /// and every storage slot the execution reads must have been attested by the verifier
    /// against `root`. None: public tables (the read set, M6).
    pub anchor: Option<Anchor>,
}
#[derive(Clone, Debug)]
pub struct Anchor {
    /// the reference block's state root
    pub root: [u8; 32],
}
/// Virtual account (address < 2^16): public, never attested.
pub fn is_virtual(a: &[u8; 20]) -> bool {
    a[..18].iter().all(|&x| x == 0)
}

/// Run `codes[0]` as the top frame with `calldata` (single-contract helper).
pub fn run(codes: Vec<Vec<u8>>, calldata: Vec<u8>, max_steps: usize) -> Result<Wit, WitErr> {
    let accounts = codes
        .into_iter()
        .enumerate()
        .map(|(i, code)| {
            let mut addr = [0u8; 20];
            addr[0] = 0xc0;
            addr[18..].copy_from_slice(&(i as u16).to_be_bytes());
            WAcct { addr, code, storage: HashMap::new() }
        })
        .collect();
    run_world(&World { accounts, chainid: Word::from(1), timestamp: Word::from(1), gasprice: Word::ZERO, anchor: None }, 0, calldata, max_steps)
}

fn w_addr(w: Word) -> [u8; 20] {
    let b = be_bytes(w);
    b[12..].try_into().unwrap()
}

/// Value of the GAS opcode in the witness (gas is not metered, VM_AIR.md "gas").
pub const GAS_VALUE: u64 = 0xffff_fff;

/// Per-frame bookkeeping of the witness generator.
#[derive(Clone)]
struct Fr {
    s: St,
    sid: u32,
    preg: u32,
    cdo: u32,
    cdl: u32,
    ro: u32,
    rl: u32,
}

/// Run account `top` of `world` with `calldata`; returns the witness (rows + public input).
pub fn run_world(world: &World, top: usize, calldata: Vec<u8>, max_steps: usize) -> Result<Wit, WitErr> {
    // precompiles the VM supports run as public virtual code at their addresses
    let mut world = world.clone();
    for id in [1u8, 5] {
        let mut a = [0u8; 20];
        a[19] = id;
        if !world.accounts.iter().any(|x| x.addr == a) {
            world.accounts.push(WAcct { addr: a, code: vec![], storage: HashMap::new() });
        }
        let x = world.accounts.iter_mut().find(|x| x.addr == a).unwrap();
        x.code = super::virt::precompile_code(id).unwrap();
    }
    let world = &world;
    // code ids: accounts with code, in account order
    let anchored = world.anchor.is_some();
    let mut codes: Vec<Vec<u8>> = vec![];
    let mut acct: Vec<([u8; 20], u32, u32, u32)> = vec![];
    for (i, a) in world.accounts.iter().enumerate() {
        let cid = if a.code.is_empty() {
            NOCODE
        } else {
            codes.push(a.code.clone());
            (codes.len() - 1) as u32
        };
        // anchored: only virtual accounts are public rows; the rest appear when attested
        if !anchored || is_virtual(&a.addr) {
            acct.push((a.addr, cid, a.code.len() as u32, if anchored { VSID } else { i as u32 }));
        }
    }
    let n_pub_acct = acct.len();
    let jds: Vec<std::collections::HashSet<u32>> = codes.iter().map(|c| code_rows(c).iter().filter(|x| x.1 == 0x5b).map(|x| x.0).collect()).collect();
    let find = |acct: &Vec<([u8; 20], u32, u32, u32)>, a: [u8; 20]| acct.iter().position(|x| x.0 == a);
    let top_code = if world.accounts[top].code.is_empty() { NOCODE } else { codes.iter().position(|c| *c == world.accounts[top].code).unwrap() as u32 };
    if top_code == NOCODE {
        return Err(WitErr::Other("top account has no code"));
    }
    if anchored && !is_virtual(&world.accounts[top].addr) {
        return Err(WitErr::Other("anchored runs start at the (virtual) state verifier"));
    }
    let top_sid = if anchored { VSID } else { top as u32 };
    let c32 = |w: Word| -> [u32; 16] { limbs(w) };
    let root = world.anchor.as_ref().map(|a| a.root).unwrap_or([0u8; 32]);
    let state_code = if anchored { top_code } else { NOCODE };
    let env = EnvPub { timestamp: c32(world.timestamp), chainid: c32(world.chainid), gasprice: c32(world.gasprice), root: c32(from_be(&root)), state_code };
    let entry0 = EntryPub { code: top_code, sid: top_sid, cd_region: CD_REGION, cd_len: calldata.len() as u32, out_words: 0 };
    let mut w = Wit::new(Fams::new(entry0.clone(), env.clone()));
    for (i, b) in calldata.iter().enumerate() {
        w.mem.insert((CD_REGION, i as u32), (*b, 0));
    }
    if !calldata.is_empty() {
        w.mem_max.insert(CD_REGION, calldata.len() as u32);
    }
    // public storage table (public runs: the read set) / attested storage (anchored runs)
    let mut store: std::collections::BTreeMap<(u32, Word), Word> = Default::default();
    // M16 attestations: sid -> (address, storage root); uses of each attested tuple; the rows
    let mut sid_info: HashMap<u32, ([u8; 20], Word)> = HashMap::new();
    let mut acct_uses: HashMap<[u8; 20], u64> = HashMap::new();
    let mut store_uses: HashMap<(u32, Word), u64> = HashMap::new();
    let mut sroot_uses: HashMap<u32, u64> = HashMap::new();
    let mut acctok_rows: Vec<(usize, [u8; 20], u32)> = vec![];
    let mut storok_rows: Vec<(usize, u32, Word)> = vec![];
    let world_slot = |a: &[u8; 20], key: Word| -> Word {
        world.accounts.iter().find(|x| x.addr == *a).and_then(|x| x.storage.get(&key).copied()).unwrap_or(Word::ZERO)
    };
    let mut frames: Vec<Fr> = vec![Fr {
        s: St { nf: 1, ctx: 0, code: top_code, pc: 0, sp: 0, clk: 1, rdc: 0, rdo: 0, rdl: 0 },
        sid: top_sid,
        preg: CD_REGION,
        cdo: 0,
        cdl: calldata.len() as u32,
        ro: 0,
        rl: 0,
    }];
    let out: (u32, Vec<u8>, u32, u32);
    let mut steps = 0;
    // offsets / lengths / jump targets: < 2^30 (the AIR's `small`, no aliasing mod p)
    let small = |x: Word| -> Result<u32, WitErr> {
        if x >= Word::from(1u64 << 30) {
            Err(WitErr::Other("offset/length >= 2^30"))
        } else {
            Ok(x.to::<u64>() as u32)
        }
    };
    loop {
        steps += 1;
        if steps > max_steps {
            return Err(WitErr::Other("max steps"));
        }
        let fi = frames.len() - 1;
        let s = frames[fi].s;
        let fr = frames[fi].clone();
        let code = &codes[s.code as usize];
        let jd = &jds[s.code as usize];
        let op = *code.get(s.pc as usize).unwrap_or(&0);
        let t0 = 4 * s.clk;
        w.cur = s.clk;
        if w.code_at.len() <= s.clk as usize {
            w.code_at.resize(s.clk as usize + 1, u32::MAX);
        }
        w.code_at[s.clk as usize] = s.code;
        let fm = w.f.clone();
        let mut ns = s; // next state (clk advanced below)
        let set_fr = |r: &mut Row, c: &FrameCols| {
            r.set(c.sid, fr.sid as u64);
            r.set(c.preg, fr.preg as u64);
            r.set(c.cdo, fr.cdo as u64);
            r.set(c.cdl, fr.cdl as u64);
        };
        match op {
            0x5f..=0x7f => {
                let n = (op - 0x5f) as u32;
                let imm = from_be(&(0..n).map(|i| *code.get((s.pc + 1 + i) as usize).unwrap_or(&0)).collect::<Vec<_>>());
                let c = &fm.push;
                let mut r = Wit::row(c);
                Wit::set_state(&mut r, &c.st, &s);
                r.set(c.n, n as u64);
                r.word(&c.imm, imm);
                let old = w.sacc(&mut r, &c.acc, s.ctx, s.sp, Some(imm), t0);
                r.word(&c.old, old);
                w.push_row(c, r);
                ns.pc += 1 + n;
                ns.sp += 1;
            }
            0x80..=0x8f => {
                let n = (op - 0x7f) as u32;
                if s.sp < n {
                    return Err(WitErr::StackUnderflow);
                }
                let c = &fm.dup;
                let mut r = Wit::row(c);
                Wit::set_state(&mut r, &c.st, &s);
                r.set(c.n, n as u64);
                let v = w.sacc(&mut r, &c.a1, s.ctx, s.sp - n, None, t0);
                r.word(&c.v, v);
                let old = w.sacc(&mut r, &c.a2, s.ctx, s.sp, Some(v), t0 + 1);
                r.word(&c.old, old);
                w.push_row(c, r);
                ns.pc += 1;
                ns.sp += 1;
            }
            0x90..=0x9f => {
                let n = (op - 0x8f) as u32;
                if s.sp < n + 1 {
                    return Err(WitErr::StackUnderflow);
                }
                let c = &fm.swap;
                let mut r = Wit::row(c);
                Wit::set_state(&mut r, &c.st, &s);
                r.set(c.n, n as u64);
                let (a, b) = (w.peek(s.ctx, s.sp - 1), w.peek(s.ctx, s.sp - 1 - n));
                w.sacc(&mut r, &c.a1, s.ctx, s.sp - 1, Some(b), t0);
                w.sacc(&mut r, &c.a2, s.ctx, s.sp - 1 - n, Some(a), t0);
                r.word(&c.a, a);
                r.word(&c.b, b);
                w.push_row(c, r);
                ns.pc += 1;
            }
            0x50 | 0x5b => {
                let c = &fm.nop;
                let mut r = Wit::row(c);
                Wit::set_state(&mut r, &c.st, &s);
                r.set(c.is_pop, (op == 0x50) as u64);
                w.push_row(c, r);
                ns.pc += 1;
                if op == 0x50 {
                    ns.sp -= 1;
                }
            }
            0x56 => {
                let c = &fm.jump;
                let mut r = Wit::row(c);
                Wit::set_state(&mut r, &c.st, &s);
                let d = w.sacc(&mut r, &c.acc, s.ctx, s.sp - 1, None, t0);
                r.word(&c.d, d);
                let dd = small(d)?;
                if !jd.contains(&dd) {
                    return Err(WitErr::BadJump);
                }
                w.push_row(c, r);
                ns.pc = dd;
                ns.sp -= 1;
            }
            0x57 => {
                let c = &fm.jumpi;
                let mut r = Wit::row(c);
                Wit::set_state(&mut r, &c.st, &s);
                let d = w.sacc(&mut r, &c.a1, s.ctx, s.sp - 1, None, t0);
                let cn = w.sacc(&mut r, &c.a2, s.ctx, s.sp - 2, None, t0);
                r.word(&c.d, d);
                r.word(&c.cnd, cn);
                let sm: u64 = limbs(cn).iter().map(|&x| x as u64).sum();
                let fl = (sm != 0) as u64;
                r.set(c.fl, fl);
                r.setf(c.inv, if sm == 0 { F::zero() } else { f(sm).inverse() });
                let npc = if fl == 1 {
                    let dd = small(d)?;
                    if !jd.contains(&dd) {
                        return Err(WitErr::BadJump);
                    }
                    dd
                } else {
                    s.pc + 1
                };
                r.set(c.npc, npc as u64);
                w.push_row(c, r);
                ns.pc = npc;
                ns.sp -= 2;
            }
            0x51 | 0x52 => {
                let st = op == 0x52;
                let c = fm.memw.clone();
                let mut r = Wit::row(&c);
                Wit::set_state(&mut r, &c.st, &s);
                r.set(c.is_st, st as u64);
                let off = w.peek(s.ctx, s.sp - 1);
                r.word(&c.off, off);
                let base = small(off)?;
                if st {
                    w.sacc(&mut r, &c.a1, s.ctx, s.sp - 1, None, t0);
                    r.word(&c.x, off);
                    let v = w.sacc(&mut r, &c.a2, s.ctx, s.sp - 2, None, t0);
                    let vb = be_bytes(v);
                    for i in 0..32 {
                        let old = w.macc(&mut r, &c.ab[i], s.ctx, base + i as u32, Some(vb[i]), t0 + 1);
                        r.set(c.ob[i], old as u64);
                        r.set(c.nb[i], vb[i] as u64);
                    }
                    ns.sp -= 2;
                } else {
                    let mut bytes = [0u8; 32];
                    for i in 0..32 {
                        bytes[i] = w.macc(&mut r, &c.ab[i], s.ctx, base + i as u32, None, t0 + 1);
                        r.set(c.ob[i], bytes[i] as u64);
                        r.set(c.nb[i], bytes[i] as u64);
                    }
                    let v = from_be(&bytes);
                    r.word(&c.x, v);
                    w.sacc(&mut r, &c.a1, s.ctx, s.sp - 1, Some(v), t0);
                }
                w.push_row(&c, r);
                ns.pc += 1;
            }
            0xf3 => {
                let c = &fm.ret;
                let mut r = Wit::row(c);
                Wit::set_state(&mut r, &c.st, &s);
                let o = w.sacc(&mut r, &c.a1, s.ctx, s.sp - 1, None, t0);
                let l = w.sacc(&mut r, &c.a2, s.ctx, s.sp - 2, None, t0);
                r.word(&c.off, o);
                r.word(&c.len, l);
                w.push_row(c, r);
                let (o, l) = (small(o)?, small(l)?);
                if l > 0 {
                    // returned bytes must lie inside the frame's memory layout
                    let e = w.mem_max.entry(s.ctx).or_insert(0);
                    *e = (*e).max(o + l);
                }
                if fi == 0 {
                    let bytes = (0..l).map(|i| w.mem.get(&(s.ctx, o + i)).map(|x| x.0).unwrap_or(0)).collect();
                    out = (o, bytes, s.clk, s.nf);
                    break;
                }
                // resume the caller at clk + 1
                let callee = frames.pop().unwrap();
                let e_clk = s.clk;
                let clk = e_clk + 1;
                let caller = frames.last().unwrap().s;
                let n = callee.rl.min(l);
                let c = &fm.resume;
                let mut r = Wit::row(c);
                for (i, v) in [(c.en, 1), (c.c, s.ctx), (c.ctx, caller.ctx), (c.code, caller.code), (c.pc, caller.pc), (c.sp, caller.sp), (c.ro, callee.ro), (c.rl, callee.rl), (c.off, o), (c.len, l), (c.e, e_clk), (c.clk, clk), (c.fl, (callee.rl <= l) as u32), (c.n, n), (c.nfe, s.nf)] {
                    r.set(i, v as u64);
                }
                let dd = if callee.rl <= l { l - callee.rl } else { callee.rl - l - 1 };
                r.set(c.dd[0], (dd & 0xffff) as u64);
                r.set(c.dd[1], (dd >> 16) as u64);
                let old = w.sacc(&mut r, &c.acc, caller.ctx, caller.sp - 6, Some(Word::from(1u64)), 4 * clk);
                r.word(&c.old, old);
                w.push_row(c, r);
                w.copy(clk, n, n, 0, s.ctx, o, caller.ctx, callee.ro, &codes);
                let cf = frames.last_mut().unwrap();
                cf.s.pc += 1;
                cf.s.sp -= 5;
                cf.s.rdc = s.ctx;
                cf.s.rdo = o;
                cf.s.rdl = l;
                cf.s.clk = clk + 1;
                cf.s.nf = s.nf;
                continue;
            }
            0x20 => {
                let c = fm.khash.clone();
                let mut r = Wit::row(&c);
                Wit::set_state(&mut r, &c.st, &s);
                let ow = w.sacc(&mut r, &c.accs[0], s.ctx, s.sp - 1, None, t0);
                let lw = w.peek(s.ctx, s.sp - 2);
                r.word(&c.ins[0], ow);
                r.word(&c.ins[1], lw);
                let (o, l) = (small(ow)?, small(lw)?);
                if l > 0 {
                    let e = w.mem_max.entry(s.ctx).or_insert(0);
                    *e = (*e).max(o + l);
                }
                let st = w.keccak_rows(s.clk, s.ctx, o, l);
                let nb = super::keccak::n_blocks(l as usize) as u32;
                r.set(c.jl, (nb - 1) as u64);
                r.set(c.rl, (l - super::keccak::RATE as u32 * (nb - 1)) as u64);
                let mut h = [0u8; 32];
                for i in 0..32 {
                    h[i] = (st[i / 8] >> (8 * (i % 8))) as u8;
                    r.set(c.h[i], h[i] as u64);
                }
                for q in 0..100 {
                    r.set(c.sv[q], (st[q / 4] >> (16 * (q % 4))) & 0xffff);
                }
                w.sacc(&mut r, &c.accs[1], s.ctx, s.sp - 2, Some(from_be(&h)), t0);
                w.push_row(&c, r);
                ns.pc += 1;
                ns.sp -= 1;
            }
            0xfa | 0xf4 => {
                if s.sp < 6 {
                    return Err(WitErr::StackUnderflow);
                }
                let c = &fm.call;
                let mut r = Wit::row(c);
                Wit::set_state(&mut r, &c.st, &s);
                r.set(c.dl, (op == 0xf4) as u64);
                let mut v = [Word::ZERO; 6];
                for i in 0..6 {
                    v[i] = w.sacc(&mut r, &c.accs[i], s.ctx, s.sp - 1 - i as u32, None, t0);
                    r.word(&c.ins[i], v[i]);
                }
                if v[1] >> 160 != Word::ZERO {
                    return Err(WitErr::Other("dirty call address"));
                }
                let ai = find(&acct, w_addr(v[1])).ok_or(WitErr::Other("call to an unknown / unattested account"))?;
                let (ca, code2, size2, sid2) = acct[ai];
                if anchored && !is_virtual(&ca) {
                    *acct_uses.entry(ca).or_insert(0) += 1;
                }
                w.touched.insert(ca);
                if code2 == NOCODE {
                    return Err(WitErr::Other("call to an account without code"));
                }
                let nsid = if op == 0xf4 { fr.sid } else { sid2 };
                set_fr(&mut r, &c.fr);
                for (i, x) in [(c.code2, code2), (c.size2, size2), (c.sid2, sid2), (c.nsid, nsid)] {
                    r.set(i, x as u64);
                }
                w.push_row(c, r);
                let (ao, al, ro, rl) = (small(v[2])?, small(v[3])?, small(v[4])?, small(v[5])?);
                if al > 0 {
                    let e = w.mem_max.entry(s.ctx).or_insert(0);
                    *e = (*e).max(ao + al);
                }
                frames.push(Fr {
                    s: St { nf: s.nf + 1, ctx: s.nf, code: code2, pc: 0, sp: 0, clk: s.clk + 1, rdc: 0, rdo: 0, rdl: 0 },
                    sid: nsid,
                    preg: s.ctx,
                    cdo: ao,
                    cdl: al,
                    ro,
                    rl,
                });
                frames[fi].s.clk = s.clk; // caller is suspended; its state is restored at resume
                continue;
            }
            0x37 | 0x39 | 0x3e | 0x5e => {
                let c = &fm.copyop;
                let mut r = Wit::row(c);
                Wit::set_state(&mut r, &c.st, &s);
                let fl = match op {
                    0x37 => 0,
                    0x39 => 1,
                    0x3e => 2,
                    _ => 3,
                };
                r.set(c.fl[fl], 1);
                let mut v = [0u32; 3];
                for i in 0..3 {
                    let x = w.sacc(&mut r, &c.accs[i], s.ctx, s.sp - 1 - i as u32, None, t0);
                    r.word(&c.ins[i], x);
                    v[i] = small(x)?;
                }
                let (dst, so, len) = (v[0], v[1], v[2]);
                set_fr(&mut r, &c.fr);
                let (sreg, soff, lim) = match fl {
                    0 => (fr.preg, fr.cdo + so, fr.cdl),
                    1 => (s.code, so, 0),
                    2 => (s.rdc, s.rdo + so, s.rdl),
                    _ => (s.ctx, so, 0),
                };
                if fl == 2 && so as u64 + len as u64 > lim as u64 {
                    return Err(WitErr::Other("RETURNDATACOPY out of bounds (exceptional halt)"));
                }
                if fl == 1 && so as u64 + len as u64 > code.len() as u64 {
                    return Err(WitErr::Other("CODECOPY beyond code (zero-fill not supported)"));
                }
                let lim = if fl == 1 || fl == 3 { so + len } else { lim };
                let (nin, which, dd) = if so as u64 + len as u64 <= lim as u64 {
                    (len, c.fu, lim - so - len)
                } else if so < lim {
                    (lim - so, c.pp, 0)
                } else {
                    (0, c.ze, so - lim)
                };
                r.set(which, 1);
                r.set(c.nin, nin as u64);
                r.set(c.sreg, sreg as u64);
                r.set(c.soff, soff as u64);
                r.set(c.lim, lim as u64);
                r.set(c.dd[0], (dd & 0xffff) as u64);
                r.set(c.dd[1], (dd >> 16) as u64);
                w.push_row(c, r);
                w.copy(s.clk, len, nin, (fl == 1) as u32, sreg, soff, s.ctx, dst, &codes);
                ns.pc += 1;
                ns.sp -= 3;
            }
            0x35 => {
                let c = &fm.cdload;
                let mut r = Wit::row(c);
                Wit::set_state(&mut r, &c.st, &s);
                let iw = w.peek(s.ctx, s.sp - 1);
                r.word(&c.i, iw);
                let i = small(iw)?;
                set_fr(&mut r, &c.fr);
                let cnt = (fr.cdl as i64 - i as i64).clamp(0, 32) as u32;
                let dd = if cnt == 32 { fr.cdl - i - 32 } else { i + cnt - fr.cdl };
                r.set(c.dd[0], (dd & 0xffff) as u64);
                r.set(c.dd[1], (dd >> 16) as u64);
                let mut bytes = [0u8; 32];
                for j in 0..cnt as usize {
                    r.set(c.inb[j], 1);
                    bytes[j] = w.macc(&mut r, &c.ab[j], fr.preg, fr.cdo + i + j as u32, None, t0 + 1);
                    r.set(c.b[j], bytes[j] as u64);
                }
                w.sacc(&mut r, &c.acc, s.ctx, s.sp - 1, Some(from_be(&bytes)), t0);
                w.push_row(c, r);
                ns.pc += 1;
            }
            0x34 | 0x3a | 0x42 | 0x46 | 0x36 | 0x3d | 0x5a | 0x0e | 0x30 => {
                if op == 0x0e && (!anchored || s.code != state_code) {
                    return Err(WitErr::Unsupported(op, s.pc));
                }
                let c = &fm.env;
                let mut r = Wit::row(c);
                Wit::set_state(&mut r, &c.st, &s);
                let i = ENV_OPS.iter().position(|&o| o == op as u32).unwrap();
                r.set(c.fl[i], 1);
                let v = match op {
                    0x34 => Word::ZERO,
                    0x3a => world.gasprice,
                    0x42 => world.timestamp,
                    0x46 => world.chainid,
                    0x36 => Word::from(fr.cdl),
                    0x3d => Word::from(s.rdl),
                    0x0e => from_be(&root),
                    0x30 => {
                        // the account of the frame's storage id (attested / public; never virtual)
                        let ai = acct
                            .iter()
                            .position(|x| x.3 == fr.sid && fr.sid < (1 << 16))
                            .ok_or(WitErr::Other("ADDRESS in a frame without a (non-virtual) account"))?;
                        let (a, acid, asize, _) = acct[ai];
                        r.set(c.acid, acid as u64);
                        r.set(c.asize, asize as u64);
                        if anchored {
                            *acct_uses.entry(a).or_insert(0) += 1;
                        }
                        from_be(&a)
                    }
                    _ => Word::from(GAS_VALUE),
                };
                if matches!(op, 0x36 | 0x3d | 0x5a) {
                    if v >= Word::from(1u64 << 30) {
                        return Err(WitErr::Other("CALLDATASIZE / RETURNDATASIZE / GAS >= 2^30"));
                    }
                    let l = limbs(v);
                    r.set(c.x, l[0] as u64 + 65536 * l[1] as u64);
                }
                r.word(&c.v, v);
                if op == 0x5a && !gas_safe(code, s.pc as usize) {
                    return Err(WitErr::Other("GAS whose value may reach something other than a call's gas argument"));
                }
                set_fr(&mut r, &c.fr);
                let old = w.sacc(&mut r, &c.acc, s.ctx, s.sp, Some(v), t0);
                r.word(&c.old, old);
                w.push_row(c, r);
                ns.pc += 1;
                ns.sp += 1;
            }
            0x0c | 0x0d => {
                if !anchored || s.code != state_code {
                    return Err(WitErr::Unsupported(op, s.pc));
                }
                if op == 0x0c {
                    let c = fm.acctok.clone();
                    let mut r = Wit::row(&c);
                    Wit::set_state(&mut r, &c.st, &s);
                    let mut v = [Word::ZERO; 5];
                    for i in 0..5 {
                        v[i] = w.sacc(&mut r, &c.accs[i], s.ctx, s.sp - 1 - i as u32, None, t0);
                        r.word(&c.ins[i], v[i]);
                    }
                    let (aw, chash, sroot, cid, sid) = (v[0], v[1], v[2], v[3].to::<u64>() as u32, v[4].to::<u64>() as u32);
                    let a = w_addr(aw);
                    if is_virtual(&a) || sid >= super::prove::SID_CAP || sid_info.contains_key(&sid) {
                        return Err(WitErr::Other("attestation of a virtual address / bad or reused sid"));
                    }
                    let code_b: &[u8] = if cid == NOCODE { &[] } else { codes.get(cid as usize).ok_or(WitErr::Other("attested code id unknown"))? };
                    if from_be(&crate::exec::keccak(code_b)) != chash {
                        return Err(WitErr::Other("attested code hash is not the code id's"));
                    }
                    let wa = world.accounts.iter().find(|x| x.addr == a);
                    if wa.map(|x| x.code.as_slice()).unwrap_or(&[]) != code_b {
                        return Err(WitErr::Other("attested code differs from the world's"));
                    }
                    r.set(c.size, code_b.len() as u64);
                    let l = limbs(aw);
                    let sm: u64 = l[1..10].iter().map(|&x| x as u64).sum();
                    r.setf(c.ainv, f(sm).inverse());
                    acctok_rows.push((w.rows.get("acctok").map(|x| x.rows.len()).unwrap_or(0), a, sid));
                    w.push_row(&c, r);
                    acct.push((a, cid, code_b.len() as u32, sid));
                    sid_info.insert(sid, (a, sroot));
                    ns.sp -= 5;
                } else {
                    let c = fm.storok.clone();
                    let mut r = Wit::row(&c);
                    Wit::set_state(&mut r, &c.st, &s);
                    let mut v = [Word::ZERO; 4];
                    for i in 0..4 {
                        v[i] = w.sacc(&mut r, &c.accs[i], s.ctx, s.sp - 1 - i as u32, None, t0);
                        r.word(&c.ins[i], v[i]);
                    }
                    let (sid, sroot, key, val) = (v[0].to::<u64>() as u32, v[1], v[2], v[3]);
                    let (a, root_a) = *sid_info.get(&sid).ok_or(WitErr::Other("storage attestation for an unattested sid"))?;
                    if root_a != sroot || world_slot(&a, key) != val {
                        return Err(WitErr::Other("storage attestation differs from the world"));
                    }
                    storok_rows.push((w.rows.get("storok").map(|x| x.rows.len()).unwrap_or(0), sid, key));
                    w.push_row(&c, r);
                    store.insert((sid, key), val);
                    *sroot_uses.entry(sid).or_insert(0) += 1;
                    ns.sp -= 4;
                }
                ns.pc += 1;
            }
            0x54 | 0x3b => {
                let ext = op == 0x3b;
                let c = if ext { fm.extcs.clone() } else { fm.sload.clone() };
                let mut r = Wit::row(&c);
                Wit::set_state(&mut r, &c.st, &s);
                let key = w.peek(s.ctx, s.sp - 1);
                r.word(&c.key, key);
                set_fr(&mut r, &c.fr);
                let val = if ext {
                    if key >> 160 != Word::ZERO {
                        return Err(WitErr::Other("dirty EXTCODESIZE address"));
                    }
                    let a = w_addr(key);
                    let ai = match find(&acct, a) {
                        Some(ai) => ai,
                        None if anchored => return Err(WitErr::Other("EXTCODESIZE of an unattested account")),
                        None => {
                            acct.push((a, NOCODE, 0, acct.len() as u32));
                            acct.len() - 1
                        }
                    };
                    if anchored && !is_virtual(&a) {
                        *acct_uses.entry(a).or_insert(0) += 1;
                    }
                    w.touched.insert(a);
                    r.set(c.code2, acct[ai].1 as u64);
                    r.set(c.sid2, acct[ai].3 as u64);
                    Word::from(acct[ai].2)
                } else if anchored {
                    let v = *store.get(&(fr.sid, key)).ok_or(WitErr::Other("SLOAD of an unattested slot"))?;
                    *store_uses.entry((fr.sid, key)).or_insert(0) += 1;
                    v
                } else {
                    let v = world.accounts.get(fr.sid as usize).and_then(|a| a.storage.get(&key).copied()).unwrap_or(Word::ZERO);
                    store.insert((fr.sid, key), v);
                    v
                };
                r.word(&c.val, val);
                w.sacc(&mut r, &c.acc, s.ctx, s.sp - 1, Some(val), t0);
                w.push_row(&c, r);
                ns.pc += 1;
            }
            _ => {
                let n = arity(op).ok_or(WitErr::Unsupported(op, s.pc))?;
                if s.sp < n as u32 {
                    return Err(WitErr::StackUnderflow);
                }
                let c = match n {
                    1 => fm.alu1.clone(),
                    2 => fm.alu2.clone(),
                    _ => fm.alu3.clone(),
                };
                let mut r = Wit::row(&c);
                Wit::set_state(&mut r, &c.st, &s);
                r.set(c.op, op as u64);
                let ins: Vec<Word> = (0..n).map(|i| w.peek(s.ctx, s.sp - 1 - i as u32)).collect();
                let get = |i: usize| ins.get(i).copied().unwrap_or(Word::ZERO);
                let res = w.chip(op, get(0), get(1), get(2));
                for i in 0..n {
                    let new = if i == n - 1 { Some(res) } else { None };
                    w.sacc(&mut r, &c.accs[i], s.ctx, s.sp - 1 - i as u32, new, t0);
                    r.word(&c.ins[i], ins[i]);
                }
                r.word(&c.r, res);
                w.push_row(&c, r);
                ns.pc += 1;
                ns.sp = ns.sp + 1 - n as u32;
            }
        }
        ns.clk += 1;
        frames[fi].s = ns;
    }
    // Entry + output
    let (off, bytes, clk_end, nf_end) = out;
    if bytes.len() % 32 != 0 {
        return Err(WitErr::Other("output length must be a multiple of 32"));
    }
    let nw = (bytes.len() / 32) as u32;
    let entry_pub = EntryPub { out_words: nw, ..entry0 };
    w.f.entry = Entry::new(entry_pub.clone());
    let fm = w.f.clone();
    {
        let c = &fm.entry;
        let mut r = Wit::row(c);
        r.set(c.mf, 0); // patched by the prover (count of FRAME uses)
        r.set(c.off, off as u64);
        r.set(c.clk_end, clk_end as u64);
        r.set(c.nfe, nf_end as u64);
        w.push_row(c, r);
    }
    for kk in 0..nw {
        let c = &fm.output;
        let mut r = Wit::row(c);
        r.set(c.en, 1);
        r.set(c.kk, kk as u64);
        r.set(c.off, off as u64);
        r.set(c.ce, clk_end as u64);
        for i in 0..32 {
            let b = w.macc(&mut r, &c.ab[i], 0, off + 32 * kk + i as u32, None, 4 * (clk_end + 1));
            r.set(c.b[i], b as u64);
        }
        w.push_row(c, r);
    }
    let mut sl: Vec<(u32, u32)> = w.stack_max.iter().map(|(a, b)| (*a, *b)).collect();
    sl.sort();
    let mut ml: Vec<(u32, u32)> = w.mem_max.iter().map(|(a, b)| (*a, *b)).collect();
    ml.sort();
    // memory sizes rounded up to 32 bytes (public layout granularity)
    for x in ml.iter_mut() {
        x.1 = x.1.div_ceil(32) * 32;
    }
    // M16: multiplicities of the attested tuples (how often each was used)
    if anchored {
        let (ca, cs) = (w.f.acctok.clone(), w.f.storok.clone());
        if let Some(rows) = w.rows.get_mut("acctok") {
            for (ri, a, sid) in &acctok_rows {
                rows.rows[*ri][ca.m] = f(acct_uses.get(a).copied().unwrap_or(0));
                rows.rows[*ri][ca.m2] = f(sroot_uses.get(sid).copied().unwrap_or(0));
            }
        }
        if let Some(rows) = w.rows.get_mut("storok") {
            for (ri, sid, key) in &storok_rows {
                rows.rows[*ri][cs.m] = f(store_uses.get(&(*sid, *key)).copied().unwrap_or(0));
            }
        }
    }
    let store: Vec<(u32, Word, Word)> = if anchored { vec![] } else { store.into_iter().map(|((sid, k), v)| (sid, k, v)).collect() };
    let acct: Vec<([u8; 20], u32, u32, u32)> = if anchored { acct[..n_pub_acct].to_vec() } else { acct };
    w.calldata = calldata;
    w.pubin = Some(PubIn { codes, entry: entry_pub, output: bytes, acct, store, env, fixed_tables: false, stack_layout: sl, mem_layout: ml });
    Ok(w)
}

impl Wit {
    /// Emit the COPY chain rows of instruction `id` (kind 0: memory source, 1: code bytes).
    #[allow(clippy::too_many_arguments)]
    fn copy(&mut self, id: u32, n: u32, nin: u32, kind: u32, sreg: u32, soff: u32, dreg: u32, doff: u32, codes: &[Vec<u8>]) {
        let c = self.f.copy.clone();
        // all reads (t = 4 id + 2) before all writes (t = 4 id + 3)
        let mut rows = vec![];
        for i in 0..n {
            let mut r = Self::row(&c);
            for (col, v) in [(c.en, 1), (c.id, id), (c.i, i), (c.n, n), (c.nin, nin), (c.kind, kind), (c.sreg, sreg), (c.soff, soff), (c.dreg, dreg), (c.doff, doff)] {
                r.set(col, v as u64);
            }
            let z = i >= nin;
            let dz = if z { i - nin } else { nin - i - 1 };
            r.set(c.z, z as u64);
            r.set(c.dz[0], (dz & 0xffff) as u64);
            r.set(c.dz[1], (dz >> 16) as u64);
            let b = if z {
                0
            } else if kind == 0 {
                self.macc(&mut r, &c.asrc, sreg, soff + i, None, 4 * id + 2)
            } else {
                codes[sreg as usize][(soff + i) as usize]
            };
            r.set(c.b, b as u64);
            rows.push((r, b));
        }
        for (i, (mut r, b)) in rows.into_iter().enumerate() {
            let ob = self.macc(&mut r, &c.adst, dreg, doff + i as u32, Some(b), 4 * id + 3);
            r.set(c.ob, ob as u64);
            self.push_row(&c, r);
        }
    }
}


impl Wit {
    /// Final (value, t) of a stack slot / memory byte (for the init/final tables).
    pub fn stack_final(&self, ctx: u32, idx: u32) -> (Word, u32) {
        self.stack.get(&(ctx, idx)).copied().unwrap_or((Word::ZERO, 0))
    }
    pub fn mem_final(&self, region: u32, addr: u32) -> (u8, u32) {
        self.mem.get(&(region, addr)).copied().unwrap_or((0, 0))
    }
}

impl World {
    /// World of an executor witness (pre-state + block env); returns it and the index of `to`.
    pub fn from_exec(st: &crate::exec::State, env: &crate::exec::BlockEnv, to: [u8; 20]) -> (World, usize) {
        let mut addrs: Vec<[u8; 20]> = st.accounts.keys().copied().collect();
        addrs.sort();
        let accounts: Vec<WAcct> = addrs.iter().map(|a| {
            let ac = &st.accounts[a];
            WAcct { addr: *a, code: ac.code.clone(), storage: ac.storage.clone() }
        }).collect();
        let top = addrs.iter().position(|a| *a == to).expect("to not in state");
        (World { accounts, timestamp: env.timestamp, chainid: Word::from(env.chain_id), gasprice: env.gas_price, anchor: None }, top)
    }
}
