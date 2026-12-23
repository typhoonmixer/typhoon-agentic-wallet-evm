//! M15: KECCAK256 as AIR components (replaces the virtual keccak code of M7 / M11, which cost
//! ≈ 16K EVM steps ≈ 2.6M trace cells per call).
//!
//! * `khash` — the KECCAK256 instruction row: pops (offset, size), pushes the hash, and links
//!   the call (`KCALL(clk, ctx, off, size)`, provided once per `kin` row) to the final sponge
//!   state `KST(clk, jl, 24, S)` with `size = 136·jl + rl`, `rl ≤ 135`.
//! * `kabs` — absorbs block j: consumes the previous permutation's output `KST(clk, j−1, 24, S)`
//!   (zero state for j = 0), hands lanes 0..16 to the `kin` rows (`KSL(clk, j, L, lane, L==16)`),
//!   takes them back absorbed (`KXL(clk, j, L, lane ⊕ M_L)`), provides `KST(clk, j, 0, S ⊕ M)`.
//! * `kin` — lane L of block j: its 8 message bytes (memory reads at t = 4·clk + 1 where the byte
//!   is data, the 0x01 padding byte where the data ends, 0x80 on the last byte of the last
//!   block) XORed into the state lane with AND8 lookups.
//! * `kround` — one keccak-f round, bit-level (Plonky3's keccak AIR layout, degree ≤ 3):
//!   consumes `KST(clk, j, r, A)`, provides `KST(clk, j, r+1, A')`, round constant from the
//!   public table `KRC(r, 7 bits)`.
//!
//! Soundness of the chain: `KST` tuples carry (call clk, block, round), round rows only advance
//! r, the instruction row consumes exactly the last block's r = 24 state and provides KCALL
//! exactly 17·(jl+1) times, so the `kin` rows (each consuming one KCALL) are exactly lanes 0..16
//! of blocks 0..jl, each serving the `KSL` / `KXL` pair of the one absorb row of its block in
//! the one chain that ends at block jl.
use super::fam::*;
use super::*;
use std::sync::Arc;

/// Rotation offsets r[x][y] (ρ).
pub const KR: [[u32; 5]; 5] = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]];
/// Round constants (ι).
pub const KRC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];
/// The only bit positions a round constant can have set.
pub const RC_POS: [usize; 7] = [0, 1, 3, 7, 15, 31, 63];
pub const RATE: usize = 136;

/// Source of B[X][Y] (ρ then π: B[y][2x+3y] = rot(A'[x][y], r[x][y])): (lane x + 5y, r[x][y]).
pub fn b_src(xx: usize, yy: usize) -> (usize, u32) {
    let y = xx;
    let x = (3 * yy + xx) % 5;
    debug_assert_eq!((2 * x + 3 * y) % 5, yy);
    (x + 5 * y, KR[x][y])
}

/// One keccak-f round with the AIR's intermediate values (lanes indexed x + 5y).
pub struct RoundVals {
    pub a: [u64; 25],
    pub c: [u64; 5],
    pub cp: [u64; 5],
    pub ap: [u64; 25],
    pub chi: [u64; 25],
    pub out: [u64; 25],
}
pub fn round(a: [u64; 25], r: usize) -> RoundVals {
    let c: [u64; 5] = std::array::from_fn(|x| a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
    let d: [u64; 5] = std::array::from_fn(|x| c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1));
    let cp: [u64; 5] = std::array::from_fn(|x| c[x] ^ d[x]);
    let ap: [u64; 25] = std::array::from_fn(|i| a[i] ^ d[i % 5]);
    let b: [u64; 25] = std::array::from_fn(|i| {
        let (src, rot) = b_src(i % 5, i / 5);
        ap[src].rotate_left(rot)
    });
    let chi: [u64; 25] = std::array::from_fn(|i| {
        let (x, y) = (i % 5, i / 5);
        b[i] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y])
    });
    let mut out = chi;
    out[0] ^= KRC[r];
    RoundVals { a, c, cp, ap, chi, out }
}
pub fn keccak_f(mut s: [u64; 25]) -> [u64; 25] {
    for r in 0..24 {
        s = round(s, r).out;
    }
    s
}
/// Message byte g of the padded stream, without the final 0x80 (added by the absorb row).
pub fn msg_byte(msg: &[u8], g: usize) -> u8 {
    if g < msg.len() {
        msg[g]
    } else {
        (g == msg.len()) as u8
    }
}
/// Number of blocks of a message (pad10*1 always adds at least one byte).
pub fn n_blocks(len: usize) -> usize {
    len / RATE + 1
}
/// keccak256 by absorbing with the same block layout as the AIR (tests).
pub fn keccak256(msg: &[u8]) -> [u8; 32] {
    let mut s = [0u64; 25];
    let nb = n_blocks(msg.len());
    for j in 0..nb {
        for lane in 0..17 {
            let mut v = 0u64;
            for i in 0..8 {
                let p = 8 * lane + i;
                let mut b = msg_byte(msg, RATE * j + p) as u64;
                if j == nb - 1 && p == RATE - 1 {
                    b |= 0x80;
                }
                v |= b << (8 * i);
            }
            s[lane] ^= v;
        }
        s = keccak_f(s);
    }
    let mut h = [0u8; 32];
    for i in 0..32 {
        h[i] = (s[i / 8] >> (8 * (i % 8))) as u8;
    }
    h
}

fn xor2<T: Expr>(a: T, b: T) -> T {
    let ab = a.clone() * b.clone();
    a + b - ab * k(2)
}
fn xor3<T: Expr>(a: T, b: T, c: T) -> T {
    let u = xor2(a, b);
    let uc = u.clone() * c.clone();
    u + c - uc * k(2)
}

// ───────────────────────── kround ─────────────────────────

pub struct KRoundCols {
    pub en: usize,
    pub clk: usize,
    pub blk: usize,
    pub r: usize,
    /// input state, 16-bit limbs: a[4·lane + l]
    pub a: Vec<usize>,
    /// θ column parities C[x] bits: c[64x + z]
    pub c: Vec<usize>,
    /// C[x] ⊕ D[x] bits
    pub cp: Vec<usize>,
    /// A' = A ⊕ D bits: ap[64·lane + z]
    pub ap: Vec<usize>,
    /// output state (χ, then ι on lane 0), 16-bit limbs
    pub out: Vec<usize>,
    /// χ bits of lane 0 at the round-constant positions
    pub ib: [usize; 7],
    /// round-constant bits (from the KRC table)
    pub rc: [usize; 7],
    pub nc: usize,
}
#[derive(Clone)]
pub struct KRound(pub Arc<KRoundCols>);
impl KRound {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let [en, clk, blk, r] = a.n();
        let mut v = |n: usize| (0..n).map(|_| a.one()).collect::<Vec<_>>();
        let (aa, c, cp, ap, out) = (v(100), v(320), v(320), v(1600), v(100));
        let ib = a.n::<7>();
        let rc = a.n::<7>();
        KRound(Arc::new(KRoundCols { en, clk, blk, r, a: aa, c, cp, ap, out, ib, rc, nc: a.0 }))
    }
}
impl Default for KRound {
    fn default() -> Self {
        Self::new()
    }
}
impl Family for KRound {
    fn name(&self) -> String {
        "kround".into()
    }
    fn n_cols(&self) -> usize {
        self.0.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let l = &*self.0;
        let g = |i: usize| m[i].clone();
        let en = g(l.en);
        s.constrain(en.clone() * (en.clone() - T::one()));
        for &i in l.c.iter().chain(&l.cp).chain(&l.ap) {
            let v = g(i);
            s.constrain(v.clone() * (v - T::one()));
        }
        let c = |x: usize, z: usize| g(l.c[64 * x + z]);
        let cp = |x: usize, z: usize| g(l.cp[64 * x + z]);
        let ap = |lane: usize, z: usize| g(l.ap[64 * lane + z]);
        // C' = C ⊕ C[x−1] ⊕ rot(C[x+1], 1)
        for x in 0..5 {
            for z in 0..64 {
                s.constrain(cp(x, z) - xor3(c(x, z), c((x + 4) % 5, z), c((x + 1) % 5, (z + 63) % 64)));
            }
        }
        // A = A' ⊕ C ⊕ C' (so A' = A ⊕ D), limb by limb
        for lane in 0..25 {
            let x = lane % 5;
            for q in 0..4 {
                let mut acc = T::zero();
                for i in 0..16 {
                    let z = 16 * q + i;
                    acc = acc + xor3(ap(lane, z), c(x, z), cp(x, z)) * k(1 << i);
                }
                s.constrain(g(l.a[4 * lane + q]) - acc);
            }
        }
        // ⊕_y A'[x][y] = C' (forces C to be the real column parity of A)
        for x in 0..5 {
            for z in 0..64 {
                let d = (0..5).fold(T::zero(), |acc, y| acc + ap(x + 5 * y, z)) - cp(x, z);
                s.constrain(d.clone() * (d.clone() - k(2)) * (d - k(4)));
            }
        }
        // ρ, π (wiring), χ
        let bb = |xx: usize, yy: usize, z: usize| {
            let (lane, rot) = b_src(xx, yy);
            ap(lane, (z + 64 - rot as usize) % 64)
        };
        let chi = |xx: usize, yy: usize, z: usize| -> T {
            let (b0, b1, b2) = (bb(xx, yy, z), bb((xx + 1) % 5, yy, z), bb((xx + 2) % 5, yy, z));
            let t = (T::one() - b1) * b2;
            let bt = b0.clone() * t.clone();
            b0 + t - bt * k(2)
        };
        for lane in 1..25 {
            let (xx, yy) = (lane % 5, lane / 5);
            for q in 0..4 {
                let mut acc = T::zero();
                for i in 0..16 {
                    acc = acc + chi(xx, yy, 16 * q + i) * k(1 << i);
                }
                s.constrain(g(l.out[4 * lane + q]) - acc);
            }
        }
        // ι on lane 0: the χ bits at the round-constant positions are committed (ib) so the XOR
        // with the constant bit stays degree 2
        for (j, &z) in RC_POS.iter().enumerate() {
            s.constrain(g(l.ib[j]) - chi(0, 0, z));
        }
        for q in 0..4 {
            let mut acc = T::zero();
            for i in 0..16 {
                let z = 16 * q + i;
                let v = match RC_POS.iter().position(|&p| p == z) {
                    Some(j) => xor2(g(l.ib[j]), g(l.rc[j])),
                    None => chi(0, 0, z),
                };
                acc = acc + v * k(1 << i);
            }
            s.constrain(g(l.out[q]) - acc);
        }
        let (clk, blk, r) = (g(l.clk), g(l.blk), g(l.r));
        let mut t = vec![k(tag::KRC as i64), r.clone()];
        t.extend(l.rc.iter().map(|&i| g(i)));
        s.lookup(en.clone(), t);
        let mut t = vec![k(tag::KST as i64), clk.clone(), blk.clone(), r.clone()];
        t.extend(l.a.iter().map(|&i| g(i)));
        s.lookup(en.clone(), t);
        let mut t = vec![k(tag::KST as i64), clk, blk, r + T::one()];
        t.extend(l.out.iter().map(|&i| g(i)));
        s.lookup(-en, t);
    }
}

// ───────────────────────── kin ─────────────────────────

#[derive(Clone)]
pub struct KIn {
    pub en: usize,
    pub clk: usize,
    pub ctx: usize,
    pub off: usize,
    pub size: usize,
    pub j: usize,
    pub ln: usize,
    /// memory bytes (0 where the position is not data)
    pub b: [usize; 8],
    /// data flags d_i = [136·j + 8·L + i < size] (non-increasing)
    pub d: [usize; 8],
    /// the data ends exactly at this lane's first byte (padding byte 0x01 at position 0)
    pub z0: usize,
    /// no data in this lane and the data ended before it (en·(1−d_0)·(1−z0))
    pub ne: usize,
    pub acc: [Acc; 8],
    /// the state lane before absorbing (limbs) and its bytes
    pub s4: [usize; 4],
    pub sb: [usize; 8],
    /// this is lane 16 (from the absorb row's KSL tuple)
    pub f16: usize,
    /// lane 16 of the last block: byte 7 gets the final 0x80 (f16·(1−d_7))
    pub p80: usize,
    /// state byte AND message byte (XOR = a + b − 2·AND)
    pub x: [usize; 8],
    pub nc: usize,
}
impl KIn {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let [en, clk, ctx, off, size, j, ln] = a.n();
        let b = a.n::<8>();
        let d = a.n::<8>();
        let [z0, ne] = a.n();
        let acc = std::array::from_fn(|_| Acc::new(&mut a));
        let s4 = a.n::<4>();
        let sb = a.n::<8>();
        let [f16, p80] = a.n();
        let x = a.n::<8>();
        KIn { en, clk, ctx, off, size, j, ln, b, d, z0, ne, acc, s4, sb, f16, p80, x, nc: a.0 }
    }
}
impl Default for KIn {
    fn default() -> Self {
        Self::new()
    }
}
impl Family for KIn {
    fn name(&self) -> String {
        "kin".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let g = |i: usize| m[i].clone();
        let (en, clk, ctx, off, size, j, ln, z0, ne) = (g(self.en), g(self.clk), g(self.ctx), g(self.off), g(self.size), g(self.j), g(self.ln), g(self.z0), g(self.ne));
        let d: Vec<T> = self.d.iter().map(|&i| g(i)).collect();
        let b: Vec<T> = self.b.iter().map(|&i| g(i)).collect();
        let sb: Vec<T> = self.sb.iter().map(|&i| g(i)).collect();
        let (f16, p80) = (g(self.f16), g(self.p80));
        for v in [en.clone(), z0.clone()].into_iter().chain(d.iter().cloned()) {
            s.constrain(v.clone() * (v - T::one()));
        }
        let g0 = j.clone() * k(RATE as i64) + ln.clone() * k(8);
        let rem = size.clone() - g0.clone();
        for i in 0..7 {
            s.constrain(d[i + 1].clone() * (T::one() - d[i].clone()));
        }
        for i in 0..8 {
            s.constrain((T::one() - d[i].clone()) * b[i].clone());
        }
        // partial lane (d_0 = 1, d_7 = 0): exactly rem data bytes
        let sd = sum(d.iter().cloned());
        s.constrain(d[0].clone() * (T::one() - d[7].clone()) * (sd - rem.clone()));
        // full lane: rem ≥ 8
        rc16(s, en.clone() * d[7].clone(), rem.clone() - k(8));
        // empty lane: rem = 0 (z0, the 0x01 pad byte goes here) or rem < 0
        s.constrain(z0.clone() * rem.clone());
        s.constrain(z0.clone() * d[0].clone());
        s.constrain(ne.clone() - en.clone() * (T::one() - d[0].clone()) * (T::one() - z0.clone()));
        rc16(s, ne, g0.clone() - size.clone() - k(1));
        for i in 0..8 {
            access(s, m, en.clone() * d[i].clone(), tag::MEM, vec![ctx.clone(), off.clone() + g0.clone() + k(i as i64)], vec![b[i].clone()], vec![b[i].clone()], t4(clk.clone(), 1), &self.acc[i]);
        }
        s.lookup(en.clone(), vec![k(tag::KCALL as i64), clk.clone(), ctx, off, size]);
        // absorb: state lane (from the absorb row) XOR the padded message bytes
        s.constrain(p80.clone() - f16.clone() * (T::one() - d[7].clone()));
        let mut o = vec![];
        for i in 0..8 {
            let e = if i == 0 { z0.clone() } else { d[i - 1].clone() - d[i].clone() };
            let mut mb = b[i].clone() + e;
            if i == 7 {
                mb = mb + p80.clone() * k(128);
            }
            s.lookup(en.clone(), vec![k(tag::AND8 as i64), sb[i].clone(), mb.clone(), g(self.x[i])]);
            o.push(sb[i].clone() + mb - g(self.x[i]) * k(2));
        }
        for q in 0..4 {
            s.constrain(g(self.s4[q]) - sb[2 * q].clone() - sb[2 * q + 1].clone() * k(256));
        }
        let mut t = vec![k(tag::KSL as i64), clk.clone(), j.clone(), ln.clone()];
        t.extend(self.s4.iter().map(|&i| g(i)));
        t.push(f16);
        s.lookup(en.clone(), t);
        let mut t = vec![k(tag::KXL as i64), clk, j, ln];
        t.extend((0..4).map(|q| o[2 * q].clone() + o[2 * q + 1].clone() * k(256)));
        s.lookup(-en, t);
    }
}

// ───────────────────────── kabs ─────────────────────────

pub struct KAbsCols {
    pub en: usize,
    pub clk: usize,
    pub j: usize,
    pub first: usize,
    /// state before absorbing (limbs), zero for the first block
    pub s: Vec<usize>,
    /// lanes 0..16 after absorbing (limbs), from the `kin` rows
    pub xl: Vec<usize>,
    pub nc: usize,
}
#[derive(Clone)]
pub struct KAbs(pub Arc<KAbsCols>);
impl KAbs {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let [en, clk, j, first] = a.n();
        let mut v = |n: usize| (0..n).map(|_| a.one()).collect::<Vec<_>>();
        let (s, xl) = (v(100), v(68));
        KAbs(Arc::new(KAbsCols { en, clk, j, first, s, xl, nc: a.0 }))
    }
}
impl Default for KAbs {
    fn default() -> Self {
        Self::new()
    }
}
impl Family for KAbs {
    fn name(&self) -> String {
        "kabs".into()
    }
    fn n_cols(&self) -> usize {
        self.0.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let l = &*self.0;
        let g = |i: usize| m[i].clone();
        let (en, clk, j, first) = (g(l.en), g(l.clk), g(l.j), g(l.first));
        s.constrain(en.clone() * (en.clone() - T::one()));
        s.constrain(first.clone() * (first.clone() - T::one()));
        s.constrain(first.clone() * j.clone());
        for &i in &l.s {
            s.constrain(first.clone() * g(i));
        }
        let mut t = vec![k(tag::KST as i64), clk.clone(), j.clone() - T::one(), k(24)];
        t.extend(l.s.iter().map(|&i| g(i)));
        s.lookup(en.clone() * (T::one() - first), t);
        for ln in 0..17 {
            let mut t = vec![k(tag::KSL as i64), clk.clone(), j.clone(), k(ln as i64)];
            t.extend((0..4).map(|q| g(l.s[4 * ln + q])));
            t.push(k((ln == 16) as i64));
            s.lookup(-en.clone(), t);
            let mut t = vec![k(tag::KXL as i64), clk.clone(), j.clone(), k(ln as i64)];
            t.extend((0..4).map(|q| g(l.xl[4 * ln + q])));
            s.lookup(en.clone(), t);
        }
        let mut t = vec![k(tag::KST as i64), clk, j, T::zero()];
        t.extend(l.xl.iter().map(|&i| g(i)));
        t.extend(l.s[68..].iter().map(|&i| g(i)));
        s.lookup(-en, t);
    }
}

// ───────────────────────── khash ─────────────────────────

/// KECCAK256 0x20: pops offset, size; pushes keccak256(memory[offset .. offset + size]).
#[derive(Clone)]
pub struct KHash {
    pub st: StateCols,
    pub ins: [W; 2],
    pub accs: [Acc; 2],
    pub jl: usize,
    pub rl: usize,
    /// final sponge state (limbs); limbs 0..15 = the 32 output bytes
    pub sv: [usize; 100],
    pub h: [usize; 32],
    pub nc: usize,
}
impl KHash {
    pub fn new() -> Self {
        let mut a = Alloc::default();
        let st = StateCols::new(&mut a);
        let ins = std::array::from_fn(|_| wcols(&mut a));
        let accs = std::array::from_fn(|_| Acc::new(&mut a));
        let [jl, rl] = a.n();
        let sv = a.n::<100>();
        let h = a.n::<32>();
        KHash { st, ins, accs, jl, rl, sv, h, nc: a.0 }
    }
}
impl Default for KHash {
    fn default() -> Self {
        Self::new()
    }
}
impl Family for KHash {
    fn name(&self) -> String {
        "khash".into()
    }
    fn n_cols(&self) -> usize {
        self.nc
    }
    fn eval<T: Expr, S: Sink<T>>(&self, m: &[T], _: &[T], s: &mut S) {
        let c = &self.st;
        let [en, ctx, _code, pc, sp, clk, _, _, _] = c.get(m);
        code_lookup(s, m, c, k(0x20), vec![]);
        let h: Vec<T> = self.h.iter().map(|&i| m[i].clone()).collect();
        let offw = word(m, &self.ins[0]);
        access(s, m, en.clone(), tag::STACK, stk(ctx.clone(), sp.clone() - k(1)), offw.clone(), offw, t4(clk.clone(), 0), &self.accs[0]);
        access(s, m, en.clone(), tag::STACK, stk(ctx.clone(), sp - k(2)), word(m, &self.ins[1]), word_from_bytes(&h), t4(clk.clone(), 0), &self.accs[1]);
        let off = small(s, m, &self.ins[0], en.clone());
        let size = small(s, m, &self.ins[1], en.clone());
        let (jl, rl) = (col(m, self.jl), col(m, self.rl));
        s.constrain(size.clone() - jl.clone() * k(RATE as i64) - rl.clone());
        in_range(s, en.clone(), rl, 0, RATE as i64 - 1);
        rc16(s, en.clone(), jl.clone());
        for q in 0..16 {
            s.constrain(col(m, self.sv[q]) - h[2 * q].clone() - h[2 * q + 1].clone() * k(256));
            rb2(s, en.clone(), h[2 * q].clone(), h[2 * q + 1].clone());
        }
        let mut t = vec![k(tag::KST as i64), clk.clone(), jl.clone(), k(24)];
        t.extend(self.sv.iter().map(|&i| m[i].clone()));
        s.lookup(en.clone(), t);
        s.lookup(-(en.clone() * (jl * k(17) + k(17))), vec![k(tag::KCALL as i64), clk, ctx, off, size]);
        step(s, m, c, pc + k(1), -1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_rounds_match_sha3() {
        let mut x = 0x9e3779b97f4a7c15u64;
        for len in (0..300).chain([407, 408, 543, 544, 545, 1000]) {
            let msg: Vec<u8> = (0..len)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect();
            assert_eq!(keccak256(&msg), crate::exec::keccak(&msg), "len {len}");
        }
    }
}
