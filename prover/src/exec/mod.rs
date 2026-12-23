//! EVM executor + trace generator (Cancun, read-only scope).
//!
//! Runs one message call (the Solidity Veil derive) against a full pre-state
//! snapshot and records, per executed instruction, what the AIR will have to prove:
//! frame depth, code address, pc, opcode, gas before the instruction, stack length
//! and top of stack, and every storage read (the SLOAD witness the MPT component
//! will check against the reference block's state root).
//!
//! Scope = what Veil's derives and the contracts they STATICCALL execute: the full
//! non-state-changing EVM (all arithmetic/logic, KECCAK256, environment/block info,
//! memory, CALL/STATICCALL/DELEGATECALL/CALLCODE without value, precompiles 0x01,
//! 0x02, 0x04, 0x05). State-changing operations (SSTORE, LOG*, CREATE*, value
//! transfers, SELFDESTRUCT, TSTORE) stop execution with `Halt::Unsupported`: a
//! derive must never reach them, and the prover refuses rather than guesses.
//!
//! Gas follows Cancun exactly (EIP-2929 warm/cold, EIP-150 63/64, EIP-2565 modexp,
//! EIP-3651 warm coinbase); `tests/exec_vs_revm.rs` checks every step against revm.

pub mod precompiles;
pub mod state;

use ruint::aliases::U256;
use sha3::{Digest, Keccak256};
use std::collections::{HashMap, HashSet};

pub use state::{Account, Address, BlockEnv, State, Tx};

pub type Word = U256;

/// One executed instruction, recorded *before* it executes (same point as revm's
/// `Inspector::step`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub depth: u16,
    pub pc: u32,
    pub op: u8,
    pub gas: u64,
    pub stack_len: u16,
    pub top: Word,
}

/// A storage read: (account, slot) -> value. The first read of each slot is the
/// witness the MPT storage proof must open; later reads must agree with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageRead {
    pub address: Address,
    pub slot: Word,
    pub value: Word,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Halt {
    /// Exceptional halt inside the top frame (consumes all gas).
    Exceptional(&'static str),
    /// Operation outside the read-only scope was reached.
    Unsupported(u8),
}

#[derive(Clone, Debug)]
pub struct ExecResult {
    pub success: bool,
    pub reverted: bool,
    pub halt: Option<Halt>,
    pub output: Vec<u8>,
    pub gas_used: u64,
    pub steps: Vec<Step>,
    pub storage_reads: Vec<StorageRead>,
    pub op_counts: [u64; 256],
    /// Code of every account executed (address -> code), for the bytecode tables.
    pub code_accounts: Vec<Address>,
    pub precompile_calls: Vec<(u8, usize)>,
    /// M16 attestations (only with `Options::state_root`)
    pub attest: Vec<Attest>,
}

#[derive(Default)]
pub struct Options {
    /// Record `steps` (memory heavy: ~70 bytes per step).
    pub record_steps: bool,
    /// M16 state-verifier virtual opcodes (`virtual/state.yul`): STATEROOT 0x0e pushes this
    /// root, ATTEST_ACCT 0x0c / ATTEST_STORE 0x0d record attestations (`ExecResult::attest`).
    /// Undefined opcodes when None (real EVM semantics).
    pub state_root: Option<Word>,
}

/// An attestation made by the state verifier (M16).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attest {
    /// (addr, codeHash, storageRoot, codeId, sid)
    Acct { addr: Word, chash: Word, sroot: Word, code_id: Word, sid: Word },
    /// (sid, storageRoot, key, value)
    Store { sid: Word, sroot: Word, key: Word, val: Word },
}

const STACK_LIMIT: usize = 1024;
const CALL_DEPTH_LIMIT: usize = 1024;

pub fn keccak(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    h.finalize().into()
}

fn w_from_be(b: &[u8]) -> Word {
    let mut buf = [0u8; 32];
    buf[32 - b.len()..].copy_from_slice(b);
    Word::from_be_bytes(buf)
}

fn w_to_addr(w: Word) -> Address {
    let b: [u8; 32] = w.to_be_bytes();
    let mut a = [0u8; 20];
    a.copy_from_slice(&b[12..]);
    a
}

fn addr_to_w(a: &Address) -> Word {
    w_from_be(a)
}

fn as_usize_sat(w: Word) -> usize {
    if w > Word::from(u32::MAX) { usize::MAX } else { w.to::<u64>() as usize }
}

/// A memory offset / length for gas and expansion arithmetic, saturated above u32::MAX. u64, not
/// usize: the same arithmetic on a 64-bit host and on wasm32 (where usize is 32 bits and
/// `o + l` of two values ≤ u32::MAX would overflow); on 64-bit hosts identical to the usize code.
fn as_u64_sat(w: Word) -> u64 {
    if w > Word::from(u32::MAX) { u64::MAX } else { w.to::<u64>() }
}

fn is_neg(w: Word) -> bool {
    w.bit(255)
}

fn neg(w: Word) -> Word {
    Word::ZERO.wrapping_sub(w)
}

fn abs(w: Word) -> Word {
    if is_neg(w) { neg(w) } else { w }
}

fn mem_cost(words: u64) -> u64 {
    3 * words + words * words / 512
}

fn words(len: u64) -> u64 {
    len.div_ceil(32)
}

/// JUMPDEST analysis (skip PUSH immediates).
pub fn jumpdests(code: &[u8]) -> Vec<bool> {
    let mut v = vec![false; code.len()];
    let mut i = 0;
    while i < code.len() {
        let op = code[i];
        if op == 0x5b {
            v[i] = true;
        }
        if (0x60..=0x7f).contains(&op) {
            i += (op - 0x5f) as usize;
        }
        i += 1;
    }
    v
}

struct Ctx<'a> {
    state: &'a State,
    env: &'a BlockEnv,
    origin: Address,
    warm_addr: HashSet<Address>,
    warm_slot: HashSet<(Address, Word)>,
    opts: &'a Options,
    steps: Vec<Step>,
    reads: Vec<StorageRead>,
    op_counts: [u64; 256],
    jd_cache: HashMap<Address, std::rc::Rc<Vec<bool>>>,
    code_accounts: Vec<Address>,
    precompile_calls: Vec<(u8, usize)>,
    unsupported: Option<u8>,
    attest: Vec<Attest>,
}

/// Result of one frame.
struct FrameOut {
    ok: bool,
    /// REVERT (as opposed to exceptional halt).
    reverted: bool,
    gas_left: u64,
    data: Vec<u8>,
    halt: Option<&'static str>,
}

struct Msg<'a> {
    /// Account whose code runs.
    code_addr: Address,
    /// `ADDRESS` (storage context).
    address: Address,
    caller: Address,
    value: Word,
    data: &'a [u8],
    gas: u64,
    is_static: bool,
    depth: usize,
}

impl<'a> Ctx<'a> {
    fn code_of(&self, a: &Address) -> &'a [u8] {
        self.state.accounts.get(a).map(|x| x.code.as_slice()).unwrap_or(&[])
    }

    fn access_addr(&mut self, a: Address) -> u64 {
        if self.warm_addr.insert(a) { 2600 } else { 100 }
    }

    fn sload(&mut self, a: Address, slot: Word) -> (Word, u64) {
        let cost = if self.warm_slot.insert((a, slot)) { 2100 } else { 100 };
        let v = self
            .state
            .accounts
            .get(&a)
            .and_then(|x| x.storage.get(&slot).copied())
            .unwrap_or(Word::ZERO);
        self.reads.push(StorageRead { address: a, slot, value: v });
        (v, cost)
    }

    fn call(&mut self, m: Msg) -> FrameOut {
        if let Some(id) = precompiles::id(&m.code_addr) {
            self.precompile_calls.push((id, m.data.len()));
            return match precompiles::run(id, m.data, m.gas) {
                Some((cost, out)) if cost <= m.gas => {
                    FrameOut { ok: true, reverted: false, gas_left: m.gas - cost, data: out, halt: None }
                }
                _ => FrameOut { ok: false, reverted: false, gas_left: 0, data: vec![], halt: Some("precompile") },
            };
        }
        let code = self.code_of(&m.code_addr);
        if code.is_empty() {
            return FrameOut { ok: true, reverted: false, gas_left: m.gas, data: vec![], halt: None };
        }
        if !self.code_accounts.contains(&m.code_addr) {
            self.code_accounts.push(m.code_addr);
        }
        let jd = self
            .jd_cache
            .entry(m.code_addr)
            .or_insert_with(|| std::rc::Rc::new(jumpdests(code)))
            .clone();
        match self.run(&m, code, &jd) {
            Ok((data, gas_left, reverted)) => FrameOut { ok: !reverted, reverted, gas_left, data, halt: None },
            Err(e) => FrameOut { ok: false, reverted: false, gas_left: 0, data: vec![], halt: Some(e) },
        }
    }

    #[allow(clippy::too_many_lines)]
    fn run(&mut self, m: &Msg, code: &[u8], jd: &[bool]) -> Result<(Vec<u8>, u64, bool), &'static str> {
        let mut stack: Vec<Word> = Vec::with_capacity(64);
        let mut mem: Vec<u8> = Vec::new();
        let mut gas: u64 = m.gas;
        let mut pc: usize = 0;
        let mut ret: Vec<u8> = Vec::new(); // last return data
        macro_rules! charge {
            ($c:expr) => {{
                let c: u64 = $c;
                if c > gas {
                    return Err("out of gas");
                }
                gas -= c;
            }};
        }
        macro_rules! pop {
            () => {
                stack.pop().ok_or("stack underflow")?
            };
        }
        macro_rules! push {
            ($v:expr) => {{
                if stack.len() >= STACK_LIMIT {
                    return Err("stack overflow");
                }
                stack.push($v);
            }};
        }
        // Expand memory to cover [off, off+len); charges expansion gas.
        macro_rules! expand {
            ($off:expr, $len:expr) => {{
                let (off, len): (Word, Word) = ($off, $len);
                if len.is_zero() {
                    (0usize, 0usize)
                } else {
                    let o = as_u64_sat(off);
                    let l = as_u64_sat(len);
                    if o == u64::MAX || l == u64::MAX || o + l > (1u64 << 32) {
                        return Err("memory limit");
                    }
                    let end = o + l;
                    let new_w = words(end);
                    let old_w = words(mem.len() as u64);
                    if new_w > old_w {
                        charge!(mem_cost(new_w) - mem_cost(old_w));
                        // wasm32: 2^32 bytes do not fit a usize (unreachable in practice: their
                        // expansion gas is ~3.5e13)
                        mem.resize(usize::try_from(new_w * 32).map_err(|_| "memory limit")?, 0);
                    }
                    (o as usize, l as usize)
                }
            }};
        }
        loop {
            let op = if pc < code.len() { code[pc] } else { 0x00 };
            if self.opts.record_steps {
                self.steps.push(Step {
                    depth: m.depth as u16,
                    pc: pc as u32,
                    op,
                    gas,
                    stack_len: stack.len() as u16,
                    top: stack.last().copied().unwrap_or(Word::ZERO),
                });
            }
            self.op_counts[op as usize] += 1;
            pc += 1;
            match op {
                0x00 => return Ok((vec![], gas, false)),
                0x01 => { charge!(3); let a = pop!(); let b = pop!(); push!(a.wrapping_add(b)); }
                0x02 => { charge!(5); let a = pop!(); let b = pop!(); push!(a.wrapping_mul(b)); }
                0x03 => { charge!(3); let a = pop!(); let b = pop!(); push!(a.wrapping_sub(b)); }
                0x04 => { charge!(5); let a = pop!(); let b = pop!(); push!(if b.is_zero() { Word::ZERO } else { a / b }); }
                0x05 => {
                    charge!(5);
                    let a = pop!(); let b = pop!();
                    let r = if b.is_zero() { Word::ZERO } else {
                        let q = abs(a) / abs(b);
                        if is_neg(a) ^ is_neg(b) { neg(q) } else { q }
                    };
                    push!(r);
                }
                0x06 => { charge!(5); let a = pop!(); let b = pop!(); push!(if b.is_zero() { Word::ZERO } else { a % b }); }
                0x07 => {
                    charge!(5);
                    let a = pop!(); let b = pop!();
                    let r = if b.is_zero() { Word::ZERO } else {
                        let r = abs(a) % abs(b);
                        if is_neg(a) { neg(r) } else { r }
                    };
                    push!(r);
                }
                0x08 => { charge!(8); let a = pop!(); let b = pop!(); let n = pop!(); push!(if n.is_zero() { Word::ZERO } else { a.add_mod(b, n) }); }
                0x09 => { charge!(8); let a = pop!(); let b = pop!(); let n = pop!(); push!(if n.is_zero() { Word::ZERO } else { a.mul_mod(b, n) }); }
                0x0a => {
                    let a = pop!(); let e = pop!();
                    let bytes = (e.bit_len() as u64).div_ceil(8);
                    charge!(10 + 50 * bytes);
                    push!(a.wrapping_pow(e));
                }
                0x0b => {
                    charge!(5);
                    let b = pop!(); let x = pop!();
                    if b < Word::from(31) {
                        let bit = (b.to::<u64>() as usize) * 8 + 7;
                        let mask = (Word::from(1) << bit).wrapping_sub(Word::from(1)) | (Word::from(1) << bit);
                        push!(if x.bit(bit) { x | !mask } else { x & mask });
                    } else {
                        push!(x);
                    }
                }
                0x10 => { charge!(3); let a = pop!(); let b = pop!(); push!(Word::from((a < b) as u8)); }
                0x11 => { charge!(3); let a = pop!(); let b = pop!(); push!(Word::from((a > b) as u8)); }
                0x12 | 0x13 => {
                    charge!(3);
                    let a = pop!(); let b = pop!();
                    // signed compare: flip sign bit, then unsigned compare
                    let s = Word::from(1) << 255;
                    let (x, y) = (a ^ s, b ^ s);
                    push!(Word::from(if op == 0x12 { x < y } else { x > y } as u8));
                }
                0x14 => { charge!(3); let a = pop!(); let b = pop!(); push!(Word::from((a == b) as u8)); }
                0x15 => { charge!(3); let a = pop!(); push!(Word::from(a.is_zero() as u8)); }
                0x16 => { charge!(3); let a = pop!(); let b = pop!(); push!(a & b); }
                0x17 => { charge!(3); let a = pop!(); let b = pop!(); push!(a | b); }
                0x18 => { charge!(3); let a = pop!(); let b = pop!(); push!(a ^ b); }
                0x19 => { charge!(3); let a = pop!(); push!(!a); }
                0x1a => {
                    charge!(3);
                    let i = pop!(); let x = pop!();
                    push!(if i < Word::from(32) { Word::from(x.to_be_bytes::<32>()[i.to::<u64>() as usize]) } else { Word::ZERO });
                }
                0x1b => { charge!(3); let s = pop!(); let x = pop!(); push!(if s < Word::from(256) { x << s.to::<u64>() as usize } else { Word::ZERO }); }
                0x1c => { charge!(3); let s = pop!(); let x = pop!(); push!(if s < Word::from(256) { x >> s.to::<u64>() as usize } else { Word::ZERO }); }
                0x1d => {
                    charge!(3);
                    let s = pop!(); let x = pop!();
                    let n = is_neg(x);
                    let r = if s >= Word::from(256) {
                        if n { Word::MAX } else { Word::ZERO }
                    } else {
                        let k = s.to::<u64>() as usize;
                        let sh = x >> k;
                        if n && k > 0 { sh | (Word::MAX << (256 - k)) } else { sh }
                    };
                    push!(r);
                }
                0x20 => {
                    let off = pop!(); let len = pop!();
                    charge!(30 + 6 * words(as_u64_sat(len).min(1 << 33)));
                    let (o, l) = expand!(off, len);
                    push!(Word::from_be_bytes(keccak(&mem[o..o + l])));
                }
                0x30 => { charge!(2); push!(addr_to_w(&m.address)); }
                0x31 => {
                    let a = w_to_addr(pop!());
                    let c = self.access_addr(a);
                    charge!(c);
                    push!(self.state.accounts.get(&a).map(|x| x.balance).unwrap_or(Word::ZERO));
                }
                0x32 => { charge!(2); push!(addr_to_w(&self.origin)); }
                0x33 => { charge!(2); push!(addr_to_w(&m.caller)); }
                0x34 => { charge!(2); push!(m.value); }
                0x35 => {
                    charge!(3);
                    let i = pop!();
                    let mut b = [0u8; 32];
                    if i < Word::from(m.data.len()) {
                        let i = i.to::<u64>() as usize;
                        let n = (m.data.len() - i).min(32);
                        b[..n].copy_from_slice(&m.data[i..i + n]);
                    }
                    push!(Word::from_be_bytes(b));
                }
                0x36 => { charge!(2); push!(Word::from(m.data.len())); }
                0x37 | 0x39 | 0x3e => {
                    let dst = pop!(); let src = pop!(); let len = pop!();
                    if op == 0x3e {
                        // RETURNDATACOPY bounds check comes first (revm order: gas, then bounds)
                    }
                    charge!(3 + 3 * words(as_u64_sat(len).min(1 << 33)));
                    if op == 0x3e {
                        let end = src.checked_add(len).ok_or("returndata oob")?;
                        if end > Word::from(ret.len()) {
                            return Err("returndata oob");
                        }
                    }
                    let (o, l) = expand!(dst, len);
                    let source: &[u8] = match op { 0x37 => m.data, 0x39 => code, _ => &ret };
                    copy_padded(&mut mem[o..o + l], source, src);
                }
                0x38 => { charge!(2); push!(Word::from(code.len())); }
                0x3a => { charge!(2); push!(self.env.gas_price); }
                0x3b => {
                    let a = w_to_addr(pop!());
                    let c = self.access_addr(a);
                    charge!(c);
                    push!(Word::from(self.code_of(&a).len()));
                }
                0x3c => {
                    let a = w_to_addr(pop!()); let dst = pop!(); let src = pop!(); let len = pop!();
                    let c = self.access_addr(a);
                    charge!(c + 3 * words(as_u64_sat(len).min(1 << 33)));
                    let (o, l) = expand!(dst, len);
                    let ext = self.code_of(&a);
                    copy_padded(&mut mem[o..o + l], ext, src);
                }
                0x3d => { charge!(2); push!(Word::from(ret.len())); }
                0x3f => {
                    let a = w_to_addr(pop!());
                    let c = self.access_addr(a);
                    charge!(c);
                    let h = match self.state.accounts.get(&a) {
                        None => Word::ZERO,
                        Some(acc) if acc.is_empty() => Word::ZERO,
                        Some(acc) => Word::from_be_bytes(keccak(&acc.code)),
                    };
                    push!(h);
                }
                0x40 => {
                    charge!(20);
                    let n = pop!();
                    push!(self.env.block_hash(n));
                }
                0x41 => { charge!(2); push!(addr_to_w(&self.env.coinbase)); }
                0x42 => { charge!(2); push!(self.env.timestamp); }
                0x43 => { charge!(2); push!(self.env.number); }
                0x44 => { charge!(2); push!(self.env.prevrandao); }
                0x45 => { charge!(2); push!(Word::from(self.env.gas_limit)); }
                0x46 => { charge!(2); push!(Word::from(self.env.chain_id)); }
                0x0e if self.opts.state_root.is_some() => { charge!(2); push!(self.opts.state_root.unwrap()); }
                0x0c if self.opts.state_root.is_some() => {
                    charge!(2);
                    let (addr, chash, sroot, code_id, sid) = (pop!(), pop!(), pop!(), pop!(), pop!());
                    self.attest.push(Attest::Acct { addr, chash, sroot, code_id, sid });
                }
                0x0d if self.opts.state_root.is_some() => {
                    charge!(2);
                    let (sid, sroot, key, val) = (pop!(), pop!(), pop!(), pop!());
                    self.attest.push(Attest::Store { sid, sroot, key, val });
                }
                0x47 => { charge!(5); let a = m.address; push!(self.state.accounts.get(&a).map(|x| x.balance).unwrap_or(Word::ZERO)); }
                0x48 => { charge!(2); push!(self.env.basefee); }
                0x49 => { charge!(3); let _ = pop!(); push!(Word::ZERO); } // no blobs in a call
                0x4a => { charge!(2); push!(self.env.blob_basefee); }
                0x50 => { charge!(2); pop!(); }
                0x51 => {
                    charge!(3);
                    let off = pop!();
                    let (o, _) = expand!(off, Word::from(32));
                    push!(w_from_be(&mem[o..o + 32]));
                }
                0x52 => {
                    charge!(3);
                    let off = pop!(); let v = pop!();
                    let (o, _) = expand!(off, Word::from(32));
                    mem[o..o + 32].copy_from_slice(&v.to_be_bytes::<32>());
                }
                0x53 => {
                    charge!(3);
                    let off = pop!(); let v = pop!();
                    let (o, _) = expand!(off, Word::from(1));
                    mem[o] = v.to_be_bytes::<32>()[31];
                }
                0x54 => {
                    let slot = pop!();
                    let (v, c) = self.sload(m.address, slot);
                    charge!(c);
                    push!(v);
                }
                0x56 => {
                    charge!(8);
                    let d = pop!();
                    let d = as_usize_sat(d);
                    if d >= code.len() || !jd[d] { return Err("bad jump"); }
                    pc = d;
                }
                0x57 => {
                    charge!(10);
                    let d = pop!(); let c = pop!();
                    if !c.is_zero() {
                        let d = as_usize_sat(d);
                        if d >= code.len() || !jd[d] { return Err("bad jump"); }
                        pc = d;
                    }
                }
                0x58 => { charge!(2); push!(Word::from(pc - 1)); }
                0x59 => { charge!(2); push!(Word::from(mem.len())); }
                0x5a => { charge!(2); push!(Word::from(gas)); }
                0x5b => { charge!(1); }
                0x5c => {
                    // TLOAD: transient storage is empty at the start of a tx and the
                    // read-only scope never writes it.
                    charge!(100);
                    pop!();
                    push!(Word::ZERO);
                }
                0x5e => {
                    let dst = pop!(); let src = pop!(); let len = pop!();
                    charge!(3 + 3 * words(as_u64_sat(len).min(1 << 33)));
                    if !len.is_zero() {
                        let hi = if dst > src { dst } else { src };
                        let (_, l) = expand!(hi, len);
                        let (s, d) = (as_usize_sat(src), as_usize_sat(dst));
                        mem.copy_within(s..s + l, d);
                    }
                }
                0x5f => { charge!(2); push!(Word::ZERO); }
                0x60..=0x7f => {
                    charge!(3);
                    let n = (op - 0x5f) as usize;
                    let mut b = [0u8; 32];
                    let avail = code.len().saturating_sub(pc).min(n);
                    b[32 - n..32 - n + avail].copy_from_slice(&code[pc..pc + avail]);
                    push!(Word::from_be_bytes(b));
                    pc += n;
                }
                0x80..=0x8f => {
                    charge!(3);
                    let n = (op - 0x7f) as usize;
                    if stack.len() < n { return Err("stack underflow"); }
                    let v = stack[stack.len() - n];
                    push!(v);
                }
                0x90..=0x9f => {
                    charge!(3);
                    let n = (op - 0x8f) as usize;
                    let l = stack.len();
                    if l < n + 1 { return Err("stack underflow"); }
                    stack.swap(l - 1, l - 1 - n);
                }
                0xf1 | 0xf2 | 0xf4 | 0xfa => {
                    let req_gas = pop!();
                    let to = w_to_addr(pop!());
                    let value = if op == 0xf1 || op == 0xf2 { pop!() } else { Word::ZERO };
                    let ao = pop!(); let al = pop!(); let ro = pop!(); let rl = pop!();
                    if !value.is_zero() {
                        self.unsupported = Some(op);
                        return Err("unsupported");
                    }
                    let access = self.access_addr(to);
                    charge!(access);
                    let (aoff, alen) = expand!(ao, al);
                    let (roff, rlen) = expand!(ro, rl);
                    let avail = gas - gas / 64;
                    let g = if req_gas > Word::from(avail) { avail } else { req_gas.to::<u64>() };
                    charge!(g);
                    let input = mem[aoff..aoff + alen].to_vec();
                    let out = if m.depth + 1 > CALL_DEPTH_LIMIT {
                        FrameOut { ok: false, reverted: false, gas_left: g, data: vec![], halt: None }
                    } else {
                        let (code_addr, address, caller, value, st) = match op {
                            0xf1 => (to, to, m.address, Word::ZERO, m.is_static),
                            0xf2 => (to, m.address, m.address, Word::ZERO, m.is_static),
                            0xf4 => (to, m.address, m.caller, m.value, m.is_static),
                            _ => (to, to, m.address, Word::ZERO, true),
                        };
                        self.call(Msg { code_addr, address, caller, value, data: &input, gas: g, is_static: st, depth: m.depth + 1 })
                    };
                    if self.unsupported.is_some() {
                        return Err("unsupported");
                    }
                    gas += out.gas_left;
                    let n = rlen.min(out.data.len());
                    mem[roff..roff + n].copy_from_slice(&out.data[..n]);
                    ret = out.data;
                    push!(Word::from(out.ok as u8));
                }
                0xf3 | 0xfd => {
                    let off = pop!(); let len = pop!();
                    let (o, l) = expand!(off, len);
                    return Ok((mem[o..o + l].to_vec(), gas, op == 0xfd));
                }
                0xfe => return Err("invalid opcode"),
                // State changes / creation / logs / selfdestruct / TSTORE: outside scope.
                0x55 | 0x5d | 0xa0..=0xa4 | 0xf0 | 0xf5 | 0xff => {
                    self.unsupported = Some(op);
                    return Err("unsupported");
                }
                _ => return Err("undefined opcode"),
            }
        }
    }
}

fn copy_padded(dst: &mut [u8], src: &[u8], off: Word) {
    let o = as_usize_sat(off);
    for (i, d) in dst.iter_mut().enumerate() {
        *d = o.checked_add(i).and_then(|j| src.get(j)).copied().unwrap_or(0);
    }
}

pub fn intrinsic_gas(data: &[u8]) -> u64 {
    21000 + data.iter().map(|&b| if b == 0 { 4 } else { 16 }).sum::<u64>()
}

/// Execute `tx` as a top-level message call on `state` (state is not modified).
pub fn execute(state: &State, env: &BlockEnv, tx: &Tx, opts: &Options) -> ExecResult {
    let mut ctx = Ctx {
        state,
        env,
        origin: tx.caller,
        warm_addr: HashSet::new(),
        warm_slot: HashSet::new(),
        opts,
        steps: Vec::new(),
        reads: Vec::new(),
        op_counts: [0; 256],
        jd_cache: HashMap::new(),
        code_accounts: Vec::new(),
        precompile_calls: Vec::new(),
        unsupported: None,
        attest: Vec::new(),
    };
    ctx.warm_addr.insert(tx.caller);
    ctx.warm_addr.insert(tx.to);
    ctx.warm_addr.insert(env.coinbase);
    for i in 1..=10u8 {
        let mut a = [0u8; 20];
        a[19] = i;
        ctx.warm_addr.insert(a);
    }
    let intrinsic = intrinsic_gas(&tx.data);
    let gas = tx.gas_limit.saturating_sub(intrinsic);
    let out = ctx.call(Msg {
        code_addr: tx.to,
        address: tx.to,
        caller: tx.caller,
        value: Word::ZERO,
        data: &tx.data,
        gas,
        is_static: false,
        depth: 0,
    });
    let halt = match (ctx.unsupported, out.halt) {
        (Some(op), _) => Some(Halt::Unsupported(op)),
        (None, Some(e)) => Some(Halt::Exceptional(e)),
        _ => None,
    };
    ExecResult {
        success: out.ok,
        reverted: out.reverted,
        halt,
        output: out.data,
        gas_used: tx.gas_limit - out.gas_left,
        steps: ctx.steps,
        storage_reads: ctx.reads,
        op_counts: ctx.op_counts,
        code_accounts: ctx.code_accounts,
        precompile_calls: ctx.precompile_calls,
        attest: ctx.attest,
    }
}

/// Run bare bytecode at a fixed address with the given calldata (test helper).
/// Returns the output on success.
pub fn run_code(code: &[u8], data: &[u8]) -> Result<Vec<u8>, ExecResult> {
    let mut to = Address::default();
    to[19] = 0xc0;
    let mut caller = Address::default();
    caller[19] = 0xca;
    let mut st = State::default();
    st.accounts.insert(to, Account { code: code.to_vec(), ..Default::default() });
    st.accounts.insert(caller, Account { balance: Word::from(1u64 << 60), ..Default::default() });
    let env = BlockEnv {
        chain_id: 1,
        number: Word::from(1),
        timestamp: Word::from(1),
        basefee: Word::ZERO,
        blob_basefee: Word::ZERO,
        gas_limit: 1 << 40,
        coinbase: Address::default(),
        prevrandao: Word::ZERO,
        gas_price: Word::ZERO,
        block_hashes: HashMap::new(),
    };
    let tx = Tx { caller, to, data: data.to_vec(), gas_limit: 1 << 34 };
    let r = execute(&st, &env, &tx, &Options::default());
    if r.success { Ok(r.output) } else { Err(r) }
}
