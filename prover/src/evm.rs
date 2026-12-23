//! Reference EVM interpreter for the opcode subset the AIR supports, plus the static
//! "program table" (one row per executed instruction) that the AIR binds to.
//!
//! Milestone-1 scope: straight-line bytecode (no JUMP/JUMPI), stack window of `STACK_DEPTH`
//! slots, opcodes STOP ADD SUB POP PUSH0 PUSH1..PUSH32 DUP1 DUP2 SWAP1. Because the code is
//! straight-line, the stack depth at every step is a function of the bytecode alone, so
//! underflow/overflow is checked statically here (by prover AND verifier) instead of in the AIR.

/// 256-bit word as 16 little-endian 16-bit limbs (limb 0 = least significant).
pub type Word = [u32; N_LIMBS];
pub const N_LIMBS: usize = 16;
/// Number of stack slots carried in every trace row (EVM allows 1024; see HANDOFF.md).
pub const STACK_DEPTH: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op { Add, Sub, Pop, Push(Word), Dup1, Dup2, Swap1 }

impl Op {
    fn pops_pushes(&self) -> (usize, usize) {
        match self {
            Op::Add | Op::Sub => (2, 1),
            Op::Pop => (1, 0),
            Op::Push(_) => (0, 1),
            Op::Dup1 => (1, 2),
            Op::Dup2 => (2, 3),
            Op::Swap1 => (2, 2),
        }
    }
}

/// Parsed + statically checked straight-line program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program { pub ops: Vec<Op> }

pub fn word_from_be_bytes(b: &[u8]) -> Word {
    assert!(b.len() <= 32);
    let mut full = [0u8; 32];
    full[32 - b.len()..].copy_from_slice(b);
    std::array::from_fn(|j| {
        let hi = full[31 - 2 * j - 1] as u32;
        let lo = full[31 - 2 * j] as u32;
        (hi << 8) | lo
    })
}

pub fn word_to_be_bytes(w: &Word) -> [u8; 32] {
    let mut out = [0u8; 32];
    for j in 0..N_LIMBS {
        out[31 - 2 * j] = (w[j] & 0xff) as u8;
        out[31 - 2 * j - 1] = (w[j] >> 8) as u8;
    }
    out
}

pub fn word_from_u128(x: u128) -> Word { word_from_be_bytes(&x.to_be_bytes()) }

/// (a + b) mod 2^256 with per-limb carries (carry[j] = carry out of limb j).
pub fn add_with_carries(a: &Word, b: &Word) -> (Word, [u32; N_LIMBS]) {
    let mut r = [0u32; N_LIMBS];
    let mut c = [0u32; N_LIMBS];
    let mut cin = 0u32;
    for j in 0..N_LIMBS {
        let s = a[j] + b[j] + cin;
        r[j] = s & 0xffff;
        c[j] = s >> 16;
        cin = c[j];
    }
    (r, c)
}

/// (a - b) mod 2^256.
pub fn sub(a: &Word, b: &Word) -> Word {
    let mut r = [0u32; N_LIMBS];
    let mut borrow = 0i64;
    for j in 0..N_LIMBS {
        let mut d = a[j] as i64 - b[j] as i64 - borrow;
        borrow = 0;
        if d < 0 { d += 1 << 16; borrow = 1; }
        r[j] = d as u32;
    }
    r
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError { Unsupported { pc: usize, opcode: u8 }, StackUnderflow { pc: usize }, StackOverflow { pc: usize }, EmptyStackAtEnd }

/// Parse bytecode until STOP or end of code, checking the stack depth statically.
pub fn parse(code: &[u8]) -> Result<Program, ParseError> {
    let mut ops = vec![];
    let mut pc = 0;
    let mut depth = 0usize;
    while pc < code.len() {
        let opcode = code[pc];
        let op = match opcode {
            0x00 => break,
            0x01 => Op::Add,
            0x03 => Op::Sub,
            0x50 => Op::Pop,
            0x5f => Op::Push([0; N_LIMBS]),
            0x60..=0x7f => {
                let n = (opcode - 0x5f) as usize;
                // EVM semantics: an immediate running past end of code is zero-padded on the right.
                let mut imm = vec![0u8; n];
                let avail = code.len().saturating_sub(pc + 1).min(n);
                imm[..avail].copy_from_slice(&code[pc + 1..pc + 1 + avail]);
                pc += n;
                Op::Push(word_from_be_bytes(&imm))
            }
            0x80 => Op::Dup1,
            0x81 => Op::Dup2,
            0x90 => Op::Swap1,
            _ => return Err(ParseError::Unsupported { pc, opcode }),
        };
        let (pops, pushes) = op.pops_pushes();
        if depth < pops { return Err(ParseError::StackUnderflow { pc }); }
        depth = depth - pops + pushes;
        if depth > STACK_DEPTH { return Err(ParseError::StackOverflow { pc }); }
        ops.push(op);
        pc += 1;
    }
    if depth == 0 { return Err(ParseError::EmptyStackAtEnd); }
    Ok(Program { ops })
}

/// Stack window: slot 0 = top. Unused slots are zero.
pub type Stack = [Word; STACK_DEPTH];

/// Execute; returns the stack BEFORE each instruction plus the final stack (len = ops + 1).
pub fn execute(p: &Program) -> Vec<Stack> {
    let mut s: Stack = [[0; N_LIMBS]; STACK_DEPTH];
    let mut out = vec![s];
    let shift_down = |s: &Stack, top: Word| -> Stack { std::array::from_fn(|k| if k == 0 { top } else { s[k - 1] }) };
    let shift_up = |s: &Stack| -> Stack { std::array::from_fn(|k| if k + 1 < STACK_DEPTH { s[k + 1] } else { [0; N_LIMBS] }) };
    for op in &p.ops {
        s = match op {
            Op::Push(w) => shift_down(&s, *w),
            Op::Add => { let r = add_with_carries(&s[0], &s[1]).0; let mut t = shift_up(&s); t[0] = r; t }
            Op::Sub => { let r = sub(&s[0], &s[1]); let mut t = shift_up(&s); t[0] = r; t }
            Op::Pop => shift_up(&s),
            Op::Dup1 => shift_down(&s, s[0]),
            Op::Dup2 => shift_down(&s, s[1]),
            Op::Swap1 => { let mut t = s; t.swap(0, 1); t }
        };
        out.push(s);
    }
    out
}

/// Result of running the program: top of stack at the end (the public output).
pub fn run(code: &[u8]) -> Result<Word, ParseError> {
    let p = parse(code)?;
    Ok(execute(&p).last().unwrap()[0])
}
