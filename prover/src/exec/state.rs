//! Pre-state snapshot + block/tx environment, loaded from the JSON the Foundry
//! harness writes (`vm.dumpState` + `<step>.tx.json`, see `solidity/test/GoldenFlow.t.sol`).

use super::{keccak, Word};
use serde_json::Value;
use std::collections::HashMap;

pub type Address = [u8; 20];

#[derive(Clone, Debug, Default)]
pub struct Account {
    pub nonce: u64,
    pub balance: Word,
    pub code: Vec<u8>,
    pub storage: HashMap<Word, Word>,
}

impl Account {
    /// EIP-161 empty.
    pub fn is_empty(&self) -> bool {
        self.nonce == 0 && self.balance.is_zero() && self.code.is_empty()
    }
    pub fn code_hash(&self) -> [u8; 32] {
        keccak(&self.code)
    }
}

#[derive(Clone, Debug, Default)]
pub struct State {
    pub accounts: HashMap<Address, Account>,
}

#[derive(Clone, Debug)]
pub struct BlockEnv {
    pub chain_id: u64,
    pub number: Word,
    pub timestamp: Word,
    pub basefee: Word,
    pub blob_basefee: Word,
    pub gas_limit: u64,
    pub coinbase: Address,
    pub prevrandao: Word,
    pub gas_price: Word,
    /// Hashes of the 256 most recent blocks (number -> hash); BLOCKHASH outside -> 0.
    pub block_hashes: HashMap<u64, Word>,
}

impl BlockEnv {
    pub fn block_hash(&self, n: Word) -> Word {
        if n >= self.number || self.number - n > Word::from(256) {
            return Word::ZERO;
        }
        self.block_hashes.get(&n.to::<u64>()).copied().unwrap_or(Word::ZERO)
    }
}

#[derive(Clone, Debug)]
pub struct Tx {
    pub caller: Address,
    pub to: Address,
    pub data: Vec<u8>,
    pub gas_limit: u64,
}

pub fn parse_hex(s: &str) -> Vec<u8> {
    let s = s.trim_start_matches("0x");
    let s = if s.len() % 2 == 1 { format!("0{s}") } else { s.to_string() };
    hex::decode(s).expect("hex")
}

pub fn parse_word(v: &Value) -> Word {
    match v {
        Value::String(s) if s.starts_with("0x") => {
            let b = parse_hex(s);
            let mut buf = [0u8; 32];
            buf[32 - b.len()..].copy_from_slice(&b);
            Word::from_be_bytes(buf)
        }
        Value::String(s) => s.parse::<Word>().expect("dec"),
        Value::Number(n) => Word::from(n.as_u64().expect("u64")),
        _ => panic!("word: {v}"),
    }
}

pub fn parse_addr(v: &Value) -> Address {
    let b = parse_hex(v.as_str().expect("addr"));
    let mut a = [0u8; 20];
    a[20 - b.len()..].copy_from_slice(&b);
    a
}

impl State {
    /// Foundry `vm.dumpState` format: `{ "0xaddr": {nonce, balance, code, storage{slot: value}} }`.
    pub fn from_dump_json(s: &str) -> Self {
        let v: Value = serde_json::from_str(s).expect("state json");
        let mut accounts = HashMap::new();
        for (k, a) in v.as_object().expect("object") {
            let addr = parse_addr(&Value::String(k.clone()));
            let mut storage = HashMap::new();
            if let Some(st) = a.get("storage").and_then(|x| x.as_object()) {
                for (sk, sv) in st {
                    storage.insert(parse_word(&Value::String(sk.clone())), parse_word(sv));
                }
            }
            accounts.insert(
                addr,
                Account {
                    nonce: parse_word(&a["nonce"]).to::<u64>(),
                    balance: parse_word(&a["balance"]),
                    code: parse_hex(a["code"].as_str().unwrap_or("0x")),
                    storage,
                },
            );
        }
        State { accounts }
    }
}

impl State {
    /// Execution witness written by the Foundry harness (`GoldenFlow.t.sol::_writePrestate`):
    /// `A <addr> <nonce> <balance> <code>` and `S <addr> <slot> <value>` lines. Slots not
    /// listed are not part of the witness (a read of one would be a prover error).
    pub fn from_prestate_txt(s: &str) -> Self {
        let mut st = State::default();
        for line in s.lines().filter(|l| !l.trim().is_empty()) {
            let f: Vec<&str> = line.split_whitespace().collect();
            match f[0] {
                "A" => {
                    let a = parse_addr(&Value::String(f[1].into()));
                    st.accounts.entry(a).or_insert_with(|| Account {
                        nonce: f[2].parse().expect("nonce"),
                        balance: f[3].parse::<Word>().expect("balance"),
                        code: parse_hex(f.get(4).copied().unwrap_or("0x")),
                        storage: HashMap::new(),
                    });
                }
                "S" => {
                    let a = parse_addr(&Value::String(f[1].into()));
                    let k = parse_word(&Value::String(f[2].into()));
                    let v = parse_word(&Value::String(f[3].into()));
                    let acc = st.accounts.entry(a).or_default();
                    let prev = acc.storage.insert(k, v);
                    assert!(prev.is_none() || prev == Some(v), "inconsistent witness for slot");
                }
                _ => panic!("bad witness line"),
            }
        }
        st
    }
}

/// `<step>.tx.json` -> (env, tx, expected output). The call is made from `origin`
/// (the derive never reads CALLER; an EOA sender keeps revm's EIP-3607 check happy).
pub fn load_tx_json(s: &str, gas_limit: u64) -> (BlockEnv, Tx, Vec<u8>) {
    let v: Value = serde_json::from_str(s).expect("tx json");
    let env = BlockEnv {
        chain_id: parse_word(&v["chain_id"]).to::<u64>(),
        number: parse_word(&v["number"]),
        timestamp: parse_word(&v["timestamp"]),
        basefee: parse_word(&v["basefee"]),
        blob_basefee: Word::from(1),
        gas_limit: parse_word(&v["gas_limit"]).to::<u64>(),
        coinbase: parse_addr(&v["coinbase"]),
        prevrandao: parse_word(&v["prevrandao"]),
        gas_price: Word::ZERO,
        block_hashes: HashMap::new(),
    };
    let tx = Tx {
        caller: parse_addr(&v["origin"]),
        to: parse_addr(&v["to"]),
        data: parse_hex(v["data"].as_str().unwrap()),
        gas_limit,
    };
    (env, tx, parse_hex(v["output"].as_str().unwrap()))
}
