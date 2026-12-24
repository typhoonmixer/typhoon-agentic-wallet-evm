//! Proving against a LIVE Ethereum chain (Sepolia; a local anvil as the rehearsal).
//!
//! `p2::anchored_world` rebuilds the block's state trie from Foundry fixtures. On a real chain the
//! state root covers every account of the chain, so the trie cannot be rebuilt: the base block's
//! header and the Merkle-Patricia proofs of the derive's read set come from an Ethereum node
//! (`eth_getBlockByNumber`, `eth_getProof`, `eth_getCode`), as the SNIP-36 runner reads Starknet
//! state from an RPC node.
//!
//! The Typhoon CLI uses call_run to execute a Veil derive on the pool locally (an agent's
//! registration, shield or guarded transfer). Only public code, headers and proofs are requested.
//! The code table is the sorted Veil universe followed by the extension in order: Typhoon's
//! registry, then the shared vault runtime (one program for every vault).
//! JSON-RPC goes through `curl`, so the prover links no TLS stack.
use crate::exec::{keccak, state, Word};
use crate::mpt;
use crate::p2::{self, CD_CAP, STATE_ADDR};
use crate::vm::fam6::NOCODE;
use crate::vm::wit::{self, WAcct, World};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

pub type Address = [u8; 20];

pub fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim().trim_start_matches("0x");
    let s = if s.len() % 2 == 1 { format!("0{s}") } else { s.to_string() };
    hex::decode(&s).map_err(|e| format!("bad hex '{}…': {e}", &s[..s.len().min(16)]))
}

fn str_of<'a>(v: &'a Value, what: &str) -> Result<&'a str, String> {
    v.as_str().ok_or_else(|| format!("{what}: expected a hex string, got {v}"))
}

/// A JSON-RPC quantity ("0x1a") or a decimal number.
pub fn word_of(v: &Value, what: &str) -> Result<Word, String> {
    match v {
        Value::Number(n) => n.as_u64().map(Word::from).ok_or_else(|| format!("{what}: {n}")),
        Value::String(s) if s.starts_with("0x") => Ok(wit::from_be(&unhex(s)?)),
        Value::String(s) => s.parse::<Word>().map_err(|e| format!("{what}: {e}")),
        _ => Err(format!("{what}: expected a quantity, got {v}")),
    }
}

pub fn u64_of(v: &Value, what: &str) -> Result<u64, String> {
    let w = word_of(v, what)?;
    if w > Word::from(u64::MAX) {
        return Err(format!("{what}: {w} does not fit 64 bits"));
    }
    Ok(w.to::<u64>())
}

fn bytes32(v: &Value, what: &str) -> Result<[u8; 32], String> {
    unhex(str_of(v, what)?)?.try_into().map_err(|_| format!("{what}: not 32 bytes"))
}

pub fn address_of(s: &str) -> Result<Address, String> {
    let b = unhex(s)?;
    b.try_into().map_err(|_| format!("'{s}' is not a 20-byte address"))
}

fn word_hex(w: Word) -> String {
    hx(&w.to_be_bytes::<32>())
}

fn block_tag(n: u64) -> String {
    format!("{n:#x}")
}

// ───────────────────────────── JSON-RPC ─────────────────────────────

/// An Ethereum JSON-RPC endpoint (the URL may carry an API key: it is never printed).
pub struct Rpc {
    transport: Transport,
}

/// How a request body reaches the node.
enum Transport {
    /// `curl` (the native binaries: no TLS stack linked)
    Curl(String),
    /// a function given by the caller: request body → response text, `Err` = a transport failure
    /// (retried). The browser prover (`wasm/`): a synchronous XMLHttpRequest in its Web Worker.
    Post(Box<dyn Fn(&str) -> Result<String, String>>),
}

/// The pause before retry `attempt`. wasm32 (the browser prover) cannot block its thread: no pause
/// there (its transport is a synchronous request; the provider's limits are per second anyway).
fn back_off(attempt: u32) {
    #[cfg(not(target_arch = "wasm32"))]
    std::thread::sleep(std::time::Duration::from_millis(250 << attempt));
    #[cfg(target_arch = "wasm32")]
    let _ = attempt;
}

/// An error answer that only means "slow down": per-second quotas and rate limits (OnFinality
/// "Too Many Requests", ZAN "cu limit exceeded; Request too fast per second", -32005), and
/// Alchemy's intermittent "<NETWORK> is not enabled for this app" to calls that succeed when
/// repeated (measured on Sepolia, 1 in 6).
fn throttled(msg: &str) -> bool {
    let lower = msg.to_lowercase();
    ["rate limit", "too many requests", "-32005", "limit exceeded", "too fast", "is not enabled for this app"]
        .iter()
        .any(|s| lower.contains(s))
}

/// Rounds of [`Rpc::batch`]: each one resends only the items still unanswered.
const BATCH_ATTEMPTS: u32 = 12;
/// Calls per JSON-RPC batch request (providers cap batch sizes).
const BATCH_MAX: usize = 32;

impl Rpc {
    pub fn new(url: &str) -> Rpc {
        Rpc { transport: Transport::Curl(url.to_string()) }
    }

    /// An endpoint reached through `post` (JSON-RPC request body → response text; `Err` = transport
    /// failure, retried like curl's).
    pub fn with_post(post: impl Fn(&str) -> Result<String, String> + 'static) -> Rpc {
        Rpc { transport: Transport::Post(Box::new(post)) }
    }

    /// One request: `Ok(Ok(response))`, `Ok(Err(transport failure))` (retried), `Err(..)` fatal.
    fn post(&self, body: &str) -> Result<Result<Vec<u8>, String>, String> {
        match &self.transport {
            Transport::Curl(url) => {
                // Keep provider credentials out of process arguments. Both strings
                // are quoted for curl's config grammar. No user curlrc or globbing.
                if url.chars().any(char::is_control) || !(url.starts_with("https://") || url.starts_with("http://")) {
                    return Err("expected HTTP(S) TYPHOON_EVM_RPC_URL".into());
                }
                let config = format!("url = {}\ndata-binary = {}\n", json!(url), json!(body));
                let mut child = Command::new("curl")
                    .args(["-q", "-gsS", "--max-time", "180", "--proto", "=https,http", "-X", "POST", "-H", "Content-Type: application/json", "--config", "-"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| format!("cannot run curl: {e}"))?;
                child.stdin.take().unwrap().write_all(config.as_bytes()).map_err(|e| format!("curl stdin: {e}"))?;
                let out = child.wait_with_output().map_err(|e| format!("curl: {e}"))?;
                if !out.status.success() {
                    return Ok(Err(String::from_utf8_lossy(&out.stderr).trim().to_string()));
                }
                Ok(Ok(out.stdout))
            }
            Transport::Post(f) => Ok(f(body).map(String::into_bytes)),
        }
    }

    /// One call; transport failures, non-JSON answers (an HTTP error page), rate limiting and the
    /// provider's transient refusals are retried 5 times with back-off.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
        let mut last = String::new();
        for attempt in 0..6u32 {
            if attempt > 0 {
                back_off(attempt);
            }
            let stdout = match self.post(&body)? {
                Ok(o) => o,
                Err(e) => {
                    last = format!("transport error: {e}");
                    continue;
                }
            };
            let v: Value = match serde_json::from_slice(&stdout) {
                Ok(v) => v,
                Err(_) => {
                    last = format!("not a JSON-RPC answer: {}", String::from_utf8_lossy(&stdout).chars().take(160).collect::<String>());
                    continue;
                }
            };
            if let Some(e) = v.get("error") {
                let msg = e.to_string();
                if throttled(&msg) {
                    last = msg;
                    continue;
                }
                return Err(format!("{method}: {msg}"));
            }
            return Ok(v.get("result").cloned().unwrap_or(Value::Null));
        }
        Err(format!("{method}: {last}"))
    }

    /// `method` once per `params` entry, in JSON-RPC batches (replies in any order, matched by id).
    /// Answers already received are kept; items a provider throttles, one by one or as a whole
    /// batch, are sent again after a pause, so a per-second quota slows the read set down instead of
    /// failing it (BSC testnet: a node keeps a block's state for about a minute). An item answered
    /// with any other error, an ambiguous answer (an id repeated or unknown) and a node without
    /// batches all fall back to one [`call`](Self::call) per item, so a batch never changes a result.
    pub fn batch(&self, method: &str, params: &[Value]) -> Result<Vec<Value>, String> {
        let mut results: Vec<Option<Value>> = vec![None; params.len()];
        let mut last = String::new();
        for attempt in 0..BATCH_ATTEMPTS {
            let pending: Vec<usize> = (0..params.len()).filter(|&i| results[i].is_none()).collect();
            if pending.is_empty() {
                break;
            }
            if attempt > 0 {
                back_off(attempt.min(3));
            }
            for chunk in pending.chunks(BATCH_MAX) {
                let mut single: Vec<usize> = vec![];
                if chunk.len() == 1 {
                    single.push(chunk[0]);
                } else {
                    let body: Vec<Value> = chunk
                        .iter()
                        .map(|&i| json!({"jsonrpc": "2.0", "id": i, "method": method, "params": &params[i]}))
                        .collect();
                    let reply = match self.post(&serde_json::to_string(&body).map_err(|e| e.to_string())?)? {
                        Ok(r) => r,
                        Err(e) => {
                            last = format!("transport error: {e}");
                            continue;
                        }
                    };
                    match serde_json::from_slice::<Value>(&reply) {
                        Ok(Value::Array(replies)) => {
                            let mut fresh: HashMap<usize, Value> = HashMap::new();
                            let mut ambiguous = false;
                            for r in replies {
                                let Some(i) = r["id"].as_u64().map(|i| i as usize).filter(|i| chunk.contains(i)) else {
                                    ambiguous = true;
                                    continue;
                                };
                                if fresh.contains_key(&i) || single.contains(&i) {
                                    ambiguous = true;
                                } else if let Some(e) = r.get("error") {
                                    if throttled(&e.to_string()) {
                                        last = e.to_string();
                                    } else {
                                        single.push(i);
                                    }
                                } else if let Some(v) = r.get("result") {
                                    fresh.insert(i, v.clone());
                                } else {
                                    ambiguous = true;
                                }
                            }
                            if ambiguous {
                                single = chunk.to_vec();
                            } else {
                                for (i, v) in fresh {
                                    results[i] = Some(v);
                                }
                            }
                        }
                        Ok(v) if v.get("error").is_some_and(|e| throttled(&e.to_string())) => last = v["error"].to_string(),
                        // no batches here (or an HTTP error page)
                        _ => single = chunk.to_vec(),
                    }
                }
                for i in single {
                    results[i] = Some(self.call(method, params[i].clone())?);
                }
            }
        }
        if results.iter().any(Option::is_none) {
            return Err(format!("{method}: {last}"));
        }
        Ok(results.into_iter().map(Option::unwrap).collect())
    }

    pub fn chain_id(&self) -> Result<u64, String> {
        u64_of(&self.call("eth_chainId", json!([]))?, "eth_chainId")
    }

    pub fn block_number(&self) -> Result<u64, String> {
        u64_of(&self.call("eth_blockNumber", json!([]))?, "eth_blockNumber")
    }

    // Only batch public runtime requests, never private calldata. JSON-RPC
    // replies may arrive in any order. Preserve the exact code-id ordering.
    fn code_batch(&self, addresses: &[Address], block: u64) -> Option<Vec<Vec<u8>>> {
        let requests: Vec<_> = addresses.iter().enumerate().map(|(i, a)| {
            json!({"jsonrpc":"2.0","id":i,"method":"eth_getCode","params":[hx(a),block_tag(block)]})
        }).collect();
        let body = serde_json::to_string(&requests).ok()?;
        let response = self.post(&body).ok()?.ok()?;
        let replies: Vec<Value> = serde_json::from_slice(&response).ok()?;
        if replies.len() != addresses.len() { return None; }
        let mut codes = vec![None; addresses.len()];
        for reply in replies {
            if reply["jsonrpc"] != "2.0" || reply.get("error").is_some() { return None; }
            let id = usize::try_from(reply["id"].as_u64()?).ok()?;
            let slot = codes.get_mut(id)?;
            if slot.is_some() { return None; }
            let hex = reply["result"].as_str()?.strip_prefix("0x")?;
            *slot = Some(hex::decode(hex).ok()?);
        }
        codes.into_iter().collect()
    }

    pub fn code(&self, a: &Address, block: u64) -> Result<Vec<u8>, String> {
        unhex(str_of(&self.call("eth_getCode", json!([hx(a), block_tag(block)]))?, "eth_getCode")?)
    }
}

// ───────────────────────────── block header ─────────────────────────────

/// The base block's header: RLP (what the on-chain verifier hashes and decodes), hash and the
/// fields the statement uses.
#[derive(Clone, Debug)]
pub struct Header {
    pub rlp: Vec<u8>,
    pub hash: [u8; 32],
    pub number: u64,
    pub state_root: [u8; 32],
    pub timestamp: u64,
    /// the rest of the block environment of a call run at this block ([`call_run`]): fields 2
    /// (miner), 9 (gas limit), 13 (mix hash = prevrandao since the merge), 15 (base fee, 0 before
    /// London)
    pub coinbase: Address,
    pub gas_limit: u64,
    pub prevrandao: Word,
    pub base_fee: Word,
}

#[derive(Clone, Copy)]
enum Field {
    Bytes,
    Quantity,
}

/// Header fields in consensus order (frontier .. Amsterdam: EIP-7928 block access list hash, EIP-7843
/// slot number — on Sepolia since its Amsterdam fork). The first 15 always exist; each later one
/// exists from its fork on, so they form a prefix. The order is checked against real blocks: the
/// rebuilt header must hash to the block hash (`header`).
const HEADER_FIELDS: [(&str, Field); 23] = [
    ("parentHash", Field::Bytes),
    ("sha3Uncles", Field::Bytes),
    ("miner", Field::Bytes),
    ("stateRoot", Field::Bytes),
    ("transactionsRoot", Field::Bytes),
    ("receiptsRoot", Field::Bytes),
    ("logsBloom", Field::Bytes),
    ("difficulty", Field::Quantity),
    ("number", Field::Quantity),
    ("gasLimit", Field::Quantity),
    ("gasUsed", Field::Quantity),
    ("timestamp", Field::Quantity),
    ("extraData", Field::Bytes),
    ("mixHash", Field::Bytes),
    ("nonce", Field::Bytes),
    ("baseFeePerGas", Field::Quantity),
    ("withdrawalsRoot", Field::Bytes),
    ("blobGasUsed", Field::Quantity),
    ("excessBlobGas", Field::Quantity),
    ("parentBeaconBlockRoot", Field::Bytes),
    ("requestsHash", Field::Bytes),
    ("blockAccessListHash", Field::Bytes),
    ("slotNumber", Field::Quantity),
];
const MANDATORY_FIELDS: usize = 15;

/// The RLP header rebuilt from `eth_getBlockByNumber` JSON (the caller checks its hash).
fn header_rlp_from_json(b: &Value) -> Result<Vec<u8>, String> {
    let mut items = vec![];
    let mut ended = false;
    for (i, (name, kind)) in HEADER_FIELDS.iter().enumerate() {
        let v = &b[name];
        if v.is_null() {
            if i < MANDATORY_FIELDS {
                return Err(format!("block JSON has no {name}"));
            }
            ended = true;
            continue;
        }
        if ended {
            return Err(format!("block JSON has {name} after a missing optional field"));
        }
        let raw = unhex(str_of(v, name)?)?;
        let enc = match kind {
            Field::Bytes => raw,
            Field::Quantity => raw.iter().copied().skip_while(|&x| x == 0).collect(),
        };
        items.push(mpt::rlp_bytes(&enc));
    }
    Ok(mpt::rlp_list(&items))
}

fn be_u64(b: &[u8], what: &str) -> Result<u64, String> {
    if b.len() > 8 {
        return Err(format!("header {what}: more than 8 bytes"));
    }
    Ok(b.iter().fold(0u64, |a, &x| (a << 8) | x as u64))
}

/// Decode what the statement uses, at the positions `Snip36Verifier.headerFields` reads (3 state
/// root, 8 number, 11 timestamp).
fn parse_header(rlp: Vec<u8>, hash: [u8; 32]) -> Result<Header, String> {
    let (list, payload, n) = mpt::rlp_item(&rlp).ok_or("header: bad RLP")?;
    if !list || n != rlp.len() {
        return Err("header: not one RLP list".into());
    }
    let items = mpt::rlp_items(payload).ok_or("header: bad RLP items")?;
    if items.len() < MANDATORY_FIELDS {
        return Err("header: too few fields".into());
    }
    let state_root: [u8; 32] = items[3].1.try_into().map_err(|_| "header: state root is not 32 bytes")?;
    let coinbase: Address = items[2].1.try_into().map_err(|_| "header: miner is not 20 bytes")?;
    let word = |b: &[u8], what: &str| -> Result<Word, String> { if b.len() > 32 { Err(format!("header {what}: more than 32 bytes")) } else { Ok(wit::from_be(b)) } };
    let base_fee = match items.get(15) {
        Some(x) => word(x.1, "base fee")?,
        None => Word::ZERO,
    };
    Ok(Header {
        number: be_u64(items[8].1, "number")?,
        timestamp: be_u64(items[11].1, "timestamp")?,
        state_root,
        hash,
        coinbase,
        gas_limit: be_u64(items[9].1, "gas limit")?,
        prevrandao: word(items[13].1, "mix hash")?,
        base_fee,
        rlp,
    })
}

/// Block `number`'s header from the node. The rebuilt RLP must hash to the block hash; a chain
/// with header fields this file does not know (a fork after Prague) falls back to
/// `debug_getRawHeader`, checked the same way.
pub fn header(rpc: &Rpc, number: u64) -> Result<Header, String> {
    let b = rpc.call("eth_getBlockByNumber", json!([block_tag(number), false]))?;
    if b.is_null() {
        return Err(format!("block {number} not found"));
    }
    let hash = bytes32(&b["hash"], "block hash")?;
    let rlp = match header_rlp_from_json(&b) {
        Ok(r) if keccak(&r) == hash => r,
        rebuilt => {
            let raw = rpc.call("debug_getRawHeader", json!([block_tag(number)])).map_err(|e| {
                format!(
                    "block {number}: the header rebuilt from eth_getBlockByNumber ({}) does not hash to the block hash, and the node has no debug_getRawHeader ({e}): \
                     the chain has header fields src/chain.rs does not know — add them to HEADER_FIELDS",
                    rebuilt.err().unwrap_or_else(|| "hash mismatch".into())
                )
            })?;
            let raw = unhex(str_of(&raw, "debug_getRawHeader")?)?;
            if keccak(&raw) != hash {
                return Err(format!("block {number}: debug_getRawHeader does not hash to the block hash"));
            }
            raw
        }
    };
    let h = parse_header(rlp, hash)?;
    if h.number != number {
        return Err(format!("block {number}: header says number {}", h.number));
    }
    Ok(h)
}

// ───────────────────────────── eth_getProof ─────────────────────────────

/// An account's proof and its slots' proofs, all checked against the state root.
pub struct AccountProof {
    pub nodes: Vec<Vec<u8>>,
    /// from the proven account leaf (keccak("") / the empty root for an absent account)
    pub code_hash: [u8; 32],
    pub storage_root: [u8; 32],
    /// (key, proven value, nodes) in the order of the requested keys
    pub slots: Vec<(Word, Word, Vec<Vec<u8>>)>,
}

fn nodes_of(v: &Value, what: &str) -> Result<Vec<Vec<u8>>, String> {
    v.as_array().ok_or_else(|| format!("{what}: not an array"))?.iter().map(|n| unhex(str_of(n, what)?)).collect()
}

/// `eth_getProof(a, keys, block)`, every proof walked here exactly as the state verifier walks it
/// in-proof (`mpt::verify_proof`): the code hash, storage root and slot values are taken from the
/// proofs, never from the node's summary fields (which are only cross-checked).
pub fn proof(rpc: &Rpc, a: &Address, keys: &[Word], block: u64, state_root: [u8; 32]) -> Result<AccountProof, String> {
    let r = rpc.call("eth_getProof", proof_params(a, keys, block))?;
    proof_of(&r, a, keys, state_root)
}

fn proof_params(a: &Address, keys: &[Word], block: u64) -> Value {
    json!([hx(a), keys.iter().map(|k| word_hex(*k)).collect::<Vec<_>>(), block_tag(block)])
}

/// Several `eth_getProof`s through [`Rpc::batch`]: a few round trips instead of one per account (on
/// a chain with sub-second blocks a node keeps a base block's state for about a minute). Every proof
/// is checked exactly as [`proof`] checks it.
pub fn proofs(rpc: &Rpc, reqs: &[(Address, Vec<Word>)], block: u64, state_root: [u8; 32]) -> Result<Vec<AccountProof>, String> {
    let params: Vec<Value> = reqs.iter().map(|(a, keys)| proof_params(a, keys, block)).collect();
    let replies = rpc.batch("eth_getProof", &params)?;
    reqs.iter().zip(replies).map(|((a, keys), r)| proof_of(&r, a, keys, state_root)).collect()
}

/// Storage values at `block` for discovery: `eth_getStorageAt` through [`Rpc::batch`] (no trie
/// nodes, so a fraction of eth_getProof's size). Unverified on purpose: the read set they lead to is
/// then proven by [`proofs`], and every proven value must equal the one discovery used.
fn storage_values(rpc: &Rpc, reqs: &[(Address, Vec<Word>)], block: u64) -> Result<Vec<Vec<Word>>, String> {
    let params: Vec<Value> =
        reqs.iter().flat_map(|(a, keys)| keys.iter().map(move |k| json!([hx(a), word_hex(*k), block_tag(block)]))).collect();
    let mut values = rpc.batch("eth_getStorageAt", &params)?.into_iter();
    reqs.iter()
        .map(|(_, keys)| keys.iter().map(|_| word_of(&values.next().unwrap(), "eth_getStorageAt")).collect())
        .collect()
}


fn proof_of(r: &Value, a: &Address, keys: &[Word], state_root: [u8; 32]) -> Result<AccountProof, String> {
    let who = hx(a);
    let nodes = nodes_of(&r["accountProof"], "accountProof")?;
    let leaf = mpt::verify_proof(state_root, keccak(a), &nodes).map_err(|e| format!("account proof of {who}: {e}"))?;
    let (code_hash, storage_root) = match leaf {
        Some(v) => {
            let (_, _, sr, ch) = mpt::decode_account(&v).ok_or_else(|| format!("account proof of {who}: bad account leaf"))?;
            (ch, sr)
        }
        None => (keccak(&[]), mpt::EMPTY_ROOT),
    };
    let sp = r["storageProof"].as_array().ok_or("storageProof: not an array")?;
    let mut by_key: HashMap<Word, &Value> = HashMap::new();
    for e in sp {
        by_key.insert(word_of(&e["key"], "storageProof key")?, e);
    }
    let mut slots = vec![];
    for k in keys {
        let e = by_key.get(k).ok_or_else(|| format!("{who}: no storage proof for slot {}", word_hex(*k)))?;
        let mut n = nodes_of(&e["proof"], "storage proof")?;
        // the empty trie: some nodes answer [0x80] (its root node: keccak(0x80) is the empty root),
        // others []; the state verifier takes the empty trie as 0 nodes
        if storage_root == mpt::EMPTY_ROOT && n.len() == 1 && n[0] == [0x80] {
            n.clear();
        }
        let v = mpt::verify_proof(storage_root, keccak(&k.to_be_bytes::<32>()), &n).map_err(|e| format!("storage proof of {who} slot {}: {e}", word_hex(*k)))?;
        let value = match v {
            None => Word::ZERO,
            Some(rlp) => {
                let (list, payload, _) = mpt::rlp_item(&rlp).ok_or("storage leaf: bad RLP")?;
                if list || payload.len() > 32 {
                    return Err(format!("{who}: bad storage leaf value"));
                }
                wit::from_be(payload)
            }
        };
        if value != word_of(&e["value"], "storage value")? {
            return Err(format!("{who} slot {}: the node's value differs from its own proof", word_hex(*k)));
        }
        slots.push((*k, value, n));
    }
    Ok(AccountProof { nodes, code_hash, storage_root, slots })
}

// ───────────────────────────── deployment ─────────────────────────────

/// What the prover needs of a deployment (`testnet/<network>/deployment.json`, written by
/// `solidity/script/testnet/Deploy.s.sol`): the chain, the pool, and the universe — every
/// contract whose code a derive may run (the public code table; its code fixes the program hash).
pub struct Deployment {
    pub chain_id: u64,
    /// The proof target: Veil's pool.
    pub pool: Address,
    pub universe: Vec<Address>,
    /// Typhoon's compute program: the registry, then the proving vault (proof2-evm `chain.rs`).
    pub extension: Vec<Address>,
    pub layout: p2::Layout,
}

impl Deployment {
    pub fn load(path: &Path) -> Result<Deployment, String> {
        let s = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let v: Value = serde_json::from_str(&s).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_value(&v)
    }

    /// From `deployment.json`'s text (the browser prover gets it from the page).
    pub fn from_json(s: &str) -> Result<Deployment, String> {
        let v: Value = serde_json::from_str(s).map_err(|e| format!("deployment.json: {e}"))?;
        Self::from_value(&v)
    }

    fn from_value(v: &Value) -> Result<Deployment, String> {
        let universe = v["universe"]
            .as_array()
            .ok_or("deployment.json: no universe")?
            .iter()
            .map(|a| address_of(str_of(a, "universe address")?))
            .collect::<Result<Vec<_>, _>>()?;
        let pool = address_of(str_of(&v["pool"], "pool")?)?;
        let extension = match v.get("extension") {
            None | Some(Value::Null) => vec![],
            Some(x) => x
                .as_array()
                .ok_or("deployment: extension is not a list")?
                .iter()
                .map(|a| address_of(str_of(a, "extension address")?))
                .collect::<Result<Vec<_>, _>>()?,
        };
        let layout = match v.get("layout").and_then(Value::as_str) {
            None | Some("stock") => p2::Layout::Stock,
            Some("compute") => p2::Layout::Compute,
            Some(other) => return Err(format!("deployment: unknown layout {other}")),
        };
        let unique: BTreeSet<Address> = extension.iter().copied().collect();
        if !universe.contains(&pool)
            || unique.len() != extension.len()
            || extension.iter().any(|a| universe.contains(a) || *a == [0; 20])
            || universe.len() + extension.len() > 59
        {
            return Err("expected the Veil pool in the universe and distinct extension accounts outside it".into());
        }
        Ok(Deployment { chain_id: u64_of(&v["chain_id"], "chain_id")?, pool, universe, extension, layout })
    }
}

/// The universe's code at `block`, in address order then vault: the order that fixes the code ids, hence the
/// program part. Every universe account must have code.
pub fn universe_codes(rpc: &Rpc, d: &Deployment, block: u64) -> Result<Vec<(Address, Vec<u8>)>, String> {
    // The extension after the sorted universe, in order (registry, then the vault), so that all
    // vaults with the same runtime share one program whatever their addresses.
    let set: BTreeSet<Address> = d.universe.iter().copied().collect();
    let addresses: Vec<_> = set.into_iter().chain(d.extension.iter().copied()).collect();
    let mut result = Vec::with_capacity(addresses.len());
    let mut batch_supported = true;
    for chunk in addresses.chunks(8) {
        let batch = if batch_supported && chunk.len() > 1 { rpc.code_batch(chunk, block) } else { None };
        let codes = match batch {
            Some(codes) => codes,
            None => {
                batch_supported = false;
                chunk.iter().map(|a| rpc.code(a, block)).collect::<Result<Vec<_>, _>>()?
            }
        };
        for (a, code) in chunk.iter().zip(codes) {
            if code.is_empty() {
                return Err(format!("universe account {} has no code at block {block}", hx(a)));
            }
            result.push((*a, code));
        }
    }
    Ok(result)
}

/// The accounts of a block-anchored run, in `p2::anchored_world`'s order: precompiles 0x01 and
/// 0x05 (virtual code), the universe, the state verifier on top.
pub fn anchored_accounts(universe: &[(Address, Vec<u8>)], storage: &HashMap<Address, HashMap<Word, Word>>) -> Vec<WAcct> {
    let virt = |id: u8, code: Vec<u8>| {
        let mut a = [0u8; 20];
        a[19] = id;
        WAcct { addr: a, code, storage: Default::default() }
    };
    let mut v = vec![virt(1, crate::vm::virt::precompile_code(1).unwrap()), virt(5, crate::vm::virt::precompile_code(5).unwrap())];
    v.extend(universe.iter().map(|(a, c)| WAcct { addr: *a, code: c.clone(), storage: storage.get(a).cloned().unwrap_or_default() }));
    v.push(virt(STATE_ADDR, crate::vm::virt::state_code()));
    v
}

/// The program part (58 words, `p2k_sol::program_bytes`) every proof of a deployment carries, and
/// its hash under the outer verification key `vk_root`: what the pool's `ProofConfig.programHash`
/// pins. It depends on the universe's code only — not on the derive, the block or the payload.
pub fn program(universe: &[(Address, Vec<u8>)], vk_root: &[u8; 32]) -> Result<(Vec<u8>, [u8; 32]), String> {
    let accounts = anchored_accounts(universe, &HashMap::new());
    let top = accounts.len() - 1;
    let world = World { accounts, timestamp: Word::ZERO, chainid: Word::ZERO, gasprice: Word::ZERO, anchor: Some(wit::Anchor { root: [0; 32] }) };
    let p = p2::public_input(&world, top, &[])?;
    let words = p2::public_words_for(&p)?;
    let prog = crate::p2k_sol::program_bytes(&words);
    let h = crate::p2k_sol::program_hash(vk_root, &prog);
    Ok((prog, h))
}

// ───────────────────────────── the anchored run ─────────────────────────────

/// A block-anchored derive run on a live chain, ready to prove.
pub struct ChainRun {
    /// precompiles, universe (with the read slots' values), state verifier
    pub world: World,
    pub top: usize,
    /// the state verifier's PRIVATE input (proofs + derive calldata, padded to CD_CAP)
    pub calldata: Vec<u8>,
    /// the public output: uint256(pool) ++ the derive's return data
    pub expected: Vec<u8>,
    pub pool: Address,
    pub header: Header,
    /// read set: (account, code id), (sid, key)
    pub accts: Vec<(Address, u32)>,
    pub slots: Vec<(u32, Word)>,
    pub n_nodes: usize,
    pub node_bytes: usize,
    /// bytes of private input used before padding
    pub input_used: usize,
}

/// The run of the derive call in `run_dir` (`tx.json`, `prestate.txt`, written by the client in
/// fork mode at the base block), anchored to that block of the chain `rpc` serves.
pub fn chain_run(rpc: &Rpc, d: &Deployment, run_dir: &Path) -> Result<ChainRun, String> {
    p2::set_layout(d.layout);
    let read = |f: &str| std::fs::read_to_string(run_dir.join(f)).map_err(|e| format!("{}/{f}: {e}", run_dir.display()));
    let (env, tx, expected) = state::load_tx_json(&read("tx.json")?, 1_000_000_000);
    let pre = state::State::from_prestate_txt(&read("prestate.txt")?);
    let chain = rpc.chain_id()?;
    if chain != d.chain_id || chain != env.chain_id {
        return Err(format!("chain id: node {chain}, deployment {}, client run {}", d.chain_id, env.chain_id));
    }
    if tx.to != d.pool {
        return Err(format!("the derive was called on {}, the deployment's pool is {}", hx(&tx.to), hx(&d.pool)));
    }
    let b = env.number.to::<u64>();
    let header = header(rpc, b)?;
    if Word::from(header.timestamp) != env.timestamp {
        return Err(format!("the client ran the derive with timestamp {}, block {b} has {}", env.timestamp, header.timestamp));
    }
    let universe = universe_codes(rpc, d, b)?;
    // the slot values the client read at block b
    let storage: HashMap<Address, HashMap<Word, Word>> = pre.accounts.iter().filter(|(_, x)| !x.storage.is_empty()).map(|(a, x)| (*a, x.storage.clone())).collect();
    anchored_run(rpc, d, header, &universe, &env, &tx, expected, &storage)
}

/// The rest of a live-chain run, given the call (`env`, `tx`), its output and the slot values it
/// read at block `header.number` ([`chain_run`]: the client's fork run; [`call_run`]: discovered
/// from the node): pass 1 on the AIR's witness generator (its output must be `expected`), the read
/// set's proofs from the node checked against the header's state root, the block-anchored world.
#[allow(clippy::too_many_arguments)]
fn anchored_run(
    rpc: &Rpc,
    d: &Deployment,
    header: Header,
    universe: &[(Address, Vec<u8>)],
    env: &state::BlockEnv,
    tx: &state::Tx,
    expected: Vec<u8>,
    storage: &HashMap<Address, HashMap<Word, Word>>,
) -> Result<ChainRun, String> {
    let b = header.number;
    let code_of: HashMap<Address, &Vec<u8>> = universe.iter().map(|(a, c)| (*a, c)).collect();

    // pass 1: the derive on public tables (the universe and the client's values) gives the exact
    // read set; its output must be the client's
    let real: Vec<WAcct> = universe.iter().map(|(a, c)| WAcct { addr: *a, code: c.clone(), storage: storage.get(a).cloned().unwrap_or_default() }).collect();
    let top1 = real.iter().position(|x| x.addr == d.pool).ok_or("the pool is not in the deployment's universe")?;
    let w1 = World { accounts: real, timestamp: env.timestamp, chainid: Word::from(env.chain_id), gasprice: Word::ZERO, anchor: None };
    let wit1 = wit::run_world(&w1, top1, tx.data.clone(), 50_000_000).map_err(|e| format!("pass 1 (the derive on the AIR's witness generator): {e:?}"))?;
    let p1 = wit1.pubin.as_ref().unwrap();
    if p1.output != expected {
        return Err("pass 1: the AIR's run of the derive differs from the client's (tx.json output)".into());
    }
    let mut touched: BTreeSet<Address> = wit1.touched.iter().filter(|a| !wit::is_virtual(a)).copied().collect();
    touched.insert(d.pool);
    let accounts0 = anchored_accounts(&universe, &HashMap::new());
    let mut cid = HashMap::new();
    let mut n = 0u32;
    for a in &accounts0 {
        if !a.code.is_empty() {
            cid.insert(a.addr, n);
            n += 1;
        }
    }
    let accts: Vec<(Address, u32)> = touched.iter().map(|a| (*a, cid.get(a).copied().unwrap_or(NOCODE))).collect();
    let mut slots = vec![];
    for (sid1, key, _) in &p1.store {
        let a = w1.accounts[*sid1 as usize].addr;
        let sid = accts.iter().position(|x| x.0 == a).ok_or_else(|| format!("storage read of {} which the derive never called", hx(&a)))? as u32;
        slots.push((sid, *key));
    }
    slots.sort();
    slots.dedup();

    // the read set's proofs from the node, each checked against the header's state root
    let mut aproofs = vec![];
    let mut sproofs = vec![];
    let reqs: Vec<(Address, Vec<Word>)> = accts
        .iter()
        .enumerate()
        .map(|(sid, (a, _))| (*a, slots.iter().filter(|s| s.0 as usize == sid).map(|s| s.1).collect()))
        .collect();
    let fetched = proofs(rpc, &reqs, b, header.state_root)?;
    for ((sid, (a, c)), pr) in accts.iter().enumerate().zip(fetched) {
        let want = match code_of.get(a) {
            Some(code) => keccak(code),
            None => keccak(&[]),
        };
        if pr.code_hash != want {
            return Err(if *c == NOCODE {
                format!("{} has code on chain but is not in the deployment's universe: add it to deployment.json and re-pin the program hash", hx(a))
            } else {
                format!("{}: on-chain code hash differs from the universe's code", hx(a))
            });
        }
        for (k, v, nodes) in pr.slots {
            let used = storage.get(a).and_then(|s| s.get(&k)).copied().unwrap_or(Word::ZERO);
            if v != used {
                return Err(format!("{} slot {}: proven value {v:#x} differs from the client's {used:#x}", hx(a), word_hex(k)));
            }
            sproofs.push((sid as u32, k, nodes));
        }
        aproofs.push((*a, *c, pr.nodes));
    }
    let calldata = mpt::state_calldata_from_proofs(&aproofs, &sproofs, d.pool, &tx.data, CD_CAP as usize)?;
    let mut distinct = BTreeSet::new();
    for n in aproofs.iter().flat_map(|x| x.2.iter()).chain(sproofs.iter().flat_map(|x| x.2.iter())) {
        distinct.insert(n.clone());
    }
    let n_nodes = distinct.len();
    let node_bytes = distinct.iter().map(|n| n.len()).sum();
    let input_used = calldata.len() - calldata.iter().rev().take_while(|&&x| x == 0).count();

    // pass 2 world: the anchored run the proof is made of
    let accounts = anchored_accounts(&universe, &storage);
    let top = accounts.len() - 1;
    let world = World { accounts, timestamp: env.timestamp, chainid: Word::from(env.chain_id), gasprice: Word::ZERO, anchor: Some(wit::Anchor { root: header.state_root }) };
    let mut out = wit::from_be(&d.pool).to_be_bytes::<32>().to_vec();
    out.extend(expected);
    Ok(ChainRun { world, top, calldata, expected: out, pool: d.pool, header, accts, slots, n_nodes, node_bytes, input_used })
}

// ───────────────────────────── a call made by the prover itself ─────────────────────────────

/// Rounds [`discover_storage`] may take (each one reads at least one new slot).
const MAX_DISCOVERY_ROUNDS: usize = 512;

/// The state verifier's virtual address: in every proof it is the pool's caller.
fn state_verifier_address() -> Address {
    let mut a = [0u8; 20];
    a[19] = STATE_ADDR;
    a
}

/// The storage a call reads at block `header.number`, discovered from the node — for the browser
/// prover, which has no client fork run (`prestate.txt`): the call is executed by the reference
/// executor (`exec`, Cancun) on the universe's code with the slot values known so far (0 for one not
/// known yet); every slot it read that is not known is fetched with `eth_getProof`, its value taken
/// from the proof walked against the header's state root ([`proof`]); repeat until a run reads only
/// known slots. That run is the call at the block: every value it read is the block's. Returns the
/// values, that run (output, or a revert) and the number of runs.
pub fn discover_storage(
    rpc: &Rpc,
    universe: &[(Address, Vec<u8>)],
    header: &Header,
    env: &state::BlockEnv,
    tx: &state::Tx,
) -> Result<(HashMap<Address, HashMap<Word, Word>>, crate::exec::ExecResult, usize), String> {
    let mut known: HashMap<Address, HashMap<Word, Word>> = HashMap::new();
    for round in 1..=MAX_DISCOVERY_ROUNDS {
        let mut st = state::State::default();
        for (a, code) in universe {
            let storage = known.get(a).cloned().unwrap_or_default();
            st.accounts.insert(*a, state::Account { nonce: 1, balance: Word::ZERO, code: code.clone(), storage });
        }
        let r = crate::exec::execute(&st, env, tx, &crate::exec::Options::default());
        let mut missing: std::collections::BTreeMap<Address, BTreeSet<Word>> = Default::default();
        for rd in &r.storage_reads {
            if !known.get(&rd.address).is_some_and(|m| m.contains_key(&rd.slot)) {
                missing.entry(rd.address).or_default().insert(rd.slot);
            }
        }
        if missing.is_empty() {
            return Ok((known, r, round));
        }
        let reqs: Vec<(Address, Vec<Word>)> = missing.into_iter().map(|(a, keys)| (a, keys.into_iter().collect())).collect();
        for ((a, keys), values) in reqs.iter().zip(storage_values(rpc, &reqs, header.number)?) {
            let m = known.entry(*a).or_default();
            for (k, v) in keys.iter().zip(values) {
                m.insert(*k, v);
            }
        }
    }
    Err(format!("the call's read set did not settle in {MAX_DISCOVERY_ROUNDS} runs"))
}

/// Why a call failed: the `Error(string)` / `Panic(uint256)` of its revert data, or its halt.
pub fn revert_reason(r: &crate::exec::ExecResult) -> String {
    if let Some(h) = &r.halt {
        return format!("{h:?}");
    }
    let o = &r.output;
    if o.len() >= 68 && o[..4] == [0x08, 0xc3, 0x79, 0xa0] {
        let len = wit::from_be(&o[36..68]);
        if len <= Word::from(o.len() - 68) {
            let n = len.to::<u64>() as usize;
            return String::from_utf8_lossy(&o[68..68 + n]).into_owned();
        }
    }
    if o.len() == 36 && o[..4] == [0x4e, 0x48, 0x7b, 0x71] {
        return format!("Panic(0x{:x})", wit::from_be(&o[4..36]));
    }
    if o.is_empty() { "no revert data".into() } else { format!("revert data {}", hx(o)) }
}

/// A derive call the prover makes itself, at block `block` (None: the node's latest) — the
/// browser prover (`wasm/`): `data` is the derive's calldata on the pool (the dApp builds it, the
/// user's signature included). No client fork run: the read set is discovered from the node
/// ([`discover_storage`]) and the output is the executor's (a refused derive is reported with its
/// revert string); then exactly as [`chain_run`]: pass 1 on the AIR's witness generator (must give
/// the same output), the read set's proofs, the block-anchored world. Returns the run and the
/// number of discovery runs.
pub fn call_run(rpc: &Rpc, d: &Deployment, data: &[u8], block: Option<u64>) -> Result<(ChainRun, usize), String> {
    p2::set_layout(d.layout);
    let chain = rpc.chain_id()?;
    if chain != d.chain_id {
        return Err(format!("chain id: node {chain}, deployment {}", d.chain_id));
    }
    let b = match block {
        Some(b) => b,
        None => rpc.block_number()?,
    };
    let header = header(rpc, b)?;
    let universe = universe_codes(rpc, d, b)?;
    let env = state::BlockEnv {
        chain_id: chain,
        number: Word::from(b),
        timestamp: Word::from(header.timestamp),
        basefee: header.base_fee,
        blob_basefee: Word::from(1),
        gas_limit: header.gas_limit,
        coinbase: header.coinbase,
        prevrandao: header.prevrandao,
        // DERIVE_ONLY_IN_PROOF: a derive runs with gas price 0, as in the proof
        gas_price: Word::ZERO,
        block_hashes: HashMap::new(),
    };
    let tx = state::Tx { caller: state_verifier_address(), to: d.pool, data: data.to_vec(), gas_limit: 1_000_000_000 };
    let (storage, r, rounds) = discover_storage(rpc, &universe, &header, &env, &tx)?;
    if !r.success {
        return Err(format!("the derive call {} at block {b}: {}", if r.reverted { "reverts" } else { "halts" }, revert_reason(&r)));
    }
    let run = anchored_run(rpc, d, header, &universe, &env, &tx, r.output, &storage)?;
    Ok((run, rounds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typhoon_code_order_is_stable_across_reversed_batch_replies() {
        let rpc = Rpc::with_post(|s| {
            let req: Vec<Value> = serde_json::from_str(s).unwrap();
            let replies: Vec<_> = req.iter().rev().map(|r| {
                assert_eq!(r["method"], "eth_getCode");
                assert_eq!(r["params"][1], "0x61");
                json!({"jsonrpc":"2.0","id":r["id"],"result":r["params"][0]})
            }).collect();
            Ok(serde_json::to_string(&replies).unwrap())
        });
        let deployment = Deployment { chain_id: 97, pool: [2;20], universe: (2..17).rev().map(|i| [i;20]).collect(), extension: vec![[1;20]], layout: p2::Layout::Compute };
        let result = universe_codes(&rpc, &deployment, 97).unwrap();
        let expected: Vec<_> = (2..17).chain([1]).map(|i| ([i;20], vec![i;20])).collect();
        assert_eq!(result, expected);
    }

    /// A per-second quota (ZAN's answer, verbatim) throttles part of a batch: the answers received
    /// are kept and only the throttled items are sent again.
    #[test]
    fn batch_resends_only_throttled_items() {
        let sent = std::rc::Rc::new(std::cell::RefCell::new(Vec::<Vec<u64>>::new()));
        let log = sent.clone();
        let rpc = Rpc::with_post(move |s| {
            let req: Vec<Value> = serde_json::from_str(s).unwrap();
            let ids: Vec<u64> = req.iter().map(|r| r["id"].as_u64().unwrap()).collect();
            let first = log.borrow().is_empty();
            log.borrow_mut().push(ids);
            let replies: Vec<Value> = req.iter().map(|r| {
                let i = r["id"].as_u64().unwrap();
                if first && i % 2 == 1 {
                    json!({"jsonrpc":"2.0","id":i,"error":{"code":-32011,"message":"cu limit exceeded; Request too fast per second. Please visit https://zan.top/ and register to unlock more."}})
                } else {
                    json!({"jsonrpc":"2.0","id":i,"result":r["params"][1]})
                }
            }).collect();
            Ok(serde_json::to_string(&replies).unwrap())
        });
        let params: Vec<Value> = (0..5).map(|i| json!(["0x01", format!("0x{i}"), "latest"])).collect();
        let got = rpc.batch("eth_getStorageAt", &params).unwrap();
        assert_eq!(got, (0..5).map(|i| json!(format!("0x{i}"))).collect::<Vec<_>>());
        assert_eq!(*sent.borrow(), vec![vec![0, 1, 2, 3, 4], vec![1, 3]]);
    }

    /// A whole batch refused for its rate (OnFinality's answer) is sent again after a pause.
    #[test]
    fn batch_waits_out_a_throttled_batch() {
        let n = std::rc::Rc::new(std::cell::Cell::new(0));
        let count = n.clone();
        let rpc = Rpc::with_post(move |s| {
            count.set(count.get() + 1);
            if count.get() == 1 {
                return Ok(json!({"jsonrpc":"2.0","id":null,"error":{"code":-32029,"message":"Too Many Requests, Please apply an OnFinality API key or contact us to receive a higher rate limit"}}).to_string());
            }
            let req: Vec<Value> = serde_json::from_str(s).unwrap();
            Ok(Value::Array(req.iter().rev().map(|r| json!({"jsonrpc":"2.0","id":r["id"],"result":r["params"][0]})).collect()).to_string())
        });
        let params: Vec<Value> = (0..3).map(|i| json!([i])).collect();
        assert_eq!(rpc.batch("m", &params).unwrap(), vec![json!(0), json!(1), json!(2)]);
        assert_eq!(n.get(), 2);
    }

    /// Any other error answer is the node's real answer: the item is asked alone, and that error is
    /// the result (here: a node that serves proofs for the latest block only).
    #[test]
    fn batch_reports_a_real_error() {
        let rpc = Rpc::with_post(|s| {
            let req: Value = serde_json::from_str(s).unwrap();
            let err = json!({"code":-32602,"message":"distance to target block exceeds maximum proof window"});
            if let Value::Array(req) = req {
                return Ok(Value::Array(req.iter().map(|r| if r["id"] == 1 { json!({"jsonrpc":"2.0","id":1,"error":err}) } else { json!({"jsonrpc":"2.0","id":r["id"],"result":"0x0"}) }).collect()).to_string());
            }
            Ok(json!({"jsonrpc":"2.0","id":1,"error":err}).to_string())
        });
        let e = rpc.batch("eth_getProof", &[json!([0]), json!([1]), json!([2])]).unwrap_err();
        assert!(e.contains("maximum proof window"), "{e}");
    }

    #[test]
    fn ambiguous_batch_falls_back_to_individual_code_reads() {
        let rpc = Rpc::with_post(|s| {
            let req: Value = serde_json::from_str(s).unwrap();
            if req.is_array() {
                return Ok(json!([{"jsonrpc":"2.0","id":0,"result":"0x01"},
                                 {"jsonrpc":"2.0","id":0,"result":"0x02"}]).to_string());
            }
            assert_eq!(req["params"][1], "0x7b");
            Ok(json!({"jsonrpc":"2.0","id":1,"result":"0x42"}).to_string())
        });
        let deployment = Deployment { chain_id: 97, pool: [2;20], universe: vec![[2;20]], extension: vec![[1;20]], layout: p2::Layout::Compute };
        assert_eq!(universe_codes(&rpc, &deployment, 123).unwrap(),
                   vec![([2;20], vec![0x42]), ([1;20], vec![0x42])]);
    }

    /// A header built from JSON fields hashes like the chain's: the mainnet genesis block (frontier
    /// fields only) and the field encoding rules (quantities minimal, bytes as given).
    #[test]
    fn genesis_header_hash() {
        let b = json!({
            "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
            "miner": "0x0000000000000000000000000000000000000000",
            "stateRoot": "0xd7f8974fb5ac78d9ac099b9ad5018bedc2ce0a72dad1827a1709da30580f0544",
            "transactionsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            "receiptsRoot": "0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421",
            "logsBloom": format!("0x{}", "00".repeat(256)),
            "difficulty": "0x400000000",
            "number": "0x0",
            "gasLimit": "0x1388",
            "gasUsed": "0x0",
            "timestamp": "0x0",
            "extraData": "0x11bbe8db4e347b4e8c937c1c8370e4b5ed33adb3db69cbdb7a38e1e50b1b82fa",
            "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "nonce": "0x0000000000000042",
        });
        let rlp = header_rlp_from_json(&b).unwrap();
        let want = unhex("0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3").unwrap();
        assert_eq!(keccak(&rlp).to_vec(), want, "mainnet genesis hash");
        let h = parse_header(rlp, want.try_into().unwrap()).unwrap();
        assert_eq!((h.number, h.timestamp), (0, 0));
        assert_eq!(hx(&h.state_root), "0xd7f8974fb5ac78d9ac099b9ad5018bedc2ce0a72dad1827a1709da30580f0544");
    }

    /// A real Ethereum Sepolia header after its Amsterdam fork (23 fields: EIP-7928
    /// blockAccessListHash, EIP-7843 slotNumber), as eth_getBlockByNumber returned it (reth
    /// v2.10.0, 2026-11-26): rebuilt, it hashes to the block hash — the field order is right.
    #[test]
    fn sepolia_amsterdam_header_hash() {
        let b: Value = serde_json::from_str(include_str!("../tests/fixtures/sepolia_header_12217279.json")).unwrap();
        let rlp = header_rlp_from_json(&b).unwrap();
        let want = unhex(b["hash"].as_str().unwrap()).unwrap();
        assert_eq!(keccak(&rlp).to_vec(), want, "Sepolia block 12217279 hash");
        let h = parse_header(rlp, want.try_into().unwrap()).unwrap();
        assert_eq!(h.number, 12217279);
        assert_eq!(hx(&h.state_root), b["stateRoot"].as_str().unwrap());
        // a field order that moves slotNumber before blockAccessListHash does not hash right
        let mut swapped = b.clone();
        let (x, y) = (b["blockAccessListHash"].clone(), b["slotNumber"].clone());
        swapped["blockAccessListHash"] = y;
        swapped["slotNumber"] = x;
        assert_ne!(keccak(&header_rlp_from_json(&swapped).unwrap()).to_vec(), unhex(b["hash"].as_str().unwrap()).unwrap());
    }
}
