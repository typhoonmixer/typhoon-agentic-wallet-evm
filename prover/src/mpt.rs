//! M16: Ethereum Merkle-Patricia tries (witness side) — RLP, the secure state / storage tries,
//! roots and `eth_getProof`-style proofs (the list of RLP nodes from the root along the key's
//! path). The in-proof verifier is the public virtual code `virtual/state.yul`; this module
//! builds its private input. Cross-checked against anvil's `eth_getProof` / state roots
//! (`tests/mpt.rs`).
use crate::exec::{Word, keccak};
use std::collections::BTreeMap;

// ───────────────────────────── RLP ─────────────────────────────

pub fn rlp_bytes(b: &[u8]) -> Vec<u8> {
    if b.len() == 1 && b[0] < 0x80 {
        return b.to_vec();
    }
    let mut v = rlp_len(0x80, b.len());
    v.extend_from_slice(b);
    v
}
pub fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let n: usize = items.iter().map(|x| x.len()).sum();
    let mut v = rlp_len(0xc0, n);
    for x in items {
        v.extend_from_slice(x);
    }
    v
}
fn rlp_len(base: u8, n: usize) -> Vec<u8> {
    if n < 56 {
        vec![base + n as u8]
    } else {
        let be: Vec<u8> = (n as u64).to_be_bytes().iter().copied().skip_while(|&x| x == 0).collect();
        let mut v = vec![base + 55 + be.len() as u8];
        v.extend(be);
        v
    }
}
/// Minimal big-endian bytes of an integer (empty for 0).
pub fn be_min(w: Word) -> Vec<u8> {
    w.to_be_bytes::<32>().iter().copied().skip_while(|&x| x == 0).collect()
}

/// One decoded RLP item: (is_list, payload, total encoded length).
pub fn rlp_item(b: &[u8]) -> Option<(bool, &[u8], usize)> {
    let b0 = *b.first()?;
    let (list, hl, pl) = match b0 {
        0x00..=0x7f => return Some((false, &b[..1], 1)),
        0x80..=0xb7 => (false, 1, (b0 - 0x80) as usize),
        0xb8..=0xbf => {
            let ll = (b0 - 0xb7) as usize;
            (false, 1 + ll, be_usize(b.get(1..1 + ll)?))
        }
        0xc0..=0xf7 => (true, 1, (b0 - 0xc0) as usize),
        _ => {
            let ll = (b0 - 0xf7) as usize;
            (true, 1 + ll, be_usize(b.get(1..1 + ll)?))
        }
    };
    Some((list, b.get(hl..hl + pl)?, hl + pl))
}
fn be_usize(b: &[u8]) -> usize {
    b.iter().fold(0usize, |a, &x| (a << 8) | x as usize)
}
/// The items of an RLP list payload.
pub fn rlp_items(mut p: &[u8]) -> Option<Vec<(bool, &[u8], &[u8])>> {
    let mut v = vec![];
    while !p.is_empty() {
        let (l, pl, n) = rlp_item(p)?;
        v.push((l, pl, &p[..n]));
        p = &p[n..];
    }
    Some(v)
}

// ───────────────────────────── trie ─────────────────────────────

pub const EMPTY_ROOT: [u8; 32] = [
    0x56, 0xe8, 0x1f, 0x17, 0x1b, 0xcc, 0x55, 0xa6, 0xff, 0x83, 0x45, 0xe6, 0x92, 0xc0, 0xf8, 0x6e, 0x5b, 0x48, 0xe0, 0x1b, 0x99, 0x6c, 0xad, 0xc0, 0x01, 0x62, 0x2f, 0xb5, 0xe3, 0x63, 0xb4, 0x21,
];

fn nibbles(k: &[u8]) -> Vec<u8> {
    k.iter().flat_map(|&b| [b >> 4, b & 15]).collect()
}
/// Hex-prefix encoding of a nibble path (leaf flag 2, odd flag 1).
pub fn hp(path: &[u8], leaf: bool) -> Vec<u8> {
    let f = 2 * leaf as u8 + (path.len() % 2) as u8;
    let mut v = vec![];
    if path.len() % 2 == 1 {
        v.push((f << 4) | path[0]);
        for c in path[1..].chunks(2) {
            v.push((c[0] << 4) | c[1]);
        }
    } else {
        v.push(f << 4);
        for c in path.chunks(2) {
            v.push((c[0] << 4) | c[1]);
        }
    }
    v
}

/// A trie over fixed-length (32-byte hashed) keys, rebuilt from the sorted key set.
#[derive(Default, Clone)]
pub struct Trie {
    /// nibble path (64 nibbles) -> leaf value (the bytes stored, e.g. RLP of the slot value)
    pub kv: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// Reference to a node from its parent: the node RLP if < 32 bytes, else RLP(keccak(node)).
fn node_ref(enc: &[u8]) -> Vec<u8> {
    if enc.len() < 32 { enc.to_vec() } else { rlp_bytes(&keccak(enc)) }
}

impl Trie {
    pub fn insert(&mut self, hashed_key: [u8; 32], value: Vec<u8>) {
        assert!(!value.is_empty(), "empty values are absent keys");
        self.kv.insert(nibbles(&hashed_key), value);
    }
    /// Encoding of the sub-trie over `keys` (all sharing the first `depth` nibbles); appends the
    /// encodings of nodes on `path` (the key being proven) to `proof`.
    fn enc(&self, keys: &[(&Vec<u8>, &Vec<u8>)], depth: usize, path: Option<&[u8]>, proof: &mut Vec<Vec<u8>>) -> Vec<u8> {
        // a node on the proven path is listed if it is referenced by hash (≥ 32 bytes) or is
        // the root; a node inlined in its parent is part of the parent's bytes (geth does the
        // same; the in-proof verifier rejects inline children — they need a 9+ deep secure trie)
        let on = |proof: &mut Vec<Vec<u8>>, e: &Vec<u8>| {
            if path.is_some() && (e.len() >= 32 || depth == 0) {
                proof.push(e.clone());
            }
        };
        if keys.len() == 1 {
            let (k, v) = keys[0];
            let e = rlp_list(&[rlp_bytes(&hp(&k[depth..], true)), rlp_bytes(v)]);
            on(proof, &e);
            return e;
        }
        // longest common prefix beyond depth
        let (first, last) = (keys[0].0, keys[keys.len() - 1].0);
        let mut cp = depth;
        while cp < first.len() && first[cp] == last[cp] {
            cp += 1;
        }
        if cp > depth {
            // extension
            let mut sub = vec![];
            let follows = path.is_some_and(|p| p[depth..cp] == first[depth..cp]);
            let child = self.enc(keys, cp, if follows { path } else { None }, &mut sub);
            let e = rlp_list(&[rlp_bytes(&hp(&first[depth..cp], false)), node_ref(&child)]);
            on(proof, &e);
            proof.extend(sub);
            return e;
        }
        // branch on nibble `depth`
        let mut items = vec![];
        let mut sub = vec![];
        for n in 0..16u8 {
            let lo = keys.partition_point(|x| x.0[depth] < n);
            let hi = keys.partition_point(|x| x.0[depth] <= n);
            if lo == hi {
                items.push(rlp_bytes(&[]));
                continue;
            }
            let follows = path.is_some_and(|p| p[depth] == n);
            let child = self.enc(&keys[lo..hi], depth + 1, if follows { path } else { None }, &mut sub);
            items.push(node_ref(&child));
        }
        items.push(rlp_bytes(&[]));
        let e = rlp_list(&items);
        on(proof, &e);
        proof.extend(sub);
        e
    }
    pub fn root(&self) -> [u8; 32] {
        if self.kv.is_empty() {
            return EMPTY_ROOT;
        }
        let keys: Vec<_> = self.kv.iter().collect();
        keccak(&self.enc(&keys, 0, None, &mut vec![]))
    }
    /// `eth_getProof` nodes for a hashed key (inclusion or exclusion), root first.
    pub fn proof(&self, hashed_key: [u8; 32]) -> Vec<Vec<u8>> {
        if self.kv.is_empty() {
            return vec![];
        }
        let p = nibbles(&hashed_key);
        let keys: Vec<_> = self.kv.iter().collect();
        let mut proof = vec![];
        self.enc(&keys, 0, Some(&p), &mut proof);
        proof
    }
}

/// Reference walk of a proof (native mirror of `virtual/state.yul`): the value at the hashed
/// key (None = absent) or an error.
pub fn verify_proof(root: [u8; 32], hashed_key: [u8; 32], proof: &[Vec<u8>]) -> Result<Option<Vec<u8>>, String> {
    if proof.is_empty() {
        return if root == EMPTY_ROOT { Ok(None) } else { Err("empty proof for a non-empty trie".into()) };
    }
    let key = nibbles(&hashed_key);
    let mut want = root.to_vec();
    let mut nib = 0;
    for (i, node) in proof.iter().enumerate() {
        if keccak(node).to_vec() != want {
            return Err(format!("node {i}: hash mismatch"));
        }
        let (list, payload, n) = rlp_item(node).ok_or("bad rlp")?;
        if !list || n != node.len() {
            return Err("node is not one rlp list".into());
        }
        let items = rlp_items(payload).ok_or("bad rlp items")?;
        let last = i + 1 == proof.len();
        match items.len() {
            17 => {
                if nib >= 64 {
                    return Err("branch below the key length".into());
                }
                let (l, c, _) = items[key[nib] as usize];
                if l {
                    return Err("inline child".into());
                }
                if c.is_empty() {
                    return if last { Ok(None) } else { Err("nodes after an absent branch slot".into()) };
                }
                if c.len() != 32 {
                    return Err("child reference is not a hash".into());
                }
                want = c.to_vec();
                nib += 1;
            }
            2 => {
                let (l0, p0, _) = items[0];
                if l0 || p0.is_empty() {
                    return Err("bad path".into());
                }
                let fl = p0[0] >> 4;
                if fl > 3 {
                    return Err("bad hex-prefix flag".into());
                }
                let mut path: Vec<u8> = if fl % 2 == 1 { vec![p0[0] & 15] } else {
                    if p0[0] & 15 != 0 {
                        return Err("bad hex-prefix padding".into());
                    }
                    vec![]
                };
                path.extend(nibbles(&p0[1..]));
                let matches = nib + path.len() <= 64 && key[nib..nib + path.len()] == path[..];
                if fl >= 2 {
                    // leaf
                    if !last {
                        return Err("nodes after a leaf".into());
                    }
                    let (l1, v, _) = items[1];
                    if l1 {
                        return Err("leaf value is a list".into());
                    }
                    return Ok(if matches && nib + path.len() == 64 { Some(v.to_vec()) } else { None });
                }
                if !matches {
                    return if last { Ok(None) } else { Err("nodes after a divergent extension".into()) };
                }
                let (l1, c, _) = items[1];
                if l1 || c.len() != 32 {
                    return Err("extension child is not a hash".into());
                }
                want = c.to_vec();
                nib += path.len();
            }
            _ => return Err("node with neither 2 nor 17 items".into()),
        }
    }
    Err("proof ends inside the trie".into())
}

// ───────────────────────────── world state ─────────────────────────────

#[derive(Clone, Debug, Default)]
pub struct Account {
    pub nonce: u64,
    pub balance: Word,
    pub code: Vec<u8>,
    pub storage: BTreeMap<Word, Word>,
}
impl Account {
    pub fn storage_trie(&self) -> Trie {
        let mut t = Trie::default();
        for (k, v) in &self.storage {
            if !v.is_zero() {
                t.insert(keccak(&k.to_be_bytes::<32>()), rlp_bytes(&be_min(*v)));
            }
        }
        t
    }
    pub fn rlp(&self) -> Vec<u8> {
        rlp_list(&[
            rlp_bytes(&be_min(Word::from(self.nonce))),
            rlp_bytes(&be_min(self.balance)),
            rlp_bytes(&self.storage_trie().root()),
            rlp_bytes(&keccak(&self.code)),
        ])
    }
}
#[derive(Clone, Debug, Default)]
pub struct WorldState {
    pub accounts: BTreeMap<[u8; 20], Account>,
}
impl WorldState {
    pub fn state_trie(&self) -> Trie {
        let mut t = Trie::default();
        for (a, acc) in &self.accounts {
            t.insert(keccak(a), acc.rlp());
        }
        t
    }
    pub fn root(&self) -> [u8; 32] {
        self.state_trie().root()
    }
}

/// Decoded account leaf: (nonce, balance, storage root, code hash).
pub fn decode_account(v: &[u8]) -> Option<(Word, Word, [u8; 32], [u8; 32])> {
    let (l, p, _) = rlp_item(v)?;
    if !l {
        return None;
    }
    let it = rlp_items(p)?;
    if it.len() != 4 || it.iter().any(|x| x.0) {
        return None;
    }
    let w = |b: &[u8]| -> Option<Word> { (b.len() <= 32).then(|| crate::vm::wit::from_be(b)) };
    Some((w(it[0].1)?, w(it[1].1)?, it[2].1.try_into().ok()?, it[3].1.try_into().ok()?))
}

// ───────────────────────────── state-verifier input ─────────────────────────────

/// The PRIVATE calldata of the state verifier (`virtual/state.yul`): every distinct proof node
/// once, the account records (sid = position), the storage records, the derive's calldata,
/// zero-padded to `pad_to` bytes (a fixed public length, so the proof size is not revealed).
/// `accts`: (address, code id the AIR binds to the account's code hash); `slots`: (sid, key).
/// The proofs come from this module's trie of `ws` (Foundry fixtures); on a live chain they come
/// from the node's `eth_getProof` instead: [`state_calldata_from_proofs`] (`src/chain.rs`).
pub fn state_calldata(ws: &WorldState, accts: &[([u8; 20], u32)], slots: &[(u32, Word)], target: [u8; 20], derive_cd: &[u8], pad_to: usize) -> Result<Vec<u8>, String> {
    let st = ws.state_trie();
    let aproofs: Vec<([u8; 20], u32, Vec<Vec<u8>>)> = accts.iter().map(|(a, cid)| (*a, *cid, st.proof(keccak(a)))).collect();
    let storage_tries: Vec<Trie> = accts.iter().map(|(a, _)| ws.accounts.get(a).map(|x| x.storage_trie()).unwrap_or_default()).collect();
    let mut sproofs = vec![];
    for (sid, key) in slots {
        let t = storage_tries.get(*sid as usize).ok_or("slot of an unknown sid")?;
        sproofs.push((*sid, *key, t.proof(keccak(&key.to_be_bytes::<32>()))));
    }
    state_calldata_from_proofs(&aproofs, &sproofs, target, derive_cd, pad_to)
}

/// [`state_calldata`] from given proofs, in the `eth_getProof` format (the RLP nodes from the root
/// along the hashed key): `accts` = (address, code id, the account's proof in the state trie),
/// `slots` = (sid = index into `accts`, key, the slot's proof in that account's storage trie).
/// Node indices are assigned in order of first use (accounts, then slots).
pub fn state_calldata_from_proofs(
    accts: &[([u8; 20], u32, Vec<Vec<u8>>)],
    slots: &[(u32, Word, Vec<Vec<u8>>)],
    target: [u8; 20],
    derive_cd: &[u8],
    pad_to: usize,
) -> Result<Vec<u8>, String> {
    let mut nodes: Vec<Vec<u8>> = vec![];
    let mut index = std::collections::HashMap::new();
    let mut idx = |n: &Vec<u8>, nodes: &mut Vec<Vec<u8>>| -> u32 {
        *index.entry(n.clone()).or_insert_with(|| {
            nodes.push(n.clone());
            nodes.len() as u32 - 1
        })
    };
    let w = |x: u64| Word::from(x).to_be_bytes::<32>().to_vec();
    let mut arec: Vec<u8> = vec![];
    for (a, cid, pr) in accts {
        arec.extend(crate::vm::wit::from_be(a).to_be_bytes::<32>());
        arec.extend(w(*cid as u64));
        arec.extend(w(pr.len() as u64));
        for n in pr {
            arec.extend(w(idx(n, &mut nodes) as u64));
        }
    }
    let mut srec: Vec<u8> = vec![];
    for (sid, key, pr) in slots {
        if *sid as usize >= accts.len() {
            return Err("slot of an unknown sid".into());
        }
        srec.extend(w(*sid as u64));
        srec.extend(key.to_be_bytes::<32>());
        srec.extend(w(pr.len() as u64));
        for n in pr {
            srec.extend(w(idx(n, &mut nodes) as u64));
        }
    }
    let hdr = 9 * 32;
    let dir_off = hdr;
    let mut node_off = dir_off + 64 * nodes.len();
    let mut dir = vec![];
    for n in &nodes {
        dir.extend(w(node_off as u64));
        dir.extend(w(n.len() as u64));
        node_off += n.len().div_ceil(32) * 32;
    }
    let a_off = node_off;
    let s_off = a_off + arec.len();
    let cd_off = s_off + srec.len();
    let mut out = vec![];
    for x in [nodes.len(), dir_off, accts.len(), a_off, slots.len(), s_off, cd_off, derive_cd.len()] {
        out.extend(w(x as u64));
    }
    out.extend(crate::vm::wit::from_be(&target).to_be_bytes::<32>());
    out.extend(dir);
    for n in &nodes {
        out.extend(n);
        out.resize(out.len().div_ceil(32) * 32, 0);
    }
    out.extend(arec);
    out.extend(srec);
    out.extend(derive_cd);
    if out.len() > pad_to {
        return Err(format!("state-verifier input of {} bytes exceeds the capacity {pad_to}", out.len()));
    }
    out.resize(pad_to, 0);
    Ok(out)
}
