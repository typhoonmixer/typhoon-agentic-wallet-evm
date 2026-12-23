//! Starknet Poseidon (`core::poseidon::poseidon_hash_span`): the hades permutation over the STARK
//! field p = 2^251 + 17·2^192 + 1 (width 3, rate 2, 4 full + 83 partial + 4 full rounds, S-box
//! x^3, MDS [[3,1,1],[1,-1,1],[1,1,-2]]) and its sponge: the SNIP-36 proof facts' hashes off-chain
//! (the L2->L1 message hash `poseidon([from, to, len, ...payload])`, the virtual program hash, the
//! OS config hash) — the same function the pool's settle runs (PoseidonLib) and Starknet's OS uses.
//! Round constants: the table of `solidity/src/lib/StarknetPoseidon.sol`.
//! Checked against Cairo's own message hashes (`tests/poseidon.rs`, golden fixtures).
use crate::exec::Word;
use std::sync::OnceLock;

/// The STARK field prime.
pub fn p() -> Word {
    Word::from_str_radix("800000000000011000000000000000000000000000000000000000000000001", 16).unwrap()
}

fn rc() -> &'static Vec<[Word; 3]> {
    static RC: OnceLock<Vec<[Word; 3]>> = OnceLock::new();
    RC.get_or_init(|| {
        let src = include_str!("../solidity/src/lib/StarknetPoseidon.sol");
        let i = src.find("RC = hex\"").expect("RC table") + 9;
        let j = i + src[i..].find('"').unwrap();
        let hx = &src[i..j];
        assert_eq!(hx.len(), 91 * 3 * 64, "91 rounds x 3 constants");
        let w = |k: usize| Word::from_str_radix(&hx[64 * k..64 * k + 64], 16).unwrap();
        (0..91).map(|r| [w(3 * r), w(3 * r + 1), w(3 * r + 2)]).collect()
    })
}

fn add(a: Word, b: Word, m: Word) -> Word {
    a.add_mod(b, m)
}
fn sub(a: Word, b: Word, m: Word) -> Word {
    a.add_mod(m - b, m)
}
fn cube(x: Word, m: Word) -> Word {
    x.mul_mod(x, m).mul_mod(x, m)
}

/// The hades permutation (inputs reduced mod p).
pub fn permute(s: [Word; 3]) -> [Word; 3] {
    let m = p();
    let [mut a, mut b, mut c] = s.map(|x| x.reduce_mod(m));
    for (r, k) in rc().iter().enumerate() {
        a = add(a, k[0], m);
        b = add(b, k[1], m);
        c = add(c, k[2], m);
        if r < 4 || r >= 87 {
            a = cube(a, m);
            b = cube(b, m);
        }
        c = cube(c, m);
        let t = add(add(a, b, m), c, m);
        let (a2, b2, c2) = (add(t, add(a, a, m), m), sub(t, add(b, b, m), m), sub(t, add(add(c, c, m), c, m), m));
        (a, b, c) = (a2, b2, c2);
    }
    [a, b, c]
}

/// poseidon_hash_span(xs). Every element must be a felt (< p), as in Cairo / StarknetPoseidon.
pub fn hash_many(xs: &[Word]) -> Result<Word, String> {
    let m = p();
    if let Some(i) = xs.iter().position(|x| *x >= m) {
        return Err(format!("element {i} is not a felt"));
    }
    let mut s = [Word::ZERO; 3];
    let mut i = 0;
    while i + 1 < xs.len() {
        s = permute([add(s[0], xs[i], m), add(s[1], xs[i + 1], m), s[2]]);
        i += 2;
    }
    s = if i == xs.len() {
        permute([add(s[0], Word::from(1u64), m), s[1], s[2]])
    } else {
        permute([add(s[0], xs[i], m), add(s[1], Word::from(1u64), m), s[2]])
    };
    Ok(s[0])
}

/// A Cairo short string ('VIRTUAL_SNOS', ...) as a felt: its ASCII bytes, big endian.
pub fn short_string(s: &str) -> Word {
    assert!(s.len() <= 31 && s.is_ascii());
    Word::from_be_slice(s.as_bytes())
}
