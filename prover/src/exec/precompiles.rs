//! Precompiles in scope: 0x01 ecrecover (authorize), 0x02 sha256, 0x04 identity,
//! 0x05 modexp (Euler criterion / inversion in StarkCurve.sol). Cancun gas.

use super::Address;
use num_bigint::BigUint;

pub fn id(a: &Address) -> Option<u8> {
    if a[..19].iter().all(|&b| b == 0) && (1..=10).contains(&a[19]) { Some(a[19]) } else { None }
}

fn words(n: usize) -> u64 {
    (n as u64).div_ceil(32)
}

fn padded(input: &[u8], off: usize, len: usize) -> Vec<u8> {
    (0..len).map(|i| input.get(off + i).copied().unwrap_or(0)).collect()
}

/// Returns (gas cost, output) or None when the precompile is not in scope / fails.
pub fn run(id: u8, input: &[u8], gas: u64) -> Option<(u64, Vec<u8>)> {
    match id {
        1 => Some((3000, if gas >= 3000 { ecrecover(input) } else { vec![] })),
        2 => {
            use sha2::Digest;
            Some((60 + 12 * words(input.len()), sha2::Sha256::digest(input).to_vec()))
        }
        4 => Some((15 + 3 * words(input.len()), input.to_vec())),
        5 => modexp(input),
        _ => None,
    }
}

/// Ethereum ecrecover: Q = r^-1 (s R - h G) for any hash and any s in [1, n) (high s and
/// h = 0 included — k256's `recover_from_prehash` re-verifies with low-S rules and refuses a
/// zero prehash, which the precompile does not), R the point with x = r and parity v - 27.
fn ecrecover(input: &[u8]) -> Vec<u8> {
    use k256::elliptic_curve::ff::PrimeField;
    use k256::elliptic_curve::point::DecompressPoint;
    use k256::elliptic_curve::sec1::ToEncodedPoint;
    use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};
    let inp = padded(input, 0, 128);
    let v = &inp[32..64];
    if v[..31].iter().any(|&b| b != 0) || !(v[31] == 27 || v[31] == 28) {
        return vec![];
    }
    let fb = |b: &[u8]| *FieldBytes::from_slice(b);
    // r, s must be canonical nonzero scalars (< n); the hash is reduced mod n
    let (Some(r), Some(s)) = (Option::<Scalar>::from(Scalar::from_repr(fb(&inp[64..96]))), Option::<Scalar>::from(Scalar::from_repr(fb(&inp[96..128]))))
    else {
        return vec![];
    };
    if bool::from(r.is_zero()) || bool::from(s.is_zero()) {
        return vec![];
    }
    let h = <Scalar as k256::elliptic_curve::ops::Reduce<k256::U256>>::reduce_bytes(&fb(&inp[..32]));
    let Some(rp) = Option::<AffinePoint>::from(AffinePoint::decompress(&fb(&inp[64..96]), (v[31] - 27).into())) else {
        return vec![];
    };
    let rinv = r.invert().unwrap();
    let q = ProjectivePoint::from(rp) * (s * rinv) - ProjectivePoint::GENERATOR * (h * rinv);
    if q == ProjectivePoint::IDENTITY {
        return vec![];
    }
    let e = q.to_affine().to_encoded_point(false);
    let a = super::keccak(&e.as_bytes()[1..]);
    let mut out = vec![0u8; 32];
    out[12..].copy_from_slice(&a[12..]);
    out
}

fn modexp(input: &[u8]) -> Option<(u64, Vec<u8>)> {
    let hdr = padded(input, 0, 96);
    // Lengths are 256-bit; anything >= 2^64 saturates (its gas exceeds any limit).
    let len = |b: &[u8]| -> u64 {
        if b[..24].iter().any(|&x| x != 0) { u64::MAX } else { u64::from_be_bytes(b[24..32].try_into().unwrap()) }
    };
    let (bl, el, ml) = (len(&hdr[0..32]), len(&hdr[32..64]), len(&hdr[64..96]));
    // EIP-2565 gas, saturating (u128).
    let mx = bl.max(ml) as u128;
    let w = mx.div_ceil(8);
    let mult = w.saturating_mul(w);
    let head_off = 96u64.saturating_add(bl);
    let head_len = el.min(32) as usize;
    let head_bytes = if head_off > input.len() as u64 { vec![0u8; head_len] } else { padded(input, head_off as usize, head_len) };
    let head_bits = BigUint::from_bytes_be(&head_bytes).bits() as u128;
    let iter = if el <= 32 {
        head_bits.saturating_sub(1)
    } else {
        (8u128 * (el as u128 - 32)).saturating_add(head_bits.saturating_sub(1))
    }
    .max(1);
    let cost = (mult.saturating_mul(iter) / 3).max(200);
    if cost > u64::MAX as u128 {
        return None;
    }
    let cost = cost as u64;
    if bl == 0 && ml == 0 {
        return Some((cost, vec![]));
    }
    // A non-trivial call this large cannot be paid for; refuse instead of allocating.
    if bl > (1 << 24) || el > (1 << 24) || ml > (1 << 24) {
        return Some((u64::MAX, vec![]));
    }
    let (bl, el, ml) = (bl as usize, el as usize, ml as usize);
    let base = BigUint::from_bytes_be(&padded(input, 96, bl));
    let exp = BigUint::from_bytes_be(&padded(input, 96 + bl, el));
    let modulus = BigUint::from_bytes_be(&padded(input, 96 + bl + el, ml));
    let r = if modulus.bits() == 0 { BigUint::from(0u8) } else { base.modpow(&exp, &modulus) };
    let rb = r.to_bytes_be();
    let mut out = vec![0u8; ml];
    if ml > 0 && !(rb.len() == 1 && rb[0] == 0) {
        out[ml - rb.len()..].copy_from_slice(&rb);
    }
    Some((cost, out))
}
