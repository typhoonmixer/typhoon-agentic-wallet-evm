// Felt252 arithmetic, Poseidon and the byte helpers every other module uses.
//
// The Veil pool on EVM chains keeps Starknet's cryptography (src/derive/VeilDeriveBase.sol in
// veil-evm-contracts): identifiers and ciphertexts are Poseidon hashes over the Stark field
// (p = 2^251 + 17·2^192 + 1), keys are Stark-curve scalars. Only the wallet signature is EVM-native
// (secp256k1, personal_sign).
import { poseidonHashMany } from "@scure/starknet";
import { keccak_256 } from "@noble/hashes/sha3";
/** The Stark field modulus (felt252). */
export const P = 0x800000000000011000000000000000000000000000000000000000000000001n;
export const TWO_POW_128 = 1n << 128n;
export const TWO_POW_160 = 1n << 160n;
export const TWO_POW_251 = 1n << 251n;
export const MASK_128 = TWO_POW_128 - 1n;
/** Private viewing keys live in (0, HALF_CURVE_ORDER) (the derives' VIEW_PRIV_RANGE). */
export const HALF_CURVE_ORDER = 0x4000000000000088000000000000000n << 128n;
/** Starknet's poseidon_hash_many. */
export const poseidon = (values) => poseidonHashMany(values);
export const feltAdd = (a, b) => (((a % P) + (b % P)) % P + P) % P;
export const feltSub = (a, b) => ((((a % P) - (b % P)) % P) + P) % P;
/** A Cairo short string (at most 31 ASCII bytes) as a felt. */
export function shortString(s) {
    if (s.length > 31 || !/^[\x00-\x7f]*$/.test(s))
        throw new Error(`not a short string: ${s}`);
    let v = 0n;
    for (const c of s)
        v = (v << 8n) | BigInt(c.charCodeAt(0));
    return v;
}
/** Cairo `selector!(name)` = starknet_keccak(name) = keccak256(name) mod 2^250. */
export function selector(name) {
    return bytesToBigInt(keccak_256(new TextEncoder().encode(name))) & ((1n << 250n) - 1n);
}
/** The 4-byte EVM function selector of a canonical signature, as 0x + 8 hex. */
export function functionSelector(signature) {
    return "0x" + bytesToHex(keccak_256(new TextEncoder().encode(signature)).slice(0, 4));
}
export function keccak256(data) {
    return keccak_256(data);
}
export function bytesToHex(b) {
    let s = "";
    for (const x of b)
        s += x.toString(16).padStart(2, "0");
    return s;
}
export function hexToBytes(h) {
    const s = h.startsWith("0x") || h.startsWith("0X") ? h.slice(2) : h;
    if (!/^[0-9a-fA-F]*$/.test(s))
        throw new Error(`not hex: ${h.slice(0, 20)}`);
    const clean = s.length % 2 ? "0" + s : s;
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++)
        out[i] = parseInt(clean.slice(2 * i, 2 * i + 2), 16);
    return out;
}
export function bytesToBigInt(b) {
    return b.length === 0 ? 0n : BigInt("0x" + bytesToHex(b));
}
/** v as 32 big-endian bytes (v < 2^256). */
export function word(v) {
    if (v < 0n || v >= 1n << 256n)
        throw new Error(`not a uint256: ${v}`);
    return hexToBytes(v.toString(16).padStart(64, "0"));
}
export const hex = (v) => "0x" + v.toString(16);
/** Accepts a bigint, a decimal / 0x string or a number. */
export function toBig(v) {
    return typeof v === "bigint" ? v : BigInt(v);
}
/** u256 Serde as the derives sign it: [low, high] (VeilDeriveBase._pushU256). */
export const u256Limbs = (v) => [v & MASK_128, v >> 128n];
/** A random felt (for auth nonces and salts): 31 random bytes, below 2^248. */
export function randomFelt() {
    const b = new Uint8Array(31);
    crypto.getRandomValues(b);
    const v = bytesToBigInt(b);
    return v === 0n ? 1n : v;
}
/** A random note salt in [2, 2^120) (the derives' MIN_NOTE_SALT, MAX_NOTE_SALT_EXCLUSIVE). */
export function randomNoteSalt() {
    const b = new Uint8Array(15);
    crypto.getRandomValues(b);
    const v = bytesToBigInt(b);
    return v < 2n ? v + 2n : v;
}
//# sourceMappingURL=field.js.map