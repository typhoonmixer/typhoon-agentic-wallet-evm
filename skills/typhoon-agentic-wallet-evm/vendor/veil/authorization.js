// Derive authorizations: every derive ends with (auth_nonce, signature) — the acting wallet's
// signature over a SNIP-12 (revision 1) `Authorization` naming the pool, the derive, its signed
// arguments and the nonce, checked inside the proof (VeilDeriveBase.authorization_hash, authorize).
// On EVM chains the domain's chainId is the EVM chain id (block.chainid) and the pool is its EVM
// address; the wallet signs the 32-byte hash with personal_sign (EIP-191). The acting wallet is
// the note owner (the maker for DvP), the agent for a forced transfer, the exchange for a batch or
// a venue fill. A contract wallet (code at its address) is asked isValidSignature(hash, felts as
// 32-byte words) == 0x1626ba7e (ERC-1271) instead.
import { secp256k1 } from "@noble/curves/secp256k1";
import { MASK_128, TWO_POW_160, bytesToHex, hexToBytes, keccak256, poseidon, selector, shortString, word } from "./field.js";
export const STARKNET_DOMAIN_TYPE_HASH = selector('"StarknetDomain"("name":"shortstring","version":"shortstring","chainId":"shortstring","revision":"shortstring")');
export const AUTHORIZATION_TYPE_HASH = selector('"Authorization"("Pool":"ContractAddress","Action":"selector","Arguments":"felt*","Nonce":"felt")');
const DOMAIN_NAME = shortString("Veil");
const DOMAIN_VERSION = 1n;
const SNIP12_REVISION = 1n;
const STARKNET_MESSAGE = shortString("StarkNet Message");
/** authorization_hash: poseidon('StarkNet Message', domain, signer, message). */
export function authorizationHash(a) {
    const domain = poseidon([STARKNET_DOMAIN_TYPE_HASH, DOMAIN_NAME, DOMAIN_VERSION, a.chainId, SNIP12_REVISION]);
    const message = poseidon([AUTHORIZATION_TYPE_HASH, a.pool, selector(a.action), poseidon(a.args), a.nonce]);
    return poseidon([STARKNET_MESSAGE, domain, a.signer, message]);
}
const SECP256K1_N = secp256k1.CURVE.n;
function evmAddress(a) {
    const v = BigInt(a);
    if (v === 0n || v >= TWO_POW_160)
        throw new Error(`not an EVM address: ${a}`);
    return "0x" + v.toString(16).padStart(40, "0");
}
/** keccak256("\x19Ethereum Signed Message:\n" + len ‖ message): what personal_sign signs. */
export function personalMessageDigest(message) {
    const prefix = new TextEncoder().encode(`\x19Ethereum Signed Message:\n${message.length}`);
    const data = new Uint8Array(prefix.length + message.length);
    data.set(prefix);
    data.set(message, prefix.length);
    return keccak256(data);
}
/** A local secp256k1 key (scripts, servers, tests). RFC 6979 signatures, low s. */
export function privateKeySigner(privateKey) {
    const key = BigInt(privateKey);
    const keyHex = key.toString(16).padStart(64, "0");
    const pub = secp256k1.getPublicKey(keyHex, false);
    const address = "0x" + bytesToHex(keccak256(pub.slice(1))).slice(-40);
    return {
        address,
        async signMessage(message) {
            const sig = secp256k1.sign(personalMessageDigest(message), keyHex);
            return "0x" + sig.r.toString(16).padStart(64, "0") + sig.s.toString(16).padStart(64, "0") + (27 + sig.recovery).toString(16);
        },
    };
}
/** A browser wallet (MetaMask, Rabby, ...) through its EIP-1193 provider. */
export function eip1193Signer(provider, address) {
    const from = evmAddress(address);
    return {
        address: from,
        async signMessage(message) {
            return String(await provider.request({ method: "personal_sign", params: ["0x" + bytesToHex(message), from] }));
        },
    };
}
/** A 65-byte personal_sign signature as the derive takes it: [r.low, r.high, s.low, s.high,
 *  y_parity], s in the lower half of the curve order (the derive refuses the high-s twin). */
export function signatureFelts(signature) {
    const b = hexToBytes(signature);
    if (b.length !== 65)
        throw new Error("an EVM signature is 65 bytes (r ‖ s ‖ v)");
    const r = BigInt("0x" + bytesToHex(b.slice(0, 32)));
    let s = BigInt("0x" + bytesToHex(b.slice(32, 64)));
    const v = b[64];
    let parity;
    if (v === 0 || v === 1)
        parity = v;
    else if (v === 27 || v === 28)
        parity = v - 27;
    else
        throw new Error(`unexpected signature v = ${v}`);
    if (s > SECP256K1_N / 2n) {
        s = SECP256K1_N - s;
        parity ^= 1;
    }
    return [r & MASK_128, r >> 128n, s & MASK_128, s >> 128n, BigInt(parity)];
}
/** The authorization signed by an EVM wallet: the derive's `signature` argument. */
export async function signAuthorization(signer, hash) {
    return signatureFelts(await signer.signMessage(word(hash)));
}
//# sourceMappingURL=authorization.js.map