// The derives' cryptography, off-chain: the twin of veil-evm-contracts src/derive/VeilDeriveBase.sol
// and VeilDeriveNotes.sol (themselves the port of Veil.cairo). It runs on the user's device: the
// private viewing key `k` is an argument here and never leaves the process — only the public
// hashes computed from it (note ids, nullifiers, subchannel / outgoing ids) are sent to the node.
import { CURVE, ProjectivePoint } from "@scure/starknet";
import { HALF_CURVE_ORDER, MASK_128, P, TWO_POW_128, TWO_POW_251, feltAdd, feltSub, poseidon, shortString, } from "./field.js";
// ── Domain tags (VeilDeriveBase.sol) ─────────────────────────────────────────
export const DOMAIN = {
    NOTE_ID: shortString("VEIL_NOTE_ID"),
    CHANNEL_MARKER: shortString("VEIL_CH_MK"),
    SUBCHANNEL_MARKER: shortString("VEIL_SUB_MK"),
    NULLIFIER: 1n,
    DERIVE_CHANNEL_KEY: 2n,
    OUTGOING_CHANNEL_ID: 4n,
    OUTGOING_RECIPIENT_ENCRYPTION: 5n,
    SUBCHANNEL_ID: 6n,
    SUBCHANNEL_ENCRYPTION: 8n,
    NOTE_ENCRYPTION: 9n,
    CHANNEL_KEY_ENCRYPTION: 10n,
    CHANNEL_SENDER_ENCRYPTION: 11n,
    USER_ADDR_ENCRYPTION: 13n,
    MAKER: shortString("VEIL_MAKER"),
    AUTH: shortString("VEIL_AUTH"),
};
export const MAX_NOTE_SALT_EXCLUSIVE = 1n << 120n;
export const MIN_NOTE_SALT = 2n;
/** A private viewing key as the derives take it: 0 < k < curve order / 2. */
export function viewingKeyScalar(k) {
    if (!(k > 0n && k < HALF_CURVE_ORDER))
        throw new Error("private viewing key out of range (0 < k < curve order / 2)");
    return k;
}
/** The curve point with x-coordinate x (either root: (k·R).x = (k·(-R)).x); throws if none. */
function liftX(x) {
    const Fp = CURVE.Fp;
    const xx = Fp.create(x);
    const rhs = Fp.add(Fp.add(Fp.mul(Fp.mul(xx, xx), xx), Fp.mul(CURVE.a, xx)), CURVE.b);
    return ProjectivePoint.fromAffine({ x: xx, y: Fp.sqrt(rhs) });
}
/** Whether x is the x-coordinate of a curve point (StarkCurve.isX). */
export function isCurveX(x) {
    if (x <= 0n || x >= P)
        return false;
    try {
        liftX(x);
        return true;
    }
    catch {
        return false;
    }
}
/** (k·G).x: the public viewing key the pool stores (derive_public_viewing_key_internal). */
export function publicViewingKey(k) {
    return ProjectivePoint.BASE.multiply(viewingKeyScalar(k)).toAffine().x;
}
function sharedX(scalar, pointX) {
    return liftX(pointX).multiply(scalar).toAffine().x;
}
// ── Identifiers ──────────────────────────────────────────────────────────────
/** derive_channel_key_pk: the key of the channel sender -> recipient. */
export const channelKey = (sender, k, recipient, recipientViewingKey) => poseidon([DOMAIN.DERIVE_CHANNEL_KEY, sender, viewingKeyScalar(k), recipient, recipientViewingKey]);
/** compute_channel_marker_pk: set when the channel sender -> recipient is opened. */
export const channelMarker = (sender, recipient, ck, recipientViewingKey) => poseidon([DOMAIN.CHANNEL_MARKER, ck, sender, recipient, recipientViewingKey]);
/** compute_subchannel_marker_pk: set when the channel's subchannel of `token` is opened. */
export const subchannelMarker = (recipient, ck, token, recipientViewingKey) => poseidon([DOMAIN.SUBCHANNEL_MARKER, ck, recipient, recipientViewingKey, token]);
export const noteId = (ck, token, index) => poseidon([DOMAIN.NOTE_ID, ck, token, BigInt(index)]);
export const subchannelId = (ck, index) => poseidon([DOMAIN.SUBCHANNEL_ID, ck, BigInt(index)]);
export const outgoingChannelId = (sender, k, index) => poseidon([DOMAIN.OUTGOING_CHANNEL_ID, sender, viewingKeyScalar(k), BigInt(index)]);
export const nullifier = (ck, token, index, k) => poseidon([DOMAIN.NULLIFIER, ck, token, BigInt(index), viewingKeyScalar(k)]);
export const makerCommitment = (maker, makerSalt) => poseidon([DOMAIN.MAKER, maker, makerSalt]);
export const authId = (authorizationHash) => poseidon([DOMAIN.AUTH, authorizationHash]);
/** decrypt_channel_internal: the channel key and the sender of a received channel. */
export function decryptChannel(k, c) {
    viewingKeyScalar(k);
    if (!isCurveX(c.ephemeralKeyX))
        throw new Error("INVALID_PUBLIC_KEY: the channel's ephemeral key is not on the curve");
    const s = sharedX(k, c.ephemeralKeyX);
    const ck = feltSub(c.encryptedChannelKey, poseidon([DOMAIN.CHANNEL_KEY_ENCRYPTION, s]));
    const sender = feltSub(c.encryptedSender, poseidon([DOMAIN.CHANNEL_SENDER_ENCRYPTION, s]));
    if (sender >= TWO_POW_251)
        throw new Error("the channel does not decrypt with this viewing key");
    return { channelKey: ck, sender };
}
/** encrypt_note_amount_internal: salt·2^128 + (mask + amount mod 2^128), salt in [2, 2^120). */
export function encryptNoteAmount(ck, token, index, amount, salt) {
    if (salt < MIN_NOTE_SALT || salt >= MAX_NOTE_SALT_EXCLUSIVE)
        throw new Error("note salt out of range [2, 2^120)");
    const mask = poseidon([DOMAIN.NOTE_ENCRYPTION, ck, token, BigInt(index), salt]);
    return feltAdd((salt * TWO_POW_128) % P, ((mask & MASK_128) + amount) & MASK_128);
}
/**
 * read_note_amount_internal: an open note (enc = 2^128 + amount, filled when amount > 0) or an
 * encrypted one. `some` is false for an open note not filled yet.
 */
export function readNoteAmount(ck, token, index, enc) {
    if (enc >> 128n === 1n) {
        const amount = enc & MASK_128;
        return { some: amount !== 0n, amount };
    }
    const salt = enc >> 128n;
    if (salt >= MAX_NOTE_SALT_EXCLUSIVE)
        throw new Error("SALT_TOO_LARGE");
    const mask = poseidon([DOMAIN.NOTE_ENCRYPTION, ck, token, BigInt(index), salt]);
    return { some: true, amount: ((enc & MASK_128) - (mask & MASK_128) + TWO_POW_128) & MASK_128 };
}
/** The token of a subchannel record (decrypt_subchannel_token). */
export const decryptSubchannelToken = (ck, index, salt, encryptedToken) => feltSub(encryptedToken, poseidon([DOMAIN.SUBCHANNEL_ENCRYPTION, ck, BigInt(index), salt]));
/** The recipient of an outgoing-channel record (decrypt_outgoing_recipient). */
export const decryptOutgoingRecipient = (sender, k, index, salt, enc) => feltSub(enc, poseidon([DOMAIN.OUTGOING_RECIPIENT_ENCRYPTION, sender, viewingKeyScalar(k), BigInt(index), salt]));
//# sourceMappingURL=crypto.js.map