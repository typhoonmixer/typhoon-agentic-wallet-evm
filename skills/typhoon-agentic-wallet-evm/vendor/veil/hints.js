// Derive hints (veil-evm-prover DERIVE_HINTS.md): the input notes and free slots a derive takes as
// its last argument and CHECKS (each slot empty with the one before it used; each input note an
// unspent, not escrowed, not reserve-locked, filled note of the token in a channel the owner
// received, strictly increasing, the total reaching the amount only at the last one) instead of
// scanning the owner's whole history inside the proof.
//
// The hints here are the CANONICAL ones: what the derive's former scans found (the Solidity test
// helper veil-evm-contracts test/utils/DeriveHints.sol computes the same), so the derive's payload
// is exactly the one it returned before hints existed. Any other valid selection derives too.
//
// Layouts (DERIVE_HINTS.md §3; unused words are 0):
//   deposit, create_open_note  [note_slot, subchannel_index]
//   private / forced transfer  [recipient_note_slot, change_slot, recipient_channel_index,
//                               outgoing_channel_index, subchannel_index, inputs...]
//   withdraw                   [change_slot, inputs...]
//   withdraw_with_compute      [change_slot, out_note_slot, out_subchannel_index, inputs...]
//                              (the last two fixed words 0 without an outToken)
//   prove_reserve              [reserve_slot (lock mode), inputs...]
//   invoke                     [change_slot, out_note_slot, out_subchannel_index, inputs...]
//   post_order                 [change_slot, receive_slot, offer_subchannel_index,
//                               receive_subchannel_index, inputs...]
//   cancel_order               [leftover_slot]
// An input word is channel_index << 32 | note_index (the index of the received channel, the
// note's slot in that channel for the token).
import { channelKey, channelMarker, decryptChannel, noteId, nullifier, outgoingChannelId, readNoteAmount, subchannelId, subchannelMarker, } from "./crypto.js";
export const inputWord = (channelIndex, noteIndex) => (BigInt(channelIndex) << 32n) | BigInt(noteIndex);
/** At most this many input notes per derive, from at most this many received channels (the
 *  derives' MAX_INPUT_NOTES / MAX_INPUT_CHANNELS: past them a derive refuses with HINT_TOO_MANY /
 *  HINT_TOO_MANY_CHANNELS — the bound that keeps every derive provable in < 3 GB). */
export const MAX_INPUT_NOTES = 10;
export const MAX_INPUT_CHANNELS = 4;
/** The first index i >= 0 with empty(i) (every array the pool keeps is a prefix of used slots). */
async function firstEmpty(page, empties) {
    for (let from = 0;; from += page) {
        const e = await empties(from, page);
        const i = e.indexOf(true);
        if (i >= 0)
            return from + i;
    }
}
const range = (from, n) => Array.from({ length: n }, (_, i) => from + i);
/** The next free note slot of (channel key, token). */
export function nextNoteSlot(r, ck, token) {
    return firstEmpty(r.page, async (from, n) => (await r.notes(range(from, n).map((i) => noteId(ck, token, i)))).map((e) => e === 0n));
}
/** The number of subchannels of a channel. */
export function subchannelCount(r, ck) {
    return firstEmpty(r.page, async (from, n) => (await r.subchannels(range(from, n).map((i) => subchannelId(ck, i)))).map((s) => s.encryptedToken === 0n));
}
/** The number of channels `recipient` received. */
export function recipientChannelCount(r, recipient) {
    return firstEmpty(r.page, async (from, n) => (await r.recipientChannels(recipient, range(from, n))).map((c) => c.ephemeralKeyX === 0n));
}
/** The number of channels `sender` opened. */
export function outgoingChannelCount(r, sender, k) {
    return firstEmpty(r.page, async (from, n) => (await r.outgoingChannels(range(from, n).map((i) => outgoingChannelId(sender, k, i)))).map((o) => o.encryptedRecipient === 0n));
}
/**
 * The former select_input_notes_internal: the owner's received channels in order, each channel's
 * notes of `token` in order; a note is taken if unspent, not escrowed (lockedNote), not
 * reserve-locked (unless `includeReserved`: the agent's forced transfer) and filled; the scan stops
 * at the note that brings the total to `target`. Returns the notes taken and their total (below
 * `target` if the owner does not have it: the derive then refuses with INSUFFICIENT_BALANCE).
 */
export async function selectInputNotes(r, owner, k, token, target, includeReserved) {
    const notes = [];
    let total = 0n;
    for (let ci = 0;; ci++) {
        const [c] = await r.recipientChannels(owner, [ci]);
        if (c.ephemeralKeyX === 0n)
            break;
        const ck = decryptChannel(k, c).channelKey;
        for (let from = 0;; from += r.page) {
            const idx = range(from, r.page);
            const ids = idx.map((i) => noteId(ck, token, i));
            const encs = await r.notes(ids);
            const n = encs.indexOf(0n) < 0 ? encs.length : encs.indexOf(0n);
            const nfs = idx.slice(0, n).map((i) => nullifier(ck, token, i, k));
            const [spent, locked, reserved] = await Promise.all([
                r.nullifiers(nfs),
                r.lockedNote(ids.slice(0, n)),
                includeReserved ? Promise.resolve(nfs.map(() => false)) : r.reserveLocksActive(nfs),
            ]);
            for (let j = 0; j < n; j++) {
                if (spent[j] || locked[j] !== 0n || reserved[j])
                    continue;
                const { some, amount } = readNoteAmount(ck, token, idx[j], encs[j]);
                if (!some)
                    continue;
                total += amount;
                notes.push({ word: inputWord(ci, idx[j]), channelIndex: ci, noteIndex: idx[j], noteId: ids[j], nullifier: nfs[j], amount });
                if (total >= target)
                    return { notes, total };
            }
            if (n < encs.length)
                break;
        }
    }
    return { notes, total };
}
/**
 * Input notes within the caps that reach `target`, from `candidates` (every spendable note, in
 * word order): the channels holding the most first (up to MAX_INPUT_CHANNELS), the largest notes
 * in them first (up to MAX_INPUT_NOTES), then in word order with the notes the amount does not
 * need dropped from the end — the derive takes inputs in increasing word order and refuses one
 * added after the amount is reached. Undefined when no choice within the caps reaches it.
 */
export function pickWithinCaps(candidates, target) {
    const byChannel = new Map();
    for (const n of candidates)
        byChannel.set(n.channelIndex, [...(byChannel.get(n.channelIndex) ?? []), n]);
    // per channel, its notes largest first; channels by what their MAX_INPUT_NOTES largest notes hold
    const sum = (ns) => ns.reduce((a, n) => a + n.amount, 0n);
    const channels = [...byChannel.values()]
        .map((ns) => [...ns].sort((a, b) => (b.amount > a.amount ? 1 : b.amount < a.amount ? -1 : 0)))
        .sort((a, b) => {
        const d = sum(b.slice(0, MAX_INPUT_NOTES)) - sum(a.slice(0, MAX_INPUT_NOTES));
        return d > 0n ? 1 : d < 0n ? -1 : 0;
    })
        .slice(0, MAX_INPUT_CHANNELS);
    const pool = channels.flat().sort((a, b) => (b.amount > a.amount ? 1 : b.amount < a.amount ? -1 : 0));
    const chosen = [];
    let total = 0n;
    for (const n of pool) {
        if (total >= target || chosen.length === MAX_INPUT_NOTES)
            break;
        chosen.push(n);
        total += n.amount;
    }
    if (total < target)
        return undefined;
    chosen.sort((a, b) => (a.word < b.word ? -1 : 1));
    // the amount may be reached only at the last input (in word order): drop unneeded tail notes
    while (chosen.length > 1 && total - chosen[chosen.length - 1].amount >= target)
        total -= chosen.pop().amount;
    // and no earlier prefix may reach it either
    let run = 0n;
    for (let i = 0; i < chosen.length - 1; i++) {
        run += chosen[i].amount;
        if (run >= target)
            return pickPrefix(chosen.slice(0, i + 1), target);
    }
    return chosen;
}
function pickPrefix(ns, target) {
    let run = 0n;
    for (let i = 0; i < ns.length; i++) {
        run += ns[i].amount;
        if (run >= target)
            return ns.slice(0, i + 1);
    }
    return ns;
}
/**
 * The input notes a derive spends: the canonical selection (the former scan) when it is within
 * the caps, else a choice within them (`pickWithinCaps`). Throws when the spendable notes reach
 * `target` only spread over more notes / channels than one derive takes — spend part of them first
 * (e.g. a private transfer to yourself merges up to MAX_INPUT_NOTES notes into one).
 */
export async function chooseInputNotes(r, owner, k, token, target, includeReserved) {
    const canonical = await selectInputNotes(r, owner, k, token, target, includeReserved);
    const channels = new Set(canonical.notes.map((n) => n.channelIndex)).size;
    if (canonical.total < target || (canonical.notes.length <= MAX_INPUT_NOTES && channels <= MAX_INPUT_CHANNELS))
        return canonical;
    const all = await selectInputNotes(r, owner, k, token, 1n << 256n, includeReserved);
    const picked = pickWithinCaps(all.notes, target);
    if (!picked) {
        throw new Error(`the spendable notes reach ${target} only with more than ${MAX_INPUT_NOTES} notes or ${MAX_INPUT_CHANNELS} channels: consolidate some first (e.g. a private transfer to yourself)`);
    }
    return { notes: picked, total: picked.reduce((a, n) => a + n.amount, 0n) };
}
async function selfKey(r, owner, k) {
    return channelKey(owner, k, owner, await r.viewingPublicKey(owner));
}
/** 0 when the owner's subchannel of `token` exists, else the channel's next subchannel index. */
async function newSubchannelIndex(r, owner, ck, token, ownerViewingKey) {
    const [exists] = await r.subchannelMarkers([subchannelMarker(owner, ck, token, ownerViewingKey)]);
    return exists ? 0 : subchannelCount(r, ck);
}
const words = (fixed, inputs = []) => [...fixed.map(BigInt), ...inputs.map((n) => n.word)];
/** deposit_derive, create_open_note_derive: [note_slot, subchannel_index] */
export async function depositHints(r, owner, k, token) {
    const vk = await r.viewingPublicKey(owner);
    const ck = channelKey(owner, k, owner, vk);
    return words([await nextNoteSlot(r, ck, token), await newSubchannelIndex(r, owner, ck, token, vk)]);
}
/** private_transfer_derive (forced = false), forced_transfer_derive (forced = true) */
export async function transferHints(r, sender, k, recipient, token, amount, forced) {
    const { notes, total } = await chooseInputNotes(r, sender, k, token, amount, forced);
    const rvk = await r.viewingPublicKey(recipient);
    const ck = channelKey(sender, k, recipient, rvk);
    const f = [0, 0, 0, 0, 0];
    f[0] = await nextNoteSlot(r, ck, token);
    if (total > amount && recipient !== sender)
        f[1] = await nextNoteSlot(r, await selfKey(r, sender, k), token);
    const [channelExists] = await r.channelMarkers([channelMarker(sender, recipient, ck, rvk)]);
    if (!channelExists) {
        f[2] = await recipientChannelCount(r, recipient);
        f[3] = await outgoingChannelCount(r, sender, k);
    }
    const [subExists] = await r.subchannelMarkers([subchannelMarker(recipient, ck, token, rvk)]);
    if (!subExists)
        f[4] = await subchannelCount(r, ck);
    return words(f, notes);
}
/** withdraw_derive: [change_slot, inputs...] */
export async function withdrawHints(r, caller, k, token, amount) {
    const { notes, total } = await chooseInputNotes(r, caller, k, token, amount, false);
    return words([total > amount ? await nextNoteSlot(r, await selfKey(r, caller, k), token) : 0], notes);
}
/** withdraw_with_compute_derive: [change_slot, out_note_slot, out_subchannel_index, inputs...] */
export async function withdrawWithComputeHints(r, caller, k, token, amount, outToken) {
    const [change, ...inputs] = await withdrawHints(r, caller, k, token, amount);
    if (!outToken)
        return [change, 0n, 0n, ...inputs];
    const vk = await r.viewingPublicKey(caller);
    const ck = channelKey(caller, k, caller, vk);
    const [slot, subchannel] = [await nextNoteSlot(r, ck, outToken), await newSubchannelIndex(r, caller, ck, outToken, vk)];
    return [change, BigInt(slot), BigInt(subchannel), ...inputs];
}
export const RESERVE_MODE_SNAPSHOT = 0;
export const RESERVE_MODE_LOCK = 1;
/** prove_reserve_derive: [reserve_slot (lock mode), inputs...] */
export async function proveReserveHints(r, caller, k, token, threshold, mode) {
    const { notes } = await chooseInputNotes(r, caller, k, token, threshold, false);
    return words([mode === RESERVE_MODE_LOCK ? await nextNoteSlot(r, await selfKey(r, caller, k), token) : 0], notes);
}
/** invoke_derive: [change_slot, out_note_slot, out_subchannel_index, inputs...] */
export async function invokeHints(r, caller, k, inToken, inAmount, outToken) {
    const { notes, total } = await chooseInputNotes(r, caller, k, inToken, inAmount, false);
    const vk = await r.viewingPublicKey(caller);
    const ck = channelKey(caller, k, caller, vk);
    const change = total > inAmount;
    const f = [0, 0, 0];
    if (change)
        f[0] = await nextNoteSlot(r, ck, inToken);
    if (!(inToken === outToken && change))
        f[1] = await nextNoteSlot(r, ck, outToken);
    f[2] = await newSubchannelIndex(r, caller, ck, outToken, vk);
    return words(f, notes);
}
/** post_order_derive: [change_slot, receive_slot, offer_subchannel_index, receive_subchannel_index, inputs...] */
export async function postOrderHints(r, maker, k, offerToken, offerAmount, wantToken) {
    const { notes, total } = await chooseInputNotes(r, maker, k, offerToken, offerAmount, false);
    const vk = await r.viewingPublicKey(maker);
    const ck = channelKey(maker, k, maker, vk);
    const f = [0, 0, 0, 0];
    if (total > offerAmount)
        f[0] = await nextNoteSlot(r, ck, offerToken);
    f[1] = await nextNoteSlot(r, ck, wantToken);
    f[2] = await newSubchannelIndex(r, maker, ck, offerToken, vk);
    f[3] = await newSubchannelIndex(r, maker, ck, wantToken, vk);
    const [offerSub, wantSub] = await r.subchannelMarkers([subchannelMarker(maker, ck, offerToken, vk), subchannelMarker(maker, ck, wantToken, vk)]);
    if (!offerSub && !wantSub) {
        // both openings would take the same subchannel index: the derive proves it, the settle refuses
        // it (SUBCHANNEL_SLOT_USED) — as in the Cairo pool. Open one of them first.
        throw new Error("post_order: neither the offer nor the want token has a subchannel in the maker's own channel; open one first (e.g. an open note of the want token)");
    }
    return words(f, notes);
}
/** cancel_order_derive: [leftover_slot] */
export async function cancelOrderHints(r, maker, k, orderId) {
    const o = await r.getOrder(orderId);
    return words([o.escrowRemaining > 0n ? await nextNoteSlot(r, await selfKey(r, maker, k), o.offerToken) : 0]);
}
//# sourceMappingURL=hints.js.map