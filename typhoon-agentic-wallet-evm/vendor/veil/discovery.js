// Client-side balances: the owner's received channels decrypted with the private viewing key, their
// notes of a token read and decrypted locally. Only public hashes reach the node.
import { decryptChannel, noteId, nullifier, readNoteAmount } from "./crypto.js";
import { selectInputNotes } from "./hints.js";
/** The channels `owner` received (index 0 is his own, opened at registration). */
export async function receivedChannels(r, owner, k) {
    const out = [];
    for (let from = 0;; from += r.page) {
        const cs = await r.recipientChannels(owner, Array.from({ length: r.page }, (_, i) => from + i));
        for (let i = 0; i < cs.length; i++) {
            if (cs[i].ephemeralKeyX === 0n)
                return out;
            const { channelKey, sender } = decryptChannel(k, cs[i]);
            out.push({ index: from + i, channelKey, sender });
        }
    }
}
/** Every note of `token` a derive can spend now: unspent, not escrowed, not reserve-locked, filled. */
export async function spendableNotes(r, owner, k, token) {
    return (await selectInputNotes(r, owner, k, token, 1n << 256n, false)).notes;
}
/** The spendable balance of `token` (what a transfer or withdrawal can use). */
export async function spendableBalance(r, owner, k, token) {
    return (await selectInputNotes(r, owner, k, token, 1n << 256n, false)).total;
}
/** full_note_balance_internal: every unspent note of `token`, escrowed and reserve-locked ones
 *  included (the balance a token's sender balance rules look at). */
export async function unspentBalance(r, owner, k, token) {
    let total = 0n;
    for (const ch of await receivedChannels(r, owner, k)) {
        for (let from = 0;; from += r.page) {
            const idx = Array.from({ length: r.page }, (_, i) => from + i);
            const encs = await r.notes(idx.map((i) => noteId(ch.channelKey, token, i)));
            const n = encs.indexOf(0n) < 0 ? encs.length : encs.indexOf(0n);
            const spent = await r.nullifiers(idx.slice(0, n).map((i) => nullifier(ch.channelKey, token, i, k)));
            for (let j = 0; j < n; j++) {
                if (spent[j])
                    continue;
                const { some, amount } = readNoteAmount(ch.channelKey, token, idx[j], encs[j]);
                if (some)
                    total += amount;
            }
            if (n < encs.length)
                break;
        }
    }
    return total;
}
//# sourceMappingURL=discovery.js.map