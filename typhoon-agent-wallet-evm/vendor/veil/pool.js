// Reads of the pool's key-free getters (IVeilEvmPoolView), all at ONE block: the block the proof
// will be made at. Hints computed at block B are checked by the derive against the state at B, so
// the reader pins B once (number + timestamp: a reserve lock's activity depends on it).
import { decodeWords, encodeCall } from "./abi.js";
import { blockTag } from "./rpc.js";
export const RESERVE_ACTIVE = 1;
export class PoolReader {
    rpc;
    pool;
    block;
    timestamp;
    page;
    tag;
    constructor(rpc, pool, block, 
    /** the block's timestamp (block.timestamp inside the derive) */
    timestamp, page) {
        this.rpc = rpc;
        this.pool = pool;
        this.block = block;
        this.timestamp = timestamp;
        this.tag = blockTag(block);
        this.page = page;
    }
    /** A reader of `pool` pinned at `opts.block` (default: the latest block now). */
    static async at(rpc, pool, opts = {}) {
        const n = opts.block !== undefined ? BigInt(opts.block) : BigInt(await rpc.request("eth_blockNumber", []));
        const b = await rpc.request("eth_getBlockByNumber", [blockTag(n), false]);
        if (!b)
            throw new Error(`block ${n} not found`);
        return new PoolReader(rpc, BigInt(pool), n, BigInt(b.timestamp), opts.page ?? 16);
    }
    /** eth_call of each getter at the pinned block -> its return words. */
    async calls(cs) {
        if (cs.length === 0)
            return [];
        const to = "0x" + this.pool.toString(16).padStart(40, "0");
        const reps = await this.rpc.batch(cs.map((c) => ({
            method: "eth_call",
            params: [{ to, data: encodeCall(c.sig, c.args.map((a) => ({ kind: "word", value: a }))) }, this.tag],
        })));
        return reps.map(decodeWords);
    }
    async one(sig, keys) {
        return (await this.calls(keys.map((k) => ({ sig, args: [k] })))).map((w) => w[0]);
    }
    notes(ids) {
        return this.one("notes(uint256)", ids);
    }
    async nullifiers(nfs) {
        return (await this.one("nullifiers(uint256)", nfs)).map((v) => v !== 0n);
    }
    lockedNote(ids) {
        return this.one("lockedNote(uint256)", ids);
    }
    reserveNullifiers(nfs) {
        return this.one("reserveNullifiers(uint256)", nfs);
    }
    async channelMarkers(ms) {
        return (await this.one("channelMarkers(uint256)", ms)).map((v) => v !== 0n);
    }
    async subchannelMarkers(ms) {
        return (await this.one("subchannelMarkers(uint256)", ms)).map((v) => v !== 0n);
    }
    viewingPublicKeys(users) {
        return this.one("viewingPublicKeys(uint256)", users);
    }
    async viewingPublicKey(user) {
        return (await this.viewingPublicKeys([user]))[0];
    }
    async recipientChannels(recipient, indices) {
        const ws = await this.calls(indices.map((i) => ({ sig: "recipientChannels(uint256,uint32)", args: [recipient, BigInt(i)] })));
        return ws.map((w) => ({ ephemeralKeyX: w[0], encryptedChannelKey: w[1], encryptedSender: w[2] }));
    }
    async outgoingChannels(ids) {
        const ws = await this.calls(ids.map((id) => ({ sig: "outgoingChannels(uint256)", args: [id] })));
        return ws.map((w) => ({ salt: w[0], encryptedRecipient: w[1] }));
    }
    async subchannels(ids) {
        const ws = await this.calls(ids.map((id) => ({ sig: "subchannels(uint256)", args: [id] })));
        return ws.map((w) => ({ salt: w[0], encryptedToken: w[1] }));
    }
    async getReserves(ids) {
        const ws = await this.calls(ids.map((id) => ({ sig: "getReserve(uint256)", args: [id] })));
        return ws.map((w) => ({
            holder: w[0],
            token: w[1],
            commitment: w[2],
            mode: Number(w[3]),
            baseBlock: w[4],
            createdAt: w[5],
            expiresAt: w[6],
            status: Number(w[7]),
            reserveNullifier: w[8],
        }));
    }
    async getOrder(id) {
        const [w] = await this.calls([{ sig: "getOrder(uint256)", args: [id] }]);
        return {
            makerCommitment: w[0],
            encMaker: [w[1], w[2], w[3]],
            offerToken: w[4],
            wantToken: w[5],
            offerAmount: w[6],
            wantAmount: w[7],
            escrowRemaining: w[8],
            received: w[9],
            receiveNoteId: w[10],
            expiry: w[11],
            status: Number(w[12]),
            makerRulesHash: w[13],
        };
    }
    /** The exchange (the signer of execute_batch and venue_fill). */
    async exchange() {
        return (await this.calls([{ sig: "exchange()", args: [] }]))[0][0];
    }
    /** reserve_lock_active for each nullifier: a reserve lock, active and not expired at this block. */
    async reserveLocksActive(nfs) {
        const pids = await this.reserveNullifiers(nfs);
        const withPid = pids.map((p, i) => [p, i]).filter(([p]) => p !== 0n);
        const recs = await this.getReserves(withPid.map(([p]) => p));
        const out = nfs.map(() => false);
        withPid.forEach(([, i], j) => {
            out[i] = recs[j].status === RESERVE_ACTIVE && this.timestamp < recs[j].expiresAt;
        });
        return out;
    }
}
//# sourceMappingURL=pool.js.map