// Settling a proven derive on the pool: what veil-evm-prover's solidity/script/testnet/Settle.s.sol
// does, for a dApp. Ethereum clients refuse a transaction over 131,072 bytes, and a proof envelope
// is ~187–199 KB, so transaction 1 goes through `Snip36Loader`: the envelope's tail is stored as
// data contracts at CONTENT addresses (CREATE2, salt = keccak256(part); a part already stored is
// skipped), then `Snip36Loader.prove` sends the head in calldata and the verifier checks the whole
// reassembled proof (16.5M gas, under EIP-7825's 2^24 cap) and records the statement. Transaction 2
// is the pool's `<derive>Settle(facts, payload, "")` with an empty proof.
import { concatBytes, decodeWords, encodeCall } from "./abi.js";
import { bytesToHex, functionSelector, hexToBytes, keccak256 } from "./field.js";
import { sendTransactions } from "./wallet.js";
/** The pool's settle function of each derive. */
export const SETTLE_FUNCTION = {
    register_viewing_key: "registerViewingKeySettle",
    deposit: "depositSettle",
    create_open_note: "createOpenNoteSettle",
    private_transfer: "privateTransferSettle",
    private_transfer_with_compute: "privateTransferWithComputeSettle",
    withdraw_with_compute: "withdrawWithComputeSettle",
    forced_transfer: "forcedTransferSettle",
    withdraw: "withdrawSettle",
    prove_reserve: "proveReserveSettle",
    revoke_reserve: "revokeReserveSettle",
    invoke: "invokeSettle",
    post_order: "postOrderSettle",
    execute_batch: "executeBatchSettle",
    cancel_order: "cancelOrderSettle",
    venue_fill: "venueFillSettle",
};
/** EIP-170 code size limit minus the STOP byte each data contract starts with (Snip36Loader.CHUNK). */
export const LOADER_CHUNK = 24_575;
/** Every Ethereum client's transaction pool refuses a transaction over this many bytes. */
export const TX_SIZE_LIMIT = 131_072;
/** Room left in `prove`'s transaction for the signature and the RLP envelope (Settle.s.sol). */
export const TX_MARGIN = 2_048;
/** `prove`'s gas limit: the verification, under the 2^24 per-transaction cap (EIP-7825). */
export const PROVE_GAS = 16500000n;
/** The address `Snip36Loader.store` puts `part` at (Snip36Loader.chunkAddress). */
export function chunkAddress(loader, part) {
    const n = part.length + 1;
    const init = concatBytes([Uint8Array.of(0x61, n >> 8, n & 0xff), hexToBytes("80600a5f395ff3"), Uint8Array.of(0), part]);
    const h = keccak256(concatBytes([Uint8Array.of(0xff), hexToBytes(loader.replace(/^0x/, "").padStart(40, "0")), keccak256(part), keccak256(init)]));
    return "0x" + bytesToHex(h.slice(12));
}
const w = (v) => ({ kind: "word", value: v });
const ws = (v) => ({ kind: "words", value: v });
const addr = (a) => BigInt(a);
async function call(rpc, to, data) {
    return decodeWords(await rpc.request("eth_call", [{ to, data }, "latest"]));
}
/** The transactions that settle a proof, checked against the chain first: the statement is for this
 *  chain and pool, its program hash is the pool's pinned one, its base block is still in the window. */
export async function planSettle(i) {
    const st = typeof i.statement === "string" ? JSON.parse(i.statement) : i.statement;
    const facts = st.facts.map((x) => BigInt(x));
    const payload = st.payload.map((x) => BigInt(x));
    const pool = "0x" + BigInt(i.pool).toString(16).padStart(40, "0");
    if (BigInt(st.pool) !== BigInt(pool))
        throw new Error(`the proof is for pool ${st.pool}, not ${pool}`);
    const [chainId, head, cfg, validity] = await Promise.all([
        i.rpc.request("eth_chainId", []),
        i.rpc.request("eth_blockNumber", []),
        call(i.rpc, pool, functionSelector("proofConfig()")),
        call(i.rpc, pool, functionSelector("proofValidityBlocks()")),
    ]);
    if (BigInt(chainId) !== BigInt(st.chain_id))
        throw new Error(`the proof is for chain ${st.chain_id}, the node serves ${BigInt(chainId)}`);
    const verifier = "0x" + cfg[0].toString(16).padStart(40, "0");
    // the pool's program, or one its owner allowed beside it (a compute program: setProgramAllowed)
    if (cfg[1] !== facts[2] && (await call(i.rpc, pool, encodeCall("programAllowed(uint256)", [w(facts[2])])))[0] !== 1n)
        throw new Error(`the proof's program hash 0x${facts[2].toString(16)} is neither the pool's pinned 0x${cfg[1].toString(16)} nor an allowed one`);
    const base = facts[4];
    const now = BigInt(head);
    const lastBlock = base + validity[0];
    const margin = BigInt(i.marginBlocks ?? 12);
    if (now <= base)
        throw new Error("the base block is the latest block: wait one block");
    if (now + margin > lastBlock)
        throw new Error(`the proof's base block ${base} is too old to settle (valid until block ${lastBlock}, now ${now}): derive and prove again`);
    const baseHeader = await i.rpc.request("eth_getBlockByNumber", ["0x" + base.toString(16), false]);
    if (!baseHeader || BigInt(baseHeader.hash) !== facts[5])
        throw new Error(`block ${base}'s hash is not the proven one (reorg?): derive and prove again`);
    const keyWords = await call(i.rpc, verifier, encodeCall("statementKey(uint256[],address,uint256[])", [ws(facts), w(addr(pool)), ws(payload)]));
    const key = "0x" + keyWords[0].toString(16).padStart(64, "0");
    const proven = (await call(i.rpc, verifier, functionSelector("proven(bytes32)") + key.slice(2)))[0] !== 0n;
    const settleSig = i.name === "invoke" ? "invokeSettle(uint256[],uint256[],uint256[],bytes)" : `${SETTLE_FUNCTION[i.name]}(uint256[],uint256[],bytes)`;
    const settleArgs = i.name === "invoke"
        ? [ws(facts), ws(payload), ws(i.invokeData ?? (() => { throw new Error("invokeSettle needs invokeData (the adapter calldata)"); })()), { kind: "bytes", value: new Uint8Array(0) }]
        : [ws(facts), ws(payload), { kind: "bytes", value: new Uint8Array(0) }];
    // `settleTo` / `settleSignature`: a contract that settles on the pool's behalf with the same
    // arguments (a Typhoon vault's shieldSettle grants the deposit's exact allowance around it)
    const settleTx = i.settleTo
        ? { to: i.settleTo, data: encodeCall(i.settleSignature, settleArgs), label: i.settleSignature.split("(")[0] }
        : { to: pool, data: encodeCall(settleSig, settleArgs), label: SETTLE_FUNCTION[i.name] };
    if (proven) {
        return { statementKey: key, alreadyProven: true, baseBlock: base, lastBlock, headBytes: 0, parts: 0, partsStoredAlready: 0, txs: [settleTx] };
    }
    // the head: as much of the envelope as the size limit leaves to `prove`'s calldata (Settle.s.sol)
    const e = i.envelope;
    let headBytes = TX_SIZE_LIMIT - TX_MARGIN - (4 + 6 * 32 + 64 + 32 * Math.ceil(e.length / LOADER_CHUNK) + 64 + 32 * (facts.length + payload.length) + 31);
    if (headBytes > e.length)
        headBytes = e.length;
    const parts = [];
    for (let a = headBytes; a < e.length; a += LOADER_CHUNK)
        parts.push(e.slice(a, Math.min(a + LOADER_CHUNK, e.length)));
    const chunks = parts.map((p) => chunkAddress(i.loader, p));
    const codes = await i.rpc.batch(chunks.map((c) => ({ method: "eth_getCode", params: [c, "latest"] })));
    const missing = parts.filter((_, k) => codes[k] === "0x" || codes[k] === "0x0");
    const per = i.partsPerTx ?? 2;
    const txs = [];
    for (let k = 0; k < missing.length; k += per) {
        txs.push({ to: i.loader, data: encodeCall("store(bytes[])", [{ kind: "bytesList", value: missing.slice(k, k + per) }]), label: `Snip36Loader.store (${Math.min(per, missing.length - k) === 1 ? "1 part" : `${Math.min(per, missing.length - k)} parts`})` });
    }
    const proveData = encodeCall("prove(address,bytes,address[],uint256[],address,uint256[])", [
        w(addr(verifier)),
        { kind: "bytes", value: e.slice(0, headBytes) },
        ws(chunks.map(addr)),
        ws(facts),
        w(addr(pool)),
        ws(payload),
    ]);
    if ((proveData.length - 2) / 2 + TX_MARGIN > TX_SIZE_LIMIT)
        throw new Error("the prove transaction would be over the 131,072-byte limit");
    txs.push({ to: i.loader, data: proveData, gas: PROVE_GAS, label: "Snip36Loader.prove (the verifier checks the proof)" });
    txs.push(settleTx);
    return {
        statementKey: key,
        alreadyProven: false,
        baseBlock: base,
        lastBlock,
        headBytes,
        parts: parts.length,
        partsStoredAlready: parts.length - missing.length,
        txs,
    };
}
/** Sends a settle plan from the wallet, one transaction at a time (planSettle → this). */
export function sendSettle(provider, plan, opts = {}) {
    return sendTransactions(provider, plan.txs, opts);
}
/** the facts' message hash as the pool computes it: a cross-check of a statement (pool.messageHash) */
export async function poolMessageHash(rpc, pool, payload) {
    return (await call(rpc, pool, encodeCall("messageHash(uint256[])", [ws(payload)])))[0];
}
//# sourceMappingURL=settle.js.map