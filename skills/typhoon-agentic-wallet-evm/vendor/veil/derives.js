// The 13 derives as the pool takes them (IVeilPoolDerive: the pool's own ABI, the `pool` argument of
// the Solidity reference dropped): their calldata, the arguments each one signs, who signs, and
// their hints. A derive is a view call made inside the proof; the prover proves the pool's answer
// to this calldata at one block, and the settle transaction carries the proof.
import { decodeArgs, encodeCall } from "./abi.js";
import { authorizationHash, signAuthorization } from "./authorization.js";
import { authId } from "./crypto.js";
import { functionSelector, hexToBytes, keccak256, randomFelt, u256Limbs, word, bytesToBigInt } from "./field.js";
import { concatBytes } from "./abi.js";
import { cancelOrderHints, depositHints, invokeHints, postOrderHints, proveReserveHints, transferHints, withdrawHints, withdrawWithComputeHints, } from "./hints.js";
import { PoolReader } from "./pool.js";
import { blockTag } from "./rpc.js";
import { decodeWords } from "./abi.js";
const u = (key) => [key, "uint256"];
const u128 = (key) => [key, "uint128"];
const FLAT = {
    register_viewing_key: [u("user"), u("pvk"), u("auditR"), u("selfChannelR"), u("outgoingSalt")],
    deposit: [u("owner"), u("pvk"), u("token"), u128("amount"), u128("noteSalt"), u("subchannelSalt")],
    create_open_note: [u("owner"), u("pvk"), u("token"), u("auditR"), u("subchannelSalt")],
    private_transfer: [
        u("sender"), u("recipient"), u("pvk"), u("token"), u128("amount"), u("r"), u("outgoingSalt"), u("subchannelSalt"),
        u128("recipientNoteSalt"), u128("changeNoteSalt"),
    ],
    forced_transfer: [
        u("target"), u("pvk"), u("destination"), u("token"), u128("amount"), u("r"), u("outgoingSalt"), u("subchannelSalt"),
        u128("destinationNoteSalt"), u128("changeNoteSalt"), u("agent"),
    ],
    withdraw: [u("caller"), u("pvk"), u("token"), u128("amount"), u("recipient"), u("auditR"), u128("changeNoteSalt")],
    // private_transfer_derive computing with `target` inside the proof (IVeilCompute.sol): the
    // transfer's fields, then the target and the proof's base block; computeData and invokeData
    // (ARRAYS) follow before the nonce.
    private_transfer_with_compute: [
        u("sender"), u("recipient"), u("pvk"), u("token"), u128("amount"), u("r"), u("outgoingSalt"), u("subchannelSalt"),
        u128("recipientNoteSalt"), u128("changeNoteSalt"), u("target"), ["blockNumber", "uint64"],
    ],
    // withdraw_derive computing with `target` inside the proof; with an outToken it also opens a note
    // of it that the target must fill in the settle (a trade).
    withdraw_with_compute: [
        u("caller"), u("pvk"), u("token"), u128("amount"), u("recipient"), u("outToken"), u("auditR"), u128("changeNoteSalt"),
        u("subchannelSalt"), u("target"), ["blockNumber", "uint64"],
    ],
    prove_reserve: [
        u("caller"), u("pvk"), u("token"), u128("threshold"), u("commitmentSalt"), ["mode", "uint8"], ["validForSecs", "uint64"],
        u128("reserveNoteSalt"), u128("changeNoteSalt"),
    ],
    revoke_reserve: [u("caller"), u("proofId")],
    cancel_order: [u("maker"), u("pvk"), u("orderId"), u("makerSalt"), u128("leftoverNoteSalt")],
};
const TUPLE = {
    invoke: [
        u("caller"), u("pvk"), u("inToken"), u128("inAmount"), u("outToken"), u("target"), u("calldataHash"), u("auditR"),
        u128("changeNoteSalt"), u("subchannelSalt"),
    ],
    post_order: [
        u("maker"), u("pvk"), u("offerToken"), u128("offerAmount"), u("wantToken"), u128("wantAmount"), ["expiry", "uint64"], u("nonce"),
        u("makerSalt"), u("auditR"), u128("changeNoteSalt"), u("offerSubchannelSalt"), u("receiveSubchannelSalt"),
    ],
};
/** Array arguments after a FLAT head, before the nonce. */
const ARRAYS = {
    private_transfer_with_compute: ["computeData", "invokeData"],
    withdraw_with_compute: ["computeData", "invokeData"],
};
const MASK_250 = (1n << 250n) - 1n;
/** keccak256 of words mod 2^250: how the EVM pool binds a compute derive's arrays in its authorization. */
export const wordsHash = (ws) => bytesToBigInt(keccak256(concatBytes(ws.map(word)))) & MASK_250;
const MAKER_TUPLE = "(uint256,uint256,bool,bool,uint256,uint256,bool)";
const BITS = { uint256: 256, uint128: 128, uint64: 64, uint8: 8, bool: 1 };
/** The derives that take hints (DERIVE_HINTS.md). */
export const HINTED = new Set([
    "deposit", "create_open_note", "private_transfer", "forced_transfer", "withdraw", "prove_reserve", "invoke", "post_order", "cancel_order",
    "private_transfer_with_compute", "withdraw_with_compute",
]);
export const ALL_DERIVES = [
    "register_viewing_key", "deposit", "create_open_note", "private_transfer", "forced_transfer", "withdraw", "prove_reserve",
    "revoke_reserve", "invoke", "post_order", "execute_batch", "cancel_order", "venue_fill", "private_transfer_with_compute",
    "withdraw_with_compute",
];
/** The canonical ABI signature of a derive on the pool. */
export function deriveSignature(name) {
    const tail = HINTED.has(name) ? "uint256,uint256[],uint256[]" : "uint256,uint256[]";
    let head;
    if (FLAT[name])
        head = FLAT[name].map(([, t]) => t).join(",") + (ARRAYS[name] ? ARRAYS[name].map(() => ",uint256[]").join("") : "");
    else if (TUPLE[name])
        head = "(" + TUPLE[name].map(([, t]) => t).join(",") + ")";
    else if (name === "execute_batch")
        head = `uint256[],(uint128,uint128)[],uint256,${MAKER_TUPLE}[]`;
    else
        head = `uint256[],${MAKER_TUPLE}[]`;
    return `${name}_derive(${head},${tail})`;
}
const SELECTORS = new Map(ALL_DERIVES.map((n) => [functionSelector(deriveSignature(n)), n]));
function checked(v, t, key) {
    if (v < 0n || v >= 1n << BigInt(BITS[t]))
        throw new Error(`${key}: ${v} is not a ${t}`);
    return v;
}
const b = (x) => (x ? 1n : 0n);
const makerWords = (m) => [m.maker, m.makerSalt, b(m.fullRequired), b(m.capped), m.locked, m.minResidual, b(m.residualStrict)];
const makerOf = (w) => ({
    maker: w[0], makerSalt: w[1], fullRequired: w[2] === 1n, capped: w[3] === 1n, locked: w[4], minResidual: w[5], residualStrict: w[6] === 1n,
});
function headValues(name, p) {
    const flat = FLAT[name];
    if (flat)
        return [
            ...flat.map(([k, t]) => ({ kind: "word", value: checked(p[k], t, k) })),
            ...(ARRAYS[name] ?? []).map((k) => ({ kind: "words", value: p[k] })),
        ];
    const tup = TUPLE[name];
    if (tup)
        return [{ kind: "tuple", value: tup.map(([k, t]) => checked(p[k], t, k)) }];
    if (name === "execute_batch") {
        const q = p;
        return [
            { kind: "words", value: q.orderIds },
            { kind: "tuples", size: 2, value: q.fills.map((f) => [checked(f.deliver, "uint128", "deliver"), checked(f.draw, "uint128", "draw")]) },
            { kind: "word", value: q.batchNonce },
            { kind: "tuples", size: 7, value: q.makers.map(makerWords) },
        ];
    }
    const q = p;
    return [
        { kind: "words", value: q.receiptIds },
        { kind: "tuples", size: 7, value: q.makers.map(makerWords) },
    ];
}
/** The pool calldata of a derive call (selector ‖ ABI arguments). */
export function encodeDerive(call) {
    const args = [
        ...headValues(call.name, call.params),
        { kind: "word", value: call.nonce },
        { kind: "words", value: call.signature },
    ];
    if (HINTED.has(call.name)) {
        if (!call.hints)
            throw new Error(`${call.name}_derive takes hints`);
        args.push({ kind: "words", value: call.hints });
    }
    else if (call.hints && call.hints.length)
        throw new Error(`${call.name}_derive takes no hints`);
    return encodeCall(deriveSignature(call.name), args);
}
function headKinds(name) {
    if (FLAT[name])
        return [...FLAT[name].map(() => ({ kind: "word" })), ...(ARRAYS[name] ?? []).map(() => ({ kind: "words" }))];
    if (TUPLE[name])
        return [{ kind: "tuple", size: TUPLE[name].length }];
    if (name === "execute_batch")
        return [{ kind: "words" }, { kind: "tuples", size: 2 }, { kind: "word" }, { kind: "tuples", size: 7 }];
    return [{ kind: "words" }, { kind: "tuples", size: 7 }];
}
/** A derive call back from its calldata. */
export function decodeDerive(calldata) {
    const bytes = hexToBytes(calldata);
    const sel = "0x" + Array.from(bytes.slice(0, 4), (x) => x.toString(16).padStart(2, "0")).join("");
    const name = SELECTORS.get(sel);
    if (!name)
        throw new Error(`not a derive selector: ${sel}`);
    const head = headKinds(name);
    const kinds = [...head, { kind: "word" }, { kind: "words" }, ...(HINTED.has(name) ? [{ kind: "words" }] : [])];
    const v = decodeArgs(bytes.slice(4), kinds);
    const params = {};
    if (FLAT[name]) {
        FLAT[name].forEach(([k], i) => (params[k] = v[i].value));
        (ARRAYS[name] ?? []).forEach((k, i) => (params[k] = v[FLAT[name].length + i].value));
    }
    else if (TUPLE[name])
        TUPLE[name].forEach(([k], i) => (params[k] = v[0].value[i]));
    else if (name === "execute_batch") {
        params.orderIds = v[0].value;
        params.fills = v[1].value.map((w) => ({ deliver: w[0], draw: w[1] }));
        params.batchNonce = v[2].value;
        params.makers = v[3].value.map(makerOf);
    }
    else {
        params.receiptIds = v[0].value;
        params.makers = v[1].value.map(makerOf);
    }
    const n = head.length;
    return {
        name,
        params,
        nonce: v[n].value,
        signature: v[n + 1].value,
        ...(HINTED.has(name) ? { hints: v[n + 2].value } : {}),
    };
}
// ── what each derive signs, and who ──────────────────────────────────────────
const lohi = (k) => u256Limbs(k);
function serMakers(ms) {
    const out = [BigInt(ms.length)];
    for (const m of ms)
        out.push(m.maker, m.makerSalt, b(m.fullRequired), b(m.capped), ...lohi(m.locked), ...lohi(m.minResidual), b(m.residualStrict));
    return out;
}
/** The arguments a derive's authorization signs (each derive's `args`, the viewing key as u256 limbs). */
export function signedArguments(call) {
    const p = call.params;
    switch (call.name) {
        case "register_viewing_key":
            return [p.user, ...lohi(p.pvk), p.auditR, p.selfChannelR, p.outgoingSalt];
        case "deposit":
            return [p.owner, ...lohi(p.pvk), p.token, p.amount, p.noteSalt, p.subchannelSalt];
        case "create_open_note":
            return [p.owner, ...lohi(p.pvk), p.token, p.auditR, p.subchannelSalt];
        case "private_transfer":
            return [p.sender, p.recipient, ...lohi(p.pvk), p.token, p.amount, p.r, p.outgoingSalt, p.subchannelSalt, p.recipientNoteSalt, p.changeNoteSalt];
        case "private_transfer_with_compute":
            return [
                p.sender, p.recipient, ...lohi(p.pvk), p.token, p.amount, p.r, p.outgoingSalt, p.subchannelSalt, p.recipientNoteSalt,
                p.changeNoteSalt, p.target, p.blockNumber, wordsHash(p.computeData), wordsHash(p.invokeData),
            ];
        case "withdraw_with_compute":
            return [
                p.caller, ...lohi(p.pvk), p.token, p.amount, p.recipient, p.outToken, p.auditR, p.changeNoteSalt, p.subchannelSalt,
                p.target, p.blockNumber, wordsHash(p.computeData), wordsHash(p.invokeData),
            ];
        case "forced_transfer":
            return [p.target, ...lohi(p.pvk), p.destination, p.token, p.amount, p.r, p.outgoingSalt, p.subchannelSalt, p.destinationNoteSalt, p.changeNoteSalt, p.agent];
        case "withdraw":
            return [p.caller, ...lohi(p.pvk), p.token, p.amount, p.recipient, p.auditR, p.changeNoteSalt];
        case "prove_reserve":
            return [p.caller, ...lohi(p.pvk), p.token, p.threshold, p.commitmentSalt, p.mode, p.validForSecs, p.reserveNoteSalt, p.changeNoteSalt];
        case "revoke_reserve":
            return [p.caller, p.proofId];
        case "invoke":
            return [p.caller, ...lohi(p.pvk), p.inToken, p.inAmount, p.outToken, p.target, p.calldataHash, p.auditR, p.changeNoteSalt, p.subchannelSalt];
        case "post_order":
            return [
                p.maker, ...lohi(p.pvk), p.offerToken, p.offerAmount, p.wantToken, p.wantAmount, p.expiry, p.nonce, p.makerSalt, p.auditR,
                p.changeNoteSalt, p.offerSubchannelSalt, p.receiveSubchannelSalt,
            ];
        case "cancel_order":
            return [p.maker, ...lohi(p.pvk), p.orderId, p.makerSalt, p.leftoverNoteSalt];
        case "execute_batch": {
            const q = call.params;
            return [BigInt(q.orderIds.length), ...q.orderIds, BigInt(q.fills.length), ...q.fills.flatMap((f) => [f.deliver, f.draw]), q.batchNonce, ...serMakers(q.makers)];
        }
        case "venue_fill": {
            const q = call.params;
            return [BigInt(q.receiptIds.length), ...q.receiptIds, ...serMakers(q.makers)];
        }
    }
}
/** The wallet a derive's authorization must come from; the exchange signs batches and venue fills. */
export function deriveSigner(call, exchange) {
    const p = call.params;
    switch (call.name) {
        case "register_viewing_key":
            return p.user;
        case "deposit":
        case "create_open_note":
            return p.owner;
        case "private_transfer":
        case "private_transfer_with_compute":
            return p.sender;
        case "forced_transfer":
            return p.agent;
        case "withdraw":
        case "withdraw_with_compute":
        case "prove_reserve":
        case "revoke_reserve":
        case "invoke":
            return p.caller;
        case "post_order":
        case "cancel_order":
            return p.maker;
        case "execute_batch":
        case "venue_fill":
            if (exchange === undefined)
                throw new Error(`${call.name}_derive is signed by the pool's exchange: pass it`);
            return exchange;
    }
}
/** The canonical hints of a derive at the reader's block (undefined: the derive takes none). */
export async function deriveHints(r, call) {
    const p = call.params;
    switch (call.name) {
        case "deposit":
        case "create_open_note":
            return depositHints(r, p.owner, p.pvk, p.token);
        case "private_transfer":
        case "private_transfer_with_compute":
            return transferHints(r, p.sender, p.pvk, p.recipient, p.token, p.amount, false);
        case "forced_transfer":
            return transferHints(r, p.target, p.pvk, p.destination, p.token, p.amount, true);
        case "withdraw":
            return withdrawHints(r, p.caller, p.pvk, p.token, p.amount);
        case "withdraw_with_compute":
            return withdrawWithComputeHints(r, p.caller, p.pvk, p.token, p.amount, p.outToken);
        case "prove_reserve":
            return proveReserveHints(r, p.caller, p.pvk, p.token, p.threshold, Number(p.mode));
        case "invoke":
            return invokeHints(r, p.caller, p.pvk, p.inToken, p.inAmount, p.outToken);
        case "post_order":
            return postOrderHints(r, p.maker, p.pvk, p.offerToken, p.offerAmount, p.wantToken);
        case "cancel_order":
            return cancelOrderHints(r, p.maker, p.pvk, p.orderId);
        default:
            return undefined;
    }
}
/** Everything the prover needs for one derive: hints at the block, the wallet's authorization,
 *  the pool calldata. `proveCall(rpcUrl, chainId, deployment, calldata, block)` proves it. */
export async function prepareDerive(i) {
    const pool = BigInt(i.pool);
    const node = BigInt(await i.rpc.request("eth_chainId", []));
    if (i.chainId !== undefined && i.chainId !== node)
        throw new Error(`the RPC node serves chain ${node}, not chain ${i.chainId}`);
    const reader = await PoolReader.at(i.rpc, pool, { block: i.block });
    const base = { name: i.name, params: i.params };
    const exchange = i.name === "execute_batch" || i.name === "venue_fill" ? await reader.exchange() : undefined;
    const signerAddr = deriveSigner(base, exchange);
    if (BigInt(i.signer.address) !== signerAddr)
        throw new Error(`${i.name}_derive is signed by 0x${signerAddr.toString(16)}, not by ${i.signer.address}`);
    const hints = HINTED.has(i.name) ? (i.hints ?? (await deriveHints(reader, base))) : undefined;
    const nonce = i.nonce ?? randomFelt();
    const hash = authorizationHash({ chainId: node, pool, signer: signerAddr, action: `${i.name}_derive`, args: signedArguments(base), nonce });
    const signature = await signAuthorization(i.signer, hash);
    const call = { ...base, nonce, signature, ...(hints ? { hints } : {}) };
    return { call, calldata: encodeDerive(call), block: reader.block, chainId: node, authorizationHash: hash, authId: authId(hash) };
}
/** The pool's answer to a derive call at `block` (eth_call; the derive only runs with gas price 0,
 *  as eth_call does by default): [chain id, pool, ...payload]. A wrong hint reverts here first. */
export async function previewDerive(rpc, pool, calldata, block) {
    const to = "0x" + BigInt(pool).toString(16).padStart(40, "0");
    let out;
    try {
        out = await rpc.request("eth_call", [{ to, data: calldata }, block === undefined ? "latest" : blockTag(block)]);
    }
    catch (e) {
        const reason = revertReason(e.data);
        if (reason !== undefined)
            throw new Error(`the derive refuses: ${reason}`);
        throw e;
    }
    const w = decodeWords(out);
    // abi.encode(uint256[]): [0x20, length, ...]
    if (w.length < 2 || w[0] !== 32n || Number(w[1]) !== w.length - 2)
        throw new Error("not a derive's output");
    return w.slice(2);
}
/** The reason of an `Error(string)` revert (0x08c379a0 ‖ abi.encode(string)), if `data` is one. */
export function revertReason(data) {
    if (typeof data !== "string" || !data.toLowerCase().startsWith("0x08c379a0"))
        return undefined;
    const b = hexToBytes(data.slice(10));
    if (b.length < 64)
        return undefined;
    const len = Number(BigInt("0x" + Array.from(b.slice(32, 64), (x) => x.toString(16).padStart(2, "0")).join("")));
    return new TextDecoder().decode(b.slice(64, 64 + len));
}
//# sourceMappingURL=derives.js.map