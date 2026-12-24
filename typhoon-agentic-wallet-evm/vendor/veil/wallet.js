// Sending transactions: through any EIP-1193 wallet (MetaMask, Rabby, … — `window.ethereum`), or
// `localWallet`, an EIP-1193 provider over a local private key (scripts, servers, tests) that signs
// EIP-1559 transactions itself and pays a tip you choose (default: the node's suggestion).
import { secp256k1 } from "@noble/curves/secp256k1";
import { concatBytes } from "./abi.js";
import { privateKeySigner } from "./authorization.js";
import { bytesToHex, hexToBytes, keccak256 } from "./field.js";
import { httpRpc } from "./rpc.js";
const hexq = (v) => "0x" + v.toString(16);
function rlpLength(len, offset) {
    if (len < 56)
        return Uint8Array.of(offset + len);
    const h = hexToBytes(len.toString(16));
    return concatBytes([Uint8Array.of(offset + 55 + h.length), h]);
}
export function rlp(x) {
    if (x instanceof Uint8Array) {
        if (x.length === 1 && x[0] < 0x80)
            return x;
        return concatBytes([rlpLength(x.length, 0x80), x]);
    }
    const body = concatBytes(x.map(rlp));
    return concatBytes([rlpLength(body.length, 0xc0), body]);
}
/** an integer as RLP bytes: big-endian, no leading zeros, 0 = empty */
const int = (v) => (v === 0n ? new Uint8Array(0) : hexToBytes(v.toString(16)));
/** The signed raw EIP-1559 (type 2) transaction, 0x-hex. RFC 6979 signature, low s. */
export function signEip1559(tx, privateKey) {
    const fields = [
        int(tx.chainId),
        int(tx.nonce),
        int(tx.maxPriorityFeePerGas),
        int(tx.maxFeePerGas),
        int(tx.gas),
        hexToBytes(tx.to),
        int(tx.value),
        hexToBytes(tx.data),
        [],
    ];
    const digest = keccak256(concatBytes([Uint8Array.of(2), rlp(fields)]));
    const sig = secp256k1.sign(digest, BigInt(privateKey).toString(16).padStart(64, "0"));
    const signed = rlp([...fields, int(BigInt(sig.recovery)), int(sig.r), int(sig.s)]);
    return "0x02" + bytesToHex(signed);
}
/** An EIP-1193 provider over a local private key: eth_accounts, eth_chainId, personal_sign,
 *  eth_sendTransaction (signed here, sent with eth_sendRawTransaction); the rest goes to the node. */
export function localWallet(privateKey, rpc, opts = {}) {
    const node = typeof rpc === "string" ? httpRpc(rpc) : rpc;
    const signer = privateKeySigner(privateKey);
    const address = signer.address;
    return {
        address,
        async request({ method, params = [] }) {
            switch (method) {
                case "eth_accounts":
                case "eth_requestAccounts":
                    return [address];
                case "personal_sign":
                    return signer.signMessage(hexToBytes(String(params[0])));
                case "eth_sendTransaction": {
                    const t = params[0];
                    const [chainId, nonce, block, tip] = await Promise.all([
                        node.request("eth_chainId", []),
                        node.request("eth_getTransactionCount", [address, "pending"]),
                        node.request("eth_getBlockByNumber", ["latest", false]),
                        opts.maxPriorityFeePerGas !== undefined ? Promise.resolve(hexq(opts.maxPriorityFeePerGas)) : node.request("eth_maxPriorityFeePerGas", []),
                    ]);
                    const gas = t.gas !== undefined ? BigInt(t.gas) : BigInt(await node.request("eth_estimateGas", [{ from: address, to: t.to, data: t.data, value: t.value }]));
                    const maxPriorityFeePerGas = BigInt(tip);
                    const raw = signEip1559({
                        chainId: BigInt(chainId),
                        nonce: BigInt(nonce),
                        maxPriorityFeePerGas,
                        maxFeePerGas: 2n * BigInt(block.baseFeePerGas) + maxPriorityFeePerGas,
                        gas,
                        to: t.to,
                        value: BigInt(t.value ?? 0),
                        data: t.data ?? "0x",
                    }, privateKey);
                    return node.request("eth_sendRawTransaction", [raw]);
                }
                default:
                    return node.request(method, params);
            }
        },
    };
}
/** The address of a provider's first account. */
export async function walletAddress(provider) {
    const a = (await provider.request({ method: "eth_requestAccounts" }));
    if (!a?.length)
        throw new Error("the wallet has no account");
    return a[0];
}
/** Sends `txs` one at a time from the wallet, each after the previous one is mined; a gas limit
 *  left out is the node's estimate × `gasMultiplier` (Glamsterdam chains count code deposits as
 *  state gas: a wallet's own estimate may miss it). Throws on a failed transaction.
 *  A transaction can depend on the previous one (the settle on `prove`'s recorded statement), and
 *  a load-balanced provider can answer from a node one block behind the receipt it just gave
 *  (measured on Sepolia: `withdrawSettle`'s estimate reverted "statement not proven" 0.6 s after
 *  `prove`'s receipt). So the next estimate waits until the node is at the previous receipt's
 *  block, and a reverting estimate is asked again `estimateRetries` times, `pollMs` apart. */
export async function sendTransactions(provider, txs, opts = {}) {
    const from = await walletAddress(provider);
    const mult = BigInt(Math.round((opts.gasMultiplier ?? 1.3) * 100));
    const pollMs = opts.pollMs ?? 2000;
    const out = [];
    let after = 0n;
    for (const tx of txs) {
        if (after > 0n)
            await waitForBlock(provider, after, pollMs);
        let gas = tx.gas;
        if (gas === undefined) {
            for (let attempt = 0;; attempt++) {
                try {
                    const est = BigInt((await provider.request({ method: "eth_estimateGas", params: [{ from, to: tx.to, data: tx.data, ...(tx.value ? { value: hexq(tx.value) } : {}) }] })));
                    gas = (est * mult) / 100n;
                    break;
                }
                catch (e) {
                    if (userRejected(e) || attempt >= (opts.estimateRetries ?? 5))
                        throw e;
                    opts.onLog?.(`${tx.label ?? "transaction"}: estimate refused (${e.message ?? e}); asking again`);
                    await new Promise((res) => setTimeout(res, pollMs));
                }
            }
        }
        const hash = (await provider.request({
            method: "eth_sendTransaction",
            params: [{ from, to: tx.to, data: tx.data, gas: hexq(gas), ...(tx.value ? { value: hexq(tx.value) } : {}) }],
        }));
        opts.onLog?.(`${tx.label ?? "transaction"}: sent ${hash} (gas limit ${gas})`);
        const r = await waitForReceipt(provider, hash, pollMs);
        const rec = { hash, status: Number(BigInt(r.status)), gasUsed: BigInt(r.gasUsed), blockNumber: BigInt(r.blockNumber), label: tx.label };
        opts.onLog?.(`${tx.label ?? "transaction"}: ${rec.status === 1 ? "ok" : "FAILED"}, gas used ${rec.gasUsed}, block ${rec.blockNumber}`);
        out.push(rec);
        if (rec.status !== 1)
            throw new Error(`${tx.label ?? "transaction"} ${hash} failed`);
        after = rec.blockNumber;
    }
    return out;
}
/** EIP-1193 error 4001: the user rejected the request in the wallet (never retried). */
const userRejected = (e) => e?.code === 4001;
/** Waits until the provider's latest block is at least `block`. */
export async function waitForBlock(provider, block, pollMs = 2000, timeoutMs = 120_000) {
    const t0 = Date.now();
    while (BigInt((await provider.request({ method: "eth_blockNumber" }))) < block) {
        if (Date.now() - t0 > timeoutMs)
            throw new Error(`the node is not at block ${block} after ${timeoutMs / 1000} s`);
        await new Promise((res) => setTimeout(res, pollMs));
    }
}
export async function waitForReceipt(provider, hash, pollMs = 2000, timeoutMs = 600_000) {
    const t0 = Date.now();
    for (;;) {
        let r = null;
        try {
            r = await provider.request({ method: "eth_getTransactionReceipt", params: [hash] });
        }
        catch (e) {
            if (userRejected(e))
                throw e; // otherwise a lagging backend: ask again
        }
        if (r)
            return r;
        if (Date.now() - t0 > timeoutMs)
            throw new Error(`no receipt for ${hash} after ${timeoutMs / 1000} s`);
        await new Promise((res) => setTimeout(res, pollMs));
    }
}
//# sourceMappingURL=wallet.js.map