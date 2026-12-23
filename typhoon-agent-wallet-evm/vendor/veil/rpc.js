// A minimal JSON-RPC client for any EVM chain (mainnet, L2s, testnets): the caller passes the
// node URL — use your own node or provider key; nothing here defaults to a public endpoint.
export class RpcError extends Error {
    code;
    data;
    constructor(message, code, data) {
        super(message);
        this.code = code;
        this.data = data;
    }
}
/** JSON-RPC over HTTP(S). */
export function httpRpc(url, opts = {}) {
    const f = opts.fetch ?? fetch;
    const size = Math.max(1, opts.batchSize ?? 50);
    let nextId = 1;
    const post = async (body) => {
        const r = await f(url, {
            method: "POST",
            headers: { "content-type": "application/json", ...(opts.headers ?? {}) },
            body: JSON.stringify(body),
        });
        if (!r.ok)
            throw new RpcError(`RPC HTTP ${r.status}`);
        return r.json();
    };
    const unwrap = (rep) => {
        if (rep.error)
            throw new RpcError(rep.error.message, rep.error.code, rep.error.data);
        return rep.result;
    };
    const client = {
        async request(method, params) {
            return unwrap((await post({ jsonrpc: "2.0", id: nextId++, method, params })));
        },
        async batch(requests) {
            const out = [];
            for (let i = 0; i < requests.length; i += size) {
                const chunk = requests.slice(i, i + size);
                if (chunk.length === 1) {
                    out.push(await client.request(chunk[0].method, chunk[0].params));
                    continue;
                }
                const ids = chunk.map(() => nextId++);
                const reps = (await post(chunk.map((q, j) => ({ jsonrpc: "2.0", id: ids[j], method: q.method, params: q.params }))));
                if (!Array.isArray(reps)) {
                    // a node without batches: one by one
                    for (const q of chunk)
                        out.push(await client.request(q.method, q.params));
                    continue;
                }
                const byId = new Map(reps.map((r) => [r.id, r]));
                for (const id of ids) {
                    const rep = byId.get(id);
                    if (!rep)
                        throw new RpcError(`RPC batch: no reply for request ${id}`);
                    out.push(unwrap(rep));
                }
            }
            return out;
        },
    };
    return client;
}
/** A block tag for JSON-RPC: a number as 0x-hex, or a tag. */
export function blockTag(b) {
    return typeof b === "string" ? b : "0x" + BigInt(b).toString(16);
}
//# sourceMappingURL=rpc.js.map