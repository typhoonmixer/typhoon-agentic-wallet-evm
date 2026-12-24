// The small part of the Solidity ABI the derives and the pool getters use: 32-byte words, static
// tuples (structs of words), dynamic uint256[] arrays and dynamic arrays of static tuples.
import { bytesToBigInt, bytesToHex, functionSelector, hexToBytes, word } from "./field.js";
const headWords = (v) => (v.kind === "tuple" ? ("size" in v ? v.size : v.value.length) : 1);
export function concatBytes(parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) {
        out.set(p, at);
        at += p.length;
    }
    return out;
}
function padded(b) {
    const out = new Uint8Array(Math.ceil(b.length / 32) * 32);
    out.set(b);
    return out;
}
const encBytes = (b) => concatBytes([word(BigInt(b.length)), padded(b)]);
function encBytesList(list) {
    const items = list.map(encBytes);
    const offs = [];
    let off = 32 * list.length;
    for (const it of items) {
        offs.push(word(BigInt(off)));
        off += it.length;
    }
    return concatBytes([word(BigInt(list.length)), ...offs, ...items]);
}
/** ABI-encodes `args` (no selector). */
export function encodeArgs(args) {
    const head = [];
    const tail = [];
    const headSize = args.reduce((n, a) => n + headWords(a), 0) * 32;
    let tailLen = 0;
    const dyn = (enc) => {
        head.push(word(BigInt(headSize + tailLen)));
        tail.push(enc);
        tailLen += enc.length;
    };
    for (const a of args) {
        switch (a.kind) {
            case "word":
                head.push(word(a.value));
                break;
            case "tuple":
                a.value.forEach((v) => head.push(word(v)));
                break;
            case "words":
                dyn(concatBytes([word(BigInt(a.value.length)), ...a.value.map(word)]));
                break;
            case "tuples":
                for (const t of a.value)
                    if (t.length !== a.size)
                        throw new Error(`tuple of ${t.length} words, expected ${a.size}`);
                dyn(concatBytes([word(BigInt(a.value.length)), ...a.value.flat().map(word)]));
                break;
            case "bytes":
                dyn(encBytes(a.value));
                break;
            case "bytesList":
                dyn(encBytesList(a.value));
                break;
        }
    }
    return concatBytes([...head, ...tail]);
}
/** selector ‖ ABI-encoded args, as 0x-hex. */
export function encodeCall(signature, args) {
    return functionSelector(signature) + bytesToHex(encodeArgs(args));
}
function readWord(b, at) {
    if (at + 32 > b.length)
        throw new Error("ABI: data too short");
    return bytesToBigInt(b.subarray(at, at + 32));
}
/** Decodes ABI-encoded `data` (no selector) of the given shapes. */
export function decodeArgs(data, kinds) {
    const out = [];
    let at = 0;
    for (const k of kinds) {
        switch (k.kind) {
            case "word":
                out.push({ kind: "word", value: readWord(data, at) });
                at += 32;
                break;
            case "tuple": {
                const v = [];
                for (let i = 0; i < k.size; i++)
                    v.push(readWord(data, at + 32 * i));
                out.push({ kind: "tuple", value: v });
                at += 32 * k.size;
                break;
            }
            case "words":
            case "tuples": {
                const off = Number(readWord(data, at));
                const len = Number(readWord(data, off));
                const size = k.kind === "words" ? 1 : k.size;
                const words = [];
                for (let i = 0; i < len * size; i++)
                    words.push(readWord(data, off + 32 + 32 * i));
                if (k.kind === "words")
                    out.push({ kind: "words", value: words });
                else
                    out.push({
                        kind: "tuples",
                        size,
                        value: Array.from({ length: len }, (_, i) => words.slice(i * size, (i + 1) * size)),
                    });
                at += 32;
                break;
            }
        }
    }
    return out;
}
/** The return words of a call (each 32 bytes). */
export function decodeWords(hexData) {
    const b = hexToBytes(hexData);
    if (b.length % 32)
        throw new Error(`return data of ${b.length} bytes is not words`);
    return Array.from({ length: b.length / 32 }, (_, i) => readWord(b, 32 * i));
}
//# sourceMappingURL=abi.js.map