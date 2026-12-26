// What the guardrails derive reads and writes, as the contracts encode it (EVM-next/contracts/src:
// Guardrails.sol, Packing.sol, TradingBook.sol, TyphoonRegistry.sol). The app uses a copy of this
// file (app/src/lib/typhoon/bnb/guardrails.js): both must stay byte for byte the same but for the
// path of the import.
import * as v from '../vendor/veil/index.js'

const tag = (s) => BigInt('0x' + v.bytesToHex(new TextEncoder().encode(s)))
export const DOMAIN = tag('TYPHOON')
export const MASK_248 = (1n << 248n) - 1n
const MASK_250 = (1n << 250n) - 1n
const hash = (words) => v.bytesToBigInt(v.keccak256(v.concatBytes(words.map(v.word))))
/** keccak256(abi.encode(...words)) */
export const digest = (...words) => hash(words)
const low = (x, bits) => x & ((1n << BigInt(bits)) - 1n)

// ---- The policy: the Cairo words the owner saves, and what the vault commits to ----

/** The fixed Cairo words; the last is the number of recipients. */
export const CORE = 34
/** Words of the trading rules: 32 fixed ones, then the tokens. */
const RULES = 32
const WIDTHS = [
  8, 24, 88, 88, 16, 16, 88, 16, 8, 16, 88, 16, 24, 32, 32, 32, 16, 64, 32, 88, 16, 16, 32, 32, 16, 32, 32, 32, 32, 32, 16, 8,
]
export const RULE_WORDS = 5

/** `Packing.putRules`: the 32 fixed rules as bit fields in five words, then a word per token. */
export function packRules(rules) {
  if (rules.length < RULES || rules.length !== RULES + Number(rules[31])) throw Error('TY_GUARDRAILS_MALFORMED')
  const out = []
  let word = 0n
  let used = 0
  for (const [i, bits] of WIDTHS.entries()) {
    if (rules[i] >> BigInt(bits)) throw Error('TY_GUARDRAILS_MALFORMED')
    if (used + bits > 248) {
      out.push(word)
      word = 0n
      used = 0
    }
    word |= rules[i] << BigInt(used)
    used += bits
  }
  return [...out, word, ...rules.slice(RULES)]
}

/** `Packing.rules`: the 32 fixed rules and the tokens; what follows them is ignored. */
export function unpackRules(words) {
  const out = []
  let at = 0
  let word = words[0]
  let used = 0
  for (const bits of WIDTHS) {
    if (used + bits > 248) {
      word = words[++at]
      used = 0
    }
    out.push(low(word, bits))
    word >>= BigInt(bits)
    used += bits
  }
  const n = Number(out[31])
  if (n > 12 || words.length < RULE_WORDS + n) throw Error('TY_GUARDRAILS_MALFORMED')
  return [...out, ...words.slice(RULE_WORDS, RULE_WORDS + n)]
}

/** The saved policy taken apart: `envelope` is [blinding, ...Cairo words]. */
export function splitPolicy(envelope) {
  const words = envelope.slice(1)
  const version = words[0]
  const n = Number(words[CORE - 1])
  const servicesAt = CORE + 2 * n
  if (![5n, 6n, 7n].includes(version) || n > 100 || words.length < servicesAt) throw Error('TY_GUARDRAILS_MALFORMED')
  const recipients = Array.from({ length: n }, (_, i) => ({ address: words[CORE + 2 * i], limit: words[CORE + 1 + 2 * i] }))
  if (version === 5n) {
    if (words.length !== servicesAt) throw Error('TY_GUARDRAILS_MALFORMED')
    return { core: words.slice(0, CORE), recipients }
  }
  const rulesAt = servicesAt + 1 + 4 * Number(words[servicesAt] ?? -1n)
  const rules = words.slice(rulesAt)
  if (rulesAt < servicesAt || words.length < rulesAt || (version === 7n) !== rules.length > 0) throw Error('TY_GUARDRAILS_MALFORMED')
  return { core: words.slice(0, CORE), recipients, ...(rules.length ? { rules } : {}) }
}

const LEAF = tag('TY_RECIPIENT')
/** The tree over the allowed recipients: `root`, and each one's `proof` ([its own limit, siblings...]). */
export function recipientTree(recipients) {
  // An address listed twice keeps its tightest limit.
  const byAddress = new Map()
  for (const { address, limit } of recipients) {
    const known = byAddress.get(address)
    byAddress.set(address, known === undefined ? limit : known === 0n ? limit : limit === 0n || known < limit ? known : limit)
  }
  const proofs = new Map()
  let level = [...byAddress].map(([address, limit]) => {
    proofs.set(address, [limit])
    return { node: hash([LEAF, address, limit]), under: [address] }
  })
  while (level.length > 1) {
    const up = []
    for (let i = 0; i < level.length; i += 2) {
      const [a, b] = [level[i], level[i + 1]]
      if (!b) {
        up.push(a)
        continue
      }
      for (const x of a.under) proofs.get(x).push(b.node)
      for (const x of b.under) proofs.get(x).push(a.node)
      up.push({ node: a.node < b.node ? hash([a.node, b.node]) : hash([b.node, a.node]), under: [...a.under, ...b.under] })
    }
    level = up
  }
  return { root: level[0]?.node ?? 0n, proof: (address) => proofs.get(address) }
}

/** The words the vault commits to and the derive is given: [blinding, core, recipients root, packed rules]. */
export function committedPolicy(envelope) {
  const { core, recipients, rules } = splitPolicy(envelope)
  return [envelope[0], ...core, recipientTree(recipients).root, ...(rules ? packRules(rules) : [])]
}
export const policyHash = (envelope) => hash(committedPolicy(envelope))

// ---- The record: one write-once slot per transaction ----

export const COUNTERS = 11
export const BOOK_WORDS = 54
/** The derive's result before the record: [domain, slot, salt, approval, token, out token, amounts]. */
export const RECORD_AT = 7

/**
 * The key Veil's pool hands the registry for this vault. It hashes the viewing key, so it is as
 * secret: whoever has it can tell which payments are this vault's.
 */
export const identityKey = (vault, k, registry) => hash([tag('VEIL_IDENTITY_KEY'), BigInt(vault), k, BigInt(registry)]) & MASK_250
/** The slot transaction `index` writes. Without the identity key it is a random number. */
export const slotOf = (id, chain, index) => hash([tag('TY_SLOT'), chain, id, index]) & MASK_248
const sealOf = (id, chain, index, words) => hash([tag('TY_SEAL'), chain, id, index, hash(words)]) & MASK_248

/** The record in the slot of transaction `index`, opened and checked: its 11 counters, then its trading book. */
export function openRecord(id, chain, index, salt, masked) {
  if (!salt || (masked.length !== COUNTERS && masked.length !== COUNTERS + BOOK_WORDS)) throw Error('TY_SLOT_GAP')
  const key = hash([tag('TY_MASK'), chain, id, index, salt])
  const words = masked.map((c, i) => c ^ (hash([key, BigInt(i)]) & MASK_248))
  if (sealOf(id, chain, index, words) !== salt) throw Error('TY_RECORD')
  return words
}

const unfloat = (f) => (f >> 8n) << low(f, 8)
const signed96 = (x) => {
  x = low(x, 96)
  return x >> 95n ? x - (1n << 96n) : x
}
/**
 * The trading book of a record (TradingBook.decode), as core/trading.ts keeps it: `ruleWords` are the
 * rules in force at that transaction, to decode as the policy's.
 */
export function decodeBook(w) {
  if (w.length !== BOOK_WORDS) throw Error('TY_RECORD')
  const positions = []
  for (let at = 22; at < 46 && w[at]; at += 3) {
    const prices = w[at + 2]
    positions.push({
      token: low(w[at], 160),
      openedAt: w[at] >> 160n,
      qty: low(w[at + 1], 120),
      cost: w[at + 1] >> 120n,
      entryX128: unfloat(low(prices, 56)),
      stopX128: unfloat(low(prices >> 56n, 56)),
      peakX128: unfloat(low(prices >> 112n, 56)),
      depthUsd: unfloat(prices >> 168n),
    })
  }
  return {
    ruleWords: unpackRules(w.slice(5, 22)),
    day: low(w[0], 24),
    streak: Number(low(w[0] >> 24n, 32)),
    pausedUntil: low(w[0] >> 56n, 40),
    lastAt: low(w[0] >> 96n, 40),
    ddStopped: !!((w[0] >> 136n) & 1n),
    dayPnl: signed96(w[1]),
    dayStartEquity: signed96(w[1] >> 96n),
    realized: signed96(w[2]),
    hwm: signed96(w[2] >> 96n),
    pending: {
      kind: Number(low(w[0] >> 137n, 2)),
      token: low(w[3], 160),
      amount: low(w[4], 120),
      tracked: w[4] >> 120n,
      booked: w[3] >> 160n,
      cost: low(w[0] >> 139n, 88),
    },
    positions,
    cooldowns: w.slice(46).filter(Boolean).map((c) => ({ token: low(c, 160), until: c >> 160n })),
  }
}

// ---- The owner's approvals of buys the rules hold back ----

/** What the settle marks used when a trade takes approval `n` (Guardrails.approvalMark). */
export const approvalMark = (id, chain, n) => hash([tag('TY_APPROVAL'), chain, id, n]) & MASK_248
/** Where the owner leaves approval `n` for the agent. Nothing shows whose it is, or that a mark is its. */
export const approvalSlot = (id, chain, n) => hash([tag('TY_APPROVAL_SLOT'), chain, id, n]) & MASK_248
const approvalMasks = (id, chain, n) => {
  const key = hash([tag('TY_APPROVAL_KEY'), chain, id, n])
  return [0n, 1n, 2n, 3n].map((i) => hash([key, i]))
}
/** The approval as `leaveApproval` stores it: four words only the owner and the agent can read. */
export function sealApproval(id, chain, n, { token, maxUsd, expiresAt, r, s, v: y }) {
  if (maxUsd <= 0n || maxUsd >> 128n || expiresAt >> 40n || token >> 160n) throw Error('TY_APPROVAL_MALFORMED')
  const words = [maxUsd | (expiresAt << 128n) | (BigInt(y) << 168n), token, BigInt(r), BigInt(s)]
  return approvalMasks(id, chain, n).map((m, i) => m ^ words[i])
}
export function openApproval(id, chain, n, sealed) {
  const [head, token, r, s] = approvalMasks(id, chain, n).map((m, i) => m ^ sealed[i])
  const y = head >> 168n
  // Anyone may write a slot; only the owner knows which: one that does not read is not theirs.
  if ((y !== 27n && y !== 28n) || token >> 160n) return undefined
  return { number: n, token, maxUsd: low(head, 128), expiresAt: low(head >> 128n, 40), r, s, v: y }
}
