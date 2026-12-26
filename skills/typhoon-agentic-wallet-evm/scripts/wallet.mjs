import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { spawn } from 'node:child_process'
import { nativeProver } from './native.mjs'
import { readFileSync } from 'node:fs'
import * as v from '../vendor/veil/index.js'
import * as g from './guardrails.mjs'
import * as trading from './trading.mjs'

export { digest, policyHash, identityKey, slotOf } from './guardrails.mjs'
export const DOMAIN = g.DOMAIN
export const kinds = ['invalid', 'register_viewing_key', 'deposit', 'private_transfer', 'withdraw', 'trade']
// The Veil derive of each action. A guarded transfer is Veil's compute-and-invoke: the registry
// computes the guardrails inside the proof (TyphoonRegistry.privacyCompute). A withdrawal and a
// trade are its withdrawal form: a trade withdraws to the markets, which swap in the settle and
// pay the vault's new private note.
export const derives = [
  null,
  'register_viewing_key',
  'deposit',
  'private_transfer_with_compute',
  'withdraw_with_compute',
  'withdraw_with_compute',
]
// A vault signs through Veil's account opt-in (IVeilAccount): the pool tells it the derive and
// the compute target, and it honors the agent's key only for these three.
export const ACCOUNT_AUTH = v.shortString('VEIL_ACCOUNT_AUTH')
/** The derive's result: seven words and the record, without a trading book or with it. */
export const RESULT_LENS = [g.RECORD_AT + g.COUNTERS, g.RECORD_AT + g.COUNTERS + g.BOOK_WORDS].map(BigInt)
export const w = (value) => ({ kind: 'word', value: BigInt(value) })
export const ws = (value) => ({ kind: 'words', value })
export const bytes = (value) => ({ kind: 'bytes', value })
export const address = (x) => '0x' + BigInt(x).toString(16).padStart(40, '0')
const { digest, policyHash, identityKey, slotOf } = g

export function checkAddress(s) {
  if (!/^0x[0-9a-fA-F]{40}$/.test(s) || BigInt(s) === 0n) throw Error('Expected a nonzero EVM address')
  const lower = s.slice(2).toLowerCase()
  const hash = v.bytesToHex(v.keccak256(new TextEncoder().encode(lower)))
  const checksum = [...lower].map((c, i) => (parseInt(hash[i], 16) >= 8 ? c.toUpperCase() : c)).join('')
  if (s.slice(2) !== lower && s.slice(2) !== lower.toUpperCase() && s.slice(2) !== checksum)
    throw Error('Incorrect address checksum')
  return BigInt(s)
}

export function units(s, decimals) {
  if (
    !Number.isInteger(decimals) ||
    decimals < 0 ||
    decimals > 255 ||
    !/^(0|[1-9][0-9]*)(\.[0-9]+)?$/.test(s)
  )
    throw Error('Expected a decimal token amount')
  const [a, b = ''] = s.split('.')
  if (b.length > decimals) throw Error('Too many decimal places')
  const x = BigInt(a + b.padEnd(decimals, '0'))
  if (x <= 0n || x >= 1n << 128n) throw Error('Amount outside Veil uint128 range')
  return x
}
export function format(x, decimals) {
  if (decimals === 0) return String(x)
  const s = x.toString().padStart(decimals + 1, '0')
  return (s.slice(0, -decimals) + '.' + s.slice(-decimals)).replace(/\.?0+$/, '')
}

// The owner's policy as the Cairo words (core/guardrails.ts `encodeGuardrails`) behind a blinding
// word. Each token limit is an integer in token base units; zero blocks positive token spend. Dollar
// limits have 6 decimals: `usdPerTx` and `usdPerWindow` for every token without a limit of its own,
// `maxUsd` for one recipient. `trading` are the trading rules (trading.mjs), absent when off.
export function encodePolicy({
  expiry,
  windowBlocks,
  maxTransactions,
  allowWithdraw,
  recipients,
  tokens,
  usdPerTx = 0n,
  usdPerWindow = 0n,
  trading: rules,
}) {
  const bound = (n, bits) => {
    if (
      !/^(0|[1-9][0-9]*)$/.test(String(n)) ||
      (typeof n === 'number' && !Number.isSafeInteger(n)) ||
      BigInt(n) >= 1n << BigInt(bits)
    )
      throw Error('Invalid policy integer')
    return BigInt(n)
  }
  const dollars = [bound(usdPerTx, 128), bound(usdPerWindow, 128)]
  if (
    !Array.isArray(tokens) ||
    tokens.length > 4 ||
    !Number(windowBlocks) ||
    typeof allowWithdraw !== 'boolean' ||
    !dollars[0] !== !dollars[1] ||
    dollars[0] > dollars[1] ||
    (recipients !== null && (!Array.isArray(recipients) || recipients.length > 100))
  )
    throw Error('Invalid policy')
  const limits = tokens.map((t) => [
    checkAddress(t.address),
    bound(t.perTx, 128),
    bound(t.perWindow, 128),
  ])
  if (new Set(limits.map((t) => t[0])).size !== tokens.length) throw Error('Duplicate token rule')
  if (limits.some(([, single, total])=>single>total)) throw Error('Single payment exceeds window cap')
  const slots = limits.flat()
  while (slots.length < 12) slots.push(0n)
  return [
    v.randomFelt(),
    rules ? 7n : 6n,
    bound(expiry, 64),
    bound(windowBlocks, 64),
    bound(maxTransactions, 32),
    (allowWithdraw ? 1n : 0n) | (recipients === null ? 0n : 2n),
    BigInt(tokens.length),
    ...slots,
    ...Array(13).fill(0n),
    ...dollars,
    BigInt(recipients?.length ?? 0),
    ...(recipients ?? []).flatMap((r) => [checkAddress(r.address ?? r), bound(r.maxUsd ?? 0n, 128)]),
    0n,
    ...(rules ? trading.encodeTradingRules(rules) : []),
  ]
}
// The dashboard seals the policy with the same key (app/src/lib/typhoon/bnb/chain.ts).
const policyKey = (k) => v.word(digest(DOMAIN, v.shortString('POLICY'), k))
export function encryptPolicy(policy, k) {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', policyKey(k), iv)
  cipher.setAAD(v.word(policyHash(policy)))
  return Buffer.concat([
    iv,
    cipher.update(v.concatBytes(policy.map(v.word))),
    cipher.final(),
    cipher.getAuthTag(),
  ])
}
export function decryptPolicy(ciphertext, k, commitment) {
  const decipher = createDecipheriv('aes-256-gcm', policyKey(k), ciphertext.subarray(0, 12))
  decipher.setAAD(v.word(commitment))
  decipher.setAuthTag(ciphertext.subarray(-16))
  const policy = v.decodeWords(
    '0x' +
      Buffer.concat([decipher.update(ciphertext.subarray(12, -16)), decipher.final()]).toString('hex'),
  )
  if (policyHash(policy) !== commitment || policy.length < 35 || policy.length > 312 || !policy[0] || ![5n,6n,7n].includes(policy[1]))
    throw Error('Invalid policy commitment')
  return policy
}
export function createVaultCall(agent, k, policy) {
  v.viewingKeyScalar(k)
  return v.encodeCall('createVault(address,bytes32,bytes32,bytes)', [
    w(checkAddress(agent)),
    w(digest(k)),
    w(policyHash(policy)),
    bytes(encryptPolicy(policy, k)),
  ])
}

// ---- The spend record: one write-once slot per transaction (guardrails.mjs) ----

const EMPTY = Array(11).fill(0n)
/** What still counts at block `now`: nothing once the policy's window rolled over. */
export const inWindow = (used, policy, now) => (used.length && used[0] >= now - now % policy[3] ? used : EMPTY)
/**
 * How many transactions the vault has made, which is the index of its next one. Slots are written in
 * order, so probe further and further, then narrow. `written(indices)` says which are taken.
 */
export async function paymentCount(written) {
  let low = 0n, // every slot below is written
    high = 1n << 32n // free, or never reached
  let probe = Array.from({ length: 33 }, (_, i) => (1n << BigInt(i)) - 1n)
  for (;;) {
    const taken = await written(probe)
    const free = taken.indexOf(false)
    if (free !== 0) low = probe.at(free < 0 ? -1 : free - 1) + 1n
    if (free >= 0) high = probe[free]
    if (low >= high) return low
    const step = (high - low + 31n) / 32n
    probe = []
    for (let i = low; i < high; i += step) probe.push(i)
  }
}

export function limits(envelope, used, now) {
  const { core, recipients: listed } = g.splitPolicy(envelope)
  const [, expiry, period, count, flags, n] = core
  const expired = !!expiry && now > expiry
  const available = count ? (count>used[1]?count-used[1]:0n) : null
  const open = !expired && available !== 0n
  const least = (a, b) => (a < b ? a : b)
  const rules = []
  for (let i = 0; i < Number(n); i++) {
    const [token, perTx, perWindow] = core.slice(6 + i * 3, 9 + i * 3)
    let spent=0n
    for(let at=2;at<10;at+=2) if(used[at]===token) spent=used[at+1]
    const remaining = perWindow>spent ? perWindow-spent : 0n
    rules.push({ token: address(token), perTx, perWindow, spent, remaining, next: open ? least(perTx, remaining) : 0n })
  }
  // Every other token Typhoon has a price for, together, in dollars with 6 decimals.
  const [perTx, perWindow] = core.slice(31, 33)
  const remaining = perWindow > used[10] ? perWindow - used[10] : 0n
  return {
    expiry,
    expired,
    windowBlocks: period,
    resetBlock: (now / period + 1n) * period,
    remainingTransactions: available,
    allowWithdraw: !!(flags & 1n),
    recipients: flags & 2n ? listed.map((r) => address(r.address)) : null,
    recipientLimits: flags & 2n ? listed.filter((r) => r.limit).map((r) => ({ address: address(r.address), maxUsd: r.limit })) : [],
    rules,
    otherTokensUsd: perWindow ? { perTx, perWindow, spent: used[10], remaining, next: open ? least(perTx, remaining) : 0n } : null,
  }
}
/** Refuses what the guardrails would. `usd` is the payment's dollar value, when a limit needs it. */
export function preflight(info, kind, token, recipient, amount, usd) {
  if (kind < 3) return
  if (info.expired) throw Error('TY_EXPIRED')
  if (info.remainingTransactions === 0n) throw Error('TY_COUNT')
  if (kind === 5) return
  if (kind === 4 && !info.allowWithdraw) throw Error('TY_WITHDRAW')
  if (info.recipients && !info.recipients.includes(address(recipient))) throw Error('TY_RECIPIENT')
  const own = info.recipientLimits.find((r) => r.address === address(recipient))
  if (own && usd > own.maxUsd) throw Error('TY_RECIPIENT_MAX_PER_TX')
  const rule = info.rules.find((r) => BigInt(r.token) === token)
  if (rule) {
    if (amount > rule.perTx) throw Error('TY_PER_TX')
    if (amount > rule.remaining) throw Error('TY_WINDOW')
    return
  }
  const other = info.otherTokensUsd
  if (!other) throw Error('TY_TOKEN')
  if (usd > other.perTx) throw Error('TY_USDC_MAX_PER_TX')
  if (usd > other.remaining) throw Error('TY_USDC_MAX_PER_WINDOW')
}
/** Whether a payment of `token` to `recipient` is limited by its dollar value. */
export const needsValue = (info, token, recipient) =>
  info.recipientLimits.some((r) => r.address === address(recipient)) ||
  (!!info.otherTokensUsd && !info.rules.some((r) => BigInt(r.token) === token))

export async function read(rpc, to, signature, args = [], tag = 'latest') {
  return v.decodeWords(
    await rpc.request('eth_call', [{ to, data: v.encodeCall(signature, args.map(w)) }, tag]),
  )
}
export async function context(rpc, d, k, signer, role = 0n) {
  const chain = BigInt(await rpc.request('eth_chainId', []))
  if (chain !== BigInt(d.chain_id)) throw Error('Wrong chain')
  const reader = await v.PoolReader.at(rpc, d.pool)
  const vault = checkAddress(d.vault),
    pool = checkAddress(d.pool),
    registry = checkAddress(d.registryTyphoon)
  const query = (sig, to = d.vault, args = []) => read(rpc, to, sig, args, reader.tag)
  // The vault's record is found by its slots, computed here: nothing on-chain ties them to the vault.
  const id = identityKey(vault, k, registry)
  const slot = (index) => slotOf(id, chain, index)
  const written = async (indices) => {
    const data = v.encodeCall('written(uint256[])', [ws(indices.map(slot))])
    const [, n, ...taken] = v.decodeWords(await rpc.request('eth_call', [{ to: d.registryTyphoon, data }, reader.tag]))
    if (Number(n) !== indices.length || taken.length !== indices.length) throw Error('Invalid spend record')
    return taken.map((x) => x === 1n)
  }
  const [[reg], [p], [commit, key, agent, paused, owner, savedAt], [seq], [valid], index, enc, base, [allowed], view, [globalPause], [markets]] =
    await Promise.all([
      query('registry()'),
      query('pool()'),
      query('computeState()'),
      query('sequence()'),
      query('isVault(address)', d.registryTyphoon, [vault]),
      paymentCount(written),
      query('encryptedPolicy(address)', d.registryTyphoon, [vault]),
      query('proofConfig()', d.pool),
      query('programAllowed(uint256)', d.pool, [BigInt(d.typhoonProgram)]),
      reader.viewingPublicKey(vault),
      query("agentsPaused()", d.registryTyphoon),
      query('markets()', d.registryTyphoon),
    ])
  if (reg !== registry || valid !== 1n) throw Error('TY_OTHER_REGISTRY')
  if (
    p !== pool ||
    markets !== checkAddress(d.marketsTyphoon) ||
    (role ? owner : agent) !== BigInt(signer.address) ||
    key !== digest(k)
  )
    throw Error('Vault, signer or viewing key mismatch')
  // The pool keeps its own verifier and program; Typhoon's compute program is allowed beside it.
  if (
    base[0] !== checkAddress(d.snip36_verifier) ||
    base[1] !== BigInt(d.veilProgram) ||
    allowed !== 1n
  )
    throw Error('Pool or program pin mismatch')
  if (view && view !== v.publicViewingKey(k)) throw Error('Registered viewing key mismatch')
  if (d.vaultOwner && owner !== checkAddress(d.vaultOwner))
    throw Error('Unexpected vault owner')
  const encrypted = v.concatBytes(enc.slice(2).map(v.word)).slice(0, Number(enc[1]))
  const policy = decryptPolicy(encrypted, k, commit)
  let previous = [],
    fill = 0n
  if (index) {
    // (salt, words, fill): what the transaction before wrote, and what its swap paid back
    const [salt, , paid, n, ...words] = await query('record(uint256)', d.registryTyphoon, [slot(index - 1n)])
    if (Number(n) !== words.length) throw Error('Invalid spend record')
    previous = g.openRecord(id, chain, index - 1n, salt, words)
    fill = paid
  }
  const ctx = {
    rpc,
    reader,
    vault,
    chain,
    pool,
    registry,
    markets,
    id,
    seq,
    // the next transaction: its number, the slot its record goes to, and the record it continues from
    index,
    slot: slot(index),
    previous,
    paused: !role && (!!paused || !!globalPause),
    registered: !!view,
    role,
    signer,
    k,
    policy,
    info: limits(policy, inWindow(previous, policy, reader.block), reader.block),
  }
  return { ...ctx, trading: await tradingOf(ctx, savedAt, fill) }
}

// ---- Prices and trades (TyphoonMarkets.sol) ----

/**
 * `token`'s market as the derive of the next transaction will read it, at the reader's block. Undefined
 * while its kept prices are older than a trade may use: `refresh` them, then read the context again.
 */
export async function marketOf({ rpc, markets, reader }, token, since = 0n) {
  let words
  try {
    words = await read(rpc, address(markets), 'market(address,uint256)', [token, since], reader.tag)
  } catch (e) {
    if (v.revertReason(e.data) === 'TY_PRICE_STALE') return undefined
    throw e
  }
  const [markX128, valueX128, hourAgoX128, , depthUsd, fullDay, hasDepth, highX128] = words
  return { markX128, valueX128, hourAgoX128, depthUsd, fullDay: !!fullDay, hasDepth: !!hasDepth, highX128 }
}
/** The dollar value (6 decimals, rounded up) the guardrails give `amount` of `token`. */
export async function valueOf({ rpc, markets, reader }, token, amount) {
  try {
    return (await read(rpc, address(markets), 'usdValue(address,uint256)', [token, amount], reader.tag))[0]
  } catch (e) {
    throw Error(v.revertReason(e.data) ?? e.message)
  }
}
/** Every token with a price, and the transaction that brings all their prices up to date. */
export async function pricedTokens(rpc, d, tag = 'latest') {
  return (await read(rpc, d.marketsTyphoon, 'tokens()', [], tag)).slice(2)
}
/** All of them at once: refreshing only the tokens one holds would show which they are. */
export const refreshCall = (d, tokens) => ({ to: d.marketsTyphoon, data: v.encodeCall('refresh(address[])', [ws(tokens)]) })

// The trading rules in force and where the agent stands under them, or undefined without any.
async function tradingOf(ctx, savedAt, fill) {
  const { rpc, markets, reader, policy, previous } = ctx
  const saved = g.splitPolicy(policy).rules
  const book = previous.length > g.COUNTERS ? g.decodeBook(previous.slice(g.COUNTERS)) : undefined
  if (!saved && !book) return undefined
  const decode = (words) => trading.decodeTradingRules(words).rules
  const latest = saved && decode(saved)
  const last = book && { ...book, rules: decode(book.ruleWords) }
  const now = reader.timestamp
  const rules = trading.effectiveRules(last?.rules, latest, savedAt, now)
  if (!rules) return undefined
  const [[usd], [scale], marks] = await Promise.all([
    read(rpc, address(markets), 'usd()', [], reader.tag),
    read(rpc, address(markets), 'scale()', [], reader.tag),
    Promise.all((last?.positions ?? []).map(async (p) => [p.token, await marketOf(ctx, p.token, last.lastAt)])),
  ])
  const decimals = 6 + String(scale).length - 1
  const record = last ?? trading.freshRecord(rules, now)
  return {
    usd,
    decimals,
    now,
    rules,
    // a position whose prices are too old has no market here: no transaction is proven until they are refreshed
    stale: marks.some(([, m]) => !m),
    marks: new Map(marks),
    view: trading.tradingView(record, rules, now, new Map(marks.filter(([, m]) => m)), decimals, fill),
    appliesAt: trading.fullyAppliesAt(last?.rules, savedAt, now),
  }
}

const Q96 = 1n << 96n
const Q128 = 1n << 128n
const BPS = BigInt(trading.BPS)
const up = (a, b) => (a + b - 1n) / b
/** What the token's pool pays for `amountIn` at its current price and liquidity. */
async function quote({ rpc, markets, reader }, tokenIn, tokenOut, token, amountIn) {
  const [pool] = await read(rpc, address(markets), 'poolOf(address)', [token], reader.tag)
  if (!pool) throw Error('TY_TOKEN_NOT_TRADABLE')
  const [[root], [liquidity], [fee]] = await Promise.all(
    ['slot0()', 'liquidity()', 'fee()'].map((sig) => read(rpc, address(pool), sig, [], reader.tag)),
  )
  if (!root || !liquidity) throw Error('TY_LOW_LIQUIDITY')
  const paid = (amountIn * (1000000n - fee)) / 1000000n
  if (tokenIn < tokenOut) {
    const next = up(liquidity * Q96 * root, liquidity * Q96 + paid * root)
    return (liquidity * (root - next)) / Q96
  }
  const next = root + (paid * Q96) / liquidity
  return (liquidity * Q96 * (next - root)) / (next * root)
}

/** What the rules ask of a market's past before a buy: known here, so nothing is proven in vain. */
export function checkHistory(rules, market) {
  // A young market has no price of an hour ago, or no full day: only time brings them.
  if ((rules.lateBps && !market.hourAgoX128) || (rules.stopRangeTenths && !market.fullDay)) throw Error('TY_MARKET_TOO_NEW')
  if (rules.lateBps && market.hourAgoX128 * (BPS + BigInt(rules.lateBps)) < market.markX128 * BPS) throw Error('TY_LATE_ENTRY')
}

/**
 * A trade as the derive takes it: a buy of `token` for `amountIn` dollars, or a sale of `amountIn` of
 * it. `minOut` defaults to 1% under what the pool pays now, never under the least the owner's slippage
 * rule accepts.
 */
export async function tradeOf(ctx, buy, token, amountIn, minOut) {
  const { trading: t, markets } = ctx
  if (!t) throw Error('TY_TRADING_UNAVAILABLE')
  if (token === t.usd) throw Error('TY_NOT_A_TRADE')
  // Known whatever the prices' age.
  if (buy && !trading.mayTrade(t.rules, token)) throw Error('TY_TOKEN_NOT_TRADABLE')
  const market = t.marks.get(token) ?? (await marketOf(ctx, token))
  if (!market) throw Error('TY_PRICE_STALE')
  if (buy) checkHistory(t.rules, market)
  const [tokenIn, tokenOut] = buy ? [t.usd, token] : [token, t.usd]
  const least = buy && market.valueX128 < market.markX128 ? market.valueX128 : market.markX128
  const allowed = BPS - BigInt(t.rules.slippageBps)
  const floor = buy ? up(amountIn * allowed * Q128, BPS * least) : up(amountIn * allowed * market.markX128, BPS * Q128)
  const expected = await quote(ctx, tokenIn, tokenOut, token, amountIn)
  const near = (expected * 99n) / 100n
  minOut ??= near > floor ? near : floor
  if (minOut < floor || minOut > expected) throw Error('TY_MIN_OUT_TOO_LOW')
  const usd = buy ? up(amountIn, 10n ** BigInt(t.decimals - 6)) : trading.usdDown(amountIn, market.markX128, t.decimals)
  const worst = buy ? usd - trading.usdDown(minOut, least, t.decimals) : 0n
  return { buy, token, tokenIn, tokenOut, amountIn, minOut, expected, usd, worst: worst > 0n ? worst : 0n, venue: markets }
}

/** The owner's approvals left for this agent that may still let a buy through. */
export async function approvalsOf({ rpc, reader, registry, id, chain }) {
  const found = []
  for (let from = 0n; ; from += 8n) {
    const batch = await Promise.all(
      Array.from({ length: 8 }, async (_, i) => {
        const n = from + BigInt(i)
        const sealed = await read(rpc, address(registry), 'approval(uint256)', [g.approvalSlot(id, chain, n)], reader.tag)
        if (!sealed[0]) return null
        const [used] = await read(rpc, address(registry), 'approvalUsed(uint256)', [g.approvalMark(id, chain, n)], reader.tag)
        return { ...g.openApproval(id, chain, n, sealed), used: !!used }
      }),
    )
    const end = batch.indexOf(null)
    found.push(...(end < 0 ? batch : batch.slice(0, end)))
    if (end >= 0) return found.filter((a) => a.token && !a.used && a.expiresAt >= reader.timestamp)
  }
}

/** Whether the vault has its own channel for `token`, where the change of its payments returns. Only a
 *  shield of its own opens it: being funded privately never does. */
export async function ownTokenOpen({ reader, vault, k }, token) {
  const key = v.publicViewingKey(k)
  const [open] = await reader.subchannelMarkers([v.subchannelMarker(vault, v.channelKey(vault, k, vault, key), token, key)])
  return open
}

/** The refusal of a buy that takes the owner's approval: what to ask it for. */
export function approvalNeeded(vault, { token, usd }, reason) {
  return Object.assign(Error('TY_APPROVAL_REQUIRED'), { approval: { vault, token, maxUsdc: usd, reason } })
}

/** The derive call of an action, checked against the limits first. `trade` is `tradeOf`'s, for kind 5. */
export async function requestFor(ctx, kind, token, recipient, amount, trade) {
  const { reader, vault, chain, pool, registry, seq, index, previous, paused, registered, role, signer, k: pvk, policy, info } = ctx
  if (paused && !role) throw Error('TY_PAUSED')
  if ((kind === 1) === registered) throw Error(registered ? 'Already registered' : 'Register first')
  if (kind === 5) [token, recipient, amount] = [trade.tokenIn, trade.venue, trade.amountIn]
  let approval = []
  if (!role && kind > 2) {
    const usd = kind < 5 && needsValue(info, token, recipient) ? await valueOf(ctx, token, amount) : undefined
    preflight(info, kind, token, recipient, amount, usd)
    if (ctx.trading) {
      if (ctx.trading.stale) throw Error('TY_PRICE_STALE')
      const intent = trade ? { ...trade, kind: trade.buy ? 'buy' : 'sell' } : { kind: 'other', movesOut: true }
      const { refuse, approvalFor } = trading.checkTrade(ctx.trading.view, intent, ctx.trading.now)
      if (refuse) throw Error(refuse)
      if (trade?.buy) {
        // One the owner left is passed along whenever there is one: it is used up only if a rule needs it.
        const a = (await approvalsOf(ctx)).find((x) => x.token === trade.token && x.maxUsd >= trade.usd)
        if (a) approval = [a.number, a.maxUsd, a.expiresAt, a.r, a.s, a.v]
        else if (approvalFor) throw approvalNeeded(vault, trade, approvalFor.reason)
      }
    }
  }
  const f = v.randomFelt,
    salt = v.randomNoteSalt
  // The guardrails derive's private input (TyphoonRegistry): which transaction this is, the record
  // the last one left, the recipient's place in the owner's list, the approval and the policy.
  const computed = () => {
    const proof = (trade || info.recipients === null ? undefined : g.recipientTree(g.splitPolicy(policy).recipients).proof(recipient)) ?? []
    const sections = [previous, proof, approval]
    return {
      target: registry,
      blockNumber: reader.block,
      computeData: [vault, pvk, index, ...sections.map((x) => BigInt(x.length)), trade?.minOut ?? 0n, ...sections.flat(), ...g.committedPolicy(policy)],
      invokeData: [],
    }
  }
  const leaving = () => ({
    caller: vault,
    pvk,
    token,
    amount,
    recipient,
    outToken: trade?.tokenOut ?? 0n,
    auditR: f(),
    changeNoteSalt: salt(),
    subchannelSalt: f(),
    ...computed(),
  })
  const params = [
    null,
    () => ({ user: vault, pvk, auditR: f(), selfChannelR: f(), outgoingSalt: f() }),
    () => ({ owner: vault, pvk, token, amount, noteSalt: salt(), subchannelSalt: f() }),
    () => ({
      sender: vault,
      recipient,
      pvk,
      token,
      amount,
      r: f(),
      outgoingSalt: f(),
      subchannelSalt: f(),
      recipientNoteSalt: salt(),
      changeNoteSalt: salt(),
      ...computed(),
    }),
    leaving,
    leaving,
  ][kind]?.()
  if (!params) throw Error('Unknown action')
  const base = { name: derives[kind], params }
  const hints = await v.deriveHints(reader, base)
  const nonce = f()
  const hash = v.authorizationHash({
    chainId: chain,
    pool,
    signer: vault,
    action: base.name + '_derive',
    args: v.signedArguments(base),
    nonce,
  })
  const intent = digest(DOMAIN, chain, vault, pool, seq, role, hash)
  const signature = [ACCOUNT_AUTH, role, ...(await v.signAuthorization(signer, intent))]
  const calldata = v.encodeDerive({ ...base, nonce, signature, hints })
  return { calldata, block: Number(reader.block) }
}

/** Proves a request with the local prover, whose progress goes to stderr. A refusal is thrown by its code. */
export async function prove(url, path, req, programHash) {
  const run = spawn(nativeProver(), [path], {
    env: { PATH: process.env.PATH, TYPHOON_EVM_RPC_URL: url },
    stdio: ['pipe', 'pipe', 'pipe'],
  })
  let out = '',
    log = ''
  run.stdout.setEncoding('utf8').on('data', (x) => (out += x))
  run.stderr.setEncoding('utf8').on('data', (x) => {
    log = (log + x).slice(-4000)
    process.stderr.write(x)
  })
  run.stdin.on('error', () => {})
  run.stdin.end(JSON.stringify({ ...req, programHash }))
  const status = await new Promise((resolve, reject) => run.on('error', reject).on('close', resolve))
  if (status !== 0) throw Error(log.match(/\bTY_[A-Z_]+\b/)?.[0] ?? 'Local proof failed')
  return JSON.parse(out)
}
// What a proven action must be before anything is sent: this vault's registration or shield, or its
// guarded transfer, withdrawal or trade whose compute part is exactly the registry's record in this
// transaction's slot. Everything in the statement becomes public, so it must not name the vault.
export function checkStatement(d, kind, slot, st) {
  const payload = st.payload.map(BigInt),
    facts = st.facts.map(BigInt),
    vault = BigInt(d.vault)
  if (facts.length !== 9 || facts[2] !== BigInt(d.typhoonProgram) || BigInt(st.pool) !== BigInt(d.pool))
    throw Error('Unexpected proof')
  if (kind === 1 || kind === 2) {
    if (payload[0] !== vault) throw Error('Unexpected proven action')
    return
  }
  const count = kind === 3 ? 21 : 16
  const at = count + 1 + Number(payload[count])
  const [target, , length, extra, domain, wrote, , , token, outToken] = payload.slice(at)
  const traded = kind === 5 && payload[5] === BigInt(d.marketsTyphoon) && payload[6] !== 0n && token === payload[3] && outToken === payload[6]
  if (
    ![3, 4, 5].includes(kind) ||
    target !== BigInt(d.registryTyphoon) ||
    !RESULT_LENS.includes(length) ||
    extra !== 0n ||
    domain !== DOMAIN ||
    wrote !== slot ||
    payload.length !== at + 4 + Number(length) ||
    (kind === 4 && payload[6] !== 0n) ||
    (kind === 5 ? !traded : token !== 0n || outToken !== 0n)
  )
    throw Error('Unexpected proven action')
  if (payload.includes(vault)) throw Error('TY_PAYER_EXPOSED')
}
export async function plan(rpc, d, kind, slot, st) {
  checkStatement(d, kind, slot, st)
  const facts = st.facts.map(BigInt)
  const head = BigInt(await rpc.request('eth_blockNumber', []))
  if (head <= facts[4])
    await v.waitForBlock({ request: ({ method, params }) => rpc.request(method, params) }, facts[4] + 1n)
  // The proof target is Veil's pool; a shield settles through the vault, which grants the
  // deposit's exact allowance around the pool's depositSettle.
  return v.planSettle({
    rpc,
    pool: d.pool,
    loader: d.loader,
    name: derives[kind],
    statement: st,
    envelope: v.hexToBytes(st.envelope),
    ...(kind === 2 ? { settleTo: d.vault, settleSignature: 'shieldSettle(uint256[],uint256[],bytes)' } : {}),
  })
}
// The prover's view of a vault's deployment: Typhoon's compute program is the pool's universe,
// then the registry, its markets and this vault's runtime, under the compute frame layout.
export const proverManifest = (d) => ({ ...d, extension: [d.registryTyphoon, d.marketsTyphoon, d.vault], layout: 'compute' })
export const json = (x) => JSON.stringify(x, (_, n) => (typeof n === 'bigint' ? n.toString() : n), 2)
export const load = (path) => JSON.parse(readFileSync(path, 'utf8'))
