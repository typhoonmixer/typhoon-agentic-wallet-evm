import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { nativeProver } from './native.mjs'
import { readFileSync } from 'node:fs'
import * as v from '../vendor/veil/index.js'

export const DOMAIN = v.shortString('TYPHOON')
export const kinds = ['invalid', 'register_viewing_key', 'deposit', 'private_transfer', 'withdraw']
// The Veil derive of each action. A guarded transfer is Veil's compute-and-invoke: the registry
// computes the guardrails inside the proof (TyphoonRegistry.privacyCompute).
export const derives = [null, 'register_viewing_key', 'deposit', 'private_transfer_with_compute']
// A vault signs through Veil's account opt-in (IVeilAccount): the pool tells it the derive and
// the compute target, and it honors the agent's key only for these three.
export const ACCOUNT_AUTH = v.shortString('VEIL_ACCOUNT_AUTH')
export const RESULT_LEN = 14n
export const w = (value) => ({ kind: 'word', value: BigInt(value) })
export const ws = (value) => ({ kind: 'words', value })
export const bytes = (value) => ({ kind: 'bytes', value })
export const address = (x) => '0x' + BigInt(x).toString(16).padStart(40, '0')
export const digest = (...words) => v.bytesToBigInt(v.keccak256(v.concatBytes(words.map(v.word))))
export const policyHash = (policy) => v.bytesToBigInt(v.keccak256(v.encodeArgs([ws(policy)])))
const mask = (1n << 248n) - 1n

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

// Each limit is an integer in token base units. Zero blocks positive token spend.
export function encodePolicy({
  expiry,
  windowBlocks,
  maxTransactions,
  allowWithdraw,
  recipients,
  tokens,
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
  if (
    !Array.isArray(tokens) ||
    tokens.length < 1 ||
    tokens.length > 4 ||
    !Number(windowBlocks) ||
    typeof allowWithdraw !== 'boolean' ||
    (recipients !== null && (!Array.isArray(recipients) || recipients.length > 100))
  )
    throw Error('Invalid policy')
  const rules = tokens.map((t) => [
    checkAddress(t.address),
    bound(t.perTx, 128),
    bound(t.perWindow, 128),
  ])
  if (new Set(rules.map((t) => t[0])).size !== tokens.length) throw Error('Duplicate token rule')
  if (rules.some(([, single, total])=>single>total)) throw Error('Single payment exceeds window cap')
  const slots = rules.flat()
  while (slots.length < 12) slots.push(0n)
  return [
    v.randomFelt(),
    6n,
    bound(expiry, 64),
    bound(windowBlocks, 64),
    bound(maxTransactions, 32),
    (allowWithdraw ? 1n : 0n) | (recipients === null ? 0n : 2n),
    BigInt(tokens.length),
    ...slots,
    ...Array(15).fill(0n),
    BigInt(recipients?.length ?? 0),
    ...(recipients ?? []).flatMap(a=>[checkAddress(a),0n]),
    0n,
  ]
}
// The dashboard seals the policy with the same key (app/src/lib/bnb-policy.ts).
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

// ---- The spend record (Guardrails.sol `slotOf`, `seal`, `mask`): one write-once slot per payment ----

const MASK250 = (1n << 250n) - 1n
const EMPTY = Array(11).fill(0n)
/**
 * The key Veil's pool hands the registry for this vault. It hashes the viewing key, so it is as
 * secret: whoever has it can tell which payments are this vault's.
 */
export const identityKey = (vault, k, registry) =>
  digest(v.shortString('VEIL_IDENTITY_KEY'), BigInt(vault), k, BigInt(registry)) & MASK250
/** The slot payment `index` writes. Without the identity key it is a random number. */
export const slotOf = (id, chain, index) => digest(v.shortString('TY_SLOT'), chain, id, index) & mask
/** The record in the slot of payment `index`, opened and checked: its 11 counters. */
export function openRecord(id, chain, index, [salt, ...masked]) {
  if (masked.length !== 11 || !salt) throw Error('TY_SLOT_GAP')
  const used = masked.map((c, i) => c ^ (digest(v.shortString('TY_MASK'), chain, id, index, salt, BigInt(i)) & mask))
  if ((digest(v.shortString('TY_SEAL'), chain, id, index, ...used) & mask) !== salt) throw Error('TY_RECORD')
  return used
}
/** What still counts at block `now`: nothing once the policy's window rolled over. */
export const inWindow = (used, policy, now) => (used[0] < now - now % policy[3] ? EMPTY : used)
/**
 * How many payments the vault has made, which is the index of its next one. Slots are written in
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
  const policy = envelope.slice(1)
  const [version, expiry, period, count, flags, n] = policy
  const expired = !!expiry && now > expiry
  const available = count ? (count>used[1]?count-used[1]:0n) : null
  const recipients = flags & 2n ? Array.from({length:Number(policy[33])},(_,i)=>address(policy[34+2*i])) : null
  const pricedRecipients = recipients?.filter((_,i)=>policy[35+2*i]!==0n)??[]
  const rules = []
  for (let i = 0; i < Number(n); i++) {
    const [token, perTx, perWindow] = policy.slice(6 + i * 3, 9 + i * 3)
    let spent=0n
    for(let at=2;at<10;at+=2) if(used[at]===token) spent=used[at+1]
    const remaining = perWindow>spent ? perWindow-spent : 0n
    const cap = perTx<remaining ? perTx : remaining
    rules.push({
      token: address(token),
      perTx,
      perWindow,
      spent,
      remaining,
      next: version===7n || expired || available === 0n ? 0n : cap,
    })
  }
  return {
    expiry,
    expired,
    windowBlocks: period,
    resetBlock: (now / period + 1n) * period,
    remainingTransactions: available,
    allowWithdraw: !!(flags & 1n),
    recipients, pricedRecipients, trading: version===7n,
    rules,
  }
}
export function preflight(info, kind, token, recipient, amount) {
  if (kind < 3) return
  if (info.trading) throw Error('TY_TRADING_ENGINE_REQUIRED')
  if (info.pricedRecipients.includes(address(recipient))) throw Error('TY_TOKEN_NOT_PRICED')
  if (info.expired) throw Error('TY_EXPIRED')
  if (kind === 4 && !info.allowWithdraw) throw Error('TY_WITHDRAW')
  if (info.recipients && !info.recipients.includes(address(recipient))) throw Error('TY_RECIPIENT')
  if (info.remainingTransactions === 0n) throw Error('TY_COUNT')
  const rule = info.rules.find((r) => BigInt(r.token) === token)
  if (!rule) throw Error('TY_TOKEN')
  if (amount > rule.perTx) throw Error('TY_PER_TX')
  if (rule.remaining !== null && amount > rule.remaining) throw Error('TY_WINDOW')
}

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
  const [[reg], [p], [wallet], [key], [seq], [paused], [valid], [commit], index, enc, base, [allowed], view, [globalPause]] =
    await Promise.all([
      query('registry()'),
      query('pool()'),
      query(role ? 'owner()' : 'agent()'),
      query('viewingCommitment()'),
      query('sequence()'),
      query('paused()'),
      query('isVault(address)', d.registryTyphoon, [vault]),
      query('policyHash()'),
      paymentCount(written),
      query('encryptedPolicy(address)', d.registryTyphoon, [vault]),
      query('proofConfig()', d.pool),
      query('programAllowed(uint256)', d.pool, [BigInt(d.typhoonProgram)]),
      reader.viewingPublicKey(vault),
      query("agentsPaused()", d.registryTyphoon),
    ])
  if (reg !== registry || valid !== 1n) throw Error('TY_OTHER_REGISTRY')
  if (
    p !== pool ||
    wallet !== BigInt(signer.address) ||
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
  if (d.vaultOwner && (await query('owner()'))[0] !== checkAddress(d.vaultOwner))
    throw Error('Unexpected vault owner')
  const encrypted = v.concatBytes(enc.slice(2).map(v.word)).slice(0, Number(enc[1]))
  const policy = decryptPolicy(encrypted, k, commit)
  const previous = index
    ? openRecord(id, chain, index - 1n, await query('record(uint256)', d.registryTyphoon, [slot(index - 1n)]))
    : EMPTY
  return {
    reader,
    vault,
    chain,
    pool,
    registry,
    seq,
    // the next payment: its number, the slot its record goes to, and the counters it continues from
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
}

/** Whether the vault has its own channel for `token`, where the change of its payments returns. Only a
 *  shield of its own opens it: being funded privately never does. */
export async function ownTokenOpen({ reader, vault, k }, token) {
  const key = v.publicViewingKey(k)
  const [open] = await reader.subchannelMarkers([v.subchannelMarker(vault, v.channelKey(vault, k, vault, key), token, key)])
  return open
}

export async function requestFor(ctx, kind, token, recipient, amount) {
  const { reader, vault, chain, pool, registry, seq, index, previous, paused, registered, role, signer, k: pvk, policy, info } = ctx
  if (paused && !role) throw Error('TY_PAUSED')
  // Veil's compute-and-invoke exists for private transfers: the vault never lets the agent's key
  // sign a withdrawal.
  if (kind === 4) throw Error('TY_PRIVATE_ONLY')
  if ((kind === 1) === registered) throw Error(registered ? 'Already registered' : 'Register first')
  if (!role) preflight(info, kind, token, recipient, amount)
  const f = v.randomFelt,
    salt = v.randomNoteSalt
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
      // the guardrails derive's private input: the vault, its viewing key, which payment this is,
      // the counters the last one left and the policy envelope
      target: registry,
      blockNumber: reader.block,
      computeData: [vault, pvk, index, ...previous, ...policy],
      invokeData: [],
    }),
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

export function prove(url, path, req, programHash) {
  const binary = nativeProver()
  const run = spawnSync(binary, [path], {
    input: JSON.stringify({ ...req, programHash }),
    encoding: 'utf8',
    env: { PATH: process.env.PATH, TYPHOON_EVM_RPC_URL: url },
    stdio: ['pipe', 'pipe', 'inherit'],
    maxBuffer: 2 ** 21,
  })
  if (run.error) throw run.error
  if (run.status !== 0) throw Error('Local proof failed')
  return JSON.parse(run.stdout)
}
// What a proven action must be before anything is sent: this vault's registration or shield, or
// its guarded transfer whose compute part is exactly the registry's record in this payment's slot.
// Everything in the statement becomes public, so a transfer must not name the vault that pays.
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
  const at = 22 + Number(payload[21])
  if (
    kind !== 3 ||
    payload[at] !== BigInt(d.registryTyphoon) ||
    payload[at + 2] !== RESULT_LEN ||
    payload[at + 3] !== 0n ||
    payload[at + 4] !== DOMAIN ||
    payload[at + 5] !== slot ||
    payload.length !== at + 4 + Number(RESULT_LEN)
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
// then the registry, then this vault's runtime, under the compute frame layout.
export const proverManifest = (d) => ({ ...d, extension: [d.registryTyphoon, d.vault], layout: 'compute' })
export const json = (x) => JSON.stringify(x, (_, n) => (typeof n === 'bigint' ? n.toString() : n), 2)
export const load = (path) => JSON.parse(readFileSync(path, 'utf8'))
