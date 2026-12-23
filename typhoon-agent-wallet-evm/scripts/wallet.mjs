import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { nativeProver } from './native.mjs'
import { readFileSync } from 'node:fs'
import * as v from '../vendor/veil/index.js'

export const DOMAIN = v.shortString('TYPHOON_V1')
export const kinds = ['invalid', 'register_viewing_key', 'deposit', 'private_transfer', 'withdraw']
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

// Each limit is an integer in token base units. Explicit zero means unlimited.
export function encodePolicy({
  expiry,
  windowSeconds,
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
    !Number(windowSeconds) ||
    typeof allowWithdraw !== 'boolean' ||
    (recipients !== null && (!Array.isArray(recipients) || recipients.length > 100))
  )
    throw Error('Invalid policy')
  const rules = tokens.map((t) => [
    checkAddress(t.address),
    bound(t.perTx, 128),
    bound(t.perWindow, 248),
  ])
  if (new Set(rules.map((t) => t[0])).size !== tokens.length) throw Error('Duplicate token rule')
  const slots = rules.flat()
  while (slots.length < 12) slots.push(0n)
  return [
    v.randomFelt(),
    bound(expiry, 64),
    bound(windowSeconds, 64),
    bound(maxTransactions, 64),
    (allowWithdraw ? 1n : 0n) | (recipients === null ? 0n : 2n),
    BigInt(tokens.length),
    ...slots,
    ...(recipients ?? []).map(checkAddress),
  ]
}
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
  if (policyHash(policy) !== commitment || policy.length < 18 || policy.length > 118)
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

export function counters(state, chain, vault, k, policy, now) {
  const [salt, ...encrypted] = state
  if (encrypted.length !== 6) throw Error('Invalid spend state')
  const used = encrypted.map((c, i) => c ^ (digest(DOMAIN, chain, vault, k, salt, BigInt(i)) & mask))
  const epoch = now / policy[2]
  return !salt || used[0] !== epoch ? [epoch, 0n, 0n, 0n, 0n, 0n] : used
}
export function limits(policy, used, now) {
  const [_, expiry, period, count, flags, n] = policy
  const expired = !!expiry && now > expiry
  const available = count ? count - used[1] : null
  const rules = []
  for (let i = 0; i < Number(n); i++) {
    const [token, perTx, perWindow] = policy.slice(6 + i * 3, 9 + i * 3)
    const spent = used[2 + i],
      remaining = perWindow ? perWindow - spent : null
    const cap = perTx && (remaining === null || perTx < remaining) ? perTx : remaining
    rules.push({
      token: address(token),
      perTx,
      perWindow,
      spent,
      remaining,
      next: expired || available === 0n ? 0n : cap,
    })
  }
  return {
    expiry,
    expired,
    windowSeconds: period,
    resetAt: (now / period + 1n) * period,
    remainingTransactions: available,
    allowWithdraw: !!(flags & 1n),
    recipients: flags & 2n ? policy.slice(18).map(address) : null,
    rules,
  }
}
export function preflight(info, kind, token, recipient, amount) {
  if (kind < 3) return
  if (info.expired) throw Error('TY_EXPIRED')
  if (kind === 4 && !info.allowWithdraw) throw Error('TY_WITHDRAW')
  if (info.recipients && !info.recipients.includes(address(recipient))) throw Error('TY_RECIPIENT')
  if (info.remainingTransactions === 0n) throw Error('TY_COUNT')
  const rule = info.rules.find((r) => BigInt(r.token) === token)
  if (!rule) throw Error('TY_TOKEN')
  if (rule.perTx && amount > rule.perTx) throw Error('TY_PER_TX')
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
  const [[reg], [p], [wallet], [key], [seq], [paused], [valid], [commit], state, enc, cfg, base, view] =
    await Promise.all([
      query('registry()'),
      query('pool()'),
      query(role ? 'owner()' : 'agent()'),
      query('viewingCommitment()'),
      query('sequence()'),
      query('paused()'),
      query('isVault(address)', d.registryTyphoon, [vault]),
      query('policyHash()'),
      query('spendState()'),
      query('encryptedPolicy(address)', d.registryTyphoon, [vault]),
      query('proofConfig()'),
      query('proofConfig()', d.pool),
      reader.viewingPublicKey(vault),
    ])
  if (
    reg !== registry ||
    p !== pool ||
    valid !== 1n ||
    wallet !== BigInt(signer.address) ||
    key !== digest(k)
  )
    throw Error('Vault, signer or viewing key mismatch')
  if (
    base[0] !== registry ||
    base[1] !== BigInt(d.veilProgram) ||
    base[2] !== cfg[2] ||
    cfg[0] !== checkAddress(d.snip36_verifier) ||
    !cfg[1] ||
    cfg[1] !== BigInt(d.typhoonProgram)
  )
    throw Error('Pool or program pin mismatch')
  if (view && view !== v.publicViewingKey(k)) throw Error('Registered viewing key mismatch')
  if (d.vaultOwner && (await query('owner()'))[0] !== checkAddress(d.vaultOwner))
    throw Error('Unexpected vault owner')
  const encrypted = v.concatBytes(enc.slice(2).map(v.word)).slice(0, Number(enc[1]))
  const policy = decryptPolicy(encrypted, k, commit)
  const used = counters(state, chain, vault, k, policy, reader.timestamp)
  return {
    reader,
    vault,
    chain,
    pool,
    seq,
    paused: !!paused,
    registered: !!view,
    role,
    signer,
    k,
    policy,
    info: limits(policy, used, reader.timestamp),
  }
}

export async function requestFor(ctx, kind, token, recipient, amount) {
  const { reader, vault, chain, pool, seq, paused, registered, role, signer, k: pvk, policy, info } = ctx
  if (paused && !role) throw Error('TY_PAUSED')
  if ((kind === 1) === registered) throw Error(registered ? 'Already registered' : 'Register first')
  if (!role) preflight(info, kind, token, recipient, amount)
  const f = v.randomFelt,
    salt = v.randomNoteSalt
  const params = [
    null,
    { user: vault, pvk, auditR: f(), selfChannelR: f(), outgoingSalt: f() },
    { owner: vault, pvk, token, amount, noteSalt: salt(), subchannelSalt: f() },
    {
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
    },
    { caller: vault, pvk, token, amount, recipient, auditR: f(), changeNoteSalt: salt() },
  ][kind]
  if (!params) throw Error('Unknown action')
  const base = { name: kinds[kind], params }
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
  const signature = [role, ...(await v.signAuthorization(signer, intent))]
  const data = v.encodeDerive({ ...base, nonce, signature, hints })
  const calldata = v.encodeCall('derive(bytes,uint256[])', [
    bytes(v.hexToBytes(data)),
    ws(kind >= 3 && !role ? policy : []),
  ])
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
export async function plan(rpc, d, kind, seq, st) {
  const payload = st.payload.map(BigInt),
    facts = st.facts.map(BigInt)
  if (
    payload[0] !== DOMAIN ||
    payload[1] !== BigInt(kind) ||
    payload[2] !== seq ||
    facts.length !== 9 ||
    facts[2] !== BigInt(d.typhoonProgram)
  )
    throw Error('Unexpected proven action')
  const head = BigInt(await rpc.request('eth_blockNumber', []))
  if (head <= facts[4])
    await v.waitForBlock({ request: ({ method, params }) => rpc.request(method, params) }, facts[4] + 1n)
  const result = await v.planSettle({
    rpc,
    pool: d.vault,
    loader: d.loader,
    name: kinds[kind],
    statement: st,
    envelope: v.hexToBytes(st.envelope),
  })
  // The proof target is the vault. Route the final atomic call through its registry.
  result.txs[result.txs.length - 1] = {
    to: d.registryTyphoon,
    label: 'TyphoonRegistry.settle',
    data: v.encodeCall('settle(address,uint256[],uint256[])', [w(d.vault), ws(facts), ws(payload)]),
  }
  return result
}
export const json = (x) => JSON.stringify(x, (_, n) => (typeof n === 'bigint' ? n.toString() : n), 2)
export const load = (path) => JSON.parse(readFileSync(path, 'utf8'))
