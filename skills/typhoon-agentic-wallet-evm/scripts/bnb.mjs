import * as v from '../vendor/veil/index.js'

export const relay =
  'https://typhoon-agentic-paymaster-psi.vercel.app/bnb/settle'
export async function relayBody(statement, kind, vault, signer) {
  const { derives } = await import('./wallet.mjs')
  // Explicit allowlist: the private request, policy and witness must stay on this machine.
  const { chain_id, pool, facts, payload, envelope } = statement
  const body = { statement: { chain_id, pool, facts, payload, envelope }, action: derives[kind] }
  // A payment goes as the bare proof, which already shows that some Typhoon vault's guardrails
  // allowed it. The relay is not told which vault pays, nor given a signature that would show it.
  if (kind === 3) return body
  const digest = '0x' + v.bytesToHex(v.keccak256(v.hexToBytes(envelope)))
  const message = new TextEncoder().encode('Typhoon BNB relay 97 ' + pool + ' ' + digest)
  return { ...body, vault, signature: await signer.signMessage(message) }
}

export async function sponsored(rpc, d, statement, signer, slot, kind) {
  const { checkStatement } = await import('./wallet.mjs')
  if (statement.chain_id !== 97 || BigInt(await rpc.request('eth_chainId', [])) !== 97n)
    throw Error('BNB_WRONG_STATEMENT')
  try {
    checkStatement(d, kind, slot, statement)
  } catch {
    throw Error('BNB_WRONG_STATEMENT')
  }
  const body = JSON.stringify(await relayBody(statement, kind, d.vault, signer))
  let res, reply
  // The relay sends one proof at a time: wait for this one's turn while it is still fresh.
  for (let i = 0; ; i++) {
    res = await fetch(relay, {
      method: 'POST',
      body,
      headers: { 'content-type': 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(100000),
    })
    reply = await res.json()
    if (reply.error !== 'RELAY_BUSY' || i === 15) break
    await new Promise((r) => setTimeout(r, 3000))
  }
  const validHash = (x) => typeof x === 'string' && /^0x[0-9a-f]{64}$/i.test(x)
  if (Array.isArray(reply.hashes))
    for (const h of reply.hashes.filter(validHash))
      console.error('BNB transaction', h)
  const hash = reply.transactionHash
  if (!res.ok || !reply.ok || !validHash(hash))
    throw Error(
      /^[A-Z_]{3,40}$/.test(reply.error) ? reply.error : 'BNB_RELAY_FAILED',
    )
  const receipt = await v.waitForReceipt(
    { request: ({ method, params }) => rpc.request(method, params) },
    hash,
    800,
    25000,
  )
  if (Number(receipt.status) !== 1 || !settledBy(receipt, d, kind, slot))
    throw Error('BNB_RECEIPT_MISMATCH')
  return hash
}

const topic = (sig) => '0x' + v.bytesToHex(v.keccak256(new TextEncoder().encode(sig)))
// The receipt shows this vault's action: its registration on the pool, its shield through the
// vault, or its guarded transfer, whose record the registry wrote in this payment's slot.
export function settledBy(receipt, d, kind, slot) {
  const is = (a, b) => a.toLowerCase() === b.toLowerCase()
  const vault = BigInt(d.vault)
  if (kind === 1)
    return is(receipt.to, d.pool) && receipt.logs.some((l) => is(l.address, d.pool) &&
      l.topics[0] === topic('ViewingKeyRegistered(uint256,uint256,uint256,uint256)') && BigInt(l.topics[1]) === vault)
  if (kind === 2)
    return is(receipt.to, d.vault) && receipt.logs.some((l) => is(l.address, d.vault) &&
      l.topics[0] === topic('Shielded(address,uint256)'))
  return is(receipt.to, d.pool) && receipt.logs.some((l) => is(l.address, d.registryTyphoon) &&
    l.topics[0] === topic('Settled(uint256)') && BigInt(l.topics[1]) === slot)
}
