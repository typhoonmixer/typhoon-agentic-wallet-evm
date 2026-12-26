import * as v from '../vendor/veil/index.js'

const paymaster = 'https://typhoon-agentic-paymaster-psi.vercel.app'
export const relay = paymaster + '/bnb/settle'
export async function relayBody(statement, kind, vault, signer) {
  const { derives } = await import('./wallet.mjs')
  // Explicit allowlist: the private request, policy and witness must stay on this machine.
  const { chain_id, pool, facts, payload, envelope } = statement
  const body = { statement: { chain_id, pool, facts, payload, envelope }, action: derives[kind] }
  // A payment, withdrawal or trade goes as the bare proof, which already shows that some Typhoon
  // vault's guardrails allowed it. The relay is not told which vault, nor given a signature that
  // would show it.
  if (kind >= 3) return body
  const digest = '0x' + v.bytesToHex(v.keccak256(v.hexToBytes(envelope)))
  const message = new TextEncoder().encode('Typhoon BNB relay 97 ' + pool + ' ' + digest)
  return { ...body, vault, signature: await signer.signMessage(message) }
}

const validHash = (x) => typeof x === 'string' && /^0x[0-9a-f]{64}$/i.test(x)
/** Asks the paymaster, which sends one transaction sequence at a time: waits for its turn. */
async function ask(url, body) {
  let res, reply
  for (let i = 0; ; i++) {
    res = await fetch(url, {
      method: 'POST',
      body: JSON.stringify(body),
      headers: { 'content-type': 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(100000),
    })
    reply = await res.json()
    if (reply.error !== 'RELAY_BUSY' || i === 15) break
    await new Promise((r) => setTimeout(r, 3000))
  }
  if (Array.isArray(reply.hashes))
    for (const h of reply.hashes.filter(validHash))
      console.error('BNB transaction', h)
  if (!res.ok || !reply.ok || !(reply.fresh || validHash(reply.transactionHash)))
    throw Error(
      /^[A-Z_]{3,40}$/.test(reply.error) ? reply.error : 'BNB_RELAY_FAILED',
    )
  return reply
}

/**
 * Has the paymaster bring every token's prices up to date: the transaction, or undefined when they
 * already are. It is not told who needs them.
 */
export const refreshedPrices = async () => (await ask(paymaster + '/bnb/prices', {})).transactionHash

export async function sponsored(rpc, d, statement, signer, slot, kind) {
  const { checkStatement } = await import('./wallet.mjs')
  if (statement.chain_id !== 97 || BigInt(await rpc.request('eth_chainId', [])) !== 97n)
    throw Error('BNB_WRONG_STATEMENT')
  try {
    checkStatement(d, kind, slot, statement)
  } catch {
    throw Error('BNB_WRONG_STATEMENT')
  }
  const { transactionHash: hash } = await ask(relay, await relayBody(statement, kind, d.vault, signer))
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
// vault, or its guarded transfer, withdrawal or trade, whose record the registry wrote in its slot.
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
