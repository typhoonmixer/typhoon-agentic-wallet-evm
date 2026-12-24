import * as v from '../vendor/veil/index.js'

export const relay =
  'https://typhoon-agentic-paymaster-psi.vercel.app/bnb/settle'
export async function relayBody(statement, signer) {
  // Explicit allowlist: the private request, policy and witness must stay on this machine.
  const { chain_id, pool, facts, payload, envelope } = statement
  const digest = '0x' + v.bytesToHex(v.keccak256(v.hexToBytes(envelope)))
  const message = new TextEncoder().encode(
    'Typhoon BNB relay 97 ' + pool + ' ' + digest,
  )
  return {
    statement: { chain_id, pool, facts, payload, envelope },
    signature: await signer.signMessage(message),
  }
}

export async function sponsored(rpc, d, statement, signer, seq, kind) {
  const { checkStatement, derives } = await import('./wallet.mjs')
  if (statement.chain_id !== 97 || BigInt(await rpc.request('eth_chainId', [])) !== 97n)
    throw Error('BNB_WRONG_STATEMENT')
  try {
    checkStatement(d, kind, seq, statement)
  } catch {
    throw Error('BNB_WRONG_STATEMENT')
  }
  const res = await fetch(relay, {
    method: 'POST',
    body: JSON.stringify({ ...(await relayBody(statement, signer)), action: derives[kind], vault: d.vault }),
    headers: { 'content-type': 'application/json' },
    redirect: 'error',
    signal: AbortSignal.timeout(100000),
  })
  const reply = await res.json()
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
  if (Number(receipt.status) !== 1 || !settledBy(receipt, d, kind, seq))
    throw Error('BNB_RECEIPT_MISMATCH')
  return hash
}

const topic = (sig) => '0x' + v.bytesToHex(v.keccak256(new TextEncoder().encode(sig)))
// The receipt shows this vault's action: its registration on the pool, its shield through the
// vault, or its guarded transfer, whose record the registry wrote at this sequence.
export function settledBy(receipt, d, kind, seq) {
  const is = (a, b) => a.toLowerCase() === b.toLowerCase()
  const vault = BigInt(d.vault)
  if (kind === 1)
    return is(receipt.to, d.pool) && receipt.logs.some((l) => is(l.address, d.pool) &&
      l.topics[0] === topic('ViewingKeyRegistered(uint256,uint256,uint256,uint256)') && BigInt(l.topics[1]) === vault)
  if (kind === 2)
    return is(receipt.to, d.vault) && receipt.logs.some((l) => is(l.address, d.vault) &&
      l.topics[0] === topic('Shielded(address,uint256)'))
  return is(receipt.to, d.pool) && receipt.logs.some((l) => is(l.address, d.registryTyphoon) &&
    l.topics[0] === topic('Settled(address,uint256)') && BigInt(l.topics[1]) === vault &&
    v.decodeWords(l.data)[0] === seq)
}
