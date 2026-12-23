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
  if (
    statement.chain_id !== 97 ||
    BigInt(statement.pool) !== BigInt(d.vault) ||
    statement.facts[2] !== d.typhoonProgram ||
    BigInt(statement.payload[2]) !== seq ||
    Number(statement.payload[1]) !== kind ||
    BigInt(await rpc.request('eth_chainId', [])) !== 97n
  )
    throw Error('BNB_WRONG_STATEMENT')
  const res = await fetch(relay, {
    method: 'POST',
    body: JSON.stringify(await relayBody(statement, signer)),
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
  const settled =
    '0x' +
    v.bytesToHex(
      v.keccak256(new TextEncoder().encode('Settled(address,uint256,uint256)')),
    )
  if (
    Number(receipt.status) !== 1 ||
    receipt.to.toLowerCase() !== d.registryTyphoon.toLowerCase() ||
    !receipt.logs.some(
      (l) =>
        l.address.toLowerCase() === receipt.to.toLowerCase() &&
        l.topics[0] === settled &&
        BigInt(l.topics[1]) === BigInt(d.vault) &&
        v.decodeWords(l.data)[0] === seq &&
        Number(v.decodeWords(l.data)[1]) === kind,
    )
  )
    throw Error('BNB_RECEIPT_MISMATCH')
  return hash
}
