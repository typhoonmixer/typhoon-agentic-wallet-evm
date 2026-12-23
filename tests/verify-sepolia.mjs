// Read-only public verification of a completed Typhoon Sepolia test. No owner or agent key.
import assert from 'node:assert/strict'
import * as v from '../typhoon-agent-wallet-evm/vendor/veil/index.js'
import * as t from '../typhoon-agent-wallet-evm/scripts/wallet.mjs'

const dir = new URL('../deployments/sepolia-e2e/', import.meta.url)
const file = (name) => t.load(new URL(name + '.json', dir))
const d = file('deployment'),
  journal = file('receipts')
const original = file('../sepolia-i/deployment'),
  originalProgram = file('../sepolia-i/program')
const rpc = v.httpRpc(
  process.env.TYPHOON_EVM_RPC_URL || 'https://ethereum-sepolia-rpc.publicnode.com',
  { batchSize: 10 },
)
const partial = process.argv[2] === '--progress'
const entries = Object.entries(journal).filter(([, rec]) => rec.status === 1)
const tag = v.hex(BigInt(entries.at(-1)[1].block))
const query = (address, fn, ...args) => t.read(rpc, address, fn, args, tag)
assert.equal(Number(await rpc.request('eth_chainId', [])), 11155111)
assert.notEqual(BigInt(original.pool), BigInt(d.pool))
assert.notEqual(BigInt(original.registry), BigInt(d.registry))
assert.equal(original.snip36_verifier, d.snip36_verifier)
assert.equal(original.loader, d.loader)
assert.equal(original.factory, d.factory)
assert.equal(original.token1, d.token1)
const receipts = await rpc.batch(
  entries.map(([, r]) => ({ method: 'eth_getTransactionReceipt', params: [r.hash] })),
)
const byName = {}
let fee = 0n
for (const [i, [name, r]] of entries.entries()) {
  const rc = receipts[i]
  assert.equal(rc.transactionHash, r.hash)
  assert.equal(rc.status, '0x1')
  assert.equal(rc.from.toLowerCase(), original.deployer.toLowerCase())
  assert.equal(rc.to?.toLowerCase() || '0x', r.to)
  assert.equal(Number(rc.blockNumber), r.block)
  assert.equal(Number(rc.gasUsed), r.gasUsed)
  assert.equal(BigInt(rc.gasUsed) * BigInt(rc.effectiveGasPrice), BigInt(r.feeWei))
  if (r.contract) assert.equal(rc.contractAddress.toLowerCase(), r.contract)
  fee += BigInt(r.feeWei)
  byName[name] = rc
}
const os = BigInt(originalProgram.os_config_hash)
const [base, cfg, ty, owner] = await Promise.all([
  query(original.pool, 'proofConfig()'),
  query(d.pool, 'proofConfig()'),
  query(d.registryTyphoon, 'proofConfig()'),
  query(original.factory, 'poolOwner(address)', d.pool),
])
assert.deepEqual(base, [BigInt(original.snip36_verifier), BigInt(originalProgram.program_hash), os])
assert.deepEqual(cfg, [BigInt(d.registryTyphoon), BigInt(file('program').program_hash), os])
assert.deepEqual(ty, [
  BigInt(original.snip36_verifier),
  BigInt(file('typhoon-program').program_hash),
  os,
])
assert.equal(owner[0], BigInt(original.deployer))
const event = (tx, address, sig) => {
  const topic = '0x' + v.bytesToHex(v.keccak256(new TextEncoder().encode(sig)))
  const logs = tx.logs.filter((l) => BigInt(l.address) === BigInt(address) && l.topics[0] === topic)
  assert.equal(logs.length, 1, sig)
  return logs[0]
}
const actions = [
  ['register-a', d.vault, 1, 1],
  ['register-b', d.recipientVault, 1, 1],
  ['deposit', d.vault, 2, 2],
  ['transfer', d.vault, 3, 3],
  ['withdraw', d.vault, 4, 4],
]
const verified = []
for (const [name, vault, sequence, kind] of actions) {
  const settle = byName[name + '-settle']
  if (partial && !settle) continue
  assert.ok(settle, name + ' has not settled')
  const proof = byName[name + '-prove']
  const p = event(proof, d.snip36_verifier, 'Snip36Proven(bytes32,address,uint256)')
  const s = event(settle, d.registryTyphoon, 'Settled(address,uint256,uint256)')
  assert.equal(BigInt(p.topics[2]), BigInt(vault))
  assert.equal(BigInt(s.topics[1]), BigInt(vault))
  assert.deepEqual(v.decodeWords(s.data), [BigInt(sequence), BigInt(kind)])
  assert.ok(Number(settle.blockNumber) >= Number(proof.blockNumber))
  assert.equal((await query(d.snip36_verifier, 'proven(bytes32)', p.topics[1]))[0], 1n)
  verified.push({
    action: name,
    baseBlock: Number(p.data),
    proof: proof.transactionHash,
    settlement: settle.transactionHash,
    block: Number(settle.blockNumber),
  })
}
const summary = {
  chainId: 11155111,
  block: Number(tag),
  pool: d.pool,
  sharedPoolVerifierUnchanged: true,
  successfulReceipts: entries.length,
  feeWei: fee,
  verified,
}
if (!partial) {
  assert.equal(entries.length, Object.keys(journal).length)
  const [held, payout, allowance, seqA, seqB] = await Promise.all([
    query(d.token1, 'balanceOf(address)', d.pool),
    query(d.token1, 'balanceOf(address)', d.publicPayout),
    query(d.token1, 'allowance(address,address)', d.vault, d.pool),
    query(d.vault, 'sequence()'),
    query(d.recipientVault, 'sequence()'),
  ])
  const u = 10n ** 18n
  assert.deepEqual([held[0], payout[0], allowance[0], seqA[0], seqB[0]], [80n * u, 20n * u, 0n, 5n, 2n])
  for (const [name, from, to, amount] of [
    ['mint', 0n, d.vault, 100n],
    ['deposit-settle', d.vault, d.pool, 100n],
    ['withdraw-settle', d.pool, d.publicPayout, 20n],
  ]) {
    const transfer = event(byName[name], d.token1, 'Transfer(address,address,uint256)')
    assert.deepEqual(
      [BigInt(transfer.topics[1]), BigInt(transfer.topics[2]), BigInt(transfer.data)],
      [BigInt(from), BigInt(to), amount * u],
    )
  }
  summary.publicBalancesVTA = { pool: t.format(held[0], 18), payout: t.format(payout[0], 18) }
  summary.remainingAllowance = allowance[0]
}
console.log(t.json(summary))
