import assert from 'node:assert/strict'
import * as t from '../typhoon-agent-wallet-evm/scripts/wallet.mjs'
import * as v from '../typhoon-agent-wallet-evm/vendor/veil/index.js'
const dir = new URL('../deployments/bnb-testnet/', import.meta.url)
const d = t.load(new URL('deployment.json', dir))
const ty = t.load(new URL('typhoon-program.json', dir))
const veil = t.load(new URL('program.json', dir))
const receipt = t.load(new URL('receipts.json', dir))
const rpc = v.httpRpc(
  process.env.TYPHOON_EVM_RPC_URL || 'https://bsc-testnet-rpc.publicnode.com',
)
assert.equal(BigInt(await rpc.request('eth_chainId', [])), 97n)
assert.deepEqual(
  d,
  t.load(
    new URL('../typhoon-agent-wallet-evm/bnb-testnet.json', import.meta.url),
  ),
)
assert.equal(d.typhoonProgram, ty.program_hash)
assert.equal(d.veilProgram, veil.program_hash)
const reg = d.registryTyphoon
assert.equal(reg, receipt['typhoon-registry-live'].contract)
assert.deepEqual(
  await t.read(rpc, d.pool, 'proofConfig()'),
  [reg, d.veilProgram, veil.os_config_hash].map(BigInt),
)
assert.deepEqual(
  await t.read(rpc, reg, 'proofConfig()'),
  [d.snip36_verifier, d.typhoonProgram, ty.os_config_hash].map(BigInt),
)
assert.equal(
  (await t.read(rpc, d.pool, 'allowedTokens(address)', [d.token1]))[0],
  1n,
)
assert.equal((await t.read(rpc, d.pool, 'directAccess()'))[0], 1n)
assert.equal((await t.read(rpc, d.token1, 'decimals()'))[0], 18n)
const vault = receipt['vault-live'].created
assert.equal((await t.read(rpc, reg, 'isVault(address)', [vault]))[0], 1n)
const code = await rpc.request('eth_getCode', [vault, 'latest'])
assert.equal(
  '0x' + v.bytesToHex(v.keccak256(v.hexToBytes(code))),
  ty.universe.at(-1).code_hash,
)
const result = t.load(new URL('registration.json', dir))
for (const hash of result.transactions) {
  const tx = await rpc.request('eth_getTransactionReceipt', [hash])
  assert.equal(Number(tx.status), 1)
  assert.equal(tx.from, result.relay)
  assert.equal(tx.to, hash === result.transactions.at(-1) ? reg : d.loader)
}
console.log(
  'BNB testnet registry, program pins, WBNB listing, vault and sponsored receipts verified.',
)
